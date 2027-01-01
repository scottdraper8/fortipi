import assert from "node:assert/strict";
import { test } from "node:test";
import type { DurableEvent, Job, Task } from "../../../packages/fortipi-contract/dist/index.js";
import {
  readSelectionCaseClosureWindow,
  type SelectionCaseClosureWindow,
} from "../../selection-case-closure.ts";

const agentId = "agent";
const conversationId = "selection-conversation";
type ObservedTurn = SelectionCaseClosureWindow["inspect"];
type Turn = Omit<ObservedTurn, "transcript"> & {
  transcript: { -readonly [K in keyof ObservedTurn["transcript"]]: ObservedTurn["transcript"][K] };
};
type EventEntry = Pick<DurableEvent, "type" | "taskId" | "jobId" | "payload">;

function observedEvent(eventSeq: number, event: EventEntry): DurableEvent {
  return {
    ...event,
    protocolVersion: "1.0",
    schemaVersion: "1.0.0",
    deploymentId: "selection-deployment",
    conversationId,
    eventId: `event-${eventSeq}`,
    timestamp: 1_000 + eventSeq,
    durability: "durable",
    eventSeq,
  } as DurableEvent;
}

function task(name: string, version: number, state: "completed" | "failed"): Task {
  return { taskId: `task-${name}`, conversationId, version, status: { state } };
}

function turn(name: string, admitted: number, through: number, result: Task): Turn {
  const content = `original ${name} request`;
  const receipt = {
    operationId: `operation-${name}`,
    taskId: result.taskId,
    messageId: `message-${name}`,
    revision: `r${admitted}`,
    eventSeq: admitted,
  };
  return {
    receipt,
    task: result,
    content,
    transcript: {
      agentId,
      conversationId,
      through,
      piEntryThrough: through * 2,
      messages: [{ messageId: receipt.messageId, role: "user", content }],
      tasks: [result],
      jobs: [],
      approvalCount: 0,
    },
  };
}

function completedJob(dispatch: Turn): Job {
  return {
    jobId: "job-dispatch",
    workspaceId: "workspace",
    baseRevision: "base",
    operationDigest: "a".repeat(64),
    agentId,
    conversationId,
    taskId: dispatch.task.taskId,
    state: "completed",
    version: 5,
    evidence: {
      kind: "committed",
      receipt: {
        jobId: "job-dispatch",
        commitId: "commit-dispatch",
        workspaceId: "workspace",
        baseRevision: "base",
        operationId: "job-operation",
        commitDigest: "b".repeat(64),
        revision: "successor",
        manifestHash: "c".repeat(64),
        sourceFactId: "job-fact",
        committedAt: 1007,
        providerKind: "computer",
        storeRef: { stageId: "stage" },
      },
    },
  };
}

function admitted(turn: Turn) {
  return observedEvent(turn.receipt.eventSeq, {
    type: "message.committed",
    taskId: turn.task.taskId,
    payload: { ...turn.transcript.messages.at(-1), timestamp: 1_000 + turn.receipt.eventSeq },
  });
}

function terminal(turn: Turn, eventSeq: number) {
  return observedEvent(eventSeq, {
    type: turn.task.status.state === "completed" ? "task.completed" : "task.interrupted",
    taskId: turn.task.taskId,
    payload: structuredClone(turn.task),
  });
}

function fixture(name: SelectionCaseClosureWindow["name"]) {
  const positive = ["preferred-a", "preferred-b", "override-a"].includes(name);
  const inspect = turn("inspect", 2, 4, task("inspect", 3, "completed"));
  const dispatch = turn(
    "dispatch",
    5,
    positive ? 10 : 7,
    task("dispatch", 5, positive ? "completed" : "failed"),
  );
  dispatch.transcript.messages.unshift(...inspect.transcript.messages);
  dispatch.transcript.tasks.push(inspect.task);
  const events = [
    admitted(inspect),
    observedEvent(3, {
      type: "task.running",
      taskId: inspect.task.taskId,
      payload: { ...inspect.task, version: 2, status: { state: "running" } },
    }),
    terminal(inspect, 4),
    admitted(dispatch),
  ];
  const job = positive ? completedJob(dispatch) : undefined;
  if (job) {
    dispatch.transcript.jobs.push(structuredClone(job));
    dispatch.transcript.approvalCount = 1;
    const coordinate = { jobId: job.jobId, taskId: job.taskId };
    assert.ok(job.state === "completed" && job.evidence.kind === "committed");
    const { evidence, ...preterminal } = job;
    const pending = { ...preterminal, version: 2, state: "awaiting_approval" } as const;
    const approval = {
      ...coordinate,
      approvalId: "approval",
      agentId,
      conversationId,
      operation: {
        operationId: evidence.receipt.operationId,
        operationDigest: job.operationDigest,
      },
    };
    events.push(
      observedEvent(6, {
        type: "approval.requested",
        ...coordinate,
        payload: { ...approval, state: "pending", version: 1 },
      }),
      observedEvent(7, { type: "job.state.changed", ...coordinate, payload: pending }),
      observedEvent(8, {
        type: "approval.resolved",
        ...coordinate,
        payload: { ...approval, state: "approved", version: 2 },
      }),
      observedEvent(9, { type: "job.state.changed", ...coordinate, payload: structuredClone(job) }),
      terminal(dispatch, 10),
    );
  } else {
    events.push(
      observedEvent(6, {
        type: "task.running",
        taskId: dispatch.task.taskId,
        payload: { ...dispatch.task, version: 2, status: { state: "running" } },
      }),
      terminal(dispatch, 7),
    );
  }
  return {
    name,
    agentId,
    conversationId,
    freshAfter: 1,
    subscribedAfter: 1,
    events,
    inspect,
    dispatch,
    ...(job ? { job } : {}),
  };
}

test("selection closure intersects two real protocol-shaped cuts with exact observed task and job terminal coordinates", () => {
  for (const name of [
    "preferred-a",
    "preferred-b",
    "override-a",
    "stale-revision",
    "expired-grant",
    "stale-executor",
  ] as const) {
    const input = fixture(name);
    const before = structuredClone(input);
    const result = readSelectionCaseClosureWindow(input);
    const positive = input.job !== undefined;
    assert.deepEqual(result, {
      deploymentId: "selection-deployment",
      initialAfter: 1,
      inspectThrough: 4,
      inspectTerminal: 4,
      dispatchThrough: positive ? 10 : 7,
      dispatchTerminal: positive ? 10 : 7,
      observedThrough: positive ? 10 : 7,
      ...(positive
        ? { committed: { jobId: "job-dispatch", eventSeq: 9, terminalVersion: 5 } }
        : {}),
    });
    assert.deepEqual(input, before);
  }
});

test("refusal needs a contiguous original event window and independently empty scoped export inventory", async (t) => {
  type Fixture = ReturnType<typeof fixture>;
  const faults: Record<string, (value: Fixture) => void> = {
    reset: (f) => {
      f.subscribedAfter++;
    },
    gap: (f) => {
      f.events.splice(1, 1);
    },
    lag: (f) => {
      f.dispatch.transcript.through++;
    },
    "early export": (f) => {
      f.dispatch.transcript.through--;
    },
    "inspect cut crosses dispatch": (f) => {
      f.inspect.transcript.through++;
    },
    "stale Pi cut": (f) => {
      f.dispatch.transcript.piEntryThrough = f.inspect.transcript.piEntryThrough;
    },
    "wrong admission event": (f) => {
      f.dispatch.receipt.eventSeq++;
    },
    "foreign task": (f) => {
      f.dispatch.transcript.tasks[0] = task("foreign", 5, "completed");
    },
    "duplicate task": (f) => {
      f.dispatch.transcript.tasks[1] = f.dispatch.task;
    },
    "unknown event": (f) => {
      f.events[1]!.type = "unrecognized.transition";
    },
    "other deployment": (f) => {
      f.events[1]!.deploymentId = "other";
    },
    "duplicate event ID": (f) => {
      f.events[1]!.eventId = f.events[0]!.eventId;
    },
    "concealed approval": (f) => {
      f.dispatch.transcript.approvalCount = 1;
    },
    "concealed job": (f) => {
      f.dispatch.transcript.jobs.push(completedJob(f.dispatch));
    },
    "inspect approval": (f) => {
      f.inspect.transcript.approvalCount = 1;
    },
    "observed late job": (f) => {
      f.events.push(
        observedEvent(8, {
          type: "job.state.changed",
          jobId: "job-dispatch",
          taskId: f.dispatch.task.taskId,
          payload: completedJob(f.dispatch),
        }),
      );
    },
    "observed approval without job coordinate": (f) => {
      f.events[4]!.type = "approval.requested";
    },
    "interrupted dispatch": (f) => {
      f.dispatch.task.status = { state: "interrupted" };
    },
    "ambiguous dispatch": (f) => {
      f.events.pop();
    },
  };
  for (const [name, mutate] of Object.entries(faults)) {
    await t.test(name, () => {
      const input = fixture("stale-executor");
      mutate(input);
      assert.throws(() => readSelectionCaseClosureWindow(input), assert.AssertionError);
    });
  }
});

test("a completed task cannot launder an unrelated, unsettled or conflicting job", async (t) => {
  type Fixture = ReturnType<typeof fixture>;
  const faults: Record<string, (value: Fixture) => void> = {
    "foreign dispatch job": (f) => {
      f.events[7]!.jobId = "unowned";
    },
    "mismatched terminal version": (f) => {
      Object.assign(f.events[7]!.payload as object, { version: 6 });
    },
    "mismatched task version": (f) => {
      Object.assign(f.events[8]!.payload as object, { version: 6 });
    },
    "unsettled job": (f) => {
      Object.assign(f.events[7]!.payload as object, { state: "requires_reconciliation" });
    },
    "unrelated approval decision": (f) => {
      Object.assign(f.events[6]!.payload as object, { approvalId: "other" });
    },
    "rejected approval decision": (f) => {
      Object.assign(f.events[6]!.payload as object, { state: "rejected" });
    },
    "export job mismatch": (f) => {
      Object.assign(f.dispatch.transcript.jobs[0] as object, { jobId: "unowned" });
    },
    "missing approval event": (f) => {
      f.events[4]!.type = "task.running";
    },
    "unrelated task after terminal": (f) => {
      f.events.push(
        observedEvent(11, {
          type: "task.completed",
          taskId: "unowned",
          payload: task("unowned", 4, "completed"),
        }),
      );
    },
  };
  for (const [name, mutate] of Object.entries(faults)) {
    await t.test(name, () => {
      const input = fixture("preferred-a");
      mutate(input);
      assert.throws(() => readSelectionCaseClosureWindow(input), assert.AssertionError);
    });
  }
});
