import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";
import {
  canonicalJson,
  type DurableEvent,
  type ExecutionIdentity,
  type Job,
  type Task,
} from "../../../packages/fortipi-contract/dist/index.js";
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

function digest(value: unknown) {
  return createHash("sha256").update(canonicalJson(value)).digest("hex");
}

function observedEvent(eventSeq: number, event: EventEntry): DurableEvent {
  return {
    ...event,
    protocolVersion: "1.0",
    schemaVersion: "1.0.0",
    deploymentId: "selection-deployment",
    conversationId,
    eventId: `event-${eventSeq}`,
    timestamp: 1000 + eventSeq,
    durability: "durable",
    eventSeq,
  } as DurableEvent;
}

function projection() {
  return {
    conversation: { agentId, conversationId },
    messages: [],
    lastEventSeq: 1,
    retainedFloor: 0,
  } satisfies SelectionCaseClosureWindow["fresh"];
}

function turn(
  name: string,
  admitted: number,
  version: number,
  state: "completed" | "failed",
): Turn {
  const content = `original ${name} request`;
  const task: Task = { taskId: `task-${name}`, conversationId, version, status: { state } };
  const receipt = {
    operationId: `operation-${name}`,
    taskId: task.taskId,
    messageId: `message-${name}`,
    revision: `r${admitted}`,
    eventSeq: admitted,
  };
  return {
    receipt,
    task,
    content,
    transcript: {
      agentId,
      conversationId,
      through: 0,
      piEntryThrough: 0,
      messages: [{ messageId: receipt.messageId, role: "user", content }],
      tasks: [task],
      jobs: [],
      approvalDigests: [],
      calls: [],
    },
  };
}

function call(
  name: "fortipi_context" | "fortipi_dispatch",
  entryId: number,
  isError = false,
): Turn["transcript"]["calls"][number] {
  return {
    name,
    callId: `call-${entryId}`,
    entryId,
    resultEntryId: entryId + 1,
    byTaskId: entryId + 2,
    resultTaskId: entryId + 3,
    arguments: {},
    result: { isError, content: [], diagnostics: [] },
    resultSha256: "d".repeat(64),
    resultTimestamp: 1000 + entryId,
  };
}

function completedJob(dispatch: Turn, version: number) {
  const execution: ExecutionIdentity = {
    jobId: "job-dispatch",
    executionId: "execution-dispatch",
    operationDigest: "a".repeat(64),
    assignmentDigest: "e".repeat(64),
    target: { kind: "executor", executorId: "peer", generation: 1 },
    baseRevision: "base",
    deadline: 7000,
    lease: {
      ownerKind: "job",
      jobId: "job-dispatch",
      leaseId: "dispatch-lease",
      operationId: "job-operation",
      credential: { credentialId: "client", generation: 1, grantVersion: 1 },
      registrationId: "registration",
      leaseVersion: 1,
      workspaceId: "workspace",
      executorId: "peer",
      executorGeneration: 1,
      fence: "1",
      baseRevision: "base",
      expiresAt: 4000,
    },
  };
  return {
    jobId: execution.jobId,
    workspaceId: execution.lease.workspaceId,
    baseRevision: execution.baseRevision,
    operationDigest: execution.operationDigest,
    agentId,
    conversationId,
    taskId: dispatch.task.taskId,
    state: "completed" as const,
    version,
    execution,
    preparedResult: {
      identity: { ...execution, lease: { ...execution.lease, leaseVersion: 2, expiresAt: 5000 } },
      sequence: 1,
      state: "succeeded" as const,
      uploadId: "upload-dispatch",
      commitId: "commit-dispatch",
      manifestHash: "c".repeat(64),
      output: { tail: "notes", artifacts: [], truncated: false },
      possibleExternalEffects: true,
    },
    evidence: {
      kind: "committed" as const,
      receipt: {
        jobId: execution.jobId,
        commitId: "commit-dispatch",
        workspaceId: "workspace",
        baseRevision: "base",
        operationId: "job-operation",
        commitDigest: "b".repeat(64),
        revision: "successor",
        manifestHash: "c".repeat(64),
        sourceFactId: "job-fact",
        committedAt: 1021,
        providerKind: "computer" as const,
        storeRef: { stageId: "stage" },
      },
    },
  } satisfies Job;
}

function fixture(name: SelectionCaseClosureWindow["name"]) {
  const positive = ["preferred-a", "preferred-b", "override-a"].includes(name);
  const waits = name === "preferred-b";
  const events: DurableEvent[] = [];
  const add = (event: EventEntry) => events.push(observedEvent(events.length + 2, event)) + 1;
  const addTask = (
    turn: Turn,
    version: number,
    status: Task["status"],
    type: string,
    jobId?: string,
  ) =>
    add({
      type,
      taskId: turn.task.taskId,
      ...(jobId ? { jobId } : {}),
      payload: { ...turn.task, version, status },
    });
  const admit = (turn: Turn) => {
    add({
      type: "message.committed",
      taskId: turn.task.taskId,
      payload: {
        messageId: turn.receipt.messageId,
        role: "user",
        content: turn.content,
      },
    });
    addTask(turn, 1, { state: "queued" }, "task.queued");
    addTask(turn, 2, { state: "running" }, "task.running");
  };
  const close = (turn: Turn) => {
    turn.transcript.through = addTask(
      turn,
      turn.task.version,
      turn.task.status,
      turn.task.status.state === "completed" ? "task.completed" : "task.interrupted",
    );
  };
  const inspect = turn("inspect", 2, 3, "completed");
  admit(inspect);
  close(inspect);
  inspect.transcript.piEntryThrough = 4;
  inspect.transcript.calls.push(call("fortipi_context", 2));
  const dispatch = turn("dispatch", 6, positive ? 5 : 3, positive ? "completed" : "failed");
  dispatch.transcript.piEntryThrough = 8;
  dispatch.transcript.calls.push(
    ...structuredClone(inspect.transcript.calls),
    call("fortipi_dispatch", 6, !positive),
  );
  dispatch.transcript.messages.unshift(...inspect.transcript.messages);
  dispatch.transcript.tasks.push(inspect.task);
  admit(dispatch);
  const job = positive ? completedJob(dispatch, waits ? 10 : 7) : undefined;
  let jobEventSeq: number | undefined;
  if (job) {
    dispatch.transcript.jobs.push(structuredClone(job));
    const coordinate = { jobId: job.jobId, taskId: job.taskId };
    const { evidence, execution, preparedResult, ...preterminal } = job;
    let version = 0;
    const change = (
      state: Exclude<Job["state"], "completed">,
      facts: Pick<Partial<Job>, "execution" | "preparedResult"> = {},
    ) =>
      add({
        type: "job.state.changed",
        ...coordinate,
        payload: { ...preterminal, ...facts, version: ++version, state },
      });
    const submitted = {
      tool: "shell",
      capabilities: ["shell"],
      arguments: { command: "cat notes.txt" },
      workspaceId: job.workspaceId,
      baseRevision: job.baseRevision,
    };
    dispatch.transcript.calls[1]!.arguments = {
      ...structuredClone(submitted),
      ...(name === "preferred-b" ? {} : { target: execution.target }),
    };
    const approval = {
      ...coordinate,
      approvalId: "approval",
      agentId,
      conversationId,
      operation: {
        ...structuredClone(submitted),
        operationId: evidence.receipt.operationId,
        operationDigest: job.operationDigest,
        target: execution.target,
      },
    };
    const resolved = { ...structuredClone(approval), state: "approved", version: 2 };
    dispatch.transcript.approvalDigests = [digest(resolved)];
    change("created");
    add({
      type: "approval.requested",
      ...coordinate,
      payload: { ...approval, state: "pending", version: 1 },
    });
    addTask(
      dispatch,
      3,
      { state: "waiting", reason: "human-approval", supportedContinuations: [] },
      "task.waiting",
      job.jobId,
    );
    change("awaiting_approval");
    add({
      type: "approval.resolved",
      ...coordinate,
      payload: resolved,
    });
    change("authorized");
    if (waits) change("waiting_for_executor");
    change("leased", { execution });
    addTask(dispatch, 4, { state: "running" }, "task.running");
    change("dispatch_attempted", { execution });
    if (waits) {
      change("waiting_for_local_policy", { execution });
      change("dispatch_attempted", { execution });
    }
    change("result_pending_commit", { execution, preparedResult });
    add({ type: "workspace.revision.committed", payload: structuredClone(evidence.receipt) });
    jobEventSeq = add({
      type: "job.state.changed",
      ...coordinate,
      payload: { ...structuredClone(job), version: ++version },
    });
  }
  close(dispatch);
  return {
    name,
    agentId,
    conversationId,
    fresh: projection(),
    subscription: projection(),
    events,
    inspect,
    dispatch,
    ...(job ? { job } : {}),
    jobEventSeq,
  };
}

test("selection closure joins scoped snapshots, both Pi cuts and the ordered native case facts", () => {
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
    assert.deepEqual(result, {
      deploymentId: "selection-deployment",
      initialAfter: 1,
      inspectThrough: 5,
      inspectTerminal: 5,
      dispatchThrough: input.dispatch.transcript.through,
      dispatchTerminal: input.dispatch.transcript.through,
      observedThrough: input.dispatch.transcript.through,
      ...(input.job
        ? {
            committed: {
              jobId: input.job.jobId,
              eventSeq: input.jobEventSeq,
              terminalVersion: input.job.version,
            },
          }
        : {}),
    });
    assert.deepEqual(input, before);
  }
});

type Fixture = ReturnType<typeof fixture>;
function part(fixture: Fixture, type: string, state?: string) {
  const result = fixture.events.find(
    (event) =>
      event.type === type &&
      (state === undefined || (event.payload as { state?: string }).state === state),
  );
  assert.ok(result);
  return result;
}

function append(fixture: Fixture, event: EventEntry) {
  fixture.events.push(observedEvent(fixture.events.length + 2, event));
}

test("refusal checks independent scoped inventories and the entire observed tail", async (t) => {
  const faults: Record<string, (value: Fixture) => void> = {
    reset: (f) => {
      f.subscription.lastEventSeq++;
    },
    "foreign snapshot": (f) => {
      f.subscription.conversation.agentId = "foreign";
    },
    "snapshot not fresh": (f) => {
      Object.assign(f.fresh, { messages: [{ messageId: "prior" }] });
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
    "Pi cut past call but short of result": (f) => {
      f.dispatch.transcript.piEntryThrough = 6;
    },
    "changed cached call": (f) => {
      f.dispatch.transcript.calls[0]!.callId = "other";
    },
    "wrong admission event": (f) => {
      f.dispatch.receipt.eventSeq++;
    },
    "missing queued task": (f) => {
      part(f, "task.queued").type = "task.running";
    },
    "foreign task": (f) => {
      f.dispatch.transcript.tasks[0] = { ...f.dispatch.task, taskId: "foreign" };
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
      f.dispatch.transcript.approvalDigests = ["0".repeat(64)];
    },
    "concealed job": (f) => {
      f.dispatch.transcript.jobs.push(completedJob(f.dispatch, 7));
    },
    "inspect approval": (f) => {
      f.inspect.transcript.approvalDigests = ["0".repeat(64)];
    },
    "observed late job": (f) =>
      append(f, {
        type: "job.state.changed",
        jobId: "job-dispatch",
        taskId: f.dispatch.task.taskId,
        payload: completedJob(f.dispatch, 7),
      }),
    "job-owned workspace fact without envelope job": (f) =>
      append(f, {
        type: "workspace.revision.committed",
        payload: completedJob(f.dispatch, 7).evidence.receipt,
      }),
    "observed approval without job coordinate": (f) => {
      part(f, "task.running").type = "approval.requested";
    },
    "interrupted dispatch": (f) => {
      f.dispatch.task.status = { state: "interrupted" };
    },
    "ambiguous dispatch": (f) => {
      f.events.pop();
    },
    "late task state": (f) =>
      append(f, {
        type: "task.running",
        taskId: f.dispatch.task.taskId,
        payload: {
          ...f.dispatch.task,
          status: { state: "running" },
          version: f.dispatch.task.version + 1,
        },
      }),
  };
  for (const [name, mutate] of Object.entries(faults)) {
    await t.test(name, () => {
      const input = fixture("stale-executor");
      mutate(input);
      assert.throws(() => readSelectionCaseClosureWindow(input), assert.AssertionError);
    });
  }
  const writerActivity = fixture("stale-revision");
  const { jobId: _jobId, ...receipt } = completedJob(writerActivity.dispatch, 7).evidence.receipt;
  append(writerActivity, { type: "workspace.revision.committed", payload: receipt });
  assert.equal(readSelectionCaseClosureWindow(writerActivity).committed, undefined);
});

function renumberEvents(f: Fixture) {
  for (const [index, event] of f.events.entries()) {
    event.eventSeq = index + 2;
    event.eventId = `event-${event.eventSeq}`;
  }
}

function insertExecutionPhases(f: Fixture, states: readonly string[]) {
  const attempted = part(f, "job.state.changed", "dispatch_attempted");
  const index = f.events.indexOf(attempted);
  const rows = states.map((state) => {
    const row = structuredClone(attempted);
    Object.assign(row.payload as object, { state });
    return row;
  });
  f.events.splice(index + 1, 0, ...rows);
  renumberEvents(f);
  let version = 0;
  for (const event of f.events)
    if (event.type === "job.state.changed")
      Object.assign(event.payload as object, { version: ++version });
  assert.ok(f.job);
  f.job.version = version;
  f.dispatch.transcript.jobs = [structuredClone(f.job)];
  f.dispatch.transcript.through += states.length;
}

test("optional running and independently late workspace delivery retain the same original closure", () => {
  const running = fixture("preferred-a");
  insertExecutionPhases(running, ["running"]);
  assert.ok(readSelectionCaseClosureWindow(running).committed);

  const late = fixture("preferred-a");
  const fact = part(late, "workspace.revision.committed");
  late.events.splice(late.events.indexOf(fact), 1);
  late.dispatch.transcript.through--;
  late.events.push(fact);
  renumberEvents(late);
  const result = readSelectionCaseClosureWindow(late);
  assert.equal(result.observedThrough, result.dispatchTerminal + 1);
  assert.ok(result.committed);
});

test("positive closure refuses a different lifecycle, execution, commit fact or terminal version", async (t) => {
  const faults: Record<string, (f: Fixture) => void> = {
    "foreign dispatch job": (f) => {
      part(f, "job.state.changed", "completed").jobId = "unowned";
    },
    "mismatched terminal version": (f) => {
      Object.assign(part(f, "job.state.changed", "completed").payload as object, { version: 8 });
    },
    "mismatched task version": (f) => {
      Object.assign(f.events.at(-1)!.payload as object, { version: 6 });
    },
    "unsettled job": (f) => {
      Object.assign(part(f, "job.state.changed", "completed").payload as object, {
        state: "requires_reconciliation",
      });
    },
    "missing leased phase": (f) => {
      Object.assign(part(f, "job.state.changed", "leased").payload as object, {
        state: "waiting_for_executor",
      });
    },
    "execution before approval": (f) => {
      Object.assign(part(f, "job.state.changed", "awaiting_approval").payload as object, {
        execution: f.job?.execution,
      });
    },
    "no execution in accepted job": (f) => {
      assert.ok(f.job);
      delete (f.job as Partial<Job>).execution;
    },
    "prepared identity diverges": (f) => {
      assert.ok(f.job);
      f.job.preparedResult!.identity.executionId = "other";
    },
    "missing Computer upload": (f) => {
      const jobs = [
        f.job,
        ...f.dispatch.transcript.jobs,
        part(f, "job.state.changed", "result_pending_commit").payload,
        part(f, "job.state.changed", "completed").payload,
      ] as Job[];
      for (const job of jobs) {
        assert.ok(job.preparedResult);
        assert.ok(Reflect.deleteProperty(job.preparedResult, "uploadId"));
      }
    },
    "missing human approval wait": (f) => {
      const waiting = part(f, "task.waiting");
      Object.assign(waiting.payload as object, {
        status: { state: "waiting", reason: "model", supportedContinuations: [] },
      });
    },
    "repeated running": (f) => insertExecutionPhases(f, ["running", "running"]),
    "regressed running to admission": (f) =>
      insertExecutionPhases(f, ["running", "dispatch_attempted"]),
    "wrong original approval row": (f) => {
      f.dispatch.transcript.approvalDigests = ["0".repeat(64)];
    },
    "agreement about a different Pi command": (f) => {
      for (const type of ["approval.requested", "approval.resolved"]) {
        const approval = part(f, type).payload as { operation: { arguments: unknown } };
        approval.operation.arguments = { command: "printf unrelated" };
      }
      f.dispatch.transcript.approvalDigests = [digest(part(f, "approval.resolved").payload)];
    },
    "unrelated approval decision": (f) => {
      Object.assign(part(f, "approval.resolved").payload as object, { approvalId: "other" });
    },
    "rejected approval decision": (f) => {
      Object.assign(part(f, "approval.resolved").payload as object, { state: "rejected" });
    },
    "export job mismatch": (f) => {
      Object.assign(f.dispatch.transcript.jobs[0] as object, { jobId: "unowned" });
    },
    "missing approval event": (f) => {
      part(f, "approval.requested").type = "task.running";
    },
    "unrelated workspace job fact": (f) => {
      Object.assign(part(f, "workspace.revision.committed").payload as object, { jobId: "other" });
    },
    "workspace receipt changed": (f) => {
      Object.assign(part(f, "workspace.revision.committed").payload as object, {
        commitId: "other",
      });
    },
    "duplicate workspace delivery": (f) => {
      append(f, {
        type: "workspace.revision.committed",
        payload: part(f, "workspace.revision.committed").payload,
      });
    },
    "workspace fact before result preparation": (f) => {
      const fact = part(f, "workspace.revision.committed");
      f.events.splice(f.events.indexOf(fact), 1);
      f.events.splice(
        f.events.indexOf(part(f, "job.state.changed", "result_pending_commit")),
        0,
        fact,
      );
      renumberEvents(f);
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
