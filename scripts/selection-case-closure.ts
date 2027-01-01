import assert from "node:assert/strict";
import {
  type AdmissionReceipt,
  type DurableEvent,
  type Job,
  knownEventTypes,
  type Task,
} from "../packages/fortipi-contract/dist/index.js";
import type { SelectionCase, selectionExport } from "../tests/clients/live-selection-tools.ts";

const eventTypes = new Set<string>(knownEventTypes);
const positives = new Set<SelectionCase>(["preferred-a", "preferred-b", "override-a"]);
const activeJobStates = new Set<Job["state"]>([
  "created",
  "awaiting_approval",
  "authorized",
  "queued",
  "waiting_for_executor",
  "waiting_for_local_policy",
  "leased",
  "dispatch_attempted",
  "running",
  "result_pending_commit",
]);
const maxEvents = 512;
type ParsedExport = Awaited<ReturnType<typeof selectionExport>>["transcript"];

type Turn = {
  receipt: AdmissionReceipt;
  task: Task;
  content: string;
  transcript: Pick<
    ParsedExport,
    | "agentId"
    | "conversationId"
    | "through"
    | "piEntryThrough"
    | "messages"
    | "tasks"
    | "jobs"
    | "approvalCount"
  >;
};

export type SelectionCaseClosureWindow = {
  name: SelectionCase;
  agentId: string;
  conversationId: string;
  freshAfter: number;
  subscribedAfter: number;
  events: readonly DurableEvent[];
  inspect: Turn;
  dispatch: Turn;
  job?: Job;
};

function sequence(value: number) {
  assert.ok(Number.isSafeInteger(value) && value >= 0);
  return value;
}

function field(value: unknown, key: string) {
  assert.ok(value && typeof value === "object" && !Array.isArray(value));
  return (value as Record<string, unknown>)[key];
}

function checkExport(
  { transcript }: Turn,
  agentId: string,
  conversationId: string,
  turns: readonly Turn[],
  job?: Job,
) {
  assert.equal(transcript.agentId, agentId);
  assert.equal(transcript.conversationId, conversationId);
  assert.ok(sequence(transcript.piEntryThrough) > 0);
  sequence(transcript.through);
  assert.deepEqual(
    transcript.messages,
    turns.map(({ receipt, content }) => ({
      messageId: receipt.messageId,
      role: "user",
      content,
    })),
  );
  assert.equal(transcript.tasks.length, turns.length);
  for (const { task } of turns) {
    const matched = transcript.tasks.filter((row) => field(row, "taskId") === task.taskId);
    assert.deepEqual(matched, [task]);
  }
  assert.equal(transcript.approvalCount, job ? 1 : 0);
  assert.deepEqual(transcript.jobs, job ? [job] : []);
}

function checkUserAdmission(event: DurableEvent, turn: Turn) {
  assert.equal(event.type, "message.committed");
  assert.equal(event.taskId, turn.receipt.taskId);
  assert.equal(turn.receipt.revision, `r${event.eventSeq}`);
  assert.equal(field(event.payload, "messageId"), turn.receipt.messageId);
  assert.equal(field(event.payload, "role"), "user");
  assert.equal(field(event.payload, "content"), turn.content);
}

/** Intersect supplied SDK observations, without establishing their provenance. */
export function readSelectionCaseClosureWindow(input: SelectionCaseClosureWindow) {
  const { agentId, conversationId, name, events, inspect, dispatch, job } = input;
  const positive = positives.has(name);
  assert.equal(positive, job !== undefined);
  const start = sequence(input.subscribedAfter);
  assert.equal(start, input.freshAfter);
  assert.ok(events.length > 0 && events.length <= maxEvents);
  assert.notEqual(inspect.receipt.taskId, dispatch.receipt.taskId);
  assert.notEqual(inspect.receipt.messageId, dispatch.receipt.messageId);
  assert.notEqual(inspect.receipt.operationId, dispatch.receipt.operationId);
  assert.ok(start < sequence(inspect.receipt.eventSeq));
  assert.ok(sequence(inspect.transcript.through) < sequence(dispatch.receipt.eventSeq));
  assert.ok(
    sequence(inspect.transcript.piEntryThrough) < sequence(dispatch.transcript.piEntryThrough),
  );
  assert.equal(inspect.task.status.state, "completed");
  assert.ok(
    dispatch.task.status.state === "completed" ||
      (!positive && dispatch.task.status.state === "failed"),
  );
  for (const { receipt, task } of [inspect, dispatch]) {
    assert.equal(task.taskId, receipt.taskId);
    assert.equal(task.conversationId, conversationId);
  }
  if (job) {
    assert.equal(job.agentId, agentId);
    assert.equal(job.conversationId, conversationId);
    assert.equal(job.taskId, dispatch.receipt.taskId);
    assert.ok(job.state === "completed" && job.evidence.kind === "committed");
    assert.equal(job.evidence.receipt.providerKind, "computer");
    assert.equal(job.evidence.receipt.jobId, job.jobId);
    assert.equal(job.evidence.receipt.workspaceId, job.workspaceId);
    assert.equal(job.evidence.receipt.baseRevision, job.baseRevision);
  }
  checkExport(inspect, agentId, conversationId, [inspect]);
  checkExport(dispatch, agentId, conversationId, [inspect, dispatch], job);

  const deploymentId = events[0]?.deploymentId;
  assert.ok(deploymentId);
  const terminal = new Map<string, number>();
  const eventIds = new Set<string>();
  let approval: { id: string; operation: unknown } | undefined;
  let approved = false;
  let committedSeq: number | undefined;
  let jobVersion = 0;
  let cursor = start;
  for (const event of events) {
    assert.ok(event.durability === "durable" && eventTypes.has(event.type));
    assert.equal(event.conversationId, conversationId);
    assert.equal(event.deploymentId, deploymentId);
    assert.ok(event.eventId && !eventIds.has(event.eventId));
    eventIds.add(event.eventId);
    assert.equal(sequence(event.eventSeq), ++cursor);
    if (event.eventSeq === inspect.receipt.eventSeq) checkUserAdmission(event, inspect);
    if (event.eventSeq === dispatch.receipt.eventSeq) checkUserAdmission(event, dispatch);
    if (event.type === "message.committed" && field(event.payload, "role") === "user") {
      assert.ok(
        event.eventSeq === inspect.receipt.eventSeq || event.eventSeq === dispatch.receipt.eventSeq,
      );
    }
    if (event.taskId !== undefined)
      assert.ok(event.taskId === inspect.task.taskId || event.taskId === dispatch.task.taskId);
    if (
      event.jobId !== undefined ||
      event.type.startsWith("approval.") ||
      event.type.startsWith("job.")
    ) {
      assert.ok(job && event.jobId === job.jobId && event.taskId === job.taskId);
      assert.ok(dispatch.receipt.eventSeq < event.eventSeq);
    }
    if (event.type === "approval.requested" || event.type === "approval.resolved") {
      assert.ok(job?.state === "completed" && job.evidence.kind === "committed" && !approved);
      assert.equal(field(event.payload, "jobId"), job.jobId);
      assert.equal(field(event.payload, "conversationId"), conversationId);
      assert.equal(field(event.payload, "agentId"), agentId);
      const id = field(event.payload, "approvalId");
      assert.ok(typeof id === "string" && id.length > 0);
      const operation = field(event.payload, "operation");
      if (event.type === "approval.requested") {
        assert.equal(approval, undefined);
        assert.equal(field(event.payload, "version"), 1);
        assert.equal(field(event.payload, "state"), "pending");
        assert.equal(field(operation, "operationId"), job.evidence.receipt.operationId);
        assert.equal(field(operation, "operationDigest"), job.operationDigest);
        approval = { id, operation };
      } else {
        assert.deepEqual({ id, operation }, approval);
        assert.equal(field(event.payload, "version"), 2);
        assert.equal(field(event.payload, "state"), "approved");
        approved = true;
      }
    } else assert.notEqual(event.type, "approval.expired");
    if (event.type === "job.state.changed") {
      assert.ok(job && committedSeq === undefined);
      assert.equal(field(event.payload, "jobId"), job.jobId);
      assert.equal(field(event.payload, "taskId"), job.taskId);
      assert.equal(field(event.payload, "conversationId"), conversationId);
      assert.equal(field(event.payload, "agentId"), agentId);
      const version = field(event.payload, "version");
      assert.ok(typeof version === "number" && sequence(version) > jobVersion);
      jobVersion = version;
      const state = field(event.payload, "state");
      if (state === "completed") {
        assert.ok(approved);
        assert.deepEqual(event.payload, job);
        committedSeq = event.eventSeq;
      } else assert.ok(activeJobStates.has(state as Job["state"]));
    } else assert.notEqual(event.type, "job.reconciled");
    if (event.type === "task.completed" || event.type === "task.interrupted") {
      const turn: Turn = event.taskId === inspect.task.taskId ? inspect : dispatch;
      assert.equal(event.taskId, turn.task.taskId);
      assert.equal(
        event.type,
        turn.task.status.state === "completed" ? "task.completed" : "task.interrupted",
      );
      assert.deepEqual(event.payload, turn.task);
      assert.ok(!terminal.has(turn.task.taskId) && turn.receipt.eventSeq < event.eventSeq);
      terminal.set(turn.task.taskId, event.eventSeq);
    }
  }
  const inspectTerminal = terminal.get(inspect.task.taskId);
  const dispatchTerminal = terminal.get(dispatch.task.taskId);
  assert.ok(inspectTerminal !== undefined && inspectTerminal <= inspect.transcript.through);
  assert.ok(dispatchTerminal !== undefined && dispatchTerminal <= dispatch.transcript.through);
  assert.ok(dispatch.transcript.through <= cursor);
  if (job) assert.ok(committedSeq !== undefined && committedSeq < dispatchTerminal);

  return {
    deploymentId,
    initialAfter: start,
    inspectThrough: inspect.transcript.through,
    dispatchThrough: dispatch.transcript.through,
    observedThrough: cursor,
    inspectTerminal,
    dispatchTerminal,
    ...(job && committedSeq !== undefined
      ? {
          committed: { jobId: job.jobId, eventSeq: committedSeq, terminalVersion: job.version },
        }
      : {}),
  };
}
