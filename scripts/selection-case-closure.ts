import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import {
  type AdmissionReceipt,
  type ConversationProjection,
  canonicalJson,
  type DurableEvent,
  type ExecutionIdentity,
  type Job,
  knownEventTypes,
  type Task,
} from "../packages/fortipi-contract/dist/index.js";
import { immutableIdentity } from "../packages/fortipi-executor/dist/policy.js";
import {
  checkSelectionContextArguments,
  type SelectionCase,
  type selectionExport,
} from "../tests/clients/live-selection-tools.ts";

const eventTypes = new Set<string>(knownEventTypes);
const positives = new Set<SelectionCase>(["preferred-a", "preferred-b", "override-a"]);
const requiredJobStates = [
  "created",
  "awaiting_approval",
  "authorized",
  "leased",
  "dispatch_attempted",
  "result_pending_commit",
  "completed",
] as const;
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
    | "approvalDigests"
    | "calls"
  >;
};

type InitialProjection = Pick<
  ConversationProjection,
  "messages" | "lastEventSeq" | "retainedFloor"
> & {
  conversation: Pick<ConversationProjection["conversation"], "agentId" | "conversationId">;
};

export type SelectionCaseClosureWindow = {
  name: SelectionCase;
  agentId: string;
  conversationId: string;
  fresh: InitialProjection;
  subscription: InitialProjection;
  events: readonly DurableEvent[];
  inspect: Turn;
  dispatch: Turn;
  job?: Job;
};

function sequence(value: unknown): number {
  assert.ok(typeof value === "number" && Number.isSafeInteger(value) && value >= 0);
  return value;
}

function field(value: unknown, key: string) {
  assert.ok(value && typeof value === "object" && !Array.isArray(value));
  return (value as Record<string, unknown>)[key];
}

function checkInitialProjection(
  snapshot: InitialProjection,
  agentId: string,
  conversationId: string,
) {
  assert.equal(snapshot.conversation.conversationId, conversationId);
  assert.equal(snapshot.conversation.agentId, agentId);
  assert.deepEqual(snapshot.messages, []);
  const head = sequence(snapshot.lastEventSeq);
  assert.ok(sequence(snapshot.retainedFloor) <= head);
  return head;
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
  assert.equal(transcript.approvalDigests.length, job ? 1 : 0);
  assert.deepEqual(transcript.jobs, job ? [job] : []);
}

function checkContextCut(inspect: Turn["transcript"]) {
  const [context] = inspect.calls;
  assert.ok(inspect.calls.length === 1 && context);
  assert.equal(context.name, "fortipi_context");
  assert.equal(context.result.isError, false);
  assert.ok(sequence(context.entryId) > 0 && context.entryId < sequence(context.resultEntryId));
  assert.ok(context.resultEntryId <= inspect.piEntryThrough);
  return context;
}

function checkPiCuts(inspect: Turn["transcript"], dispatch: Turn["transcript"], positive: boolean) {
  const context = checkContextCut(inspect);
  const [repeated, execution] = dispatch.calls;
  assert.ok(dispatch.calls.length === 2 && execution);
  assert.deepEqual(repeated, context);
  assert.equal(execution.name, "fortipi_dispatch");
  assert.equal(execution.result.isError, !positive);
  assert.ok(inspect.piEntryThrough < sequence(execution.entryId));
  assert.ok(execution.entryId < sequence(execution.resultEntryId));
  assert.ok(execution.resultEntryId <= dispatch.piEntryThrough);
  return execution.arguments;
}

function checkUserAdmission(event: DurableEvent, turn: Turn) {
  assert.equal(event.type, "message.committed");
  assert.equal(event.taskId, turn.receipt.taskId);
  assert.equal(turn.receipt.revision, `r${event.eventSeq}`);
  assert.equal(field(event.payload, "messageId"), turn.receipt.messageId);
  assert.equal(field(event.payload, "role"), "user");
  assert.equal(field(event.payload, "content"), turn.content);
}

type TaskCursor = { turn: Turn; version: number; terminal?: number };
const taskStateEvent = new Map([
  ["queued", "task.queued"],
  ["running", "task.running"],
  ["waiting", "task.waiting"],
  ["completed", "task.completed"],
  ["failed", "task.interrupted"],
]);

function observeTask(cursor: TaskCursor, event: DurableEvent) {
  const { receipt, task } = cursor.turn;
  assert.ok(cursor.terminal === undefined && receipt.eventSeq < event.eventSeq);
  assert.equal(field(event.payload, "taskId"), task.taskId);
  assert.equal(field(event.payload, "conversationId"), task.conversationId);
  assert.equal(sequence(field(event.payload, "version")), cursor.version + 1);
  const state = field(field(event.payload, "status"), "state");
  assert.ok(typeof state === "string" && taskStateEvent.get(state) === event.type);
  if (cursor.version === 0) {
    assert.equal(state, "queued");
    assert.equal(event.eventSeq, receipt.eventSeq + 1);
  }
  cursor.version++;
  if (state === "completed" || state === "failed") {
    assert.deepEqual(event.payload, task);
    cursor.terminal = event.eventSeq;
  }
}

function checkExecution(actual: ExecutionIdentity, original: ExecutionIdentity) {
  assert.equal(immutableIdentity(actual), immutableIdentity(original));
  assert.ok(actual.lease.leaseVersion >= original.lease.leaseVersion);
  assert.ok(
    actual.lease.expiresAt >= original.lease.expiresAt && actual.lease.expiresAt <= actual.deadline,
  );
  if (actual.lease.leaseVersion === original.lease.leaseVersion)
    assert.equal(actual.lease.expiresAt, original.lease.expiresAt);
}

function committedComputerJob(job: Job, agentId: string, conversationId: string, dispatch: Turn) {
  assert.equal(job.agentId, agentId);
  assert.equal(job.conversationId, conversationId);
  assert.equal(job.taskId, dispatch.receipt.taskId);
  assert.ok(job.state === "completed" && job.evidence.kind === "committed");
  const { execution, preparedResult } = job;
  const { receipt } = job.evidence;
  assert.ok(execution?.target.kind === "executor" && execution.lease.ownerKind === "job");
  assert.ok(preparedResult?.state === "succeeded" && preparedResult.uploadId);
  assert.equal(receipt.providerKind, "computer");
  assert.equal(receipt.jobId, job.jobId);
  assert.equal(receipt.workspaceId, job.workspaceId);
  assert.equal(receipt.baseRevision, job.baseRevision);
  assert.equal(execution.jobId, job.jobId);
  assert.equal(execution.operationDigest, job.operationDigest);
  assert.equal(execution.baseRevision, job.baseRevision);
  assert.equal(execution.lease.jobId, job.jobId);
  assert.equal(execution.lease.workspaceId, job.workspaceId);
  assert.equal(execution.lease.baseRevision, job.baseRevision);
  assert.equal(execution.lease.executorId, execution.target.executorId);
  assert.equal(execution.lease.executorGeneration, execution.target.generation);
  assert.equal(execution.lease.operationId, receipt.operationId);
  assert.equal(preparedResult.commitId, receipt.commitId);
  assert.equal(preparedResult.manifestHash, receipt.manifestHash);
  checkExecution(preparedResult.identity, execution);
  return { job, execution, preparedResult, receipt };
}

type CompletedJob = ReturnType<typeof committedComputerJob>;

function observeJob(
  terminal: CompletedJob,
  turn: Turn,
  dispatchArguments: Record<string, unknown>,
) {
  const { job, execution, preparedResult, receipt } = terminal;
  let approval: { id: string; operation: unknown } | undefined;
  let humanWait = false;
  let approved = false;
  let workspaceFact = false;
  let committedSeq: number | undefined;
  let previousState: string | undefined;
  let jobVersion = 0;
  let nextStage = 0;
  let leased = false;
  let resultPrepared = false;
  const expectedState = () => requiredJobStates[nextStage];

  function recordApproval(event: DurableEvent) {
    assert.ok(!approved);
    assert.equal(field(event.payload, "jobId"), job.jobId);
    assert.equal(field(event.payload, "conversationId"), job.conversationId);
    assert.equal(field(event.payload, "agentId"), job.agentId);
    const id = field(event.payload, "approvalId");
    assert.ok(typeof id === "string" && id.length > 0);
    const operation = field(event.payload, "operation");
    if (event.type === "approval.requested") {
      assert.equal(expectedState(), "awaiting_approval");
      assert.equal(approval, undefined);
      assert.equal(field(event.payload, "version"), 1);
      assert.equal(field(event.payload, "state"), "pending");
      assert.equal(field(operation, "operationId"), receipt.operationId);
      assert.equal(field(operation, "operationDigest"), job.operationDigest);
      assert.equal(field(operation, "workspaceId"), job.workspaceId);
      assert.equal(field(operation, "baseRevision"), job.baseRevision);
      assert.deepEqual(field(operation, "target"), execution.target);
      assert.equal(dispatchArguments.tool, "shell");
      for (const key of ["tool", "arguments", "capabilities", "workspaceId", "baseRevision"])
        assert.deepEqual(field(operation, key), dispatchArguments[key]);
      if (Object.hasOwn(dispatchArguments, "target"))
        assert.deepEqual(dispatchArguments.target, execution.target);
      approval = { id, operation };
    } else {
      assert.equal(expectedState(), "authorized");
      assert.deepEqual({ id, operation }, approval);
      assert.equal(field(event.payload, "version"), 2);
      assert.equal(field(event.payload, "state"), "approved");
      const digest = createHash("sha256").update(canonicalJson(event.payload)).digest("hex");
      assert.deepEqual(turn.transcript.approvalDigests, [digest]);
      approved = true;
    }
  }

  function recordVersion(event: DurableEvent) {
    assert.equal(field(event.payload, "jobId"), job.jobId);
    assert.equal(field(event.payload, "taskId"), job.taskId);
    assert.equal(field(event.payload, "conversationId"), job.conversationId);
    assert.equal(field(event.payload, "agentId"), job.agentId);
    assert.equal(field(event.payload, "workspaceId"), job.workspaceId);
    assert.equal(field(event.payload, "baseRevision"), job.baseRevision);
    assert.equal(field(event.payload, "operationDigest"), job.operationDigest);
    assert.equal(sequence(field(event.payload, "version")), ++jobVersion);
    const state = field(event.payload, "state");
    assert.ok(typeof state === "string" && state !== previousState);
    const stage = expectedState();
    if (state === stage) {
      assert.ok(stage !== undefined);
      nextStage++;
    } else {
      assert.ok(
        (stage === "leased" &&
          previousState === "authorized" &&
          state === "waiting_for_executor") ||
          (stage === "result_pending_commit" &&
            ((previousState === "dispatch_attempted" && state === "waiting_for_local_policy") ||
              (previousState === "waiting_for_local_policy" && state === "dispatch_attempted") ||
              ((previousState === "dispatch_attempted" ||
                previousState === "waiting_for_local_policy") &&
                state === "running"))),
      );
    }
    if (state === "awaiting_approval") assert.ok(approval && humanWait);
    if (state !== "created" && state !== "awaiting_approval") assert.ok(approved);
    previousState = state;
    leased ||= state === "leased";
    resultPrepared ||= state === "result_pending_commit";
    assert.deepEqual(field(event.payload, "execution"), leased ? execution : undefined);
    assert.deepEqual(
      field(event.payload, "preparedResult"),
      resultPrepared ? preparedResult : undefined,
    );
    if (state === "completed") {
      assert.deepEqual(event.payload, job);
      committedSeq = event.eventSeq;
    }
  }

  return {
    recordHumanWait(event: DurableEvent) {
      assert.ok(approval && !humanWait && expectedState() === "awaiting_approval");
      assert.equal(event.jobId, job.jobId);
      assert.equal(event.taskId, job.taskId);
      humanWait = true;
    },
    recordCommit(event: DurableEvent, owner: unknown) {
      assert.ok(resultPrepared && !workspaceFact && owner === job.jobId);
      if (event.taskId !== undefined) assert.equal(event.taskId, job.taskId);
      if (event.jobId !== undefined) assert.equal(event.jobId, owner);
      assert.deepEqual(event.payload, receipt);
      workspaceFact = true;
    },
    record(event: DurableEvent) {
      assert.ok(turn.receipt.eventSeq < event.eventSeq);
      assert.equal(event.jobId, job.jobId);
      assert.equal(event.taskId, job.taskId);
      if (event.type === "approval.requested" || event.type === "approval.resolved")
        recordApproval(event);
      else {
        assert.equal(event.type, "job.state.changed");
        recordVersion(event);
      }
    },
    committedBefore(taskTerminal: number) {
      assert.ok(committedSeq !== undefined && committedSeq < taskTerminal);
      return { jobId: job.jobId, eventSeq: committedSeq, terminalVersion: job.version };
    },
  };
}

function checkDurableEvent(
  event: DurableEvent,
  conversationId: string,
  deploymentId: string,
  eventIds: Set<string>,
  expectedSeq: number,
) {
  assert.ok(event.durability === "durable" && eventTypes.has(event.type));
  assert.equal(event.conversationId, conversationId);
  assert.equal(event.deploymentId, deploymentId);
  assert.ok(event.eventId && !eventIds.has(event.eventId));
  eventIds.add(event.eventId);
  assert.equal(sequence(event.eventSeq), expectedSeq);
}

/** Match the first export to the completed inspect turn before any intervention. */
export function checkSelectionInspectPrefix({
  agentId,
  conversationId,
  deploymentId,
  workspaceId,
  fresh,
  subscription,
  events,
  inspect,
  exportCursor,
  cursor,
}: Pick<
  SelectionCaseClosureWindow,
  "agentId" | "conversationId" | "fresh" | "subscription" | "events" | "inspect"
> & { deploymentId: string; workspaceId: string; exportCursor: number; cursor: number }) {
  const start = checkInitialProjection(fresh, agentId, conversationId);
  assert.equal(start, checkInitialProjection(subscription, agentId, conversationId));
  assert.ok(events.length > 0 && events.length <= maxEvents);
  assert.equal(sequence(cursor), start + events.length);
  assert.ok(start < sequence(inspect.receipt.eventSeq));
  assert.equal(inspect.task.taskId, inspect.receipt.taskId);
  assert.equal(inspect.task.conversationId, conversationId);
  assert.equal(inspect.task.status.state, "completed");
  checkExport(inspect, agentId, conversationId, [inspect]);
  checkSelectionContextArguments(checkContextCut(inspect.transcript).arguments, workspaceId);
  assert.ok(inspect.transcript.through <= sequence(exportCursor) && exportCursor <= cursor);

  const inspection: TaskCursor = { turn: inspect, version: 0 };
  const eventIds = new Set<string>();
  let admitted = false;
  for (const [offset, event] of events.entries()) {
    checkDurableEvent(event, conversationId, deploymentId, eventIds, start + offset + 1);
    if (event.eventSeq === inspect.receipt.eventSeq) {
      checkUserAdmission(event, inspect);
      admitted = true;
    } else if (event.type === "message.committed") {
      assert.notEqual(field(event.payload, "role"), "user");
    }
    if (event.taskId !== undefined) assert.equal(event.taskId, inspect.task.taskId);
    if (event.type.startsWith("task.")) {
      assert.equal(event.taskId, inspect.task.taskId);
      observeTask(inspection, event);
      if (event.type === "task.waiting")
        assert.notEqual(field(field(event.payload, "status"), "reason"), "human-approval");
    }
    assert.equal(event.jobId, undefined);
    assert.ok(!/^(approval\.|job\.|tool\.execution\.)/.test(event.type));
    assert.notEqual(event.type, "workspace.revision.committed");
  }
  assert.ok(admitted && inspection.terminal !== undefined);
  assert.ok(inspection.terminal <= inspect.transcript.through);
}

/** Intersect supplied SDK observations, without establishing their provenance. */
export function readSelectionCaseClosureWindow(input: SelectionCaseClosureWindow) {
  const { agentId, conversationId, name, events, inspect, dispatch, job } = input;
  const positive = positives.has(name);
  assert.equal(positive, job !== undefined);
  const start = checkInitialProjection(input.fresh, agentId, conversationId);
  assert.equal(start, checkInitialProjection(input.subscription, agentId, conversationId));
  assert.ok(events.length > 0 && events.length <= maxEvents);
  assert.notEqual(inspect.receipt.taskId, dispatch.receipt.taskId);
  assert.notEqual(inspect.receipt.messageId, dispatch.receipt.messageId);
  assert.notEqual(inspect.receipt.operationId, dispatch.receipt.operationId);
  assert.ok(start < sequence(inspect.receipt.eventSeq));
  assert.ok(sequence(inspect.transcript.through) < sequence(dispatch.receipt.eventSeq));
  assert.equal(inspect.task.status.state, "completed");
  assert.ok(
    dispatch.task.status.state === "completed" ||
      (!positive && dispatch.task.status.state === "failed"),
  );
  for (const { receipt, task } of [inspect, dispatch]) {
    assert.equal(task.taskId, receipt.taskId);
    assert.equal(task.conversationId, conversationId);
  }
  const completedJob = job && committedComputerJob(job, agentId, conversationId, dispatch);
  checkExport(inspect, agentId, conversationId, [inspect]);
  checkExport(dispatch, agentId, conversationId, [inspect, dispatch], job);
  const args = checkPiCuts(inspect.transcript, dispatch.transcript, positive);
  const jobWindow = completedJob && observeJob(completedJob, dispatch, args);

  const deploymentId = events[0]?.deploymentId;
  assert.ok(deploymentId);
  const inspection: TaskCursor = { turn: inspect, version: 0 };
  const dispatched: TaskCursor = { turn: dispatch, version: 0 };
  const eventIds = new Set<string>();
  let cursor = start;
  for (const event of events) {
    checkDurableEvent(event, conversationId, deploymentId, eventIds, ++cursor);
    if (event.eventSeq === inspect.receipt.eventSeq) checkUserAdmission(event, inspect);
    if (event.eventSeq === dispatch.receipt.eventSeq) checkUserAdmission(event, dispatch);
    if (event.type === "message.committed" && field(event.payload, "role") === "user")
      assert.ok(
        event.eventSeq === inspect.receipt.eventSeq || event.eventSeq === dispatch.receipt.eventSeq,
      );
    const task =
      event.taskId === inspect.task.taskId
        ? inspection
        : event.taskId === dispatch.task.taskId
          ? dispatched
          : undefined;
    if (event.taskId !== undefined) assert.ok(task);
    if (event.type.startsWith("task.")) {
      assert.ok(task);
      observeTask(task, event);
      if (
        event.type === "task.waiting" &&
        field(field(event.payload, "status"), "reason") === "human-approval"
      ) {
        assert.ok(jobWindow);
        jobWindow.recordHumanWait(event);
      }
    }
    if (event.type === "workspace.revision.committed") {
      const owner = field(event.payload, "jobId");
      if (owner === undefined) assert.equal(event.jobId, undefined);
      else {
        assert.ok(jobWindow);
        jobWindow.recordCommit(event, owner);
      }
    } else if (event.type.startsWith("approval.") || event.type.startsWith("job.")) {
      assert.ok(jobWindow);
      jobWindow.record(event);
    } else {
      assert.ok(!event.type.startsWith("tool.execution."));
      if (event.jobId !== undefined)
        assert.ok(
          job &&
            event.jobId === job.jobId &&
            task === dispatched &&
            dispatch.receipt.eventSeq < event.eventSeq,
        );
    }
  }
  assert.ok(inspection.terminal !== undefined && inspection.terminal <= inspect.transcript.through);
  assert.ok(
    dispatched.terminal !== undefined && dispatched.terminal <= dispatch.transcript.through,
  );
  assert.ok(dispatch.transcript.through <= cursor);

  return {
    deploymentId,
    initialAfter: start,
    inspectThrough: inspect.transcript.through,
    dispatchThrough: dispatch.transcript.through,
    observedThrough: cursor,
    inspectTerminal: inspection.terminal,
    dispatchTerminal: dispatched.terminal,
    ...(jobWindow ? { committed: jobWindow.committedBefore(dispatched.terminal) } : {}),
  };
}
