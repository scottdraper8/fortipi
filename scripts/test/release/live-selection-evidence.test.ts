// Actual filesystem journals, AES custody and SDK public operations. Only
// credential/server/Actions/provider records are controlled, never LIVE proof.
import assert from "node:assert/strict";
import { once } from "node:events";
import { mkdir, mkdtemp, readFile, rm } from "node:fs/promises";
import { createServer } from "node:http";
import { resolve } from "node:path";
import { test } from "node:test";
import { protocol } from "../../../packages/fortipi-client/test/fixtures/wire.ts";
import type {
  Configuration,
  CredentialMint,
  DurableEvent,
  MessageSubmit,
  WorkspaceOperationLease,
} from "../../../packages/fortipi-contract/dist/index.js";
import { manifestDigest } from "../../../packages/fortipi-contract/dist/index.js";
import {
  type SelectionCall,
  type SelectionTranscript,
  selectionAttempt,
} from "../../../tests/clients/live-selection-tools.ts";
import { CoordinatorHttpFailure, RoleContext } from "../../../tests/clients/roles.ts";
import type { Installed } from "../../../tests/distribution/install.ts";
import type { TargetDescriptor } from "../../deploy-smoke.ts";
import {
  assertFreshSelectionWorkspace,
  assertSelectionCleanupIntent,
  assertSelectionOwnership,
  awaitPhaseConfiguration,
  cleanupOperationWithRetry,
  cleanupSelectionResources,
  createConversationWithRetry,
  createSelectionOwnership,
  rebindRestoredRecoveryDraft,
  recoverSelectionCredentialCleanup,
  SelectionJournal,
  type SelectionOwnership,
  type SelectionStage,
  selectionApprovalBoundary,
  selectionCaseCommand,
  selectionCasePrompts,
  selectionDispatchContract,
  selectionObservedJobId,
  selectionSetupFailure,
  selectionTarget,
  sendSelectionDispatch,
  sendSelectionTurn,
  settleOwnedStage,
  withPersistedSelectionCleanupIntent,
} from "../../live-selection-evidence.ts";
import {
  canonicalJson,
  type DeploymentIdentity,
  object,
  readJson,
  saveJson,
  sha256,
} from "../../verify-release-gates.ts";
import { candidate } from "./fixtures.ts";

const admin = "synthetic-selection-admin-value-1010";

test("terminal recovery republish rebinds only current producer lineage", () => {
  const priorProducer = {
    workflowPath: ".github/workflows/deploy.yml",
    workflowSha256: "1".repeat(64),
    workflowId: 1,
    runId: 77,
    runAttempt: 2,
  };
  const currentProducer = {
    ...priorProducer,
    workflowSha256: "2".repeat(64),
    runAttempt: 3,
  };
  const stableIntent = {
    schemaVersion: 2,
    kind: "post-cutover-deploy-recovery-intent",
    recoveryId: "recovery-identity",
    sourceCommit: "a".repeat(40),
    candidateSha256: "b".repeat(64),
    scope: "fortipi",
  };
  const priorIntent = {
    ...stableIntent,
    runAttempt: 2,
    producer: priorProducer,
    producerJobId: 101,
    recordedAt: "2026-12-23T00:00:00.000Z",
  };
  const currentIntent = {
    ...stableIntent,
    runAttempt: 3,
    producer: currentProducer,
    producerJobId: 202,
    recordedAt: "2026-12-23T01:00:00.000Z",
  };
  const restored = {
    schemaVersion: 2,
    kind: "post-cutover-deploy-recovery-draft",
    producer: priorProducer,
    producerJobId: 101,
    intent: priorIntent,
    checkpoints: [
      {
        state: "phase-f-observed",
        artifact: { runId: 77, runAttempt: 2, artifactId: 1 },
      },
    ],
    stateArtifact: { runId: 77, runAttempt: 2, artifactId: 2 },
  };
  const rebound = rebindRestoredRecoveryDraft({
    restored: restored as never,
    intent: currentIntent as never,
    producer: currentProducer,
    producerJobId: 202,
  });
  assert.deepEqual(rebound.producer, currentProducer);
  assert.equal(rebound.producerJobId, 202);
  assert.equal(rebound.intent, currentIntent);
  assert.deepEqual(rebound.checkpoints, [{ state: "phase-f-observed" }]);
  assert.equal(rebound.stateArtifact, undefined);
  assert.throws(() =>
    rebindRestoredRecoveryDraft({
      restored: restored as never,
      intent: { ...currentIntent, candidateSha256: "c".repeat(64) } as never,
      producer: currentProducer,
      producerJobId: 202,
    }),
  );
});

async function privateControlDirectory(prefix: string) {
  const root = resolve(import.meta.dirname, "../../../.agent-docs/tmp");
  await mkdir(root, { recursive: true, mode: 0o700 });
  return mkdtemp(resolve(root, prefix));
}
async function ownership(
  candidateHash?: string,
  executorIds: [string, string] | null = ["selection-a", "selection-b"],
): Promise<SelectionOwnership> {
  const c = candidate(),
    operator = JSON.parse(
      await readFile(
        new URL(
          "../../../packages/fortipi-cli/templates/operator-config.example.json",
          import.meta.url,
        ),
        "utf8",
      ),
    );
  operator.runtime.routing = { kind: "prefer-local", targetIds: [] };
  const target: TargetDescriptor = {
    schemaVersion: 1,
    backend: "free",
    accountBindingSha256: sha256("account"),
    operator,
  };
  const state: Parameters<typeof createSelectionOwnership>[0] = {
    loaded: { candidate: c, hash: candidateHash ?? sha256(`${canonicalJson(c)}\n`) },
    target,
    job: {
      producer: {
        workflowPath: ".github/workflows/deploy.yml",
        workflowSha256: sha256("workflow"),
        workflowId: 1,
        runId: 2,
        runAttempt: 1,
      },
      job: {
        id: 3,
        name: "initial-installed-deployment",
        runnerId: 4,
        runnerName: "controlled",
        labels: ["ubuntu-24.04"],
        startedAt: new Date().toISOString(),
        completedAt: null,
      },
      checkedAt: new Date().toISOString(),
    },
  };
  return executorIds
    ? createSelectionOwnership(state, executorIds)
    : createSelectionOwnership(state);
}
function phase(owned: SelectionOwnership, name: "a" | "b" | "f"): DeploymentIdentity {
  return {
    schemaVersion: 1,
    sourceCommit: owned.sourceCommit,
    candidateSha256: owned.candidateSha256,
    accountBindingSha256: owned.body.reviewedTarget.accountBindingSha256,
    slot: "production",
    workerName: "fortipi",
    origin: "https://fortipi.example.workers.dev",
    workerVersionId: `${name.repeat(8)}-${name.repeat(4)}-4${name.repeat(3)}-8${name.repeat(3)}-${name.repeat(12)}`,
    deploymentId: `${name.repeat(8)}-${name.repeat(4)}-4${name.repeat(3)}-9${name.repeat(3)}-${name.repeat(12)}`,
    versions: [
      {
        versionId: `${name.repeat(8)}-${name.repeat(4)}-4${name.repeat(3)}-8${name.repeat(3)}-${name.repeat(12)}`,
        percentage: 100,
      },
    ],
    configSha256: sha256(name),
    runtimeConfigSha256: sha256(name),
    assetManifestSha256: sha256("assets"),
    publicConfigurationVersion: 1,
    capabilities: { plan: "free", loaders: false, containers: false },
    backend: "free",
    imageDigest: null,
    checkedAt: new Date().toISOString(),
  };
}
function declaredA(owned: SelectionOwnership) {
  const deployment = phase(owned, "a");
  owned.body.phases.push({
    phase: "a",
    target: selectionTarget(owned.body.reviewedTarget, owned.body.executorIds),
    intentAt: new Date().toISOString(),
    deployment,
  });
  owned.body.issuanceDeployment = deployment;
  owned.body.workspaceId = "workspace";
}
function authorizeCleanup(owned: SelectionOwnership) {
  owned.body.cleanupIntentAt = new Date().toISOString();
  assertSelectionOwnership(owned);
  return owned;
}
test("selection workspace retention starts only from an authenticated empty binding", async () => {
  const manifest = { version: 1 as const, entries: [] };
  const binding = {
    workspaceId: "workspace",
    bindingVersion: 1,
    config: { kind: "computer" as const },
    revision: "r1",
    manifestHash: await manifestDigest(manifest),
    availability: "available" as const,
  };
  await assertFreshSelectionWorkspace(binding, manifest);
  await assert.rejects(
    assertFreshSelectionWorkspace(binding, {
      version: 1,
      entries: [
        {
          type: "file",
          path: "notes.txt",
          mode: 420,
          size: 1,
          sha256: "a".repeat(64),
        },
      ],
    }),
  );
});

test("selection entrypoint initializes routing action constants before execution", async () => {
  const source = await readFile(
      new URL("../../live-selection-evidence.ts", import.meta.url),
      "utf8",
    ),
    actions = source.indexOf("const clientActions = ["),
    entrypoint = source.indexOf("if (import.meta.main) {");
  assert.ok(actions >= 0 && entrypoint > actions);
  assert.equal([...source.matchAll(/if \(import\.meta\.main\) \{/g)].length, 1);
});

test("selection prompts split discovery from one exact dispatch", () => {
  const target = { kind: "executor", executorId: "executor-a", generation: 1 } as const;
  assert.throws(() =>
    selectionDispatchContract("preferred-a", "historical").prompt({
      tool: "shell",
      workspaceId: "workspace",
      baseRevision: "revision",
      arguments: { command: selectionCaseCommand("preferred-a") },
    }),
  );
  for (const name of [
    "preferred-a",
    "preferred-b",
    "override-a",
    "stale-revision",
    "expired-grant",
    "stale-executor",
  ] as const) {
    const inspect = selectionCasePrompts(name).inspect,
      refusal = name.startsWith("stale-") || name === "expired-grant",
      explicit = name === "override-a" || refusal,
      dispatch = {
        tool: "shell",
        capabilities: ["shell"],
        workspaceId: "workspace",
        baseRevision: "revision",
        ...(explicit ? { target } : {}),
        arguments: { command: selectionCaseCommand(name) },
      },
      prompt = selectionDispatchContract(name, "historical").prompt(dispatch);
    assert.match(inspect, /fortipi_context exactly once/);
    assert.match(inspect, /Do not call fortipi_dispatch/);
    assert.match(prompt, /Do not call fortipi_context again/);
    assert.match(prompt, /fortipi_dispatch exactly once/);
    assert.ok(prompt.includes(canonicalJson(dispatch)));
    if (refusal) assert.match(prompt, /expected refusal.*without retrying/);
    else assert.match(prompt, /Wait for the human decision and task completion/);
    assert.ok(inspect.indexOf("fortipi_context") >= 0);
    assert.ok(prompt.indexOf("fortipi_dispatch") >= 0);
  }
});

test("dispatch admission and proof use the same strict routing mode", async (t) => {
  const a = { kind: "executor", executorId: "selection-a", generation: 1 } as const,
    b = { ...a, executorId: "selection-b" },
    targets = [a, b],
    workspace = { workspaceId: "workspace", baseRevision: "revision" };
  for (const [context, name, ranked, selected, target] of [
    ["historical", "preferred-a", ["selection-a", "selection-b"], a, undefined],
    ["staged", "preferred-a", ["selection-b", "selection-a"], a, a],
    ["recovery", "preferred-a", ["selection-b", "selection-a"], a, a],
    ["staged", "preferred-b", ["selection-b", "selection-a"], b, undefined],
    ["recovery", "preferred-b", ["selection-b", "selection-a"], b, undefined],
  ] as const) {
    await t.test(`${context} ${name}`, async () => {
      const owned = await ownership();
      declaredA(owned);
      owned.body.agentId = "agent";
      owned.body.conversations[name] = "conversation";
      const roles = new RoleContext("https://fortipi.example.workers.dev", admin);
      roles.call = (async ({
        operationId,
        body,
      }: {
        operationId: string;
        body: CredentialMint;
      }) => {
        assert.equal(operationId, "mintCredential");
        return {
          state: "issued",
          role: "client",
          expiresAt: body.expiresAt,
          token: "synthetic-routing-role",
          credential: { credentialId: body.requestId, generation: 1, grantVersion: 1 },
        };
      }) as RoleContext["call"];
      const persisted: SelectionOwnership[] = [];
      const journal = new SelectionJournal(owned, roles, admin, async (saved) => {
        persisted.push(saved);
      });
      const role = await journal.mint(`${name}-client`, writerMint(owned));
      const requests: { conversationId: string; body: MessageSubmit }[] = [];
      const client = {
        conversations: {
          send: async (conversationId: string, body: MessageSubmit) => {
            requests.push({ conversationId, body });
            assert.equal(persisted.at(-1)?.body.admissions[0]?.state, "unknown");
            assert.deepEqual(persisted.at(-1)?.body.admissions[0]?.input, body);
            return {
              operationId: "admission",
              messageId: "message",
              taskId: "task",
              revision: "revision",
              eventSeq: 1,
            };
          },
        },
      };
      const input = {
        name,
        context,
        expected: { ...workspace, ranked: [...ranked], selected, targets },
        clientCredential: role.credential,
        progress() {},
      };
      const { expected } = await sendSelectionDispatch(journal, client, input);
      assert.deepEqual(expected, { ...input.expected, mode: target ? "explicit" : "omitted" });
      assert.equal(requests[0]?.conversationId, "conversation");
      const encoded = requests[0]?.body.content.match(/these exact arguments: (\{.*\})\. /)?.[1];
      assert.ok(encoded);
      const dispatch = JSON.parse(encoded);
      const withoutTarget = {
        ...workspace,
        tool: "shell",
        capabilities: ["shell"],
        arguments: { command: `printf '%s\\n' '${name}-verified' >> notes.txt && cat notes.txt` },
      };
      assert.deepEqual(dispatch, { ...withoutTarget, ...(target ? { target } : {}) });
      const wrongPresence = target ? withoutTarget : { ...withoutTarget, target: selected };
      assert.throws(() => selectionDispatchContract(name, context).prompt(wrongPresence), {
        code: "ERR_ASSERTION",
      });

      const observedContext = {
        routing: { kind: "prefer-local", targetIds: [...ranked] },
        argumentContracts: { "native-shell": "An object containing command: string" },
        targets: targets.map((target) => ({
          target,
          platform: "linux",
          argumentFormat: "native-shell",
          capabilities: ["shell"],
        })),
        workspaces: [
          { ...workspace, bindingVersion: 1, configured: true, provider: "computer", targets },
        ],
      };
      const callResult = (content: string) => ({
        result: {
          isError: false,
          content: [{ type: "text" as const, text: content }],
          diagnostics: [],
        },
        resultSha256: sha256(content),
        resultTimestamp: 1,
        byTaskId: 1,
        resultTaskId: 1,
      });
      const inspect: SelectionCall = {
        ...callResult(JSON.stringify(observedContext)),
        name: "fortipi_context",
        callId: "inspect",
        entryId: 1,
        resultEntryId: 2,
        arguments: { tool: "shell", capabilities: ["shell"] },
      };
      const attempt: SelectionCall = {
        ...callResult("completed"),
        name: "fortipi_dispatch",
        callId: "dispatch",
        entryId: 3,
        resultEntryId: 4,
        arguments: dispatch,
      };
      const transcript: SelectionTranscript = {
        agentId: "agent",
        conversationId: "conversation",
        through: 1,
        piEntryThrough: 4,
        messages: [],
        calls: [inspect, attempt],
        jobs: [{}],
        tasks: [],
      };
      assert.deepEqual(selectionAttempt(transcript, expected).arguments, dispatch);
      assert.throws(() =>
        selectionAttempt(transcript, { ...expected, ranked: [...ranked].reverse() }),
      );
      attempt.arguments = wrongPresence;
      assert.throws(() => selectionAttempt(transcript, expected));

      await assert.rejects(sendSelectionDispatch(journal, client, input), /cannot be replaced/);
      assert.equal(requests.length, 1);
      assert.deepEqual(
        persisted.at(-1)?.body.admissions.map(({ turn, state }) => ({ turn, state })),
        [{ turn: "dispatch", state: "known" }],
      );
    });
  }
});

test("approval observation fails promptly on real terminal task events", () => {
  const base = (eventSeq: number) => ({
      protocolVersion: "1.0" as const,
      schemaVersion: "1.0.0" as const,
      deploymentId: "deployment",
      conversationId: "conversation",
      eventId: `event-${eventSeq}`,
      timestamp: eventSeq,
      taskId: "task",
      durability: "durable" as const,
      eventSeq,
    }),
    taskEvent = (
      eventSeq: number,
      type: "task.completed" | "task.interrupted",
      state: "completed" | "failed" | "interrupted" | "cancelled" | "running",
      jobId?: string,
    ): DurableEvent => ({
      ...base(eventSeq),
      type,
      ...(jobId ? { jobId } : {}),
      payload: {
        taskId: "task",
        conversationId: "conversation",
        version: 1,
        status: { state },
      },
    }),
    approvalEvent = (eventSeq: number): DurableEvent =>
      ({
        ...base(eventSeq),
        type: "approval.requested",
        jobId: "job",
        payload: { approvalId: "approval" },
      }) as DurableEvent;
  assert.deepEqual(
    selectionApprovalBoundary(
      [taskEvent(4, "task.completed", "completed"), approvalEvent(3)],
      "task",
    ),
    { kind: "approval", event: approvalEvent(3) },
  );
  assert.deepEqual(
    selectionApprovalBoundary(
      [approvalEvent(4), taskEvent(3, "task.completed", "completed")],
      "task",
    ),
    {
      kind: "terminal",
      event: taskEvent(3, "task.completed", "completed"),
      state: "completed",
    },
  );
  const interrupted = taskEvent(2, "task.interrupted", "failed", "job");
  assert.deepEqual(selectionApprovalBoundary([interrupted], "task"), {
    kind: "terminal",
    event: interrupted,
    state: "failed",
  });
  assert.equal(selectionObservedJobId([interrupted], "task", interrupted.eventSeq), "job");
  assert.throws(() =>
    selectionObservedJobId(
      [interrupted, { ...interrupted, eventSeq: 3, eventId: "event-3", jobId: "other-job" }],
      "task",
      3,
    ),
  );
  assert.equal(
    selectionApprovalBoundary([taskEvent(2, "task.completed", "running")], "task"),
    undefined,
  );
});

test("release-owned durable resources are stable only for one exact candidate", async () => {
  const candidateHash = sha256("candidate-a"),
    first = await ownership(candidateHash, null),
    second = await ownership(candidateHash, null),
    different = await ownership(sha256("candidate-b"), null),
    uuid = /^[a-f0-9]{8}-[a-f0-9]{4}-8[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;
  assert.equal(first.body.agentRequestId, "ec36514c-d539-41a2-aeeb-3e2c12ea9c6d");
  assert.match(first.body.workspaceRequestId, uuid);
  assert.notEqual(first.body.agentRequestId, first.body.workspaceRequestId);
  assert.equal(first.body.agentRequestId, second.body.agentRequestId);
  assert.equal(first.body.workspaceRequestId, second.body.workspaceRequestId);
  assert.equal(first.body.agentRequestId, different.body.agentRequestId);
  assert.notEqual(first.body.workspaceRequestId, different.body.workspaceRequestId);
  assert.notDeepEqual(first.body.conversationRequestIds, second.body.conversationRequestIds);
  assert.notDeepEqual(first.body.executorIds, second.body.executorIds);
  assert.notDeepEqual(first.body.executorRevocations, second.body.executorRevocations);
  assert.notEqual(first.body.roles[0]?.mintRequestId, second.body.roles[0]?.mintRequestId);
  assert.notEqual(first.body.roles[0]?.revokeRequestId, second.body.roles[0]?.revokeRequestId);
});

test("selection setup failures retain only bounded nonsecret diagnostics", async () => {
  const owned = await ownership();
  owned.body.setupStage = "create-agent";
  owned.body.setupCase = null;
  owned.body.setupStep = "enter-stage";
  owned.body.setupFailure = selectionSetupFailure(
    owned.body.setupStage,
    new CoordinatorHttpFailure("createAgent", 507, {
      code: "quota_exceeded",
      retryable: false,
      retryAfterMs: 900000,
    }),
    owned.body.setupCase,
    owned.body.setupStep,
  );
  assertSelectionOwnership(owned);
  assert.deepEqual(owned.body.setupFailure, {
    stage: "create-agent",
    case: null,
    step: "enter-stage",
    category: "coordinator",
    operationId: "createAgent",
    status: 507,
    code: "quota_exceeded",
    retryable: false,
    retryAfterMs: null,
    journalStep: null,
    journalCode: null,
  });
  owned.body.setupStage = "create-conversations";
  owned.body.setupFailure = selectionSetupFailure(
    owned.body.setupStage,
    new CoordinatorHttpFailure("createConversation", 409, {
      code: "workspace.conflict",
      retryable: false,
      retryAfterMs: null,
    }),
    owned.body.setupCase,
    owned.body.setupStep,
  );
  assertSelectionOwnership(owned);
  owned.body.setupStage = "exercise-routing";
  owned.body.setupCase = "preferred-a";
  owned.body.setupStep = "mint-client-role";
  owned.body.setupFailure = selectionSetupFailure(
    owned.body.setupStage,
    new Error("sensitive local detail"),
    owned.body.setupCase,
    owned.body.setupStep,
  );
  assertSelectionOwnership(owned);
  assert.deepEqual(owned.body.setupFailure, {
    stage: "exercise-routing",
    case: "preferred-a",
    step: "mint-client-role",
    category: "local",
    operationId: null,
    status: null,
    code: null,
    retryable: null,
    retryAfterMs: null,
    journalStep: null,
    journalCode: null,
  });
  owned.body.setupStep = "verify-task";
  owned.body.setupFailure.step = owned.body.setupStep;
  assert.throws(() => assertSelectionOwnership(owned));
  owned.body.setupStep = "mint-client-role";
  owned.body.setupFailure.step = owned.body.setupStep;
  owned.body.setupStep = "expiry-intervention";
  owned.body.setupFailure.step = owned.body.setupStep;
  assert.throws(() => assertSelectionOwnership(owned));
  owned.body.setupStep = "mint-client-role";
  owned.body.setupFailure.step = owned.body.setupStep;
  const accessor = new CoordinatorHttpFailure("createAgent", 503, {
    code: "unavailable",
    retryable: true,
    retryAfterMs: 1000,
  });
  Object.defineProperty(accessor, "operationId", {
    get() {
      throw new Error("sensitive accessor detail");
    },
  });
  assert.equal(selectionSetupFailure("create-agent", accessor).category, "local");
  const revocable = Proxy.revocable(
    new CoordinatorHttpFailure("createAgent", 503, {
      code: "unavailable",
      retryable: true,
      retryAfterMs: 1000,
    }),
    {},
  );
  revocable.revoke();
  assert.equal(selectionSetupFailure("create-agent", revocable.proxy).category, "local");
  owned.body.setupObservation = {
    kind: "task-terminal-before-approval",
    taskState: "completed",
    committedToolMessages: 1,
    approvalRequested: false,
    jobObserved: false,
  };
  owned.body.setupStep = "await-approval";
  owned.body.setupFailure.step = owned.body.setupStep;
  assertSelectionOwnership(owned);
  owned.body.setupObservation.taskState = "interrupted";
  owned.body.setupObservation.jobObserved = true;
  assertSelectionOwnership(owned);
  owned.body.setupObservation.taskState = "completed";
  owned.body.setupObservation.jobObserved = false;
  owned.body.setupObservation.committedToolMessages = 17;
  assert.throws(() => assertSelectionOwnership(owned));
  owned.body.setupObservation.committedToolMessages = 1;
  owned.body.setupStep = "dispatch-turn";
  owned.body.setupFailure.step = owned.body.setupStep;
  assert.throws(() => assertSelectionOwnership(owned));
  delete owned.body.setupObservation;
  owned.body.setupStage = "complete";
  assert.throws(() => assertSelectionOwnership(owned));
  const completed = await ownership();
  completed.body.setupStage = "complete";
  completed.body.setupCase = null;
  completed.body.setupStep = null;
  assert.throws(() => assertSelectionOwnership(completed));
  const legacy = await ownership();
  legacy.body.setupStage = "exercise-routing";
  legacy.body.setupFailure = {
    stage: "exercise-routing",
    category: "local",
    operationId: null,
    status: null,
    code: null,
    retryable: null,
    retryAfterMs: null,
  } as NonNullable<SelectionOwnership["body"]["setupFailure"]>;
  assertSelectionOwnership(legacy);
});

test("cleanup effects require a durably persisted intent", async () => {
  const failed = await ownership();
  failed.body.setupStage = "exercise-routing";
  failed.body.setupCase = null;
  failed.body.setupStep = "enter-stage";
  failed.body.setupFailure = selectionSetupFailure(
    "exercise-routing",
    new Error("primary failure"),
    null,
    "enter-stage",
  );
  const beforeFailedIntent = structuredClone(failed),
    failedJournal = new SelectionJournal(
      failed,
      new RoleContext("https://fortipi.example.workers.dev", admin),
      admin,
      async () => {
        throw Object.assign(new Error("persistence unavailable"), { code: "ENOSPC" });
      },
    );
  let effectStarted = false,
    persistenceFailure: unknown;
  try {
    await withPersistedSelectionCleanupIntent(failedJournal, false, async () => {
      effectStarted = true;
    });
  } catch (error) {
    persistenceFailure = error;
  }
  assert.ok(persistenceFailure);
  assert.deepEqual(
    selectionSetupFailure("exercise-routing", persistenceFailure, null, "enter-stage"),
    {
      stage: "exercise-routing",
      case: null,
      step: "enter-stage",
      category: "local",
      operationId: null,
      status: null,
      code: null,
      retryable: null,
      retryAfterMs: null,
      journalStep: "persist",
      journalCode: "ENOSPC",
    },
  );
  assert.equal(effectStarted, false);
  assert.deepEqual(failed, beforeFailedIntent);
  assert.equal(failed.body.cleanupIntentAt, undefined);
  assert.equal(failed.body.setupStage, "exercise-routing");
  assert.deepEqual(
    failed.body.setupFailure,
    selectionSetupFailure("exercise-routing", new Error(), null, "enter-stage"),
  );
  assertSelectionOwnership(failed);
  assert.throws(() => assertSelectionCleanupIntent(failed));
  let cleanupCalls = 0;
  const blockedRoles = new RoleContext("https://fortipi.example.workers.dev", admin);
  blockedRoles.call = (async () => {
    cleanupCalls++;
    throw new Error("cleanup effect must not begin");
  }) as RoleContext["call"];
  await assert.rejects(
    cleanupSelectionResources({
      ownership: failed,
      roles: blockedRoles,
      settleStage: async () => {
        cleanupCalls++;
      },
    }),
  );
  assert.equal(cleanupCalls, 0);

  let reportedCloneFailure: unknown;
  const cloneOwnership = await ownership(),
    cloneJournal = new SelectionJournal(
      cloneOwnership,
      new RoleContext("https://fortipi.example.workers.dev", admin),
      admin,
      async () => {},
      async (error) => {
        reportedCloneFailure = error;
        throw new Error("diagnostic persistence unavailable");
      },
    );
  (cloneJournal.custody as unknown as Record<string, unknown>).uncloneable = () => {};
  let cloneFailure: unknown;
  try {
    await cloneJournal.save();
  } catch (error) {
    cloneFailure = error;
  }
  assert.ok(cloneFailure);
  const cloneDiagnostic = selectionSetupFailure("create-agent", cloneFailure);
  assert.equal(cloneFailure, reportedCloneFailure);
  assert.equal(cloneDiagnostic.journalStep, "clone");
  assert.equal(cloneDiagnostic.journalCode, "DataCloneError");

  let accessorReads = 0;
  const shadowed = new DOMException("sensitive detail", "DataCloneError");
  Object.defineProperty(shadowed, "name", {
    get() {
      accessorReads++;
      throw new Error("shadowed accessor must not run");
    },
  });
  const accessorJournal = new SelectionJournal(
    await ownership(),
    new RoleContext("https://fortipi.example.workers.dev", admin),
    admin,
    async () => {
      throw shadowed;
    },
  );
  let accessorFailure: unknown;
  try {
    await accessorJournal.save();
  } catch (error) {
    accessorFailure = error;
  }
  assert.ok(accessorFailure);
  const accessorDiagnostic = selectionSetupFailure("create-agent", accessorFailure);
  assert.equal(accessorDiagnostic.journalStep, "persist");
  assert.equal(accessorDiagnostic.journalCode, "DataCloneError");
  assert.equal(accessorReads, 0);

  const entered = await ownership();
  let persisted = false;
  const enteredJournal = new SelectionJournal(
    entered,
    new RoleContext("https://fortipi.example.workers.dev", admin),
    admin,
    async (saved) => {
      assert.equal(saved.body.setupStage, "cleanup");
      assert.equal(saved.body.setupCase, null);
      assert.equal(saved.body.setupStep, "enter-stage");
      assert.ok(saved.body.cleanupIntentAt);
      persisted = true;
    },
  );
  await withPersistedSelectionCleanupIntent(enteredJournal, true, async () => {
    assert.equal(persisted, true);
    assert.ok(entered.body.cleanupIntentAt);
  });
  assertSelectionOwnership(entered);
  assertSelectionCleanupIntent(entered);
});

test("phase configuration waits for the exact propagated deployment projection", async () => {
  const owned = await ownership(),
    expected = structuredClone(
      object(object(owned.body.reviewedTarget.operator).runtime),
    ) as unknown as Configuration,
    deployment = {
      ...phase(owned, "a"),
      publicConfigurationVersion: expected.version,
      runtimeConfigSha256: sha256(canonicalJson(expected)),
    },
    stale = {
      ...structuredClone(expected),
      routing: { kind: "explicit" as const, targetIds: ["prior-executor"] },
    };
  let reads = 0;
  assert.deepEqual(
    await awaitPhaseConfiguration(
      deployment,
      async () => {
        reads++;
        return reads === 1 ? stale : expected;
      },
      { attempts: 2, intervalMs: 0 },
    ),
    expected,
  );
  assert.equal(reads, 2);

  reads = 0;
  await assert.rejects(
    awaitPhaseConfiguration(
      deployment,
      async () => {
        reads++;
        return stale;
      },
      { attempts: 3, intervalMs: 0 },
    ),
    /LIVE selection acceptance unavailable or inconsistent/,
  );
  assert.equal(reads, 3);

  for (const status of [401, 403]) {
    reads = 0;
    const server = createServer((_request, response) => {
      reads++;
      response.statusCode = status;
      response.end();
    });
    server.listen(0, "127.0.0.1");
    await once(server, "listening");
    const address = server.address();
    assert.ok(address && typeof address === "object");
    const roles = new RoleContext(`http://127.0.0.1:${address.port}`, admin);
    await assert.rejects(
      awaitPhaseConfiguration(
        deployment,
        () =>
          roles.call({
            operationId: "getConfiguration",
            path: {},
            query: {},
            body: undefined,
          }),
        { attempts: 3, intervalMs: 0 },
      ),
      (error) =>
        error instanceof CoordinatorHttpFailure &&
        error.operationId === "getConfiguration" &&
        error.status === status,
    );
    assert.equal(reads, 1, "Authorization failure cannot be retried or replaced");
    server.close();
    await once(server, "close");
  }
});

const writerScope = {
  agentIds: [],
  conversationIds: [],
  workspaceIds: ["workspace"],
  executorIds: [],
  backendIds: [],
  tools: [],
  actions: ["workspace.read", "workspace.write", "workspaces.read"],
};
test("cleanup retries only the exact idempotent operation for classified transient failures", async () => {
  let now = 1000,
    calls = 0;
  const deadlines: number[] = [],
    result = await cleanupOperationWithRetry(
      async (deadline) => {
        deadlines.push(deadline);
        calls++;
        if (calls === 1)
          throw new CoordinatorHttpFailure("revokeCredential", 429, {
            code: "rate_limited",
            retryable: true,
            retryAfterMs: 60000,
          });
        return { state: "complete" };
      },
      {
        deadline: 96000,
        now: () => now,
        wait: async (ms) => {
          assert.equal(ms, 60000);
          now += ms;
        },
      },
    );
  assert.deepEqual(result, { state: "complete" });
  assert.equal(calls, 2);
  assert.deepEqual(deadlines, [96000, 96000]);

  calls = 0;
  await assert.rejects(
    cleanupOperationWithRetry(
      async () => {
        calls++;
        throw new CoordinatorHttpFailure("revokeCredential", 403);
      },
      { deadline: now + 95000, now: () => now, wait: async () => assert.fail("must not wait") },
    ),
  );
  assert.equal(calls, 1);

  calls = 0;
  await assert.rejects(
    cleanupOperationWithRetry(
      async () => {
        calls++;
        throw new CoordinatorHttpFailure("revokeCredential", 429, {
          code: "rate_limited",
          retryable: true,
          retryAfterMs: 60000,
        });
      },
      { deadline: now + 64000, now: () => now, wait: async () => assert.fail("must not wait") },
    ),
  );
  assert.equal(calls, 1);

  let productionCalls = 0;
  const server = createServer((request, response) => {
    request.resume();
    productionCalls++;
    response.setHeader("content-type", "application/json");
    if (productionCalls === 1) {
      response.statusCode = 503;
      response.end(JSON.stringify({ error: "temporarily unavailable" }));
      return;
    }
    response.statusCode = 200;
    response.end(
      JSON.stringify({
        operationId: "recovery-operation",
        revocationId: "recovery-revocation",
        state: "complete",
        pendingRecipients: [],
      }),
    );
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  try {
    const address = server.address();
    assert.ok(address && typeof address !== "string");
    const roles = new RoleContext(`http://127.0.0.1:${address.port}`, admin),
      request = {
        operationId: "revokeCredential" as const,
        path: { id: "historical-credential" },
        query: {},
        body: {
          requestId: "40000000-0000-4000-8000-000000000001",
          expectedGeneration: 1,
        },
      },
      receipt = await cleanupOperationWithRetry(
        (deadline) => roles.call(structuredClone(request), deadline),
        { wait: async (ms) => assert.equal(ms, 1000) },
      );
    assert.equal(receipt.state, "complete");
    assert.equal(productionCalls, 2);
  } finally {
    server.close();
    await once(server, "close");
  }
});

test("historical cleanup recovery revisits only authenticated unknown credentials", async () => {
  const owned = await ownership();
  declaredA(owned);
  owned.body.phases.push(
    {
      phase: "b",
      target: selectionTarget(owned.body.reviewedTarget, [...owned.body.executorIds].reverse()),
      intentAt: new Date().toISOString(),
      deployment: phase(owned, "b"),
    },
    {
      phase: "f",
      target: owned.body.reviewedTarget,
      intentAt: new Date().toISOString(),
      deployment: phase(owned, "f"),
    },
  );
  let allowRevocation = false,
    revocations = 0;
  const roles = new RoleContext("https://fortipi.example.workers.dev", admin);
  roles.call = (async (input: { operationId: string; body?: CredentialMint }) => {
    if (input.operationId === "mintCredential")
      return {
        state: "issued",
        role: "client",
        expiresAt: input.body?.expiresAt,
        credential: { credentialId: "recover-writer", generation: 1, grantVersion: 1 },
        token: "synthetic-recovery-writer-value",
      };
    assert.equal(input.operationId, "revokeCredential");
    revocations++;
    if (!allowRevocation) throw new CoordinatorHttpFailure("revokeCredential", 403);
    return {
      operationId: "recovery-revoke-operation",
      revocationId: "recovery-revocation",
      state: revocations === 2 ? "pending" : "complete",
      pendingRecipients: revocations === 2 ? [{ kind: "agent", id: "recovery-recipient" }] : [],
    };
  }) as RoleContext["call"];
  const journal = new SelectionJournal(owned, roles, admin, async () => {});
  await journal.mint("writer", writerMint(owned));
  authorizeCleanup(owned);
  owned.body.cleanup = await cleanupSelectionResources({
    ownership: owned,
    roles,
    settleStage: async () => {},
  });
  assert.equal(owned.body.cleanup.state, "blocked");
  assert.equal(owned.body.cleanup.roles[0]?.state, "unknown");
  assert.ok(owned.body.cleanup.roles.slice(1).every((row) => row.state === "not-issued"));
  delete owned.body.cleanup.finalDeployment;
  allowRevocation = true;
  const recovered = await recoverSelectionCredentialCleanup({ ownership: owned, roles });
  assert.equal(recovered.state, "complete");
  assert.deepEqual(recovered.recoveredRoles, ["writer"]);
  assert.deepEqual(recovered.remainingRoles, []);
  assert.equal(recovered.cleanup.state, "blocked");
  assert.equal(recovered.cleanup.finalDeployment, undefined);
  assert.equal(recovered.cleanup.roles[0]?.state, "complete");
  assert.ok(recovered.cleanup.roles.slice(1).every((row) => row.state === "not-issued"));
  assert.equal(revocations, 3);
});

test("conversation setup retries only validated idempotent transient failures", async (t) => {
  const attempts: unknown[] = [],
    received: unknown[] = [];
  let calls = 0;
  const server = createServer(async (request, response) => {
    calls++;
    let body = "";
    for await (const chunk of request) body += String(chunk);
    received.push(JSON.parse(body));
    response.setHeader("content-type", "application/json");
    if (calls === 1) {
      response.statusCode = 503;
      response.end(
        JSON.stringify({
          error: {
            code: "unavailable",
            message: "provider detail must not enter custody",
            requestId: "8b7d54d9-1022-4604-a014-5159f4362111",
            retryable: true,
            details: { retryAfterMs: 1 },
          },
        }),
      );
      return;
    }
    response.statusCode = 200;
    response.end(
      JSON.stringify({
        conversationId: "conversation",
        agentId: "agent",
        title: "selection-preferred-b",
        revision: "revision",
        createdAt: Date.now(),
        taskState: { state: "idle" },
      }),
    );
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(async () => {
    server.close();
    await once(server, "close");
  });
  const address = server.address();
  assert.ok(address && typeof address === "object");
  const request = {
      operationId: "createConversation" as const,
      path: { agentId: "agent" },
      query: {},
      body: {
        requestId: "9e5e07f2-c7f4-49ee-a46f-f1e49b5f170f",
        title: "selection-preferred-b",
      },
    },
    result = await createConversationWithRetry(
      new RoleContext(`http://127.0.0.1:${address.port}`, admin),
      request,
      "preferred-b",
      async (attempt) => void attempts.push(attempt),
      { wait: async () => {} },
    );
  assert.equal(result.conversationId, "conversation");
  assert.equal(calls, 2);
  assert.deepEqual(received, [request.body, request.body]);
  assert.deepEqual(
    attempts.map((value) => {
      const row = value as { outcome: string; status: number | null; code: string | null };
      return [row.outcome, row.status, row.code];
    }),
    [
      ["unknown", null, null],
      ["retryable-failure", 503, "unavailable"],
      ["unknown", null, null],
      ["success", null, null],
    ],
  );
  assert.ok(!JSON.stringify(attempts).includes("provider detail"));
});

test("conversation setup rejects authorization and over-deadline hints without retry", async () => {
  const request = {
    operationId: "createConversation" as const,
    path: { agentId: "agent" },
    query: {},
    body: {
      requestId: "fda19f05-5e96-4f5e-9819-db1e1dcb9923",
      title: "selection-preferred-b",
    },
  };
  for (const failure of [
    new CoordinatorHttpFailure("createConversation", 401),
    new CoordinatorHttpFailure("createConversation", 429, {
      code: "rate_limited",
      retryable: true,
      retryAfterMs: 60000,
    }),
  ]) {
    let calls = 0;
    const records: unknown[] = [],
      roles = {
        call: async () => {
          calls++;
          throw failure;
        },
      } as Pick<RoleContext, "call">;
    await assert.rejects(
      createConversationWithRetry(
        roles,
        request,
        "preferred-b",
        async (attempt) => void records.push(attempt),
        { deadlineMs: 60000, wait: async () => assert.fail("must not wait") },
      ),
      (error) => error === failure,
    );
    assert.equal(calls, 1);
    assert.equal((records.at(-1) as { outcome: string }).outcome, "terminal-failure");
  }
});

test("conversation setup retries one ambiguous lost response with the same request", async () => {
  const requests: unknown[] = [],
    records: unknown[] = [],
    request = {
      operationId: "createConversation" as const,
      path: { agentId: "agent" },
      query: {},
      body: {
        requestId: "d8e66ffc-ddec-40c8-87a0-b3cc6cb937a3",
        title: "selection-preferred-b",
      },
    },
    expectedRequest = structuredClone(request);
  let calls = 0;
  const roles = {
    call: async (input: unknown) => {
      calls++;
      requests.push(structuredClone(input));
      if (calls === 1) throw new TypeError("response lost");
      return { conversationId: "conversation" };
    },
  } as Pick<RoleContext, "call">;
  await createConversationWithRetry(
    roles,
    request,
    "preferred-b",
    async (attempt) => {
      records.push(attempt);
      if (records.length === 1) request.body.title = "mutated-after-pre-send-custody";
    },
    { wait: async () => {} },
  );
  assert.equal(calls, 2);
  assert.deepEqual(requests, [expectedRequest, expectedRequest]);
  assert.equal((records[1] as { category: string }).category, "transport");
  assert.equal((records[1] as { outcome: string }).outcome, "retryable-failure");
});

test("acknowledged admission before any approval/job remains independently cancellable; lost send stays unknown without retry", async (t) => {
  const directory = await privateControlDirectory("selection-admission-");
  t.after(() => rm(directory, { recursive: true, force: true }));
  const path = resolve(directory, "ownership.json"),
    owned = await ownership();
  declaredA(owned);
  owned.body.agentId = "agent";
  owned.body.conversations["preferred-a"] = "conversation-a";
  owned.body.conversations["preferred-b"] = "conversation-b";
  const roles = new RoleContext("https://fortipi.example.workers.dev", admin),
    calls: string[] = [];
  let cancelled = false,
    ambiguous = false,
    expectedCancel = "";
  roles.call = (async (input: {
    operationId: string;
    body: CredentialMint & { requestId: string };
    path: { id?: string };
  }) => {
    calls.push(input.operationId);
    if (input.operationId === "mintCredential")
      return {
        state: "issued",
        role: "client",
        expiresAt: input.body.expiresAt,
        token: `synthetic-token-${input.body.requestId}`,
        credential: { credentialId: input.body.requestId, generation: 1, grantVersion: 1 },
      };
    if (input.operationId === "describeTask") {
      assert.equal(input.path.id, "accepted-task");
      return {
        taskId: "accepted-task",
        conversationId: "conversation-a",
        version: cancelled ? 2 : 1,
        status: { state: cancelled ? "cancelled" : "queued" },
      };
    }
    if (input.operationId === "cancelTask") {
      assert.equal(input.path.id, "accepted-task");
      assert.equal(input.body.requestId, expectedCancel);
      cancelled = true;
      return {
        operationId: "cancel",
        durableIntent: true,
        disposition: {
          state: ambiguous ? "unknown" : "not-started",
          possibleExternalEffects: ambiguous,
        },
      };
    }
    assert.equal(input.operationId, "revokeCredential");
    return {
      operationId: `revoke-${input.path.id}`,
      revocationId: `revocation-${input.path.id}`,
      state: "complete",
      pendingRecipients: [],
    };
  }) as RoleContext["call"];
  const journal = new SelectionJournal(owned, roles, admin, async (saved) => {
    await saveJson(path, saved, false);
  });
  await journal.save();
  const scope = (conversationId: string) => ({
    ...writerScope,
    agentIds: ["agent"],
    conversationIds: [conversationId],
  });
  const role = await journal.mint("preferred-a-client", {
    ...writerMint(owned),
    grants: [{ grantId: "client-a", version: 1, resources: scope("conversation-a") }],
  });
  let sends = 0;
  const client = {
    conversations: {
      send: async (_id: string, input: { clientRequestId: string }) => {
        sends++;
        const disk = await readJson(path);
        assertSelectionOwnership(disk);
        assert.equal(disk.body.admissions[0]?.state, "unknown");
        assert.equal(disk.body.admissions[0]?.input.clientRequestId, input.clientRequestId);
        assert.ok(disk.body.admissions[0]?.cancelRequestId);
        return {
          operationId: "admission",
          messageId: "accepted-message",
          taskId: "accepted-task",
          revision: "revision",
          eventSeq: 1,
        };
      },
    },
  };
  const sent = await sendSelectionTurn(
    journal,
    client,
    "preferred-a",
    "dispatch",
    "Use the configured workspace.",
    role.credential,
  );
  expectedCancel = sent.row.cancelRequestId;
  // Simulate loss immediately after this ack; no approval event/proof is needed.
  const disk = await readJson(path);
  assertSelectionOwnership(disk);
  assert.equal(disk.body.jobs.length, 0);
  assert.equal(disk.body.admissions[0]?.receipt?.taskId, "accepted-task");
  authorizeCleanup(disk);
  const cleanup = await cleanupSelectionResources({
    ownership: disk,
    roles,
    settleStage: async () => {},
  });
  assert.equal(cleanup.admissions[0]?.state, "complete");
  assert.equal(cleanup.admissions[0]?.task?.status.state, "cancelled");
  assert.equal(cancelled, true);
  assert.equal(sends, 1);
  assert.ok(!calls.includes("describeJob"));
  assert.equal(cleanup.state, "blocked", "No F qualification is inferred from resource cleanup");
  cancelled = false;
  ambiguous = true;
  const uncertainControl = await cleanupSelectionResources({
    ownership: disk,
    roles,
    settleStage: async () => {},
  });
  assert.equal(uncertainControl.admissions[0]?.state, "unknown");
  assert.ok(
    uncertainControl.roles.filter((row) => row.credential).every((row) => row.state === "complete"),
  );
  ambiguous = false;
  const other = await journal.mint("preferred-b-client", {
    ...writerMint(owned),
    grants: [{ grantId: "client-b", version: 1, resources: scope("conversation-b") }],
  });
  const lost = {
    conversations: {
      send: async () => {
        sends++;
        throw new Error("Controlled lost send acknowledgement");
      },
    },
  };
  await assert.rejects(
    sendSelectionTurn(
      journal,
      lost,
      "preferred-b",
      "dispatch",
      "Use the configured workspace.",
      other.credential,
    ),
  );
  await assert.rejects(
    sendSelectionTurn(
      journal,
      lost,
      "preferred-b",
      "dispatch",
      "Use the configured workspace.",
      other.credential,
    ),
  );
  const unknown = await readJson(path);
  assertSelectionOwnership(unknown);
  assert.equal(unknown.body.admissions[1]?.state, "unknown");
  assert.equal(unknown.body.admissions[1]?.receipt, undefined);
  assert.equal(sends, 2);
  const final = await cleanupSelectionResources({
    ownership: authorizeCleanup(unknown),
    roles,
    settleStage: async () => {},
  });
  assert.equal(final.admissions[1]?.state, "unknown");
  assert.equal(final.state, "blocked");
  assert.ok(final.roles.filter((r) => r.credential).every((r) => r.state === "complete"));
});
function writerMint(
  owned: SelectionOwnership,
): Omit<Extract<CredentialMint, { role: "client" | "admin" }>, "requestId"> {
  return {
    role: "client",
    expiresAt: owned.body.createdAt + 55 * 60000,
    grants: [{ grantId: "writer-grant", version: 1, resources: writerScope }],
  };
}

test("pre-F durable issuance ownership survives acknowledgement interruption; unknown response blocks without retry and still cleans known rows", async (t) => {
  const directory = await privateControlDirectory("selection-ownership-");
  t.after(() => rm(directory, { recursive: true, force: true }));
  const path = resolve(directory, "ownership.json"),
    owned = await ownership();
  declaredA(owned);
  const calls: string[] = [],
    roles = new RoleContext("https://fortipi.example.workers.dev", admin);
  const call: RoleContext["call"] = (async (input: {
    operationId: string;
    body: CredentialMint;
    path: { id?: string };
  }) => {
    calls.push(input.operationId);
    if (input.operationId === "mintCredential") {
      const disk = await readJson(path);
      assertSelectionOwnership(disk);
      assert.equal(disk.body.roles[0]!.issuance, "unknown", "persist BEFORE issuance");
      return {
        state: "issued",
        role: "client",
        expiresAt: input.body.expiresAt,
        credential: { credentialId: "known-writer", generation: 1, grantVersion: 1 },
        token: "synthetic-issued-writer-value",
      };
    }
    assert.equal(input.operationId, "revokeCredential");
    assert.equal(input.path.id, "known-writer");
    return {
      operationId: "revoke-operation",
      revocationId: "revocation",
      state: "complete",
      pendingRecipients: [],
    };
  }) as RoleContext["call"];
  roles.call = call;
  const journal = new SelectionJournal(owned, roles, admin, async (saved, cipher) => {
    await saveJson(path, saved, false);
    assert.ok(!JSON.stringify(saved).includes("synthetic-issued-writer-value"));
    if (saved.body.roles[0]!.issuance === "known" && !Object.keys(cipher).length)
      throw new Error("Controlled interruption after saved reference, before custody/F");
  });
  await journal.save();
  await assert.rejects(journal.mint("writer", writerMint(owned)));
  const recovered = await readJson(path);
  assertSelectionOwnership(recovered);
  assert.equal(recovered.body.roles[0]!.credential?.credentialId, "known-writer");
  const unknown = recovered.body.roles.find((r) => r.name === "peer-a")!;
  unknown.issuance = "unknown";
  unknown.mint = {
    requestId: unknown.mintRequestId,
    role: "executor",
    executorId: recovered.body.executorIds[0],
    expiresAt: recovered.body.createdAt + 55 * 60000,
    grants: [
      {
        grantId: "unknown-peer-grant",
        version: 1,
        resources: { ...writerScope, executorIds: [recovered.body.executorIds[0]] },
      },
    ],
  };
  unknown.mintSha256 = sha256(canonicalJson(unknown.mint));
  await saveJson(path, recovered, false);
  const cleanup = await cleanupSelectionResources({
    ownership: authorizeCleanup(recovered),
    roles,
    settleStage: async () => {
      throw new Error("No stage expected");
    },
  });
  assert.equal(cleanup.roles[0]!.state, "complete");
  assert.equal(cleanup.roles.find((r) => r.name === "peer-a")!.state, "unknown");
  assert.equal(cleanup.state, "blocked");
  assert.equal(cleanup.finalDeployment, undefined);
  assert.equal(calls.filter((c) => c === "mintCredential").length, 1);
  assert.ok(calls.includes("revokeCredential"));

  // Lost response and loss BEFORE the reference save retain only unknown on disk.
  const uncertain = await ownership();
  declaredA(uncertain);
  const lostRoles = new RoleContext(roles.endpoint, admin);
  let mintAttempts = 0;
  lostRoles.call = (async () => {
    mintAttempts++;
    throw new Error("Controlled lost reply");
  }) as RoleContext["call"];
  const lost = new SelectionJournal(uncertain, lostRoles, admin, async (saved) => {
    await saveJson(path, saved, false);
  });
  await lost.save();
  await assert.rejects(lost.mint("writer", writerMint(uncertain)));
  await assert.rejects(lost.mint("writer", writerMint(uncertain)));
  const disk = await readJson(path);
  assertSelectionOwnership(disk);
  assert.equal(disk.body.roles[0]!.issuance, "unknown");
  assert.equal(disk.body.roles[0]!.credential, undefined);
  assert.equal(mintAttempts, 1);
  assert.equal(
    (
      await cleanupSelectionResources({
        ownership: authorizeCleanup(disk),
        roles,
        settleStage: async () => {},
      })
    ).state,
    "blocked",
  );
});

test("owned upload cleanup recovers the original sealed writer and identical registration; foreign custody refuses before public mutation", async (t) => {
  const owned = await ownership();
  declaredA(owned);
  const roles = new RoleContext("https://fortipi.example.workers.dev", admin),
    token = "synthetic-owner-writer-value";
  roles.call = (async () => ({
    state: "issued",
    role: "client",
    expiresAt: writerMint(owned).expiresAt,
    token,
    credential: { credentialId: "writer", generation: 1, grantVersion: 1 },
  })) as RoleContext["call"];
  const journal = new SelectionJournal(owned, roles, admin, async () => {});
  await journal.save();
  await journal.mint("writer", writerMint(owned));
  const lease: WorkspaceOperationLease = {
    ownerKind: "workspace-operation",
    leaseId: "lease",
    operationId: "operation",
    credential: { credentialId: "writer", generation: 1, grantVersion: 1 },
    registrationId: "original-registration",
    leaseVersion: 1,
    workspaceId: "workspace",
    executorId: "computer",
    executorGeneration: 1,
    fence: "1",
    baseRevision: "r0",
    expiresAt: Date.now() + 30000,
  };
  const stage: SelectionStage = {
    owner: "writer",
    workspaceId: "workspace",
    acquire: {
      requestId: "acquire",
      operationId: "operation",
      bindingVersion: 1,
      baseRevision: "r0",
      deadline: Date.now() + 120000,
    },
    releaseRequestId: "release",
    lease,
    begin: {
      requestId: "begin",
      operationId: "operation",
      commitId: "commit",
      lease,
      baseRevision: "r0",
      manifestHash: sha256("manifest"),
      manifest: { version: 1, entries: [] },
      mutations: [],
    },
    uploadId: "upload",
  };
  const installed = {
    candidate: { scope: "controlled" },
    resolveExport: () =>
      resolve(import.meta.dirname, "../../../packages/fortipi-client/dist/node.js"),
  } as unknown as Installed;
  let aborted = false,
    mutations = 0;
  const originalFetch = globalThis.fetch;
  t.after(() => {
    globalThis.fetch = originalFetch;
  });
  globalThis.fetch = async (url, options) => {
    const path = new URL(String(url)).pathname;
    if (path === "/v1/protocol") return Response.json(protocol);
    assert.equal(new Headers(options?.headers).get("authorization"), `Bearer ${token}`);
    if (path === "/v1/workspaces/workspace/uploads/upload") {
      if (options?.method === "DELETE") {
        aborted = true;
        mutations++;
        return new Response(null, { status: 204 });
      }
      return Response.json({
        uploadId: "upload",
        state: aborted ? "aborted" : "open",
        baseRevision: "r0",
        manifestHash: sha256("manifest"),
        receivedChunks: [],
        expiresAt: Date.now() + 30000,
      });
    }
    assert.equal(path, "/v1/workspaces/workspace/leases/lease/release");
    const body = JSON.parse(String(options?.body));
    assert.deepEqual(body, { requestId: "release", lease, reason: "cancelled" });
    mutations++;
    return Response.json({ leaseId: "lease", released: true });
  };
  await settleOwnedStage(journal, installed, stage);
  assert.equal(stage.terminal, "aborted");
  assert.equal(stage.released, true);
  assert.equal(mutations, 2);
  const before = mutations;
  const foreign = structuredClone(journal.custody.writer!);
  foreign.frame.credentialRef.credentialId = "foreign";
  journal.custody.writer = foreign;
  await assert.rejects(
    settleOwnedStage(journal, installed, {
      ...stage,
      terminal: undefined,
      released: undefined,
    } as unknown as SelectionStage),
  );
  assert.equal(mutations, before);
});
