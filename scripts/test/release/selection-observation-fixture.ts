import assert from "node:assert/strict";
import { resolve } from "node:path";
import type {
  AdmissionReceipt,
  CommitReceipt,
  Configuration,
  CredentialMint,
  DurableEvent,
  ExecutionIdentity,
  Job,
  Manifest,
  ReplayPage,
  ResourceScope,
  Task,
} from "../../../packages/fortipi-contract/dist/index.js";
import { manifestDigest } from "../../../packages/fortipi-contract/dist/index.js";
import {
  emptySelectionScope,
  type SelectionCall,
  selectionAttempt,
  selectionExportScope,
} from "../../../tests/clients/live-selection-tools.ts";
import type { RoleContext } from "../../../tests/clients/roles.ts";
import { validateRecoveryRetention } from "../../application-recovery-retention.ts";
import type { DeviceJobObservation, LoadedDeviceCandidate } from "../../device-phase-artifacts.ts";
import type { CutoverReceipt } from "../../live-infrastructure-identity.ts";
import {
  assertSelectionEvidence,
  createSelectionOwnership,
  type SelectionCaseProof,
  type SelectionCleanup,
  type SelectionEvidence,
  SelectionJournal,
  selectionEvidenceCases,
} from "../../live-selection-evidence.ts";
import type { PostCutoverRecoveryReceipt } from "../../post-cutover-deploy-recovery.ts";
import {
  freeRetainedVersions,
  selectionLedgerLabels,
  stableReleaseAgentRequestId,
} from "../../release-resource-identities.ts";
import {
  canonicalJson,
  type DeploymentIdentity,
  type GateReceipt,
  inventory,
  type Producer,
  saveJson,
  sha256,
} from "../../verify-release-gates.ts";

function present<T>(value: T | undefined): T {
  if (value === undefined) assert.fail("Missing selection fixture record");
  return value;
}

export async function performedCanaryRetentionFixture(
  root: string,
  loaded: LoadedDeviceCandidate,
  producer: Producer,
  original: DeploymentIdentity,
  current: DeploymentIdentity,
) {
  const claimsDirectory = resolve(root, "claims");
  const provider = (name: string) => resolve(claimsDirectory, "provider-recovery", name);
  const saveClaim = async (path: string, value: unknown) => {
    const sha256 = await saveJson(resolve(claimsDirectory, path), value);
    const row = (await inventory(claimsDirectory)).find((file) => file.path === path);
    assert.equal(row?.sha256, sha256);
    return present(row);
  };
  const originalCliPath = resolve(root, "deployment.cli.json");
  const cli = { workerVersionId: original.workerVersionId, workerName: original.workerName };
  const originalCliSha256 = await saveJson(originalCliPath, cli);
  await saveJson(provider("original-deployment.cli.json"), cli);
  const originalDeploymentSha256 = await saveJson(provider("original-deployment.json"), original);
  const currentReceiptPath = resolve(root, "deployment.provider-version.json");
  const currentReceiptSha256 = await saveJson(currentReceiptPath, {
    ...cli,
    workerVersionId: current.workerVersionId,
  });
  const sourceCommit = original.sourceCommit,
    candidateSha256 = loaded.hash;
  const operationId = "a".repeat(32);
  const target = { kind: "executor", executorId: "canary-executor", generation: 1 };
  const file = { path: "canary.txt", size: 6, sha256: sha256("canary") };
  const manifest: Manifest = {
    version: 1,
    entries: [{ type: "file", mode: 420, ...file }],
  };
  const beforeRecord = await saveClaim("application-recovery/application-before.json", {
    schemaVersion: 1,
    candidateSha256,
    sourceCommit,
    deploymentId: original.deploymentId,
    workerVersionId: original.workerVersionId,
    capturedAt: original.checkedAt,
    agentId: "canary-agent",
    conversationId: "canary-conversation",
    requestId: "canary-request",
    jobId: "canary-job",
    admission: {
      taskId: "canary-task",
      messageId: "canary-message",
      eventSeq: 1,
      operationId: "canary-admission",
      revision: "canary-head",
    },
    approval: {
      approvalId: "canary-approval",
      jobId: "canary-job",
      agentId: "canary-agent",
      conversationId: "canary-conversation",
      requestingPrincipalId: "canary-client",
      version: 1,
      state: "pending",
      operation: {
        operationId: "canary-dispatch",
        operationDigest: sha256("canary dispatch"),
        tool: "shell",
        arguments: { command: "cat canary.txt" },
        workspaceId: "canary-workspace",
        baseRevision: "r1",
        target,
        trust: "host",
        capabilities: ["shell"],
        policyVersion: 1,
        grantVersion: 1,
        expiresAt: Date.parse(original.checkedAt) + 60_000,
      },
    },
    target,
    eventThrough: 3,
    eventPrefixSha256: sha256("canary prefix"),
    snapshotSha256: sha256("canary snapshot"),
    workspace: {
      binding: {
        workspaceId: "canary-workspace",
        bindingVersion: 1,
        config: { kind: "computer" },
        revision: "r1",
        manifestHash: await manifestDigest(manifest),
        availability: "available",
      },
      files: [file],
    },
  });
  const afterRecord = await saveClaim("application-recovery/application-after.json", {
    schemaVersion: 1,
    candidateSha256,
    sourceCommit,
    beforeCheckpointSha256: beforeRecord.sha256,
    workerVersionId: current.workerVersionId,
    originalTaskId: "canary-task",
    originalJobId: "canary-job",
    originalReceiptRetained: true,
    originalEventPrefixSha256: sha256("canary prefix"),
    actualWorkspaceHashes: [file],
    continuation: "public-approval-rejection",
    taskState: "completed",
    executionIdentityAbsentBeforeAndAfter: true,
    checkedAt: current.checkedAt,
  });
  const canary = {
    operationId,
    candidateSha256,
    before: original,
    beforeCheckpointSha256: beforeRecord.sha256,
    requestedStrategy: "immediate",
    strategyReadBack: false,
  };
  const intentSha256 = await saveJson(provider("intent.json"), {
    schemaVersion: 1,
    sourceCommit,
    ...canary,
  });
  const transitionSha256 = await saveJson(provider("transition.json"), {
    schemaVersion: 1,
    phase: "provider-confirmed",
    ...canary,
    intentSha256,
    after: current,
    reset: "inferred-from-provider-contract",
    incarnation: "not-observed",
    eviction: "not-observed",
    physicalHostLoss: "not-observed",
    requiresApplicationVerification: true,
  });
  const proofSha256 = await saveJson(provider("application-recovery.json"), {
    schemaVersion: 1,
    sourceCommit,
    candidateSha256,
    operationId,
    transitionSha256,
    before: beforeRecord,
    after: afterRecord,
  });
  const result = await saveClaim("platform-recovery.json", {
    id: "platform-recovery",
    outcome: "pass",
    identity: { deployments: [original] },
    observation: {
      mode: "perform",
      operation: {
        status: "operation-confirmed",
        before: original,
        after: current,
        operationEvidenceSha256: transitionSha256,
      },
    },
  });
  const child: GateReceipt = {
    schemaVersion: 1,
    kind: "live",
    sourceCommit,
    candidateSha256,
    scope: loaded.candidate.scope,
    producer,
    checkedAt: current.checkedAt,
    platforms: [],
    deployments: [original],
    claims: [{ id: "platform-recovery", outcome: "pass", result }],
    files: await inventory(claimsDirectory),
  };
  const childGateSha256 = await saveJson(resolve(claimsDirectory, "gate.json"), child);
  const facts = {
    schemaVersion: 1,
    sourceCommit,
    candidateSha256,
    original,
    childStartupObservation: original,
    current,
    childGateSha256,
    originalDeploymentSha256,
    originalCliSha256,
    currentReceiptSha256,
    receiptProvenance: "provider-confirmed-version; not a second CLI invocation",
    mode: "perform",
    operationId,
    transitionSha256,
    proofSha256,
    before: beforeRecord,
    after: afterRecord,
    transitionBefore: original,
    transitionAfter: current,
  };
  const factsPath = resolve(root, "facts.json");
  await saveJson(factsPath, facts);
  const noRequest = async () => assert.fail("Performed retention must not contact GitHub");
  const validate = () =>
    validateRecoveryRetention({
      candidate: loaded.candidate,
      candidateSha256,
      kind: "live",
      child,
      claimsDirectory,
      deployment: current,
      originalCliPath,
      currentReceiptPath,
      factsPath,
      proofsPath: resolve(root, "no-original-proof.json"),
      request: Object.assign(noRequest, { verifyArtifact: noRequest }),
    });
  const retained = await validate();
  await saveJson(
    factsPath,
    { ...facts, transitionSha256: sha256("wrong transition bytes") },
    false,
  );
  await assert.rejects(validate());
  return retained;
}

type ReplayFault = "admission" | "approval" | "job" | "terminal" | "limit";

export function selectionReplayPage(
  proof: SelectionCaseProof,
  after: number,
  limit: number,
  terminalSeq = proof.admittedEventSeq + 2,
  fault?: ReplayFault,
): ReplayPage {
  const lastEventSeq = fault === "limit" ? 1001 : terminalSeq;
  const end = Math.min(after + limit, lastEventSeq);
  const events = Array.from({ length: end - after }, (_, index): DurableEvent => {
    const eventSeq = after + index + 1;
    const frame = {
      protocolVersion: "1.0",
      schemaVersion: "1.0.0",
      deploymentId: "logical-app",
      conversationId: proof.conversationId,
      eventId: `event-${eventSeq}`,
      eventSeq,
      timestamp: proof.admittedAt,
      durability: "durable",
      taskId: proof.task.taskId,
    } as const;
    const message = {
      messageId: `message-${eventSeq}`,
      role: "assistant" as const,
      content: "fixture",
      timestamp: proof.admittedAt,
    };
    if (eventSeq === proof.admittedEventSeq)
      return {
        ...frame,
        type: "message.committed",
        payload: {
          ...message,
          messageId: fault === "admission" ? "wrong-message" : proof.admission.messageId,
          role: "user",
        },
      };
    if (eventSeq === terminalSeq && fault !== "limit") {
      const payload =
        fault === "terminal" ? { ...proof.task, version: proof.task.version + 1 } : proof.task;
      return proof.task.status.state === "completed"
        ? { ...frame, type: "task.completed", payload }
        : { ...frame, type: "task.interrupted", payload };
    }
    if (eventSeq === terminalSeq - 1 && fault === "approval")
      return {
        ...frame,
        type: "approval.requested",
        jobId: "unexpected-job",
        payload: {
          approvalId: "unexpected-approval",
          agentId: proof.agentId,
          conversationId: proof.conversationId,
          jobId: "unexpected-job",
          requestingPrincipalId: "case-client",
          version: 1,
          state: "pending",
          operation: {
            operationId: "unexpected-operation",
            operationDigest: sha256("unexpected-operation"),
            tool: "shell",
            arguments: { command: "cat notes.txt" },
            workspaceId: proof.before.binding.workspaceId,
            baseRevision: proof.before.binding.revision,
            target: proof.selected,
            trust: "host",
            capabilities: ["shell"],
            policyVersion: 1,
            grantVersion: 1,
            expiresAt: proof.admittedAt + 1000,
          },
        },
      };
    return {
      ...frame,
      type: "message.completed",
      payload: message,
      ...(eventSeq === terminalSeq - 1 && fault === "job" ? { jobId: "unexpected-job" } : {}),
    };
  });
  return {
    events,
    after,
    through: lastEventSeq,
    lastEventSeq,
    nextAfter: end,
    hasMore: end < lastEventSeq,
    retainedFloor: 0,
  };
}

export async function performedSelectionFixture(input: {
  loaded: LoadedDeviceCandidate;
  initialJob: DeviceJobObservation;
  phases: SelectionEvidence["phases"];
  control: { cutover: CutoverReceipt } | { recovery: PostCutoverRecoveryReceipt };
  configuration: Configuration;
}) {
  const { loaded, initialJob, phases, control, configuration } = input;
  const [, phaseB, final] = phases;
  assert.ok(phaseB && final);
  const agentId = "selection-agent";
  const workspaceId = "selection-workspace";
  const reviewedModel = { providerId: "fixture", modelId: "fixture" };
  const createdAt = Date.parse(initialJob.checkedAt) - 180_000;
  const expiresAt = createdAt + 120_000;
  const admittedAt = expiresAt + 1000;
  const executorIds: [string, string] = ["peer-a", "peer-b"];
  const owned = createSelectionOwnership(
    { loaded, job: initialJob, target: final.target },
    "recovery" in control ? control.recovery.intent.requests.selection : executorIds,
  );
  owned.checkedAt = initialJob.checkedAt;
  const { body } = owned;
  Object.assign(body, {
    createdAt,
    setupStage: "complete",
    setupCase: null,
    setupStep: null,
    nativeClosure: "closed",
    cleanupIntentAt: initialJob.checkedAt,
    phases: phases.map((phase) => ({ ...phase, intentAt: initialJob.checkedAt })),
    issuanceDeployment: phaseB.deployment,
    reviewedModel,
    agentId,
    workspaceId,
  });
  const targets = body.executorRevocations.map((row) => row.target);
  const versions = [1, 2, 3, 4, 5, 6] as const;
  const notes = [
    "selection-input:fixture\n",
    "preferred-a-verified\n",
    "preferred-b-verified\n",
    "override-a-verified\n",
    "revision-intervention\n",
  ];
  const workspaces = await Promise.all(
    versions.map(async (version) => {
      const bytes = Buffer.from(notes.slice(0, version - 1).join(""));
      const files =
        version === 1 ? [] : [{ path: "notes.txt", size: bytes.length, sha256: sha256(bytes) }];
      const manifest: Manifest = {
        version: 1,
        entries: files.map((file) => ({ type: "file", mode: 420, ...file })),
      };
      return {
        bytes,
        manifest,
        observation: {
          binding: {
            workspaceId,
            bindingVersion: 1,
            config: { kind: "computer" as const },
            revision: `r${version}`,
            manifestHash: await manifestDigest(manifest),
            availability: "available" as const,
          },
          files,
        },
      };
    }),
  );
  const receipts = workspaces.slice(1).map(
    ({ observation: { binding } }, index): CommitReceipt => ({
      workspaceId,
      revision: binding.revision,
      manifestHash: binding.manifestHash,
      baseRevision: `r${index + 1}`,
      commitId: `commit-${index}`,
      commitDigest: sha256(`commit-${index}`),
      operationId: `operation-${index}`,
      sourceFactId: `fact-${index}`,
      committedAt: admittedAt,
      providerKind: "computer",
      storeRef: { stageId: `stage-${index}` },
      ...(index > 0 && index < 4 ? { jobId: `job-${index - 1}` } : {}),
    }),
  );
  const ref = (name: string) => ({ credentialId: `owned-${name}`, generation: 1, grantVersion: 1 });
  const revocation = (name: string) => ({
    state: "complete" as const,
    pendingRecipients: [],
    operationId: `revoke-${name}`,
    revocationId: `revocation-${name}`,
  });
  const cleanup: SelectionCleanup = {
    schemaVersion: 1,
    state: "complete",
    stages: [],
    jobs: [],
    admissions: [],
    roles: [],
    executors: [],
    finalDeployment: final.deployment,
  };
  for (const [index, receiptIndex] of [0, 4].entries()) {
    const receipt = present(receipts[receiptIndex]);
    assert.equal(receipt.providerKind, "computer");
    const manifest = present(workspaces[receiptIndex + 1]).manifest;
    const entry = present(manifest.entries[0]);
    assert.equal(entry.type, "file");
    const lease = {
      ownerKind: "workspace-operation" as const,
      leaseId: `writer-lease-${index}`,
      operationId: receipt.operationId,
      credential: ref("writer"),
      registrationId: `writer-registration-${index}`,
      leaseVersion: 1,
      workspaceId,
      executorId: "writer",
      executorGeneration: 1,
      fence: String(receiptIndex + 1),
      baseRevision: receipt.baseRevision,
      expiresAt: admittedAt + 1000,
    };
    const uploadId = `writer-upload-${index}`;
    const links = {
      lease,
      operationId: receipt.operationId,
      commitId: receipt.commitId,
      baseRevision: receipt.baseRevision,
      manifestHash: receipt.manifestHash,
    };
    body.stages.push({
      owner: "writer",
      workspaceId,
      acquire: {
        requestId: `writer-acquire-${index}`,
        operationId: receipt.operationId,
        bindingVersion: 1,
        baseRevision: receipt.baseRevision,
        deadline: admittedAt + 1000,
      },
      releaseRequestId: `writer-release-${index}`,
      lease,
      begin: {
        ...links,
        requestId: `writer-begin-${index}`,
        manifest,
        mutations: [
          {
            kind: "put",
            path: entry.path,
            size: entry.size,
            mode: entry.mode,
            sha256: entry.sha256,
          },
        ],
        blobs: [
          { sha256: entry.sha256, chunks: { chunkBytes: 262144, chunkHashes: [entry.sha256] } },
        ],
      },
      uploadId,
      commit: {
        ...links,
        requestId: `writer-commit-${index}`,
        workspaceId,
        uploadId,
        stageId: receipt.storeRef.stageId,
      },
      receipt,
      terminal: "committed",
      released: true,
    });
    cleanup.stages.push({ index, state: "complete" });
  }
  for (const row of body.executorRevocations) {
    row.receipt = revocation(`executor-${row.target.executorId}`);
    cleanup.executors.push({ target: row.target, state: "complete", receipt: row.receipt });
  }
  const cases = selectionEvidenceCases.map((name, index): SelectionCaseProof => {
    const conversationId = `case-${index}`;
    body.conversations[name] = conversationId;
    const before = present(workspaces[Math.min(index + 1, 5)]).observation;
    const after = present(workspaces[Math.min(index + 2, 5)]).observation;
    const receipt = receipts[index + 1];
    const positive = index < 3;
    const selected = present(targets[index === 1 || !positive ? 1 : 0]);
    const taskFor = (turn: string): Task => ({
      taskId: `task-${index}-${turn}`,
      conversationId,
      version: 1,
      status: { state: "completed" },
    });
    const admitted = (["inspect", "dispatch"] as const).map((turn): AdmissionReceipt => {
      const task = taskFor(turn);
      const admission = {
        taskId: task.taskId,
        messageId: `msg-${task.taskId}`,
        eventSeq: turn === "inspect" ? 1 : 3,
        operationId: `admit-${task.taskId}`,
        revision: `head-${task.taskId}`,
      };
      const clientRequestId = `request-${task.taskId}`;
      body.admissions.push({
        name,
        turn,
        conversationId,
        input: { clientRequestId, content: "fixture", busyBehavior: "followUp" },
        cancelRequestId: `cancel-${task.taskId}`,
        clientCredential: ref(`${name}-client`),
        state: "known",
        receipt: admission,
        task,
      });
      cleanup.admissions.push({ name, turn, clientRequestId, state: "complete", task });
      body.exports.push({
        conversationId,
        requestId: `request-export-${task.taskId}`,
        operationId: `export-${task.taskId}`,
        exportCredential: ref(`${name}-export`),
      });
      return admission;
    });
    const task = taskFor("dispatch"),
      admission = present(admitted[1]);
    let job: Job | undefined;
    let nativeWrite: SelectionCaseProof["nativeWrite"];
    let intervention: SelectionCaseProof["intervention"];
    if (positive) {
      assert.ok(receipt?.jobId);
      const jobId = receipt.jobId;
      const execution: ExecutionIdentity = {
        jobId,
        executionId: `execution-${index}`,
        operationDigest: sha256(`execution-${index}`),
        assignmentDigest: sha256(`assignment-${index}`),
        baseRevision: before.binding.revision,
        target: selected,
        deadline: admittedAt + 1000,
        lease: {
          ownerKind: "job",
          jobId,
          leaseId: `lease-${index}`,
          operationId: receipt.operationId,
          credential: ref(`${name}-client`),
          registrationId: `registration-${index}`,
          leaseVersion: 1,
          workspaceId,
          executorId: selected.executorId,
          executorGeneration: selected.generation,
          fence: String(index + 2),
          baseRevision: before.binding.revision,
          expiresAt: admittedAt + 1000,
        },
      };
      job = {
        jobId,
        agentId,
        conversationId,
        taskId: task.taskId,
        operationDigest: execution.operationDigest,
        workspaceId,
        baseRevision: before.binding.revision,
        state: "completed",
        version: 1,
        execution,
        preparedResult: {
          identity: {
            ...execution,
            lease: {
              ...execution.lease,
              leaseVersion: 2,
              expiresAt: execution.lease.expiresAt + 1000,
            },
          },
          sequence: 1,
          state: "succeeded",
          commitId: receipt.commitId,
          manifestHash: receipt.manifestHash,
          output: { tail: "", artifacts: [], truncated: false },
          possibleExternalEffects: true,
        },
        evidence: { kind: "committed", receipt },
      };
      const file = present(after.files[0]);
      nativeWrite = {
        jobId,
        executionId: execution.executionId,
        size: file.size,
        sha256: file.sha256,
      };
      body.jobs.push({
        jobId,
        conversationId,
        taskId: task.taskId,
        cancelRequestId: `cancel-${jobId}`,
      });
      cleanup.jobs.push({ jobId, state: "complete" });
    } else if (name === "stale-revision")
      intervention = { kind: "revision", receipt: present(receipt) };
    else if (name === "expired-grant")
      intervention = { kind: "expiry", expiresAt, credential: ref(`${name}-client`) };
    else
      intervention = {
        kind: "executor",
        target: selected,
        receipt: present(body.executorRevocations[1]).receipt,
      };
    const refusal = positive
      ? undefined
      : name === "stale-revision"
        ? ("Workspace base changed" as const)
        : ("No currently eligible configured target accepts these tool arguments" as const);
    const mode = index === 1 ? ("omitted" as const) : ("explicit" as const);
    const ranked = [...executorIds].reverse();
    const expected = {
      workspaceId,
      baseRevision: before.binding.revision,
      targets,
      ranked,
      selected,
      mode,
      ...(refusal ? { refusal } : {}),
    };
    const call = (
      name: SelectionCall["name"],
      entryId: number,
      args: SelectionCall["arguments"],
      result: SelectionCall["result"],
      timestamp: number,
    ): SelectionCall => ({
      name,
      entryId,
      resultEntryId: entryId + 1,
      byTaskId: entryId,
      resultTaskId: entryId + 1,
      callId: `call-${entryId}`,
      arguments: args,
      result,
      resultSha256: sha256(canonicalJson(result)),
      resultTimestamp: timestamp,
    });
    const context = call(
      "fortipi_context",
      1,
      { tool: "shell", capabilities: ["shell"] },
      {
        isError: false,
        diagnostics: [],
        content: [
          {
            type: "text",
            text: canonicalJson({
              routing: { kind: "prefer-local", targetIds: ranked },
              argumentContracts: { "native-shell": "command string" },
              targets: targets.toReversed().map((target) => ({
                target,
                argumentFormat: "native-shell",
                platform: "linux",
                capabilities: ["shell"],
              })),
              workspaces: [
                {
                  workspaceId,
                  baseRevision: before.binding.revision,
                  provider: "computer",
                  configured: true,
                  targets,
                },
              ],
            }),
          },
        ],
      },
      createdAt + 1000,
    );
    const dispatch = call(
      "fortipi_dispatch",
      3,
      {
        tool: "shell",
        arguments: { command: "cat notes.txt" },
        workspaceId,
        baseRevision: before.binding.revision,
        capabilities: ["shell"],
        ...(mode === "explicit" ? { target: selected } : {}),
      },
      {
        isError: !!refusal,
        content: refusal ? [{ type: "text", text: `[error] ${refusal}` }] : [],
        diagnostics: refusal ? [{ code: "tool_error", message: refusal }] : [],
      },
      admittedAt,
    );
    return {
      name,
      agentId,
      conversationId,
      before,
      after,
      admission,
      task,
      admittedAt,
      admittedEventSeq: admission.eventSeq,
      inspectAdmission: present(admitted[0]),
      prompts: ["fixture", "fixture"],
      selected,
      expected,
      calls: selectionAttempt(
        {
          agentId,
          conversationId,
          through: 1,
          piEntryThrough: 4,
          messages: [],
          calls: [context, dispatch],
          jobs: job ? [job] : [],
          tasks: [],
        },
        expected,
      ),
      exportOperationId: `export-${task.taskId}`,
      native: [],
      events: [],
      ...(job
        ? { job, receipt: present(receipt), nativeWrite: present(nativeWrite) }
        : { intervention: present(intervention) }),
    };
  });
  const custodyRoles: Record<string, unknown> = {};
  const journal = new SelectionJournal(owned, {} as RoleContext, "unused", async () => {});
  for (const row of body.roles) {
    const proof = cases.find(
      (proof) => row.name === `${proof.name}-client` || row.name === `${proof.name}-export`,
    );
    const clientScope: ResourceScope = {
      ...emptySelectionScope(),
      agentIds: [agentId],
      conversationIds: proof ? [proof.conversationId] : [],
      workspaceIds: [workspaceId],
      executorIds,
      tools: ["shell"],
      actions: [
        "tickets.mint",
        "conversations.read",
        "messages.submit",
        "events.read",
        "tasks.read",
        "tasks.cancel",
        "jobs.read",
        "jobs.dispatch",
        "approvals.read",
        "approvals.decide",
        "executors.list",
        "workspace.read",
        "workspace.write",
        "workspaces.read",
      ],
    };
    const executor = executorIds.find((id) => id === row.name);
    const grants: CredentialMint["grants"] = [
      {
        grantId: `grant-${row.name}`,
        version: 1,
        resources: proof
          ? row.name.endsWith("-export")
            ? selectionExportScope(agentId, proof.conversationId)
            : clientScope
          : executor
            ? {
                ...clientScope,
                executorIds: [executor],
                conversationIds: Object.values(body.conversations),
                actions: [
                  "tickets.mint",
                  "executors.register",
                  "transfers.input",
                  "transfers.output",
                  "transfers.status",
                  "workspace.read",
                  "workspace.write",
                  "artifacts.read",
                ],
              }
            : {
                ...emptySelectionScope(),
                workspaceIds: [workspaceId],
                actions: ["workspace.write", "workspace.read", "workspaces.read"],
              },
      },
    ];
    if (row.name === "expired-grant-client") {
      clientScope.actions = clientScope.actions.filter(
        (a) => a !== "jobs.dispatch" && a !== "workspace.write",
      );
      grants.push({
        grantId: "grant-expiring",
        version: 1,
        expiresAt,
        resources: { ...clientScope, actions: ["jobs.dispatch", "workspace.write"] },
      });
    }
    row.mint = {
      requestId: row.mintRequestId,
      expiresAt: body.createdAt + 55 * 60000,
      grants,
      ...(executor
        ? { role: "executor", executorId: executor }
        : { role: row.name.endsWith("-export") ? "admin" : "client" }),
    };
    row.mintSha256 = sha256(canonicalJson(row.mint));
    row.issuance = "known";
    row.credential = ref(row.name);
    // Archive/frame facts only. A decryption attempt cannot read this synthetic envelope.
    const envelope = {
      schemaVersion: 1,
      frame: journal.frame(row),
      nonce: Buffer.alloc(12, 1).toString("base64url"),
      ciphertext: Buffer.alloc(32, 2).toString("base64url"),
      tag: Buffer.alloc(16, 3).toString("base64url"),
    };
    custodyRoles[row.name] = envelope;
    row.custodySha256 = sha256(canonicalJson(envelope));
    cleanup.roles.push({
      name: row.name,
      state: "complete",
      credential: row.credential,
      receipt: revocation(row.name),
    });
  }
  body.cleanup = structuredClone(cleanup);
  const custody = {
    schemaVersion: 1,
    sourceCommit: owned.sourceCommit,
    candidateSha256: owned.candidateSha256,
    scope: owned.scope,
    producer: owned.producer,
    jobId: owned.jobId,
    checkedAt: owned.checkedAt,
    body: { roles: custodyRoles },
  };
  const history: SelectionEvidence = {
    schemaVersion: 1,
    mode: "performed",
    sourceCommit: final.deployment.sourceCommit,
    candidateSha256: loaded.hash,
    reviewedTarget: final.target,
    phases,
    executorIds,
    cases,
    cleanup: structuredClone(cleanup),
    ...control,
    ...("cutover" in control ? { providerCheckpoints: true } : {}),
    resources: {
      agentId,
      workspaceId,
      agentRequestId: stableReleaseAgentRequestId,
      agentName: "selection-acceptance",
      workspaceRequestId: body.workspaceRequestId,
      model: reviewedModel,
      retention: {
        workspaceId,
        retainedLimit: freeRetainedVersions,
        currentRevision: "r6",
        revisions: versions.map((version, index) => {
          const binding = present(workspaces[index]).observation.binding,
            receipt = receipts[index - 1];
          return {
            version,
            label: present(selectionLedgerLabels[index]),
            revision: binding.revision,
            manifestHash: binding.manifestHash,
            bindingVersion: binding.bindingVersion,
            baseRevision: receipt?.baseRevision ?? null,
            commitId: receipt?.commitId ?? null,
            commitDigest: receipt?.commitDigest ?? null,
            receiptSha256: receipt ? sha256(canonicalJson(receipt)) : null,
          };
        }),
      },
    },
  };
  assertSelectionEvidence(history, final.deployment);
  const ledger: string[] = [];
  const readFault: { receipt: boolean; file: boolean; replay?: ReplayFault } = {
    receipt: false,
    file: false,
  };
  const replayCursors: { after: number; limit: number }[] = [];
  const call = async ({
    operationId,
    path,
    query,
  }: {
    operationId: string;
    path: Record<string, string>;
    query: Record<string, unknown>;
  }) => {
    ledger.push(operationId);
    const proof = cases.find((proof) => proof.conversationId === path.id);
    switch (operationId) {
      case "getConfiguration":
        return configuration;
      case "describeTask":
        return cases.find((proof) => proof.task.taskId === path.id)?.task;
      case "getConversation":
        return { conversation: { conversationId: proof?.conversationId, agentId } };
      case "getWorkspaceManifest": {
        const workspace = present(
          workspaces.find(({ observation }) => observation.binding.revision === query.revision),
        );
        return {
          workspaceId,
          revision: query.revision,
          manifestHash: workspace.observation.binding.manifestHash,
          manifest: workspace.manifest,
        };
      }
      case "describeJob":
        return cases.find(({ job }) => job?.jobId === path.id)?.job;
      case "getCommitReceipt": {
        const receipt = receipts.find(({ commitId }) => commitId === path.commitId);
        return readFault.receipt ? { ...receipt, commitDigest: sha256("other receipt") } : receipt;
      }
      case "replayEvents": {
        assert.ok(proof && typeof query.after === "number" && typeof query.limit === "number");
        replayCursors.push({ after: query.after, limit: query.limit });
        const stagedRefusal = proof.name === "stale-revision";
        return selectionReplayPage(
          proof,
          query.after,
          query.limit,
          stagedRefusal ? 102 : undefined,
          stagedRefusal ? readFault.replay : undefined,
        );
      }
      case "describeWorkspace":
        return present(workspaces.at(-1)).observation.binding;
      default:
        assert.fail(`Unexpected operation: ${operationId}`);
    }
  };
  const port: Pick<RoleContext, "call" | "readWorkspaceFile"> = {
    call: call as RoleContext["call"],
    async readWorkspaceFile(id, revision, path) {
      ledger.push("readWorkspaceFile");
      assert.equal(id, workspaceId);
      assert.equal(path, "notes.txt");
      const workspace = workspaces.find(
        ({ observation }) => observation.binding.revision === revision,
      );
      assert.ok(workspace);
      return readFault.file ? Buffer.alloc(workspace.bytes.length) : workspace.bytes;
    },
  };
  return { history, owned, custody, cleanup, port, ledger, readFault, replayCursors };
}
