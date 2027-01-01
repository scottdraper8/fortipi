import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { promises as fs } from "node:fs";
import { cp, mkdir, rm } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { performance } from "node:perf_hooks";
import { setTimeout as delay } from "node:timers/promises";
import { pathToFileURL } from "node:url";
import { isDeepStrictEqual, types as utilTypes } from "node:util";
import { Ajv2020 } from "ajv/dist/2020.js";
import type {
  ConnectionStatus,
  FortiPiClient,
  Subscription,
} from "../packages/fortipi-client/dist/node.js";
import {
  type AdmissionReceipt,
  type CommitReceipt,
  type Configuration,
  type ControlReceipt,
  type ConversationProjection,
  type CredentialMint,
  type CredentialRef,
  type DurableEvent,
  type ExecutionIdentity,
  errorStatuses,
  type Job,
  type JobCommitted,
  type Manifest,
  type MessageSubmit,
  manifestDigest,
  type OperationRequest,
  type OperationValue,
  type ResourceScope,
  type RevocationComplete,
  routeCatalog,
  schemaRefs,
  schemaRegistry,
  type Task,
  type TicketIdentity,
  type UploadBegin,
  type UploadCommit,
  type WorkspaceBinding,
  type WorkspaceLeaseAcquire,
  type WorkspaceLeaseReleaseReceipt,
  type WorkspaceOperationLease,
  wireLimits,
} from "../packages/fortipi-contract/dist/index.js";
import { immutableIdentity } from "../packages/fortipi-executor/dist/policy.js";
import {
  deviceReadRequests,
  type OriginalWriterRelease,
  observeOriginalWriterLeaseRelease,
} from "../tests/clients/live-device.ts";
import {
  assertOriginalSelectionNativePeer,
  type NativeSelectionClose,
  openSelectionNativePeer,
} from "../tests/clients/live-execution-controls.ts";
import {
  emptySelectionScope,
  type NativeTarget,
  rawObject,
  type SelectionCase,
  type SelectionTranscript,
  selectionAttempt,
  selectionCases,
  selectionExport,
  selectionExportScope,
} from "../tests/clients/live-selection-tools.ts";
import type { RecoveryWorkspaceCanary } from "../tests/clients/platform-recovery.ts";
import {
  CoordinatorHttpFailure,
  cleanupRetryDirective,
  type IssuedRole,
  RoleContext,
} from "../tests/clients/roles.ts";
import type { Installed } from "../tests/distribution/install.ts";
import {
  assertApplicationAuthorityOnly,
  assertProviderAuthorityOnly,
} from "./credential-authority.ts";
import {
  assertApplicationDeploymentCheckpoint,
  assertTarget,
  authenticateApplicationDeployment,
  operateDeployment,
  type TargetDescriptor,
} from "./deploy-smoke.ts";
import {
  authorizeCurrentDeviceJob,
  type CurrentDeviceJobContext,
  currentDeviceJobContext,
  type DeviceJobObservation,
  type DevicePhaseArtifact,
  type DevicePhaseRequest,
  deviceTargetIdentitySha256,
  type LoadedDeviceCandidate,
  readDevicePhaseArtifact,
  readSelectionCleanupArtifact,
  readSelectionOwnershipArtifacts,
} from "./device-phase-artifacts.ts";
import {
  type LiveDeviceCustodyEnvelope,
  type LiveDeviceCustodyFrame,
  openLiveDeviceRole,
  sealLiveDeviceRole,
} from "./live-device-custody.ts";
import { findReference, initial } from "./live-device-evidence.ts";
import { loadLiveDeviceInstallation } from "./live-device-installation.ts";
import { assertCutoverReceipt, type CutoverReceipt } from "./live-infrastructure-identity.ts";
import {
  completeRecoveryProviderPhase,
  type PostCutoverRecoveryDraft,
  type PostCutoverRecoveryIntent,
  type PostCutoverRecoveryReceipt,
  type RecoveryCheckpoint,
  type RecoveryPhaseAObservation,
  type RecoveryProviderPhaseObservation,
} from "./post-cutover-deploy-recovery.ts";
import {
  assertPostCutoverRecoveryControl,
  recoveryCheckpointEvidenceSha256,
} from "./post-cutover-recovery-evidence.ts";
import { childEnvironment, execute } from "./prepare-release.ts";
import {
  type AuthenticatedLiveClaim,
  assertSelectionWorkspaceLedger,
  freeRetainedVersions,
  type ReleaseCaller,
  type ReviewedModel,
  readOnlyReleaseCaller,
  releaseAgentCreateBody,
  releaseCapacityBytes,
  releaseWorkspaceRequestId,
  runSelectionResourceSetup,
  type SelectionWorkspaceLedger,
  stableReleaseAgentRequestId,
} from "./release-resource-identities.ts";
import {
  checkSelectionInspectPrefix,
  readSelectionCaseClosureWindow,
} from "./selection-case-closure.ts";
import { storeSelectionRevocationCapture } from "./selection-revocation-capture-storage.ts";
import {
  type ArtifactReference,
  assertDeployment,
  assertProducer,
  canonicalJson,
  cliArgs,
  type DeploymentIdentity,
  githubRequest,
  isProtectedArtifactDirectory,
  object,
  type Producer,
  REPOSITORY_ID,
  readJson,
  readProofBundle,
  regularBytes,
  saveJson,
  sha256,
  string,
  verifyPayload,
  verifyProducer,
} from "./verify-release-gates.ts";

const failure =
  "LIVE selection acceptance unavailable or inconsistent; qualification remains blocked";
const stable = ({ checkedAt: _time, ...value }: DeploymentIdentity) => value;
const roleNames = [
  "writer",
  "peer-a",
  "peer-b",
  ...selectionCases.flatMap((name) => [`${name}-client`, `${name}-export`]),
] as const;

const ajv = new Ajv2020({ strict: true, validateFormats: false });
for (const schema of Object.values(schemaRegistry)) ajv.addSchema(schema);
const validators = new Map<string, ReturnType<typeof ajv.compile>>();
function wire(name: string, value: unknown) {
  let valid = validators.get(name);
  if (!valid) {
    valid = ajv.compile({ $ref: schemaRefs[name as keyof typeof schemaRefs] });
    validators.set(name, valid);
  }
  assert.ok(valid(value), failure);
}
export interface SelectionOwnedRole {
  name: string;
  issuance: "not-attempted" | "unknown" | "known";
  mintRequestId: string;
  revokeRequestId: string;
  mint?: CredentialMint;
  credential?: CredentialRef;
  mintSha256?: string;
  custodySha256?: string;
}
export interface SelectionStage {
  owner: string;
  workspaceId: string;
  acquire: WorkspaceLeaseAcquire;
  releaseRequestId: string;
  lease?: WorkspaceOperationLease;
  begin?: UploadBegin;
  uploadId?: string;
  commit?: UploadCommit;
  receipt?: CommitReceipt;
  released?: true;
  terminal?: "committed" | "aborted";
  renewals?: {
    requestId: string;
    lease: WorkspaceOperationLease;
    result?: WorkspaceOperationLease;
  }[];
}
export interface SelectionOwnedAdmission {
  name: SelectionCase;
  turn: "inspect" | "dispatch";
  conversationId: string;
  input: MessageSubmit;
  cancelRequestId: string;
  clientCredential: CredentialRef;
  state: "unknown" | "known";
  receipt?: AdmissionReceipt;
  task?: Task;
}
export interface SelectionSetupAttempt {
  operation: "createConversation";
  case: SelectionCase;
  attempt: number;
  startedAt: string;
  completedAt?: string;
  category: "pending" | "success" | "http" | "transport";
  outcome: "unknown" | "success" | "retryable-failure" | "terminal-failure";
  status: number | null;
  code: "rate_limited" | "unavailable" | null;
  retryAfterMs: number | null;
}
const selectionSetupStages = [
  "phase-a-rollout",
  "list-models",
  "select-model",
  "create-agent",
  "create-workspace",
  "create-conversations",
  "prepare-writer",
  "register-executors",
  "exercise-routing",
  "phase-b-rollout",
  "phase-f-rollout",
  "verify-selection",
  "cleanup",
  "finalize",
  "complete",
] as const;
export type SelectionSetupStage = (typeof selectionSetupStages)[number];
export const selectionEvidenceCases: readonly SelectionCase[] = [
  "preferred-a",
  "preferred-b",
  "override-a",
  "stale-revision",
  "expired-grant",
  "stale-executor",
];
const originalSelectionCaseOrder = [...selectionEvidenceCases];
const selectionAdmissionLimit = selectionEvidenceCases.length * 2,
  selectionExportLimit = selectionEvidenceCases.length * 3;
export function selectionCaseCommand(name: SelectionCase | "cached-attempt") {
  return `printf '%s\\n' '${name}-verified' >> notes.txt && cat notes.txt`;
}
function selectionCaseRefusal(name: SelectionCase): SelectionCaseProof["expected"]["refusal"] {
  switch (name) {
    case "stale-revision":
      return "Workspace base changed";
    case "expired-grant":
    case "stale-executor":
      return "No currently eligible configured target accepts these tool arguments";
    default:
      return undefined;
  }
}
export function selectionCasePrompts(_name: SelectionCase) {
  return {
    inspect:
      "Call fortipi_context exactly once with tool set to shell to inspect the configured workspaceId, baseRevision and both eligible local devices. Remember the exact workspaceId, baseRevision, routing and targets for the next turn. Do not call fortipi_dispatch or change any file yet.",
  };
}
type SelectionDispatchContext = "historical" | "staged" | "recovery";
type SelectionAttemptExpectation = Parameters<typeof selectionAttempt>[1];
type SelectionDispatchMode = SelectionAttemptExpectation["mode"];
function selectionDispatchMode(
  name: SelectionCase,
  context: SelectionDispatchContext,
): SelectionDispatchMode {
  switch (name) {
    case "preferred-a":
      return context === "historical" ? "omitted" : "explicit";
    case "preferred-b":
      return "omitted";
    case "override-a":
    case "stale-revision":
    case "expired-grant":
    case "stale-executor":
      return "explicit";
  }
}
export function selectionDispatchContract(name: SelectionCase, context: SelectionDispatchContext) {
  const mode = selectionDispatchMode(name, context);
  return { mode, prompt: (value: unknown) => selectionDispatchPrompt(name, value, mode) };
}
function selectionDispatchPrompt(name: SelectionCase, value: unknown, mode: SelectionDispatchMode) {
  const dispatch = object(value),
    explicit = mode === "explicit";
  assert.deepEqual(
    Object.keys(dispatch).sort(),
    [
      "arguments",
      "baseRevision",
      "capabilities",
      "tool",
      "workspaceId",
      ...(explicit ? ["target"] : []),
    ].sort(),
  );
  assert.equal(dispatch.tool, "shell");
  assert.deepEqual(dispatch.capabilities, ["shell"]);
  assert.ok(typeof dispatch.workspaceId === "string" && dispatch.workspaceId.length > 0);
  assert.ok(typeof dispatch.baseRevision === "string" && dispatch.baseRevision.length > 0);
  assert.equal(object(dispatch.arguments).command, selectionCaseCommand(name));
  if (explicit) object(dispatch.target);
  else assert.equal(dispatch.target, undefined);
  const refusal = name.startsWith("stale-") || name === "expired-grant";
  return `Do not call fortipi_context again. Call fortipi_dispatch exactly once with these exact arguments: ${canonicalJson(dispatch)}. ${refusal ? "After the expected refusal, report it without retrying or calling any further tool." : "Wait for the human decision and task completion, then report the result without calling any further tool."} Leave every other file unchanged.`;
}
const selectionSetupSteps = [
  "enter-stage",
  "mint-client-role",
  "mint-export-role",
  "discover-executors",
  "read-conversation",
  "subscribe",
  "read-workspace",
  "inspect-turn",
  "revision-intervention",
  "executor-intervention",
  "expiry-intervention",
  "dispatch-turn",
  "await-approval",
  "approve",
  "native-execution",
  "await-task",
  "project-tools",
  "export-transcript",
  "settle-peers",
  "snapshot-peers",
  "verify-phase-transition",
  "verify-client-roles",
  "verify-task",
  "verify-transcript",
  "verify-job",
  "verify-workspace",
  "verify-events",
  "verify-final-workspace",
] as const;
export type SelectionSetupStep = (typeof selectionSetupSteps)[number];
const selectionJournalSteps = [
  "validate",
  "sanitize",
  "clone",
  "persist",
  "persist-custody",
  "persist-ownership",
] as const;
export type SelectionJournalStep = (typeof selectionJournalSteps)[number];
const selectionJournalCodes = [
  "ERR_ASSERTION",
  "DataCloneError",
  "EACCES",
  "EBUSY",
  "EIO",
  "EMFILE",
  "ENFILE",
  "ENOENT",
  "ENOSPC",
  "EPERM",
] as const;
export type SelectionJournalCode = (typeof selectionJournalCodes)[number];
const domExceptionName = Object.getOwnPropertyDescriptor(DOMException.prototype, "name")?.get;
const selectionVerificationSteps: readonly SelectionSetupStep[] = [
  "verify-client-roles",
  "verify-task",
  "verify-transcript",
  "verify-job",
  "verify-workspace",
  "verify-events",
  "verify-final-workspace",
];
const positiveSelectionCases: readonly SelectionCase[] = [
  "preferred-a",
  "preferred-b",
  "override-a",
];
function assertCaseSetupStep(
  stage: "exercise-routing" | "verify-selection",
  setupCase: SelectionCase,
  step: SelectionSetupStep,
) {
  const commonRouting: readonly SelectionSetupStep[] = [
      "mint-client-role",
      "mint-export-role",
      "discover-executors",
      "read-conversation",
      "subscribe",
      "read-workspace",
      "snapshot-peers",
      "inspect-turn",
      "dispatch-turn",
      "await-task",
      "project-tools",
      "export-transcript",
    ],
    allowed = new Set<SelectionSetupStep>();
  if (stage === "verify-selection") {
    for (const value of selectionVerificationSteps) allowed.add(value);
    if (!positiveSelectionCases.includes(setupCase)) allowed.delete("verify-job");
    if (setupCase !== "stale-executor") allowed.delete("verify-final-workspace");
  } else {
    for (const value of commonRouting) allowed.add(value);
    if (positiveSelectionCases.includes(setupCase)) {
      allowed.add("await-approval");
      allowed.add("approve");
      allowed.add("native-execution");
      allowed.add("settle-peers");
    } else {
      allowed.add("inspect-turn");
      if (setupCase === "stale-revision") allowed.add("revision-intervention");
      if (setupCase === "stale-executor") {
        allowed.add("executor-intervention");
        allowed.add("settle-peers");
      }
      if (setupCase === "expired-grant") allowed.add("expiry-intervention");
    }
  }
  assert.ok(allowed.has(step));
}
export interface SelectionSetupFailure {
  stage: SelectionSetupStage;
  case?: SelectionCase | null;
  step?: SelectionSetupStep | null;
  category: "coordinator" | "local";
  operationId: string | null;
  status: number | null;
  code: string | null;
  retryable: boolean | null;
  retryAfterMs: number | null;
  journalStep?: SelectionJournalStep | null;
  journalCode?: SelectionJournalCode | null;
}
export interface SelectionSetupObservation {
  kind: "task-terminal-before-approval";
  taskState: "completed" | "failed" | "interrupted" | "cancelled";
  committedToolMessages: number;
  approvalRequested: false;
  jobObserved: boolean;
}
export interface SelectionOwnership {
  schemaVersion: 1;
  sourceCommit: string;
  candidateSha256: string;
  scope: string;
  producer: DeviceJobObservation["producer"];
  jobId: number;
  checkedAt: string;
  body: {
    mode: "perform" | "verify-existing";
    createdAt: number;
    issuanceDeployment?: DeploymentIdentity;
    reviewedTarget: TargetDescriptor;
    reviewedTargetSha256: string;
    executorIds: [string, string];
    agentRequestId: string;
    workspaceRequestId: string;
    reviewedModel?: ReviewedModel;
    conversationRequestIds: Record<SelectionCase, string>;
    agentId?: string;
    workspaceId?: string;
    conversations: Partial<Record<SelectionCase, string>>;
    setupAttempts?: SelectionSetupAttempt[];
    setupStage?: SelectionSetupStage;
    setupCase?: SelectionCase | null;
    setupStep?: SelectionSetupStep | null;
    setupFailure?: SelectionSetupFailure;
    setupObservation?: SelectionSetupObservation;
    cleanupIntentAt?: string;
    phases: {
      phase: "a" | "b" | "f";
      target: TargetDescriptor;
      intentAt: string;
      deployment?: DeploymentIdentity;
    }[];
    roles: SelectionOwnedRole[];
    stages: SelectionStage[];
    jobs: { conversationId: string; jobId: string; taskId: string; cancelRequestId: string }[];
    admissions: SelectionOwnedAdmission[];
    exports: {
      conversationId: string;
      requestId: string;
      operationId?: string;
      exportCredential?: CredentialRef;
    }[];
    executorRevocations: { target: NativeTarget; requestId: string; receipt?: unknown }[];
    nativeClosure: "not-started" | "running" | "closed" | "unknown";
    cleanup?: SelectionCleanup;
  };
}
export interface SelectionCleanup {
  schemaVersion: 1;
  state: "complete" | "blocked";
  roles: {
    name: string;
    state: "complete" | "unknown" | "not-issued";
    credential?: CredentialRef;
    receipt?: unknown;
  }[];
  stages: { index: number; state: "complete" | "unknown" }[];
  jobs: { jobId: string; state: "complete" | "unknown" }[];
  admissions: {
    name: SelectionCase;
    turn: "inspect" | "dispatch";
    clientRequestId: string;
    state: "complete" | "unknown";
    task?: Task;
    control?: ControlReceipt;
  }[];
  executors: {
    target: NativeTarget;
    state: "complete" | "unknown" | "not-issued";
    receipt?: unknown;
  }[];
  finalDeployment?: DeploymentIdentity;
}
function assertCompletedSelection(body: SelectionOwnership["body"]) {
  assert.ok(body.agentId && body.workspaceId);
  assert.ok(body.cleanupIntentAt && !Number.isNaN(Date.parse(body.cleanupIntentAt)));
  for (const name of selectionCases) assert.ok(body.conversations[name]);
  assertDeployment(body.issuanceDeployment);
  assert.ok(body.cleanup);
  const cleanup = body.cleanup;
  assert.equal(cleanup.schemaVersion, 1);
  assert.equal(cleanup.state, "complete");
  assertDeployment(cleanup.finalDeployment);
  assert.equal(cleanup.roles.length, body.roles.length);
  assert.equal(cleanup.stages.length, body.stages.length);
  assert.equal(cleanup.jobs.length, body.jobs.length);
  assert.equal(cleanup.admissions.length, body.admissions.length);
  assert.equal(cleanup.executors.length, body.executorRevocations.length);
  for (const [index, row] of cleanup.roles.entries()) {
    const owned = body.roles[index];
    assert.ok(owned);
    assert.ok(owned.issuance === "known" || owned.issuance === "not-attempted");
    assert.equal(row.name, owned.name);
    assert.equal(row.state, owned.issuance === "not-attempted" ? "not-issued" : "complete");
    if (owned.issuance === "known") assert.deepEqual(row.credential, owned.credential);
  }
  for (const [index, row] of cleanup.stages.entries()) {
    assert.equal(row.index, index);
    assert.equal(row.state, "complete");
  }
  for (const [index, row] of cleanup.jobs.entries()) {
    assert.equal(row.jobId, body.jobs[index]?.jobId);
    assert.equal(row.state, "complete");
  }
  for (const [index, row] of cleanup.admissions.entries()) {
    const owned = body.admissions[index];
    assert.ok(owned);
    assert.equal(row.name, owned.name);
    assert.equal(row.turn, owned.turn);
    assert.equal(row.clientRequestId, owned.input.clientRequestId);
    assert.equal(row.state, "complete");
    assert.ok(row.task && ["completed", "cancelled", "failed"].includes(row.task.status.state));
  }
  for (const [index, row] of cleanup.executors.entries()) {
    const owned = body.executorRevocations[index],
      role = body.roles.find((candidate) => candidate.name === (index === 0 ? "peer-a" : "peer-b"));
    assert.ok(owned && role);
    assert.ok(role.issuance === "known" || role.issuance === "not-attempted");
    assert.deepEqual(row.target, owned.target);
    assert.equal(row.state, role.issuance === "not-attempted" ? "not-issued" : "complete");
  }
  assert.equal(body.nativeClosure, "closed");
  assert.equal(body.phases.length, 3);
  assert.deepEqual(
    body.phases.map((phase) => phase.phase),
    ["a", "b", "f"],
  );
  for (const phase of body.phases) assertDeployment(phase.deployment);
  assert.deepEqual(cleanup.finalDeployment, body.phases[2]?.deployment);
}
export interface SelectionCaseProof {
  name: SelectionCase;
  agentId: string;
  conversationId: string;
  admission: AdmissionReceipt;
  task: Task;
  admittedAt: number;
  admittedEventSeq: number;
  inspectAdmission?: AdmissionReceipt;
  prompts: string[];
  before: RecoveryWorkspaceCanary;
  after: RecoveryWorkspaceCanary;
  selected: NativeTarget;
  expected: Parameters<typeof selectionAttempt>[1];
  calls: ReturnType<typeof selectionAttempt>;
  job?: Job;
  receipt?: CommitReceipt;
  intervention?:
    | { kind: "revision"; receipt: CommitReceipt }
    | { kind: "executor"; target: NativeTarget; receipt: unknown }
    | { kind: "expiry"; expiresAt: number; credential: CredentialRef };
  exportOperationId: string;
  native: unknown[];
  events: DurableEvent[];
  nativeWrite?: { jobId: string; executionId: string; size: number; sha256: string };
}
export interface RecoverySelectionPartial {
  schemaVersion: 1;
  recoveryId: string;
  cases: SelectionCaseProof[];
  resources: NonNullable<SelectionEvidence["resources"]>;
  cleanup: SelectionCleanup;
  phaseB: DeploymentIdentity;
}
export interface StagedSelectionPlan {
  schemaVersion: 1;
  sourceCommit: string;
  candidateSha256: string;
  identities: SelectionOwnershipRequestIdentities;
}
export interface StagedSelectionProviderCheckpoint {
  schemaVersion: 1;
  phase: "a" | "b" | "f" | "sole" | "verify";
  sourceCommit: string;
  candidateSha256: string;
  target: TargetDescriptor;
  deployment: DeploymentIdentity;
  cli: unknown;
}
export interface StagedSelectionPartial {
  schemaVersion: 1;
  cases: SelectionCaseProof[];
  resources: NonNullable<SelectionEvidence["resources"]>;
  cleanup: SelectionCleanup;
  phaseB: DeploymentIdentity;
}

export interface SelectionEvidence {
  schemaVersion: 1;
  mode: "performed";
  sourceCommit: string;
  candidateSha256: string;
  reviewedTarget: TargetDescriptor;
  executorIds: [string, string];
  phases: { phase: "a" | "b" | "f"; target: TargetDescriptor; deployment: DeploymentIdentity }[];
  cases: SelectionCaseProof[];
  cleanup: SelectionCleanup;
  cutover?: CutoverReceipt;
  recovery?: PostCutoverRecoveryDraft | PostCutoverRecoveryReceipt;
  providerCheckpoints?: true;
  resources?: {
    agentRequestId: typeof stableReleaseAgentRequestId;
    agentName: "selection-acceptance";
    model: ReviewedModel;
    agentId: string;
    workspaceRequestId: string;
    workspaceId: string;
    retention: SelectionWorkspaceLedger;
  };
  original?: { initial: ArtifactReference; cleanup: ArtifactReference };
}

function stableRecoveryIntent(intent: PostCutoverRecoveryIntent) {
  const {
    runAttempt: _runAttempt,
    producer: _producer,
    producerJobId: _producerJobId,
    recordedAt: _recordedAt,
    ...stable
  } = intent;
  return stable;
}

export function rebindRestoredRecoveryDraft(input: {
  restored: PostCutoverRecoveryDraft;
  intent: PostCutoverRecoveryIntent;
  producer: Producer;
  producerJobId: number;
}): PostCutoverRecoveryDraft {
  assert.deepEqual(input.restored.producer, input.restored.intent.producer);
  assert.equal(input.restored.producerJobId, input.restored.intent.producerJobId);
  assert.deepEqual(input.producer, input.intent.producer);
  assert.equal(input.producerJobId, input.intent.producerJobId);
  assert.deepEqual(stableRecoveryIntent(input.restored.intent), stableRecoveryIntent(input.intent));
  const { stateArtifact: _stateArtifact, ...restored } = input.restored;
  return {
    ...restored,
    producer: input.producer,
    producerJobId: input.producerJobId,
    intent: input.intent,
    checkpoints: input.restored.checkpoints.map(({ artifact: _artifact, ...checkpoint }) =>
      checkpoint.state === "intent-uploaded"
        ? {
            ...checkpoint,
            evidenceSha256: recoveryCheckpointEvidenceSha256("intent-uploaded", {
              intent: { ...input.intent },
            }),
          }
        : checkpoint,
    ),
  };
}
function selectionRetentionRevision(
  version: 2 | 3 | 4 | 5 | 6,
  label: "seed" | "preferred-a" | "preferred-b" | "override-a" | "stale-revision",
  workspace: RecoveryWorkspaceCanary,
  receipt: CommitReceipt,
): SelectionWorkspaceLedger["revisions"][number] {
  assert.equal(receipt.workspaceId, workspace.binding.workspaceId);
  assert.equal(receipt.revision, workspace.binding.revision);
  assert.equal(receipt.manifestHash, workspace.binding.manifestHash);
  return {
    version,
    label,
    revision: receipt.revision,
    manifestHash: receipt.manifestHash,
    bindingVersion: workspace.binding.bindingVersion,
    baseRevision: receipt.baseRevision,
    commitId: receipt.commitId,
    commitDigest: receipt.commitDigest,
    receiptSha256: sha256(canonicalJson(receipt)),
  };
}

export async function assertFreshSelectionWorkspace(binding: WorkspaceBinding, manifest: Manifest) {
  assert.deepEqual(manifest.entries, []);
  assert.equal(await manifestDigest(manifest), binding.manifestHash);
}

type SelectionCaseOutcome =
  | { jobId: string; receiptSha256: string }
  | { refusal: NonNullable<SelectionCaseProof["expected"]["refusal"]> };
type SelectionCaseObservation = {
  name: SelectionCase;
  conversationId: string;
  taskId: string;
  before: RecoveryWorkspaceCanary["files"];
  after: RecoveryWorkspaceCanary["files"];
} & SelectionCaseOutcome;

export interface SelectionReadOnlyObservation {
  schemaVersion: 1;
  providerDeploymentId: string;
  workerVersionId: string;
  casesSha256: string;
  checkedAt: string;
  cases: SelectionCaseObservation[];
}

export interface SelectionAcceptanceData {
  history: SelectionEvidence;
  observation: SelectionReadOnlyObservation;
  observedDeployment: DeploymentIdentity;
  initial: ArtifactReference;
  cleanup: ArtifactReference;
  /** Authenticated original live claim sidecar consumed by verify-existing. */
  originalLiveClaims?: AuthenticatedLiveClaim[];
  /** Retained device revision ledger. Verify-existing fresh-reads it and must not infer missing rows. */
  releaseLedger?: unknown;
}
export function assertSelectionAcceptanceData(
  value: unknown,
  current: DeploymentIdentity,
): asserts value is SelectionAcceptanceData {
  const data = rawObject(
    value,
    ["history", "observation", "observedDeployment", "initial", "cleanup"],
    ["originalLiveClaims", "releaseLedger"],
  );
  assertSelectionEvidence(data.history, current);
  assertDeployment(data.observedDeployment);
  assert.deepEqual(stable(data.observedDeployment), stable(current));
  assertSelectionReadOnlyObservation(data.observation, data.observedDeployment, data.history);
}
export function selectionTarget(final: TargetDescriptor, ranked: string[]): TargetDescriptor {
  assertTarget(final);
  assert.equal(final.backend, "free");
  assert.ok(ranked.length === 2 && new Set(ranked).size === 2);
  for (const id of ranked) assert.match(id, /^[a-zA-Z0-9_-]{1,128}$/);
  const target = structuredClone(final),
    operator = object(target.operator),
    runtime = object(operator.runtime);
  runtime.routing = { kind: "prefer-local", targetIds: ranked };
  assertTarget(target);
  return target;
}
function projectVerifySelectionCleanup(ownership: SelectionOwnership): SelectionCleanup {
  assert.equal(ownership.body.mode, "verify-existing");
  assertSelectionCleanupIntent(ownership);
  const deployment = ownership.body.issuanceDeployment;
  assertDeployment(deployment);
  return {
    schemaVersion: 1,
    state: "complete",
    roles: roleNames.map((name) => ({ name, state: "not-issued" })),
    stages: [],
    jobs: [],
    admissions: [],
    executors: [],
    finalDeployment: deployment,
  };
}

function assertVerifySelectionOwnership(ownership: SelectionOwnership) {
  const { body } = ownership;
  assertProducer(ownership.producer);
  assert.ok(Number.isSafeInteger(ownership.jobId) && ownership.jobId > 0);
  assert.ok(!Number.isNaN(Date.parse(ownership.checkedAt)));
  assert.ok(
    body.setupStage &&
      ["verify-selection", "cleanup", "finalize", "complete"].includes(body.setupStage),
  );
  assert.notEqual(body.setupCase, undefined);
  assert.notEqual(body.setupStep, undefined);
  for (const field of ["setupAttempts", "setupObservation", "reviewedModel"] as const)
    assert.ok(!Object.hasOwn(body, field));
  for (const field of [
    "phases",
    "stages",
    "jobs",
    "admissions",
    "exports",
    "executorRevocations",
  ] as const)
    assert.deepEqual(body[field], []);
  assert.equal(body.nativeClosure, "not-started");
  assertDeployment(body.issuanceDeployment);
  const deployment = body.issuanceDeployment,
    declared = object(object(body.reviewedTarget.operator).deployment);
  assert.equal(deployment.sourceCommit, ownership.sourceCommit);
  assert.equal(deployment.candidateSha256, ownership.candidateSha256);
  assert.equal(deployment.origin, declared.origin);
  assert.equal(deployment.workerName, declared.name);
  assert.equal(deployment.slot, body.reviewedTarget.slot ?? "production");
  assert.equal(deployment.accountBindingSha256, body.reviewedTarget.accountBindingSha256);
  assert.equal(body.reviewedTarget.backend, "free");
  assert.equal(deployment.backend, body.reviewedTarget.backend);

  const coordinates = rawObject(body.conversationRequestIds, [...selectionCases]);
  const conversations = rawObject(body.conversations, [...selectionCases]);
  for (const id of [body.agentId, body.workspaceId, ...Object.values(conversations)])
    assert.match(string(id), /^[a-zA-Z0-9_-]{1,128}$/);
  assert.equal(new Set(Object.values(conversations)).size, selectionCases.length);
  const requests = [body.agentRequestId, body.workspaceRequestId, ...Object.values(coordinates)];
  assert.ok(Array.isArray(body.roles) && body.roles.length === roleNames.length);
  for (const [index, role] of body.roles.entries()) {
    rawObject(role, ["name", "issuance", "mintRequestId", "revokeRequestId"]);
    assert.equal(role.name, roleNames[index]);
    assert.equal(role.issuance, "not-attempted");
    requests.push(role.mintRequestId, role.revokeRequestId);
  }
  for (const id of requests)
    assert.match(
      string(id),
      /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/,
    );
  assert.equal(new Set(requests).size, requests.length);
  if (
    body.cleanup !== undefined ||
    body.setupStage === "finalize" ||
    body.setupStage === "complete"
  )
    assert.deepEqual(body.cleanup, projectVerifySelectionCleanup(ownership));
}

export function assertSelectionOwnership(value: unknown): asserts value is SelectionOwnership {
  const row = rawObject(value, [
    "schemaVersion",
    "sourceCommit",
    "candidateSha256",
    "scope",
    "producer",
    "jobId",
    "checkedAt",
    "body",
  ]);
  assert.equal(row.schemaVersion, 1);
  assert.match(string(row.sourceCommit), /^[a-f0-9]{40}$/);
  assert.match(string(row.candidateSha256), /^[a-f0-9]{64}$/);
  const body = rawObject(
    row.body,
    [
      "mode",
      "createdAt",
      "reviewedTarget",
      "reviewedTargetSha256",
      "executorIds",
      "agentRequestId",
      "workspaceRequestId",
      "conversationRequestIds",
      "conversations",
      "phases",
      "roles",
      "stages",
      "jobs",
      "admissions",
      "exports",
      "executorRevocations",
      "nativeClosure",
    ],
    [
      "agentId",
      "workspaceId",
      "cleanup",
      "issuanceDeployment",
      "setupAttempts",
      "setupStage",
      "setupCase",
      "setupStep",
      "setupFailure",
      "setupObservation",
      "cleanupIntentAt",
      "reviewedModel",
    ],
  );
  assertTarget(body.reviewedTarget);
  assert.ok(body.mode === "perform" || body.mode === "verify-existing");
  assert.ok(
    typeof body.createdAt === "number" &&
      Number.isSafeInteger(body.createdAt) &&
      body.createdAt > 0,
  );
  assert.ok(["not-started", "running", "closed", "unknown"].includes(String(body.nativeClosure)));
  assert.equal(body.reviewedTargetSha256, sha256(canonicalJson(body.reviewedTarget)));
  const ids = body.executorIds;
  assert.ok(Array.isArray(ids) && ids.length === 2 && ids[0] !== ids[1]);
  for (const id of ids) assert.match(id, /^[a-zA-Z0-9_-]{1,128}$/);
  if (body.setupStage !== undefined) {
    assert.ok(
      typeof body.setupStage === "string" &&
        selectionSetupStages.includes(body.setupStage as SelectionSetupStage),
    );
    const hasCase = body.setupCase !== undefined,
      hasStep = body.setupStep !== undefined;
    assert.equal(hasCase, hasStep);
    if (hasCase) {
      const setupCase = body.setupCase as SelectionCase | null,
        setupStep = body.setupStep as SelectionSetupStep | null;
      assert.ok(setupCase === null || selectionCases.includes(setupCase));
      assert.ok(setupStep === null || selectionSetupSteps.includes(setupStep));
      if (body.setupStage === "complete") {
        assert.equal(setupCase, null);
        assert.equal(setupStep, null);
      } else if (body.setupStage === "exercise-routing" || body.setupStage === "verify-selection") {
        assert.equal(setupCase === null, setupStep === "enter-stage");
        if (setupCase !== null) {
          assert.notEqual(setupStep, null);
          assertCaseSetupStep(body.setupStage, setupCase, setupStep as SelectionSetupStep);
        }
      } else if (body.setupStage === "phase-b-rollout") {
        assert.equal(setupCase, null);
        assert.ok(setupStep === "enter-stage" || setupStep === "verify-phase-transition");
      } else {
        assert.equal(setupCase, null);
        assert.equal(setupStep, "enter-stage");
      }
    }
  } else {
    assert.equal(body.setupCase, undefined);
    assert.equal(body.setupStep, undefined);
  }
  if (body.cleanupIntentAt !== undefined)
    assert.ok(
      typeof body.cleanupIntentAt === "string" && !Number.isNaN(Date.parse(body.cleanupIntentAt)),
    );
  if (body.cleanup !== undefined) assert.ok(body.cleanupIntentAt);
  if (body.setupStage === "complete") {
    assert.equal(body.setupFailure, undefined);
    assert.equal(body.setupObservation, undefined);
    if (body.mode === "perform")
      assertCompletedSelection(body as unknown as SelectionOwnership["body"]);
  }
  if (body.setupObservation !== undefined) {
    const observation = rawObject(body.setupObservation, [
      "kind",
      "taskState",
      "committedToolMessages",
      "approvalRequested",
      "jobObserved",
    ]);
    assert.equal(observation.kind, "task-terminal-before-approval");
    assert.ok(
      ["completed", "failed", "interrupted", "cancelled"].includes(String(observation.taskState)),
    );
    assert.ok(
      Number.isSafeInteger(observation.committedToolMessages) &&
        (observation.committedToolMessages as number) >= 0 &&
        (observation.committedToolMessages as number) <= 16,
    );
    assert.equal(observation.approvalRequested, false);
    assert.equal(typeof observation.jobObserved, "boolean");
    assert.equal(body.setupStage, "exercise-routing");
    assert.ok(
      typeof body.setupCase === "string" &&
        selectionCases.includes(body.setupCase as SelectionCase),
    );
    assert.equal(body.setupStep, "await-approval");
    assert.ok(body.setupFailure);
  }
  if (body.setupFailure !== undefined) {
    const setupFailure = rawObject(
      body.setupFailure,
      ["stage", "category", "operationId", "status", "code", "retryable", "retryAfterMs"],
      ["case", "step", "journalStep", "journalCode"],
    );
    assert.ok(selectionSetupStages.includes(setupFailure.stage as SelectionSetupStage));
    const hasFailureCase = Object.hasOwn(setupFailure, "case"),
      hasFailureStep = Object.hasOwn(setupFailure, "step");
    assert.equal(hasFailureCase, hasFailureStep);
    assert.equal(body.setupStage, setupFailure.stage);
    if (hasFailureCase) {
      assert.equal(body.setupCase, setupFailure.case);
      assert.equal(body.setupStep, setupFailure.step);
    } else {
      assert.equal(body.setupCase, undefined);
      assert.equal(body.setupStep, undefined);
    }
    assert.notEqual(setupFailure.stage, "complete");
    assert.ok(setupFailure.category === "coordinator" || setupFailure.category === "local");
    assert.ok(
      setupFailure.operationId === null ||
        (typeof setupFailure.operationId === "string" &&
          routeCatalog.some((route) => route.operationId === setupFailure.operationId)),
    );
    assert.ok(
      setupFailure.status === null ||
        (Number.isSafeInteger(setupFailure.status) &&
          (setupFailure.status as number) >= 100 &&
          (setupFailure.status as number) <= 599),
    );
    assert.ok(
      setupFailure.code === null ||
        (typeof setupFailure.code === "string" && Object.hasOwn(errorStatuses, setupFailure.code)),
    );
    assert.ok(setupFailure.retryable === null || typeof setupFailure.retryable === "boolean");
    assert.ok(
      setupFailure.journalStep === undefined ||
        setupFailure.journalStep === null ||
        selectionJournalSteps.includes(setupFailure.journalStep as SelectionJournalStep),
    );
    assert.ok(
      setupFailure.journalCode === undefined ||
        setupFailure.journalCode === null ||
        selectionJournalCodes.includes(setupFailure.journalCode as SelectionJournalCode),
    );
    if (setupFailure.journalCode !== undefined && setupFailure.journalCode !== null)
      assert.ok(setupFailure.journalStep !== undefined && setupFailure.journalStep !== null);
    assert.ok(
      setupFailure.retryAfterMs === null ||
        (Number.isSafeInteger(setupFailure.retryAfterMs) &&
          (setupFailure.retryAfterMs as number) >= 0 &&
          (setupFailure.retryAfterMs as number) <= 300000),
    );
    if (setupFailure.category === "local") {
      assert.equal(setupFailure.operationId, null);
      assert.equal(setupFailure.status, null);
      assert.equal(setupFailure.code, null);
      assert.equal(setupFailure.retryable, null);
      assert.equal(setupFailure.retryAfterMs, null);
    } else {
      assert.notEqual(setupFailure.operationId, null);
      assert.notEqual(setupFailure.status, null);
      assert.ok(setupFailure.journalStep === undefined || setupFailure.journalStep === null);
      assert.ok(setupFailure.journalCode === undefined || setupFailure.journalCode === null);
    }
  }
  if (body.mode === "verify-existing") {
    assertVerifySelectionOwnership(value as SelectionOwnership);
    return;
  }
  if (body.setupAttempts !== undefined) {
    assert.ok(
      Array.isArray(body.setupAttempts) && body.setupAttempts.length <= selectionCases.length * 3,
    );
    const seen = new Set<string>();
    for (const attempt of body.setupAttempts as SelectionSetupAttempt[]) {
      rawObject(
        attempt,
        [
          "operation",
          "case",
          "attempt",
          "startedAt",
          "category",
          "outcome",
          "status",
          "code",
          "retryAfterMs",
        ],
        ["completedAt"],
      );
      assert.equal(attempt.operation, "createConversation");
      assert.ok(selectionCases.includes(attempt.case));
      assert.ok(
        Number.isSafeInteger(attempt.attempt) && attempt.attempt >= 1 && attempt.attempt <= 3,
      );
      assert.ok(!Number.isNaN(Date.parse(attempt.startedAt)));
      if (attempt.completedAt !== undefined)
        assert.ok(!Number.isNaN(Date.parse(attempt.completedAt)));
      assert.ok(["pending", "success", "http", "transport"].includes(attempt.category));
      assert.ok(
        ["unknown", "success", "retryable-failure", "terminal-failure"].includes(attempt.outcome),
      );
      assert.ok(
        attempt.status === null ||
          (Number.isSafeInteger(attempt.status) && attempt.status >= 100 && attempt.status <= 599),
      );
      assert.ok(
        attempt.code === null || attempt.code === "rate_limited" || attempt.code === "unavailable",
      );
      assert.ok(
        attempt.retryAfterMs === null ||
          (Number.isSafeInteger(attempt.retryAfterMs) &&
            attempt.retryAfterMs >= 1 &&
            attempt.retryAfterMs <= 60000),
      );
      assert.equal(attempt.category === "pending", attempt.outcome === "unknown");
      assert.equal(attempt.outcome === "unknown", attempt.completedAt === undefined);
      const key = `${attempt.case}:${attempt.attempt}`;
      assert.ok(!seen.has(key));
      seen.add(key);
    }
  }
  assert.ok(Array.isArray(body.roles) && body.roles.length === roleNames.length);
  assert.deepEqual(
    body.roles.map((r) => r.name),
    roleNames,
  );
  for (const role of body.roles as SelectionOwnedRole[]) {
    rawObject(
      role,
      ["name", "issuance", "mintRequestId", "revokeRequestId"],
      ["mint", "credential", "mintSha256", "custodySha256"],
    );
    assert.ok(["not-attempted", "unknown", "known"].includes(role.issuance));
    if (role.credential) wire("CredentialRef", role.credential);
    assert.equal(role.issuance === "known", role.credential !== undefined);
    assert.equal(role.issuance !== "not-attempted", role.mint !== undefined);
    if (role.mint) {
      wire("CredentialMint", role.mint);
      assert.equal(role.mint.requestId, role.mintRequestId);
      assert.equal(role.mint.expiresAt, body.createdAt + 55 * 60000);
      assert.equal(role.mint.grants.length, role.name === "expired-grant-client" ? 2 : 1);
      assert.equal(role.mintSha256, sha256(canonicalJson(role.mint)));
      for (const grant of role.mint.grants) {
        const resources = grant.resources;
        for (const values of Object.values(resources))
          assert.ok(Array.isArray(values) && !values.includes("*"));
        assert.ok(resources.agentIds.every((id) => id === body.agentId));
        assert.ok(
          resources.conversationIds.every((id) =>
            Object.values(body.conversations as object).includes(id),
          ),
        );
        assert.ok(resources.workspaceIds.every((id) => id === body.workspaceId));
        assert.ok(
          resources.executorIds.every((id) => ids.includes(id)) &&
            resources.backendIds.length === 0,
        );
        if (role.name.endsWith("-export"))
          assert.deepEqual(
            resources,
            selectionExportScope(
              string(body.agentId),
              string((body.conversations as Record<string, string>)[role.name.slice(0, -7)]),
            ),
          );
      }
    }
  }
  assert.ok(Array.isArray(body.executorRevocations) && body.executorRevocations.length === 2);
  for (const [index, revocation] of body.executorRevocations.entries())
    assert.deepEqual(revocation.target, {
      kind: "executor",
      executorId: ids[index],
      generation: 1,
    });
  assert.ok(Array.isArray(body.phases) && body.phases.length <= 3);
  for (const [index, phase] of (body.phases as SelectionOwnership["body"]["phases"]).entries()) {
    assert.equal(phase.phase, ["a", "b", "f"][index]);
    assert.deepEqual(
      phase.target,
      index === 2
        ? body.reviewedTarget
        : selectionTarget(body.reviewedTarget, index === 0 ? ids : [...ids].reverse()),
    );
    if (phase.deployment) assertDeployment(phase.deployment);
  }
  assert.ok(
    Array.isArray(body.stages) &&
      body.stages.length <= 2 &&
      Array.isArray(body.jobs) &&
      body.jobs.length <= 3 &&
      Array.isArray(body.exports) &&
      body.exports.length <= selectionExportLimit,
  );
  const admissions = body.admissions;
  assert.ok(Array.isArray(admissions) && admissions.length <= selectionAdmissionLimit);
  assert.equal(new Set(admissions.map((row) => `${row.name}:${row.turn}`)).size, admissions.length);
  for (const row of admissions as SelectionOwnedAdmission[]) {
    rawObject(
      row,
      ["name", "turn", "conversationId", "input", "cancelRequestId", "clientCredential", "state"],
      ["receipt", "task"],
    );
    assert.ok(selectionCases.includes(row.name));
    assert.ok(row.turn === "dispatch" || row.turn === "inspect");
    assert.equal(row.conversationId, (body.conversations as Record<string, string>)[row.name]);
    wire("MessageSubmit", row.input);
    wire("CredentialRef", row.clientCredential);
    assert.deepEqual(
      row.clientCredential,
      (body.roles as SelectionOwnedRole[]).find((role) => role.name === `${row.name}-client`)
        ?.credential,
    );
    assert.ok(row.state === "unknown" || row.state === "known");
    assert.equal(row.state === "known", row.receipt !== undefined);
    if (row.receipt) wire("AdmissionReceipt", row.receipt);
    if (row.task) {
      wire("Task", row.task);
      assert.equal(row.task.taskId, row.receipt?.taskId);
      assert.equal(row.task.conversationId, row.conversationId);
    }
  }
  for (const stage of body.stages as SelectionStage[]) {
    assert.equal(stage.owner, "writer");
    assert.equal(stage.workspaceId, body.workspaceId);
    wire("WorkspaceLeaseAcquire", stage.acquire);
    if (stage.lease) wire("WorkspaceOperationLease", stage.lease);
    if (stage.begin) wire("UploadBegin", stage.begin);
    if (stage.commit) wire("UploadCommit", stage.commit);
    if (stage.receipt) wire("CommitReceipt", stage.receipt);
  }
}
class SelectionJournalError extends Error {
  readonly journalStep: SelectionJournalStep;
  readonly journalCode: SelectionJournalCode | null;
  constructor(journalStep: SelectionJournalStep, journalCode: SelectionJournalCode | null) {
    super("Selection journal operation unavailable");
    this.name = "SelectionJournalError";
    this.journalStep = journalStep;
    this.journalCode = journalCode;
  }
}
function selectionJournalCode(error: unknown): SelectionJournalCode | null {
  if (!error || (typeof error !== "object" && typeof error !== "function")) return null;
  try {
    if (utilTypes.isProxy(error)) return null;
    const fields = Object.getOwnPropertyDescriptors(error),
      code = fields.code && Object.hasOwn(fields.code, "value") ? fields.code.value : undefined,
      ownName = fields.name && Object.hasOwn(fields.name, "value") ? fields.name.value : undefined,
      brandedName =
        error instanceof DOMException && domExceptionName
          ? Reflect.apply(domExceptionName, error, [])
          : undefined,
      name = typeof ownName === "string" ? ownName : brandedName,
      value = typeof code === "string" ? code : name === "DataCloneError" ? name : undefined;
    return typeof value === "string" &&
      selectionJournalCodes.includes(value as SelectionJournalCode)
      ? (value as SelectionJournalCode)
      : null;
  } catch {
    return null;
  }
}
function selectionJournalError(step: SelectionJournalStep, error: unknown) {
  try {
    if (
      error &&
      (typeof error === "object" || typeof error === "function") &&
      !utilTypes.isProxy(error) &&
      error instanceof SelectionJournalError
    )
      return error;
  } catch {
    // Unsafe exception objects retain only the bounded outer journal step.
  }
  return new SelectionJournalError(step, selectionJournalCode(error));
}
function journalSetupFailure(error: unknown): {
  journalStep: SelectionJournalStep;
  journalCode: SelectionJournalCode | null;
} | null {
  try {
    if (utilTypes.isProxy(error) || !(error instanceof SelectionJournalError)) return null;
    return { journalStep: error.journalStep, journalCode: error.journalCode };
  } catch {
    return null;
  }
}
const originalSelectionMints = new WeakMap<
  SelectionJournal,
  Map<
    string,
    {
      issued: IssuedRole;
      mintSha256: string;
      custodySha256: string;
    }
  >
>();

export class SelectionJournal {
  readonly tokens: string[] = [];
  readonly custody: Record<string, LiveDeviceCustodyEnvelope> = {};
  readonly issued = new Map<string, IssuedRole>();
  readonly ownership: SelectionOwnership;
  readonly roles: RoleContext;
  readonly key: string;
  readonly persist: (
    ownership: SelectionOwnership,
    custody: Record<string, LiveDeviceCustodyEnvelope>,
  ) => Promise<void>;
  readonly reportFailure: ((error: unknown) => Promise<void>) | undefined;
  constructor(
    ownership: SelectionOwnership,
    roles: RoleContext,
    key: string,
    persist: SelectionJournal["persist"],
    reportFailure?: SelectionJournal["reportFailure"],
  ) {
    this.ownership = ownership;
    this.roles = roles;
    this.key = key;
    this.persist = persist;
    this.reportFailure = reportFailure;
  }
  private async fail(step: SelectionJournalStep, error: unknown): Promise<never> {
    const failure = selectionJournalError(step, error);
    try {
      await this.reportFailure?.(failure);
    } catch {
      // Diagnostic persistence must not replace the journal failure.
    }
    throw failure;
  }
  async save() {
    this.ownership.checkedAt = new Date().toISOString();
    try {
      assertSelectionOwnership(this.ownership);
      if (this.ownership.body.mode === "verify-existing") assert.deepEqual(this.custody, {});
    } catch (error) {
      return this.fail("validate", error);
    }
    try {
      this.roles.assertSanitized(this.ownership, this.tokens);
    } catch (error) {
      return this.fail("sanitize", error);
    }
    let ownership: SelectionOwnership, custody: Record<string, LiveDeviceCustodyEnvelope>;
    try {
      ownership = structuredClone(this.ownership);
      custody = structuredClone(this.custody);
    } catch (error) {
      return this.fail("clone", error);
    }
    try {
      await this.persist(ownership, custody);
    } catch (error) {
      return this.fail("persist", error);
    }
  }
  frame(role: SelectionOwnedRole): LiveDeviceCustodyFrame {
    return selectionRoleCustodyFrame(this.ownership, role);
  }
  async mint(
    name: string,
    input: CredentialMint extends infer T
      ? T extends CredentialMint
        ? Omit<T, "requestId">
        : never
      : never,
  ): Promise<IssuedRole> {
    assert.equal(this.ownership.body.mode, "perform");
    const row = this.ownership.body.roles.find((r) => r.name === name);
    assert.ok(row && row.issuance === "not-attempted");
    const mint = { ...input, requestId: row.mintRequestId } as CredentialMint;
    row.mint = structuredClone(mint);
    row.mintSha256 = sha256(canonicalJson(mint));
    row.issuance = "unknown";
    await this.save();
    // A failed/lost reply stays unknown. Never repeat this one-time issuance.
    const receipt = await this.roles.call({
      operationId: "mintCredential",
      path: {},
      query: {},
      body: mint,
    });
    if ("token" in receipt && typeof receipt.token === "string") this.tokens.push(receipt.token);
    wire("CredentialRef", receipt.credential);
    row.credential = structuredClone(receipt.credential);
    row.issuance = "known";
    await this.save();
    wire("CredentialReceipt", receipt);
    assert.equal(receipt.state, "issued");
    assert.equal(receipt.role, input.role);
    assert.equal(receipt.expiresAt, input.expiresAt);
    if (receipt.state !== "issued") throw new Error(failure);
    const issued = Object.freeze({
      ...receipt,
      credential: Object.freeze(structuredClone(receipt.credential)),
    });
    const envelope = sealLiveDeviceRole({
      key: this.key,
      role: issued,
      frame: this.frame(row),
      now: Date.now(),
    });
    this.custody[name] = envelope;
    row.custodySha256 = sha256(canonicalJson(envelope));
    const { mintSha256, custodySha256 } = row;
    await this.save();
    this.issued.set(name, issued);
    const writer = fileSelectionWriters.get(this);
    if (
      issued.role === "executor" ||
      writer?.originalCases ||
      (writer && name === "writer" && issued.role === "client")
    ) {
      let mints = originalSelectionMints.get(this);
      if (!mints) {
        mints = new Map();
        originalSelectionMints.set(this, mints);
      }
      mints.set(name, { issued, mintSha256, custodySha256 });
    }
    return issued;
  }
}

export function assertSelectionCleanupIntent(ownership: SelectionOwnership) {
  assert.ok(
    ownership.body.cleanupIntentAt && !Number.isNaN(Date.parse(ownership.body.cleanupIntentAt)),
    failure,
  );
}

export async function withPersistedSelectionCleanupIntent<T>(
  journal: SelectionJournal,
  enterCleanupStage: boolean,
  effect: () => Promise<T>,
): Promise<T> {
  const body = journal.ownership.body,
    previous = {
      checkedAt: journal.ownership.checkedAt,
      cleanupIntentAt: body.cleanupIntentAt,
      setupStage: body.setupStage,
      setupCase: body.setupCase,
      setupStep: body.setupStep,
    };
  if (enterCleanupStage) {
    body.setupStage = "cleanup";
    body.setupCase = null;
    body.setupStep = "enter-stage";
  }
  body.cleanupIntentAt = new Date().toISOString();
  try {
    await journal.save();
  } catch (error) {
    journal.ownership.checkedAt = previous.checkedAt;
    if (previous.cleanupIntentAt === undefined) delete body.cleanupIntentAt;
    else body.cleanupIntentAt = previous.cleanupIntentAt;
    if (previous.setupStage === undefined) delete body.setupStage;
    else body.setupStage = previous.setupStage;
    if (previous.setupCase === undefined) delete body.setupCase;
    else body.setupCase = previous.setupCase;
    if (previous.setupStep === undefined) delete body.setupStep;
    else body.setupStep = previous.setupStep;
    throw error;
  }
  return effect();
}

/** Save original send coordinates before requesting admission, then its actual
 * receipt before waiting for approval. Unknown replies are never resent. */
export async function sendSelectionTurn(
  journal: SelectionJournal,
  client: { conversations: Pick<FortiPiClient["conversations"], "send"> },
  name: SelectionCase,
  turn: SelectionOwnedAdmission["turn"],
  content: string,
  clientCredential: CredentialRef,
) {
  const body = journal.ownership.body;
  assert.ok(
    !body.admissions.some((row) => row.name === name && row.turn === turn),
    "An uncertain or acknowledged original send cannot be replaced",
  );
  const conversationId = body.conversations[name];
  assert.ok(conversationId);
  const row: SelectionOwnedAdmission = {
    name,
    turn,
    conversationId,
    input: { clientRequestId: randomUUID(), content, busyBehavior: "followUp" },
    cancelRequestId: randomUUID(),
    clientCredential,
    state: "unknown",
  };
  body.admissions.push(row);
  await journal.save();
  const writer = fileSelectionWriters.get(journal);
  let receipt: AdmissionReceipt;
  if (name === "stale-executor" && turn === "dispatch" && writer?.originalStaleAttempted) {
    const original = writer.originalStaleCase;
    assert.ok(original, originalStaleCaseRefusal);
    receipt = await original.sendDispatch(client, row);
  } else {
    receipt = await deviceReadRequests()(() =>
      client.conversations.send(conversationId, row.input),
    );
  }
  wire("AdmissionReceipt", receipt);
  row.receipt = structuredClone(receipt);
  row.state = "known";
  await journal.save();
  return { receipt, row };
}
export async function sendSelectionDispatch(
  journal: SelectionJournal,
  client: Parameters<typeof sendSelectionTurn>[1],
  input: {
    name: SelectionCase;
    context: SelectionDispatchContext;
    expected: Omit<SelectionAttemptExpectation, "mode">;
    clientCredential: CredentialRef;
    progress: (step: SelectionSetupStep) => void;
  },
) {
  const { name, context, clientCredential, progress } = input,
    contract = selectionDispatchContract(name, context),
    expected = { ...input.expected, mode: contract.mode };
  const prompt = contract.prompt({
    tool: "shell",
    capabilities: ["shell"],
    workspaceId: expected.workspaceId,
    baseRevision: expected.baseRevision,
    ...(contract.mode === "explicit" ? { target: expected.selected } : {}),
    arguments: { command: selectionCaseCommand(name) },
  });
  progress("dispatch-turn");
  const sent = await sendSelectionTurn(journal, client, name, "dispatch", prompt, clientCredential);
  return { sent, prompt, expected };
}
export async function cleanupSelectionResources(input: {
  ownership: SelectionOwnership;
  roles: RoleContext;
  settleStage: (stage: SelectionStage) => Promise<void>;
}): Promise<SelectionCleanup> {
  assertSelectionOwnership(input.ownership);
  assertSelectionCleanupIntent(input.ownership);
  const body = input.ownership.body;
  assert.equal(body.mode, "perform");
  const cleanupDeadline = Date.now() + 95000,
    final = body.phases[2]?.deployment;
  const result: SelectionCleanup = {
    schemaVersion: 1,
    state: "complete",
    roles: [],
    stages: [],
    jobs: [],
    admissions: [],
    executors: [],
    ...(final ? { finalDeployment: final } : {}),
  };
  for (const [index, stage] of body.stages.entries()) {
    let state: "complete" | "unknown" = "unknown";
    try {
      await input.settleStage(stage);
      state = "complete";
    } catch {
      /* Continue every known owned resource. */
    }
    result.stages.push({ index, state });
  }
  for (const admission of body.admissions) {
    let task = admission.task,
      control: ControlReceipt | undefined;
    let state: "complete" | "unknown" = "unknown";
    try {
      assert.equal(admission.state, "known");
      const receipt = admission.receipt;
      assert.ok(receipt);
      // Recorded terminal public Tasks are immutable closure, not new reads.
      // Every accepted task lacking that observation is visited before any job
      // lookup, including interruption before approval/job discovery.
      if (!task || !["completed", "cancelled", "failed"].includes(task.status.state)) {
        task = await input.roles.call({
          operationId: "describeTask",
          path: { id: receipt.taskId },
          query: {},
          body: undefined,
        });
        assert.equal(task.conversationId, admission.conversationId);
        if (!["completed", "cancelled", "failed"].includes(task.status.state)) {
          control = await input.roles.call({
            operationId: "cancelTask",
            path: { id: receipt.taskId },
            query: {},
            body: { requestId: admission.cancelRequestId },
          });
          wire("ControlReceipt", control);
          assert.ok(
            control.disposition.state !== "unknown" &&
              control.disposition.possibleExternalEffects === false,
            "Cancellation uncertainty remains blocking",
          );
          task = await until(
            () =>
              input.roles.call({
                operationId: "describeTask",
                path: { id: receipt.taskId },
                query: {},
                body: undefined,
              }),
            (current) =>
              ["completed", "cancelled", "failed", "interrupted"].includes(current.status.state),
          );
        }
      }
      wire("Task", task);
      assert.equal(task.taskId, receipt.taskId);
      assert.equal(task.conversationId, admission.conversationId);
      assert.ok(["completed", "cancelled", "failed"].includes(task.status.state));
      state = "complete";
    } catch {
      /* Unknown send/closure blocks but never prevents known cleanup. */
    }
    result.admissions.push({
      name: admission.name,
      turn: admission.turn,
      clientRequestId: admission.input.clientRequestId,
      state,
      ...(task ? { task } : {}),
      ...(control ? { control } : {}),
    });
  }
  for (const job of body.jobs) {
    let state: "complete" | "unknown" = "unknown";
    try {
      let current = await input.roles.call({
        operationId: "describeJob",
        path: { id: job.jobId },
        query: {},
        body: undefined,
      });
      if (
        [
          "created",
          "awaiting_approval",
          "authorized",
          "queued",
          "waiting_for_executor",
          "waiting_for_local_policy",
        ].includes(current.state) &&
        !current.execution
      ) {
        await input.roles.call({
          operationId: "cancelTask",
          path: { id: job.taskId },
          query: {},
          body: { requestId: job.cancelRequestId },
        });
        current = await until(
          () =>
            input.roles.call({
              operationId: "describeJob",
              path: { id: job.jobId },
              query: {},
              body: undefined,
            }),
          (value) =>
            ["cancelled", "completed", "failed", "requires_reconciliation"].includes(value.state),
        );
      }
      // Unknown effects are never acknowledged/replayed by fixture cleanup.
      assert.ok(["completed", "cancelled", "failed"].includes(current.state));
      state = "complete";
    } catch {
      /* A live or uncertain job blocks cleanup, even if roles revoke. */
    }
    result.jobs.push({ jobId: job.jobId, state });
  }
  for (const [index, row] of body.executorRevocations.entries()) {
    const issued = body.roles.find((r) => r.name === (index === 0 ? "peer-a" : "peer-b"));
    assert.ok(issued);
    if (issued.issuance === "not-attempted") {
      result.executors.push({ target: row.target, state: "not-issued" });
      continue;
    }
    let receipt: unknown;
    try {
      const request: OperationRequest<"revokeExecutor"> = {
          operationId: "revokeExecutor",
          path: { id: row.target.executorId },
          query: {},
          body: { requestId: row.requestId, expectedGeneration: row.target.generation },
        },
        revoke = () =>
          cleanupOperationWithRetry(
            (deadline) => input.roles.call(structuredClone(request), deadline),
            { deadline: cleanupDeadline },
          );
      let current = await revoke();
      const end = Date.now() + 15000;
      while (current.state !== "complete" && Date.now() < end) {
        await delay(100);
        current = await revoke();
      }
      assert.equal(current.state, "complete");
      assert.equal(current.pendingRecipients.length, 0);
      receipt = current;
    } catch {
      /* A partial enrollment remains owned and blocking. */
    }
    result.executors.push({
      target: row.target,
      state: receipt ? "complete" : "unknown",
      ...(receipt ? { receipt } : {}),
    });
  }
  for (const row of body.roles) {
    if (row.issuance === "not-attempted") {
      result.roles.push({ name: row.name, state: "not-issued" });
      continue;
    }
    if (!row.credential) {
      result.roles.push({ name: row.name, state: "unknown" });
      continue;
    }
    const credential = row.credential;
    let receipt: unknown;
    try {
      const request: OperationRequest<"revokeCredential"> = {
          operationId: "revokeCredential",
          path: { id: credential.credentialId },
          query: {},
          body: { requestId: row.revokeRequestId, expectedGeneration: credential.generation },
        },
        revoke = () =>
          cleanupOperationWithRetry(
            (deadline) => input.roles.call(structuredClone(request), deadline),
            { deadline: cleanupDeadline },
          );
      let current = await revoke();
      const end = Date.now() + 15000;
      while (current.state !== "complete" && Date.now() < end) {
        await delay(100);
        current = await revoke();
      }
      assert.equal(current.state, "complete");
      assert.equal(current.pendingRecipients.length, 0);
      receipt = current;
    } catch {
      /* Record uncertainty and continue. */
    }
    result.roles.push({
      name: row.name,
      state: receipt ? "complete" : "unknown",
      credential: row.credential,
      ...(receipt ? { receipt } : {}),
    });
  }
  if (
    !result.finalDeployment ||
    !["closed", "not-started"].includes(body.nativeClosure) ||
    result.roles.some((r) => r.state === "unknown") ||
    result.executors.some((r) => r.state === "unknown") ||
    result.stages.some((r) => r.state === "unknown") ||
    result.jobs.some((r) => r.state === "unknown") ||
    result.admissions.some((row) => row.state === "unknown")
  )
    result.state = "blocked";
  return result;
}

export interface SelectionCredentialCleanupRecovery {
  schemaVersion: 1;
  state: "complete" | "blocked";
  recoveredRoles: string[];
  remainingRoles: string[];
  cleanup: SelectionCleanup;
}

export async function recoverSelectionCredentialCleanup(input: {
  ownership: SelectionOwnership;
  roles: RoleContext;
}): Promise<SelectionCredentialCleanupRecovery> {
  assertSelectionOwnership(input.ownership);
  assertSelectionCleanupIntent(input.ownership);
  const body = input.ownership.body;
  assert.equal(body.mode, "perform");
  const prior = body.cleanup;
  assert.ok(prior && prior.state === "blocked");
  assert.equal(prior.roles.length, body.roles.length);
  assert.ok(prior.stages.every((row) => row.state === "complete"));
  assert.ok(prior.jobs.every((row) => row.state === "complete"));
  assert.ok(prior.admissions.every((row) => row.state === "complete"));
  assert.ok(prior.executors.every((row) => row.state !== "unknown"));
  assert.ok(["closed", "not-started"].includes(body.nativeClosure));
  const result = structuredClone(prior),
    recoveredRoles: string[] = [],
    cleanupDeadline = Date.now() + 95000;
  for (const [index, row] of body.roles.entries()) {
    const saved = result.roles[index];
    assert.ok(saved && saved.name === row.name);
    if (saved.state === "complete") {
      assert.equal(row.issuance, "known");
      assert.deepEqual(saved.credential, row.credential);
      wire("RevocationReceipt", saved.receipt);
      assert.equal(object(saved.receipt).state, "complete");
      assert.deepEqual(object(saved.receipt).pendingRecipients, []);
      continue;
    }
    if (saved.state === "not-issued") {
      assert.equal(row.issuance, "not-attempted");
      continue;
    }
    assert.equal(saved.state, "unknown");
    if (row.issuance !== "known" || !row.credential) continue;
    try {
      const request: OperationRequest<"revokeCredential"> = {
        operationId: "revokeCredential",
        path: { id: row.credential.credentialId },
        query: {},
        body: {
          requestId: row.revokeRequestId,
          expectedGeneration: row.credential.generation,
        },
      };
      let receipt = await cleanupOperationWithRetry(
        (deadline) => input.roles.call(structuredClone(request), deadline),
        { deadline: cleanupDeadline },
      );
      const settleEnd = Math.min(cleanupDeadline, Date.now() + 15000);
      while (receipt.state !== "complete" && Date.now() < settleEnd) {
        await delay(100);
        receipt = await cleanupOperationWithRetry(
          (deadline) => input.roles.call(structuredClone(request), deadline),
          { deadline: cleanupDeadline },
        );
      }
      wire("RevocationReceipt", receipt);
      assert.equal(receipt.state, "complete");
      assert.deepEqual(receipt.pendingRecipients, []);
      result.roles[index] = {
        name: row.name,
        state: "complete",
        credential: row.credential,
        receipt,
      };
      recoveredRoles.push(row.name);
    } catch {
      // The historical failed run remains nonqualifying until every role settles.
    }
  }
  const remainingRoles = result.roles
    .filter((row) => row.state === "unknown")
    .map((row) => row.name);
  result.state = "blocked";
  return {
    schemaVersion: 1,
    state: remainingRoles.length > 0 ? "blocked" : "complete",
    recoveredRoles,
    remainingRoles,
    cleanup: result,
  };
}

async function selectionSetup(
  installationPath: string,
  expected: "initial" | "cleanup" | "operate",
) {
  const state = await loadLiveDeviceInstallation(installationPath);
  assert.equal(state.context.job, expected);
  return state;
}
type Setup = Awaited<ReturnType<typeof selectionSetup>>;
function adminKey() {
  return assertApplicationAuthorityOnly().admin;
}
function ambiguousCoordinatorFailure(error: unknown): boolean {
  return (
    error instanceof TypeError ||
    error instanceof SyntaxError ||
    (error instanceof DOMException &&
      (error.name === "AbortError" || error.name === "TimeoutError"))
  );
}
export async function cleanupOperationWithRetry<T>(
  call: (deadline: number) => Promise<T>,
  options: {
    attempts?: number;
    deadline?: number;
    now?: () => number;
    wait?: (ms: number) => Promise<void>;
  } = {},
): Promise<T> {
  const attempts = options.attempts ?? 3,
    now = options.now ?? Date.now,
    deadline = options.deadline ?? now() + 95000,
    wait = options.wait ?? delay;
  assert.ok(Number.isSafeInteger(attempts) && attempts >= 1 && attempts <= 3);
  assert.ok(Number.isSafeInteger(deadline) && deadline > now() && deadline <= now() + 95000);
  let ambiguousRetried = false;
  for (let attempt = 1; attempt <= attempts; attempt++) {
    try {
      return await call(deadline);
    } catch (error) {
      let retryAfterMs: number | null = null;
      const cleanup = cleanupRetryDirective(error);
      if (
        error instanceof CoordinatorHttpFailure &&
        ((error.status === 429 && error.code === "rate_limited") ||
          (error.status === 503 && error.code === "unavailable")) &&
        error.retryable === true &&
        error.retryAfterMs !== null &&
        Number.isSafeInteger(error.retryAfterMs) &&
        error.retryAfterMs >= 1 &&
        error.retryAfterMs <= 60000
      )
        retryAfterMs = error.retryAfterMs;
      else if (cleanup && cleanup.category !== "ambiguous-response")
        retryAfterMs = cleanup.retryAfterMs;
      else if (
        !ambiguousRetried &&
        (ambiguousCoordinatorFailure(error) || cleanup?.category === "ambiguous-response")
      ) {
        retryAfterMs = cleanup?.retryAfterMs ?? 1000;
        ambiguousRetried = true;
      }
      if (retryAfterMs === null || attempt === attempts || now() + retryAfterMs + 5000 > deadline)
        throw error;
      await wait(retryAfterMs);
    }
  }
  throw new Error(failure);
}

export async function createConversationWithRetry(
  roles: Pick<RoleContext, "call">,
  input: OperationRequest<"createConversation">,
  name: SelectionCase,
  record: (attempt: SelectionSetupAttempt) => Promise<void>,
  options: {
    attempts?: number;
    deadlineMs?: number;
    now?: () => number;
    wait?: (ms: number) => Promise<void>;
  } = {},
): Promise<OperationValue<"createConversation">> {
  const attempts = options.attempts ?? 3,
    deadlineMs = options.deadlineMs ?? 95000,
    now = options.now ?? Date.now,
    wait = options.wait ?? delay;
  assert.ok(Number.isSafeInteger(attempts) && attempts >= 1 && attempts <= 3);
  assert.ok(Number.isSafeInteger(deadlineMs) && deadlineMs >= 30000 && deadlineMs <= 95000);
  const request = structuredClone(input),
    deadline = now() + deadlineMs;
  let ambiguousRetried = false;
  for (let attempt = 1; attempt <= attempts; attempt++) {
    const row: SelectionSetupAttempt = {
      operation: "createConversation",
      case: name,
      attempt,
      startedAt: new Date(now()).toISOString(),
      category: "pending",
      outcome: "unknown",
      status: null,
      code: null,
      retryAfterMs: null,
    };
    await record(structuredClone(row));
    try {
      const value = await roles.call(request, deadline);
      row.completedAt = new Date(now()).toISOString();
      row.category = "success";
      row.outcome = "success";
      await record(structuredClone(row));
      return value;
    } catch (error) {
      let retryAfterMs: number | null = null;
      if (error instanceof CoordinatorHttpFailure) {
        row.category = "http";
        row.status = error.status;
        row.code =
          error.code === "rate_limited" || error.code === "unavailable" ? error.code : null;
        if (
          ((error.status === 429 && error.code === "rate_limited") ||
            (error.status === 503 && error.code === "unavailable")) &&
          error.retryable === true &&
          error.retryAfterMs !== null &&
          Number.isSafeInteger(error.retryAfterMs) &&
          error.retryAfterMs >= 1 &&
          error.retryAfterMs <= 60000
        )
          retryAfterMs = error.retryAfterMs;
      } else if (!ambiguousRetried && ambiguousCoordinatorFailure(error)) {
        row.category = "transport";
        retryAfterMs = 1000;
        ambiguousRetried = true;
      } else row.category = "transport";
      const enoughTime =
        retryAfterMs !== null && attempt < attempts && now() + retryAfterMs + 30000 <= deadline;
      row.completedAt = new Date(now()).toISOString();
      row.retryAfterMs = retryAfterMs;
      row.outcome = enoughTime ? "retryable-failure" : "terminal-failure";
      await record(structuredClone(row));
      if (!enoughTime || retryAfterMs === null) throw error;
      await wait(retryAfterMs);
    }
  }
  throw new Error(failure);
}
export async function awaitPhaseConfiguration(
  deployment: DeploymentIdentity,
  read: () => Promise<Configuration>,
  options: { attempts?: number; intervalMs?: number } = {},
): Promise<Configuration> {
  const attempts = options.attempts ?? 16,
    intervalMs = options.intervalMs ?? 2000;
  assert.ok(Number.isSafeInteger(attempts) && attempts >= 1 && attempts <= 16);
  assert.ok(Number.isSafeInteger(intervalMs) && intervalMs >= 0 && intervalMs <= 2000);
  for (let attempt = 0; attempt < attempts; attempt++) {
    try {
      const configuration = await read();
      if (
        configuration.version === deployment.publicConfigurationVersion &&
        sha256(canonicalJson(configuration)) === deployment.runtimeConfigSha256
      )
        return configuration;
    } catch (error) {
      if (error instanceof CoordinatorHttpFailure && (error.status === 401 || error.status === 403))
        throw error;
      // A propagation read cannot authorize a different or unavailable configuration.
    }
    if (attempt + 1 < attempts) await delay(intervalMs);
  }
  throw new Error(failure);
}
async function phaseConfiguration(
  state: Pick<Setup, "loaded">,
  deployment: DeploymentIdentity,
  roles: RoleContext,
) {
  assert.equal(deployment.sourceCommit, state.loaded.candidate.sourceCommit);
  assert.equal(deployment.candidateSha256, state.loaded.hash);
  return awaitPhaseConfiguration(deployment, () =>
    roles.call({
      operationId: "getConfiguration",
      path: {},
      query: {},
      body: undefined,
    }),
  );
}
export interface SelectionOwnershipRequestIdentities {
  executorIds: [string, string];
  conversationRequestIds: Record<SelectionCase, string>;
  roles: { name: string; mintRequestId: string; revokeRequestId: string }[];
  executorRevocations: [string, string];
}

type SelectionOwnerState = Pick<Setup, "loaded" | "target" | "job">;

function selectionOwnerIdentity(state: SelectionOwnerState) {
  return {
    schemaVersion: 1 as const,
    sourceCommit: state.loaded.candidate.sourceCommit,
    candidateSha256: state.loaded.hash,
    scope: state.loaded.candidate.scope,
    producer: state.job.producer,
    jobId: state.job.job.id,
    checkedAt: new Date().toISOString(),
  };
}

export function createSelectionOwnership(
  state: SelectionOwnerState,
  identities?: SelectionOwnershipRequestIdentities | [string, string],
): SelectionOwnership {
  const ids = Array.isArray(identities)
    ? identities
    : (identities?.executorIds ?? [randomUUID(), randomUUID()]);
  const roleIdentities = identities && !Array.isArray(identities) ? identities.roles : undefined;
  if (roleIdentities)
    assert.deepEqual(
      roleIdentities.map((role) => role.name),
      [...roleNames],
    );
  return {
    ...selectionOwnerIdentity(state),
    body: {
      mode: "perform",
      createdAt: Date.now(),
      reviewedTarget: structuredClone(state.target),
      reviewedTargetSha256: sha256(canonicalJson(state.target)),
      executorIds: ids,
      agentRequestId: stableReleaseAgentRequestId,
      workspaceRequestId: releaseWorkspaceRequestId(state.loaded.hash, "workspace"),
      conversationRequestIds:
        identities && !Array.isArray(identities)
          ? structuredClone(identities.conversationRequestIds)
          : (Object.fromEntries(selectionCases.map((name) => [name, randomUUID()])) as Record<
              SelectionCase,
              string
            >),
      conversations: {},
      setupAttempts: [],
      phases: [],
      stages: [],
      jobs: [],
      admissions: [],
      exports: [],
      nativeClosure: "not-started",
      roles: roleNames.map((name) => {
        const retained = roleIdentities?.find((role) => role.name === name);
        return {
          name,
          issuance: "not-attempted" as const,
          mintRequestId: retained?.mintRequestId ?? randomUUID(),
          revokeRequestId: retained?.revokeRequestId ?? randomUUID(),
        };
      }),
      executorRevocations: ids.map((executorId, index) => ({
        target: { kind: "executor" as const, executorId, generation: 1 },
        requestId:
          identities && !Array.isArray(identities)
            ? string(identities.executorRevocations[index])
            : randomUUID(),
      })),
    },
  };
}
function createVerifySelectionOwnership(
  state: SelectionOwnerState,
  current: DeploymentIdentity,
  history: SelectionEvidence,
): SelectionOwnership {
  const resources = history.resources;
  assert.ok(resources);
  return {
    ...selectionOwnerIdentity(state),
    body: {
      mode: "verify-existing",
      createdAt: Date.now(),
      // The v1 deployment slot records an observation in verify mode.
      issuanceDeployment: current,
      reviewedTarget: structuredClone(state.target),
      reviewedTargetSha256: sha256(canonicalJson(state.target)),
      executorIds: [...history.executorIds],
      agentId: resources.agentId,
      workspaceId: resources.workspaceId,
      conversations: Object.fromEntries(history.cases.map((c) => [c.name, c.conversationId])),
      // Required v1 coordinates are inert and independent of performed requests.
      agentRequestId: randomUUID(),
      workspaceRequestId: randomUUID(),
      conversationRequestIds: Object.fromEntries(
        selectionCases.map((name) => [name, randomUUID()]),
      ) as Record<SelectionCase, string>,
      setupStage: "verify-selection",
      setupCase: null,
      setupStep: "enter-stage",
      phases: [],
      stages: [],
      jobs: [],
      admissions: [],
      exports: [],
      executorRevocations: [],
      nativeClosure: "not-started",
      roles: roleNames.map((name) => ({
        name,
        issuance: "not-attempted",
        mintRequestId: randomUUID(),
        revokeRequestId: randomUUID(),
      })),
    },
  };
}

function coordinatorSetupFailure(
  error: unknown,
): Omit<SelectionSetupFailure, "stage" | "case" | "step"> | null {
  try {
    if (utilTypes.isProxy(error) || !(error instanceof CoordinatorHttpFailure)) return null;
    const fields = Object.getOwnPropertyDescriptors(error),
      data = (name: string): unknown => {
        const descriptor = fields[name];
        return descriptor && Object.hasOwn(descriptor, "value") ? descriptor.value : undefined;
      },
      operationId = data("operationId"),
      status = data("status"),
      code = data("code"),
      retryable = data("retryable"),
      retryAfter = data("retryAfterMs");
    if (
      typeof operationId !== "string" ||
      !routeCatalog.some((route) => route.operationId === operationId) ||
      !Number.isSafeInteger(status) ||
      (status as number) < 100 ||
      (status as number) > 599 ||
      (code !== null && (typeof code !== "string" || !Object.hasOwn(errorStatuses, code))) ||
      (retryable !== null && typeof retryable !== "boolean")
    )
      return null;
    return {
      category: "coordinator",
      operationId,
      status: status as number,
      code: code as string | null,
      retryable: retryable as boolean | null,
      retryAfterMs:
        retryAfter !== null &&
        Number.isSafeInteger(retryAfter) &&
        (retryAfter as number) >= 0 &&
        (retryAfter as number) <= 300000
          ? (retryAfter as number)
          : null,
    };
  } catch {
    return null;
  }
}
export function selectionSetupFailure(
  stage: SelectionSetupStage,
  error: unknown,
  setupCase: SelectionCase | null = null,
  step?: SelectionSetupStep | null,
): SelectionSetupFailure {
  const coordinator = coordinatorSetupFailure(error),
    journal = journalSetupFailure(error),
    setupStep = step === undefined && setupCase === null ? "enter-stage" : (step ?? null);
  return {
    stage,
    case: setupCase,
    step: setupStep,
    ...(coordinator
      ? { ...coordinator, journalStep: null, journalCode: null }
      : {
          category: "local" as const,
          operationId: null,
          status: null,
          code: null,
          retryable: null,
          retryAfterMs: null,
          journalStep: journal?.journalStep ?? null,
          journalCode: journal?.journalCode ?? null,
        }),
  };
}
async function preparePhase(
  state: Setup,
  phase: "a" | "b",
  target: TargetDescriptor,
  directory: string,
) {
  const operatorPath = resolve(directory, `${phase}-operator.json`),
    prepared = resolve(state.installed.directory, `selection-${phase}-prepared`),
    installation = resolve(directory, `${phase}-installation.json`);
  await saveJson(operatorPath, target.operator);
  const result = await execute(
    process.execPath,
    [
      state.installed.cliBin,
      "prepare",
      "--config",
      operatorPath,
      "--directory",
      prepared,
      "--non-interactive",
      "--json",
    ],
    state.installed.consumer,
    childEnvironment(),
    120000,
  );
  assert.ok(result.code === 0 && !result.timedOut, failure);
  const receipt = object(JSON.parse(result.stdout));
  assert.equal(receipt.assetManifestSha256, state.loaded.candidate.assetManifestSha256);
  await saveJson(installation, {
    schemaVersion: 1,
    candidatePath: state.candidatePath,
    candidateSha256: state.loaded.hash,
    cliBin: state.installed.cliBin,
    directory: state.installed.directory,
    consumer: state.installed.consumer,
    prepared,
    target,
  });
  await state.installed.verifyUnchanged();
  return installation;
}
function selectionRequestIdentities(
  ownership: SelectionOwnership,
): SelectionOwnershipRequestIdentities {
  return {
    executorIds: structuredClone(ownership.body.executorIds),
    conversationRequestIds: structuredClone(ownership.body.conversationRequestIds),
    roles: ownership.body.roles.map((role) => ({
      name: role.name,
      mintRequestId: role.mintRequestId,
      revokeRequestId: role.revokeRequestId,
    })),
    executorRevocations: ownership.body.executorRevocations.map((row) => row.requestId) as [
      string,
      string,
    ],
  };
}
function assertStagedSelectionPlan(
  value: unknown,
  state: Setup,
): asserts value is StagedSelectionPlan {
  const plan = object(value) as unknown as StagedSelectionPlan;
  assert.equal(plan.schemaVersion, 1);
  assert.equal(plan.sourceCommit, state.loaded.candidate.sourceCommit);
  assert.equal(plan.candidateSha256, state.loaded.hash);
  assert.equal(plan.identities.executorIds.length, 2);
  assert.equal(plan.identities.executorRevocations.length, 2);
  assert.deepEqual(
    plan.identities.roles.map((role) => role.name),
    [...roleNames],
  );
}
function assertStagedSelectionProviderCheckpoint(
  value: unknown,
  state: Setup,
  phase: StagedSelectionProviderCheckpoint["phase"],
): asserts value is StagedSelectionProviderCheckpoint {
  const checkpoint = object(value) as unknown as StagedSelectionProviderCheckpoint;
  assert.equal(checkpoint.schemaVersion, 1);
  assert.equal(checkpoint.phase, phase);
  assert.equal(checkpoint.sourceCommit, state.loaded.candidate.sourceCommit);
  assert.equal(checkpoint.candidateSha256, state.loaded.hash);
  assertTarget(checkpoint.target);
  assertDeployment(checkpoint.deployment);
  assert.equal(checkpoint.deployment.sourceCommit, state.loaded.candidate.sourceCommit);
  assert.equal(checkpoint.deployment.candidateSha256, state.loaded.hash);
  assert.equal(checkpoint.deployment.accountBindingSha256, checkpoint.target.accountBindingSha256);
}
async function stagedSelectionPlan(state: Setup, directory: string, create: boolean) {
  const path = resolve(directory, "provider-plan.json");
  if (create) {
    const plan: StagedSelectionPlan = {
      schemaVersion: 1,
      sourceCommit: state.loaded.candidate.sourceCommit,
      candidateSha256: state.loaded.hash,
      identities: selectionRequestIdentities(createSelectionOwnership(state)),
    };
    await saveJson(path, plan);
    return plan;
  }
  const plan = await readJson(path);
  assertStagedSelectionPlan(plan, state);
  return plan;
}
export async function operateSelectionProvider(input: {
  installationPath: string;
  out: string;
  proofsPath: string;
  confirmation: string;
  directory: string;
  phase: StagedSelectionProviderCheckpoint["phase"];
  previous?: string;
}) {
  const state = await selectionSetup(input.installationPath, "initial");
  assertProviderAuthorityOnly();
  await mkdir(input.directory, { recursive: true, mode: 0o700 });
  const phase = input.phase;
  const plan = await stagedSelectionPlan(
    state,
    input.directory,
    phase === "a" || phase === "sole" || phase === "verify",
  );
  const target =
    phase === "a" || phase === "b"
      ? selectionTarget(
          state.target,
          phase === "a" ? plan.identities.executorIds : [...plan.identities.executorIds].reverse(),
        )
      : state.target;
  const installationPath =
    phase === "a" || phase === "b"
      ? await preparePhase(state, phase, target, input.directory)
      : input.installationPath;
  const deploymentPath =
    phase === "f" || phase === "sole" || phase === "verify"
      ? input.out
      : resolve(input.directory, `${phase}-deployment.json`);
  await operateDeployment(
    phase === "verify" ? "verify" : "deploy",
    installationPath,
    deploymentPath,
    input.confirmation,
    input.proofsPath,
    input.previous,
    { directory: input.directory, phase: phase === "sole" || phase === "verify" ? "sole" : phase },
  );
  if (phase === "verify" && input.previous) await cp(input.previous, `${deploymentPath}.cli.json`);
  const deployment = await readJson(deploymentPath);
  assertDeployment(deployment);
  const checkpoint: StagedSelectionProviderCheckpoint = {
    schemaVersion: 1,
    phase,
    sourceCommit: state.loaded.candidate.sourceCommit,
    candidateSha256: state.loaded.hash,
    target,
    deployment,
    cli: await readJson(`${deploymentPath}.cli.json`),
  };
  assertStagedSelectionProviderCheckpoint(checkpoint, state, phase);
  await saveJson(resolve(input.directory, `provider-${phase}.json`), checkpoint);
}
async function loadStagedSelectionRuntime(state: Setup, directory: string) {
  const plan = await stagedSelectionPlan(state, directory, false);
  const read = async (phase: "a" | "b" | "f" | "sole" | "verify") => {
    const value = await readJson(resolve(directory, `provider-${phase}.json`));
    assertStagedSelectionProviderCheckpoint(value, state, phase);
    return value;
  };
  return { directory, plan, read };
}
async function authenticateStagedSelectionPhase(
  _state: Setup,
  checkpoint: StagedSelectionProviderCheckpoint,
  admin: string,
) {
  const application = await authenticateApplicationDeployment(
    checkpoint.deployment,
    checkpoint.target,
    admin,
  );
  assertApplicationDeploymentCheckpoint(application, checkpoint.deployment);
  return checkpoint.deployment;
}

async function loadPostCutoverRecoveryRuntime(state: Setup) {
  assert.ok(state.recovery, failure);
  const directory = resolve(dirname(state.recovery.path));
  const intent = state.recovery.intent;
  const historicalCutover = await readJson(resolve(directory, "historical-cutover-receipt.json"));
  assertCutoverReceipt(historicalCutover);
  const preDeployCustody = (await readJson(
    resolve(directory, "pre-deploy-custody.json"),
  )) as PostCutoverRecoveryDraft["preDeployCustody"];
  const phaseA = (await readJson(
    resolve(directory, "phase-a-checkpoint.json"),
  )) as RecoveryPhaseAObservation;
  const reclaimDocument = object(await readJson(resolve(directory, "reclaim-checkpoint.json")));
  let restoredStatus: Record<string, unknown> | undefined;
  try {
    restoredStatus = object(await readJson(resolve(directory, "recovery-status.json")));
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
  }
  assert.equal(intent.kind, "post-cutover-deploy-recovery-intent");
  assert.equal(intent.sourceCommit, state.loaded.candidate.sourceCommit);
  assert.equal(intent.candidateSha256, state.loaded.hash);
  assert.equal(intent.scope, state.loaded.candidate.scope);
  assert.equal(phaseA.state, "phase-a-observed");
  assert.equal(phaseA.recoveryId, intent.recoveryId);
  assert.equal(reclaimDocument.recoveryId, intent.recoveryId);
  assert.ok(Array.isArray(reclaimDocument.checkpoints));
  const reclaim = reclaimDocument.reclaim as PostCutoverRecoveryDraft["reclaim"];
  assert.equal(reclaim.authorityDigest, intent.reclaim.deployedDigest);
  const capacity = object(reclaimDocument.capacity);
  assert.ok(
    capacity.after === releaseCapacityBytes.control ||
      capacity.after === releaseCapacityBytes.control + releaseCapacityBytes.agent,
  );
  return {
    directory,
    intent,
    historicalCutover,
    preDeployCustody,
    phaseA,
    reclaim,
    phaseADeployment: reclaimDocument.deployment as DeploymentIdentity,
    afterReclaim: Number(capacity.after),
    reclaimCheckpoints: reclaimDocument.checkpoints as RecoveryCheckpoint[],
    restoredStage: restoredStatus ? string(restoredStatus.stage) : undefined,
  };
}

export async function finalizeRecoverySelectionDraft(
  recovery: Pick<
    Awaited<ReturnType<typeof loadPostCutoverRecoveryRuntime>>,
    | "directory"
    | "intent"
    | "historicalCutover"
    | "preDeployCustody"
    | "phaseA"
    | "reclaim"
    | "afterReclaim"
    | "reclaimCheckpoints"
  >,
  phases: PostCutoverRecoveryDraft["phases"],
  owned: Pick<SelectionOwnership, "producer" | "jobId">,
) {
  const phaseBProvider = (await readJson(
    resolve(recovery.directory, "phase-b-checkpoint.json"),
  )) as RecoveryProviderPhaseObservation;
  const phaseFProvider = (await readJson(
    resolve(recovery.directory, "phase-f-checkpoint.json"),
  )) as RecoveryProviderPhaseObservation;
  const capacity = {
    afterReclaim: recovery.afterReclaim,
    stableAgent: releaseCapacityBytes.control + releaseCapacityBytes.agent,
    selection:
      releaseCapacityBytes.control +
      releaseCapacityBytes.agent +
      releaseCapacityBytes.selectionWorkspace,
  };
  const checkpoint = (
    state: RecoveryCheckpoint["state"],
    recordedAt: string,
    deployment?: DeploymentIdentity,
    provider?: Pick<
      RecoveryProviderPhaseObservation,
      "providerConfigSha256" | "providerVersionSha256"
    >,
  ): RecoveryCheckpoint => ({
    state,
    recordedAt,
    evidenceSha256: recoveryCheckpointEvidenceSha256(state, {
      intent: recovery.intent as unknown as Record<string, unknown>,
      phases,
      reclaim: recovery.reclaim as unknown as Record<string, unknown>,
      capacity,
      ...(provider
        ? {
            provider: {
              configSha256: provider.providerConfigSha256,
              versionSha256: provider.providerVersionSha256,
            },
          }
        : {}),
    }),
    ...(deployment ? { deployment } : {}),
    ...(provider
      ? {
          providerConfigSha256: provider.providerConfigSha256,
          providerVersionSha256: provider.providerVersionSha256,
        }
      : {}),
  });
  const checkpoints: RecoveryCheckpoint[] = [
    checkpoint("intent-uploaded", recovery.intent.recordedAt),
    checkpoint("phase-a-observed", recovery.phaseA.recordedAt, phases.a, recovery.phaseA),
    checkpoint("reclaim-intent-persisted", string(recovery.reclaimCheckpoints[0]?.recordedAt)),
    ...(recovery.reclaim.workspaceTombstoneId
      ? [
          checkpoint(
            "workspace-tombstoned",
            string(
              recovery.reclaimCheckpoints.find((row) => row.state === "workspace-tombstoned")
                ?.recordedAt,
            ),
          ),
        ]
      : []),
    checkpoint(
      "control-released",
      string(
        recovery.reclaimCheckpoints.find((row) => row.state === "control-released")?.recordedAt,
      ),
    ),
    checkpoint("phase-b-observed", phaseBProvider.recordedAt, phases.b, phaseBProvider),
    checkpoint("phase-f-observed", phaseFProvider.recordedAt, phases.f, phaseFProvider),
  ];
  const draft: PostCutoverRecoveryDraft = {
    schemaVersion: 2,
    kind: "post-cutover-deploy-recovery-draft",
    producer: owned.producer,
    producerJobId: owned.jobId,
    intent: recovery.intent,
    historicalCutover: recovery.historicalCutover,
    preDeployCustody: recovery.preDeployCustody,
    phases,
    reclaim: recovery.reclaim,
    capacity,
    checkpoints,
  };
  return { draft, phaseBProvider, phaseFProvider };
}

function selectionRoleCustodyFrame(
  owned: SelectionOwnership,
  role: SelectionOwnedRole,
): LiveDeviceCustodyFrame {
  const deployment = owned.body.issuanceDeployment;
  assert.ok(deployment && role.credential && role.mint?.expiresAt);
  return {
    sourceCommit: owned.sourceCommit,
    candidateSha256: owned.candidateSha256,
    repositoryId: REPOSITORY_ID,
    runId: owned.producer.runId,
    runAttempt: owned.producer.runAttempt,
    targetIdentitySha256: deviceTargetIdentitySha256(deployment),
    credentialRef: role.credential,
    createdAt: owned.body.createdAt,
    expiresAt: role.mint.expiresAt,
  };
}

function selectionCustodyDocument(
  owned: SelectionOwnership,
  roles: Record<string, LiveDeviceCustodyEnvelope>,
) {
  return {
    schemaVersion: 1,
    sourceCommit: owned.sourceCommit,
    candidateSha256: owned.candidateSha256,
    scope: owned.scope,
    producer: owned.producer,
    jobId: owned.jobId,
    checkedAt: owned.checkedAt,
    body: { roles },
  };
}

function selectionJournalPaths(directory: string) {
  return {
    ownership: resolve(directory, "ownership/selection-ownership.json"),
    custody: resolve(directory, "custody/selection-custody.json"),
  };
}

function selectionIntentSnapshot(expected: SelectionOwnership) {
  const bytes = Buffer.from(`${canonicalJson(expected)}\n`);
  assert.ok(bytes.length <= 1_048_576);
  const snapshot: unknown = JSON.parse(bytes.toString("utf8"));
  assertSelectionOwnership(snapshot);
  return { bytes, snapshot };
}

function intentTimestamp(value: unknown): number {
  const text = string(value, 24);
  const time = Date.parse(text);
  assert.equal(new Date(time).toISOString(), text);
  return time;
}

function assertSelectionIntentBasis(snapshot: SelectionOwnership, intentAt: number): void {
  assertProducer(snapshot.producer);
  assert.ok(Number.isSafeInteger(snapshot.jobId) && snapshot.jobId > 0);
  assert.match(string(snapshot.scope), /^[a-z0-9][a-z0-9._-]*$/);
  const { body } = snapshot;
  assert.equal(body.mode, "perform");
  assert.equal(body.setupFailure, undefined);
  assert.equal(body.cleanup, undefined);
  assert.equal(body.phases.length, 2);
  assert.ok(body.createdAt <= intentAt && intentAt <= intentTimestamp(snapshot.checkedAt));
  let previousObservation: number | undefined;
  for (const phase of body.phases) {
    rawObject(phase, ["phase", "target", "intentAt", "deployment"]);
    const { deployment, target } = phase;
    assertDeployment(deployment);
    const phaseIntent = intentTimestamp(phase.intentAt);
    const observedAt = intentTimestamp(deployment.checkedAt);
    assert.ok(previousObservation === undefined || previousObservation <= phaseIntent);
    assert.ok(phaseIntent <= observedAt && observedAt <= intentAt);
    previousObservation = observedAt;
    const operator = object(target.operator);
    const declared = object(operator.deployment);
    const runtime = object(operator.runtime);
    assert.equal(deployment.runtimeConfigSha256, sha256(canonicalJson(runtime)));
    assert.equal(deployment.publicConfigurationVersion, Number(runtime.version));
    assert.equal(deployment.sourceCommit, snapshot.sourceCommit);
    assert.equal(deployment.candidateSha256, snapshot.candidateSha256);
    assert.equal(deployment.accountBindingSha256, target.accountBindingSha256);
    assert.equal(deployment.slot, target.slot ?? "production");
    assert.equal(deployment.backend, target.backend);
    assert.equal(deployment.origin, declared.origin);
    assert.equal(deployment.workerName, declared.name);
  }
  const [a, b] = body.phases.map(({ deployment }) => deployment);
  assert.ok(a && b);
  assert.notEqual(a.workerVersionId, b.workerVersionId);
  assert.notEqual(a.deploymentId, b.deploymentId);
  assert.equal(a.assetManifestSha256, b.assetManifestSha256);
  assert.deepEqual(body.issuanceDeployment, b);

  assert.equal(body.agentRequestId, stableReleaseAgentRequestId);
  assert.equal(
    body.workspaceRequestId,
    releaseWorkspaceRequestId(snapshot.candidateSha256, "workspace"),
  );
  const coordinate = (value: unknown) => {
    const id = string(value, 128);
    assert.match(id, /^[A-Za-z0-9_-]+$/);
    return id;
  };
  const requests = new Set<string>();
  const claimRequest = (value: unknown) => {
    const id = coordinate(value);
    assert.ok(!requests.has(id));
    requests.add(id);
  };
  claimRequest(body.agentRequestId);
  claimRequest(body.workspaceRequestId);
  const conversations = rawObject(body.conversationRequestIds, [...selectionCases]);
  for (const id of Object.values(conversations)) claimRequest(id);
  for (const role of body.roles) {
    claimRequest(role.mintRequestId);
    claimRequest(role.revokeRequestId);
  }
  for (const row of body.executorRevocations) {
    rawObject(row, ["target", "requestId"], ["receipt"]);
    claimRequest(row.requestId);
  }
  for (const row of body.exports) claimRequest(row.requestId);
  for (const stage of body.stages) {
    coordinate(stage.workspaceId);
    claimRequest(stage.acquire.requestId);
    claimRequest(stage.releaseRequestId);
    for (const renewal of stage.renewals ?? []) claimRequest(renewal.requestId);
    if (stage.begin) claimRequest(stage.begin.requestId);
    if (stage.commit) claimRequest(stage.commit.requestId);
  }
  for (const admission of body.admissions) {
    coordinate(admission.conversationId);
    claimRequest(admission.input.clientRequestId);
    claimRequest(admission.cancelRequestId);
  }
  const jobIds = new Set<string>();
  const jobAdmissions = new Set<SelectionOwnedAdmission>();
  for (const job of body.jobs) {
    rawObject(job, ["conversationId", "jobId", "taskId", "cancelRequestId"]);
    const jobId = coordinate(job.jobId);
    const conversationId = coordinate(job.conversationId);
    const taskId = coordinate(job.taskId);
    const matches = body.admissions.filter(
      (row) =>
        row.turn === "dispatch" &&
        row.state === "known" &&
        row.conversationId === conversationId &&
        row.receipt?.taskId === taskId,
    );
    const [admission] = matches;
    assert.ok(matches.length === 1 && admission);
    // The job and its admission use the same original task cancellation.
    assert.equal(job.cancelRequestId, admission.cancelRequestId);
    assert.ok(!jobIds.has(jobId) && !jobAdmissions.has(admission));
    jobIds.add(jobId);
    jobAdmissions.add(admission);
  }
}

function selectionCleanupIntentBytes(expected: SelectionOwnership): Buffer {
  const { bytes, snapshot } = selectionIntentSnapshot(expected);
  assert.equal(snapshot.body.setupStage, "phase-f-rollout");
  assert.equal(snapshot.body.setupCase, null);
  assert.equal(snapshot.body.setupStep, "enter-stage");
  assertSelectionIntentBasis(snapshot, intentTimestamp(snapshot.body.cleanupIntentAt));
  return bytes;
}

async function inspectPrivateSelectionRecord(directory: string, path: string) {
  const uid = process.getuid?.();
  assert.ok(uid !== undefined && resolve(directory) === directory);
  const root = dirname(path);
  const checkDirectory = async (path: string): Promise<void> => {
    const parent = dirname(path);
    if (path !== parent) await checkDirectory(parent);
    const stat = await fs.lstat(path);
    assert.ok(isProtectedArtifactDirectory(stat));
    if (path === directory || path === root)
      assert.ok(stat.uid === uid && (stat.mode & 0o7077) === 0);
  };
  await checkDirectory(root);
  const stat = await fs.lstat(path);
  assert.ok(
    stat.isFile() && stat.nlink === 1 && stat.uid === uid && (stat.mode & 0o7777) === 0o600,
  );
  return stat;
}

async function privateSelectionRecordBytes(directory: string, path: string, maximum: number) {
  const before = await inspectPrivateSelectionRecord(directory, path);
  const bytes = await regularBytes(path, maximum);
  const after = await fs.lstat(path);
  assert.ok(
    after.dev === before.dev &&
      after.ino === before.ino &&
      after.nlink === before.nlink &&
      after.uid === before.uid &&
      after.mode === before.mode &&
      after.size === before.size &&
      after.mtimeMs === before.mtimeMs &&
      after.ctimeMs === before.ctimeMs,
  );
  return bytes;
}

async function assertPrivateSelectionRecordBytes(directory: string, path: string, bytes: Buffer) {
  assert.ok(bytes.length <= 1_048_576);
  assert.ok(bytes.equals(await privateSelectionRecordBytes(directory, path, bytes.length)));
}

function assertPrivateSelectionOwnershipBytes(directory: string, bytes: Buffer) {
  return assertPrivateSelectionRecordBytes(
    directory,
    selectionJournalPaths(directory).ownership,
    bytes,
  );
}

/** Compare the sanitized snapshot from a completed trusted save. Local equality
 * alone proves neither durability nor writer or archive authority. */
export async function assertLocalSelectionCleanupIntentReadback(
  directory: string,
  expected: SelectionOwnership,
): Promise<void> {
  try {
    await assertPrivateSelectionOwnershipBytes(directory, selectionCleanupIntentBytes(expected));
  } catch {
    throw new Error("Local selection cleanup intent readback refused");
  }
}

type SelectionRevocationRequest = Parameters<RoleContext["reserveRevocationCollector"]>[0];
type SelectionRevocationResult = ReturnType<RoleContext["readRevocationCollector"]>;

type FileSelectionCleanupIntent = {
  roles: RoleContext;
  ownershipBytes: Buffer;
  reservationBytes: Buffer;
  verifiedAt: number;
  verifiedTick: number;
};

type RetainedOriginalSettlement<T> = {
  intent: FileSelectionCleanupIntent;
  observations: T;
};

type RetainedSelectionRevocationRow =
  | { index: number; source: "not-issued" }
  | {
      index: number;
      source: "stale" | "cleanup";
      request: SelectionRevocationRequest;
      bytes: Buffer;
      stored: { byteLength: number; sha256: string };
    };

type OriginalSelectionCases = {
  roles: RoleContext;
  context: Exclude<SelectionDispatchContext, "historical">;
  logical: string;
  lineageSha256: string;
  genesis?: Readonly<SelectionWorkspaceLedger["revisions"][number]>;
  // Canonical JSON in original case order; no live SDK or transcript objects.
  witnesses: string[];
};

type FileSelectionWriter = {
  directory: string;
  persist: (
    ...args: Parameters<SelectionJournal["persist"]>
  ) => Promise<{ ownershipSha256: string; custodySha256: string }>;
  intentAttempted: boolean;
  intentInFlight: boolean;
  staleIntentAttempted: boolean;
  staleRevocation?: {
    roles: RoleContext;
    lineage: string;
    observation: SelectionRevocationResult;
    intentBytes: Buffer;
    capturedBytes?: Buffer;
  };
  cleanupIntent?: FileSelectionCleanupIntent;
  cleanupCaptureAttempted?: boolean;
  retainedCleanupRevocations?: {
    intent: FileSelectionCleanupIntent;
    rows: readonly RetainedSelectionRevocationRow[];
  };
  nativeSettlementCaptureAttempted?: boolean;
  nativeSettlement?: RetainedOriginalSettlement<NativeSelectionSettlementObservations>;
  nativeClosers?: WeakMap<object, NativeSelectionClose>;
  originalCases?: OriginalSelectionCases;
  originalStaleCase?: OriginalStaleCaseCapability;
  originalStaleAttempted?: boolean;
  writerReleaseCaptureFailed?: boolean;
  writerReleases?: FileSelectionWriterRelease[];
  writerSettlementCaptureAttempted?: boolean;
  writerSettlement?: RetainedOriginalSettlement<SelectionWriterSettlementObservations>;
  activeSaves: number;
  savedOwnershipSha256: string | null;
  savedCustodySha256: string | null;
};
const fileSelectionWriters = new WeakMap<SelectionJournal, FileSelectionWriter>();
const sanitizeSelectionIntent = RoleContext.prototype.assertSanitized;
const assertSelectionRevocationOrigin = RoleContext.prototype.assertRevocationOrigin;
const reserveSelectionRevocation = RoleContext.prototype.reserveRevocationCollector;
const observeSelectionRevocation = RoleContext.prototype.callObservedRevocation;
const readSelectionRevocation = RoleContext.prototype.readRevocationObservation;
const completeSelectionRevocation = RoleContext.prototype.readRevocationCollector;
const observeWriterCommitReceipt = RoleContext.prototype.callObservedCommitReceipt;
const readWriterCommitReceipt = RoleContext.prototype.readCommitReceiptObservation;

class SharedSelectionIntentFailure extends Error {}

function selectionCaseLineageSha256(snapshot: SelectionOwnership) {
  return sha256(
    canonicalJson({
      ...selectionRevocationLineage(snapshot),
      reviewedTarget: snapshot.body.reviewedTarget,
      phases: snapshot.body.phases,
    }),
  );
}

function selectionRevocationLineage(snapshot: SelectionOwnership) {
  const { sourceCommit, candidateSha256, scope, producer, jobId, body } = snapshot;
  assert.ok(body.issuanceDeployment);
  return {
    sourceCommit,
    candidateSha256,
    scope,
    producer,
    jobId,
    deployment: body.issuanceDeployment,
  };
}

/** Sync original custody and ownership with the real file writer, then verify exact readback.
 * This does not grant permission to send or attest the archive or cloud identity. */
export async function persistFileSelectionCleanupIntent(journal: SelectionJournal): Promise<void> {
  const writer = fileSelectionWriters.get(journal);
  const refusal = "File-backed selection cleanup intent refused";
  if (!writer || writer.intentAttempted || writer.intentInFlight || writer.activeSaves !== 0)
    throw new Error(refusal);
  writer.intentAttempted = true;
  writer.intentInFlight = true;
  try {
    const { directory } = writer;
    const roles = journal.roles;
    const previous = Buffer.from(`${canonicalJson(journal.ownership)}\n`);
    assert.ok(previous.length <= 1_048_576);
    const expected: unknown = JSON.parse(previous.toString("utf8"));
    assertSelectionOwnership(expected);
    assert.equal(expected.body.cleanupIntentAt, undefined);
    const now = new Date().toISOString();
    assert.ok(Date.parse(now) >= Date.parse(expected.checkedAt));
    expected.checkedAt = now;
    expected.body.cleanupIntentAt = now;
    const bytes = selectionCleanupIntentBytes(expected);
    assert.ok(expected.body.issuanceDeployment);
    assertSelectionRevocationOrigin.call(roles, expected.body.issuanceDeployment.origin);
    sanitizeSelectionIntent.call(roles, expected, journal.tokens);
    const custody = structuredClone(journal.custody);
    await inspectPrivateSelectionRecord(directory, selectionJournalPaths(directory).custody);
    await assertPrivateSelectionOwnershipBytes(directory, previous);
    assert.ok(previous.equals(Buffer.from(`${canonicalJson(journal.ownership)}\n`)));
    // Keep the reservation outside the archived ownership and custody subdirectories.
    const reservation = {
      schemaVersion: 1,
      predecessorSha256: sha256(previous),
      intentSha256: sha256(bytes),
    };
    const reservationPath = resolve(directory, "selection-cleanup-intent-reservation.json");
    const reservationBytes = Buffer.from(`${canonicalJson(reservation)}\n`);
    await saveJson(reservationPath, reservation);
    await assertPrivateSelectionRecordBytes(directory, reservationPath, reservationBytes);
    await assertPrivateSelectionOwnershipBytes(directory, previous);
    assert.ok(previous.equals(Buffer.from(`${canonicalJson(journal.ownership)}\n`)));
    await writer.persist(expected, custody);
    await assertPrivateSelectionOwnershipBytes(directory, bytes);
    assert.ok(
      journal.roles === roles &&
        previous.equals(Buffer.from(`${canonicalJson(journal.ownership)}\n`)),
    );
    journal.ownership.checkedAt = now;
    journal.ownership.body.cleanupIntentAt = now;
    writer.cleanupIntent = {
      roles,
      ownershipBytes: bytes,
      reservationBytes,
      verifiedAt: Date.now(),
      verifiedTick: performance.now(),
    };
  } catch {
    throw new Error(refusal);
  } finally {
    writer.intentInFlight = false;
  }
}

/** Bind a local pre-effect request to its latest real owned save. No request is sent. */
export async function persistFileSelectionStaleExecutorIntent(
  journal: SelectionJournal,
  selected: NativeTarget,
): Promise<OperationRequest<"revokeExecutor">> {
  return (await runFileSelectionStaleExecutorIntent(journal, selected, false)).request;
}

/** Capture the original owned stale-executor intervention; not archive or rollout authority. */
export async function captureFileSelectionStaleExecutor(
  journal: SelectionJournal,
  selected: NativeTarget,
) {
  const { capture } = await runFileSelectionStaleExecutorIntent(journal, selected, true);
  assert.ok(capture);
  return capture;
}

async function runFileSelectionStaleExecutorIntent(
  journal: SelectionJournal,
  selected: NativeTarget,
  capture: boolean,
) {
  const writer = fileSelectionWriters.get(journal);
  const refusal = "File-backed stale executor intent refused";
  if (!writer || writer.staleIntentAttempted || writer.intentInFlight || writer.activeSaves !== 0)
    throw new Error(refusal);
  const original = writer.originalStaleCase;
  if (writer.originalStaleAttempted && (!capture || !original?.captureReady))
    throw new Error(refusal);
  writer.staleIntentAttempted = true;
  writer.intentInFlight = true;
  try {
    const { directory } = writer;
    const roles = journal.roles;
    const { bytes, snapshot } = selectionIntentSnapshot(journal.ownership);
    const ownershipSha256 = sha256(bytes);
    assert.equal(writer.savedOwnershipSha256, ownershipSha256);
    const { body } = snapshot;
    assertSelectionIntentBasis(snapshot, intentTimestamp(snapshot.checkedAt));
    assert.equal(body.setupStage, "exercise-routing");
    assert.equal(body.setupCase, "stale-executor");
    assert.equal(body.setupStep, "executor-intervention");
    assert.equal(body.cleanupIntentAt, undefined);
    assert.equal(body.nativeClosure, "running");
    assert.ok(body.issuanceDeployment);
    assertSelectionRevocationOrigin.call(roles, body.issuanceDeployment.origin);
    const caseAdmissions = body.admissions.filter((entry) => entry.name === "stale-executor");
    const [inspection] = caseAdmissions;
    assert.ok(caseAdmissions.length === 1 && inspection?.turn === "inspect");
    assert.equal(inspection.task?.status.state, "completed");
    assert.ok(body.executorRevocations.every((entry) => entry.receipt === undefined));
    const [owned, duplicate] = body.executorRevocations.filter(
      (entry) => entry.target.executorId === selected.executorId,
    );
    assert.ok(owned && !duplicate);
    if (original) assert.equal(owned, body.executorRevocations[0]);
    assert.deepEqual(selected, owned.target);
    assertDistinctSelectionCredentials(body);
    const peer = selectionPeerRole(body, body.executorRevocations.indexOf(owned));
    assertOwnedExecutorMint(peer, owned.target);
    const request: OperationRequest<"revokeExecutor"> = {
      operationId: "revokeExecutor",
      path: { id: owned.target.executorId },
      query: {},
      body: { requestId: owned.requestId, expectedGeneration: owned.target.generation },
    };
    sanitizeSelectionIntent.call(roles, snapshot, journal.tokens);
    const checkOwnership = async () => {
      if (original) await original.assertCurrentRecords();
      else await assertPrivateSelectionOwnershipBytes(directory, bytes);
      assert.equal(journal.roles, roles);
      assert.ok(bytes.equals(Buffer.from(`${canonicalJson(journal.ownership)}\n`)));
    };
    await inspectPrivateSelectionRecord(directory, selectionJournalPaths(directory).custody);
    await checkOwnership();
    const marker = resolve(directory, "stale-executor-revocation-intent.json");
    const value = { schemaVersion: 1, ownershipSha256, request };
    const intentBytes = Buffer.from(`${canonicalJson(value)}\n`);
    await saveJson(marker, value);
    const checkIntent = async () => {
      await assertPrivateSelectionRecordBytes(directory, marker, intentBytes);
      await checkOwnership();
      original?.assertInspectionSource();
    };
    await checkIntent();
    if (!capture) return { request };

    const root = resolve(directory, "stale-executor-capture");
    await fs.mkdir(root, { mode: 0o700 });
    await syncSelectionDirectory(directory);
    const completed = await observeOwnedSelectionRevocation(
      roles,
      request,
      Date.now() + 15_000,
      checkIntent,
      original,
    );
    await checkIntent();
    const stale: NonNullable<FileSelectionWriter["staleRevocation"]> = {
      roles,
      lineage: canonicalJson(selectionRevocationLineage(snapshot)),
      observation: structuredClone(completed),
      intentBytes,
    };
    writer.staleRevocation = stale;
    const record = {
      schemaVersion: 1,
      sourceCommit: snapshot.sourceCommit,
      candidateSha256: snapshot.candidateSha256,
      scope: snapshot.scope,
      producer: snapshot.producer,
      jobId: snapshot.jobId,
      ownershipSha256,
      intentSha256: sha256(intentBytes),
      ...completed,
    };
    sanitizeSelectionIntent.call(roles, record, journal.tokens);
    const captureBytes = Buffer.from(`${canonicalJson(record)}\n`);
    await checkIntent();
    const stored = await storeSelectionRevocationCapture(root, captureBytes);
    await checkIntent();
    stale.capturedBytes = captureBytes;
    return { request, capture: { record, stored } };
  } catch {
    throw new Error(refusal);
  } finally {
    writer.intentInFlight = false;
  }
}

async function observeOwnedSelectionRevocation(
  roles: RoleContext,
  request: SelectionRevocationRequest,
  deadline: number,
  checkIntent: () => Promise<void>,
  original?: OriginalStaleCaseCapability,
) {
  const handle = reserveSelectionRevocation.call(roles, request);
  while (true) {
    await checkIntent();
    original?.assertInspectionSource();
    const observed = await observeSelectionRevocation.call(roles, request, deadline);
    if (readSelectionRevocation.call(roles, observed).response.status === 200) break;
    assert.ok(Date.now() + 100 < deadline);
    await delay(100);
  }
  const completed = completeSelectionRevocation.call(roles, handle);
  assert.deepEqual(completed.request, request);
  return completed;
}

type SelectionCleanupCaptureRow = {
  state: "ready" | "retained-stale" | "not-issued" | "unknown";
  request?: SelectionRevocationRequest;
  priorReceipt?: unknown;
};

function selectionPeerRole(body: SelectionOwnership["body"], index: number) {
  assert.ok(index === 0 || index === 1);
  const peer = body.roles.find(({ name }) => name === (index === 0 ? "peer-a" : "peer-b"));
  assert.ok(peer);
  return peer;
}

function assertOwnedExecutorMint(role: SelectionOwnedRole, target: NativeTarget) {
  assert.ok(
    role.issuance === "known" &&
      role.mint?.role === "executor" &&
      role.mint.executorId === target.executorId,
  );
  assert.ok(role.mint.grants.length === 1);
  assert.deepEqual(role.mint.grants[0]?.resources.executorIds, [target.executorId]);
}

function assertDistinctSelectionCredentials(body: SelectionOwnership["body"]) {
  const ids = new Set<string>();
  for (const { credential } of body.roles) {
    if (!credential) continue;
    assert.ok(!ids.has(credential.credentialId), "Repeated owned credential ID");
    ids.add(credential.credentialId);
  }
}

function ownedCleanupCaptureRows(
  body: SelectionOwnership["body"],
  stale?: SelectionRevocationRequest,
): SelectionCleanupCaptureRow[] {
  assertDistinctSelectionCredentials(body);
  const rows: SelectionCleanupCaptureRow[] = body.executorRevocations.map((row, index) => {
    const issued = selectionPeerRole(body, index);
    if (issued.issuance === "not-attempted") return { state: "not-issued" };
    if (issued.issuance !== "known") return { state: "unknown" };
    assertOwnedExecutorMint(issued, row.target);
    const request: SelectionRevocationRequest = {
      operationId: "revokeExecutor",
      path: { id: row.target.executorId },
      query: {},
      body: { requestId: row.requestId, expectedGeneration: row.target.generation },
    };
    if (stale && canonicalJson(stale) === canonicalJson(request))
      return { state: "retained-stale", request, priorReceipt: row.receipt };
    // Without an exact remembered intervention there is no safe way to pick the other executor.
    if (!stale || row.requestId === stale.body.requestId || row.receipt !== undefined)
      return { state: "unknown" };
    return { state: "ready", request };
  });
  for (const row of body.roles) {
    if (row.issuance === "not-attempted") rows.push({ state: "not-issued" });
    else if (row.issuance !== "known" || !row.credential) rows.push({ state: "unknown" });
    else {
      rows.push({
        state: "ready",
        request: {
          operationId: "revokeCredential",
          path: { id: row.credential.credentialId },
          query: {},
          body: { requestId: row.revokeRequestId, expectedGeneration: row.credential.generation },
        },
      });
    }
  }
  return rows;
}

/** Capture revocation evidence only. Does not settle other resources, archive custody, or grant F authority. */
export async function captureFileSelectionCleanupRevocations(journal: SelectionJournal) {
  const writer = fileSelectionWriters.get(journal);
  const intent = writer?.cleanupIntent;
  const refusal = "File-backed cleanup revocation capture refused";
  if (
    !writer ||
    !intent ||
    writer.intentInFlight ||
    writer.activeSaves !== 0 ||
    writer.cleanupCaptureAttempted
  )
    throw new Error(refusal);
  writer.cleanupCaptureAttempted = true;
  writer.intentInFlight = true;
  try {
    const { directory, staleRevocation } = writer;
    const { roles } = intent;
    const { bytes, snapshot } = selectionIntentSnapshot(journal.ownership);
    assert.ok(
      bytes.equals(intent.ownershipBytes) && bytes.equals(selectionCleanupIntentBytes(snapshot)),
    );
    const lineage = selectionRevocationLineage(snapshot);
    assertSelectionRevocationOrigin.call(roles, lineage.deployment.origin);
    sanitizeSelectionIntent.call(roles, snapshot, journal.tokens);
    const checkIntent = async () => {
      try {
        await checkFileSelectionCleanupIntent(journal, writer, intent);
      } catch {
        throw new SharedSelectionIntentFailure();
      }
    };
    await checkIntent();
    const prior = staleRevocation?.observation.request;
    if (staleRevocation)
      assert.ok(
        staleRevocation.roles === roles && staleRevocation.lineage === canonicalJson(lineage),
      );
    const stale =
      prior &&
      snapshot.body.executorRevocations.some(
        ({ requestId, target }) =>
          requestId === prior.body.requestId &&
          target.executorId === prior.path.id &&
          target.generation === prior.body.expectedGeneration,
      )
        ? staleRevocation
        : undefined;
    const rows = ownedCleanupCaptureRows(snapshot.body, stale?.observation.request);
    const directoryRoot = resolve(directory, "cleanup-revocation-capture");
    await fs.mkdir(directoryRoot, { mode: 0o700 });
    await syncSelectionDirectory(directory);
    const slots = rows.map((_, index) => resolve(directoryRoot, String(index)));
    for (const slot of slots) await fs.mkdir(slot, { mode: 0o700 });
    await syncSelectionDirectory(directoryRoot);

    const operationIds = new Set<string>();
    const revocationIds = new Set<string>();
    const claim = ({ response: { body } }: SelectionRevocationResult) => {
      const repeated = operationIds.has(body.operationId) || revocationIds.has(body.revocationId);
      operationIds.add(body.operationId);
      revocationIds.add(body.revocationId);
      assert.ok(!repeated, "Repeated owned revocation receipt identity");
    };
    if (staleRevocation) claim(staleRevocation.observation);
    let original: { bytes: Buffer; stored: { byteLength: number; sha256: string } } | undefined;
    const staleRow = rows.find(({ state }) => state === "retained-stale");
    if (staleRow && stale) {
      try {
        const { capturedBytes } = stale;
        assert.ok(capturedBytes);
        assert.deepEqual(staleRow.priorReceipt, stale.observation.response.body);
        await assertPrivateSelectionRecordBytes(
          directory,
          resolve(directory, "stale-executor-revocation-intent.json"),
          stale.intentBytes,
        );
        await assertPrivateSelectionRecordBytes(
          directory,
          resolve(
            directory,
            "stale-executor-capture/revocation-observations/owned-revocations.json",
          ),
          capturedBytes,
        );
        original = {
          bytes: capturedBytes,
          stored: { byteLength: capturedBytes.length, sha256: sha256(capturedBytes) },
        };
      } catch {
        // A missing or mismatched original is not a license to repeat it.
      }
    }

    const deadline = Date.now() + 95_000;
    const results: {
      index: number;
      state: "complete" | "unknown" | "not-issued";
      stored?: { byteLength: number; sha256: string };
    }[] = [];
    const retained: RetainedSelectionRevocationRow[] = [];
    for (const [index, row] of rows.entries()) {
      await checkIntent();
      if (row.state === "retained-stale" && original && row.request) {
        retained.push({ index, source: "stale", request: row.request, ...original });
        results.push({ index, state: "complete", stored: { ...original.stored } });
      } else if (row.state === "ready" && row.request) {
        let stored: { byteLength: number; sha256: string } | undefined;
        try {
          const completed = await observeOwnedSelectionRevocation(
            roles,
            row.request,
            Math.min(deadline, Date.now() + 15_000),
            checkIntent,
          );
          claim(completed);
          const record = {
            schemaVersion: 1,
            ...lineage,
            ownershipSha256: sha256(bytes),
            intentSha256: sha256(intent.reservationBytes),
            index,
            ...completed,
          };
          sanitizeSelectionIntent.call(roles, record, journal.tokens);
          const slot = slots[index];
          assert.ok(slot);
          const recorded = Buffer.from(`${canonicalJson(record)}\n`);
          await checkIntent();
          stored = await storeSelectionRevocationCapture(slot, recorded);
          retained.push({
            index,
            source: "cleanup",
            request: completed.request,
            bytes: recorded,
            stored: { ...stored },
          });
        } catch (error) {
          if (error instanceof SharedSelectionIntentFailure) throw error;
          // An ambiguous send or storage failure leaves this row unknown; never send it again.
        }
        results.push(stored ? { index, state: "complete", stored } : { index, state: "unknown" });
      } else {
        if (
          row.state === "not-issued" &&
          snapshot.body.executorRevocations[index]?.receipt === undefined
        )
          retained.push({ index, source: "not-issued" });
        results.push({ index, state: row.state === "not-issued" ? "not-issued" : "unknown" });
      }
    }
    await checkIntent();
    if (retained.length === rows.length)
      writer.retainedCleanupRevocations = { intent, rows: retained };
    return results;
  } catch {
    throw new Error(refusal);
  } finally {
    writer.intentInFlight = false;
  }
}

async function syncSelectionDirectory(path: string) {
  await using directory = await fs.open(path, "r");
  await directory.sync();
}

async function checkFileSelectionCleanupIntent(
  journal: SelectionJournal,
  writer: FileSelectionWriter,
  intent: FileSelectionCleanupIntent,
) {
  const { directory } = writer;
  const reservation = resolve(directory, "selection-cleanup-intent-reservation.json");
  await assertPrivateSelectionRecordBytes(directory, reservation, intent.reservationBytes);
  await assertPrivateSelectionOwnershipBytes(directory, intent.ownershipBytes);
  assertFileSelectionIntentCurrent(journal, writer, intent);
}

function assertFileSelectionIntentCurrent(
  journal: SelectionJournal,
  writer: FileSelectionWriter,
  intent: FileSelectionCleanupIntent,
) {
  assert.ok(
    writer.cleanupIntent === intent &&
      journal.roles === intent.roles &&
      intent.ownershipBytes.equals(Buffer.from(`${canonicalJson(journal.ownership)}\n`)),
  );
}

function retainOriginalSettlement<T>(
  journal: SelectionJournal,
  writer: FileSelectionWriter,
  intent: FileSelectionCleanupIntent | undefined,
  observations: T,
): RetainedOriginalSettlement<T> | undefined {
  try {
    assert.ok(intent && !writer.activeSaves && !writer.intentInFlight);
    assert.equal(fileSelectionWriters.get(journal), writer);
    assertFileSelectionIntentCurrent(journal, writer, intent);
    const original = structuredClone(observations);
    sanitizeSelectionIntent.call(intent.roles, original, [...journal.tokens, journal.key]);
    assert.ok(Buffer.byteLength(JSON.stringify(original)) <= 1_048_576);
    return { intent, observations: original };
  } catch {
    // Retention does not change an already completed original capture.
    return undefined;
  }
}

function observeFileSelectionCleanupIntent(journal: SelectionJournal) {
  const writer = fileSelectionWriters.get(journal);
  const intent = writer?.cleanupIntent;
  assert.ok(writer && intent && !writer.intentInFlight && writer.activeSaves === 0);
  const captureAttempted = writer.cleanupCaptureAttempted;
  const checkIdle = () => {
    assert.ok(
      !writer.intentInFlight &&
        writer.activeSaves === 0 &&
        writer.cleanupCaptureAttempted === captureAttempted,
    );
  };
  return {
    intent,
    checkMemory() {
      assertFileSelectionIntentCurrent(journal, writer, intent);
      checkIdle();
    },
    async checkIntent() {
      await checkFileSelectionCleanupIntent(journal, writer, intent);
      checkIdle();
    },
  };
}

/** Compare the retained intervention with its corresponding owned resource. */
export function assertSelectionCaseIntervention(
  body: SelectionOwnership["body"],
  name: SelectionCase,
  value: unknown,
) {
  switch (name) {
    case "stale-revision": {
      const { kind, receipt } = rawObject(value, ["kind", "receipt"]);
      const stage = body.stages[1];
      assert.equal(kind, "revision");
      assert.equal(body.stages.length, 2);
      assert.ok(stage?.released && stage.terminal === "committed" && stage.receipt);
      assert.equal(stage.workspaceId, body.workspaceId);
      assert.deepEqual(receipt, stage.receipt);
      break;
    }
    case "stale-executor": {
      const { kind, target, receipt } = rawObject(value, ["kind", "target", "receipt"]);
      const revoked = body.executorRevocations[0];
      assert.equal(kind, "executor");
      assert.ok(revoked?.receipt);
      assert.deepEqual(target, revoked.target);
      assert.deepEqual(receipt, revoked.receipt);
      break;
    }
    case "expired-grant": {
      const { kind, expiresAt, credential } = rawObject(value, ["kind", "expiresAt", "credential"]);
      const client = body.roles.find(({ name }) => name === "expired-grant-client");
      assert.equal(kind, "expiry");
      assert.ok(client?.credential && client.mint);
      assert.ok(typeof expiresAt === "number" && Number.isSafeInteger(expiresAt) && expiresAt > 0);
      assert.deepEqual(credential, client.credential);
      assert.equal(client.mint.grants[1]?.expiresAt, expiresAt);
      break;
    }
    default:
      assert.equal(value, undefined);
  }
}

async function readFileSelectionCaseIntentRecords(journal: SelectionJournal) {
  try {
    const writer = fileSelectionWriters.get(journal);
    const capture = writer?.originalCases;
    const count = originalSelectionCaseOrder.length;
    assert.ok(writer && capture && capture.witnesses.length === count);
    const originals = [...capture.witnesses];
    const { intent, checkIntent, checkMemory } = observeFileSelectionCleanupIntent(journal);
    const { bytes, snapshot } = selectionIntentSnapshot(journal.ownership);
    assert.ok(
      bytes.equals(intent.ownershipBytes) && bytes.equals(selectionCleanupIntentBytes(snapshot)),
    );
    const lineage = selectionRevocationLineage(snapshot);
    assert.equal(selectionCaseLineageSha256(snapshot), capture.lineageSha256);
    assert.equal(capture.roles, intent.roles);
    assertSelectionRevocationOrigin.call(intent.roles, lineage.deployment.origin);
    const { body } = snapshot;
    assert.equal(body.admissions.length, count * 2);
    assert.equal(body.exports.length, count * 2);
    const custodyPath = selectionJournalPaths(writer.directory).custody;
    const currentCustody = () =>
      `${canonicalJson(selectionCustodyDocument(snapshot, journal.custody))}\n`;
    const custody = currentCustody();
    assert.ok(Buffer.byteLength(custody) <= 1_048_576);
    const checkCustody = () =>
      assertPrivateSelectionRecordBytes(writer.directory, custodyPath, Buffer.from(custody));
    await checkIntent();
    await checkCustody();
    const consumedJobs = new Set<string>();
    const issuedRoles = new Map<string, IssuedRole>();
    const readMint = (name: string, role: "client" | "admin") => {
      const issued = originalSelectionMint(journal, name);
      assert.ok(issued?.role === role);
      issuedRoles.set(name, issued);
      return issued;
    };
    const cases = originalSelectionCaseOrder.map((name, index) => {
      const original = originals[index];
      assert.ok(original && Buffer.byteLength(original) <= 131_072);
      const witness = object(JSON.parse(original));
      assert.equal(canonicalJson(witness), original);
      const conversationId = body.conversations[name];
      assert.equal(witness.name, name);
      assert.equal(witness.agentId, body.agentId);
      assert.equal(witness.conversationId, conversationId);
      const proofSha256 = string(witness.proofSha256, 64);
      assert.match(proofSha256, /^[a-f0-9]{64}$/);
      const admissions = body.admissions.slice(index * 2, index * 2 + 2);
      const exports = body.exports.slice(index * 2, index * 2 + 2);
      const dispatch = admissions[1];
      const client = readMint(`${name}-client`, "client");
      const exporter = readMint(`${name}-export`, "admin");
      assert.ok(dispatch?.task);
      for (const [turn, admission] of admissions.entries()) {
        const exported = exports[turn];
        assert.equal(admission.name, name);
        assert.equal(admission.turn, turn === 0 ? "inspect" : "dispatch");
        assert.equal(admission.conversationId, conversationId);
        assert.equal(admission.state, "known");
        assert.deepEqual(admission.clientCredential, client.credential);
        assert.ok(exported?.operationId);
        assert.equal(exported.conversationId, conversationId);
        assert.deepEqual(exported.exportCredential, exporter.credential);
      }
      assert.deepEqual(witness.admissions, admissions);
      assert.deepEqual(witness.exports, exports);
      assert.equal(witness.rowsSha256, sha256(canonicalJson({ admissions, exports })));
      const workspace = object(witness.workspace);
      assertSelectionCaseIntervention(body, name, workspace.intervention);
      assert.ok(body.workspaceId);
      for (const snapshot of [workspace.before, workspace.after])
        assert.equal(object(object(snapshot).binding).workspaceId, body.workspaceId);
      const window = object(witness.window);
      assert.equal(window.deploymentId, capture.logical);
      const outcome = object(witness.outcome);
      const ownedJobs = body.jobs.filter((job) => job.conversationId === conversationId);
      const refusal = selectionCaseRefusal(name);
      if (!refusal) {
        const [owned] = ownedJobs;
        assert.ok(ownedJobs.length === 1 && owned && !consumedJobs.has(owned.jobId));
        assert.equal(owned.taskId, dispatch.task.taskId);
        assert.equal(owned.cancelRequestId, dispatch.cancelRequestId);
        wire("Job", witness.job);
        wire("CommitReceipt", witness.receipt);
        const job = witness.job as Job;
        const receipt = witness.receipt as CommitReceipt;
        const committed = object(window.committed);
        assert.equal(job.jobId, owned.jobId);
        assert.equal(job.taskId, owned.taskId);
        assert.equal(job.state, "completed");
        assert.equal(committed.jobId, owned.jobId);
        assert.equal(committed.eventSeq, object(witness.terminalEvent).eventSeq);
        assert.equal(committed.terminalVersion, job.version);
        assert.equal(outcome.jobId, owned.jobId);
        assert.equal(receipt.jobId, owned.jobId);
        assert.equal(outcome.receiptSha256, sha256(canonicalJson(receipt)));
        consumedJobs.add(owned.jobId);
      } else {
        assert.equal(ownedJobs.length, 0);
        assert.equal(window.committed, undefined);
        assert.equal(witness.job, undefined);
        assert.equal(witness.receipt, undefined);
        assert.equal(witness.terminalEvent, undefined);
        assert.equal(outcome.refusal, refusal);
        assert.ok(witness.refusalResult);
      }
      return {
        name,
        proofSha256,
        sha256: sha256(original),
        bytes: new TextEncoder().encode(original),
      };
    });
    assert.equal(consumedJobs.size, body.jobs.length);
    await checkCustody();
    await checkIntent();
    checkMemory();
    assert.equal(currentCustody(), custody);
    assert.equal(writer.originalCases, capture);
    assert.deepEqual(capture.witnesses, originals);
    for (const [name, issued] of issuedRoles)
      assert.equal(originalSelectionMint(journal, name), issued);
    const phaseA = snapshot.body.phases[0]?.deployment;
    assert.ok(phaseA);
    return {
      selection: {
        lineage,
        context: capture.context,
        logical: capture.logical,
        ownershipSha256: sha256(bytes),
        intentSha256: sha256(intent.reservationBytes),
        cases,
      },
      phaseA,
      documents: {
        ownership: Uint8Array.from(bytes),
        custody: new TextEncoder().encode(custody),
        intent: Uint8Array.from(intent.reservationBytes),
      },
    };
  } catch {
    throw new Error("File-backed selection case intent refused");
  }
}

/** Read same-writer case observations against the original intent, without effects. */
export async function readFileSelectionCaseIntent(journal: SelectionJournal) {
  return (await readFileSelectionCaseIntentRecords(journal)).selection;
}

type SelectionRevocationArchiveMember = { name: string; sha256: string; bytes: Uint8Array };

/** Read the original private capture; this projection does not authenticate an archive. */
export async function readFileSelectionRevocationArchiveMembers(
  journal: SelectionJournal,
): Promise<{
  lineage: ReturnType<typeof selectionRevocationLineage>;
  ownershipSha256: string;
  intentSha256: string;
  rows: readonly (
    | { index: number; state: "not-issued" }
    | { index: number; state: "complete"; member: string }
  )[];
  members: readonly SelectionRevocationArchiveMember[];
}> {
  try {
    const writer = fileSelectionWriters.get(journal);
    const retained = writer?.retainedCleanupRevocations;
    const stale = writer?.staleRevocation;
    assert.ok(writer && retained && stale?.capturedBytes && writer.cleanupCaptureAttempted);
    const { intent, checkIntent, checkMemory } = observeFileSelectionCleanupIntent(journal);
    assert.equal(retained.intent, intent);
    const { bytes, snapshot } = selectionIntentSnapshot(journal.ownership);
    assert.ok(
      bytes.equals(intent.ownershipBytes) && bytes.equals(selectionCleanupIntentBytes(snapshot)),
    );
    const lineage = selectionRevocationLineage(snapshot);
    assert.ok(stale.roles === intent.roles && stale.lineage === canonicalJson(lineage));
    assertSelectionRevocationOrigin.call(intent.roles, lineage.deployment.origin);
    const ordered = ownedCleanupCaptureRows(snapshot.body, stale.observation.request);
    assert.equal(ordered.length, retained.rows.length);
    const ownershipSha256 = sha256(bytes);
    const intentSha256 = sha256(intent.reservationBytes);
    await checkIntent();
    const members: SelectionRevocationArchiveMember[] = [];
    const rows: (
      | { index: number; state: "not-issued" }
      | { index: number; state: "complete"; member: string }
    )[] = [];
    const readMember = async (name: string, path: string, expected: Buffer) => {
      assert.ok(expected.length > 0 && expected.length <= 16 * 1024);
      await assertPrivateSelectionRecordBytes(writer.directory, path, expected);
      sanitizeSelectionIntent.call(
        intent.roles,
        JSON.parse(expected.toString("utf8")),
        journal.tokens,
      );
      members.push({ name, sha256: sha256(expected), bytes: Uint8Array.from(expected) });
    };
    let staleFound = false;
    for (const [index, row] of ordered.entries()) {
      const saved: RetainedSelectionRevocationRow | undefined = retained.rows[index];
      assert.ok(saved && saved.index === index);
      if (row.state === "not-issued") {
        assert.equal(saved.source, "not-issued");
        assert.equal(snapshot.body.executorRevocations[index]?.receipt, undefined);
        rows.push({ index, state: "not-issued" });
        continue;
      }
      assert.ok(saved.source !== "not-issued" && row.request);
      assert.deepEqual(saved.request, row.request);
      assert.deepEqual(saved.stored, {
        byteLength: saved.bytes.length,
        sha256: sha256(saved.bytes),
      });
      if (row.state === "retained-stale") {
        assert.ok(
          saved.source === "stale" && !staleFound && saved.bytes.equals(stale.capturedBytes),
        );
        assert.deepEqual(row.priorReceipt, stale.observation.response.body);
        staleFound = true;
        await readMember(
          "revocations/stale-intent.json",
          resolve(writer.directory, "stale-executor-revocation-intent.json"),
          stale.intentBytes,
        );
        const member = "revocations/stale-response.json";
        await readMember(
          member,
          resolve(
            writer.directory,
            "stale-executor-capture/revocation-observations/owned-revocations.json",
          ),
          saved.bytes,
        );
        rows.push({ index, state: "complete", member });
      } else {
        assert.ok(row.state === "ready" && saved.source === "cleanup");
        const member = `revocations/cleanup-${index}.json`;
        await readMember(
          member,
          resolve(
            writer.directory,
            "cleanup-revocation-capture",
            String(index),
            "revocation-observations/owned-revocations.json",
          ),
          saved.bytes,
        );
        rows.push({ index, state: "complete", member });
      }
    }
    assert.ok(staleFound);
    await checkIntent();
    assert.ok(writer.retainedCleanupRevocations === retained && writer.staleRevocation === stale);
    checkMemory();
    return { lineage, ownershipSha256, intentSha256, rows, members };
  } catch {
    throw new Error("File-backed selection revocation archive projection refused");
  }
}

type NativeSelectionExecutionObservation = {
  name: "preferred-a" | "preferred-b" | "override-a";
  identity: ExecutionIdentity;
  receipt: CommitReceipt;
};

type NativeSelectionPeerDrain = Awaited<ReturnType<NativePeer["settlementDrain"]>>;
type NativeSelectionPeerObservation = NativeSelectionPeerDrain & {
  close: Awaited<ReturnType<NativeSelectionClose>>;
};

type NativeSelectionBasis = {
  lineage: ReturnType<typeof selectionRevocationLineage>;
  executions: readonly NativeSelectionExecutionObservation[];
};

type NativeSelectionSettlementObservations = NativeSelectionBasis & {
  peers: readonly NativeSelectionPeerObservation[];
};

function readNativeSelectionBasis(journal: SelectionJournal, supplied: NativeSelectionBasis) {
  const pending = observeFileSelectionCleanupIntent(journal);
  const { intent } = pending;
  const { bytes, snapshot } = selectionIntentSnapshot(journal.ownership);
  assert.ok(
    bytes.equals(intent.ownershipBytes) && bytes.equals(selectionCleanupIntentBytes(snapshot)),
  );
  const lineage = selectionRevocationLineage(snapshot);
  assert.deepEqual(supplied.lineage, lineage);
  assertSelectionRevocationOrigin.call(intent.roles, lineage.deployment.origin);
  sanitizeSelectionIntent.call(intent.roles, supplied, journal.tokens);
  return { ...pending, bytes, snapshot, lineage };
}

function checkNativeSelectionDrains(
  snapshot: SelectionOwnership,
  supplied: NativeSelectionBasis,
  peers: readonly NativeSelectionPeerDrain[],
  checkedAt: number,
  checkedTick: number,
) {
  const { body } = snapshot;
  assert.equal(body.nativeClosure, "running");
  assertDistinctSelectionCredentials(body);
  const cases = ["preferred-a", "preferred-b", "override-a"] as const;
  assert.deepEqual(
    supplied.executions.map(({ name }) => name),
    cases,
  );
  assert.equal(body.jobs.length, cases.length);
  const expectedByPeer = new Map<string, NativeSelectionExecutionObservation[]>();
  const executionIds = new Set<string>();
  const jobIds = new Set<string>();
  for (const expected of supplied.executions) {
    const { identity, name, receipt } = expected;
    wire("ExecutionIdentity", identity);
    wire("CommitReceipt", receipt);
    const index = name === "preferred-b" ? 1 : 0;
    const ownedTarget = body.executorRevocations[index]?.target;
    assert.ok(ownedTarget);
    const peer = selectionPeerRole(body, index);
    assertOwnedExecutorMint(peer, ownedTarget);
    assert.deepEqual(identity.target, ownedTarget);
    assert.equal(identity.lease.ownerKind, "job");
    assert.equal(identity.lease.jobId, identity.jobId);
    assert.equal(identity.lease.executorId, ownedTarget.executorId);
    assert.equal(identity.lease.executorGeneration, ownedTarget.generation);
    assert.equal(identity.lease.workspaceId, body.workspaceId);
    assert.equal(identity.lease.baseRevision, identity.baseRevision);
    assert.ok(identity.lease.expiresAt <= identity.deadline);
    const admission = body.admissions.find((row) => row.name === name && row.turn === "dispatch");
    const ownedJob = body.jobs.find((row) => row.jobId === identity.jobId);
    assert.ok(
      admission?.state === "known" &&
        admission.receipt &&
        admission.task?.status.state === "completed" &&
        ownedJob,
    );
    assert.equal(ownedJob.taskId, admission.receipt.taskId);
    assert.equal(ownedJob.conversationId, admission.conversationId);
    const client = body.roles.find(({ name: role }) => role === `${name}-client`);
    assert.ok(client?.issuance === "known" && client.mint?.role === "client" && peer.credential);
    assert.deepEqual(client.credential, admission.clientCredential);
    assert.deepEqual(identity.lease.credential, admission.clientCredential);
    assert.equal(receipt.providerKind, "computer");
    assert.equal(receipt.jobId, identity.jobId);
    assert.equal(receipt.operationId, identity.lease.operationId);
    assert.equal(receipt.workspaceId, body.workspaceId);
    assert.equal(receipt.baseRevision, identity.baseRevision);
    assert.ok(!executionIds.has(identity.executionId) && !jobIds.has(identity.jobId));
    executionIds.add(identity.executionId);
    jobIds.add(identity.jobId);
    const peerExecutions = expectedByPeer.get(ownedTarget.executorId) ?? [];
    peerExecutions.push(expected);
    expectedByPeer.set(ownedTarget.executorId, peerExecutions);
  }

  assert.equal(peers.length, body.executorIds.length);
  const ledgerIds = new Set<string>();
  const instanceIds = new Set<string>();
  for (const [index, { original, drain, drainedAt, drainedTick }] of peers.entries()) {
    const owned = body.executorRevocations[index]?.target;
    assert.ok(owned && owned.executorId === body.executorIds[index]);
    assert.deepEqual(original.target, owned);
    const ledger = string(original.ledgerId, 128);
    const instance = string(original.ledgerInstanceId, 128);
    assert.ok(!ledgerIds.has(ledger) && !instanceIds.has(instance));
    ledgerIds.add(ledger);
    instanceIds.add(instance);
    assert.equal(drain.ledgerId, ledger);
    assert.equal(drain.ledgerInstanceId, instance);
    const drained = intentTimestamp(drainedAt);
    assert.ok(body.createdAt <= drained && drained <= checkedAt);
    assert.ok(Number.isFinite(drainedTick) && drainedTick >= 0 && drainedTick <= checkedTick);
    assert.equal(drain.outbox, 0);
    assert.equal(drain.pending, 0);
    assert.equal(drain.rootAvailable, true);
    const remaining = new Map(
      expectedByPeer.get(owned.executorId)?.map((row) => [row.identity.jobId, row]),
    );
    assert.equal(drain.executions.length, remaining.size);
    for (const row of drain.executions) {
      const expected = remaining.get(row.identity.jobId);
      assert.ok(
        expected &&
          body.createdAt <= expected.receipt.committedAt &&
          expected.receipt.committedAt <= drained,
      );
      remaining.delete(row.identity.jobId);
      wire("ExecutionIdentity", row.identity);
      assert.equal(immutableIdentity(row.identity), immutableIdentity(expected.identity));
      const { leaseVersion, expiresAt } = row.identity.lease;
      const originalLease = expected.identity.lease;
      assert.ok(
        leaseVersion >= originalLease.leaseVersion &&
          expiresAt >= originalLease.expiresAt &&
          expiresAt <= row.identity.deadline,
      );
      if (leaseVersion === originalLease.leaseVersion)
        assert.equal(expiresAt, originalLease.expiresAt);
      assert.equal(row.state, "closed");
      assert.equal(row.scratchAbsent, true);
      assert.equal(row.scratchReleased, true);
      assert.deepEqual(row.cleanup, { manifestHash: expected.receipt.manifestHash });
      wire("JobCommitted", row.committed);
      assert.ok(row.committed?.evidence.kind === "committed");
      assert.deepEqual(row.committed.identity, expected.identity);
      assert.deepEqual(row.committed.evidence.receipt, expected.receipt);
    }
    assert.equal(remaining.size, 0);
  }
  return [...jobIds];
}

function checkNativeSelectionClose(
  { original, drainedAt, drainedTick, close }: NativeSelectionPeerObservation,
  intent: FileSelectionCleanupIntent,
  checkedAt: number,
  checkedTick: number,
) {
  assert.deepEqual(close.target, original.target);
  assert.equal(close.ledgerId, original.ledgerId);
  assert.equal(close.ledgerInstanceId, original.ledgerInstanceId);
  const closing = intentTimestamp(close.startedAt);
  const closed = intentTimestamp(close.checkedAt);
  assert.ok(
    intentTimestamp(drainedAt) <= closing &&
      intent.verifiedAt <= closing &&
      closing <= closed &&
      closed <= checkedAt,
  );
  assert.ok(
    Number.isFinite(close.startedTick) &&
      drainedTick < close.startedTick &&
      intent.verifiedTick < close.startedTick &&
      close.startedTick <= checkedTick,
  );
  assert.equal(close.exitCode, 0);
  assert.equal(close.directoryRemoved, true);
}

/** Join supplied original observations against this writer's exact intent. No authority to start F. */
export async function readFileSelectionNativeSettlement(
  journal: SelectionJournal,
  observations: NativeSelectionSettlementObservations,
) {
  try {
    const checkedAt = Date.now();
    const checkedTick = performance.now();
    const supplied = structuredClone(observations);
    const { intent, checkIntent, bytes, snapshot } = readNativeSelectionBasis(journal, supplied);
    await checkIntent();
    assert.ok(intentTimestamp(snapshot.body.cleanupIntentAt) <= intent.verifiedAt);
    const jobIds = checkNativeSelectionDrains(
      snapshot,
      supplied,
      supplied.peers,
      checkedAt,
      checkedTick,
    );
    for (const peer of supplied.peers)
      checkNativeSelectionClose(peer, intent, checkedAt, checkedTick);
    const closedAt = supplied.peers
      .map(({ close }) => close.checkedAt)
      .toSorted()
      .at(-1);
    assert.ok(closedAt);
    await checkIntent();
    return { ownershipSha256: sha256(bytes), closedAt, jobIds };
  } catch {
    throw new Error("File-backed native selection settlement refused");
  }
}

/** Admit one exact owned peer-close sequence; not authority for any later operation. */
export async function captureFileSelectionNativeSettlement(
  journal: SelectionJournal,
  basis: NativeSelectionBasis,
  peers: readonly NativePeer[],
): Promise<{
  verification: Awaited<ReturnType<typeof readFileSelectionNativeSettlement>>;
  observations: NativeSelectionSettlementObservations;
}> {
  try {
    const writer = fileSelectionWriters.get(journal);
    assert.ok(writer && !writer.nativeSettlementCaptureAttempted);
    const { lineage, executions } = structuredClone(basis);
    const supplied = { lineage, executions };
    const { intent, checkIntent, checkMemory, snapshot, bytes } = readNativeSelectionBasis(
      journal,
      supplied,
    );
    const { body } = snapshot;
    assert.equal(body.nativeClosure, "running");
    assert.ok(body.workspaceId && intentTimestamp(body.cleanupIntentAt) <= intent.verifiedAt);
    assertDistinctSelectionCredentials(body);
    assert.equal(peers.length, body.executorIds.length);
    const originals = [...peers];
    const closers: {
      name: string;
      peer: NativePeer;
      issued: IssuedRole;
      close: NativeSelectionClose;
    }[] = [];
    for (const [index, peer] of originals.entries()) {
      const target = body.executorRevocations[index]?.target;
      const role = selectionPeerRole(body, index);
      assert.ok(target && role.credential);
      assertOwnedExecutorMint(role, target);
      const issuedRole = originalSelectionExecutorMint(journal, role.name);
      const close: NativeSelectionClose | undefined = writer.nativeClosers?.get(peer);
      assert.ok(issuedRole && close);
      assertOriginalSelectionNativePeer(peer, {
        roles: intent.roles,
        sourceCommit: snapshot.sourceCommit,
        candidateSha256: snapshot.candidateSha256,
        scope: snapshot.scope,
        workspaceId: body.workspaceId,
        target,
        credential: role.credential,
        issuedRole,
      });
      closers.push({ name: role.name, peer, issued: issuedRole, close });
    }
    const checkClosers = () => {
      for (const { name, peer, issued, close } of closers) {
        assert.equal(originalSelectionExecutorMint(journal, name), issued);
        assert.equal(writer.nativeClosers?.get(peer), close);
      }
    };
    await checkIntent();
    checkClosers();
    assert.ok(!writer.nativeSettlementCaptureAttempted);
    writer.nativeSettlementCaptureAttempted = true;
    const drains = await Promise.all(originals.map((peer) => peer.settlementDrain()));
    sanitizeSelectionIntent.call(intent.roles, drains, journal.tokens);
    checkNativeSelectionDrains(snapshot, supplied, drains, Date.now(), performance.now());
    const closed: NativeSelectionPeerObservation[] = [];
    for (const [index, { close: closeOriginal }] of closers.entries()) {
      const drain = drains[index];
      assert.ok(drain);
      await checkIntent();
      const close = await closeOriginal({
        recheck: checkIntent,
        checkMemory: () => {
          checkMemory();
          checkClosers();
        },
      });
      const observation = { ...drain, close };
      checkNativeSelectionClose(observation, intent, Date.now(), performance.now());
      await checkIntent();
      checkClosers();
      closed.push(observation);
    }
    const observations = { ...supplied, peers: closed };
    const verification = await readFileSelectionNativeSettlement(journal, observations);
    assert.equal(verification.ownershipSha256, sha256(bytes));
    checkMemory();
    checkClosers();
    const retained = retainOriginalSettlement(journal, writer, intent, observations);
    if (retained) writer.nativeSettlement = retained;
    return { verification, observations };
  } catch {
    throw new Error("File-backed native selection settlement capture refused");
  }
}

/** Compare terminal observations; matching supplied values do not establish provenance. */
export function assertSelectionNativeTerminal(
  job: Job,
  receipt: CommitReceipt,
  terminal: { eventSeq: number; terminalVersion: number },
  native: JobCommitted,
) {
  wire("Job", job);
  wire("JobCommitted", native);
  assert.ok(job.state === "completed" && job.execution && job.evidence.kind === "committed");
  assert.equal(receipt.providerKind, "computer");
  assert.equal(receipt.jobId, job.jobId);
  assert.deepEqual(job.evidence.receipt, receipt);
  assert.deepEqual(native.evidence, job.evidence);
  assert.deepEqual(native.identity, job.execution);
  assert.equal(native.identity.jobId, job.jobId);
  assert.equal(native.identity.operationDigest, job.operationDigest);
  assert.equal(native.identity.baseRevision, job.baseRevision);
  assert.equal(native.identity.lease.workspaceId, job.workspaceId);
  assert.equal(native.terminalVersion, job.version);
  assert.equal(native.terminalVersion, terminal.terminalVersion);
  assert.equal(native.eventSeq, terminal.eventSeq);
}

/** Read only the completed original observations owned by this synced file writer. */
export async function readFileSelectionOriginalSettlement(journal: SelectionJournal) {
  try {
    const writer = fileSelectionWriters.get(journal);
    const native = writer?.nativeSettlement;
    const writerCapture = writer?.writerSettlement;
    const stale = writer?.staleRevocation;
    const retainedRevocations = writer?.retainedCleanupRevocations;
    const originalCases = writer?.originalCases;
    assert.ok(
      writer && native && writerCapture && stale && retainedRevocations && originalCases?.genesis,
    );
    const { intent, checkMemory } = observeFileSelectionCleanupIntent(journal);
    assert.ok(native.intent === intent && writerCapture.intent === intent);
    const revocations = await readFileSelectionRevocationArchiveMembers(journal);
    // Case readback finishes by checking the currently issued mints and exact custody bytes.
    const { selection, phaseA, documents } = await readFileSelectionCaseIntentRecords(journal);
    checkMemory();
    assert.equal(writer.nativeSettlement, native);
    assert.equal(writer.writerSettlement, writerCapture);
    assert.equal(writer.staleRevocation, stale);
    assert.equal(writer.retainedCleanupRevocations, retainedRevocations);
    assert.equal(writer.originalCases, originalCases);
    assert.equal(revocations.ownershipSha256, selection.ownershipSha256);
    assert.equal(revocations.intentSha256, selection.intentSha256);
    assert.deepEqual(revocations.lineage, selection.lineage);
    assert.deepEqual(native.observations.lineage, selection.lineage);
    assert.deepEqual(writerCapture.observations.lineage, selection.lineage);
    assert.equal(originalSelectionMint(journal, "writer")?.role, "client");
    const body = journal.ownership.body;
    for (const index of body.executorIds.keys())
      assert.ok(originalSelectionExecutorMint(journal, selectionPeerRole(body, index).name));

    const writerFacts = writerCapture.observations;
    assert.deepEqual(writerFacts.retention.revisions[0], originalCases.genesis);
    const nativeRows = native.observations.peers.flatMap(({ drain }) => drain.executions);
    const committed = new Map<string, JobCommitted>();
    for (const row of nativeRows) {
      assert.ok(row.committed && !committed.has(row.identity.jobId));
      committed.set(row.identity.jobId, row.committed);
    }
    const revision = {
      "preferred-a": 3,
      "preferred-b": 4,
      "override-a": 5,
    } as const;
    let previous = writerFacts.seed;
    const jobs: JobCommitted[] = [];
    for (const member of selection.cases) {
      const proof = object(JSON.parse(Buffer.from(member.bytes).toString("utf8")));
      const workspace = object(proof.workspace);
      const after = workspace.after as RecoveryWorkspaceCanary;
      assert.deepEqual(workspace.before, previous);
      if (member.name === "stale-executor") {
        const intervention = object(workspace.intervention);
        assert.deepEqual(intervention.receipt, stale.observation.response.body);
      }
      if (member.name === "stale-revision") {
        const intervention = object(workspace.intervention);
        assert.deepEqual(intervention.receipt, writerFacts.intervention);
        assert.deepEqual(after, writerFacts.revised);
        assert.deepEqual(
          selectionRetentionRevision(6, member.name, after, writerFacts.intervention),
          writerFacts.retention.revisions[5],
        );
      } else if (
        member.name === "preferred-a" ||
        member.name === "preferred-b" ||
        member.name === "override-a"
      ) {
        const job = proof.job as Job;
        const receipt = proof.receipt as CommitReceipt;
        const terminal = object(object(proof.window).committed);
        const row = committed.get(job.jobId);
        assert.ok(row && terminal.jobId === job.jobId);
        const { eventSeq, terminalVersion } = terminal;
        assert.ok(typeof eventSeq === "number" && typeof terminalVersion === "number");
        assertSelectionNativeTerminal(job, receipt, { eventSeq, terminalVersion }, row);
        committed.delete(job.jobId);
        jobs.push(row);
        const version = revision[member.name];
        assert.deepEqual(
          selectionRetentionRevision(version, member.name, after, receipt),
          writerFacts.retention.revisions[version - 1],
        );
      }
      previous = after;
    }
    assert.equal(committed.size, 0);
    assert.equal(jobs.length, 3);
    return {
      selection,
      phaseA,
      documents,
      revocations,
      jobs: structuredClone(jobs),
      writer: structuredClone(writerFacts),
      peers: native.observations.peers.map(({ original, drainedAt, close }) => ({
        target: structuredClone(original.target),
        ledgerId: original.ledgerId,
        ledgerInstanceId: original.ledgerInstanceId,
        drainedAt,
        closedAt: close.checkedAt,
      })),
    };
  } catch {
    throw new Error("File-backed original selection settlement refused");
  }
}

export function fileSelectionJournal(
  directory: string,
  owned: SelectionOwnership,
  roles: RoleContext,
  key: string,
) {
  const paths = selectionJournalPaths(directory);
  const persist: FileSelectionWriter["persist"] = async (ownership, custody) => {
    let custodySha256: string;
    try {
      custodySha256 = await saveJson(
        paths.custody,
        selectionCustodyDocument(ownership, custody),
        false,
      );
    } catch (error) {
      throw selectionJournalError("persist-custody", error);
    }
    try {
      const ownershipSha256 = await saveJson(paths.ownership, ownership, false);
      return { ownershipSha256, custodySha256 };
    } catch (error) {
      throw selectionJournalError("persist-ownership", error);
    }
  };
  const writer: FileSelectionWriter = {
    directory,
    persist,
    intentAttempted: false,
    intentInFlight: false,
    staleIntentAttempted: false,
    activeSaves: 0,
    savedOwnershipSha256: null,
    savedCustodySha256: null,
  };
  const journal = new SelectionJournal(
    owned,
    roles,
    key,
    async (ownership, custody) => {
      assert.ok(!writer.intentInFlight, "Selection intent write in progress");
      const original = writer.originalStaleCase;
      assert.ok(!original || writer.activeSaves === 0, "Original selection save in progress");
      writer.activeSaves++;
      delete writer.cleanupIntent;
      try {
        if (original) await original.assertPriorRecords();
        writer.savedOwnershipSha256 = writer.savedCustodySha256 = null;
        const saved = await persist(ownership, custody);
        writer.savedOwnershipSha256 = saved.ownershipSha256;
        writer.savedCustodySha256 = saved.custodySha256;
        if (original) await original.assertPriorRecords();
      } catch (error) {
        writer.savedOwnershipSha256 = writer.savedCustodySha256 = null;
        throw error;
      } finally {
        writer.activeSaves--;
      }
    },
    async (error) => {
      const failure = selectionSetupFailure(
        owned.body.setupStage ?? "phase-a-rollout",
        error,
        owned.body.setupCase ?? null,
        owned.body.setupStep,
      );
      process.stderr.write(`Selection journal failure ${canonicalJson(failure)}\n`);
      await saveJson(
        resolve(directory, "diagnostic/selection-journal-failure.json"),
        { ...selectionCustodyDocument(owned, {}), body: failure },
        false,
      );
    },
  );
  fileSelectionWriters.set(journal, writer);
  return journal;
}

function verifySelectionPair(value: unknown, custody: unknown, initialJob: DeviceJobObservation) {
  assertSelectionOwnership(value);
  assert.equal(value.body.mode, "verify-existing");
  assert.deepEqual(custody, selectionCustodyDocument(value, {}));

  const { issuanceDeployment: deployment, createdAt, cleanupIntentAt } = value.body;
  assert.ok(deployment);
  const observedAt = Date.parse(deployment.checkedAt),
    savedAt = Date.parse(value.checkedAt),
    intentAt = cleanupIntentAt === undefined ? createdAt : Date.parse(cleanupIntentAt),
    startedAt = Date.parse(initialJob.job.startedAt),
    endedAt = initialJob.job.completedAt ? Date.parse(initialJob.job.completedAt) : Date.now();
  assert.ok(
    startedAt <= observedAt &&
      observedAt <= createdAt &&
      createdAt <= intentAt &&
      intentAt <= savedAt &&
      savedAt <= endedAt,
    "Verify selection journal times out of order or outside initial job window",
  );
  return { owned: value, deployment };
}

function assertOwnedSelectionHistory(owned: SelectionOwnership, history: SelectionEvidence) {
  assert.equal(owned.sourceCommit, history.sourceCommit);
  assert.equal(owned.candidateSha256, history.candidateSha256);
  assert.deepEqual(owned.body.reviewedTarget, history.reviewedTarget);
  assert.deepEqual(owned.body.executorIds, history.executorIds);
  assert.equal(owned.body.agentId, history.resources?.agentId);
  assert.equal(owned.body.workspaceId, history.resources?.workspaceId);
  assert.deepEqual(
    owned.body.conversations,
    Object.fromEntries(history.cases.map((c) => [c.name, c.conversationId])),
  );
  for (const proof of history.cases) {
    assert.equal(proof.agentId, owned.body.agentId);
    assert.equal(proof.before.binding.workspaceId, owned.body.workspaceId);
    assert.equal(proof.after.binding.workspaceId, owned.body.workspaceId);
  }
}

async function localVerifySelectionPair(
  directory: string,
  expected: SelectionOwnership,
  initialJob: DeviceJobObservation,
) {
  const paths = selectionJournalPaths(directory);
  const canonical = async (path: string) => {
    const bytes = (await regularBytes(path, 1_048_576)).toString("utf8");
    const value: unknown = JSON.parse(bytes);
    assert.equal(bytes, `${canonicalJson(value)}\n`, failure);
    return value;
  };
  const { owned } = verifySelectionPair(
    await canonical(paths.ownership),
    await canonical(paths.custody),
    initialJob,
  );
  assert.deepEqual(owned, expected);
  return owned;
}

/** Application verify stage after authenticating the current job, deployment and original live history. */
export async function runSelectionVerification(
  state: SelectionOwnerState,
  input: {
    directory: string;
    out: string;
    current: DeploymentIdentity;
    cli: unknown;
    history: SelectionEvidence;
    roles: RoleContext;
    key: string;
  },
) {
  const { current, history, roles, key, directory, out, cli } = input;
  assert.equal(current.assetManifestSha256, state.loaded.candidate.assetManifestSha256);
  const owned = createVerifySelectionOwnership(state, current, history),
    journal = fileSelectionJournal(directory, owned, roles, key),
    body = owned.body;
  assertOwnedSelectionHistory(owned, history);
  await journal.save();
  let saved = structuredClone(owned);
  const progress = (
    stage: SelectionSetupStage,
    name: SelectionCase | null,
    step: SelectionSetupStep | null,
  ) => {
    body.setupStage = stage;
    body.setupCase = name;
    body.setupStep = step;
  };
  async function diagnose(error: unknown) {
    assert.ok(body.setupStage);
    body.setupFailure = selectionSetupFailure(
      body.setupStage,
      error,
      body.setupCase ?? null,
      body.setupStep,
    );
    try {
      await journal.save();
      saved = structuredClone(owned);
    } catch {
      // The original verification failure remains authoritative.
    }
  }
  let observation: Awaited<ReturnType<typeof verifyExistingSelectionReadOnly>> | undefined;
  let primaryFailure: { error: unknown } | undefined;
  try {
    observation = await verifyExistingSelectionReadOnly(roles, current, history, (name, step) =>
      progress("verify-selection", name, step),
    );
  } catch (error) {
    primaryFailure = { error };
    await diagnose(error);
  }
  try {
    await localVerifySelectionPair(directory, saved, state.job);
    await withPersistedSelectionCleanupIntent(journal, !primaryFailure, async () => {
      const persisted = await localVerifySelectionPair(directory, owned, state.job);
      body.cleanup = projectVerifySelectionCleanup(persisted);
      await journal.save();
    });
  } catch (error) {
    if (!primaryFailure) {
      primaryFailure = { error };
      progress("cleanup", null, "enter-stage");
      await diagnose(error);
    }
  }
  if (primaryFailure) throw primaryFailure.error;
  const selectionPath = resolve(directory, "selection.json");
  let selectionWritten = false;
  try {
    progress("finalize", null, "enter-stage");
    assert.ok(observation);
    assertOwnedSelectionHistory(owned, history);
    await journal.save();
    for (const [path, expected] of [
      [out, current],
      [`${out}.cli.json`, cli],
    ] as const) {
      const bytes = await regularBytes(path, 1_048_576);
      assert.ok(
        isDeepStrictEqual(JSON.parse(bytes.toString("utf8")), expected),
        "Verify selection output differs from provider checkpoint",
      );
    }
    await saveJson(selectionPath, { history, observation });
    selectionWritten = true;
    progress("complete", null, null);
    await journal.save();
    await localVerifySelectionPair(directory, owned, state.job);
  } catch (error) {
    progress("finalize", null, "enter-stage");
    await diagnose(error);
    if (selectionWritten) {
      try {
        await rm(selectionPath);
      } catch {
        // The original finalization failure remains authoritative.
      }
    }
    throw error;
  }
}

export async function operateSelection(input: {
  installationPath: string;
  out: string;
  proofsPath: string;
  confirmation: string;
  previous?: string;
  directory: string;
  recoveryStage?: "application-effects" | "finalize";
  stagedStage?: "application-effects" | "finalize" | "verify";
}) {
  const state = await selectionSetup(input.installationPath, "initial");
  const key = adminKey();
  assert.ok(
    state.context.operation === "deploy" ||
      state.context.operation === "verify" ||
      state.context.operation === "recover",
  );
  const staged =
    state.context.operation === "recover"
      ? undefined
      : await loadStagedSelectionRuntime(state, input.directory);
  if (state.target.backend !== "free") {
    assert.notEqual(state.context.operation, "recover");
    assert.ok(staged);
    const checkpoint = await staged.read(state.context.operation === "verify" ? "verify" : "sole");
    await authenticateStagedSelectionPhase(state, checkpoint, key);
    await saveJson(input.out, checkpoint.deployment, false);
    await saveJson(`${input.out}.cli.json`, checkpoint.cli, false);
    return;
  }
  await mkdir(input.directory, { recursive: true, mode: 0o700 });
  const declared = object(object(state.target.operator).deployment);
  const roles = new RoleContext(string(declared.origin), key);
  if (state.context.operation === "verify") {
    assert.ok(staged && input.stagedStage === "verify");
    const verified = await staged.read("verify");
    assert.deepEqual(verified.target, state.target);
    const current = await authenticateStagedSelectionPhase(state, verified, key);
    const history = await originalSelection(state.loaded, input.proofsPath, current);
    await runSelectionVerification(state, {
      directory: input.directory,
      out: input.out,
      current,
      cli: verified.cli,
      history,
      roles,
      key,
    });
    return;
  }
  const recovery =
      state.context.operation === "recover"
        ? await loadPostCutoverRecoveryRuntime(state)
        : undefined,
    owned = createSelectionOwnership(
      state,
      recovery
        ? {
            executorIds: recovery.intent.requests.selection.executorIds,
            conversationRequestIds: recovery.intent.requests.selection.conversationRequestIds,
            roles: recovery.intent.requests.selection.roles,
            executorRevocations: recovery.intent.requests.selection.executorRevocations,
          }
        : staged?.plan.identities,
    );
  if (recovery)
    assert.ok(
      input.recoveryStage === "application-effects" || input.recoveryStage === "finalize",
      "Recovery selection requires an explicit stage-safe command",
    );
  else
    assert.ok(
      input.stagedStage === "application-effects" ||
        input.stagedStage === "finalize" ||
        input.stagedStage === "verify",
      "Selection requires an explicit authority-isolated stage",
    );
  const completeRecoveryPhase = async (phase: "a" | "b" | "f") => {
    assert.ok(recovery);
    let observation: RecoveryProviderPhaseObservation;
    if (phase === "a") {
      assertDeployment(recovery.phaseADeployment);
      return recovery.phaseADeployment;
    } else {
      observation = (await readJson(
        resolve(recovery.directory, `phase-${phase}-checkpoint.json`),
      )) as RecoveryProviderPhaseObservation;
      assert.equal(observation.phase, phase);
      assert.equal(observation.state, `phase-${phase}-provider-observed`);
      if (phase === "f") {
        assert.equal(observation.recoveryId, recovery.intent.recoveryId);
        assert.deepEqual(observation.target, recovery.intent.target);
      }
    }
    return completeRecoveryProviderPhase({
      candidate: state.loaded.candidate,
      candidateSha256: state.loaded.hash,
      observation,
      adminToken: key,
    });
  };
  const completeStagedPhase = async (phase: "a" | "b" | "f", authenticate: boolean) => {
    assert.ok(staged);
    const checkpoint = await staged.read(phase);
    if (authenticate) await authenticateStagedSelectionPhase(state, checkpoint, key);
    return checkpoint;
  };
  const rebindSelectionCustody = async (
    retainedOwnership: SelectionOwnership,
    currentOwnership: SelectionOwnership,
    custodyPath: string,
  ) => {
    const retainedDocument = object(await readJson(custodyPath));
    assert.equal(retainedDocument.sourceCommit, retainedOwnership.sourceCommit);
    assert.equal(retainedDocument.candidateSha256, retainedOwnership.candidateSha256);
    assert.equal(retainedDocument.scope, retainedOwnership.scope);
    const retainedProducer = retainedDocument.producer;
    assertProducer(retainedProducer);
    assert.deepEqual(retainedProducer, retainedOwnership.producer);
    assert.equal(retainedDocument.jobId, retainedOwnership.jobId);
    const retainedRoles = object(object(retainedDocument.body).roles) as Record<
      string,
      LiveDeviceCustodyEnvelope
    >;
    const currentRoles: Record<string, LiveDeviceCustodyEnvelope> = {};
    const custodyFrame = (role: SelectionOwnedRole, producer: Producer): LiveDeviceCustodyFrame => {
      assert.ok(role.credential && role.mint?.expiresAt);
      const deployment = currentOwnership.body.issuanceDeployment;
      assert.ok(deployment);
      return {
        sourceCommit: currentOwnership.sourceCommit,
        candidateSha256: currentOwnership.candidateSha256,
        repositoryId: REPOSITORY_ID,
        runId: producer.runId,
        runAttempt: producer.runAttempt,
        targetIdentitySha256: deviceTargetIdentitySha256(deployment),
        credentialRef: role.credential,
        createdAt: currentOwnership.body.createdAt,
        expiresAt: role.mint.expiresAt,
      };
    };
    for (const role of currentOwnership.body.roles) {
      if (!role.custodySha256) continue;
      const envelope = retainedRoles[role.name];
      assert.ok(envelope && sha256(canonicalJson(envelope)) === role.custodySha256);
      const credential = openLiveDeviceRole({
        key,
        envelope,
        expectedFrame: custodyFrame(role, retainedProducer),
        now: Date.now(),
      });
      const resealed = sealLiveDeviceRole({
        key,
        role: credential,
        frame: custodyFrame(role, currentOwnership.producer),
        now: Date.now(),
      });
      currentRoles[role.name] = resealed;
      role.custodySha256 = sha256(canonicalJson(resealed));
    }
    return {
      ...retainedDocument,
      producer: currentOwnership.producer,
      jobId: currentOwnership.jobId,
      checkedAt: currentOwnership.checkedAt,
      body: { roles: currentRoles },
    };
  };
  if (staged && input.stagedStage === "finalize") {
    const retainedOwnership = (await readJson(
      resolve(input.directory, "ownership/selection-ownership.json"),
    )) as SelectionOwnership;
    assertSelectionOwnership(retainedOwnership);
    assert.equal(retainedOwnership.sourceCommit, state.loaded.candidate.sourceCommit);
    assert.equal(retainedOwnership.candidateSha256, state.loaded.hash);
    const partial = (await readJson(
      resolve(input.directory, "selection-staged-partial.json"),
    )) as StagedSelectionPartial;
    assert.equal(partial.schemaVersion, 1);
    assert.ok(Array.isArray(partial.cases) && partial.cases.length === selectionCases.length);
    assert.equal(partial.cleanup.state, "complete");
    const [phaseA, phaseB, phaseF] = await Promise.all([
      completeStagedPhase("a", false),
      completeStagedPhase("b", false),
      completeStagedPhase("f", true),
    ]);
    assert.deepEqual(partial.phaseB, phaseB.deployment);
    const cutover = (await readJson(
      resolve(input.directory, "cutover-receipt.json"),
    )) as CutoverReceipt;
    assertCutoverReceipt(cutover, {
      sourceCommit: state.loaded.candidate.sourceCommit,
      candidateSha256: state.loaded.hash,
      scope: state.loaded.candidate.scope,
      workerName: phaseF.deployment.workerName,
      backend: phaseF.deployment.backend,
    });
    const evidence: SelectionEvidence = {
      schemaVersion: 1,
      mode: "performed",
      sourceCommit: retainedOwnership.sourceCommit,
      candidateSha256: retainedOwnership.candidateSha256,
      reviewedTarget: state.target,
      executorIds: retainedOwnership.body.executorIds,
      phases: [
        { phase: "a", target: phaseA.target, deployment: phaseA.deployment },
        { phase: "b", target: phaseB.target, deployment: phaseB.deployment },
        { phase: "f", target: phaseF.target, deployment: phaseF.deployment },
      ],
      cases: partial.cases,
      cleanup: partial.cleanup,
      cutover,
      providerCheckpoints: true,
      resources: partial.resources,
    };
    assertSelectionEvidence(evidence, phaseF.deployment);
    const observation = await verifyExistingSelectionReadOnly(roles, phaseF.deployment, evidence);
    await saveJson(input.out, phaseF.deployment, false);
    await saveJson(`${input.out}.cli.json`, phaseF.cli, false);
    await saveJson(
      resolve(input.directory, "selection.json"),
      { history: evidence, observation },
      false,
    );
    const completedOwnership: SelectionOwnership = {
      ...retainedOwnership,
      producer: owned.producer,
      jobId: owned.jobId,
      checkedAt: new Date().toISOString(),
      body: {
        ...retainedOwnership.body,
        phases: evidence.phases.map((phase) => ({
          phase: phase.phase,
          target: phase.target,
          intentAt: new Date().toISOString(),
          deployment: phase.deployment,
        })),
        setupStage: "complete",
        setupCase: null,
        setupStep: null,
      },
    };
    assertSelectionOwnership(completedOwnership);
    await saveJson(
      resolve(input.directory, "ownership/selection-ownership.json"),
      completedOwnership,
      false,
    );
    return;
  }
  if (recovery && input.recoveryStage === "finalize") {
    const retainedOwnershipPath = await (async () => {
      for (const path of [
        resolve(input.directory, "ownership/selection-ownership.json"),
        resolve(recovery.directory, "resume-selection-ownership.json"),
      ]) {
        try {
          await regularBytes(path, 1_048_576);
          return path;
        } catch (error) {
          if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
        }
      }
      throw new Error(failure);
    })();
    const retainedCustodyPath =
      retainedOwnershipPath === resolve(input.directory, "ownership/selection-ownership.json")
        ? resolve(input.directory, "custody/selection-custody.json")
        : resolve(recovery.directory, "resume-selection-custody.json");
    const retainedOwnership = (await readJson(retainedOwnershipPath)) as SelectionOwnership;
    assertSelectionOwnership(retainedOwnership);
    assert.equal(retainedOwnership.sourceCommit, state.loaded.candidate.sourceCommit);
    assert.equal(retainedOwnership.candidateSha256, state.loaded.hash);
    const partial = (await readJson(
      resolve(recovery.directory, "selection-partial.json"),
    )) as RecoverySelectionPartial;
    assert.equal(partial.schemaVersion, 1);
    assert.equal(partial.recoveryId, recovery.intent.recoveryId);
    assert.ok(Array.isArray(partial.cases) && partial.cases.length === selectionCases.length);
    assert.ok(partial.resources);
    assert.equal(partial.cleanup.state, "complete");
    const phaseA = await completeRecoveryPhase("a");
    const phaseB = partial.phaseB;
    assertDeployment(phaseB);
    const phaseF = await completeRecoveryPhase("f");
    const { draft, phaseBProvider, phaseFProvider } = await finalizeRecoverySelectionDraft(
      recovery,
      { a: phaseA, b: phaseB, f: phaseF },
      owned,
    );
    const evidence: SelectionEvidence = {
      schemaVersion: 1,
      mode: "performed",
      sourceCommit: retainedOwnership.sourceCommit,
      candidateSha256: retainedOwnership.candidateSha256,
      reviewedTarget: state.target,
      executorIds: retainedOwnership.body.executorIds,
      phases: [
        { phase: "a", target: recovery.phaseA.target, deployment: phaseA },
        { phase: "b", target: phaseBProvider.target, deployment: phaseB },
        { phase: "f", target: phaseFProvider.target, deployment: phaseF },
      ],
      cases: partial.cases,
      cleanup: partial.cleanup,
      recovery: draft,
      resources: partial.resources,
    };
    assertSelectionEvidence(evidence, phaseF);
    const observation = await verifyExistingSelectionReadOnly(roles, phaseF, evidence);
    await saveJson(input.out, phaseF, false);
    await saveJson(`${input.out}.cli.json`, phaseFProvider.cli, false);
    await saveJson(resolve(recovery.directory, "post-cutover-recovery-draft.json"), draft, false);
    await saveJson(
      resolve(input.directory, "selection.json"),
      { history: evidence, observation },
      false,
    );
    const completedOwnership: SelectionOwnership = {
      ...retainedOwnership,
      producer: owned.producer,
      jobId: owned.jobId,
      checkedAt: new Date().toISOString(),
      body: {
        ...retainedOwnership.body,
        phases: evidence.phases.map((phase) => ({
          phase: phase.phase,
          target: phase.target,
          intentAt:
            phase.phase === "a"
              ? recovery.phaseA.recordedAt
              : phase.phase === "b"
                ? phaseBProvider.recordedAt
                : phaseFProvider.recordedAt,
          deployment: phase.deployment,
        })),
        setupStage: "complete",
        setupCase: null,
        setupStep: null,
      },
    };
    const currentCustody = await rebindSelectionCustody(
      retainedOwnership,
      completedOwnership,
      retainedCustodyPath,
    );
    assertSelectionOwnership(completedOwnership);
    await saveJson(
      resolve(input.directory, "ownership/selection-ownership.json"),
      completedOwnership,
      false,
    );
    await saveJson(
      resolve(input.directory, "custody/selection-custody.json"),
      currentCustody,
      false,
    );
    await saveJson(
      resolve(recovery.directory, "selection-complete.json"),
      {
        schemaVersion: 1,
        recoveryId: recovery.intent.recoveryId,
        draftSha256: sha256(canonicalJson(draft)),
        deploymentSha256: sha256(canonicalJson(phaseF)),
      },
      false,
    );
    return;
  }
  let restoredOwnership: unknown;
  if (recovery) {
    const restoredOwnershipPath = resolve(recovery.directory, "resume-selection-ownership.json");
    try {
      restoredOwnership = await readJson(restoredOwnershipPath);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
    }
    let restoredDraft: PostCutoverRecoveryDraft | undefined;
    try {
      restoredDraft = (await readJson(
        resolve(recovery.directory, "post-cutover-recovery-draft.json"),
      )) as PostCutoverRecoveryDraft;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
    }
    if (
      restoredOwnership !== undefined &&
      restoredDraft === undefined &&
      recovery.restoredStage === "application-selection-complete" &&
      input.recoveryStage === "application-effects"
    ) {
      assertSelectionOwnership(restoredOwnership);
      assert.equal(restoredOwnership.sourceCommit, state.loaded.candidate.sourceCommit);
      assert.equal(restoredOwnership.candidateSha256, state.loaded.hash);
      assert.equal(restoredOwnership.scope, state.loaded.candidate.scope);
      assert.equal(restoredOwnership.body.setupStage, "phase-f-rollout");
      const partial = (await readJson(
        resolve(recovery.directory, "selection-partial.json"),
      )) as RecoverySelectionPartial;
      assert.equal(partial.schemaVersion, 1);
      assert.equal(partial.recoveryId, recovery.intent.recoveryId);
      assert.equal(partial.cleanup.state, "complete");
      const currentOwnership: SelectionOwnership = {
        ...restoredOwnership,
        producer: owned.producer,
        jobId: owned.jobId,
        checkedAt: new Date().toISOString(),
        body: structuredClone(restoredOwnership.body),
      };
      const currentCustody = await rebindSelectionCustody(
        restoredOwnership,
        currentOwnership,
        resolve(recovery.directory, "resume-selection-custody.json"),
      );
      assertSelectionOwnership(currentOwnership);
      await saveJson(
        resolve(input.directory, "ownership/selection-ownership.json"),
        currentOwnership,
        false,
      );
      await saveJson(
        resolve(input.directory, "custody/selection-custody.json"),
        currentCustody,
        false,
      );
      return;
    }
    if (
      restoredOwnership !== undefined &&
      restoredDraft !== undefined &&
      (recovery.restoredStage === "selection-complete" || recovery.restoredStage === "terminal")
    ) {
      assertSelectionOwnership(restoredOwnership);
      const retainedOwnership = restoredOwnership;
      assert.equal(retainedOwnership.sourceCommit, state.loaded.candidate.sourceCommit);
      assert.equal(retainedOwnership.candidateSha256, state.loaded.hash);
      assert.equal(retainedOwnership.scope, state.loaded.candidate.scope);
      const restoredCustody = object(
        await readJson(resolve(recovery.directory, "resume-selection-custody.json")),
      );
      assert.equal(restoredCustody.sourceCommit, state.loaded.candidate.sourceCommit);
      assert.equal(restoredCustody.candidateSha256, state.loaded.hash);
      assert.equal(restoredCustody.scope, state.loaded.candidate.scope);
      const custodyBody = object(restoredCustody.body);
      const retainedCustody = object(custodyBody.roles) as Record<
        string,
        LiveDeviceCustodyEnvelope
      >;
      const current = await readJson(input.out);
      assertDeployment(current);
      const selectionDocument = object(await readJson(resolve(input.directory, "selection.json")));
      const evidence = selectionDocument.history as SelectionEvidence;
      assertSelectionEvidence(evidence, current);
      const draft = restoredDraft;
      assertRecoveryControlEvidence(draft, current);
      const completion = object(
        await readJson(resolve(recovery.directory, "selection-complete.json")),
      );
      assert.deepEqual(Object.keys(completion).sort(), [
        "deploymentSha256",
        "draftSha256",
        "recoveryId",
        "schemaVersion",
      ]);
      assert.equal(completion.schemaVersion, 1);
      assert.equal(completion.recoveryId, recovery.intent.recoveryId);
      assert.equal(completion.draftSha256, sha256(canonicalJson(draft)));
      assert.equal(completion.deploymentSha256, sha256(canonicalJson(current)));
      const phaseF = await completeRecoveryPhase("f");
      assert.deepEqual(stable(current), stable(phaseF));
      const observation = await verifyExistingSelectionReadOnly(roles, current, evidence);
      const currentOwnership: SelectionOwnership = {
        ...retainedOwnership,
        producer: owned.producer,
        jobId: owned.jobId,
        checkedAt: new Date().toISOString(),
        body: structuredClone(retainedOwnership.body),
      };
      const deployment = currentOwnership.body.issuanceDeployment;
      assert.ok(deployment);
      const currentCustody: Record<string, LiveDeviceCustodyEnvelope> = {};
      const frame = (role: SelectionOwnedRole, producer: Producer): LiveDeviceCustodyFrame => {
        assert.ok(role.credential && role.mint?.expiresAt);
        return {
          sourceCommit: currentOwnership.sourceCommit,
          candidateSha256: currentOwnership.candidateSha256,
          repositoryId: REPOSITORY_ID,
          runId: producer.runId,
          runAttempt: producer.runAttempt,
          targetIdentitySha256: deviceTargetIdentitySha256(deployment),
          credentialRef: role.credential,
          createdAt: currentOwnership.body.createdAt,
          expiresAt: role.mint.expiresAt,
        };
      };
      for (const role of currentOwnership.body.roles) {
        if (!role.custodySha256) continue;
        const envelope = retainedCustody[role.name];
        assert.ok(envelope && sha256(canonicalJson(envelope)) === role.custodySha256);
        const credential = openLiveDeviceRole({
          key,
          envelope,
          expectedFrame: frame(role, retainedOwnership.producer),
          now: Date.now(),
        });
        const resealed = sealLiveDeviceRole({
          key,
          role: credential,
          frame: frame(role, currentOwnership.producer),
          now: Date.now(),
        });
        currentCustody[role.name] = resealed;
        role.custodySha256 = sha256(canonicalJson(resealed));
      }
      assertSelectionOwnership(currentOwnership);
      const currentDraft = rebindRestoredRecoveryDraft({
        restored: draft,
        intent: recovery.intent,
        producer: owned.producer,
        producerJobId: owned.jobId,
      });
      const currentEvidence: SelectionEvidence = { ...evidence, recovery: currentDraft };
      assertRecoveryControlEvidence(currentDraft, current);
      assertSelectionEvidence(currentEvidence, current);
      await saveJson(
        resolve(input.directory, "ownership/selection-ownership.json"),
        currentOwnership,
        false,
      );
      await saveJson(
        resolve(input.directory, "custody/selection-custody.json"),
        {
          ...restoredCustody,
          producer: owned.producer,
          jobId: owned.jobId,
          checkedAt: currentOwnership.checkedAt,
          body: { roles: currentCustody },
        },
        false,
      );
      await saveJson(
        resolve(input.directory, "selection.json"),
        { history: currentEvidence, observation },
        false,
      );
      await saveJson(
        resolve(recovery.directory, "post-cutover-recovery-draft.json"),
        currentDraft,
        false,
      );
      await saveJson(
        resolve(recovery.directory, "selection-complete.json"),
        {
          schemaVersion: 1,
          recoveryId: recovery.intent.recoveryId,
          draftSha256: sha256(canonicalJson(currentDraft)),
          deploymentSha256: sha256(canonicalJson(current)),
        },
        false,
      );
      return;
    }
  }
  let resumedCustody: Record<string, LiveDeviceCustodyEnvelope> | undefined;
  if (recovery && restoredOwnership !== undefined) {
    assertSelectionOwnership(restoredOwnership);
    assert.equal(restoredOwnership.sourceCommit, state.loaded.candidate.sourceCommit);
    assert.equal(restoredOwnership.candidateSha256, state.loaded.hash);
    assert.equal(restoredOwnership.scope, state.loaded.candidate.scope);
    const currentOwnership: SelectionOwnership = {
      ...restoredOwnership,
      producer: owned.producer,
      jobId: owned.jobId,
      checkedAt: new Date().toISOString(),
      body: structuredClone(restoredOwnership.body),
    };
    const currentCustody = await rebindSelectionCustody(
      restoredOwnership,
      currentOwnership,
      resolve(recovery.directory, "resume-selection-custody.json"),
    );
    Object.assign(owned, currentOwnership);
    resumedCustody = object(object(currentCustody.body).roles) as Record<
      string,
      LiveDeviceCustodyEnvelope
    >;
  }
  const journal = fileSelectionJournal(input.directory, owned, roles, key);
  if (resumedCustody) {
    Object.assign(journal.custody, resumedCustody);
    for (const role of owned.body.roles) {
      if (role.issuance !== "known") continue;
      const envelope: LiveDeviceCustodyEnvelope | undefined = resumedCustody[role.name];
      assert.ok(envelope && role.custodySha256 === sha256(canonicalJson(envelope)));
      const issued = openLiveDeviceRole({
        key,
        envelope,
        expectedFrame: journal.frame(role),
        now: Date.now(),
      });
      journal.tokens.push(issued.token);
      journal.issued.set(role.name, issued);
    }
  }
  // Both empty custody and ownership survive a failure before the first rollout.
  await journal.save();
  function markSetupProgress(
    stage: SelectionSetupStage,
    setupCase: SelectionCase | null,
    step: SelectionSetupStep | null,
  ) {
    owned.body.setupStage = stage;
    owned.body.setupCase = setupCase;
    owned.body.setupStep = step;
  }
  async function setSetupStage(stage: SelectionSetupStage) {
    markSetupProgress(stage, null, stage === "complete" ? null : "enter-stage");
    await journal.save();
  }
  const peers: NativePeer[] = [],
    cases: SelectionCaseProof[] = [],
    retainedRevisions: SelectionWorkspaceLedger["revisions"] = [];
  let observation: unknown;
  let resourceEvidence: NonNullable<SelectionEvidence["resources"]> | undefined;
  let primaryFailure: { error: unknown } | undefined;
  try {
    await setSetupStage("phase-a-rollout");
    const issuance = recovery
      ? await (async () => {
          assert.equal(input.recoveryStage, "application-effects");
          const phaseA = await completeRecoveryPhase("a");
          const phaseB = await completeRecoveryPhase("b");
          const phaseBProvider = (await readJson(
            resolve(recovery.directory, "phase-b-checkpoint.json"),
          )) as RecoveryProviderPhaseObservation;
          owned.body.phases = owned.body.phases.filter(
            (phase) => phase.phase !== "a" && phase.phase !== "b",
          );
          owned.body.phases.push(
            {
              phase: "a",
              target: recovery.phaseA.target,
              intentAt: recovery.phaseA.recordedAt,
              deployment: phaseA,
            },
            {
              phase: "b",
              target: phaseBProvider.target,
              intentAt: phaseBProvider.recordedAt,
              deployment: phaseB,
            },
          );
          await journal.save();
          return {
            deployment: phaseB,
            configuration: await phaseConfiguration(state, phaseB, roles),
          };
        })()
      : staged
        ? await (async () => {
            assert.equal(input.stagedStage, "application-effects");
            const phaseA = await completeStagedPhase("a", false);
            const phaseB = await completeStagedPhase("b", true);
            owned.body.phases.push(
              {
                phase: "a",
                target: phaseA.target,
                intentAt: phaseA.deployment.checkedAt,
                deployment: phaseA.deployment,
              },
              {
                phase: "b",
                target: phaseB.target,
                intentAt: phaseB.deployment.checkedAt,
                deployment: phaseB.deployment,
              },
            );
            await journal.save();
            return {
              deployment: phaseB.deployment,
              configuration: await phaseConfiguration(state, phaseB.deployment, roles),
            };
          })()
        : (() => {
            throw new Error("Selection provider checkpoint unavailable");
          })();
    owned.body.issuanceDeployment = issuance.deployment;
    await journal.save();
    const config = issuance.configuration;
    assert.equal(config.workspace.kind, "computer");
    await setSetupStage("list-models");
    let models = await roles.call({
      operationId: "listModels",
      path: {},
      query: { limit: 100 },
      body: undefined,
    });
    const cursors = new Set<string>();
    let model = config.models.find(
      (m) =>
        m.providerId === "cloudflare" &&
        models.items.some(
          (v) => v.available && v.providerId === m.providerId && v.modelId === m.modelId,
        ),
    );
    while (!model && models.nextPageToken) {
      assert.ok(!cursors.has(models.nextPageToken));
      cursors.add(models.nextPageToken);
      models = await roles.call({
        operationId: "listModels",
        path: {},
        query: { limit: 100, pageToken: models.nextPageToken },
        body: undefined,
      });
      model = config.models.find(
        (m) =>
          m.providerId === "cloudflare" &&
          models.items.some(
            (v) => v.available && v.providerId === m.providerId && v.modelId === m.modelId,
          ),
      );
    }
    await setSetupStage("select-model");
    assert.ok(model, failure);
    const reviewed = { providerId: model.providerId, modelId: model.modelId };
    assert.deepEqual(releaseAgentCreateBody(reviewed).model, reviewed);
    const assertReservedCapacity = async (expected: number) => {
      const usage = await roles.call({
        operationId: "getUsage",
        path: {},
        query: {},
        body: undefined,
      });
      assert.equal(usage.reservedBytes, expected);
      return usage.reservedBytes;
    };
    const prepared = await runSelectionResourceSetup({
      candidateSha256: state.loaded.hash,
      model: reviewed,
      roles: { call: (input) => roles.call(input as never) },
      persisted: { agentId: owned.body.agentId, workspaceId: owned.body.workspaceId },
      onStage: async (stage) => {
        if (stage === "create-agent") owned.body.reviewedModel = reviewed;
        await setSetupStage(stage);
      },
      ...(recovery
        ? {
            onAgentAuthenticated: async () => {
              await assertReservedCapacity(
                releaseCapacityBytes.control + releaseCapacityBytes.agent,
              );
            },
          }
        : {}),
      persist: async (snapshot) => {
        owned.body.agentId = snapshot.agentId;
        owned.body.workspaceId = snapshot.workspaceId;
        owned.body.reviewedModel = snapshot.model;
        await journal.save();
      },
    });
    if (recovery)
      await assertReservedCapacity(
        releaseCapacityBytes.control +
          releaseCapacityBytes.agent +
          releaseCapacityBytes.selectionWorkspace,
      );
    const agent = { agentId: prepared.agentId };
    wire("WorkspaceBinding", prepared.created);
    const createdBinding = prepared.created as WorkspaceBinding;
    const binding = await roles.call({
      operationId: "describeWorkspace",
      path: { workspaceId: prepared.workspaceId },
      query: {},
      body: undefined,
    });
    assert.equal(binding.workspaceId, prepared.workspaceId);
    assert.equal(binding.config.kind, "computer");
    assert.deepEqual(binding, createdBinding);
    const initialManifest = await roles.call({
      operationId: "getWorkspaceManifest",
      path: { workspaceId: binding.workspaceId },
      query: { revision: binding.revision },
      body: undefined,
    });
    wire("ManifestResponse", initialManifest);
    assert.equal(initialManifest.workspaceId, binding.workspaceId);
    assert.equal(initialManifest.revision, binding.revision);
    assert.equal(initialManifest.manifestHash, binding.manifestHash);
    await assertFreshSelectionWorkspace(binding, initialManifest.manifest);
    const genesis = Object.freeze({
      version: 1,
      label: "create",
      revision: binding.revision,
      manifestHash: binding.manifestHash,
      bindingVersion: binding.bindingVersion,
      baseRevision: null,
      commitId: null,
      commitDigest: null,
      receiptSha256: null,
    } satisfies SelectionWorkspaceLedger["revisions"][number]);
    retainedRevisions.push(genesis);
    await setSetupStage("create-conversations");
    for (const name of selectionCases) {
      const conversation = await createConversationWithRetry(
        roles,
        {
          operationId: "createConversation",
          path: { agentId: agent.agentId },
          query: {},
          body: { requestId: owned.body.conversationRequestIds[name], title: `selection-${name}` },
        },
        name,
        async (attempt) => {
          if (!owned.body.setupAttempts) owned.body.setupAttempts = [];
          const setupAttempts = owned.body.setupAttempts,
            index = setupAttempts.findIndex(
              (saved) => saved.case === attempt.case && saved.attempt === attempt.attempt,
            );
          if (index === -1) setupAttempts.push(attempt);
          else setupAttempts[index] = attempt;
          await journal.save();
        },
      );
      owned.body.conversations[name] = conversation.conversationId;
      await journal.save();
    }
    await setSetupStage("prepare-writer");
    const writerScope = {
      ...emptySelectionScope(),
      workspaceIds: [binding.workspaceId],
      actions: ["workspace.write", "workspace.read", "workspaces.read"],
    };
    const writerRole = await scopedRole(journal, "writer", writerScope),
      writer = await installedClient(state.installed, roles.endpoint, writerRole.token);
    const seeded = await publishNotes(
      journal,
      writer,
      binding,
      Buffer.from(`selection-input:${randomUUID()}\n`),
    );
    let workspace = seeded.workspace;
    retainedRevisions.push(selectionRetentionRevision(2, "seed", seeded.workspace, seeded.receipt));
    const logical = (await writer.negotiate()).deploymentId;
    await setSetupStage("register-executors");
    for (const [index, executorId] of owned.body.executorIds.entries()) {
      const resources: ResourceScope = {
        ...emptySelectionScope(),
        agentIds: [agent.agentId],
        conversationIds: Object.values(owned.body.conversations),
        workspaceIds: [binding.workspaceId],
        executorIds: [executorId],
        tools: ["shell"],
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
      };
      const role = await scopedRole(
        journal,
        index === 0 ? "peer-a" : "peer-b",
        resources,
        "executor",
        executorId,
      );
      owned.body.nativeClosure = "running";
      await journal.save();
      peers.push(
        await openJournaledSelectionNativePeer(journal, index === 0 ? "peer-a" : "peer-b", {
          installed: state.installed,
          roles,
          role,
          executorId,
          resources,
          workspace,
          logicalApplicationId: logical,
        }),
      );
    }
    const pair = peers as [NativePeer, NativePeer];
    await setSetupStage("exercise-routing");
    const dispatchContext = recovery ? "recovery" : staged ? "staged" : "historical";
    if (!resumedCustody && dispatchContext !== "historical")
      beginOriginalSelectionCases(
        journal,
        roles,
        dispatchContext,
        issuance.deployment,
        logical,
        genesis,
      );
    async function perform(name: SelectionCase, configuration: Configuration) {
      const proof = await runCase({
        journal,
        installed: state.installed,
        name,
        workspace,
        peers: pair,
        configuration,
        writer,
        progress: (step) => markSetupProgress("exercise-routing", name, step),
        dispatchContext,
      });
      cases.push(proof);
      workspace = proof.after;
      const receipt =
        proof.receipt ??
        (proof.intervention?.kind === "revision" ? proof.intervention.receipt : undefined);
      if (receipt) {
        if (
          name !== "preferred-a" &&
          name !== "preferred-b" &&
          name !== "override-a" &&
          name !== "stale-revision"
        )
          throw new Error(failure);
        const version = {
          "preferred-a": 3,
          "preferred-b": 4,
          "override-a": 5,
          "stale-revision": 6,
        } as const;
        retainedRevisions.push(
          selectionRetentionRevision(version[name], name, proof.after, receipt),
        );
      }
    }
    await perform("preferred-a", issuance.configuration);
    markSetupProgress("exercise-routing", "preferred-a", "settle-peers");
    await Promise.all(peers.map((p) => p.settled()));
    markSetupProgress("exercise-routing", "preferred-a", "snapshot-peers");
    const beforeRollout = await Promise.all(peers.map((p) => p.snapshot()));
    const b = issuance;
    assert.ok(recovery || staged);
    assert.deepEqual(await Promise.all(peers.map((p) => p.snapshot())), beforeRollout);
    await setSetupStage("exercise-routing");
    await perform("preferred-b", b.configuration);
    await perform("override-a", b.configuration);
    await perform("stale-revision", b.configuration);
    await perform("expired-grant", b.configuration);
    await perform("stale-executor", b.configuration);
    assert.ok(owned.body.reviewedModel && owned.body.agentId && owned.body.workspaceId);
    resourceEvidence = {
      agentRequestId: stableReleaseAgentRequestId,
      agentName: "selection-acceptance",
      model: owned.body.reviewedModel,
      agentId: owned.body.agentId,
      workspaceRequestId: owned.body.workspaceRequestId,
      workspaceId: owned.body.workspaceId,
      retention: {
        workspaceId: owned.body.workspaceId,
        retainedLimit: freeRetainedVersions,
        revisions: retainedRevisions,
        currentRevision: workspace.binding.revision,
      },
    };
    assertSelectionWorkspaceLedger(resourceEvidence.retention);
    markSetupProgress("exercise-routing", "stale-executor", "settle-peers");
    await Promise.all(peers.map((p) => p.settled()));
    await setSetupStage("phase-f-rollout");
    assert.ok(recovery || staged);
  } catch (error) {
    primaryFailure = { error };
    owned.body.setupFailure = selectionSetupFailure(
      owned.body.setupStage ?? "phase-a-rollout",
      error,
      owned.body.setupCase ?? null,
      owned.body.setupStep ?? null,
    );
    try {
      await journal.save();
    } catch {
      // The original selection failure remains authoritative.
    }
  } finally {
    try {
      await withPersistedSelectionCleanupIntent(journal, !primaryFailure, async () => {
        const closure = await Promise.allSettled(peers.map((peer) => peer.close()));
        owned.body.nativeClosure = closure.every((row) => row.status === "fulfilled")
          ? "closed"
          : "unknown";
        try {
          await journal.save();
        } catch (error) {
          if (!primaryFailure) {
            primaryFailure = { error };
            owned.body.setupFailure = selectionSetupFailure("cleanup", error, null, "enter-stage");
          }
        }
        try {
          owned.body.cleanup = await cleanupSelectionResources({
            ownership: owned,
            roles,
            settleStage: (stage) => settleOwnedStage(journal, state.installed, stage),
          });
          assert.equal(owned.body.cleanup.state, "complete");
        } catch (error) {
          if (!primaryFailure) {
            primaryFailure = { error };
            owned.body.setupFailure = selectionSetupFailure("cleanup", error, null, "enter-stage");
          }
        }
        try {
          await journal.save();
        } catch (error) {
          if (!primaryFailure) {
            primaryFailure = { error };
            owned.body.setupFailure = selectionSetupFailure("cleanup", error, null, "enter-stage");
            try {
              await journal.save();
            } catch {
              // The original cleanup persistence failure remains authoritative.
            }
          }
        }
      });
    } catch (error) {
      if (!primaryFailure) {
        primaryFailure = { error };
        markSetupProgress("cleanup", null, "enter-stage");
        owned.body.setupFailure = selectionSetupFailure("cleanup", error, null, "enter-stage");
        try {
          await journal.save();
        } catch {
          // The original cleanup-entry persistence failure remains authoritative.
        }
      }
    }
  }
  if (primaryFailure) throw primaryFailure.error;
  if (recovery && input.recoveryStage === "application-effects") {
    assert.ok(resourceEvidence);
    assert.ok(owned.body.cleanup && owned.body.cleanup.state === "complete");
    assert.equal(owned.body.setupStage, "phase-f-rollout");
    const phaseB = owned.body.phases.find((phase) => phase.phase === "b")?.deployment;
    assertDeployment(phaseB);
    const partial: RecoverySelectionPartial = {
      schemaVersion: 1,
      recoveryId: recovery.intent.recoveryId,
      cases,
      resources: resourceEvidence,
      cleanup: owned.body.cleanup,
      phaseB,
    };
    await saveJson(resolve(recovery.directory, "selection-partial.json"), partial, false);
    await state.installed.verifyUnchanged();
    return;
  }
  if (staged && input.stagedStage === "application-effects") {
    assert.ok(resourceEvidence);
    assert.ok(owned.body.cleanup && owned.body.cleanup.state === "complete");
    assert.equal(owned.body.setupStage, "phase-f-rollout");
    const phaseB = owned.body.phases.find((phase) => phase.phase === "b")?.deployment;
    assertDeployment(phaseB);
    const partial: StagedSelectionPartial = {
      schemaVersion: 1,
      cases,
      resources: resourceEvidence,
      cleanup: owned.body.cleanup,
      phaseB,
    };
    await saveJson(resolve(input.directory, "selection-staged-partial.json"), partial, false);
    await state.installed.verifyUnchanged();
    return;
  }
  try {
    await setSetupStage("finalize");
    const current = owned.body.phases[2]?.deployment;
    assert.ok(current);
    const recoveryControl = recovery
      ? await (async () => {
          const phaseB = object(
            await readJson(resolve(recovery.directory, "phase-b-checkpoint.json")),
          );
          const phaseF = object(
            await readJson(resolve(recovery.directory, "phase-f-checkpoint.json")),
          );
          const phaseADeployment = owned.body.phases[0]?.deployment;
          const phaseBDeployment = owned.body.phases[1]?.deployment;
          const phaseFDeployment = owned.body.phases[2]?.deployment;
          assert.ok(phaseADeployment && phaseBDeployment && phaseFDeployment);
          const phases = {
            a: phaseADeployment,
            b: phaseBDeployment,
            f: phaseFDeployment,
          };
          const capacity = {
            afterReclaim: recovery.afterReclaim,
            stableAgent: releaseCapacityBytes.control + releaseCapacityBytes.agent,
            selection:
              releaseCapacityBytes.control +
              releaseCapacityBytes.agent +
              releaseCapacityBytes.selectionWorkspace,
          };
          const checkpoint = (
            state: RecoveryCheckpoint["state"],
            recordedAt: string,
            deployment?: DeploymentIdentity,
            provider?: Record<string, unknown>,
          ): RecoveryCheckpoint => ({
            state,
            recordedAt,
            evidenceSha256: recoveryCheckpointEvidenceSha256(state, {
              intent: recovery.intent as unknown as Record<string, unknown>,
              phases,
              reclaim: recovery.reclaim as unknown as Record<string, unknown>,
              capacity,
              ...(provider
                ? {
                    provider: {
                      configSha256: string(provider.providerConfigSha256),
                      versionSha256: string(provider.providerVersionSha256),
                    },
                  }
                : {}),
            }),
            ...(deployment ? { deployment } : {}),
            ...(provider
              ? {
                  providerConfigSha256: string(provider.providerConfigSha256),
                  providerVersionSha256: string(provider.providerVersionSha256),
                }
              : {}),
          });
          const checkpoints: RecoveryCheckpoint[] = [
            checkpoint("intent-uploaded", recovery.intent.recordedAt),
            checkpoint("phase-a-observed", recovery.phaseA.recordedAt, phaseADeployment, {
              providerConfigSha256: recovery.phaseA.providerConfigSha256,
              providerVersionSha256: recovery.phaseA.providerVersionSha256,
            }),
            checkpoint(
              "reclaim-intent-persisted",
              string(recovery.reclaimCheckpoints[0]?.recordedAt),
            ),
            ...(recovery.reclaim.workspaceTombstoneId
              ? [
                  checkpoint(
                    "workspace-tombstoned",
                    string(
                      recovery.reclaimCheckpoints.find(
                        (row) => row.state === "workspace-tombstoned",
                      )?.recordedAt,
                    ),
                  ),
                ]
              : []),
            checkpoint(
              "control-released",
              string(
                recovery.reclaimCheckpoints.find((row) => row.state === "control-released")
                  ?.recordedAt,
              ),
            ),
            checkpoint("phase-b-observed", string(phaseB.recordedAt), phaseBDeployment, phaseB),
            checkpoint("phase-f-observed", string(phaseF.recordedAt), phaseFDeployment, phaseF),
          ];
          const draft: PostCutoverRecoveryDraft = {
            schemaVersion: 2,
            kind: "post-cutover-deploy-recovery-draft",
            producer: owned.producer,
            producerJobId: owned.jobId,
            intent: recovery.intent,
            historicalCutover: recovery.historicalCutover,
            preDeployCustody: recovery.preDeployCustody,
            phases,
            reclaim: recovery.reclaim,
            capacity,
            checkpoints,
          };
          await saveJson(resolve(recovery.directory, "post-cutover-recovery-draft.json"), draft);
          return draft;
        })()
      : undefined;
    const cutover = recovery
      ? recovery.historicalCutover
      : ((await readJson(resolve(input.directory, "cutover-receipt.json"))) as CutoverReceipt);
    assertCutoverReceipt(cutover, {
      workerName: current.workerName,
      backend: current.backend,
    });
    if (recoveryControl) assertRecoveryControlEvidence(recoveryControl, current);
    const reviewedModel = owned.body.reviewedModel;
    const agentId = owned.body.agentId;
    const workspaceId = owned.body.workspaceId;
    assert.ok(reviewedModel && agentId && workspaceId && resourceEvidence);
    assert.equal(owned.body.agentRequestId, stableReleaseAgentRequestId);
    const evidence: SelectionEvidence = {
      schemaVersion: 1,
      mode: "performed",
      sourceCommit: owned.sourceCommit,
      candidateSha256: owned.candidateSha256,
      reviewedTarget: state.target,
      executorIds: owned.body.executorIds,
      phases: owned.body.phases.map((p) => {
        assert.ok(p.deployment);
        return { phase: p.phase, target: p.target, deployment: p.deployment };
      }),
      cases,
      cleanup: owned.body.cleanup!,
      ...(recoveryControl ? { recovery: recoveryControl } : { cutover }),
      resources: resourceEvidence,
    };
    assertSelectionEvidence(evidence, current);
    roles.assertSanitized(evidence, journal.tokens);
    assert.ok(observation);
    await saveJson(resolve(input.directory, "selection.json"), { history: evidence, observation });
    await state.installed.verifyUnchanged();
  } catch (error) {
    owned.body.setupFailure = selectionSetupFailure("finalize", error, null, "enter-stage");
    try {
      await journal.save();
    } catch {
      // The original finalization failure remains authoritative.
    }
    throw error;
  }
  try {
    await setSetupStage("complete");
  } catch (error) {
    markSetupProgress("finalize", null, "enter-stage");
    owned.body.setupFailure = selectionSetupFailure("finalize", error, null, "enter-stage");
    try {
      await journal.save();
    } catch {
      // The original completion persistence failure remains authoritative.
    }
    throw error;
  }
}

function assertCurrentSelectionWorkspaceContinuity(evidence: SelectionEvidence) {
  assert.deepEqual(
    evidence.cases.map((proof) => proof.name),
    selectionEvidenceCases,
  );
  assert.ok(evidence.resources);
  const ledger = evidence.resources.retention;
  assertSelectionWorkspaceLedger(ledger);
  const seed = ledger.revisions[1];
  const first = evidence.cases[0];
  assert.ok(seed && first);
  const { workspaceId, bindingVersion, revision, manifestHash } = first.before.binding;
  assert.deepEqual(
    { workspaceId, bindingVersion, revision, manifestHash },
    {
      workspaceId: ledger.workspaceId,
      bindingVersion: seed.bindingVersion,
      revision: seed.revision,
      manifestHash: seed.manifestHash,
    },
    "First selection case must start from the retained seed",
  );

  let workspace = first.before;
  for (const [index, proof] of evidence.cases.entries()) {
    assert.deepEqual(proof.before, workspace, `${proof.name} workspace before is disconnected`);
    if (proof.name === "expired-grant" || proof.name === "stale-executor") {
      assert.ok(!proof.job && !proof.receipt && proof.intervention?.kind !== "revision");
      assert.deepEqual(proof.after, proof.before, `${proof.name} must not advance the workspace`);
      continue;
    }

    let receipt = proof.receipt;
    if (proof.name === "stale-revision") {
      assert.ok(!proof.job && !receipt && proof.intervention?.kind === "revision");
      receipt = proof.intervention.receipt;
      assert.equal(receipt.jobId, undefined);
      assert.equal(receipt.providerKind, "computer");
    } else {
      assert.ok(proof.job && receipt);
    }
    wire("CommitReceipt", receipt);
    assert.equal(
      receipt.baseRevision,
      proof.before.binding.revision,
      `${proof.name} receipt does not extend its workspace base`,
    );
    const version = ([3, 4, 5, 6] as const)[index];
    assert.ok(version);
    assert.deepEqual(
      ledger.revisions[version - 1],
      selectionRetentionRevision(version, proof.name, proof.after, receipt),
      `${proof.name} receipt does not match the retained workspace revision`,
    );
    assert.equal(proof.after.binding.workspaceId, ledger.workspaceId);
    workspace = proof.after;
  }
  assert.equal(ledger.currentRevision, workspace.binding.revision);
  return ledger;
}

async function verifySelectionRetention(roles: ReleaseCaller, ledger: SelectionWorkspaceLedger) {
  assertSelectionWorkspaceLedger(ledger);
  for (const row of ledger.revisions) {
    const saved = (await roles.call({
      operationId: "getWorkspaceManifest",
      path: { workspaceId: ledger.workspaceId },
      query: { revision: row.revision },
      body: undefined,
    })) as OperationValue<"getWorkspaceManifest">;
    wire("ManifestResponse", saved);
    assert.equal(saved.workspaceId, ledger.workspaceId);
    assert.equal(saved.revision, row.revision);
    assert.equal(saved.manifestHash, row.manifestHash);
    assert.equal(await manifestDigest(saved.manifest), row.manifestHash);
    if (row.commitId && row.commitDigest && row.receiptSha256) {
      const receipt = (await roles.call({
        operationId: "getCommitReceipt",
        path: { workspaceId: ledger.workspaceId, commitId: row.commitId },
        query: { commitDigest: row.commitDigest },
        body: undefined,
      })) as CommitReceipt;
      wire("CommitReceipt", receipt);
      assert.equal(sha256(canonicalJson(receipt)), row.receiptSha256);
      assert.equal(receipt.baseRevision, row.baseRevision);
      assert.equal(receipt.revision, row.revision);
      assert.equal(receipt.manifestHash, row.manifestHash);
    }
  }
}

function selectionCaseOutcome(
  proof: SelectionCaseProof,
  receipt?: CommitReceipt,
): SelectionCaseOutcome {
  if (proof.job) {
    assert.ok(
      receipt && proof.job.state === "completed" && proof.job.evidence.kind === "committed",
    );
    assert.deepEqual(receipt, proof.receipt);
    assert.deepEqual(receipt, proof.job.evidence.receipt);
    assert.equal(receipt.jobId, proof.job.jobId);
    assert.equal(receipt.workspaceId, proof.after.binding.workspaceId);
    assert.equal(receipt.baseRevision, proof.before.binding.revision);
    assert.equal(receipt.revision, proof.after.binding.revision);
    assert.equal(receipt.manifestHash, proof.after.binding.manifestHash);
    return { jobId: proof.job.jobId, receiptSha256: sha256(canonicalJson(receipt)) };
  }
  assert.equal(receipt, undefined);
  assert.ok(proof.expected.refusal);
  return { refusal: proof.expected.refusal };
}

function selectionCaseObservation(
  proof: SelectionCaseProof,
  outcome: SelectionCaseOutcome,
): SelectionCaseObservation {
  const files = (workspace: RecoveryWorkspaceCanary) => {
    const records = workspace.files.map(({ path, size, sha256 }) => ({ path, size, sha256 }));
    wire("Manifest", {
      version: 1,
      entries: records.map((row) => ({ type: "file", mode: 420, ...row })),
    });
    return records;
  };
  return {
    name: proof.name,
    conversationId: string(proof.conversationId),
    taskId: string(proof.task.taskId),
    before: files(proof.before),
    after: files(proof.after),
    ...outcome,
  };
}

function assertSelectionReadOnlyObservation(
  value: unknown,
  deployment: DeploymentIdentity,
  history: SelectionEvidence,
): asserts value is SelectionReadOnlyObservation {
  assertCurrentSelectionWorkspaceContinuity(history);
  const observation = rawObject(value, [
    "schemaVersion",
    "providerDeploymentId",
    "workerVersionId",
    "casesSha256",
    "checkedAt",
    "cases",
  ]);
  assert.equal(observation.schemaVersion, 1);
  assert.equal(observation.providerDeploymentId, deployment.deploymentId);
  assert.equal(observation.workerVersionId, deployment.workerVersionId);
  assert.equal(observation.casesSha256, sha256(canonicalJson(history.cases)));
  const checkedAt = string(observation.checkedAt);
  assert.equal(new Date(checkedAt).toISOString(), checkedAt);
  assert.ok(Date.parse(checkedAt) >= Date.parse(deployment.checkedAt));
  assert.deepEqual(
    observation.cases,
    history.cases.map((proof) =>
      selectionCaseObservation(proof, selectionCaseOutcome(proof, proof.receipt)),
    ),
  );
}

const selectionReplayLimit = 1000;

async function verifySelectionEventBoundary(reader: ReleaseCaller, proof: SelectionCaseProof) {
  assert.ok(proof.events.length <= selectionReplayLimit);
  assert.equal(proof.admittedEventSeq, proof.admission.eventSeq);
  const through = Math.max(...proof.events.map((event) => event.eventSeq), proof.admittedEventSeq);
  assert.ok(Number.isSafeInteger(through) && through > 0 && through <= selectionReplayLimit);
  const state = proof.task.status.state;
  if (!proof.job) assert.ok(["completed", "failed", "interrupted", "cancelled"].includes(state));
  const terminalType = state === "completed" ? "task.completed" : "task.interrupted";
  let after = 0;
  let closed = Boolean(proof.job);
  const events: DurableEvent[] = [];
  while (after < through || !closed) {
    const limit = Math.min(
      wireLimits.replayPage,
      (closed ? through : selectionReplayLimit) - after,
    );
    assert.ok(limit > 0, "Selection replay limit exceeded before closure");
    const page = (await reader.call({
      operationId: "replayEvents",
      path: { id: proof.conversationId },
      query: { after, limit },
      body: undefined,
    })) as OperationValue<"replayEvents">;
    wire("ReplayPage", page);
    assert.equal(page.after, after);
    assert.ok(page.retainedFloor <= 1 && page.events.length > 0 && page.events.length <= limit);
    assert.equal(page.nextAfter, page.events.at(-1)?.eventSeq);
    assert.ok(page.nextAfter <= page.through && page.through <= page.lastEventSeq);
    assert.equal(page.hasMore, page.nextAfter < page.through);
    for (const event of page.events) {
      assert.equal(event.eventSeq, after + 1);
      assert.equal(event.conversationId, proof.conversationId);
      after = event.eventSeq;
      events.push(event);
      if (!proof.job) {
        assert.ok(event.type !== "approval.requested" && !event.jobId, "Refusal acquired work");
        if (
          !closed &&
          event.taskId === proof.task.taskId &&
          (event.type === "task.completed" || event.type === "task.interrupted")
        ) {
          assert.equal(event.type, terminalType);
          assert.ok(after > proof.admittedEventSeq);
          assert.deepEqual(event.payload, proof.task);
          closed = true;
        }
      }
      if (after >= through && closed) break;
    }
    if (after < through || !closed)
      assert.ok(page.hasMore, "Selection replay ended before closure");
  }
  for (const event of proof.events) assert.deepEqual(events[event.eventSeq - 1], event);
  const admitted = events[proof.admittedEventSeq - 1];
  assert.ok(admitted && admitted.type === "message.committed");
  assert.equal(admitted.taskId, proof.task.taskId);
  assert.equal(admitted.timestamp, proof.admittedAt);
  assert.equal(object(admitted.payload).messageId, proof.admission.messageId);
}

export async function verifyExistingSelectionReadOnly(
  roles: Pick<RoleContext, "call" | "readWorkspaceFile">,
  current: DeploymentIdentity,
  evidence: SelectionEvidence,
  progress: (name: SelectionCase, step: SelectionSetupStep) => void = () => {},
): Promise<SelectionReadOnlyObservation> {
  const ledger = assertCurrentSelectionWorkspaceContinuity(evidence);
  const reader = readOnlyReleaseCaller({ call: (input) => roles.call(input as never) });
  await awaitPhaseConfiguration(
    current,
    async () =>
      (await reader.call({
        operationId: "getConfiguration",
        path: {},
        query: {},
        body: undefined,
      })) as Configuration,
  );
  const observations: SelectionCaseObservation[] = [];
  const readWorkspace = async (workspace: RecoveryWorkspaceCanary) => {
    const selected = (await reader.call({
      operationId: "getWorkspaceManifest",
      path: { workspaceId: workspace.binding.workspaceId },
      query: { revision: workspace.binding.revision },
      body: undefined,
    })) as OperationValue<"getWorkspaceManifest">;
    wire("ManifestResponse", selected);
    assert.equal(selected.workspaceId, workspace.binding.workspaceId);
    assert.equal(selected.revision, workspace.binding.revision);
    assert.equal(selected.manifestHash, workspace.binding.manifestHash);
    assert.equal(await manifestDigest(selected.manifest), workspace.binding.manifestHash);
    assert.deepEqual(
      selected.manifest.entries,
      workspace.files.map((file) => ({ type: "file", mode: 420, ...file })),
    );
    for (const file of workspace.files) {
      const bytes = await roles.readWorkspaceFile(
        workspace.binding.workspaceId,
        workspace.binding.revision,
        file.path,
      );
      assert.equal(bytes.byteLength, file.size);
      assert.equal(sha256(bytes), file.sha256);
    }
  };
  for (const proof of evidence.cases) {
    progress(proof.name, "verify-task");
    const task = (await reader.call({
      operationId: "describeTask",
      path: { id: proof.admission.taskId },
      query: {},
      body: undefined,
    })) as Task;
    wire("Task", task);
    assert.deepEqual(task, proof.task);
    const conversation = (await reader.call({
      operationId: "getConversation",
      path: { id: proof.conversationId },
      query: {},
      body: undefined,
    })) as OperationValue<"getConversation">;
    assert.equal(conversation.conversation.conversationId, proof.conversationId);
    assert.equal(conversation.conversation.agentId, proof.agentId);
    progress(proof.name, "verify-workspace");
    await readWorkspace(proof.before);
    await readWorkspace(proof.after);
    let receipt: CommitReceipt | undefined;
    if (proof.job) {
      progress(proof.name, "verify-job");
      const job = (await reader.call({
        operationId: "describeJob",
        path: { id: proof.job.jobId },
        query: {},
        body: undefined,
      })) as Job;
      wire("Job", job);
      assert.deepEqual(job, proof.job);
      assert.ok(proof.receipt);
      receipt = (await reader.call({
        operationId: "getCommitReceipt",
        path: {
          workspaceId: proof.receipt.workspaceId,
          commitId: proof.receipt.commitId,
        },
        query: { commitDigest: proof.receipt.commitDigest },
        body: undefined,
      })) as CommitReceipt;
      wire("CommitReceipt", receipt);
    }
    progress(proof.name, "verify-events");
    await verifySelectionEventBoundary(reader, proof);
    observations.push(selectionCaseObservation(proof, selectionCaseOutcome(proof, receipt)));
  }
  await verifySelectionRetention(reader, ledger);
  const last = evidence.cases.at(-1);
  assert.ok(last);
  progress(last.name, "verify-final-workspace");
  const binding = await reader.call({
    operationId: "describeWorkspace",
    path: { workspaceId: last.after.binding.workspaceId },
    query: {},
    body: undefined,
  });
  assert.deepEqual(binding, last.after.binding);
  return {
    schemaVersion: 1,
    providerDeploymentId: current.deploymentId,
    workerVersionId: current.workerVersionId,
    casesSha256: sha256(canonicalJson(evidence.cases)),
    checkedAt: new Date().toISOString(),
    cases: observations,
  };
}

export async function verifyExistingSelection(
  installed: Installed,
  journal: SelectionJournal,
  current: DeploymentIdentity,
  evidence: Pick<SelectionEvidence, "cases"> & { resources?: SelectionEvidence["resources"] },
  progress: (name: SelectionCase, step: SelectionSetupStep) => void = () => {},
) {
  const request = deviceReadRequests(),
    observations: unknown[] = [];
  await phaseConfiguration(
    { loaded: { candidate: installed.candidate, hash: installed.hash } },
    current,
    journal.roles,
  );
  for (const proof of evidence.cases) {
    progress(proof.name, "verify-client-roles");
    const resources = {
      ...caseScope(journal.ownership.body, proof.name),
      actions: [
        "conversations.read",
        "tasks.read",
        "jobs.read",
        "events.read",
        "workspace.read",
        "workspaces.read",
      ],
    };
    const role =
      journal.issued.get(`${proof.name}-client`) ??
      (await scopedRole(journal, `${proof.name}-client`, resources));
    const exportRole =
      journal.issued.get(`${proof.name}-export`) ??
      (await scopedRole(
        journal,
        `${proof.name}-export`,
        selectionExportScope(proof.agentId, proof.conversationId),
        "admin",
      ));
    const client = await installedClient(installed, current.origin, role.token),
      exporter = {
        client: await installedClient(installed, current.origin, exportRole.token),
        credential: exportRole.credential,
      };
    progress(proof.name, "verify-task");
    const task = await request(() => client.tasks.get(proof.admission.taskId));
    assert.equal(task.conversationId, proof.conversationId);
    assert.deepEqual(task, proof.task);
    progress(proof.name, "verify-transcript");
    const fresh = await exported(journal, exporter, proof.name),
      calls = selectionAttempt(fresh.transcript, proof.expected);
    assert.deepEqual(calls, proof.calls);
    assert.deepEqual(
      fresh.transcript.messages.map((m) => m.content),
      proof.prompts,
    );
    assert.equal(fresh.transcript.messages.at(-1)?.messageId, proof.admission.messageId);
    if (proof.job) {
      progress(proof.name, "verify-job");
      const job = await request(() => client.jobs.get(proof.job!.jobId));
      assert.deepEqual(job, proof.job);
      assert.ok(proof.receipt);
      const receipt = await request(() =>
        client.uploads.receipt(proof.receipt!.workspaceId, proof.receipt!.commitId, {
          commitDigest: proof.receipt!.commitDigest,
        }),
      );
      assert.deepEqual(receipt, proof.receipt);
    }
    progress(proof.name, "verify-workspace");
    await publicBytes(client, proof.before);
    await publicBytes(client, proof.after);
    const through = Math.max(
      ...proof.events.map((event) => event.eventSeq),
      proof.admission.eventSeq,
      proof.admittedEventSeq,
    );
    assert.ok(through <= 1000);
    progress(proof.name, "verify-events");
    let after = 0;
    const events: DurableEvent[] = [];
    while (after < through) {
      const page = await request(() =>
        client.conversations.events(proof.conversationId, { after }),
      );
      assert.ok(page.retainedFloor <= 1);
      const previous = after;
      for (const event of page.events.filter((e) => e.eventSeq <= through)) {
        assert.equal(event.eventSeq, after + 1);
        after = event.eventSeq;
        events.push(event);
      }
      assert.ok(after > previous && (after >= through || page.hasMore));
    }
    for (const event of proof.events)
      assert.deepEqual(
        events.find((current) => current.eventSeq === event.eventSeq),
        event,
      );
    const admitted = events.find((event) => event.eventSeq === proof.admittedEventSeq);
    assert.ok(admitted && admitted.type === "message.committed");
    assert.equal(admitted.timestamp, proof.admittedAt);
    assert.equal(object(admitted.payload).messageId, proof.admission.messageId);
    observations.push({
      name: proof.name,
      conversationId: proof.conversationId,
      taskId: task.taskId,
      exportOperationId: fresh.operationId,
      callFactsSha256: sha256(canonicalJson(calls)),
      before: proof.before.files,
      after: proof.after.files,
      ...(proof.job
        ? { jobId: proof.job.jobId, receiptSha256: sha256(canonicalJson(proof.receipt)) }
        : { refusal: proof.expected.refusal }),
      credential: role.credential,
      exportCredential: exportRole.credential,
    });
  }
  if (evidence.resources)
    await verifySelectionRetention(
      { call: (input) => journal.roles.call(input as never) },
      evidence.resources.retention,
    );
  const last = evidence.cases.at(-1)!;
  progress(last.name, "verify-final-workspace");
  const binding = await journal.roles.call({
    operationId: "describeWorkspace",
    path: { workspaceId: last.after.binding.workspaceId },
    query: {},
    body: undefined,
  });
  assert.deepEqual(binding, last.after.binding);
  return {
    providerDeploymentId: current.deploymentId,
    workerVersionId: current.workerVersionId,
    casesSha256: sha256(canonicalJson(evidence.cases)),
    checkedAt: new Date().toISOString(),
    cases: observations,
  };
}

async function originalSelection(
  loaded: LoadedDeviceCandidate,
  proofsPath: string,
  current: DeploymentIdentity,
): Promise<SelectionEvidence> {
  const bundle = await readProofBundle(proofsPath),
    matches = bundle.proofs.filter((proof) => proof.receipt.kind === "live");
  assert.equal(matches.length, 1);
  const proof = matches[0]!;
  assert.equal(proof.receipt.candidateSha256, loaded.hash);
  const gate = await regularBytes(resolve(proof.directory, "gate.json"));
  await verifyProducer(
    loaded.candidate,
    "live",
    proof.receipt.producer,
    proof.artifact,
    githubRequest(process.env.GITHUB_TOKEN),
    Date.now(),
    sha256(gate),
  );
  await verifyPayload(proof.directory, proof.receipt.files, ["gate.json"]);
  assert.deepEqual(proof.receipt.deployments.map(stable), [stable(current)]);
  const claim = proof.receipt.claims.find((c) => c.id === "selection-acceptance");
  assert.ok(claim?.outcome === "pass");
  const path = "device-phases/initial/selection.json",
    file = proof.receipt.files.find((file) => file.path === path);
  assert.ok(file);
  const bytes = await regularBytes(resolve(proof.directory, path), 1048576);
  assert.equal(bytes.length, file.size);
  assert.equal(sha256(bytes), file.sha256);
  // Authenticated archived history is v1 independently of the archived observation format.
  const document = rawObject(JSON.parse(bytes.toString("utf8")), ["history", "observation"]);
  assertSelectionEvidence(document.history, current);
  return document.history;
}

type SelectionArtifactInput = Parameters<typeof readSelectionOwnershipArtifacts>[0];

async function readVerifySelectionPair(
  input: SelectionArtifactInput,
  target: TargetDescriptor,
  anchor: DeviceJobObservation,
  request: DevicePhaseRequest,
) {
  assert.equal(input.context.operation, "verify");
  const { ownership, custody, job, current, conclusion } = await readSelectionOwnershipArtifacts(
    input,
    request,
  );
  assertSameSelectionJob(anchor, current, "Current verify selection job changed");
  const { owned, deployment } = verifySelectionPair(ownership.value, custody.value, job);
  assert.deepEqual(owned.body.reviewedTarget, target);
  assert.equal(deployment.assetManifestSha256, input.loaded.candidate.assetManifestSha256);
  return { owned, deployment, job, conclusion };
}

function assertSameSelectionJob(
  expected: DeviceJobObservation,
  observed: DeviceJobObservation,
  message = "Verify selection initial job differs from authenticated job",
) {
  assert.deepEqual(observed.producer, expected.producer, message);
  assert.deepEqual(observed.job, expected.job, message);
}

type SelectionJobInput = Pick<SelectionArtifactInput, "loaded" | "context">;

async function verifySelectionJobAnchor(
  input: SelectionJobInput,
  request: DevicePhaseRequest,
  expectedCurrent?: DeviceJobObservation,
) {
  assert.equal(input.context.operation, "verify");
  // The supplied snapshot is comparison data only. Readers still authenticate current authority.
  return expectedCurrent
    ? structuredClone(expectedCurrent)
    : authorizeCurrentDeviceJob(input, request);
}

async function reauthorizeCurrentVerifyJob(
  input: SelectionJobInput,
  anchor: DeviceJobObservation,
  request: DevicePhaseRequest,
) {
  const refreshed = await authorizeCurrentDeviceJob(input, request);
  assertSameSelectionJob(anchor, refreshed, "Current verify selection job changed");
}

export async function cleanupVerifySelection(
  input: SelectionArtifactInput & { target: TargetDescriptor; out: string },
  request: DevicePhaseRequest,
  expectedCurrent?: DeviceJobObservation,
) {
  const { target, out, ...selection } = input;
  const { loaded, context } = selection;
  assert.equal(context.job, "cleanup");
  const anchor = await verifySelectionJobAnchor({ loaded, context }, request, expectedCurrent);
  const { owned, deployment, job, conclusion } = await readVerifySelectionPair(
    selection,
    target,
    anchor,
    request,
  );
  const body = projectVerifySelectionCleanup(owned);
  if (conclusion === "success") {
    assert.equal(owned.body.setupStage, "complete", "Successful verify initial journal incomplete");
    const reference = await findReference(
      "deployment-initial",
      loaded,
      context,
      undefined,
      false,
      request,
    );
    // The journal supplies an expected identity, not authority for the public phase.
    const artifact = await readDevicePhaseArtifact(
      {
        loaded,
        phase: "initial",
        mode: "verify-existing",
        reference,
        context: { mode: "current", current: context },
        deployment,
        expectedLinks: {},
      },
      request,
    );
    assertSameSelectionJob(job, artifact.job);
    assert.ok(
      isDeepStrictEqual(artifact.metadata.deployment, deployment) &&
        isDeepStrictEqual(artifact.payloads["deployment.json"]?.data, deployment),
      "Verify selection deployment differs from authenticated initial artifact",
    );
  }
  await reauthorizeCurrentVerifyJob({ loaded, context }, anchor, request);
  await saveJson(resolve(out, "selection-cleanup.json"), {
    schemaVersion: 1,
    sourceCommit: owned.sourceCommit,
    candidateSha256: owned.candidateSha256,
    scope: owned.scope,
    producer: anchor.producer,
    jobId: anchor.job.id,
    checkedAt: new Date().toISOString(),
    ownership: selection.ownership,
    custody: selection.custody,
    body,
  });
}

export async function cleanupLiveSelection(input: { installationPath: string; out: string }) {
  const key = adminKey();
  const state = await selectionSetup(input.installationPath, "cleanup");
  if (state.target.backend !== "free") return;
  const { loaded, context, target } = state,
    performed = context.operation !== "verify";
  const ownership = await findReference(
      "selection-ownership",
      loaded,
      context,
      undefined,
      performed,
    ),
    custody = await findReference("selection-custody", loaded, context, undefined, performed),
    request = githubRequest(process.env.GITHUB_TOKEN),
    selection = { loaded, context, ownership, custody };
  if (!performed)
    return cleanupVerifySelection({ ...selection, target, out: input.out }, request, state.job);
  const authenticated = await readSelectionOwnershipArtifacts(selection, request);
  const saved = authenticated.ownership.value;
  assertSelectionOwnership(saved);
  assert.equal(saved.body.mode, "perform");
  assertSelectionCleanupIntent(saved);
  assert.deepEqual(saved.body.reviewedTarget, state.target);
  const declared = object(object(state.target.operator).deployment),
    deployment = saved.body.issuanceDeployment;
  if (deployment) {
    assert.equal(deployment.origin, declared.origin);
    assert.equal(deployment.workerName, declared.name);
    assert.equal(deployment.accountBindingSha256, state.target.accountBindingSha256);
  }
  const document = rawObject(authenticated.custody.value, [
    "schemaVersion",
    "sourceCommit",
    "candidateSha256",
    "scope",
    "producer",
    "jobId",
    "checkedAt",
    "body",
  ]);
  const envelopes = rawObject(document.body, ["roles"]).roles as Record<
    string,
    LiveDeviceCustodyEnvelope
  >;
  assert.ok(envelopes && typeof envelopes === "object" && !Array.isArray(envelopes));
  for (const [name, envelope] of Object.entries(envelopes)) {
    const owned: SelectionOwnedRole | undefined = saved.body.roles.find(
      (role) => role.name === name,
    );
    assert.ok(owned?.credential && owned.custodySha256);
    assert.equal(sha256(canonicalJson(envelope)), owned.custodySha256);
  }
  // No successful initial metadata or device allocation was needed above.
  // Only after authenticating both archives do protected keys enter custody.
  const roles = new RoleContext(string(declared.origin), key);
  const journal = new SelectionJournal(saved, roles, key, async () => {});
  Object.assign(journal.custody, envelopes);
  const result = await cleanupSelectionResources({
    ownership: saved,
    roles,
    settleStage: (stage) => settleOwnedStage(journal, state.installed, stage),
  });
  await saveJson(resolve(input.out, "selection-cleanup.json"), {
    schemaVersion: 1,
    sourceCommit: saved.sourceCommit,
    candidateSha256: saved.candidateSha256,
    scope: saved.scope,
    producer: state.job.producer,
    jobId: state.job.job.id,
    checkedAt: new Date().toISOString(),
    ownership,
    custody,
    body: result,
  });
  assert.equal(result.state, "complete", failure);
}

export async function authenticateVerifySelectionAttempt(
  input: {
    loaded: LoadedDeviceCandidate;
    context: CurrentDeviceJobContext;
    reference: ArtifactReference;
    initialJob: DeviceJobObservation;
    initialDeployment: DeploymentIdentity;
    history: SelectionEvidence;
  },
  request: DevicePhaseRequest,
  expectedCurrent?: DeviceJobObservation,
) {
  const { loaded, context, reference, initialJob, initialDeployment, history } = input;
  assert.equal(context.job, "operate");
  const anchor = await verifySelectionJobAnchor({ loaded, context }, request, expectedCurrent);
  const cleanup = await readSelectionCleanupArtifact({ loaded, context, reference }, request);
  const { owned, deployment, job, conclusion } = await readVerifySelectionPair(
    {
      loaded,
      context,
      ownership: cleanup.ownership as ArtifactReference,
      custody: cleanup.custody as ArtifactReference,
    },
    history.reviewedTarget,
    anchor,
    request,
  );
  assert.equal(conclusion, "success");
  assertSameSelectionJob(job, initialJob);
  assert.equal(owned.body.setupStage, "complete");
  assert.deepEqual(deployment, initialDeployment);
  assertOwnedSelectionHistory(owned, history);
  assert.deepEqual(cleanup.body, projectVerifySelectionCleanup(owned));
  await reauthorizeCurrentVerifyJob({ loaded, context }, anchor, request);
}

function assertCompleteRevocation(value: unknown): asserts value is RevocationComplete {
  wire("RevocationReceipt", value);
  const receipt = object(value);
  assert.equal(receipt.state, "complete");
  assert.deepEqual(receipt.pendingRecipients, []);
}

function assertOpaqueSelectionCustody(value: unknown, minimum: number, maximum: number) {
  assert.ok(
    typeof value === "string" &&
      value.length <= Math.ceil((maximum * 4) / 3) &&
      /^[A-Za-z0-9_-]+$/.test(value),
    "Invalid opaque selection custody encoding",
  );
  const bytes = Buffer.from(value, "base64url");
  assert.ok(
    bytes.length >= minimum && bytes.length <= maximum && bytes.toString("base64url") === value,
    "Invalid opaque selection custody length or canonical form",
  );
}

function assertPerformedWriterStages(
  body: SelectionOwnership["body"],
  history: SelectionEvidence,
  retention: SelectionWorkspaceLedger,
) {
  const first = history.cases[0],
    stale = history.cases[3],
    writer = body.roles[0]?.credential;
  assert.ok(first && stale?.intervention?.kind === "revision" && writer);
  assert.deepEqual(body.cleanup?.stages, [
    { index: 0, state: "complete" },
    { index: 1, state: "complete" },
  ]);
  assertOwnedWriterContinuity(
    body,
    first.before,
    stale.after,
    stale.intervention.receipt,
    retention,
  );
}

function assertOwnedWriterContinuity(
  body: SelectionOwnership["body"],
  seed: RecoveryWorkspaceCanary,
  revised: RecoveryWorkspaceCanary,
  intervention: CommitReceipt,
  retention: SelectionWorkspaceLedger,
) {
  const writer = body.roles[0]?.credential;
  assert.ok(writer);
  assert.equal(body.stages.length, 2);
  const links = [
    { version: 2, label: "seed", workspace: seed, predecessor: retention.revisions[0] },
    {
      version: 6,
      label: "stale-revision",
      workspace: revised,
      predecessor: retention.revisions[4],
    },
  ] as const;
  for (const [index, { version, label, workspace, predecessor }] of links.entries()) {
    const stage = body.stages[index];
    assert.ok(stage?.released && stage.terminal === "committed" && predecessor);
    const { acquire, begin, commit, lease, receipt } = stage;
    assert.ok(begin && commit && lease && receipt?.providerKind === "computer" && stage.uploadId);
    assert.equal(receipt.jobId, undefined);
    assert.equal(acquire.bindingVersion, predecessor.bindingVersion);
    assert.equal(acquire.baseRevision, predecessor.revision);
    assert.equal(lease.workspaceId, stage.workspaceId);
    assert.deepEqual(lease.credential, writer);
    assert.deepEqual(commit.lease, lease);
    assert.equal(begin.lease.leaseId, lease.leaseId);
    assert.equal(begin.lease.ownerKind, "workspace-operation");
    assert.deepEqual(begin.lease.credential, writer);
    assert.equal(commit.workspaceId, stage.workspaceId);
    assert.equal(commit.uploadId, stage.uploadId);
    assert.equal(commit.jobId, undefined);
    assert.equal(commit.stageId, receipt.storeRef.stageId);
    for (const row of [acquire, lease, begin, commit]) {
      assert.equal(row.baseRevision, receipt.baseRevision);
      assert.equal(row.operationId, receipt.operationId);
    }
    for (const row of [begin, commit]) {
      assert.equal(row.commitId, receipt.commitId);
      assert.equal(row.manifestHash, receipt.manifestHash);
    }
    assert.deepEqual(
      retention.revisions[version - 1],
      selectionRetentionRevision(version, label, workspace, receipt),
      "Writer receipt differs from retained revision",
    );
    if (label === "stale-revision") assert.deepEqual(receipt, intervention);
  }
}

type FileSelectionWriterRelease = {
  roles: RoleContext;
  lineage: string;
  receiptSha256: string;
  original: OriginalWriterRelease;
};

type SelectionWriterObservation = {
  release: {
    checkedAt: string;
    request: OperationRequest<"releaseWorkspaceLease">;
    response: WorkspaceLeaseReleaseReceipt;
  };
  readback: {
    startedAt?: string;
    checkedAt: string;
    request: OperationRequest<"getCommitReceipt">;
    response: CommitReceipt;
  };
};

type SelectionWriterSettlementBasis = {
  lineage: ReturnType<typeof selectionRevocationLineage>;
  seed: RecoveryWorkspaceCanary;
  revised: RecoveryWorkspaceCanary;
  intervention: CommitReceipt;
  retention: SelectionWorkspaceLedger;
};

type SelectionWriterSettlementObservations = SelectionWriterSettlementBasis & {
  stages: readonly SelectionWriterObservation[];
};

function assertWriterRenewalContinuity(
  stage: SelectionStage,
  first: WorkspaceOperationLease,
  last: WorkspaceOperationLease,
) {
  assert.equal(first.leaseVersion, 1);
  assert.equal(first.executorId, stage.workspaceId);
  assert.equal(first.executorGeneration, stage.acquire.bindingVersion);
  assert.ok(first.expiresAt <= stage.acquire.deadline);
  let preceding = first;
  for (const renewal of stage.renewals ?? []) {
    assert.ok(renewal.result);
    assert.deepEqual(renewal.lease, preceding);
    const { leaseVersion, expiresAt, ...identity } = renewal.result;
    const { leaseVersion: oldVersion, expiresAt: oldExpiry, ...oldIdentity } = preceding;
    assert.deepEqual(identity, oldIdentity);
    assert.equal(leaseVersion, oldVersion + 1);
    assert.ok(expiresAt >= oldExpiry && expiresAt <= stage.acquire.deadline);
    preceding = renewal.result;
  }
  assert.deepEqual(preceding, last);
}

function writerLeaseReleaseRequest(
  workspaceId: string,
  stage: SelectionStage,
  lease: WorkspaceOperationLease,
) {
  return {
    operationId: "releaseWorkspaceLease",
    path: { workspaceId, leaseId: lease.leaseId },
    query: {},
    body: { requestId: stage.releaseRequestId, lease, reason: "completed" },
  } satisfies OperationRequest<"releaseWorkspaceLease">;
}

function retainOriginalWriterRelease(
  journal: SelectionJournal,
  stage: SelectionStage,
  original: OriginalWriterRelease,
) {
  const writer = fileSelectionWriters.get(journal);
  if (!writer || writer.writerReleaseCaptureFailed) return;
  try {
    const { bytes, snapshot } = selectionIntentSnapshot(journal.ownership);
    assert.equal(writer.savedOwnershipSha256, sha256(bytes));
    assert.ok(!writer.intentAttempted && !writer.intentInFlight && writer.activeSaves === 0);
    writer.writerReleases ??= [];
    const slots = writer.writerReleases;
    const { stages, workspaceId, roles } = snapshot.body;
    const ownStage = stages[slots.length];
    assert.ok(slots.length < 2 && journal.ownership.body.stages[slots.length] === stage);
    assert.ok(
      ownStage?.lease &&
        ownStage.receipt?.providerKind === "computer" &&
        ownStage.released &&
        ownStage.terminal === "committed",
    );
    assert.equal(ownStage.owner, "writer");
    assert.equal(ownStage.workspaceId, workspaceId);
    const ownedRole = roles.find(({ name }) => name === "writer");
    const issued = journal.issued.get("writer");
    assert.ok(
      ownedRole?.credential &&
        ownedRole.issuance === "known" &&
        ownedRole.mint?.role === "client" &&
        issued?.role === "client",
    );
    assert.deepEqual(issued.credential, ownedRole.credential);
    assert.deepEqual(ownStage.lease.credential, ownedRole.credential);
    assert.deepEqual(
      original.request,
      writerLeaseReleaseRequest(ownStage.workspaceId, ownStage, ownStage.lease),
    );
    assert.deepEqual(original.response, { leaseId: ownStage.lease.leaseId, released: true });
    assert.ok(ownStage.receipt.committedAt <= intentTimestamp(original.checkedAt));
    const lineage = selectionRevocationLineage(snapshot);
    assertSelectionRevocationOrigin.call(journal.roles, lineage.deployment.origin);
    sanitizeSelectionIntent.call(journal.roles, original, journal.tokens);
    slots.push({
      roles: journal.roles,
      lineage: canonicalJson(lineage),
      receiptSha256: sha256(canonicalJson(ownStage.receipt)),
      original: structuredClone(original),
    });
  } catch {
    writer.writerReleaseCaptureFailed = true;
  }
}

function assertWriterSettlementBasis(
  snapshot: SelectionOwnership,
  observed: SelectionWriterSettlementBasis,
) {
  const { body } = snapshot;
  assert.deepEqual(observed.lineage, selectionRevocationLineage(snapshot));
  const { seed, revised, intervention, retention } = observed;
  assertSelectionWorkspaceLedger(retention);
  assert.equal(retention.workspaceId, body.workspaceId);
  assertOwnedWriterContinuity(body, seed, revised, intervention, retention);
  const [seedStage, revisedStage] = body.stages;
  assert.ok(seedStage?.lease && seedStage.receipt && revisedStage?.lease && revisedStage.receipt);
  assert.ok(
    body.createdAt <= seedStage.receipt.committedAt &&
      seedStage.receipt.committedAt <= revisedStage.receipt.committedAt,
  );
  assert.notEqual(seedStage.lease.leaseId, revisedStage.lease.leaseId);
  assert.ok(BigInt(seedStage.lease.fence) < BigInt(revisedStage.lease.fence));
}

async function writerSettlementReceipt(stage: SelectionStage, workspaceId: string | undefined) {
  const { begin, receipt, lease } = stage;
  assert.ok(begin?.lease.ownerKind === "workspace-operation" && receipt && lease);
  assert.equal(stage.owner, "writer");
  assert.equal(stage.workspaceId, workspaceId);
  assert.equal(receipt.workspaceId, stage.workspaceId);
  assert.equal(stage.uploadId, begin.requestId);
  assert.ok(receipt.committedAt <= lease.expiresAt);
  assert.equal(await manifestDigest(begin.manifest), receipt.manifestHash);
  assertWriterRenewalContinuity(stage, begin.lease, lease);
  const request = {
    operationId: "getCommitReceipt",
    path: { workspaceId: stage.workspaceId, commitId: receipt.commitId },
    query: { commitDigest: receipt.commitDigest },
    body: undefined,
  } satisfies OperationRequest<"getCommitReceipt">;
  return { lease, receipt, request };
}

/** Check supplied original writer observations; does not perform or authorize any request. */
export async function readFileSelectionWriterSettlement(
  journal: SelectionJournal,
  observations: SelectionWriterSettlementObservations,
) {
  const refusal = "File-backed selection writer settlement refused";
  try {
    const { intent, checkIntent } = observeFileSelectionCleanupIntent(journal);
    const now = Date.now();
    const observed = structuredClone(observations);
    const { bytes, snapshot } = selectionIntentSnapshot(journal.ownership);
    assert.ok(
      bytes.equals(intent.ownershipBytes) && bytes.equals(selectionCleanupIntentBytes(snapshot)),
    );
    assertSelectionRevocationOrigin.call(
      intent.roles,
      selectionRevocationLineage(snapshot).deployment.origin,
    );
    sanitizeSelectionIntent.call(intent.roles, observed, journal.tokens);
    await checkIntent();
    assertWriterSettlementBasis(snapshot, observed);
    const { body } = snapshot;
    assert.equal(observed.stages.length, body.stages.length);
    const intentAt = intentTimestamp(body.cleanupIntentAt);
    assert.ok(intentAt <= intent.verifiedAt);
    const [seedRelease] = observed.stages;
    const revisedReceipt = body.stages[1]?.receipt;
    assert.ok(
      seedRelease &&
        revisedReceipt &&
        intentTimestamp(seedRelease.release.checkedAt) <= revisedReceipt.committedAt,
    );
    const stages = await Promise.all(
      body.stages.map(async (stage, index) => {
        const { receipt, lease, request } = await writerSettlementReceipt(stage, body.workspaceId);
        const evidence = observed.stages[index];
        assert.ok(evidence);
        assert.deepEqual(
          evidence.release.request,
          writerLeaseReleaseRequest(stage.workspaceId, stage, lease),
        );
        assert.deepEqual(evidence.release.response, { leaseId: lease.leaseId, released: true });
        assert.deepEqual(evidence.readback.request, request);
        assert.deepEqual(evidence.readback.response, receipt);
        const releasedAt = intentTimestamp(evidence.release.checkedAt);
        const checkedAt = intentTimestamp(evidence.readback.checkedAt);
        assert.ok(
          receipt.committedAt <= releasedAt &&
            releasedAt <= intentAt &&
            intent.verifiedAt <= checkedAt &&
            checkedAt <= now,
        );
        return {
          commitId: receipt.commitId,
          commitDigest: receipt.commitDigest,
          checkedAt: evidence.readback.checkedAt,
        };
      }),
    );
    await checkIntent();
    return { ownershipSha256: sha256(bytes), stages };
  } catch {
    throw new Error(refusal);
  }
}

/** Read affirmative original releases retained by this file writer, not legacy settled state. */
export async function readFileSelectionWriterReleases(
  journal: SelectionJournal,
  basis: SelectionWriterSettlementBasis,
): Promise<{ ownershipSha256: string; releases: readonly OriginalWriterRelease[] }> {
  try {
    const writer = fileSelectionWriters.get(journal);
    const slots = writer?.writerReleases;
    assert.ok(writer && !writer.writerReleaseCaptureFailed && slots?.length === 2);
    const { intent, checkIntent } = observeFileSelectionCleanupIntent(journal);
    const { bytes, snapshot } = selectionIntentSnapshot(journal.ownership);
    assert.ok(
      bytes.equals(intent.ownershipBytes) && bytes.equals(selectionCleanupIntentBytes(snapshot)),
    );
    const { body } = snapshot;
    const lineage = selectionRevocationLineage(snapshot);
    assertSelectionRevocationOrigin.call(intent.roles, lineage.deployment.origin);
    const expected = structuredClone(basis);
    sanitizeSelectionIntent.call(intent.roles, expected, journal.tokens);
    await checkIntent();
    assertWriterSettlementBasis(snapshot, expected);
    const intentAt = intentTimestamp(body.cleanupIntentAt);
    assert.ok(intentAt <= intent.verifiedAt);
    const releases: OriginalWriterRelease[] = [];
    for (const [index, stage] of body.stages.entries()) {
      const { receipt, lease } = await writerSettlementReceipt(stage, body.workspaceId);
      const saved: FileSelectionWriterRelease | undefined = slots[index];
      assert.ok(
        saved?.roles === intent.roles &&
          saved.lineage === canonicalJson(lineage) &&
          saved.receiptSha256 === sha256(canonicalJson(receipt)),
      );
      const original: OriginalWriterRelease = saved.original;
      assert.deepEqual(
        original.request,
        writerLeaseReleaseRequest(stage.workspaceId, stage, lease),
      );
      assert.deepEqual(original.response, { leaseId: lease.leaseId, released: true });
      const checkedAt = intentTimestamp(original.checkedAt);
      assert.ok(
        receipt.committedAt <= checkedAt &&
          checkedAt <= intentAt &&
          original.checkedTick < intent.verifiedTick,
      );
      sanitizeSelectionIntent.call(intent.roles, original, journal.tokens);
      releases.push(structuredClone(original));
    }
    const [seed, revised] = releases;
    const revisedReceipt = body.stages[1]?.receipt;
    assert.ok(
      seed &&
        revised &&
        revisedReceipt &&
        intentTimestamp(seed.checkedAt) <= revisedReceipt.committedAt &&
        seed.checkedTick < revised.checkedTick,
    );
    assert.notEqual(seed.request.body.requestId, revised.request.body.requestId);
    await checkIntent();
    assert.ok(
      writer.writerReleases === slots && !writer.writerReleaseCaptureFailed && slots.length === 2,
    );
    return { ownershipSha256: sha256(bytes), releases };
  } catch {
    throw new Error("File-backed selection writer release observations refused");
  }
}

/** Capture original GET replies after the genuine same-process durability boundary. */
export async function captureFileSelectionWriterReadbacks(
  journal: SelectionJournal,
  basis: SelectionWriterSettlementBasis,
): Promise<{
  ownershipSha256: string;
  readbacks: readonly ReturnType<RoleContext["readCommitReceiptObservation"]>[];
}> {
  try {
    const { intent, checkIntent } = observeFileSelectionCleanupIntent(journal);
    const { bytes, snapshot } = selectionIntentSnapshot(journal.ownership);
    assert.ok(
      bytes.equals(intent.ownershipBytes) && bytes.equals(selectionCleanupIntentBytes(snapshot)),
    );
    const { body } = snapshot;
    assert.equal(body.nativeClosure, "running");
    assertSelectionRevocationOrigin.call(
      intent.roles,
      selectionRevocationLineage(snapshot).deployment.origin,
    );
    const expected = structuredClone(basis);
    sanitizeSelectionIntent.call(intent.roles, expected, journal.tokens);
    await checkIntent();
    assertWriterSettlementBasis(snapshot, expected);
    const intentAt = intentTimestamp(body.cleanupIntentAt);
    assert.ok(intentAt <= intent.verifiedAt);
    const stages = await Promise.all(
      body.stages.map((stage) => writerSettlementReceipt(stage, body.workspaceId)),
    );
    const [seed, revised] = stages;
    assert.ok(
      seed &&
        revised &&
        seed.receipt.committedAt <= revised.receipt.committedAt &&
        revised.receipt.committedAt <= intentAt,
    );
    assert.notEqual(seed.receipt.commitId, revised.receipt.commitId);
    const readbacks: ReturnType<RoleContext["readCommitReceiptObservation"]>[] = [];
    for (const { request, receipt } of stages) {
      await checkIntent();
      const handle = await observeWriterCommitReceipt.call(intent.roles, request);
      const captured = readWriterCommitReceipt.call(intent.roles, handle);
      assert.ok(
        intent.verifiedTick < captured.startedTick &&
          intent.verifiedAt <= intentTimestamp(captured.startedAt),
      );
      assert.deepEqual(captured.request, request);
      assert.deepEqual(captured.response, receipt);
      sanitizeSelectionIntent.call(intent.roles, captured, journal.tokens);
      await checkIntent();
      readbacks.push(captured);
    }
    return { ownershipSha256: sha256(bytes), readbacks };
  } catch {
    throw new Error("File-backed selection writer receipt readbacks refused");
  }
}

/** Compose the originals without authorizing settlement, an archive, or another release. */
export async function captureFileSelectionWriterSettlement(
  journal: SelectionJournal,
  basis: SelectionWriterSettlementBasis,
): Promise<{
  verification: Awaited<ReturnType<typeof readFileSelectionWriterSettlement>>;
  observations: SelectionWriterSettlementObservations;
}> {
  try {
    const writer = fileSelectionWriters.get(journal);
    assert.ok(writer && !writer.writerSettlementCaptureAttempted);
    const intent = writer.cleanupIntent;
    const { lineage, seed, revised, intervention, retention } = structuredClone(basis);
    const expected = { lineage, seed, revised, intervention, retention };
    const released = await readFileSelectionWriterReleases(journal, expected);
    const [seedRelease, revisedRelease] = released.releases;
    assert.ok(
      released.releases.length === 2 &&
        seedRelease &&
        revisedRelease &&
        !writer.writerSettlementCaptureAttempted,
    );
    writer.writerSettlementCaptureAttempted = true;
    const receipts = await captureFileSelectionWriterReadbacks(journal, expected);
    const [seedReadback, revisedReadback] = receipts.readbacks;
    assert.equal(receipts.ownershipSha256, released.ownershipSha256);
    assert.ok(receipts.readbacks.length === 2 && seedReadback && revisedReadback);
    const observations: SelectionWriterSettlementObservations = {
      ...expected,
      stages: [
        { release: seedRelease, readback: seedReadback },
        { release: revisedRelease, readback: revisedReadback },
      ],
    };
    const verification = await readFileSelectionWriterSettlement(journal, observations);
    assert.equal(verification.ownershipSha256, released.ownershipSha256);
    const retained = retainOriginalSettlement(journal, writer, intent, observations);
    if (retained) writer.writerSettlement = retained;
    return { verification, observations };
  } catch {
    throw new Error("File-backed selection writer settlement capture refused");
  }
}

function assertPerformedSelectionLineage(
  owned: SelectionOwnership,
  custody: unknown,
  cleanup: unknown,
  history: SelectionEvidence,
  deployment: DeploymentIdentity,
) {
  const { body } = owned;
  assert.equal(body.mode, "perform");
  assert.equal(body.setupStage, "complete");
  assertOwnedSelectionHistory(owned, history);
  const [, phaseB, phaseF] = history.phases;
  assert.ok(body.issuanceDeployment && body.cleanup && history.resources && phaseB && phaseF);
  assert.deepEqual(
    body.phases.map(({ intentAt: _intent, ...phase }) => phase),
    history.phases,
  );
  assert.deepEqual(body.issuanceDeployment, phaseB.deployment);
  assert.deepEqual(stable(phaseF.deployment), stable(deployment));
  const declared = object(object(body.reviewedTarget.operator).deployment);
  assert.equal(deployment.origin, declared.origin);
  assert.equal(deployment.workerName, declared.name);
  assert.equal(deployment.accountBindingSha256, body.reviewedTarget.accountBindingSha256);
  assert.equal(deployment.slot, body.reviewedTarget.slot ?? "production");
  assert.equal(body.agentRequestId, history.resources.agentRequestId);
  assert.equal(body.workspaceRequestId, history.resources.workspaceRequestId);
  assert.deepEqual(body.reviewedModel, history.resources.model);
  if (history.recovery) {
    assert.deepEqual(history.recovery.intent.requests.selection, {
      executorIds: body.executorIds,
      conversationRequestIds: body.conversationRequestIds,
      roles: body.roles.map(({ name, mintRequestId, revokeRequestId }) => ({
        name,
        mintRequestId,
        revokeRequestId,
      })),
      executorRevocations: body.executorRevocations.map(({ requestId }) => requestId),
    });
  }

  // The completed journal already binds ordered resource closure to ownership.
  // Neither the read-only observation nor a new API result conveys role identity.
  const result = body.cleanup;
  assert.deepEqual(cleanup, result);
  assert.deepEqual(history.cleanup, result);
  const { checkedAt: custodyTime, ...custodyDocument } = object(custody);
  const envelopes = rawObject(object(custodyDocument.body).roles, [...roleNames]);
  const { checkedAt: _ownerTime, ...expectedDocument } = selectionCustodyDocument(owned, {});
  assert.deepEqual(custodyDocument, { ...expectedDocument, body: { roles: envelopes } });
  assert.ok(Date.parse(string(custodyTime)) <= Date.parse(owned.checkedAt));

  const credentialIds = new Set<string>();
  const operationIds = new Set<string>();
  const revocationIds = new Set<string>();
  const recordRevocation = (value: unknown) => {
    assertCompleteRevocation(value);
    assert.ok(
      !operationIds.has(value.operationId) && !revocationIds.has(value.revocationId),
      "Selection revocation receipts must not be reused",
    );
    operationIds.add(value.operationId);
    revocationIds.add(value.revocationId);
  };
  for (const [index, role] of body.roles.entries()) {
    const row = result.roles[index];
    assert.ok(row && role.credential && role.mint && role.custodySha256);
    assert.ok(!credentialIds.has(role.credential.credentialId));
    credentialIds.add(role.credential.credentialId);
    rawObject(row, ["name", "state", "credential", "receipt"]);
    // RevocationReceipt carries opaque IDs, not the original request or subject.
    // Its subject association is the authenticated, ordered cleanup row.
    recordRevocation(row.receipt);
    if (index === 0) {
      assert.equal(role.mint.role, "client");
      assert.deepEqual(role.mint.grants[0]?.resources, {
        ...emptySelectionScope(),
        workspaceIds: [body.workspaceId],
        actions: ["workspace.write", "workspace.read", "workspaces.read"],
      });
    } else if (index < 3) {
      assert.ok(role.mint.role === "executor");
      assert.equal(role.mint.executorId, body.executorIds[index - 1]);
      const scope = role.mint.grants[0]?.resources;
      assert.deepEqual(scope?.executorIds, [role.mint.executorId]);
      assert.deepEqual(scope?.agentIds, [body.agentId]);
      assert.deepEqual(scope?.workspaceIds, [body.workspaceId]);
      assert.deepEqual(
        scope?.conversationIds.toSorted(),
        Object.values(body.conversations).toSorted(),
      );
    }
    const envelope = rawObject(envelopes[role.name], [
      "schemaVersion",
      "frame",
      "nonce",
      "ciphertext",
      "tag",
    ]);
    assert.equal(envelope.schemaVersion, 1);
    assertOpaqueSelectionCustody(envelope.nonce, 12, 12);
    assertOpaqueSelectionCustody(envelope.ciphertext, 1, 65536);
    assertOpaqueSelectionCustody(envelope.tag, 16, 16);
    assert.deepEqual(envelope.frame, selectionRoleCustodyFrame(owned, role));
    assert.equal(sha256(canonicalJson(envelope)), role.custodySha256);
  }
  for (const row of result.executors) recordRevocation(row.receipt);
  assertPerformedWriterStages(body, history, history.resources.retention);

  const jobs = history.cases.flatMap(({ job }) =>
    job
      ? [
          {
            conversationId: job.conversationId,
            jobId: job.jobId,
            taskId: job.taskId,
          },
        ]
      : [],
  );
  assert.deepEqual(
    body.jobs.map(({ cancelRequestId: _cancel, ...job }) => job),
    jobs,
  );
  assert.equal(body.exports.length, history.cases.length * 2);
  assert.equal(new Set(body.exports.map((row) => string(row.requestId))).size, body.exports.length);
  assert.equal(
    new Set(body.exports.map((row) => string(row.operationId))).size,
    body.exports.length,
  );
  assert.equal(
    new Set(history.cases.map((proof) => proof.conversationId)).size,
    history.cases.length,
  );
  for (const [index, proof] of history.cases.entries()) {
    const client = body.roles.find((role) => role.name === `${proof.name}-client`);
    const exporter = body.roles.find((role) => role.name === `${proof.name}-export`);
    assert.ok(client?.mint?.role === "client" && exporter?.mint?.role === "admin");
    const expiry = proof.intervention?.kind === "expiry" ? proof.intervention : undefined;
    if (expiry) {
      assert.equal(proof.name, "expired-grant");
      assert.deepEqual(expiry.credential, client.credential);
    }
    assert.deepEqual(
      client.mint.grants.map(({ grantId: _id, ...grant }) => grant),
      caseGrants(caseScope(body, proof.name), expiry?.expiresAt),
    );
    assert.deepEqual(
      exporter.mint.grants.map(({ grantId: _id, ...grant }) => grant),
      [{ version: 1, resources: selectionExportScope(proof.agentId, proof.conversationId) }],
    );
    const offset = index * 2;
    for (const exported of body.exports.slice(offset, offset + 2)) {
      rawObject(exported, ["conversationId", "requestId", "operationId", "exportCredential"]);
      assert.equal(exported.conversationId, proof.conversationId);
      assert.deepEqual(exported.exportCredential, exporter.credential);
    }
    assert.equal(body.exports[offset + 1]?.operationId, proof.exportOperationId);
    for (const [turnIndex, turn] of (["inspect", "dispatch"] as const).entries()) {
      const saved = body.admissions[offset + turnIndex];
      const closed = result.admissions[offset + turnIndex];
      assert.ok(saved?.receipt && saved.task && closed?.task);
      assert.equal(saved.name, proof.name);
      assert.equal(saved.turn, turn);
      assert.deepEqual(
        saved.receipt,
        turn === "inspect" ? proof.inspectAdmission : proof.admission,
      );
      assert.deepEqual(closed.task, saved.task);
      if (turn === "dispatch") {
        assert.deepEqual(saved.task, proof.task);
        if (proof.job) {
          const { selected, job } = proof;
          const execution = job.execution;
          assert.ok(execution && execution.lease.ownerKind === "job");
          assert.deepEqual(execution.target, selected);
          assert.equal(execution.jobId, job.jobId);
          assert.equal(execution.lease.jobId, job.jobId);
          assert.equal(execution.lease.executorId, selected.executorId);
          assert.equal(execution.lease.executorGeneration, selected.generation);
          assert.deepEqual(execution.lease.credential, saved.clientCredential);
          assert.deepEqual(job.preparedResult?.identity.target, selected);
          assert.deepEqual(job.preparedResult?.identity.lease.credential, saved.clientCredential);
        }
      }
    }
    if (proof.intervention?.kind === "executor") {
      const { target, receipt } = proof.intervention;
      assert.deepEqual(target, proof.selected);
      const revocation = body.executorRevocations.find((row) =>
        isDeepStrictEqual(row.target, target),
      );
      assert.ok(revocation);
      assert.deepEqual(revocation.receipt, receipt);
      assert.deepEqual(
        result.executors.find((row) => isDeepStrictEqual(row.target, target))?.receipt,
        receipt,
      );
    }
  }
}

/** Consume the authenticated initial phase and independently authenticate the private cleanup ZIPs. */
export async function authenticateCurrentSelectionAttempt(
  input: SelectionJobInput & {
    initial: DevicePhaseArtifact;
    deployment: DeploymentIdentity;
    reference: ArtifactReference;
  },
  request: DevicePhaseRequest,
  expectedCurrent?: DeviceJobObservation,
): Promise<SelectionAcceptanceData> {
  const { loaded, context, initial, deployment, reference } = input;
  assert.equal(context.job, "operate");
  const anchor = expectedCurrent
    ? structuredClone(expectedCurrent)
    : await authorizeCurrentDeviceJob({ loaded, context }, request);
  const document = rawObject(initial.payloads["selection.json"]?.data, ["history", "observation"]);
  if (context.operation === "deploy")
    assert.equal(
      object(document.history).providerCheckpoints,
      true,
      "Current staged selection requires provider checkpoints",
    );
  const data = {
    history: document.history,
    observation: document.observation,
    observedDeployment: initial.metadata.deployment,
    initial: initial.reference,
    cleanup: reference,
  };
  assertSelectionAcceptanceData(data, deployment);
  assert.deepEqual(initial.payloads["deployment.json"]?.data, initial.metadata.deployment);
  const observedAt = Date.parse(data.observation.checkedAt);
  const { startedAt, completedAt } = initial.job.job;
  assert.ok(completedAt);
  assert.ok(observedAt >= Date.parse(startedAt) && observedAt <= Date.parse(completedAt));
  assert.deepEqual(initial.job.producer, anchor.producer);
  assert.equal(reference.runAttempt, initial.job.producer.runAttempt);
  if (context.operation === "verify") {
    await authenticateVerifySelectionAttempt(
      {
        loaded,
        context,
        reference,
        initialJob: initial.job,
        initialDeployment: data.observedDeployment,
        history: data.history,
      },
      request,
      anchor,
    );
    return data;
  }

  const { history } = data;
  if (context.operation === "recover") {
    assert.ok(history.recovery);
    assert.deepEqual(history.recovery, initial.metadata.recovery);
    assert.deepEqual(history.recovery.producer, initial.job.producer);
    assert.equal(history.recovery.producerJobId, initial.job.job.id);
    assert.deepEqual(history.recovery.intent.target, history.reviewedTarget);
  } else {
    assert.ok(history.cutover);
    assert.deepEqual(history.cutover, initial.metadata.cutover);
  }
  const cleanup = await readSelectionCleanupArtifact({ loaded, context, reference }, request);
  const artifacts = await readSelectionOwnershipArtifacts(
    {
      loaded,
      context,
      ownership: cleanup.ownership as ArtifactReference,
      custody: cleanup.custody as ArtifactReference,
    },
    request,
  );
  assert.equal(artifacts.conclusion, "success");
  assertSameSelectionJob(
    initial.job,
    artifacts.job,
    "Performed selection initial job differs from authenticated job",
  );
  assertSameSelectionJob(anchor, artifacts.current, "Current performed selection job changed");
  const owned = artifacts.ownership.value;
  assertSelectionOwnership(owned);
  const intentAt = Date.parse(string(owned.body.cleanupIntentAt));
  assert.ok(intentAt <= observedAt && observedAt <= Date.parse(owned.checkedAt));
  assertPerformedSelectionLineage(
    owned,
    artifacts.custody.value,
    cleanup.body,
    history,
    data.observedDeployment,
  );
  assertSameSelectionJob(
    anchor,
    await authorizeCurrentDeviceJob({ loaded, context }, request),
    "Current performed selection job changed",
  );
  return data;
}

export async function authenticateSelectionEvidence(input: {
  loaded: LoadedDeviceCandidate;
  deployment: DeploymentIdentity;
}) {
  const context = currentDeviceJobContext();
  assert.equal(context.job, "operate");
  if (input.deployment.backend !== "free") return undefined;
  const request = githubRequest(process.env.GITHUB_TOKEN);
  const anchor = await authorizeCurrentDeviceJob({ loaded: input.loaded, context }, request);
  const started = await initial(input.loaded, context);
  const reference = await findReference(
    "selection-cleanup",
    input.loaded,
    context,
    undefined,
    false,
    request,
  );
  return authenticateCurrentSelectionAttempt(
    { ...input, context, initial: started.artifact, reference },
    request,
    anchor,
  );
}

export async function settleOwnedStage(
  journal: SelectionJournal,
  installed: Installed,
  stage: SelectionStage,
) {
  if (stage.terminal === "committed" && stage.released && stage.receipt) {
    const receipt = await journal.roles.call({
      operationId: "getCommitReceipt",
      path: { workspaceId: stage.workspaceId, commitId: stage.receipt.commitId },
      query: { commitDigest: stage.receipt.commitDigest },
      body: undefined,
    });
    assert.deepEqual(receipt, stage.receipt);
    return;
  }
  const row = journal.ownership.body.roles.find((r) => r.name === stage.owner);
  assert.ok(row?.credential && row.custodySha256);
  const envelope = journal.custody[stage.owner];
  assert.ok(envelope && sha256(canonicalJson(envelope)) === row.custodySha256);
  const role = openLiveDeviceRole({
    key: journal.key,
    envelope,
    expectedFrame: journal.frame(row),
    now: Date.now(),
  });
  const client = await installedClient(installed, journal.roles.endpoint, role.token),
    request = deviceReadRequests();
  stage.lease ??= await request(() =>
    client.operations.acquireWorkspaceLease({
      path: { workspaceId: stage.workspaceId },
      query: {},
      body: stage.acquire,
    }),
  );
  for (const renewal of stage.renewals ?? [])
    if (!renewal.result) {
      renewal.result = await request(() =>
        client.operations.renewWorkspaceLease({
          path: { workspaceId: stage.workspaceId, leaseId: renewal.lease.leaseId },
          query: {},
          body: { requestId: renewal.requestId, lease: renewal.lease },
        }),
      );
      stage.lease = renewal.result;
    }
  if (stage.begin) {
    if (!stage.uploadId)
      stage.uploadId = (
        await request(() => client.uploads.begin(stage.workspaceId, stage.begin!))
      ).uploadId;
    const status = await request(() =>
      client.operations.getUpload({
        path: { workspaceId: stage.workspaceId, uploadId: stage.uploadId! },
        query: {},
        body: undefined,
      }),
    );
    if (status.state === "committed") {
      assert.ok(stage.commit);
      stage.receipt = await request(() =>
        client.uploads.commit(stage.workspaceId, stage.uploadId!, stage.commit!),
      );
      assert.equal(stage.receipt.commitId, stage.commit.commitId);
      stage.terminal = "committed";
    } else {
      if (status.state !== "aborted")
        await request(() =>
          client.operations.abortUpload({
            path: { workspaceId: stage.workspaceId, uploadId: stage.uploadId! },
            query: {},
            body: undefined,
          }),
        );
      const terminal = await request(() =>
        client.operations.getUpload({
          path: { workspaceId: stage.workspaceId, uploadId: stage.uploadId! },
          query: {},
          body: undefined,
        }),
      );
      assert.equal(terminal.state, "aborted");
      stage.terminal = "aborted";
    }
  }
  const released = await request(() =>
    client.operations.releaseWorkspaceLease({
      path: { workspaceId: stage.workspaceId, leaseId: stage.lease!.leaseId },
      query: {},
      body: {
        requestId: stage.releaseRequestId,
        lease: stage.lease!,
        reason: stage.terminal === "committed" ? "completed" : "cancelled",
      },
    }),
  );
  assert.equal(released.released, true);
  stage.released = true;
}

function assertRecoveryControlEvidence(
  value: unknown,
  current: DeploymentIdentity,
): asserts value is PostCutoverRecoveryDraft | PostCutoverRecoveryReceipt {
  const recovery = object(value) as unknown as
    | PostCutoverRecoveryDraft
    | PostCutoverRecoveryReceipt;
  assert.ok(
    recovery.kind === "post-cutover-deploy-recovery-draft" ||
      recovery.kind === "post-cutover-deploy-recovery-receipt",
  );
  assertPostCutoverRecoveryControl(recovery, {
    sourceCommit: current.sourceCommit,
    candidateSha256: current.candidateSha256,
    scope: recovery.intent.scope,
    workerName: current.workerName,
    backend: current.backend,
    terminal: recovery.kind === "post-cutover-deploy-recovery-receipt",
  });
  assert.equal(recovery.intent.sourceCommit, current.sourceCommit);
  assert.equal(recovery.intent.candidateSha256, current.candidateSha256);
  assert.equal(recovery.intent.workerName, current.workerName);
  assertCutoverReceipt(recovery.historicalCutover);
  assert.equal(
    recovery.historicalCutover.candidateSha256,
    recovery.intent.historical.candidate.candidateSha256,
  );
  assert.equal(recovery.preDeployCustody.migrationTag, "v5-v0.1-release-control");
  const phaseACheckpoint = recovery.checkpoints.find((row) => row.state === "phase-a-observed");
  assert.ok(phaseACheckpoint?.deployment);
  assert.equal(recovery.phases.a.workerVersionId, phaseACheckpoint.deployment.workerVersionId);
  assert.equal(recovery.phases.a.sourceCommit, current.sourceCommit);
  assert.equal(recovery.phases.b.sourceCommit, current.sourceCommit);
  assert.equal(recovery.phases.f.sourceCommit, current.sourceCommit);
  assert.equal(
    recovery.capacity.stableAgent,
    releaseCapacityBytes.control + releaseCapacityBytes.agent,
  );
  assert.equal(
    recovery.capacity.selection,
    releaseCapacityBytes.control +
      releaseCapacityBytes.agent +
      releaseCapacityBytes.selectionWorkspace,
  );
  if (recovery.kind === "post-cutover-deploy-recovery-receipt")
    assert.equal(recovery.capacity.device, releaseCapacityBytes.admission);
}

export function assertSelectionEvidence(
  value: unknown,
  current: DeploymentIdentity,
): asserts value is SelectionEvidence {
  assertDeployment(current);
  const v = rawObject(
    value,
    [
      "schemaVersion",
      "mode",
      "sourceCommit",
      "candidateSha256",
      "reviewedTarget",
      "executorIds",
      "phases",
      "cases",
      "cleanup",
    ],
    ["original", "resources", "cutover", "recovery", "providerCheckpoints"],
  );
  assert.equal(v.schemaVersion, 1);
  assert.equal(v.mode, "performed");
  if (v.resources !== undefined) {
    const resources = rawObject(v.resources, [
      "agentRequestId",
      "agentName",
      "model",
      "agentId",
      "workspaceRequestId",
      "workspaceId",
      "retention",
    ]);
    assert.equal(resources.agentRequestId, stableReleaseAgentRequestId);
    assert.equal(resources.agentName, "selection-acceptance");
    assert.equal(
      resources.workspaceRequestId,
      releaseWorkspaceRequestId(current.candidateSha256, "workspace"),
    );
    const reviewed = rawObject(resources.model, ["providerId", "modelId"]);
    assert.equal(typeof reviewed.providerId, "string");
    assert.equal(typeof reviewed.modelId, "string");
    assert.match(String(resources.agentId), /^[A-Za-z0-9_-]{1,128}$/);
    assert.match(String(resources.workspaceId), /^[A-Za-z0-9_-]{1,128}$/);
    const retention = resources.retention as SelectionWorkspaceLedger;
    assertSelectionWorkspaceLedger(retention);
    assert.equal(retention.workspaceId, resources.workspaceId);
  }
  assert.equal(v.sourceCommit, current.sourceCommit);
  assert.equal(v.candidateSha256, current.candidateSha256);
  assertTarget(v.reviewedTarget);
  assert.equal(v.reviewedTarget.backend, "free");
  const evidence = value as SelectionEvidence;
  assert.equal(evidence.executorIds.length, 2);
  assert.notEqual(evidence.executorIds[0], evidence.executorIds[1]);
  assert.equal(evidence.phases.length, 3);
  for (const [index, phase] of evidence.phases.entries()) {
    assert.equal(phase.phase, ["a", "b", "f"][index]);
    assert.deepEqual(
      phase.target,
      index === 2
        ? evidence.reviewedTarget
        : selectionTarget(
            evidence.reviewedTarget,
            index === 0 ? evidence.executorIds : [...evidence.executorIds].reverse(),
          ),
    );
    assertDeployment(phase.deployment);
    for (const field of [
      "candidateSha256",
      "sourceCommit",
      "origin",
      "workerName",
      "accountBindingSha256",
      "slot",
      "backend",
      "imageDigest",
      "capabilities",
      "assetManifestSha256",
      "publicConfigurationVersion",
    ] as const)
      assert.deepEqual(phase.deployment[field], current[field]);
  }
  assert.equal(new Set(evidence.phases.map((p) => p.deployment.workerVersionId)).size, 3);
  assert.equal(new Set(evidence.phases.map((p) => p.deployment.deploymentId)).size, 3);
  assert.notEqual(Boolean(evidence.cutover), Boolean(evidence.recovery));
  if (evidence.recovery) {
    assertRecoveryControlEvidence(evidence.recovery, current);
    assert.equal(evidence.cutover, undefined);
    assert.deepEqual(evidence.recovery.phases, {
      a: evidence.phases[0]?.deployment,
      b: evidence.phases[1]?.deployment,
      f: evidence.phases[2]?.deployment,
    });
  } else {
    assertCutoverReceipt(evidence.cutover, {
      sourceCommit: current.sourceCommit,
      candidateSha256: current.candidateSha256,
      workerName: current.workerName,
      backend: current.backend,
    });
    assert.equal(
      evidence.cutover.after.workerVersionId,
      evidence.phases[0]?.deployment.workerVersionId,
    );
    assert.equal(evidence.cutover.after.deploymentId, evidence.phases[0]?.deployment.deploymentId);
  }
  const final = evidence.phases[2]!.deployment;
  for (const key of ["configSha256", "runtimeConfigSha256"] as const)
    assert.equal(final[key], current[key]);
  assert.equal(evidence.cases.length, selectionCases.length);
  assert.deepEqual(
    evidence.cases.map((c) => c.name),
    selectionEvidenceCases,
  );
  for (const proof of evidence.cases) {
    wire("AdmissionReceipt", proof.admission);
    wire("Task", proof.task);
    assert.equal(proof.task.taskId, proof.admission.taskId);
    assert.equal(proof.task.conversationId, proof.conversationId);
    wire("WorkspaceBinding", proof.before.binding);
    wire("WorkspaceBinding", proof.after.binding);
    assert.equal(proof.agentId.length > 0, true);
    assert.ok(proof.conversationId.length > 0);
    const reconstructed: SelectionTranscript = {
      agentId: proof.agentId,
      conversationId: proof.conversationId,
      through: 1,
      piEntryThrough: proof.calls.dispatch.resultEntryId,
      messages: [],
      calls: [proof.calls.context, proof.calls.dispatch],
      tasks: [],
      jobs: proof.job ? [proof.job] : [],
    };
    assert.deepEqual(selectionAttempt(reconstructed, proof.expected), proof.calls);
    assert.equal(proof.expected.workspaceId, proof.before.binding.workspaceId);
    assert.equal(proof.expected.baseRevision, proof.before.binding.revision);
    assert.deepEqual(
      proof.expected.targets,
      evidence.executorIds.map((executorId) => ({ kind: "executor", executorId, generation: 1 })),
    );
    assert.deepEqual(proof.expected.selected, proof.selected);
    assert.equal(
      proof.expected.mode,
      proof.name === "preferred-b" ||
        (proof.name === "preferred-a" && !evidence.recovery && !evidence.providerCheckpoints)
        ? "omitted"
        : "explicit",
    );
    assert.deepEqual(
      proof.expected.ranked,
      proof.name === "preferred-a" && !evidence.recovery && !evidence.providerCheckpoints
        ? evidence.executorIds
        : [...evidence.executorIds].reverse(),
    );
    const positive = ["preferred-a", "preferred-b", "override-a"].includes(proof.name);
    const closedDispatch = evidence.cleanup.admissions.find(
      (row) => row.name === proof.name && row.turn === "dispatch",
    );
    assert.ok(closedDispatch?.task);
    assert.equal(closedDispatch.task.taskId, proof.admission.taskId);
    assert.ok(proof.inspectAdmission);
    const closedInspect = evidence.cleanup.admissions.find(
      (row) => row.name === proof.name && row.turn === "inspect",
    );
    assert.ok(closedInspect?.task);
    assert.equal(closedInspect.task.taskId, proof.inspectAdmission.taskId);
    assert.equal(closedInspect.task.status.state, "completed");
    assert.equal(positive, proof.job !== undefined);
    if (positive) {
      assert.equal(proof.expected.refusal, undefined);
      assert.equal(proof.task.status.state, "completed");
      assert.deepEqual(proof.selected, {
        kind: "executor",
        executorId: evidence.executorIds[proof.name === "preferred-b" ? 1 : 0],
        generation: 1,
      });
    } else {
      assert.equal(
        proof.expected.refusal,
        proof.name === "stale-revision"
          ? "Workspace base changed"
          : "No currently eligible configured target accepts these tool arguments",
      );
      assert.equal(
        proof.intervention?.kind,
        proof.name === "stale-revision"
          ? "revision"
          : proof.name === "stale-executor"
            ? "executor"
            : "expiry",
      );
      const context = JSON.parse(
        proof.calls.context.result.content.map((item) => item.text).join("\n"),
      );
      assert.deepEqual(proof.selected, context.targets[0].target);
      if (proof.intervention?.kind === "expiry") {
        assert.ok(
          proof.calls.context.resultTimestamp < proof.intervention.expiresAt &&
            proof.admittedAt >= proof.intervention.expiresAt &&
            proof.calls.dispatch.resultTimestamp >= proof.intervention.expiresAt,
        );
      }
    }
    if (proof.job) {
      wire("Job", proof.job);
      assert.equal(proof.job.taskId, proof.admission.taskId);
      assert.equal(proof.job.conversationId, proof.conversationId);
      assert.equal(proof.job.state, "completed");
      assert.ok(proof.receipt);
      wire("CommitReceipt", proof.receipt);
      assert.ok(proof.nativeWrite);
      assert.equal(proof.nativeWrite.jobId, proof.job.jobId);
      assert.equal(proof.nativeWrite.executionId, proof.job.execution?.executionId);
      assert.equal(proof.nativeWrite.size, proof.after.files[0]?.size);
      assert.equal(proof.nativeWrite.sha256, proof.after.files[0]?.sha256);
    } else assert.ok(proof.intervention && proof.expected.refusal);
  }
  if (evidence.resources) {
    const ledger = evidence.resources.retention;
    for (const proof of evidence.cases) {
      assert.equal(proof.agentId, evidence.resources.agentId);
      assert.equal(proof.before.binding.workspaceId, evidence.resources.workspaceId);
      assert.equal(proof.after.binding.workspaceId, evidence.resources.workspaceId);
    }
    const committed = evidence.cases
      .map((proof) => ({
        proof,
        receipt:
          proof.receipt ??
          (proof.intervention?.kind === "revision" ? proof.intervention.receipt : undefined),
      }))
      .filter((row): row is { proof: SelectionCaseProof; receipt: CommitReceipt } => !!row.receipt);
    assert.equal(committed.length, 4);
    for (const [index, { proof, receipt }] of committed.entries()) {
      const row = ledger.revisions[index + 2];
      assert.ok(row);
      assert.equal(row.label, proof.name);
      assert.equal(row.revision, proof.after.binding.revision);
      assert.equal(row.manifestHash, proof.after.binding.manifestHash);
      assert.equal(row.baseRevision, receipt.baseRevision);
      assert.equal(row.commitId, receipt.commitId);
      assert.equal(row.commitDigest, receipt.commitDigest);
      assert.equal(row.receiptSha256, sha256(canonicalJson(receipt)));
    }
    assert.equal(ledger.currentRevision, evidence.cases.at(-1)?.after.binding.revision);
  }
  assert.equal(evidence.cleanup.state, "complete");
  assert.equal(evidence.cleanup.roles.length, roleNames.length);
  assert.equal(evidence.cleanup.admissions.length, selectionAdmissionLimit);
  assert.ok(evidence.cleanup.admissions.every((row) => row.state === "complete"));
  assert.ok(
    evidence.cleanup.roles.every((r) => r.state === "complete") &&
      evidence.cleanup.executors.every((r) => r.state === "complete") &&
      evidence.cleanup.stages.every((r) => r.state === "complete") &&
      evidence.cleanup.jobs.every((r) => r.state === "complete"),
  );
  assert.deepEqual(stable(evidence.cleanup.finalDeployment!), stable(final));
}

async function installedClient(
  installed: Installed,
  endpoint: string,
  token: string,
  fetch?: typeof globalThis.fetch,
): Promise<FortiPiClient> {
  const sdk = (await import(
    pathToFileURL(installed.resolveExport(`@${installed.candidate.scope}/fortipi-client/node`)).href
  )) as typeof import("../packages/fortipi-client/dist/node.js");
  return new sdk.FortiPiClient({
    endpoint,
    credentials: async () => token,
    ...(fetch ? { fetch } : {}),
  });
}
export function selectionObservedJobId(
  events: DurableEvent[],
  taskId: string,
  throughEventSeq: number,
) {
  const ids = [
    ...new Set(
      events
        .filter(
          (event) =>
            event.eventSeq <= throughEventSeq &&
            event.taskId === taskId &&
            typeof event.jobId === "string",
        )
        .map((event) => event.jobId as string),
    ),
  ];
  assert.ok(ids.length <= 1);
  return ids[0];
}

export function selectionApprovalBoundary(events: DurableEvent[], taskId: string) {
  for (const event of [...events].sort((left, right) => left.eventSeq - right.eventSeq)) {
    if (event.taskId !== taskId) continue;
    if (event.type === "approval.requested") return { kind: "approval" as const, event };
    if (event.type === "task.completed" || event.type === "task.interrupted") {
      const state = string(object(object(event.payload).status).state);
      if (["completed", "failed", "interrupted", "cancelled"].includes(state))
        return {
          kind: "terminal" as const,
          event,
          state: state as SelectionSetupObservation["taskState"],
        };
    }
  }
  return undefined;
}

async function until<T>(read: () => Promise<T>, accept: (value: T) => boolean) {
  const end = Date.now() + 120000;
  do {
    const value = await read();
    if (accept(value)) return value;
    await delay(250);
  } while (Date.now() < end);
  throw new Error(failure);
}
async function publishNotes(
  journal: SelectionJournal,
  client: FortiPiClient,
  binding: WorkspaceBinding,
  bytes: Buffer,
): Promise<{ workspace: RecoveryWorkspaceCanary; receipt: CommitReceipt }> {
  assert.ok(bytes.length > 0 && bytes.length <= 4096);
  const request = deviceReadRequests();
  const entry = {
    type: "file" as const,
    path: "notes.txt",
    mode: 420 as const,
    size: bytes.length,
    sha256: sha256(bytes),
  };
  const manifest = { version: 1 as const, entries: [entry] },
    manifestHash = await manifestDigest(manifest);
  const stage: SelectionStage = {
    owner: "writer",
    workspaceId: binding.workspaceId,
    acquire: {
      requestId: randomUUID(),
      operationId: randomUUID(),
      bindingVersion: binding.bindingVersion,
      baseRevision: binding.revision,
      deadline: Date.now() + 120000,
    },
    releaseRequestId: randomUUID(),
  };
  journal.ownership.body.stages.push(stage);
  await journal.save();
  stage.lease = await request(() =>
    client.operations.acquireWorkspaceLease({
      path: { workspaceId: binding.workspaceId },
      query: {},
      body: stage.acquire,
    }),
  );
  await journal.save();
  stage.begin = {
    requestId: randomUUID(),
    operationId: stage.lease.operationId,
    commitId: randomUUID(),
    lease: stage.lease,
    baseRevision: binding.revision,
    manifest,
    manifestHash,
    mutations: [
      { kind: "put", path: entry.path, mode: entry.mode, size: entry.size, sha256: entry.sha256 },
    ],
    blobs: [{ sha256: entry.sha256, chunks: { chunkBytes: 262144, chunkHashes: [entry.sha256] } }],
  };
  await journal.save();
  const opened = await request(() => client.uploads.begin(binding.workspaceId, stage.begin!));
  stage.uploadId = opened.uploadId;
  await journal.save();
  async function pace() {
    await delay(15000);
    assert.ok(stage.lease && Date.now() + 1000 < stage.lease.expiresAt);
    if (stage.lease.expiresAt - Date.now() < 25000) {
      const renewal = { requestId: randomUUID(), lease: stage.lease };
      const saved: NonNullable<SelectionStage["renewals"]>[number] = { ...renewal };
      stage.renewals ??= [];
      stage.renewals.push(saved);
      await journal.save();
      saved.result = await request(() =>
        client.operations.renewWorkspaceLease({
          path: { workspaceId: binding.workspaceId, leaseId: renewal.lease.leaseId },
          query: {},
          body: renewal,
        }),
      );
      stage.lease = saved.result;
      await journal.save();
    }
  }
  // Existing live workspace transfer cadence: one active transfer per 15s.
  await pace();
  await request(() =>
    client.uploads.chunk({
      path: {
        workspaceId: binding.workspaceId,
        uploadId: opened.uploadId,
        sha256: entry.sha256,
        chunkIndex: 0,
      },
      query: { length: bytes.length, sha256: entry.sha256 },
      body: bytes,
    }),
  );
  await pace();
  const validated = await request(() =>
    client.uploads.validate(binding.workspaceId, opened.uploadId),
  );
  stage.commit = {
    requestId: randomUUID(),
    operationId: stage.lease.operationId,
    workspaceId: binding.workspaceId,
    uploadId: opened.uploadId,
    commitId: stage.begin!.commitId,
    stageId: validated.stageId,
    lease: stage.lease,
    baseRevision: binding.revision,
    manifestHash,
  };
  await journal.save();
  await pace();
  stage.commit!.lease = stage.lease!;
  await journal.save();
  const receipt = await request(() =>
    client.uploads.commit(binding.workspaceId, opened.uploadId, stage.commit!),
  );
  stage.receipt = receipt;
  stage.terminal = "committed";
  await journal.save();
  assert.equal(receipt.providerKind, "computer");
  assert.equal(receipt.baseRevision, binding.revision);
  assert.equal(receipt.manifestHash, manifestHash);
  const released = await observeOriginalWriterLeaseRelease(
    client,
    writerLeaseReleaseRequest(binding.workspaceId, stage, stage.lease),
    request,
  );
  assert.equal(released.response.released, true);
  stage.released = true;
  await journal.save();
  retainOriginalWriterRelease(journal, stage, released);
  const current = await request(() => client.workspaces.get(binding.workspaceId));
  assert.equal(current.revision, receipt.revision);
  const got = await request(() =>
    client.workspaces.read(binding.workspaceId, { path: "notes.txt", revision: receipt.revision }),
  );
  assert.equal(sha256(got), entry.sha256);
  return {
    receipt,
    workspace: {
      binding: current,
      files: [{ path: entry.path, size: entry.size, sha256: entry.sha256 }],
    },
  };
}

const clientActions = [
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
];
type NativePeer = Awaited<ReturnType<typeof openSelectionNativePeer>>;

function originalSelectionMint(journal: SelectionJournal, name: string) {
  const original = originalSelectionMints.get(journal)?.get(name);
  const owned = journal.ownership.body.roles.find((role) => role.name === name);
  const envelope = journal.custody[name];
  if (
    !original ||
    original.issued !== journal.issued.get(name) ||
    owned?.issuance !== "known" ||
    owned.mint?.role !== original.issued.role ||
    owned.mintSha256 !== original.mintSha256 ||
    owned.custodySha256 !== original.custodySha256 ||
    !envelope ||
    sha256(canonicalJson(envelope)) !== original.custodySha256 ||
    canonicalJson(owned.credential) !== canonicalJson(original.issued.credential)
  )
    return undefined;
  return original.issued;
}

function originalSelectionExecutorMint(journal: SelectionJournal, name: string) {
  const role = originalSelectionMint(journal, name);
  return role?.role === "executor" ? role : undefined;
}

function openJournaledSelectionNativePeer(
  journal: SelectionJournal,
  name: string,
  input: Parameters<typeof openSelectionNativePeer>[0],
) {
  const writer = fileSelectionWriters.get(journal);
  const original = originalSelectionExecutorMint(journal, name);
  if (!writer || !original || original !== input.role || journal.roles !== input.roles)
    return openSelectionNativePeer(input);
  return openSelectionNativePeer(input, (peer, close) => {
    writer.nativeClosers ??= new WeakMap();
    writer.nativeClosers.set(peer, close);
  });
}
async function scopedRole(
  journal: SelectionJournal,
  name: string,
  resources: ResourceScope,
  role: "client" | "executor" | "admin" = "client",
  executorId?: string,
  grants?: CredentialMint["grants"],
) {
  const existing = journal.issued.get(name);
  if (existing) return existing;
  const shared = {
    expiresAt: journal.ownership.body.createdAt + 55 * 60000,
    grants: grants ?? [{ grantId: randomUUID(), version: 1, resources }],
  };
  if (role === "executor") {
    assert.ok(executorId);
    return journal.mint(name, { ...shared, role, executorId });
  }
  return journal.mint(name, { ...shared, role });
}
function caseScope(body: SelectionOwnership["body"], name: SelectionCase): ResourceScope {
  return {
    ...emptySelectionScope(),
    agentIds: [body.agentId!],
    conversationIds: [body.conversations[name]!],
    workspaceIds: [body.workspaceId!],
    executorIds: [...body.executorIds],
    tools: ["shell"],
    actions: clientActions,
  };
}
async function exported(
  journal: SelectionJournal,
  exporter: { client: FortiPiClient; credential: CredentialRef },
  name: SelectionCase,
  source?: Pick<Subscription, "cursor">,
) {
  const { body } = journal.ownership;
  const owned = body.roles.find((row) => row.name === `${name}-export`);
  assert.deepEqual(exporter.credential, owned?.credential);
  const requestId = randomUUID();
  const row: SelectionOwnership["body"]["exports"][number] = {
    conversationId: body.conversations[name]!,
    requestId,
    exportCredential: exporter.credential,
  };
  body.exports.push(row);
  await journal.save();
  const selected = await selectionExport(
    exporter.client,
    body.agentId!,
    row.conversationId,
    [journal.key, ...journal.tokens, ...[process.env.GITHUB_TOKEN].filter((s): s is string => !!s)],
    requestId,
  );
  // Sample the original subscription before the journal save or later legacy awaits.
  let cursor: number | undefined;
  try {
    cursor = source?.cursor;
  } catch {
    // An unavailable cursor does not change export or journal behavior.
  }
  row.operationId = selected.operationId;
  await journal.save();
  return { ...selected, row, cursor };
}
function caseGrants(
  resources: ResourceScope,
  expiresAt?: number,
): Omit<CredentialMint["grants"][number], "grantId">[] {
  if (expiresAt === undefined) return [{ version: 1, resources }];
  return [
    {
      version: 1,
      resources: {
        ...resources,
        actions: resources.actions.filter((a) => a !== "jobs.dispatch" && a !== "workspace.write"),
      },
    },
    {
      version: 1,
      expiresAt,
      resources: { ...resources, actions: ["jobs.dispatch", "workspace.write"] },
    },
  ];
}

async function caseClient(
  journal: SelectionJournal,
  installed: Installed,
  name: SelectionCase,
  progress: (step: SelectionSetupStep) => void,
  original?: OriginalStaleCaseCapability,
) {
  const resources = caseScope(journal.ownership.body, name);
  const expiry = name === "expired-grant" ? Date.now() + 120000 : undefined;
  const grants = caseGrants(resources, expiry).map((grant) => ({
    ...grant,
    grantId: randomUUID(),
  }));
  progress("mint-client-role");
  const role = await scopedRole(journal, `${name}-client`, resources, "client", undefined, grants);
  progress("mint-export-role");
  const reader = await scopedRole(
    journal,
    `${name}-export`,
    selectionExportScope(journal.ownership.body.agentId!, resources.conversationIds[0]!),
    "admin",
  );
  return {
    role,
    client: await installedClient(
      installed,
      journal.roles.endpoint,
      role.token,
      original?.guardedFetch,
    ),
    exporter: {
      client: await installedClient(installed, journal.roles.endpoint, reader.token),
      credential: reader.credential,
    },
    exportRole: reader,
    expiry,
  };
}
async function publicBytes(client: FortiPiClient, workspace: RecoveryWorkspaceCanary) {
  const request = deviceReadRequests();
  const manifest = (
    await request(() =>
      client.workspaces.manifest(workspace.binding.workspaceId, {
        revision: workspace.binding.revision,
      }),
    )
  ).manifest;
  assert.equal(await manifestDigest(manifest), workspace.binding.manifestHash);
  assert.deepEqual(
    manifest.entries,
    workspace.files.map((file) => ({ type: "file", mode: 420, ...file })),
  );
  const bytes = Buffer.from(
    await request(() =>
      client.workspaces.read(workspace.binding.workspaceId, {
        revision: workspace.binding.revision,
        path: "notes.txt",
      }),
    ),
  );
  assert.equal(bytes.length, workspace.files[0]!.size);
  assert.equal(sha256(bytes), workspace.files[0]!.sha256);
  return bytes;
}
function beginOriginalSelectionCases(
  journal: SelectionJournal,
  roles: RoleContext,
  context: OriginalSelectionCases["context"],
  deployment: DeploymentIdentity,
  logical: string,
  genesis?: OriginalSelectionCases["genesis"],
) {
  const writer = fileSelectionWriters.get(journal);
  if (
    !writer ||
    writer.originalCases ||
    writer.activeSaves ||
    writer.intentInFlight ||
    writer.intentAttempted
  )
    return;
  try {
    const { body } = journal.ownership;
    assert.equal(body.mode, "perform");
    assert.equal(body.setupStage, "exercise-routing");
    assert.equal(body.phases.length, 2);
    assert.equal(body.phases[1]?.phase, "b");
    assert.equal(body.phases[1]?.deployment, deployment);
    assert.equal(body.issuanceDeployment, deployment);
    assert.equal(journal.roles, roles);
    assertSelectionRevocationOrigin.call(roles, deployment.origin);
    assert.ok(logical && body.admissions.length === 0 && body.exports.length === 0);
    writer.originalCases = {
      roles,
      context,
      logical,
      lineageSha256: selectionCaseLineageSha256(journal.ownership),
      ...(genesis ? { genesis: Object.freeze({ ...genesis }) } : {}),
      witnesses: [],
    };
  } catch {
    // Original source retention is not a prerequisite for the legacy operation.
  }
}

function emptySelectionCaseProjection({
  conversation: { agentId, conversationId },
  messages,
  projectionRevision,
  lastEventSeq,
  retainedFloor,
}: ConversationProjection) {
  assert.equal(messages.length, 0);
  return {
    conversation: { agentId, conversationId },
    messages: [],
    projectionRevision,
    lastEventSeq,
    retainedFloor,
  };
}

type OriginalCaseSubscription = {
  invalid: boolean;
  closing: boolean;
  snapshot?: ReturnType<typeof emptySelectionCaseProjection>;
  identity?: TicketIdentity;
  dispatchAbort?: AbortController;
};
type CaseExport = Awaited<ReturnType<typeof exported>>;

function originalCaseRows(
  journal: SelectionJournal,
  capture: OriginalSelectionCases,
  name: SelectionCase,
) {
  const index = capture.witnesses.length;
  assert.equal(originalSelectionCaseOrder[index], name);
  const { admissions, exports } = journal.ownership.body;
  const offset = index * 2;
  assert.equal(admissions.length, offset + 2);
  assert.equal(exports.length, offset + 2);
  const [inspect, dispatch] = admissions.slice(offset);
  const [inspectExport, dispatchExport] = exports.slice(offset);
  assert.ok(inspect && dispatch && inspectExport && dispatchExport);
  return {
    admissions: [inspect, dispatch] as const,
    exports: [inspectExport, dispatchExport] as const,
  };
}

/** Digest the exact case payload that a portable handoff must retain. */
export function selectionCaseProofSha256(proof: SelectionCaseProof) {
  const canonical = canonicalJson(proof);
  assert.ok(Buffer.byteLength(canonical) <= 2 * 1024 * 1024);
  return sha256(canonical);
}

/** Compare original saved ownership with the single unsaved progress update at case return. */
export function selectionCaseSavedOwnershipSha256(
  ownership: SelectionOwnership,
  name: SelectionCase,
  step: "export-transcript" | "snapshot-peers",
) {
  const { body } = ownership;
  assert.equal(body.mode, "perform");
  assert.equal(body.setupStage, "exercise-routing");
  assert.equal(body.setupCase, name);
  assert.equal(body.setupStep, step);
  const snapshot = { ...ownership, body: { ...body, setupStep: "export-transcript" } };
  const bytes = `${canonicalJson(snapshot)}\n`;
  assert.ok(Buffer.byteLength(bytes) <= 1_048_576);
  return sha256(bytes);
}

function originalCaseSave(
  journal: SelectionJournal,
  capture: OriginalSelectionCases,
  name: SelectionCase,
) {
  const writer = fileSelectionWriters.get(journal);
  try {
    assert.ok(
      writer?.originalCases === capture && writer.activeSaves === 0 && !writer.intentInFlight,
    );
    const ownershipSha256 = selectionCaseSavedOwnershipSha256(
      journal.ownership,
      name,
      "export-transcript",
    );
    assert.equal(writer.savedOwnershipSha256, ownershipSha256);
    return {
      ownershipSha256,
      rowsSha256: sha256(canonicalJson(originalCaseRows(journal, capture, name))),
    };
  } catch {
    return undefined;
  }
}

function prepareOriginalSelectionCaseReturn(input: {
  journal: SelectionJournal;
  capture: OriginalSelectionCases;
  configuration: Configuration;
  context: SelectionDispatchContext;
  source: OriginalCaseSubscription;
  stream: Subscription;
  fresh: ConversationProjection;
  events: readonly DurableEvent[];
  role: IssuedRole;
  exportRole: IssuedRole;
  expiry?: number;
  inspected: Awaited<ReturnType<typeof sendSelectionTurn>>;
  dispatched: Awaited<ReturnType<typeof sendSelectionTurn>>;
  inspectExport: CaseExport;
  dispatchExport: CaseExport;
  saved: ReturnType<typeof originalCaseSave>;
  proof: SelectionCaseProof;
}) {
  const {
    journal,
    capture,
    configuration,
    context,
    source,
    stream,
    fresh,
    events,
    role,
    exportRole,
    expiry,
    inspected,
    dispatched,
    inspectExport,
    dispatchExport,
    saved,
    proof,
  } = input;
  const { name, agentId, conversationId, job, receipt, before, after, intervention } = proof;
  const { body } = journal.ownership;
  const { identity, snapshot } = source;
  const phaseB = body.phases[1]?.deployment;
  assert.ok(!source.invalid && identity && snapshot && saved && phaseB);
  assert.equal(capture.context, context);
  assert.equal(journal.roles, capture.roles);
  assert.equal(body.setupStage, "exercise-routing");
  assert.equal(body.setupCase, name);
  assert.equal(body.phases.length, 2);
  assert.equal(body.phases[1]?.phase, "b");
  assert.equal(body.issuanceDeployment, phaseB);
  assert.equal(selectionCaseLineageSha256(journal.ownership), capture.lineageSha256);
  assert.equal(configuration.version, phaseB.publicConfigurationVersion);
  assert.equal(sha256(canonicalJson(configuration)), phaseB.runtimeConfigSha256);
  assert.deepEqual(configuration.routing, {
    kind: "prefer-local",
    targetIds: [...body.executorIds].reverse(),
  });
  assert.equal(proof.expected.mode, selectionDispatchMode(name, context));
  assert.equal(body.agentId, agentId);
  assert.equal(body.conversations[name], conversationId);
  assert.equal(originalSelectionMint(journal, `${name}-client`), role);
  assert.equal(originalSelectionMint(journal, `${name}-export`), exportRole);
  assert.equal(role.role, "client");
  assert.equal(exportRole.role, "admin");
  const resources = caseScope(body, name);
  const grants = (roleName: string) => {
    const owned = body.roles.find(({ name }) => name === roleName);
    assert.ok(owned?.mint);
    assert.equal(sha256(canonicalJson(owned.mint)), owned.mintSha256);
    return owned.mint.grants.map(({ grantId: _id, ...grant }) => grant);
  };
  assert.deepEqual(grants(`${name}-client`), caseGrants(resources, expiry));
  assert.deepEqual(grants(`${name}-export`), [
    { version: 1, resources: selectionExportScope(agentId, conversationId) },
  ]);
  assert.equal(identity.role, "client");
  assert.equal(identity.deploymentId, capture.logical);
  assert.deepEqual(identity.credential, role.credential);
  assert.equal(identity.credentialExpiresAt, role.expiresAt);
  assert.deepEqual(stream.scope, { origin: phaseB.origin, agentId, conversationId, identity });

  const rows = originalCaseRows(journal, capture, name);
  assert.equal(sha256(canonicalJson(rows)), saved.rowsSha256);
  const [inspectRow, dispatchRow] = rows.admissions;
  assert.ok(inspectRow.task && dispatchRow.task);
  for (const [index, sent] of [inspected, dispatched].entries()) {
    const row = rows.admissions[index];
    assert.ok(row && row === sent.row);
    assert.equal(row.name, name);
    assert.equal(row.turn, index === 0 ? "inspect" : "dispatch");
    assert.equal(row.conversationId, conversationId);
    assert.equal(row.state, "known");
    assert.deepEqual(row.receipt, sent.receipt);
    assert.deepEqual(row.clientCredential, role.credential);
  }
  const artifacts = [inspectExport, dispatchExport].map(
    ({ row, artifact, operationId, transcript, cursor }, index) => {
      assert.equal(row, rows.exports[index]);
      assert.equal(row.operationId, operationId);
      assert.equal(row.conversationId, conversationId);
      assert.deepEqual(row.exportCredential, exportRole.credential);
      const { artifactId, size, sha256, scope } = artifact;
      const { through, piEntryThrough } = transcript;
      assert.ok(cursor !== undefined && cursor >= through);
      return { artifactId, size, sha256, scope, through, piEntryThrough, observedThrough: cursor };
    },
  );
  assert.notEqual(inspectExport.operationId, dispatchExport.operationId);
  assert.equal(dispatchExport.operationId, proof.exportOperationId);

  const initial = emptySelectionCaseProjection(fresh);
  const window = readSelectionCaseClosureWindow({
    name,
    agentId,
    conversationId,
    fresh: initial,
    subscription: snapshot,
    events,
    inspect: {
      receipt: inspected.receipt,
      task: inspectRow.task,
      content: inspectRow.input.content,
      transcript: inspectExport.transcript,
    },
    dispatch: {
      receipt: dispatched.receipt,
      task: dispatchRow.task,
      content: dispatchRow.input.content,
      transcript: dispatchExport.transcript,
    },
    ...(job ? { job } : {}),
  });
  assert.equal(window.deploymentId, capture.logical);
  assert.equal(window.observedThrough, stream.cursor);
  assert.ok(artifacts.every(({ observedThrough }) => observedThrough <= window.observedThrough));
  assert.equal(proof.admittedEventSeq, dispatched.receipt.eventSeq);
  const jobRows = body.jobs.filter((row) => row.conversationId === conversationId);
  assert.deepEqual(
    jobRows,
    job
      ? [
          {
            conversationId,
            taskId: dispatchRow.task.taskId,
            jobId: job.jobId,
            cancelRequestId: dispatchRow.cancelRequestId,
          },
        ]
      : [],
  );
  assert.equal(before.binding.workspaceId, body.workspaceId);
  assert.equal(after.binding.workspaceId, body.workspaceId);
  assert.equal(proof.expected.workspaceId, before.binding.workspaceId);
  assert.equal(proof.expected.baseRevision, before.binding.revision);
  if (intervention?.kind === "revision") {
    assert.equal(intervention.receipt.workspaceId, after.binding.workspaceId);
    assert.equal(intervention.receipt.baseRevision, before.binding.revision);
    assert.equal(intervention.receipt.revision, after.binding.revision);
    assert.equal(intervention.receipt.manifestHash, after.binding.manifestHash);
  } else if (!job) assert.deepEqual(after, before);
  const outcome = selectionCaseOutcome(proof, receipt);
  const terminalEvent =
    window.committed && events[window.committed.eventSeq - window.initialAfter - 1];
  if (job) {
    assert.ok(terminalEvent && job.execution);
    assert.deepEqual(job.execution.lease.credential, role.credential);
  }
  const proofSha256 = selectionCaseProofSha256(proof);
  const witness = {
    name,
    agentId,
    conversationId,
    proofSha256,
    ...saved,
    ...rows,
    artifacts,
    initial,
    snapshot,
    identity,
    window,
    workspace: { before, after, ...(intervention ? { intervention } : {}) },
    admittedAt: proof.admittedAt,
    outcome,
    ...(job && terminalEvent
      ? {
          job,
          receipt,
          terminalEvent: {
            eventId: terminalEvent.eventId,
            eventSeq: terminalEvent.eventSeq,
            timestamp: terminalEvent.timestamp,
          },
        }
      : {
          refusalResult: {
            sha256: proof.calls.dispatch.resultSha256,
            timestamp: proof.calls.dispatch.resultTimestamp,
          },
        }),
  };
  sanitizeSelectionIntent.call(capture.roles, witness, [...journal.tokens, journal.key]);
  const bytes = canonicalJson(witness);
  assert.ok(Buffer.byteLength(bytes) <= 131_072);
  return { bytes, ownershipSha256: saved.ownershipSha256, proof, proofSha256 };
}

const originalStaleCaseRefusal = "Original stale executor case refused";

// Deliberately not constructed by any live selection entrypoint.
class OriginalStaleCaseCapability {
  readonly #journal: SelectionJournal;
  readonly #writer: FileSelectionWriter;
  readonly #cohort: OriginalSelectionCases;
  readonly #index: number;
  #captureReady = false;
  #receiptInstalled = false;
  #dispatch:
    | {
        origin: string;
        row: SelectionOwnedAdmission;
        signal: AbortSignal;
        ownershipSha256: string;
        custodySha256: string;
        state: "ready" | "checking" | "sent" | "accepted" | "refused";
      }
    | undefined;
  #inspection:
    | {
        source: OriginalCaseSubscription;
        stream: Subscription;
        scope: string;
        events: readonly DurableEvent[];
        cursor: number;
        eventCount: number;
        rows: string;
      }
    | undefined;

  constructor(journal: SelectionJournal) {
    const writer = fileSelectionWriters.get(journal);
    assert.ok(writer?.originalCases, originalStaleCaseRefusal);
    this.#journal = journal;
    this.#writer = writer;
    this.#cohort = writer.originalCases;
    this.#index = this.#cohort.witnesses.length;
  }

  get captureReady() {
    return this.#captureReady;
  }

  static async enter(capability: OriginalStaleCaseCapability, input: RunSelectionCaseInput) {
    try {
      const { journal } = input;
      assert.ok(
        capability instanceof OriginalStaleCaseCapability && capability.#journal === journal,
      );
      const writer = capability.#writer;
      assert.equal(fileSelectionWriters.get(journal), writer);
      assert.ok(!writer.originalStaleCase && !writer.originalStaleAttempted);
      writer.originalStaleAttempted = true;
      writer.originalStaleCase = capability;
      try {
        const { name, dispatchContext, configuration } = input;
        const { body } = journal.ownership;
        const deployment = body.issuanceDeployment;
        assert.equal(name, "stale-executor");
        assert.equal(dispatchContext, capability.#cohort.context);
        assert.ok(deployment && !writer.staleIntentAttempted && !writer.staleRevocation);
        assert.ok(!writer.intentInFlight && writer.activeSaves === 0);
        assert.equal(configuration.version, deployment.publicConfigurationVersion);
        assert.equal(sha256(canonicalJson(configuration)), deployment.runtimeConfigSha256);
        assert.equal(body.admissions.length, capability.#index * 2);
        assert.equal(body.exports.length, capability.#index * 2);
        const previous = originalSelectionCaseOrder[capability.#index - 1];
        await capability.assertCurrentRecords(previous);
      } catch (error) {
        capability[Symbol.dispose]();
        throw error;
      }
      return capability;
    } catch {
      throw new Error(originalStaleCaseRefusal);
    }
  }

  [Symbol.dispose]() {
    delete this.#writer.originalStaleCase;
    this.#inspection = undefined;
  }

  #assertCohort() {
    const journal = this.#journal;
    const writer = this.#writer;
    const { body } = journal.ownership;
    assert.ok(
      fileSelectionWriters.get(journal) === writer &&
        writer.originalStaleCase === this &&
        writer.originalCases === this.#cohort &&
        journal.roles === this.#cohort.roles &&
        this.#cohort.witnesses.length === this.#index &&
        originalSelectionCaseOrder[this.#index] === "stale-executor" &&
        !writer.intentAttempted &&
        !body.cleanupIntentAt &&
        body.mode === "perform" &&
        body.setupStage === "exercise-routing" &&
        body.nativeClosure === "running" &&
        selectionCaseLineageSha256(journal.ownership) === this.#cohort.lineageSha256,
      originalStaleCaseRefusal,
    );
  }

  async assertPriorRecords() {
    this.#assertCohort();
    const writer = this.#writer;
    const { directory, savedOwnershipSha256, savedCustodySha256, staleRevocation } = writer;
    assert.ok(savedOwnershipSha256 && savedCustodySha256, originalStaleCaseRefusal);
    if (this.#receiptInstalled) {
      assert.ok(staleRevocation?.capturedBytes);
      const { request, response } = staleRevocation.observation;
      const row = this.#journal.ownership.body.executorRevocations[0];
      assert.ok(
        row?.target.executorId === request.path.id &&
          row.target.generation === request.body.expectedGeneration &&
          row.requestId === request.body.requestId &&
          canonicalJson(row.receipt) === canonicalJson(response.body),
        originalStaleCaseRefusal,
      );
    }
    const paths = selectionJournalPaths(directory);
    const check = async (path: string, digest: string) =>
      assert.ok(sha256(await privateSelectionRecordBytes(directory, path, 1_048_576)) === digest);
    await check(paths.custody, savedCustodySha256);
    await check(paths.ownership, savedOwnershipSha256);
    if (staleRevocation?.capturedBytes) {
      await assertPrivateSelectionRecordBytes(
        directory,
        resolve(directory, "stale-executor-revocation-intent.json"),
        staleRevocation.intentBytes,
      );
      await assertPrivateSelectionRecordBytes(
        directory,
        resolve(directory, "stale-executor-capture/revocation-observations/owned-revocations.json"),
        staleRevocation.capturedBytes,
      );
    }
    this.#assertCohort();
    assert.ok(
      writer.savedOwnershipSha256 === savedOwnershipSha256 &&
        writer.savedCustodySha256 === savedCustodySha256 &&
        writer.staleRevocation === staleRevocation,
      originalStaleCaseRefusal,
    );
  }

  async assertCurrentRecords(previous?: SelectionCase) {
    await this.assertPriorRecords();
    this.#assertCurrentDigests(previous);
  }

  #assertCurrentDigests(previous?: SelectionCase) {
    this.#assertCohort();
    const { ownership, custody } = this.#journal;
    const { savedOwnershipSha256, savedCustodySha256, activeSaves } = this.#writer;
    const ownershipSha256 = previous
      ? selectionCaseSavedOwnershipSha256(ownership, previous, "snapshot-peers")
      : sha256(`${canonicalJson(ownership)}\n`);
    if (previous) {
      const bytes = this.#cohort.witnesses[this.#index - 1];
      assert.ok(bytes);
      const witness = object(JSON.parse(bytes));
      assert.ok(witness.name === previous && witness.ownershipSha256 === ownershipSha256);
    }
    assert.ok(
      activeSaves === 0 &&
        ownershipSha256 === savedOwnershipSha256 &&
        sha256(`${canonicalJson(selectionCustodyDocument(ownership, custody))}\n`) ===
          savedCustodySha256,
      originalStaleCaseRefusal,
    );
  }

  assertInspectionSource() {
    const inspection = this.#inspection;
    const { admissions, exports } = this.#journal.ownership.body;
    const index = this.#index * 2;
    assert.ok(
      inspection &&
        !inspection.source.invalid &&
        !inspection.source.closing &&
        inspection.stream.cursor === inspection.cursor &&
        canonicalJson(inspection.stream.scope) === inspection.scope &&
        inspection.events.length === inspection.eventCount &&
        canonicalJson([admissions[index], exports[index]]) === inspection.rows,
      originalStaleCaseRefusal,
    );
    const signal = inspection.source.dispatchAbort?.signal;
    assert.ok(signal && !signal.aborted, originalStaleCaseRefusal);
    return signal;
  }

  #pendingDispatch(expected: SelectionOwnedAdmission) {
    const { body } = this.#journal.ownership;
    const origin = this.#journal.roles.endpoint;
    const inspection = body.admissions[this.#index * 2];
    const row = body.admissions.at(-1);
    assert.ok(
      this.#receiptInstalled &&
        body.issuanceDeployment?.origin === origin &&
        body.setupCase === "stale-executor" &&
        body.setupStep === "dispatch-turn" &&
        body.admissions.length === this.#index * 2 + 2 &&
        row === expected &&
        row.name === "stale-executor" &&
        row.turn === "dispatch" &&
        row.state === "unknown" &&
        row.receipt === undefined &&
        row.task === undefined &&
        row.conversationId === inspection?.conversationId &&
        canonicalJson(row.clientCredential) === canonicalJson(inspection.clientCredential),
      originalStaleCaseRefusal,
    );
    return { row, origin };
  }

  async sendDispatch(
    client: Parameters<typeof sendSelectionTurn>[1],
    row: SelectionOwnedAdmission,
  ) {
    try {
      const { savedOwnershipSha256, savedCustodySha256 } = this.#writer;
      assert.ok(!this.#dispatch && savedOwnershipSha256 && savedCustodySha256);
      const { origin } = this.#pendingDispatch(row);
      const signal = this.assertInspectionSource();
      this.#dispatch = {
        origin,
        row,
        signal,
        ownershipSha256: savedOwnershipSha256,
        custodySha256: savedCustodySha256,
        state: "ready",
      };
      const receipt = await client.conversations.send(row.conversationId, row.input, { signal });
      assert.equal(this.#dispatch.state, "sent");
      this.#dispatch.state = "accepted";
      return receipt;
    } catch {
      if (this.#dispatch) this.#dispatch.state = "refused";
      throw new Error(originalStaleCaseRefusal);
    }
  }

  readonly guardedFetch: typeof globalThis.fetch = async (target, init) => {
    if (!this.#receiptInstalled) return globalThis.fetch(target, init);
    const dispatch = this.#dispatch;
    try {
      assert.ok(dispatch);
      if (
        typeof target === "string" &&
        init?.method === "GET" &&
        init.body === undefined &&
        init.redirect === "manual" &&
        ((dispatch.state === "ready" && target === `${dispatch.origin}/v1/protocol`) ||
          (dispatch.state === "accepted" && target.startsWith(`${dispatch.origin}/`)))
      ) {
        return globalThis.fetch(target, init);
      }
      assert.equal(dispatch.state, "ready");
      dispatch.state = "checking";
      await this.assertPriorRecords();
      this.#assertCurrentDigests();
      // Bind the SDK's serialized request to the same admission that passed readback.
      const { row, origin } = this.#pendingDispatch(dispatch.row);
      assert.ok(
        dispatch.state === "checking" &&
          !this.#writer.intentInFlight &&
          this.#writer.savedOwnershipSha256 === dispatch.ownershipSha256 &&
          this.#writer.savedCustodySha256 === dispatch.custodySha256 &&
          origin === dispatch.origin &&
          target ===
            `${origin}/v1/conversations/${encodeURIComponent(row.conversationId)}/messages` &&
          init?.method === "POST" &&
          init.body === canonicalJson(row.input) &&
          init.redirect === "manual" &&
          init.signal &&
          !init.signal.aborted,
      );
      assert.equal(this.assertInspectionSource(), dispatch.signal);
      // Reserve the single outbound send before handing off to fetch, even if its reply is lost.
      dispatch.state = "sent";
    } catch {
      if (dispatch) dispatch.state = "refused";
      throw new Error(originalStaleCaseRefusal);
    }
    return globalThis.fetch(target, init);
  };

  async intervene(input: {
    selected: NativeTarget;
    inspected: Awaited<ReturnType<typeof sendSelectionTurn>>;
    inspectExport: CaseExport;
    progress: RunSelectionCaseInput["progress"];
    source: OriginalCaseSubscription | undefined;
    stream: Subscription;
    fresh: ConversationProjection;
    events: readonly DurableEvent[];
    role: IssuedRole;
  }) {
    try {
      const { selected, inspected, inspectExport, progress, source, stream, fresh, events, role } =
        input;
      const journal = this.#journal;
      const { body } = journal.ownership;
      await this.assertCurrentRecords();
      const [row] = body.executorRevocations;
      const tail = this.#index * 2;
      const { row: admission, receipt: inspectReceipt } = inspected;
      const { row: exported, transcript, cursor: exportCursor } = inspectExport;
      assert.ok(
        row &&
          selected.executorId === body.executorIds[0] &&
          canonicalJson(row.target) === canonicalJson(selected) &&
          body.executorRevocations.filter(({ target }) => target.executorId === selected.executorId)
            .length === 1 &&
          body.executorRevocations.every(({ receipt }) => receipt === undefined) &&
          originalSelectionExecutorMint(journal, "peer-a"),
      );
      assert.ok(
        body.setupCase === "stale-executor" &&
          body.setupStep === "inspect-turn" &&
          body.admissions.length === tail + 1 &&
          body.admissions[tail] === admission &&
          admission.name === "stale-executor" &&
          admission.turn === "inspect" &&
          admission.state === "known" &&
          admission.task &&
          body.exports.length === tail + 1 &&
          body.exports[tail] === exported &&
          exported.conversationId === admission.conversationId &&
          exported.operationId === inspectExport.operationId,
      );
      assert.deepEqual(admission.receipt, inspectReceipt);
      assert.deepEqual(admission.clientCredential, role.credential);
      const { agentId, workspaceId } = body;
      const { conversationId } = admission;
      const identity = source?.identity;
      const deploymentId = this.#cohort.logical;
      assert.ok(
        agentId &&
          workspaceId &&
          source?.snapshot &&
          identity?.role === "client" &&
          exportCursor !== undefined,
      );
      assert.equal(identity.deploymentId, deploymentId);
      assert.deepEqual(identity.credential, role.credential);
      assert.equal(identity.credentialExpiresAt, role.expiresAt);
      const scope = stream.scope;
      assert.deepEqual(scope, {
        origin: body.issuanceDeployment?.origin,
        agentId,
        conversationId,
        identity,
      });
      const cursor = stream.cursor;
      checkSelectionInspectPrefix({
        agentId,
        conversationId,
        deploymentId,
        workspaceId,
        fresh,
        subscription: source.snapshot,
        events,
        inspect: {
          receipt: inspectReceipt,
          task: admission.task,
          content: admission.input.content,
          transcript,
        },
        exportCursor,
        cursor,
      });
      this.#inspection = {
        source,
        stream,
        scope: canonicalJson(scope),
        events,
        cursor,
        eventCount: events.length,
        rows: canonicalJson([admission, exported]),
      };
      this.assertInspectionSource();
      const expected = canonicalJson({
        ...journal.ownership,
        body: { ...body, setupStep: "executor-intervention" },
      });
      const custody = this.#writer.savedCustodySha256;
      progress("executor-intervention");
      assert.ok(
        canonicalJson(journal.ownership) === expected &&
          sha256(
            `${canonicalJson(selectionCustodyDocument(journal.ownership, journal.custody))}\n`,
          ) === custody,
      );
      await journal.save();
      this.assertInspectionSource();
      this.#captureReady = true;
      const { record } = await captureFileSelectionStaleExecutor(journal, selected);
      await this.assertCurrentRecords();
      this.assertInspectionSource();
      assert.equal(body.executorRevocations[0], row);
      const receipt = record.response.body;
      row.receipt = receipt;
      this.#receiptInstalled = true;
      await journal.save();
      await this.assertCurrentRecords();
      return receipt;
    } catch {
      throw new Error(originalStaleCaseRefusal);
    } finally {
      this.#captureReady = false;
    }
  }
}

type RunSelectionCaseInput = {
  journal: SelectionJournal;
  installed: Installed;
  name: SelectionCase;
  workspace: RecoveryWorkspaceCanary;
  peers: [NativePeer, NativePeer];
  configuration: Configuration;
  writer: FortiPiClient;
  progress: (step: SelectionSetupStep) => void;
  dispatchContext: SelectionDispatchContext;
  originalStaleCase?: OriginalStaleCaseCapability;
};

async function runCase(input: RunSelectionCaseInput): Promise<SelectionCaseProof> {
  using originalStaleCase =
    input.originalStaleCase === undefined
      ? undefined
      : await OriginalStaleCaseCapability.enter(input.originalStaleCase, input);
  const {
      journal,
      installed,
      name,
      workspace,
      peers,
      configuration,
      writer,
      progress,
      dispatchContext,
    } = input,
    body = journal.ownership.body;
  const fileWriter = fileSelectionWriters.get(journal);
  if (!originalStaleCase && name === "stale-executor" && fileWriter?.originalStaleAttempted)
    throw new Error(originalStaleCaseRefusal);
  const capture = fileWriter?.originalCases;
  const source: OriginalCaseSubscription | undefined =
    capture && originalSelectionCaseOrder[capture.witnesses.length] === name
      ? {
          invalid: false,
          closing: false,
          ...(originalStaleCase ? { dispatchAbort: new AbortController() } : {}),
        }
      : undefined;
  function invalidateSource() {
    if (source) {
      source.invalid = true;
      source.dispatchAbort?.abort(new Error(originalStaleCaseRefusal));
    }
  }
  const { client, exporter, expiry, role, exportRole } = await caseClient(
    journal,
    installed,
    name,
    progress,
    originalStaleCase,
  );
  const request = deviceReadRequests(),
    cid = body.conversations[name]!,
    agentId = body.agentId!;
  progress("discover-executors");
  await until(
    async () => {
      const all = [];
      let pageToken: string | undefined;
      const seen = new Set<string>();
      do {
        const page = await request(() =>
          client.operations.listExecutors({
            path: {},
            query: { limit: 100, ...(pageToken ? { pageToken } : {}) },
            body: undefined,
          }),
        );
        all.push(...page.items);
        pageToken = page.nextPageToken;
        if (pageToken) {
          assert.ok(seen.size < 20 && !seen.has(pageToken));
          seen.add(pageToken);
        }
      } while (pageToken);
      assert.ok(
        all.every((peer) => body.executorIds.includes(peer.executorId)),
        "Only the exact scoped peer inventory may be visible",
      );
      return all;
    },
    (rows) => rows.length === 2 && rows.every((peer) => peer.state === "online"),
  );
  progress("read-conversation");
  const fresh = await request(() => client.conversations.get(cid));
  assert.equal(fresh.messages.length, 0);
  assert.equal(fresh.conversation.agentId, agentId);
  const events: DurableEvent[] = [];
  progress("subscribe");
  const stream = client.conversations.subscribe(cid, {
    agentId,
    maxReconnects: 0,
    onSnapshot(snapshot) {
      if (!source || source.invalid) return;
      try {
        assert.ok(!source.snapshot && source.identity);
        source.snapshot = emptySelectionCaseProjection(snapshot);
      } catch {
        invalidateSource();
      }
    },
    ...(source
      ? {
          onIdentity(identity: TicketIdentity) {
            if (source.identity) invalidateSource();
            else source.identity = identity;
          },
          onStatus(status: ConnectionStatus) {
            if (
              status !== "connecting" &&
              status !== "online" &&
              !(source.closing && status === "closed")
            )
              invalidateSource();
          },
        }
      : {}),
    onEvent(event) {
      if (event.durability === "durable") events.push(structuredClone(event));
    },
  });
  await request(() => stream.ready);
  async function terminalTask(taskId: string) {
    await until(
      async () =>
        events.some(
          (event) =>
            event.taskId === taskId &&
            (event.type === "task.completed" || event.type === "task.interrupted"),
        ),
      Boolean,
    );
    return request(() => client.tasks.get(taskId));
  }
  async function projectedTools(count: number) {
    await until(
      async () =>
        events.filter(
          (event) =>
            event.type === "message.committed" &&
            event.payload &&
            typeof event.payload === "object" &&
            !Array.isArray(event.payload) &&
            "role" in event.payload &&
            event.payload.role === "tool",
        ).length >= count,
      Boolean,
    );
    const projection = await request(() => client.conversations.get(cid));
    assert.ok(projection.messages.filter((message) => message.role === "tool").length >= count);
  }
  progress("read-workspace");
  const before = structuredClone(workspace),
    previous = await publicBytes(client, before);
  progress("snapshot-peers");
  const snapshots = await Promise.all(peers.map((p) => p.snapshot()));
  const refusal = selectionCaseRefusal(name);
  const stale = refusal !== undefined;
  const inspectPrompt = selectionCasePrompts(name).inspect;
  let inspectAdmission: AdmissionReceipt | undefined,
    cached: SelectionTranscript | undefined,
    intervention: SelectionCaseProof["intervention"];
  let selected = name === "preferred-b" ? peers[1].target : peers[0].target;
  let after = before;
  const observationAbort = new AbortController();
  let nativeWrite: SelectionCaseProof["nativeWrite"];
  let pending: ReturnType<typeof prepareOriginalSelectionCaseReturn> | undefined;
  try {
    progress("inspect-turn");
    const inspected = await sendSelectionTurn(
      journal,
      client,
      name,
      "inspect",
      inspectPrompt,
      role.credential,
    );
    inspectAdmission = inspected.receipt;
    const inspectedTask = await terminalTask(inspectAdmission.taskId);
    inspected.row.task = inspectedTask;
    await journal.save();
    assert.equal(inspectedTask.status.state, "completed");
    await projectedTools(1);
    const inspectExport = await exported(journal, exporter, name, source ? stream : undefined);
    cached = inspectExport.transcript;
    assert.equal(cached.calls.length, 1);
    assert.equal(cached.calls[0]!.name, "fortipi_context");
    assert.equal(cached.calls[0]!.result.isError, false);
    assert.equal(cached.jobs.length, 0);
    const context = object(
        JSON.parse(cached.calls[0]!.result.content.map((c) => c.text).join("\n")),
      ),
      contextWorkspaces = Array.isArray(context.workspaces) ? context.workspaces.map(object) : [],
      contextTargets = (
        Array.isArray(context.targets) ? context.targets.map((target) => object(target).target) : []
      ) as NativePeer["target"][];
    assert.deepEqual(context.routing, configuration.routing);
    assert.equal(contextWorkspaces.length, 1);
    const contextWorkspace = contextWorkspaces.find(
      (candidate) => candidate.workspaceId === before.binding.workspaceId,
    );
    assert.ok(contextWorkspace);
    assert.equal(contextWorkspace.configured, true);
    assert.equal(contextWorkspace.provider, "computer");
    assert.equal(contextWorkspace.baseRevision, before.binding.revision);
    assert.deepEqual(
      (Array.isArray(contextWorkspace.targets) ? contextWorkspace.targets : [])
        .map(canonicalJson)
        .sort(),
      peers.map((peer) => canonicalJson(peer.target)).sort(),
    );
    assert.deepEqual(
      contextTargets.map(canonicalJson).sort(),
      peers.map((peer) => canonicalJson(peer.target)).sort(),
    );
    if (stale) {
      const firstTarget = contextTargets[0];
      assert.ok(firstTarget);
      selected = firstTarget;
      if (name === "stale-revision") {
        progress("revision-intervention");
        const publication = await publishNotes(
          journal,
          writer,
          workspace.binding,
          Buffer.concat([previous, Buffer.from("revision-intervention\n")]),
        );
        after = publication.workspace;
        intervention = { kind: "revision", receipt: publication.receipt };
      } else if (name === "stale-executor") {
        if (originalStaleCase) {
          const receipt = await originalStaleCase.intervene({
            selected,
            inspected,
            inspectExport,
            progress,
            source,
            stream,
            fresh,
            events,
            role,
          });
          intervention = { kind: "executor", target: selected, receipt };
        } else {
          progress("executor-intervention");
          const revocation = body.executorRevocations.find(
            (row) => row.target.executorId === selected.executorId,
          )!;
          const intent = {
            requestId: revocation.requestId,
            expectedGeneration: selected.generation,
          };
          await journal.save();
          let receipt = await journal.roles.call({
            operationId: "revokeExecutor",
            path: { id: selected.executorId },
            query: {},
            body: intent,
          });
          const end = Date.now() + 15000;
          while (receipt.state !== "complete" && Date.now() < end) {
            await delay(100);
            receipt = await journal.roles.call({
              operationId: "revokeExecutor",
              path: { id: selected.executorId },
              query: {},
              body: intent,
            });
          }
          assert.equal(receipt.state, "complete");
          assert.equal(receipt.pendingRecipients.length, 0);
          revocation.receipt = receipt;
          await journal.save();
          intervention = { kind: "executor", target: selected, receipt };
        }
      } else {
        progress("expiry-intervention");
        assert.ok(expiry && Date.now() < expiry, "Discovery must precede actual grant expiry");
        await delay(expiry - Date.now() + 100);
        intervention = { kind: "expiry", expiresAt: expiry, credential: role.credential };
      }
    }
    assert.ok(peers.some((peer) => canonicalJson(peer.target) === canonicalJson(selected)));
    const {
      sent,
      prompt: dispatchPrompt,
      expected,
    } = await sendSelectionDispatch(journal, client, {
      name,
      context: dispatchContext,
      expected: {
        workspaceId: before.binding.workspaceId,
        baseRevision: before.binding.revision,
        targets: peers.map((p) => p.target),
        ranked: configuration.routing.targetIds,
        selected,
        ...(refusal ? { refusal } : {}),
      },
      clientCredential: role.credential,
      progress,
    });
    const admission = sent.receipt;
    let job: Job | undefined, receipt: CommitReceipt | undefined, approvedArguments: unknown;
    if (!stale) {
      progress("await-approval");
      const boundary = await until(
        async () => selectionApprovalBoundary(events, admission.taskId),
        Boolean,
      );
      assert.ok(boundary);
      if (boundary.kind === "terminal") {
        const terminal = await request(() => client.tasks.get(admission.taskId));
        assert.equal(terminal.status.state, boundary.state);
        sent.row.task = terminal;
        const observedJobId = selectionObservedJobId(
          events,
          admission.taskId,
          boundary.event.eventSeq,
        );
        if (observedJobId && !body.jobs.some((row) => row.jobId === observedJobId))
          body.jobs.push({
            conversationId: cid,
            taskId: admission.taskId,
            jobId: observedJobId,
            cancelRequestId: sent.row.cancelRequestId,
          });
        body.setupObservation = {
          kind: "task-terminal-before-approval",
          taskState: boundary.state,
          committedToolMessages: events.filter(
            (event) =>
              event.eventSeq <= boundary.event.eventSeq &&
              event.taskId === admission.taskId &&
              event.type === "message.committed" &&
              event.payload &&
              typeof event.payload === "object" &&
              !Array.isArray(event.payload) &&
              "role" in event.payload &&
              event.payload.role === "tool",
          ).length,
          approvalRequested: false,
          jobObserved: observedJobId !== undefined,
        };
        throw new Error(failure);
      }
      const event = boundary.event;
      assert.ok(
        event.jobId &&
          event.payload &&
          typeof event.payload === "object" &&
          !Array.isArray(event.payload),
      );
      const approvalId = string(object(event.payload).approvalId);
      body.jobs.push({
        conversationId: cid,
        taskId: admission.taskId,
        jobId: event.jobId,
        cancelRequestId: sent.row.cancelRequestId,
      });
      await journal.save();
      const approval = await request(() => client.approvals.get(approvalId));
      assert.equal(approval.state, "pending");
      assert.equal(approval.conversationId, cid);
      assert.equal(approval.agentId, agentId);
      assert.equal(approval.operation.workspaceId, before.binding.workspaceId);
      assert.equal(approval.operation.baseRevision, before.binding.revision);
      assert.equal(approval.operation.tool, "shell");
      assert.deepEqual(approval.operation.target, selected);
      const shellArguments = object(approval.operation.arguments);
      assert.deepEqual(Object.keys(shellArguments), ["command"]);
      assert.equal(shellArguments.command, selectionCaseCommand(name));
      approvedArguments = approval.operation.arguments;
      const pending = await request(() => client.jobs.get(approval.jobId));
      assert.equal(pending.taskId, admission.taskId);
      assert.equal(pending.state, "awaiting_approval");
      assert.equal(pending.execution, undefined);
      progress("approve");
      const remote = await request(() =>
        client.approvals.decide(approvalId, {
          requestId: randomUUID(),
          expectedVersion: approval.version,
          operationDigest: approval.operation.operationDigest,
          decision: "approve",
        }),
      );
      assert.equal(remote.state, "approved");
      progress("native-execution");
      const peer = peers.find((p) => canonicalJson(p.target) === canonicalJson(selected))!;
      const expectedBytes = Buffer.concat([previous, Buffer.from(`${name}-verified\n`)]);
      const nativeObservation = peer.observeNotes(
        approval.jobId,
        expectedBytes,
        observationAbort.signal,
      );
      void nativeObservation.catch(() => {});
      const executionId = await peer.consent(approval);
      nativeWrite = await nativeObservation;
      assert.ok(nativeWrite);
      assert.equal(nativeWrite.executionId, executionId);
      await until(
        async () =>
          events.some(
            (event) =>
              event.type === "job.state.changed" &&
              event.jobId === approval.jobId &&
              event.payload &&
              typeof event.payload === "object" &&
              !Array.isArray(event.payload) &&
              "state" in event.payload &&
              ["completed", "failed", "cancelled", "requires_reconciliation"].includes(
                String(event.payload.state),
              ),
          ),
        Boolean,
      );
      job = await request(() => client.jobs.get(approval.jobId));
      assert.equal(job.state, "completed");
      if (job.state !== "completed" || job.evidence.kind !== "committed") throw new Error(failure);
      receipt = job.evidence.receipt;
      assert.equal(job.execution?.executionId, executionId);
      assert.deepEqual(job.execution?.target, selected);
      assert.equal(job.preparedResult?.state, "succeeded");
      assert.equal(job.preparedResult?.identity.executionId, executionId);
      assert.equal(job.preparedResult?.manifestHash, receipt.manifestHash);
      assert.equal(job.preparedResult?.commitId, receipt.commitId);
      assert.equal(job.operationDigest, approval.operation.operationDigest);
      assert.equal(job.execution?.operationDigest, approval.operation.operationDigest);
      assert.equal(receipt.operationId, approval.operation.operationId);
      assert.equal(receipt.workspaceId, before.binding.workspaceId);
      assert.equal(receipt.baseRevision, before.binding.revision);
      assert.equal(receipt.providerKind, "computer");
      const bytes = Buffer.concat([previous, Buffer.from(`${name}-verified\n`)]);
      progress("read-workspace");
      const binding = await request(() => client.workspaces.get(before.binding.workspaceId));
      assert.equal(binding.revision, receipt.revision);
      assert.equal(binding.manifestHash, receipt.manifestHash);
      after = {
        binding,
        files: [{ path: "notes.txt", size: bytes.length, sha256: sha256(bytes) }],
      };
      assert.deepEqual(await publicBytes(client, after), bytes);
      progress("settle-peers");
      await Promise.all(peers.map((p) => p.settled()));
    }
    progress("await-task");
    const task = await terminalTask(admission.taskId);
    sent.row.task = task;
    await journal.save();
    assert.ok(
      stale
        ? ["completed", "failed"].includes(task.status.state)
        : task.status.state === "completed",
    );
    // A projected tool result/task boundary, not a guessed eventSeq ordering.
    progress("project-tools");
    await projectedTools(2);
    progress("export-transcript");
    const exportedCase = await exported(journal, exporter, name, source ? stream : undefined),
      transcript = exportedCase.transcript;
    const saved = source && capture && originalCaseSave(journal, capture, name);
    assert.deepEqual(
      transcript.messages.map((m) => m.content),
      [inspectPrompt, dispatchPrompt],
    );
    assert.equal(transcript.messages.at(-1)?.messageId, admission.messageId);
    assert.deepEqual(
      transcript.tasks.find((value) => object(value).taskId === admission.taskId),
      task,
    );
    if (inspectAdmission)
      assert.equal(transcript.messages[0]?.messageId, inspectAdmission.messageId);
    const calls = selectionAttempt(transcript, expected);
    const admitted = await until(
      async () =>
        events.find(
          (event) =>
            event.type === "message.committed" &&
            event.payload &&
            typeof event.payload === "object" &&
            !Array.isArray(event.payload) &&
            "messageId" in event.payload &&
            event.payload.messageId === admission.messageId,
        ),
      Boolean,
    );
    assert.ok(admitted);
    if (intervention?.kind === "expiry")
      assert.ok(
        calls.context.resultTimestamp < intervention.expiresAt &&
          admitted.timestamp >= intervention.expiresAt &&
          calls.dispatch.resultTimestamp >= intervention.expiresAt,
      );
    if (cached) assert.deepEqual(calls.context, cached.calls[0]);
    if (job) {
      const exportedJob = transcript.jobs[0] as Job;
      assert.equal(exportedJob.jobId, job.jobId);
      assert.equal(exportedJob.taskId, admission.taskId);
      assert.deepEqual(calls.arguments.arguments, approvedArguments);
    } else {
      assert.ok(!events.some((event) => event.type === "approval.requested" || event.jobId));
      progress("snapshot-peers");
      assert.deepEqual(await Promise.all(peers.map((p) => p.snapshot())), snapshots);
      progress("read-workspace");
      assert.deepEqual(
        await request(() => client.workspaces.get(after.binding.workspaceId)),
        after.binding,
      );
      await publicBytes(client, after);
    }
    progress("snapshot-peers");
    const native = await Promise.all(peers.map((p) => p.snapshot()));
    const proof: SelectionCaseProof = {
      name,
      agentId,
      conversationId: cid,
      admission,
      task,
      admittedAt: admitted.timestamp,
      admittedEventSeq: admitted.eventSeq,
      ...(inspectAdmission ? { inspectAdmission } : {}),
      prompts: transcript.messages.map((m) => m.content),
      before,
      after,
      selected,
      expected,
      calls,
      ...(job ? { job } : {}),
      ...(receipt ? { receipt } : {}),
      ...(intervention ? { intervention } : {}),
      exportOperationId: exportedCase.operationId,
      native,
      events: events.filter(
        (event) =>
          event.type !== "message.committed" &&
          ["approval.requested", "job.state.changed", "task.state.changed"].includes(event.type),
      ),
      ...(nativeWrite ? { nativeWrite } : {}),
    };
    journal.roles.assertSanitized(proof, journal.tokens);
    if (source && capture && saved) {
      try {
        pending = prepareOriginalSelectionCaseReturn({
          journal,
          capture,
          configuration,
          context: dispatchContext,
          source,
          stream,
          fresh,
          events,
          role,
          exportRole,
          ...(expiry === undefined ? {} : { expiry }),
          inspected,
          dispatched: sent,
          inspectExport,
          dispatchExport: exportedCase,
          saved,
          proof,
        });
      } catch {
        // A missing original observation cannot change the legacy proof or its cleanup.
      }
    }
    return proof;
  } finally {
    observationAbort.abort();
    if (source) source.closing = true;
    stream.close();
    await stream.done.catch(() => {
      pending = undefined;
    });
    if (
      pending &&
      source &&
      !source.invalid &&
      capture &&
      fileWriter?.originalCases === capture &&
      journal.roles === capture.roles &&
      fileWriter.activeSaves === 0 &&
      !fileWriter.intentAttempted &&
      !fileWriter.intentInFlight &&
      fileWriter.savedOwnershipSha256 === pending.ownershipSha256 &&
      originalSelectionCaseOrder[capture.witnesses.length] === name
    ) {
      try {
        assert.equal(
          selectionCaseSavedOwnershipSha256(journal.ownership, name, "snapshot-peers"),
          pending.ownershipSha256,
        );
        assert.equal(selectionCaseProofSha256(pending.proof), pending.proofSha256);
        capture.witnesses.push(pending.bytes);
      } catch {
        // Unsaved ownership drift prevents retention without changing the legacy result.
      }
    }
  }
}

if (import.meta.main) {
  try {
    const args = cliArgs(),
      installationPath = resolve(string(args.installation)),
      out = resolve(string(args.out));
    if (process.argv[2] === "provider") {
      assert.ok(
        args.phase === "a" ||
          args.phase === "b" ||
          args.phase === "f" ||
          args.phase === "sole" ||
          args.phase === "verify",
      );
      await operateSelectionProvider({
        installationPath,
        out,
        directory: resolve(string(args.directory)),
        proofsPath: resolve(string(args.proofs)),
        confirmation: string(args.confirm),
        phase: args.phase,
        ...(process.env.FORTIPI_PREVIOUS_CLI_RECEIPT
          ? { previous: resolve(process.env.FORTIPI_PREVIOUS_CLI_RECEIPT) }
          : {}),
      });
    } else if (
      process.argv[2] === "application" ||
      process.argv[2] === "recovery-application" ||
      process.argv[2] === "recovery-finalize"
    )
      await operateSelection({
        installationPath,
        out,
        directory: resolve(string(args.directory)),
        proofsPath: resolve(string(args.proofs)),
        confirmation: string(args.confirm),
        ...(process.argv[2] === "recovery-application"
          ? { recoveryStage: "application-effects" as const }
          : process.argv[2] === "recovery-finalize"
            ? { recoveryStage: "finalize" as const }
            : args.stage === "application-effects" ||
                args.stage === "finalize" ||
                args.stage === "verify"
              ? { stagedStage: args.stage }
              : {}),
        ...(process.env.FORTIPI_PREVIOUS_CLI_RECEIPT
          ? { previous: resolve(process.env.FORTIPI_PREVIOUS_CLI_RECEIPT) }
          : {}),
      });
    else if (process.argv[2] === "cleanup") await cleanupLiveSelection({ installationPath, out });
    else throw new Error(failure);
  } catch {
    process.stderr.write(`${failure}.\n`);
    process.exitCode = 1;
  }
}
