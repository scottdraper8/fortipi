import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { constants } from "node:fs";
import { access, lstat, mkdir, open, readFile, rm, writeFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import {
  type FailedWorkspaceReclaimInput,
  type FailedWorkspaceReclaimReceipt,
  failedWorkspaceReclaimDigest,
} from "../packages/fortipi-contract/dist/index.js";
import { RoleContext } from "../tests/clients/roles.ts";
import {
  assertApplicationAuthorityOnly,
  assertProviderAuthorityOnly,
} from "./credential-authority.ts";
import { cloudflareRequest } from "./deploy-smoke.ts";
import {
  authorizeCurrentDeviceJob,
  currentDeviceJobContext,
  type DeviceJobObservation,
  type LoadedDeviceCandidate,
  readHistoricalSelectionOwnershipArtifacts,
} from "./device-phase-artifacts.ts";
import { loadLiveDeviceInstallation } from "./live-device-installation.ts";
import {
  assertCutoverReceipt,
  assertPreparedCutoverMigrations,
  assertReceiptMatchesCustody,
  type CutoverBeforeState,
  type CutoverReceipt,
  cutoverReleaseTag,
  readControlCutoverCustody,
} from "./live-infrastructure-identity.ts";
import type { SelectionCleanup, SelectionOwnership } from "./live-selection-evidence.ts";
import { operatorConfirmedFreePlan } from "./operator-free-plan.ts";
import {
  assertPostCutoverRecoveryControl,
  authenticateRecoveryProviderVersion,
  configureRecoveryProviderVersion,
  postCutoverRecoveryId,
  recoveryCheckpointEvidenceSha256,
  recoveryProviderBinding,
} from "./post-cutover-recovery-evidence.ts";
import { childEnvironment, execute } from "./prepare-release.ts";
import {
  freezeRecoveryIntentDigest,
  publishRecoveryIntentEnvironment,
  readAuthenticatedRecoveryIntent,
  recoveryIntentEnvironment,
} from "./recovery-intent-authority.ts";
import {
  exactPostCutoverRecoveryAuthority,
  type PostCutoverRecoveryConfirmation,
  postCutoverRecoveryConfirmation,
  postCutoverRecoveryDescriptorConfirmation,
} from "./release-operation-confirmation.ts";
import {
  releaseAgentCreateBody,
  releaseCapacityBytes,
  releaseWorkspaceCreateBody,
} from "./release-resource-identities.ts";
import { assertTarget, type TargetDescriptor } from "./target-descriptor.ts";
import type {
  ArtifactReference,
  CandidateManifest,
  DeploymentIdentity,
  Producer,
} from "./verify-release-gates.ts";
import {
  assertCandidate,
  assertDeployment,
  assertProducer,
  canonicalJson,
  cliArgs,
  digest,
  githubRequest,
  integer,
  isProtectedArtifactDirectory,
  object,
  readJson,
  readProofBundle,
  regularBytes,
  safePath,
  saveJson,
  sha256,
  string,
  trustedMain,
  verifyDeploymentGates,
  verifyHistoricalCandidateProducer,
} from "./verify-release-gates.ts";

const failure = "Post-cutover deployment recovery unavailable or inconsistent";
const repository = "scottdraper8/fortipi";
const repositoryId = 1453249080;
const exactHistorical = exactPostCutoverRecoveryAuthority;

export interface PostCutoverRecoveryDescriptor {
  schemaVersion: 1;
  failedRunId: number;
  failedRunAttempt: number;
  failedDeploymentJobId: number;
  cleanupJobId: number;
  candidate: ArtifactReference;
  cutover: ArtifactReference;
  ownership: ArtifactReference;
  custody: ArtifactReference;
  cleanup: ArtifactReference;
}

export type RecoveryCheckpointState =
  | "intent-uploaded"
  | "phase-a-observed"
  | "reclaim-intent-persisted"
  | "workspace-tombstoned"
  | "control-released"
  | "phase-b-observed"
  | "phase-f-observed"
  | "terminal";

export interface RecoveryCheckpoint {
  state: RecoveryCheckpointState;
  recordedAt: string;
  evidenceSha256: string;
  deployment?: DeploymentIdentity;
  providerVersionSha256?: string;
  providerConfigSha256?: string;
  artifact?: ArtifactReference;
}

export interface RecoveryPhaseAObservation {
  schemaVersion: 1;
  state: "phase-a-observed";
  recoveryId: string;
  workerName: string;
  workerVersionId: string;
  deploymentId: string;
  migrationTag: typeof cutoverReleaseTag;
  activeControlPlaneId: string;
  retiredControlPlaneId: string;
  retiredPreviewId: string;
  configSha256: string;
  providerConfigSha256: string;
  providerVersionSha256: string;
  preparedDirectory: string;
  target: TargetDescriptor;
  recordedAt: string;
}

export interface PostCutoverRecoveryRequestIdentities {
  selection: {
    executorIds: [string, string];
    conversationRequestIds: Record<string, string>;
    roles: { name: string; mintRequestId: string; revokeRequestId: string }[];
    executorRevocations: [string, string];
  };
  device: {
    allocationId: string;
    executorIds: { a: string; b: string };
    roles: { name: string; mintRequestId: string; revokeRequestId: string; grantId: string }[];
  };
}

export interface PostCutoverRecoveryIntent {
  schemaVersion: 2;
  kind: "post-cutover-deploy-recovery-intent";
  recoveryId: string;
  sourceCommit: string;
  candidateSha256: string;
  scope: string;
  tag: string;
  runId: number;
  runAttempt: number;
  confirmation: string;
  target: TargetDescriptor;
  targetSha256: string;
  workerName: string;
  producer: Producer;
  producerJobId: number;
  historicalAuthority: Record<string, unknown>;
  historicalAuthorityDigest: string;
  historical: PostCutoverRecoveryDescriptor & {
    sourceCommit: string;
    cutoverReceiptSha256: string;
    ownershipSha256: string;
    custodySha256: string;
    cleanupSha256: string;
  };
  preDeployCustodyExpectation: CutoverReceipt["after"];
  preDeployCustodySha256: string;
  selection: {
    executorIds: [string, string];
    phaseATarget: TargetDescriptor;
    phaseATargetSha256: string;
  };
  requests: PostCutoverRecoveryRequestIdentities;
  reclaim: {
    input: FailedWorkspaceReclaimInput;
    deployedDigest: string;
  };
  recordedAt: string;
}

export interface PostCutoverRecoveryDraft {
  schemaVersion: 2;
  kind: "post-cutover-deploy-recovery-draft";
  producer: Producer;
  producerJobId: number;
  intent: PostCutoverRecoveryIntent;
  historicalCutover: CutoverReceipt;
  preDeployCustody: CutoverBeforeState & { retiredPreviewId?: string };
  phases: { a: DeploymentIdentity; b: DeploymentIdentity; f: DeploymentIdentity };
  reclaim: FailedWorkspaceReclaimReceipt;
  capacity: { afterReclaim: number; stableAgent: number; selection: number };
  checkpoints: RecoveryCheckpoint[];
  stateArtifact?: ArtifactReference;
}

export interface PostCutoverRecoveryReceipt
  extends Omit<PostCutoverRecoveryDraft, "kind" | "capacity"> {
  kind: "post-cutover-deploy-recovery-receipt";
  capacity: {
    afterReclaim: number;
    stableAgent: number;
    selection: number;
    device: number;
  };
  device: { agentId: string; workspaceId: string };
}

function exactKeys(value: Record<string, unknown>, keys: readonly string[]) {
  assert.deepEqual(Object.keys(value).sort(), [...keys].sort());
}

function artifactReference(value: unknown): ArtifactReference {
  const row = object(value);
  exactKeys(row, [
    "artifactDigest",
    "artifactId",
    "artifactName",
    "candidateSha256",
    "runAttempt",
    "runId",
  ]);
  const reference: ArtifactReference = {
    runId: integer(row.runId),
    runAttempt: integer(row.runAttempt),
    artifactId: integer(row.artifactId),
    artifactName: string(row.artifactName, 512),
    artifactDigest: string(row.artifactDigest),
    candidateSha256: digest(row.candidateSha256),
  };
  assert.match(reference.artifactDigest, /^sha256:[a-f0-9]{64}$/);
  return reference;
}

export function assertPostCutoverRecoveryDescriptor(
  value: unknown,
): asserts value is PostCutoverRecoveryDescriptor {
  postCutoverRecoveryDescriptorConfirmation(value);
  const row = object(value);
  exactKeys(row, [
    "candidate",
    "cleanup",
    "cleanupJobId",
    "custody",
    "cutover",
    "failedDeploymentJobId",
    "failedRunAttempt",
    "failedRunId",
    "ownership",
    "schemaVersion",
  ]);
  assert.equal(row.schemaVersion, 1);
  assert.equal(integer(row.failedRunId), exactHistorical.runId);
  assert.equal(integer(row.failedRunAttempt), exactHistorical.runAttempt);
  assert.equal(integer(row.failedDeploymentJobId), exactHistorical.failedDeploymentJobId);
  assert.equal(integer(row.cleanupJobId), exactHistorical.cleanupJobId);
  for (const key of ["candidate", "cutover", "ownership", "custody", "cleanup"] as const)
    assert.deepEqual(artifactReference(row[key]), exactHistorical[key]);
}

function timestamp(value: unknown): string {
  const text = string(value, 40);
  assert.match(text, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/);
  assert.equal(
    new Date(text).toISOString(),
    text.includes(".") ? text : text.replace(/Z$/, ".000Z"),
  );
  return text;
}

function deterministicId(domain: string, value: unknown): string {
  const hash = createHash("sha256")
    .update(`${domain}\0${canonicalJson(value)}`)
    .digest("hex");
  const variant = ((Number.parseInt(hash[16] ?? "0", 16) & 0x3) | 0x8).toString(16);
  return `${hash.slice(0, 8)}-${hash.slice(8, 12)}-8${hash.slice(13, 16)}-${variant}${hash.slice(17, 20)}-${hash.slice(20, 32)}`;
}

function canonicalMember(bytes: Buffer, maximum = 1_048_576): Record<string, unknown> {
  assert.ok(bytes.length > 0 && bytes.length <= maximum);
  const value = object(JSON.parse(bytes.toString("utf8")));
  assert.ok(bytes.equals(Buffer.from(`${canonicalJson(value)}\n`)));
  return value;
}

export async function listRecoveryRunArtifacts(
  request: ReturnType<typeof githubRequest>,
  runId: number,
): Promise<Record<string, unknown>[]> {
  assert.ok(Number.isSafeInteger(runId) && runId > 0);
  const artifacts: Record<string, unknown>[] = [];
  let total = Number.POSITIVE_INFINITY;
  for (let page = 1; artifacts.length < total; page++) {
    assert.ok(page <= 20, "Recovery artifact pagination bound");
    const listing = object(
      await request(
        `/repos/${repository}/actions/runs/${runId}/artifacts?per_page=100&page=${page}`,
      ),
    );
    assert.ok(
      Number.isSafeInteger(listing.total_count) &&
        Number(listing.total_count) >= 0 &&
        Number(listing.total_count) <= 2000,
    );
    total = Number(listing.total_count);
    assert.ok(Array.isArray(listing.artifacts) && listing.artifacts.length <= 100);
    artifacts.push(...listing.artifacts.map(object));
    assert.ok(artifacts.length <= total, "Recovery artifact listing exceeded total");
    if (artifacts.length < total) assert.ok(listing.artifacts.length > 0);
  }
  assert.equal(artifacts.length, total, "Incomplete recovery artifact listing");
  return artifacts;
}

async function runAttemptJobs(
  request: ReturnType<typeof githubRequest>,
  runId: number,
  runAttempt: number,
) {
  const jobs: Record<string, unknown>[] = [];
  let total = Number.POSITIVE_INFINITY;
  for (let page = 1; jobs.length < total; page++) {
    assert.ok(page <= 20, "Recovery job pagination bound");
    const result = object(
      await request(
        `/repos/${repository}/actions/runs/${runId}/attempts/${runAttempt}/jobs?per_page=100&page=${page}`,
      ),
    );
    const observedTotal = integer(result.total_count);
    assert.ok(observedTotal <= 2000 && Array.isArray(result.jobs) && result.jobs.length <= 100);
    if (Number.isFinite(total)) assert.equal(observedTotal, total, "Recovery job total changed");
    total = observedTotal;
    jobs.push(...result.jobs.map(object));
    assert.ok(jobs.length <= total, "Recovery job listing exceeded total");
    if (jobs.length < total) assert.ok(result.jobs.length > 0);
  }
  assert.equal(jobs.length, total, "Incomplete recovery job listing");
  assert.equal(new Set(jobs.map((job) => integer(job.id))).size, jobs.length);
  return jobs;
}

async function jobsForRun(request: ReturnType<typeof githubRequest>) {
  return runAttemptJobs(request, exactHistorical.runId, exactHistorical.runAttempt);
}

type TerminalProducerConclusion = "success" | "failure" | "cancelled";

async function terminalProducerConclusion(
  request: ReturnType<typeof githubRequest>,
  input: {
    runId: number;
    runAttempt: number;
    sourceCommit: string;
    artifact: Record<string, unknown>;
  },
): Promise<TerminalProducerConclusion> {
  const lineage = object(input.artifact.workflow_run);
  assert.equal(lineage.id, input.runId);
  assert.equal(lineage.repository_id, repositoryId);
  assert.equal(lineage.head_repository_id, repositoryId);
  assert.equal(lineage.head_sha, input.sourceCommit);
  assert.equal(lineage.head_branch, "main");
  assert.equal(input.artifact.expired, false);
  const createdAt = Date.parse(timestamp(input.artifact.created_at));
  const matching = (await runAttemptJobs(request, input.runId, input.runAttempt)).filter(
    (job) => job.name === "initial-installed-deployment",
  );
  assert.equal(matching.length, 1, "Missing or duplicate terminal recovery producer job");
  const job = matching[0];
  assert.ok(job);
  assert.ok(integer(job.id) > 0);
  assert.equal(job.run_id, input.runId);
  assert.equal(job.head_sha, input.sourceCommit);
  assert.equal(job.status, "completed");
  assert.ok(
    job.conclusion === "success" || job.conclusion === "failure" || job.conclusion === "cancelled",
  );
  assert.ok(Array.isArray(job.labels) && job.labels.includes("ubuntu-24.04"));
  assert.equal(job.labels.includes("self-hosted"), false);
  const startedAt = Date.parse(timestamp(job.started_at));
  const completedAt = Date.parse(timestamp(job.completed_at));
  assert.ok(startedAt <= createdAt && createdAt <= completedAt);
  return job.conclusion;
}

function exactHistoricalJob(
  jobs: Record<string, unknown>[],
  id: number,
  name: string,
): Record<string, unknown> {
  const matching = jobs.filter((job) => job.id === id && job.name === name);
  assert.equal(matching.length, 1);
  const job = matching[0];
  assert.ok(job);
  assert.equal(job.run_id, exactHistorical.runId);
  assert.equal(job.head_sha, exactHistorical.sourceCommit);
  assert.equal(job.status, "completed");
  assert.equal(job.conclusion, "failure");
  assert.ok(Array.isArray(job.labels) && job.labels.includes("ubuntu-24.04"));
  assert.equal(job.labels.includes("self-hosted"), false);
  timestamp(job.started_at);
  timestamp(job.completed_at);
  return job;
}

async function authenticateArtifactWindow(
  request: ReturnType<typeof githubRequest>,
  reference: ArtifactReference,
  job: Record<string, unknown>,
) {
  const artifact = object(
    await request(`/repos/${repository}/actions/artifacts/${reference.artifactId}`),
  );
  assert.equal(artifact.id, reference.artifactId);
  assert.equal(artifact.name, reference.artifactName);
  assert.equal(artifact.digest, reference.artifactDigest);
  assert.equal(artifact.expired, false);
  const lineage = object(artifact.workflow_run);
  assert.equal(lineage.id, reference.runId);
  assert.equal(lineage.repository_id, repositoryId);
  assert.equal(lineage.head_repository_id, repositoryId);
  assert.equal(lineage.head_sha, exactHistorical.sourceCommit);
  assert.equal(lineage.head_branch, "main");
  const created = Date.parse(timestamp(artifact.created_at));
  assert.ok(
    created >= Date.parse(timestamp(job.started_at)) &&
      created <= Date.parse(timestamp(job.completed_at)),
  );
}

export function assertPostCutoverFailedSelectionShape(ownership: SelectionOwnership) {
  const failureShape = ownership.body.setupFailure;
  assert.deepEqual(failureShape, {
    stage: "create-workspace",
    case: null,
    step: "enter-stage",
    category: "coordinator",
    operationId: "createWorkspace",
    status: 401,
    code: "unauthenticated",
    retryable: false,
    retryAfterMs: null,
    journalStep: null,
    journalCode: null,
  });
  assert.equal(ownership.body.setupStage, "create-workspace");
  assert.equal(ownership.body.setupCase, null);
  assert.equal(ownership.body.setupStep, "enter-stage");
  assert.ok(ownership.body.reviewedModel);
  assert.equal(
    ownership.body.roles.every((role) => role.issuance === "not-attempted"),
    true,
  );
  assert.deepEqual(ownership.body.stages, []);
  assert.deepEqual(ownership.body.jobs, []);
  assert.deepEqual(ownership.body.admissions, []);
  assert.deepEqual(ownership.body.exports, []);
  assert.equal(ownership.body.mode, "perform");
  assert.equal(ownership.body.nativeClosure, "closed");
}

function assertBlockedNoEffects(cleanup: SelectionCleanup, ownership: SelectionOwnership) {
  assert.equal(cleanup.schemaVersion, 1);
  assert.equal(cleanup.state, "blocked");
  assert.equal(cleanup.roles.length, ownership.body.roles.length);
  assert.ok(cleanup.roles.every((role) => role.state === "not-issued"));
  assert.deepEqual(cleanup.stages, []);
  assert.deepEqual(cleanup.jobs, []);
  assert.deepEqual(cleanup.admissions, []);
  assert.ok(cleanup.executors.every((executor) => executor.state === "not-issued"));
  if (cleanup.finalDeployment !== undefined)
    assert.deepEqual(cleanup.finalDeployment, ownership.body.issuanceDeployment);
}

type RecoveryArchiveScope = Pick<
  PostCutoverRecoveryIntent,
  | "sourceCommit"
  | "scope"
  | "runId"
  | "runAttempt"
  | "candidateSha256"
  | "producer"
  | "producerJobId"
>;

async function rejectDedicatedTerminalRecovery(
  request: ReturnType<typeof githubRequest>,
  input: RecoveryArchiveScope,
  artifacts: readonly Record<string, unknown>[],
) {
  const terminalPrefix = `post-cutover-recovery-terminal-${input.sourceCommit}-${input.scope}-${input.runId}-`;
  for (const artifact of artifacts) {
    const name = string(artifact.name);
    if (!name.startsWith(terminalPrefix)) continue;
    const attempt = Number(name.slice(terminalPrefix.length));
    if (!Number.isSafeInteger(attempt) || attempt <= 0 || attempt >= input.runAttempt) continue;
    const reference: ArtifactReference = {
      runId: input.runId,
      runAttempt: attempt,
      artifactId: integer(artifact.id),
      artifactName: name,
      artifactDigest: string(artifact.digest),
      candidateSha256: input.candidateSha256,
    };
    const bytes = await request.verifyArtifact(
      reference,
      "post-cutover-recovery/post-cutover-recovery-receipt.json",
    );
    assert.ok(bytes);
    const receipt = canonicalMember(bytes) as unknown as PostCutoverRecoveryReceipt;
    assertPostCutoverRecoveryReceipt(receipt, {
      sourceCommit: input.sourceCommit,
      candidateSha256: input.candidateSha256,
      scope: input.scope,
      workerName: receipt.intent.workerName,
    });
    if (
      (await terminalProducerConclusion(request, {
        runId: input.runId,
        runAttempt: attempt,
        sourceCommit: input.sourceCommit,
        artifact,
      })) === "success"
    )
      throw new Error("Completed post-cutover recovery cannot be rerun; use verify");
  }
}

export async function rejectPriorTerminalRecovery(
  request: ReturnType<typeof githubRequest>,
  current: RecoveryArchiveScope,
) {
  const artifacts = await listRecoveryRunArtifacts(request, current.runId);
  await rejectDedicatedTerminalRecovery(request, current, artifacts);
  const intake = await readCumulativeRecoveryStates(request, current, artifacts);
  await intake.close();
}

function stableRecoveryIntent(value: Record<string, unknown> | PostCutoverRecoveryIntent) {
  const {
    runAttempt: _attempt,
    recordedAt: _recorded,
    producer: _producer,
    producerJobId: _job,
    ...stable
  } = value;
  return stable;
}

export async function priorRecoveryIntent(
  request: ReturnType<typeof githubRequest>,
  proposed: PostCutoverRecoveryIntent,
): Promise<PostCutoverRecoveryIntent | undefined> {
  const artifacts = await listRecoveryRunArtifacts(request, proposed.runId);
  const intake = await readCumulativeRecoveryStates(request, proposed, artifacts);
  try {
    return await comparePriorRecoveryIntent(request, proposed, artifacts, intake);
  } finally {
    await intake.close();
  }
}

async function comparePriorRecoveryIntent(
  request: ReturnType<typeof githubRequest>,
  proposed: PostCutoverRecoveryIntent,
  artifacts: readonly Record<string, unknown>[],
  intake: CumulativeRecoveryIntake,
): Promise<PostCutoverRecoveryIntent | undefined> {
  intake.join(proposed);
  const prefix = `post-cutover-recovery-intent-${proposed.sourceCommit}-${proposed.scope}-${proposed.runId}-`;
  const prior = artifacts
    .filter((row) => string(row.name).startsWith(prefix))
    .map((row) => ({
      row,
      attempt: Number(string(row.name).slice(prefix.length)),
    }))
    .filter(
      (entry) =>
        Number.isSafeInteger(entry.attempt) &&
        entry.attempt > 0 &&
        entry.attempt < proposed.runAttempt,
    )
    .sort((a, b) => b.attempt - a.attempt)[0];
  if (!prior) return undefined;
  const reference: ArtifactReference = {
    runId: proposed.runId,
    runAttempt: prior.attempt,
    artifactId: integer(prior.row.id),
    artifactName: string(prior.row.name),
    artifactDigest: string(prior.row.digest),
    candidateSha256: proposed.candidateSha256,
  };
  const bytes = await request.verifyArtifact(reference, "recovery-intent.json");
  assert.ok(bytes);
  const retained = canonicalMember(bytes) as unknown as PostCutoverRecoveryIntent;
  assert.equal(retained.kind, "post-cutover-deploy-recovery-intent");
  assert.deepEqual(stableRecoveryIntent(retained), stableRecoveryIntent(proposed));
  assert.ok(retained.runAttempt < proposed.runAttempt);
  return proposed;
}

export async function readHistoricalCutoverArtifacts(
  request: ReturnType<typeof githubRequest>,
  reference: ArtifactReference,
) {
  const members = await request.verifyArtifactMembers(reference, {
    "selection/cutover-intent.json": 1_048_576,
    "selection/cutover-receipt.json": 1_048_576,
  });
  const intentBytes = members.members["selection/cutover-intent.json"];
  const receiptBytes = members.members["selection/cutover-receipt.json"];
  assert.ok(intentBytes && receiptBytes);
  const intent = canonicalMember(intentBytes);
  const receipt = canonicalMember(receiptBytes);
  assert.equal(string(receipt.intentSha256), sha256(canonicalJson(intent)));
  return { intentBytes, receiptBytes, intent, receipt };
}

async function publicProtocol(origin: string, transport: typeof fetch = fetch) {
  const response = await transport(`${origin}/v1/protocol`, {
    method: "GET",
    redirect: "error",
    headers: { accept: "application/json" },
    signal: AbortSignal.timeout(15000),
  });
  assert.equal(response.status, 200);
  const bytes = Buffer.from(await response.arrayBuffer());
  assert.ok(bytes.length > 0 && bytes.length <= 1_048_576);
  const protocol = object(JSON.parse(bytes.toString("utf8")));
  assert.equal(protocol.protocolVersion, "1.0");
  assert.match(string(protocol.deploymentId), /^[a-f0-9]{64}$/);
  return string(protocol.deploymentId);
}

export async function authenticatePostCutoverRecovery(input: {
  loaded: LoadedDeviceCandidate;
  descriptor: PostCutoverRecoveryDescriptor;
  target: TargetDescriptor;
  confirmation: string;
  request?: ReturnType<typeof githubRequest>;
  transport?: typeof fetch;
  out?: string;
}) {
  assertPostCutoverRecoveryDescriptor(input.descriptor);
  assertTarget(input.target);
  assert.equal(input.target.backend, "free", "Post-cutover recovery is Cloudflare Free only");
  const context = currentDeviceJobContext();
  assert.equal(context.job, "initial");
  assert.equal(context.operation, "recover");
  assert.equal(context.sourceCommit, input.loaded.candidate.sourceCommit);
  const request = input.request ?? githubRequest(process.env.GITHUB_TOKEN);
  const currentJob = await authorizeCurrentDeviceJob({ loaded: input.loaded, context }, request);
  await trustedMain(input.loaded.candidate, request);
  return preparePostCutoverRecovery({
    request,
    current: {
      sourceCommit: input.loaded.candidate.sourceCommit,
      scope: input.loaded.candidate.scope,
      runId: context.runId,
      runAttempt: context.runAttempt,
      candidateSha256: input.loaded.hash,
      producer: currentJob.producer,
      producerJobId: currentJob.job.id,
    },
    authenticateHistory: () => authenticateRecoveryHistory(input, request, currentJob),
    ...(input.out === undefined ? {} : { out: input.out }),
  });
}

async function authenticateRecoveryHistory(
  input: {
    loaded: LoadedDeviceCandidate;
    descriptor: PostCutoverRecoveryDescriptor;
    target: TargetDescriptor;
    confirmation: string;
    transport?: typeof fetch;
  },
  request: ReturnType<typeof githubRequest>,
  currentJob: DeviceJobObservation,
) {
  const recoveryBinding: PostCutoverRecoveryConfirmation = {
    runId: exactHistorical.runId,
    runAttempt: exactHistorical.runAttempt,
    failedCandidateSha256: exactHistorical.candidateSha256,
  };
  assert.equal(
    input.confirmation,
    postCutoverRecoveryConfirmation(
      input.loaded.candidate.tag,
      input.loaded.candidate.sourceCommit,
      input.loaded.candidate.scope,
      recoveryBinding,
    ),
  );
  const candidateBytes = await request.verifyArtifact(input.descriptor.candidate, "candidate.json");
  assert.ok(candidateBytes && candidateBytes.length <= 8_000_000);
  const historicalCandidate = JSON.parse(candidateBytes.toString("utf8")) as CandidateManifest;
  assertCandidate(historicalCandidate);
  assert.equal(candidateBytes.toString("utf8"), `${canonicalJson(historicalCandidate)}\n`);
  assert.equal(sha256(candidateBytes), exactHistorical.candidateSha256);
  assert.equal(historicalCandidate.sourceCommit, exactHistorical.sourceCommit);
  await verifyHistoricalCandidateProducer(historicalCandidate, input.descriptor.candidate, request);
  const historicalLoaded = {
    candidate: historicalCandidate,
    hash: exactHistorical.candidateSha256,
  };
  const ownershipArtifacts = await readHistoricalSelectionOwnershipArtifacts(
    {
      loaded: historicalLoaded,
      currentSourceCommit: input.loaded.candidate.sourceCommit,
      ownership: input.descriptor.ownership,
      custody: input.descriptor.custody,
    },
    request,
  );
  assert.equal(ownershipArtifacts.conclusion, "failure");
  const ownership = ownershipArtifacts.ownership.value as unknown as SelectionOwnership;
  const selection: typeof import("./live-selection-evidence.ts") = await import(
    "./live-selection-evidence.ts"
  );
  selection.assertSelectionOwnership(ownership);
  assertPostCutoverFailedSelectionShape(ownership);
  const jobs = await jobsForRun(request);
  const failedJob = exactHistoricalJob(
    jobs,
    exactHistorical.failedDeploymentJobId,
    "initial-installed-deployment",
  );
  assert.equal(ownership.jobId, exactHistorical.failedDeploymentJobId);
  const cleanupJob = exactHistoricalJob(jobs, exactHistorical.cleanupJobId, "live-device-cleanup");
  await authenticateArtifactWindow(request, input.descriptor.cutover, failedJob);
  await authenticateArtifactWindow(request, input.descriptor.cleanup, cleanupJob);
  const cutover = await readHistoricalCutoverArtifacts(request, input.descriptor.cutover);
  assertCutoverReceipt(cutover.receipt, {
    sourceCommit: exactHistorical.sourceCommit,
    candidateSha256: exactHistorical.candidateSha256,
    runId: exactHistorical.runId,
    runAttempt: exactHistorical.runAttempt,
  });
  const historicalCutover = cutover.receipt;
  const cleanupMembers = await request.verifyArtifactMembers(input.descriptor.cleanup, {
    "selection-cleanup.json": 1_048_576,
  });
  const cleanupBytes = cleanupMembers.members["selection-cleanup.json"];
  assert.ok(cleanupBytes);
  const cleanupDocument = canonicalMember(cleanupBytes);
  exactKeys(cleanupDocument, [
    "body",
    "candidateSha256",
    "checkedAt",
    "custody",
    "jobId",
    "ownership",
    "producer",
    "schemaVersion",
    "scope",
    "sourceCommit",
  ]);
  assert.equal(cleanupDocument.sourceCommit, exactHistorical.sourceCommit);
  assert.equal(cleanupDocument.candidateSha256, exactHistorical.candidateSha256);
  assert.equal(cleanupDocument.jobId, exactHistorical.cleanupJobId);
  assert.deepEqual(cleanupDocument.ownership, input.descriptor.ownership);
  assert.deepEqual(cleanupDocument.custody, input.descriptor.custody);
  const cleanup = cleanupDocument.body as SelectionCleanup;
  assertBlockedNoEffects(cleanup, ownership);
  const declared = object(object(input.target.operator).deployment);
  assert.equal(historicalCutover.workerName, declared.name);
  assert.equal(historicalCutover.backend, "free");
  const controlPlaneDeploymentId = await publicProtocol(
    string(declared.origin),
    input.transport ?? fetch,
  );
  const oldModel = ownership.body.reviewedModel;
  assert.ok(oldModel);
  const oldAgentRequest = releaseAgentCreateBody(oldModel);
  const oldWorkspaceRequest = releaseWorkspaceCreateBody(
    exactHistorical.candidateSha256,
    "workspace",
  );
  assert.equal(ownership.body.workspaceRequestId, oldWorkspaceRequest.requestId);
  const historicalAuthority = {
    descriptor: { ...input.descriptor, sourceCommit: exactHistorical.sourceCommit },
    failure: ownership.body.setupFailure,
    cleanup,
    oldAgentRequest,
    oldWorkspaceRequest,
    currentV5: historicalCutover.after,
    cutoverReceiptSha256: sha256(canonicalJson(historicalCutover)),
    ownershipSha256: ownershipArtifacts.ownership.sha256,
    custodySha256: ownershipArtifacts.custody.sha256,
    cleanupSha256: sha256(cleanupBytes),
    failedCandidateSha256: exactHistorical.candidateSha256,
    stableAgentRequestId: releaseAgentCreateBody(oldModel).requestId,
    newSourceCommit: input.loaded.candidate.sourceCommit,
    newCandidateSha256: input.loaded.hash,
  };
  const historicalAuthorityDigest = sha256(canonicalJson(historicalAuthority));
  const targetSha256 = sha256(canonicalJson(input.target));
  const recoveryId = postCutoverRecoveryId({
    historicalAuthorityDigest,
    sourceCommit: input.loaded.candidate.sourceCommit,
    candidateSha256: input.loaded.hash,
    scope: input.loaded.candidate.scope,
    targetSha256,
  });
  const reclaimInput: FailedWorkspaceReclaimInput = {
    reclaimRequestId: deterministicId("fortipi.failed-workspace-reclaim.v1", recoveryId),
    historicalAuthorityDigest,
    failedRunId: exactHistorical.runId,
    failedRunAttempt: exactHistorical.runAttempt,
    failedCandidateSha256: exactHistorical.candidateSha256,
    recoveryCandidateSha256: input.loaded.hash,
    recoverySourceSha: sha256(input.loaded.candidate.sourceCommit),
    controlPlaneDeploymentId,
    createRequest: oldWorkspaceRequest,
  };
  const deployedDigest = await failedWorkspaceReclaimDigest(reclaimInput);
  const requestId = (label: string) =>
    deterministicId("fortipi.post-cutover-recovery.request.v1", { recoveryId, label });
  const executorIds: [string, string] = [
    `recovery-a-${recoveryId.replaceAll("-", "").slice(0, 24)}`,
    `recovery-b-${recoveryId.replaceAll("-", "").slice(0, 24)}`,
  ];
  const selectionCases = [
    "preferred-a",
    "preferred-b",
    "override-a",
    "stale-revision",
    "stale-executor",
    "expired-grant",
  ];
  const selectionRoleNames = [
    "writer",
    "peer-a",
    "peer-b",
    ...selectionCases.flatMap((name) => [`${name}-client`, `${name}-export`]),
  ];
  const deviceRoleNames = [
    "bootstrap-client",
    "workspace-writer",
    "workspace-reader",
    "client",
    "a",
    "b",
  ];
  const requests: PostCutoverRecoveryRequestIdentities = {
    selection: {
      executorIds,
      conversationRequestIds: Object.fromEntries(
        selectionCases.map((name) => [name, requestId(`selection:conversation:${name}`)]),
      ),
      roles: selectionRoleNames.map((name) => ({
        name,
        mintRequestId: requestId(`selection:role:${name}:mint`),
        revokeRequestId: requestId(`selection:role:${name}:revoke`),
      })),
      executorRevocations: [
        requestId("selection:executor:a:revoke"),
        requestId("selection:executor:b:revoke"),
      ],
    },
    device: {
      allocationId: requestId("device:allocation"),
      executorIds: {
        a: `device-a-${recoveryId.replaceAll("-", "").slice(0, 24)}`,
        b: `device-b-${recoveryId.replaceAll("-", "").slice(0, 24)}`,
      },
      roles: deviceRoleNames.map((name) => ({
        name,
        mintRequestId: requestId(`device:role:${name}:mint`),
        revokeRequestId: requestId(`device:role:${name}:revoke`),
        grantId: requestId(`device:role:${name}:grant`),
      })),
    },
  };
  const phaseATarget = selection.selectionTarget(input.target, executorIds);
  const intent: PostCutoverRecoveryIntent = {
    schemaVersion: 2,
    kind: "post-cutover-deploy-recovery-intent",
    recoveryId,
    sourceCommit: input.loaded.candidate.sourceCommit,
    candidateSha256: input.loaded.hash,
    scope: input.loaded.candidate.scope,
    tag: input.loaded.candidate.tag,
    runId: currentJob.producer.runId,
    runAttempt: currentJob.producer.runAttempt,
    confirmation: input.confirmation,
    target: input.target,
    targetSha256,
    workerName: string(declared.name),
    producer: currentJob.producer,
    producerJobId: currentJob.job.id,
    historicalAuthority,
    historicalAuthorityDigest,
    historical: {
      ...input.descriptor,
      sourceCommit: exactHistorical.sourceCommit,
      cutoverReceiptSha256: sha256(canonicalJson(historicalCutover)),
      ownershipSha256: ownershipArtifacts.ownership.sha256,
      custodySha256: ownershipArtifacts.custody.sha256,
      cleanupSha256: sha256(cleanupBytes),
    },
    preDeployCustodyExpectation: historicalCutover.after,
    preDeployCustodySha256: sha256(canonicalJson(historicalCutover.after)),
    selection: {
      executorIds,
      phaseATarget,
      phaseATargetSha256: sha256(canonicalJson(phaseATarget)),
    },
    requests,
    reclaim: { input: reclaimInput, deployedDigest },
    recordedAt: new Date().toISOString(),
  };
  assert.equal(canonicalJson(intent).includes("Bearer "), false);
  return { intent, historicalCutover, ownership, cleanup, currentJob };
}

/** One setup operation, after current job authorization and before historical reads. */
export async function preparePostCutoverRecovery<
  T extends { intent: PostCutoverRecoveryIntent; historicalCutover: CutoverReceipt },
>(input: {
  request: ReturnType<typeof githubRequest>;
  current: RecoveryArchiveScope;
  authenticateHistory: () => Promise<T>;
  out?: string;
}) {
  const { request, current, out } = input;
  const artifacts = await listRecoveryRunArtifacts(request, current.runId);
  await rejectDedicatedTerminalRecovery(request, current, artifacts);
  const intake = await readCumulativeRecoveryStates(request, current, artifacts);
  try {
    const authenticated = await input.authenticateHistory();
    const intent =
      (await comparePriorRecoveryIntent(request, authenticated.intent, artifacts, intake)) ??
      authenticated.intent;
    if (out !== undefined) {
      await saveJson(resolve(out, "recovery-intent.json"), intent);
      await saveJson(
        resolve(out, "historical-cutover-receipt.json"),
        authenticated.historicalCutover,
      );
      await restoreRecoveryCheckpoints(request, intent, out, artifacts, async () => intake);
    }
    return { ...authenticated, intent };
  } finally {
    await intake.close();
  }
}

const recoveryArtifactKinds = [
  "intent",
  "phase-a",
  "reclaim",
  "phase-b",
  "phase-f",
  "state",
  "terminal",
] as const;
type RecoveryArtifactKind = (typeof recoveryArtifactKinds)[number];

const recoveryStateStatus = "post-cutover-recovery/recovery-status.json";
const recoveryStateIntent = "post-cutover-recovery/recovery-intent.json";
const restoredStateCheckpoints = [
  "phase-b-checkpoint.json",
  "phase-f-checkpoint.json",
  "selection-partial.json",
  "post-cutover-recovery-draft.json",
  "selection-complete.json",
  "post-cutover-recovery-receipt.json",
] as const;
const stateCheckpointNames = new Set([
  ...restoredStateCheckpoints,
  "phase-a-checkpoint.json",
  "reclaim-checkpoint.json",
  "artifact-terminal.json",
]);
const recoveryStateOptionalOutputs = {
  "deployment.json": 65_536,
  "selection/selection.json": 1_048_576,
  "selection/ownership/selection-ownership.json": 1_048_576,
  "selection/custody/selection-custody.json": 1_048_576,
  "devices/ownership/ownership.json": 1_048_576,
  "devices/custody/custody.json": 65_536,
  "devices/initial/deployment.json": 65_536,
  "devices/initial/deployment.cli.json": 65_536,
  "devices/initial/seed.json": 2_000_000,
  "devices/initial/ownership.json": 1_048_576,
  "devices/initial/selection.json": 1_048_576,
} as const;
const recoveryStateOptionalMembers = Object.keys(
  recoveryStateOptionalOutputs,
) as (keyof typeof recoveryStateOptionalOutputs)[];
const recoveryStateDocuments = new Set([
  "recovery-status.json",
  "recovery-intent.json",
  ...stateCheckpointNames,
  "historical-cutover-receipt.json",
  "pre-deploy-custody.json",
  "phase-a-target.json",
  "prior-post-cutover-recovery-receipt.json",
  "resume-selection-ownership.json",
  "resume-selection-custody.json",
  ...recoveryArtifactKinds.map((kind) => `artifact-${kind}.json`),
]);
const recoveryPreparedDocuments = new Set([
  "wrangler.json",
  "prepare-receipt.json",
  "assets/asset-manifest.json",
  "assets/templates/wrangler.base.json",
  "assets/templates/wrangler.container.json",
  "assets/contracts/openapi.json",
  "assets/linux/image-metadata.json",
  "assets/linux/container/Dockerfile",
]);
const mib = 1024 * 1024;
// The directory upload includes up to three complete prepared asset copies, including
// computerd (~120 MiB expanded per copy). Only the recovery documents are read.
const recoveryStateZipBytes = 192 * mib;
const recoveryStateZipPolicy = {
  maximumEntries: 1500,
  maximumListedBytes: 512 * mib,
  maximumReadBytes: 8 * mib,
  memberLimit(name: string): number | undefined {
    safePath(name);
    if (Object.hasOwn(recoveryStateOptionalOutputs, name))
      return recoveryStateOptionalOutputs[name as keyof typeof recoveryStateOptionalOutputs];
    // Initial metadata belongs to the prior producer and is regenerated for the current job.
    if (name === "devices/cutover-receipt.json" || name === "devices/initial/device-initial.json")
      return mib;
    if (!name.startsWith("post-cutover-recovery/")) return undefined;
    const document = name.slice("post-cutover-recovery/".length);
    if (
      recoveryStateDocuments.has(document) ||
      /^recovery-phase-[abf]-operator\.json$/.test(document)
    )
      return mib;
    if (/^recovery-phase-[abf]-wrangler\.jsonl$/.test(document)) return mib;
    const prepared = /^recovery-phase-[abf]-prepared\/(.+)$/.exec(document)?.[1];
    if (!prepared) return undefined;
    if (prepared === "assets/linux/container/computerd") return 128 * mib;
    if (prepared === "assets/worker/index.js") return 32 * mib;
    if (
      recoveryPreparedDocuments.has(prepared) ||
      /^assets\/contracts\/schemas\/[a-z-]+\.schema\.json$/.test(prepared) ||
      /^assets\/linux\/container\/(?:packages\/[^/]+\.deb|notices\/.+)$/.test(prepared) ||
      prepared.startsWith("assets/licenses/")
    )
      return mib;
    return undefined;
  },
};

function recoveryStateOptionalDestination(
  out: string,
  member: keyof typeof recoveryStateOptionalOutputs,
): string {
  if (member === "selection/ownership/selection-ownership.json")
    return resolve(out, "resume-selection-ownership.json");
  if (member === "selection/custody/selection-custody.json")
    return resolve(out, "resume-selection-custody.json");
  return resolve(dirname(out), member);
}

function restTimeUpper(value: unknown) {
  const text = timestamp(value);
  return Date.parse(text) + (text.includes(".") ? 0 : 999);
}

async function cumulativeProducerWindow(
  request: ReturnType<typeof githubRequest>,
  current: RecoveryArchiveScope,
  reference: ArtifactReference,
  artifact: Record<string, unknown>,
  now: number,
) {
  const lineage = object(artifact.workflow_run);
  assert.equal(lineage.id, current.runId, "Recovery state run differs");
  assert.equal(lineage.repository_id, repositoryId);
  assert.equal(lineage.head_repository_id, repositoryId);
  assert.equal(lineage.head_sha, current.sourceCommit, "Recovery state source differs");
  assert.equal(lineage.head_branch, "main");
  assert.equal(artifact.expired, false);
  const matching = (await runAttemptJobs(request, reference.runId, reference.runAttempt)).filter(
    (job) => job.name === "initial-installed-deployment",
  );
  assert.equal(matching.length, 1, "Missing or duplicate recovery state producer job");
  const job = object(matching[0]);
  const jobId = integer(job.id);
  assert.notEqual(jobId, current.producerJobId, "Recovery state producer is the current job");
  assert.equal(job.run_id, current.runId);
  assert.equal(job.run_attempt, reference.runAttempt, "Recovery state job attempt differs");
  assert.equal(job.head_sha, current.sourceCommit, "Recovery state job source differs");
  assert.equal(job.status, "completed");
  assert.ok(
    job.conclusion === "success" || job.conclusion === "failure" || job.conclusion === "cancelled",
  );
  assert.ok(Array.isArray(job.labels) && job.labels.includes("ubuntu-24.04"));
  assert.ok(!job.labels.includes("self-hosted"));
  const started = Date.parse(timestamp(job.started_at));
  const created = Date.parse(timestamp(artifact.created_at));
  const jobUpper = restTimeUpper(job.completed_at);
  assert.ok(
    started <= created && created <= Math.min(jobUpper, now),
    "Recovery state artifact outside prior producer window",
  );
  const archivedUpper = Math.min(jobUpper, restTimeUpper(artifact.created_at), now);
  return { jobId, conclusion: job.conclusion, started, created, archivedUpper };
}

const stateFrontiers = [
  ["phase-a-checkpoint.json", "phase-a-provider-observed"],
  ["reclaim-checkpoint.json", "reclaim-complete"],
  ["phase-b-checkpoint.json", "phase-b-provider-observed"],
  ["selection-partial.json", "application-selection-complete"],
  ["phase-f-checkpoint.json", "phase-f-provider-observed"],
  ["selection-complete.json", "selection-complete"],
] as const;
const stateStages = [
  "intent-authenticated",
  ...stateFrontiers.map(([, stage]) => stage),
  "terminal",
];
function stageRank(stage: string) {
  const rank = stateStages.indexOf(stage);
  assert.ok(rank >= 0, `Unknown recovery stage: ${stage}`);
  return rank;
}

type RankedRecoveryState = { rank: number; attempt: number; priority: number };
function outranks(candidate: RankedRecoveryState, selected: RankedRecoveryState | undefined) {
  return (
    !selected ||
    candidate.rank > selected.rank ||
    (candidate.rank === selected.rank && candidate.attempt > selected.attempt) ||
    (candidate.rank === selected.rank &&
      candidate.attempt === selected.attempt &&
      candidate.priority > selected.priority)
  );
}

function assertRecoveryStatusDigest(status: Record<string, unknown>) {
  assert.equal(
    status.statusSha256,
    sha256(
      canonicalJson({
        recoveryId: status.recoveryId,
        terminal: status.terminal,
        checkpoints: status.checkpoints,
        stage: status.stage,
      }),
    ),
  );
}

type RecoveryArchive = Awaited<
  ReturnType<NonNullable<ReturnType<typeof githubRequest>["openArtifactSelection"]>>
>;
type CumulativeState = RankedRecoveryState & {
  archive: RecoveryArchive;
  checkpoints: ReadonlySet<string>;
  statusBytes: Buffer;
};

async function inspectCumulativeRecoveryState(
  archive: RecoveryArchive,
  current: RecoveryArchiveScope,
  attempt: number,
  window: Awaited<ReturnType<typeof cumulativeProducerWindow>>,
) {
  const archived = canonicalMember(await archive.read(recoveryStateIntent));
  assert.equal(archived.schemaVersion, 2);
  assert.equal(archived.kind, "post-cutover-deploy-recovery-intent");
  const recoveryId = string(archived.recoveryId);
  assert.equal(
    archived.sourceCommit,
    current.sourceCommit,
    "Archived recovery intent source differs",
  );
  assert.equal(archived.scope, current.scope, "Archived recovery intent scope differs");
  assert.equal(archived.candidateSha256, current.candidateSha256);
  assert.equal(archived.runId, current.runId);
  assert.equal(archived.runAttempt, attempt, "Archived recovery intent attempt differs");
  assert.equal(archived.producerJobId, window.jobId, "Archived recovery intent job differs");
  assertProducer(archived.producer);
  assert.deepEqual(archived.producer, { ...current.producer, runAttempt: attempt });
  const recorded = Date.parse(timestamp(archived.recordedAt));
  assert.ok(
    window.started <= recorded && recorded <= window.archivedUpper,
    "Archived recovery intent outside prior producer window",
  );

  const statusBytes = await archive.read(recoveryStateStatus);
  const status = canonicalMember(statusBytes);
  exactKeys(status, [
    "schemaVersion",
    "checkpoints",
    "recoveryId",
    "stage",
    "statusSha256",
    "terminal",
  ]);
  assert.equal(status.schemaVersion, 1);
  assert.equal(status.recoveryId, recoveryId);
  assert.ok(Array.isArray(status.checkpoints));
  const checkpoints = new Set(status.checkpoints.map((value: unknown) => string(value)));
  assert.equal(checkpoints.size, status.checkpoints.length);
  for (const name of checkpoints)
    assert.ok(stateCheckpointNames.has(name), "Unknown cumulative recovery checkpoint");
  const terminal =
    checkpoints.has("post-cutover-recovery-receipt.json") &&
    checkpoints.has("artifact-terminal.json");
  assert.equal(status.terminal, terminal);
  const frontier = stateFrontiers.findLast(([name]) => checkpoints.has(name));
  assert.equal(status.stage, terminal ? "terminal" : (frontier?.[1] ?? "intent-authenticated"));
  assertRecoveryStatusDigest(status);
  return {
    state: {
      archive,
      checkpoints,
      statusBytes,
      rank: stageRank(status.stage),
      attempt,
      priority: 0,
    },
    join: {
      recoveryId,
      stableDigest: sha256(canonicalJson(stableRecoveryIntent(archived))),
      recorded,
      created: window.created,
    },
    terminal,
  };
}

function recoveryArchiveScope(input: RecoveryArchiveScope): RecoveryArchiveScope {
  return {
    sourceCommit: input.sourceCommit,
    scope: input.scope,
    runId: input.runId,
    runAttempt: input.runAttempt,
    candidateSha256: input.candidateSha256,
    producer: { ...input.producer },
    producerJobId: input.producerJobId,
  };
}

type CumulativeRecoveryIntake = Awaited<ReturnType<typeof readCumulativeRecoveryStates>>;
async function readCumulativeRecoveryStates(
  request: ReturnType<typeof githubRequest>,
  input: RecoveryArchiveScope,
  artifacts: readonly Record<string, unknown>[],
  restoreAttempt?: number,
) {
  const current = recoveryArchiveScope(input);
  assertProducer(current.producer);
  integer(current.producerJobId);
  assert.equal(current.producer.runId, current.runId);
  assert.equal(current.producer.runAttempt, current.runAttempt);
  const now = Date.now();
  const prefix = `post-cutover-recovery-state-${current.sourceCommit}-${current.scope}-${current.runId}-`;
  const joins = new Map<
    number,
    Awaited<ReturnType<typeof inspectCumulativeRecoveryState>>["join"]
  >();
  const ids = new Set<number>();
  let winner: CumulativeState | undefined;
  try {
    for (const artifact of artifacts) {
      const name = string(artifact.name);
      if (!name.startsWith(prefix)) continue;
      const attempt = Number(name.slice(prefix.length));
      if (restoreAttempt !== undefined)
        assert.equal(current.runAttempt, restoreAttempt, "Recovery state current attempt differs");
      if (!Number.isSafeInteger(attempt) || attempt <= 0 || attempt >= current.runAttempt) continue;
      assert.equal(name, `${prefix}${attempt}`, "Noncanonical recovery state artifact name");
      const artifactId = integer(artifact.id);
      assert.ok(!joins.has(attempt) && !ids.has(artifactId), "Duplicate recovery state artifact");
      ids.add(artifactId);
      const reference: ArtifactReference = {
        runId: current.runId,
        runAttempt: attempt,
        artifactId,
        artifactName: name,
        artifactDigest: string(artifact.digest),
        candidateSha256: current.candidateSha256,
      };
      const window = await cumulativeProducerWindow(request, current, reference, artifact, now);
      assert.ok(request.openArtifactSelection, "Bounded recovery archive transport required");
      const archive = await request.openArtifactSelection(
        reference,
        recoveryStateZipBytes,
        recoveryStateZipPolicy,
      );
      try {
        const { state, join, terminal } = await inspectCumulativeRecoveryState(
          archive,
          current,
          attempt,
          window,
        );
        assert.ok(
          !terminal || window.conclusion !== "success",
          restoreAttempt === undefined
            ? "Completed post-cutover recovery cannot be rerun; use verify"
            : "Completed recovery cannot be restored for rerun",
        );
        joins.set(attempt, join);
        if (outranks(state, winner)) {
          await winner?.archive.close();
          winner = state;
        }
      } finally {
        if (winner?.archive !== archive) await archive.close();
      }
    }
    return {
      winner,
      join(intent: PostCutoverRecoveryIntent) {
        assert.deepEqual(
          recoveryArchiveScope(intent),
          current,
          "Recovery state current job differs",
        );
        if (joins.size === 0) return;
        const recordedAt = Math.min(Date.parse(timestamp(intent.recordedAt)), now);
        const digest = sha256(canonicalJson(stableRecoveryIntent(intent)));
        for (const archived of joins.values()) {
          assert.equal(
            archived.recoveryId,
            intent.recoveryId,
            "Archived recovery identity differs",
          );
          assert.equal(archived.stableDigest, digest, "Archived stable recovery intent differs");
          assert.ok(
            archived.created <= recordedAt,
            "Recovery state artifact outside prior producer window",
          );
          assert.ok(
            archived.recorded <= recordedAt,
            "Archived recovery intent outside prior producer window",
          );
        }
      },
      async close() {
        await winner?.archive.close();
      },
    };
  } catch (error) {
    await winner?.archive.close();
    throw error;
  }
}

async function restoreCumulativeState(state: CumulativeState, out: string) {
  const { archive, checkpoints, statusBytes } = state;
  for (const name of checkpoints) {
    const member = `post-cutover-recovery/${name}`;
    assert.ok(archive.has(member), `Required recovery member missing: ${member}`);
  }
  const outputs = new Map<string, Buffer>();
  const retain = async (member: string, destination: string) => {
    const bytes = await archive.read(member);
    const document = object(JSON.parse(bytes.toString("utf8")));
    if (member === "post-cutover-recovery/selection-partial.json")
      assert.equal(document.schemaVersion, 1, "Unsupported archived selection partial");
    assert.ok(!outputs.has(destination), "Duplicate cumulative recovery destination");
    outputs.set(destination, bytes);
  };
  for (const name of restoredStateCheckpoints)
    if (checkpoints.has(name))
      await retain(
        `post-cutover-recovery/${name}`,
        resolve(out, name === "post-cutover-recovery-receipt.json" ? `prior-${name}` : name),
      );
  for (const member of recoveryStateOptionalMembers)
    if (archive.has(member)) await retain(member, recoveryStateOptionalDestination(out, member));
  outputs.set(resolve(out, "recovery-status.json"), statusBytes);

  const stat = async (path: string) => {
    try {
      return await lstat(path);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
    }
  };
  const directories = new Map<string, Awaited<ReturnType<typeof stat>>>();
  const checkDirectory = async (path: string) => {
    if (directories.has(path)) return;
    assert.ok(!outputs.has(path), "Conflicting cumulative recovery destinations");
    const parent = dirname(path);
    if (parent !== path) await checkDirectory(parent);
    const found = await stat(path);
    if (found)
      assert.ok(
        isProtectedArtifactDirectory(found),
        "Unsafe cumulative recovery destination directory",
      );
    directories.set(path, found);
  };
  const missing: [string, Buffer][] = [];
  for (const [path, bytes] of outputs) {
    await checkDirectory(dirname(path));
    const found = await stat(path);
    if (!found) missing.push([path, bytes]);
    else {
      assert.ok(
        found.isFile() &&
          found.nlink === 1 &&
          found.uid === process.getuid?.() &&
          (found.mode & 0o022) === 0,
        "Unsafe cumulative recovery destination file",
      );
      assert.ok(
        (await regularBytes(path, bytes.length)).equals(bytes),
        "Conflicting cumulative recovery destination bytes",
      );
    }
  }
  const creationParents = new Set([
    ...[...directories].filter(([, existing]) => !existing).map(([path]) => dirname(path)),
    ...missing.map(([path]) => dirname(path)),
  ]);
  for (const path of creationParents) {
    const directory = directories.get(path);
    if (!directory) continue;
    if (directory.uid === process.getuid?.())
      assert.equal(
        directory.mode & 0o300,
        0o300,
        "Cumulative recovery parent is not writable and searchable",
      );
    await access(path, constants.W_OK | constants.X_OK);
  }
  for (const [path, existing] of directories) if (!existing) await mkdir(path, { mode: 0o700 });
  for (const [path, bytes] of missing) await writeFile(path, bytes, { flag: "wx", mode: 0o600 });
}

export async function restorePriorRecoveryCheckpoints(
  request: ReturnType<typeof githubRequest>,
  intent: PostCutoverRecoveryIntent,
  out: string,
) {
  const artifacts = await listRecoveryRunArtifacts(request, intent.runId);
  let intake: CumulativeRecoveryIntake | undefined;
  try {
    await restoreRecoveryCheckpoints(request, intent, out, artifacts, async (currentAttempt) => {
      intake = await readCumulativeRecoveryStates(request, intent, artifacts, currentAttempt);
      intake.join(intent);
      return intake;
    });
  } finally {
    await intake?.close();
  }
}

async function restoreRecoveryCheckpoints(
  request: ReturnType<typeof githubRequest>,
  intent: PostCutoverRecoveryIntent,
  out: string,
  artifacts: readonly Record<string, unknown>[],
  cumulative: (currentAttempt: number) => Promise<CumulativeRecoveryIntake>,
) {
  const currentAttempt = Number(process.env.GITHUB_RUN_ATTEMPT);
  assert.ok(Number.isSafeInteger(currentAttempt) && currentAttempt > 0);
  const writeExact = async (path: string, bytes: Buffer) => {
    await mkdir(dirname(path), { recursive: true, mode: 0o700 });
    try {
      await writeFile(path, bytes, { flag: "wx", mode: 0o600 });
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
      assert.deepEqual(await readFile(path), bytes);
    }
  };
  const restore = async (prefix: string, members: Readonly<Record<string, number>>) => {
    const base = `${prefix}-${intent.sourceCommit}-${intent.scope}-${intent.runId}-`;
    const selected = artifacts
      .filter((artifact) => string(artifact.name).startsWith(base))
      .map((artifact) => ({ artifact, attempt: Number(string(artifact.name).slice(base.length)) }))
      .filter(
        (entry) =>
          Number.isSafeInteger(entry.attempt) &&
          entry.attempt > 0 &&
          entry.attempt < currentAttempt,
      )
      .sort((a, b) => b.attempt - a.attempt)[0];
    if (!selected) return;
    const reference: ArtifactReference = {
      runId: intent.runId,
      runAttempt: selected.attempt,
      artifactId: integer(selected.artifact.id),
      artifactName: string(selected.artifact.name),
      artifactDigest: string(selected.artifact.digest),
      candidateSha256: intent.candidateSha256,
    };
    const verified = await request.verifyArtifactMembers(reference, members);
    for (const [name, bytes] of Object.entries(verified.members))
      await writeFile(resolve(out, name), bytes, { flag: "wx", mode: 0o600 });
  };
  await restore("post-cutover-recovery-phase-a", {
    "phase-a-checkpoint.json": 1_048_576,
    "pre-deploy-custody.json": 1_048_576,
  });
  await restore("post-cutover-recovery-reclaim", {
    "reclaim-checkpoint.json": 1_048_576,
  });
  await restore("post-cutover-recovery-phase-b", {
    "phase-b-checkpoint.json": 1_048_576,
  });
  await restore("post-cutover-recovery-phase-f", {
    "phase-f-checkpoint.json": 1_048_576,
  });
  const terminalBase = `post-cutover-recovery-terminal-${intent.sourceCommit}-${intent.scope}-${intent.runId}-`;
  const terminal = artifacts
    .filter((artifact) => string(artifact.name).startsWith(terminalBase))
    .map((artifact) => ({
      artifact,
      attempt: Number(string(artifact.name).slice(terminalBase.length)),
    }))
    .filter(
      (entry) =>
        Number.isSafeInteger(entry.attempt) && entry.attempt > 0 && entry.attempt < currentAttempt,
    )
    .sort((a, b) => b.attempt - a.attempt)[0];
  if (terminal) {
    const conclusion = await terminalProducerConclusion(request, {
      runId: intent.runId,
      runAttempt: terminal.attempt,
      sourceCommit: intent.sourceCommit,
      artifact: terminal.artifact,
    });
    assert.notEqual(conclusion, "success", "Completed recovery cannot be restored for rerun");
    const reference: ArtifactReference = {
      runId: intent.runId,
      runAttempt: terminal.attempt,
      artifactId: integer(terminal.artifact.id),
      artifactName: string(terminal.artifact.name),
      artifactDigest: string(terminal.artifact.digest),
      candidateSha256: intent.candidateSha256,
    };
    const terminalMembers = {
      "post-cutover-recovery/post-cutover-recovery-receipt.json": 1_048_576,
      "deployment.json": 65_536,
      "selection/selection.json": 1_048_576,
      "devices/ownership/ownership.json": 1_048_576,
      "devices/custody/custody.json": 65_536,
      "devices/initial/deployment.json": 65_536,
      "devices/initial/deployment.cli.json": 65_536,
      "devices/initial/seed.json": 2_000_000,
      "devices/initial/ownership.json": 1_048_576,
      "devices/initial/selection.json": 1_048_576,
    } as const;
    const verified = await request.verifyArtifactMembers(reference, terminalMembers);
    const bytes = verified.members["post-cutover-recovery/post-cutover-recovery-receipt.json"];
    assert.ok(bytes);
    const receipt = canonicalMember(bytes) as unknown as PostCutoverRecoveryReceipt;
    assertPostCutoverRecoveryReceipt(receipt, {
      sourceCommit: intent.sourceCommit,
      candidateSha256: intent.candidateSha256,
      scope: intent.scope,
      workerName: receipt.intent.workerName,
    });
    assert.equal(receipt.intent.recoveryId, intent.recoveryId);
    const root = dirname(out);
    for (const [member, destination] of [
      [
        "post-cutover-recovery/post-cutover-recovery-receipt.json",
        resolve(out, "prior-post-cutover-recovery-receipt.json"),
      ],
      ["deployment.json", resolve(root, "deployment.json")],
      ["selection/selection.json", resolve(root, "selection/selection.json")],
      ["devices/ownership/ownership.json", resolve(root, "devices/ownership/ownership.json")],
      ["devices/custody/custody.json", resolve(root, "devices/custody/custody.json")],
      ["devices/initial/deployment.json", resolve(root, "devices/initial/deployment.json")],
      ["devices/initial/deployment.cli.json", resolve(root, "devices/initial/deployment.cli.json")],
      ["devices/initial/seed.json", resolve(root, "devices/initial/seed.json")],
      ["devices/initial/ownership.json", resolve(root, "devices/initial/ownership.json")],
      ["devices/initial/selection.json", resolve(root, "devices/initial/selection.json")],
    ] as const) {
      const memberBytes = verified.members[member];
      assert.ok(memberBytes);
      await writeExact(destination, memberBytes);
    }
  }
  const { winner } = await cumulative(currentAttempt);
  if (winner)
    assert.equal(intent.runAttempt, currentAttempt, "Recovery state current attempt differs");
  const stateBases = [
    `post-cutover-recovery-selection-state-${intent.sourceCommit}-${intent.scope}-${intent.runId}-`,
    `post-cutover-recovery-application-partial-${intent.sourceCommit}-${intent.scope}-${intent.runId}-`,
  ];
  const stateCandidates = artifacts
    .flatMap((artifact) => {
      const name = string(artifact.name);
      const base = stateBases.find((candidate) => name.startsWith(candidate));
      return base
        ? [
            {
              artifact,
              attempt: Number(name.slice(base.length)),
              priority: base === stateBases[0] ? 2 : 1,
            },
          ]
        : [];
    })
    .filter(
      (entry) =>
        Number.isSafeInteger(entry.attempt) && entry.attempt > 0 && entry.attempt < currentAttempt,
    );
  let state:
    | (RankedRecoveryState & {
        reference: ArtifactReference;
        status: Record<string, unknown>;
        statusBytes: Buffer;
      })
    | undefined;
  for (const candidate of stateCandidates) {
    const reference: ArtifactReference = {
      runId: intent.runId,
      runAttempt: candidate.attempt,
      artifactId: integer(candidate.artifact.id),
      artifactName: string(candidate.artifact.name),
      artifactDigest: string(candidate.artifact.digest),
      candidateSha256: intent.candidateSha256,
    };
    const statusBytes = await request.verifyArtifact(reference, recoveryStateStatus);
    assert.ok(statusBytes);
    const status = canonicalMember(statusBytes);
    assert.equal(status.recoveryId, intent.recoveryId);
    assert.ok(Array.isArray(status.checkpoints));
    assertRecoveryStatusDigest(status);
    const rank = stageRank(string(status.stage));
    if (status.terminal) {
      const conclusion = await terminalProducerConclusion(request, {
        runId: intent.runId,
        runAttempt: candidate.attempt,
        sourceCommit: intent.sourceCommit,
        artifact: candidate.artifact,
      });
      assert.notEqual(conclusion, "success", "Completed recovery cannot be restored for rerun");
    }
    const authenticated = { ...candidate, reference, status, statusBytes, rank };
    if (outranks(authenticated, state)) state = authenticated;
  }
  if (winner && outranks(winner, state)) {
    await restoreCumulativeState(winner, out);
    return;
  }
  if (!state) return;
  const { reference, status, statusBytes } = state;
  assert.ok(Array.isArray(status.checkpoints));
  const checkpoints = new Set(status.checkpoints.map((value: unknown) => string(value)));
  await writeExact(resolve(out, "recovery-status.json"), statusBytes);
  const restoreMember = async (member: string, destination: string, required = true) => {
    const bytes = await request.verifyArtifact(reference, member);
    if (!bytes) {
      assert.equal(required, false, `Required recovery member missing: ${member}`);
      return false;
    }
    await writeExact(destination, bytes);
    return true;
  };
  for (const name of ["phase-b-checkpoint.json", "phase-f-checkpoint.json"])
    if (checkpoints.has(name))
      await restoreMember(`post-cutover-recovery/${name}`, resolve(out, name));
  for (const name of [
    "selection-partial.json",
    "post-cutover-recovery-draft.json",
    "selection-complete.json",
  ])
    if (checkpoints.has(name))
      await restoreMember(`post-cutover-recovery/${name}`, resolve(out, name));
  if (checkpoints.has("post-cutover-recovery-receipt.json"))
    await restoreMember(
      "post-cutover-recovery/post-cutover-recovery-receipt.json",
      resolve(out, "prior-post-cutover-recovery-receipt.json"),
    );
  for (const member of recoveryStateOptionalMembers)
    await restoreMember(member, recoveryStateOptionalDestination(out, member), false);
}

export async function persistPostCutoverRecoveryIntent(input: {
  candidatePath: string;
  descriptorPath: string;
  targetPath: string;
  proofsPath: string;
  confirmation: string;
  out: string;
}) {
  const candidate = (await readJson(input.candidatePath)) as CandidateManifest;
  assertCandidate(candidate);
  const loaded = { candidate, hash: sha256(await readFile(input.candidatePath)) };
  const descriptor = (await readJson(input.descriptorPath)) as PostCutoverRecoveryDescriptor;
  const target = (await readJson(input.targetPath)) as TargetDescriptor;
  const proofBundle = await readProofBundle(input.proofsPath);
  const request = githubRequest(process.env.GITHUB_TOKEN);
  await verifyDeploymentGates(
    candidate,
    loaded.hash,
    proofBundle.candidateArtifact,
    proofBundle.proofs,
    request,
    target.accountBindingSha256,
  );
  const authenticated = await authenticatePostCutoverRecovery({
    request,
    loaded,
    descriptor,
    target,
    confirmation: input.confirmation,
    out: input.out,
  });
  const { selectionTarget } = await import("./live-selection-evidence.ts");
  await saveJson(
    resolve(input.out, "phase-a-target.json"),
    selectionTarget(target, authenticated.intent.selection.executorIds),
  );
}

export function recoveryPhaseAResumeMode(
  baseline: CutoverReceipt["after"],
  current: CutoverBeforeState & { retiredPreviewId?: string },
): "deploy" | "reconstruct" {
  assert.equal(baseline.migrationTag, cutoverReleaseTag);
  assert.equal(current.migrationTag, cutoverReleaseTag);
  assert.equal(current.activeControlPlaneId, baseline.activeControlPlaneId);
  assert.equal(current.retiredControlPlaneId, baseline.retiredControlPlaneId);
  assert.equal(current.retiredPreviewId, baseline.retiredPreviewId);
  if (current.workerVersionId === baseline.workerVersionId) {
    assert.equal(current.deploymentId, baseline.deploymentId);
    return "deploy";
  }
  assert.notEqual(current.deploymentId, baseline.deploymentId);
  return "reconstruct";
}

export async function deployRecoveryPhaseA(input: {
  installationPath: string;
  intentPath: string;
  custodyPath: string;
  targetPath: string;
  out: string;
}) {
  assert.equal(
    process.env.FORTIPI_ADMIN_TOKEN ?? "",
    "",
    "Provider phase cannot receive application authority",
  );
  assert.equal(
    process.env.GITHUB_TOKEN ?? "",
    "",
    "Provider phase cannot receive GitHub authority",
  );
  recoveryIntentEnvironment();
  const local = await loadLiveDeviceInstallation(input.installationPath);
  assertProviderAuthorityOnly();
  assert.ok(local.recovery);
  assert.equal(local.recovery.path, resolve(input.intentPath));
  const intent = local.recovery.intent;
  let retained: RecoveryPhaseAObservation | undefined;
  try {
    retained = (await readJson(input.out)) as RecoveryPhaseAObservation;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
  }
  const before = (await readJson(input.custodyPath)) as CutoverBeforeState & {
    retiredPreviewId?: string;
  };
  const target = (await readJson(input.targetPath)) as TargetDescriptor;
  assertTarget(target);
  assert.equal(target.backend, "free");
  assert.equal(sha256(canonicalJson(target)), intent.selection.phaseATargetSha256);
  assert.equal(string(object(object(target.operator).deployment).name), intent.workerName);
  const prepared = resolve(dirname(input.out), "recovery-phase-a-prepared");
  const operatorPath = resolve(dirname(input.out), "recovery-phase-a-operator.json");
  await saveJson(operatorPath, target.operator);
  const preparedResult = await execute(
    process.execPath,
    [
      local.installed.cliBin,
      "prepare",
      "--config",
      operatorPath,
      "--directory",
      prepared,
      "--non-interactive",
      "--json",
    ],
    local.installed.consumer,
    childEnvironment(),
    120000,
  );
  assert.equal(preparedResult.code, 0);
  const wranglerPath = resolve(prepared, "wrangler.json");
  const wrangler = object(await readJson(wranglerPath));
  assertOrdinaryRecoveryMigrations(wrangler.migrations);
  const variables = object(wrangler.vars);
  assert.equal(variables.FORTIPI_FAILED_WORKSPACE_RECLAIM_DIGEST, undefined);
  const provider = configureRecoveryProviderVersion(wrangler, intent, "a");
  await writeFile(wranglerPath, `${canonicalJson(wrangler)}\n`, { mode: 0o600 });
  if (retained) {
    assert.equal(retained.state, "phase-a-observed");
    assert.equal(retained.recoveryId, intent.recoveryId);
    assert.equal(retained.configSha256, sha256(await readFile(wranglerPath)));
    const account = string(process.env.CLOUDFLARE_ACCOUNT_ID);
    assert.equal(sha256(account), target.accountBindingSha256);
    const read = cloudflareRequest(
      account,
      target.accountBindingSha256,
      string(process.env.CLOUDFLARE_API_TOKEN),
    );
    const frontier = await authenticateCurrentRecoveryFrontier(
      intent,
      intent.preDeployCustodyExpectation,
      dirname(input.out),
      read,
    );
    assert.ok(providerPhaseRank[frontier.phase] >= providerPhaseRank.a);
    if (frontier.phase === "a") {
      assert.equal(frontier.custody.workerVersionId, retained.workerVersionId);
      assert.equal(frontier.custody.deploymentId, retained.deploymentId);
    }
    assert.equal(
      retained.providerVersionSha256,
      await authenticateRecoveryProviderVersion(
        intent.workerName,
        retained.workerVersionId,
        provider.binding,
        read,
        provider.configSha256,
      ),
    );
    assert.equal(retained.providerConfigSha256, provider.configSha256);
    retained.preparedDirectory = prepared;
    await writeFile(input.out, `${canonicalJson(retained)}\n`, { mode: 0o600 });
    return;
  }
  const account = string(process.env.CLOUDFLARE_ACCOUNT_ID);
  assert.equal(sha256(account), target.accountBindingSha256);
  const read = cloudflareRequest(
    account,
    target.accountBindingSha256,
    string(process.env.CLOUDFLARE_API_TOKEN),
  );
  const frontier = await authenticateCurrentRecoveryFrontier(
    intent,
    intent.preDeployCustodyExpectation,
    dirname(input.out),
    read,
  );
  assert.ok(frontier.phase === "baseline" || frontier.phase === "a");
  const current = frontier.custody;
  const resumeMode = recoveryPhaseAResumeMode(intent.preDeployCustodyExpectation, current);
  assert.deepEqual(before, intent.preDeployCustodyExpectation);
  if (resumeMode === "reconstruct") {
    const providerVersionSha256 = await authenticateRecoveryProviderVersion(
      intent.workerName,
      current.workerVersionId,
      provider.binding,
      read,
      provider.configSha256,
    );
    const observation: RecoveryPhaseAObservation = {
      schemaVersion: 1,
      state: "phase-a-observed",
      recoveryId: intent.recoveryId,
      workerName: intent.workerName,
      workerVersionId: current.workerVersionId,
      deploymentId: current.deploymentId,
      migrationTag: cutoverReleaseTag,
      activeControlPlaneId: current.activeControlPlaneId,
      retiredControlPlaneId: current.retiredControlPlaneId,
      retiredPreviewId: string(current.retiredPreviewId),
      configSha256: sha256(await readFile(wranglerPath)),
      providerConfigSha256: provider.configSha256,
      providerVersionSha256,
      preparedDirectory: prepared,
      target,
      recordedAt: new Date().toISOString(),
    };
    await saveJson(input.out, observation);
    return;
  }
  const outputFile = resolve(dirname(input.out), "recovery-phase-a-wrangler.jsonl");
  const reserved = await open(outputFile, "wx", 0o600);
  await reserved.close();
  let deploymentError: unknown;
  try {
    const wranglerModule = (await import(
      pathToFileURL(resolve(dirname(local.installed.cliBin), "wrangler.js")).href
    )) as {
      wrangler: {
        run(input: {
          args: string[];
          cwd: string;
          deploymentAuth: true;
          outputFile: string;
          timeoutMs: number;
        }): Promise<void>;
      };
    };
    await wranglerModule.wrangler.run({
      args: ["deploy", "--config", wranglerPath],
      cwd: prepared,
      deploymentAuth: true,
      outputFile,
      timeoutMs: 180000,
    });
  } catch (error) {
    deploymentError = error;
  } finally {
    await rm(outputFile, { force: true });
  }
  const after = await readControlCutoverCustody(intent.workerName, read);
  if (after.workerVersionId === before.workerVersionId && deploymentError) throw deploymentError;
  assert.equal(after.migrationTag, cutoverReleaseTag);
  assert.equal(after.activeControlPlaneId, before.activeControlPlaneId);
  assert.equal(after.retiredControlPlaneId, before.retiredControlPlaneId);
  assert.equal(after.retiredPreviewId, before.retiredPreviewId);
  assert.notEqual(after.workerVersionId, before.workerVersionId);
  const observation: RecoveryPhaseAObservation = {
    schemaVersion: 1,
    state: "phase-a-observed",
    recoveryId: intent.recoveryId,
    workerName: intent.workerName,
    workerVersionId: after.workerVersionId,
    deploymentId: after.deploymentId,
    migrationTag: cutoverReleaseTag,
    activeControlPlaneId: after.activeControlPlaneId,
    retiredControlPlaneId: after.retiredControlPlaneId,
    retiredPreviewId: string(after.retiredPreviewId),
    configSha256: sha256(await readFile(wranglerPath)),
    providerConfigSha256: provider.configSha256,
    providerVersionSha256: await authenticateRecoveryProviderVersion(
      intent.workerName,
      after.workerVersionId,
      provider.binding,
      read,
      provider.configSha256,
    ),
    preparedDirectory: prepared,
    target,
    recordedAt: new Date().toISOString(),
  };
  await saveJson(input.out, observation);
}

export async function authenticateCurrentV5Custody(input: {
  intentPath: string;
  historicalCutoverPath: string;
  targetPath: string;
  out: string;
}) {
  assert.equal(
    process.env.FORTIPI_ADMIN_TOKEN ?? "",
    "",
    "Custody cannot receive application authority",
  );
  assert.equal(process.env.GITHUB_TOKEN ?? "", "", "Custody cannot receive GitHub authority");
  recoveryIntentEnvironment();
  const authenticated = await readAuthenticatedRecoveryIntent({ intentPath: input.intentPath });
  assertProviderAuthorityOnly();
  const intent = authenticated.intent;
  const historical = await readJson(input.historicalCutoverPath);
  const target = await readJson(input.targetPath);
  assertTarget(target);
  assertCutoverReceipt(historical);
  assert.equal(intent.kind, "post-cutover-deploy-recovery-intent");
  assert.equal(intent.historical.cutoverReceiptSha256, sha256(canonicalJson(historical)));
  assert.deepEqual(intent.preDeployCustodyExpectation, historical.after);
  assert.equal(
    intent.preDeployCustodySha256,
    sha256(canonicalJson(intent.preDeployCustodyExpectation)),
  );
  const account = string(process.env.CLOUDFLARE_ACCOUNT_ID);
  assert.equal(sha256(account), target.accountBindingSha256);
  const read = cloudflareRequest(
    account,
    target.accountBindingSha256,
    string(process.env.CLOUDFLARE_API_TOKEN),
  );
  const baseline = intent.preDeployCustodyExpectation;
  const frontier = await authenticateCurrentRecoveryFrontier(
    intent,
    baseline,
    dirname(input.intentPath),
    read,
  );
  if (frontier.phase === "baseline") assertReceiptMatchesCustody(historical, frontier.custody);
  await saveJson(input.out, baseline);
}

interface RecoveryProviderObservation {
  recoveryId: string;
  workerName: string;
  workerVersionId: string;
  deploymentId: string;
  providerConfigSha256: string;
  providerVersionSha256: string;
  preparedDirectory: string;
  target: TargetDescriptor;
  cli: {
    workerName: string;
    origin: string;
    targets: string[];
    workerVersionId: string;
    sourceCommit: string;
    packageVersion: string;
    assetManifestSha256: string;
    configSha256: string;
  };
  recordedAt: string;
}

interface PhaseFObservation extends RecoveryProviderObservation {
  schemaVersion: 2;
  state: "phase-f-provider-observed";
  phase: "f";
  ordinaryWranglerSha256: string;
  effectiveWranglerSha256: string;
}

export type RecoveryProviderPhaseObservation = RecoveryProviderObservation &
  (
    | { schemaVersion: 1; state: "phase-a-provider-observed"; phase: "a" }
    | { schemaVersion: 1; state: "phase-b-provider-observed"; phase: "b" }
    | PhaseFObservation
  );

function assertPhaseFObservation(value: unknown): asserts value is PhaseFObservation {
  const row = object(value);
  assert.equal(row.schemaVersion, 2, "Versioned phase F Wrangler proof required");
  exactKeys(row, [
    "schemaVersion",
    "state",
    "phase",
    "recoveryId",
    "workerName",
    "workerVersionId",
    "deploymentId",
    "providerConfigSha256",
    "providerVersionSha256",
    "preparedDirectory",
    "target",
    "cli",
    "recordedAt",
    "ordinaryWranglerSha256",
    "effectiveWranglerSha256",
  ]);
  assert.equal(row.phase, "f");
  assert.equal(row.state, "phase-f-provider-observed");
  for (const key of [
    "ordinaryWranglerSha256",
    "effectiveWranglerSha256",
    "providerConfigSha256",
    "providerVersionSha256",
  ])
    digest(row[key]);
  assert.notEqual(row.ordinaryWranglerSha256, row.effectiveWranglerSha256);
}

export async function prepareRecoveryWrangler(input: {
  prepared: string;
  intent: PostCutoverRecoveryIntent;
  candidate: CandidateManifest;
  phase: "b" | "f";
  verifyPrepared?: typeof import("../packages/fortipi-cli/dist/assets.js").verifyPrepared;
}) {
  const path = resolve(input.prepared, "wrangler.json");
  const ordinaryBytes = await regularBytes(path);
  if (input.phase === "f") {
    assert.ok(input.verifyPrepared);
    const receipt = await input.verifyPrepared(input.prepared);
    assert.deepEqual(receipt.operator, input.intent.target.operator);
    assert.equal(receipt.sourceCommit, input.candidate.sourceCommit);
    assert.equal(receipt.packageVersion, input.candidate.version);
    assert.equal(receipt.assetManifestSha256, input.candidate.assetManifestSha256);
    assert.equal(receipt.history, undefined);
    assert.deepEqual(await regularBytes(path), ordinaryBytes);
  }
  const wrangler = object(JSON.parse(ordinaryBytes.toString("utf8")));
  assertOrdinaryRecoveryMigrations(wrangler.migrations);
  const provider = configureRecoveryProviderVersion(wrangler, input.intent, input.phase);
  const effectiveBytes = Buffer.from(`${canonicalJson(wrangler)}\n`);
  await writeFile(path, effectiveBytes, { mode: 0o600 });
  assert.deepEqual(await regularBytes(path), effectiveBytes);
  return {
    ...provider,
    ordinaryWranglerSha256: sha256(ordinaryBytes),
    effectiveWranglerSha256: sha256(effectiveBytes),
  };
}

type RecoveryProviderFrontier = "baseline" | "a" | "b" | "f";
const providerPhaseRank: Record<RecoveryProviderFrontier, number> = {
  baseline: 0,
  a: 1,
  b: 2,
  f: 3,
};

async function authenticateCurrentRecoveryFrontier(
  intent: PostCutoverRecoveryIntent,
  baseline: CutoverReceipt["after"],
  directory: string,
  read: ReturnType<typeof cloudflareRequest>,
): Promise<{
  phase: RecoveryProviderFrontier;
  custody: Awaited<ReturnType<typeof readControlCutoverCustody>>;
}> {
  const custody = await readControlCutoverCustody(intent.workerName, read);
  assert.deepEqual(
    {
      migrationTag: custody.migrationTag,
      activeControlPlaneId: custody.activeControlPlaneId,
      retiredControlPlaneId: custody.retiredControlPlaneId,
      retiredPreviewId: custody.retiredPreviewId,
    },
    {
      migrationTag: cutoverReleaseTag,
      activeControlPlaneId: baseline.activeControlPlaneId,
      retiredControlPlaneId: baseline.retiredControlPlaneId,
      retiredPreviewId: baseline.retiredPreviewId,
    },
  );
  if (custody.workerVersionId === baseline.workerVersionId) {
    assert.equal(custody.deploymentId, baseline.deploymentId);
    return { phase: "baseline", custody };
  }
  const observations: {
    phase: Exclude<RecoveryProviderFrontier, "baseline">;
    workerVersionId: string;
    deploymentId: string;
    providerConfigSha256: string;
    providerVersionSha256: string;
  }[] = [];
  for (const phase of ["a", "b", "f"] as const) {
    try {
      const value = object(await readJson(resolve(directory, `phase-${phase}-checkpoint.json`)));
      assert.equal(value.recoveryId, intent.recoveryId);
      assert.equal(value.workerName, intent.workerName);
      assert.equal(
        value.state,
        phase === "a" ? "phase-a-observed" : `phase-${phase}-provider-observed`,
      );
      if (phase !== "a") assert.equal(value.phase, phase);
      observations.push({
        phase,
        workerVersionId: string(value.workerVersionId),
        deploymentId: string(value.deploymentId),
        providerConfigSha256: string(value.providerConfigSha256),
        providerVersionSha256: string(value.providerVersionSha256),
      });
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
    }
  }
  const matches = observations.filter(
    (observation) =>
      observation.workerVersionId === custody.workerVersionId &&
      observation.deploymentId === custody.deploymentId,
  );
  assert.ok(matches.length <= 1, "Recovery provider frontier is ambiguous");
  const matched = matches[0];
  if (matched) {
    assert.equal(
      matched.providerVersionSha256,
      await authenticateRecoveryProviderVersion(
        intent.workerName,
        custody.workerVersionId,
        recoveryProviderBinding(intent, matched.phase),
        read,
        matched.providerConfigSha256,
      ),
    );
    return { phase: matched.phase, custody };
  }
  const latest = observations.toSorted(
    (left, right) => providerPhaseRank[right.phase] - providerPhaseRank[left.phase],
  )[0]?.phase;
  const next = latest === "b" ? "f" : latest === "a" ? "b" : latest === undefined ? "a" : null;
  assert.ok(next, "Current recovery provider effect is not a valid frontier successor");
  await authenticateRecoveryProviderVersion(
    intent.workerName,
    custody.workerVersionId,
    recoveryProviderBinding(intent, next),
    read,
  );
  return { phase: next, custody };
}

export async function deployRecoveryProviderPhase(input: {
  phase: "b" | "f";
  installationPath: string;
  intentPath: string;
  previousPath: string;
  out: string;
}) {
  assert.equal(
    process.env.FORTIPI_ADMIN_TOKEN ?? "",
    "",
    "Provider phase cannot receive application authority",
  );
  assert.equal(
    process.env.GITHUB_TOKEN ?? "",
    "",
    "Provider phase cannot receive GitHub authority",
  );
  recoveryIntentEnvironment();
  const local = await loadLiveDeviceInstallation(input.installationPath);
  assertProviderAuthorityOnly();
  assert.ok(local.recovery);
  assert.equal(local.recovery.path, resolve(input.intentPath));
  const loaded = local.loaded;
  const intent = local.recovery.intent;
  let retained: RecoveryProviderPhaseObservation | undefined;
  try {
    retained = (await readJson(input.out)) as RecoveryProviderPhaseObservation;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
  }
  const target =
    input.phase === "b"
      ? (await import("./live-selection-evidence.ts")).selectionTarget(
          intent.target,
          [...intent.selection.executorIds].reverse(),
        )
      : intent.target;
  assertTarget(target);
  const previous = object(await readJson(input.previousPath));
  assert.equal(previous.recoveryId, intent.recoveryId);
  const beforeVersionId = string(
    input.phase === "b" ? previous.workerVersionId : object(previous).workerVersionId,
  );
  const directory = dirname(input.out);
  const prepared = resolve(directory, `recovery-phase-${input.phase}-prepared`);
  const operatorPath = resolve(directory, `recovery-phase-${input.phase}-operator.json`);
  await saveJson(operatorPath, target.operator, false);
  const preparedResult = await execute(
    process.execPath,
    [
      local.installed.cliBin,
      "prepare",
      "--config",
      operatorPath,
      "--directory",
      prepared,
      "--non-interactive",
      "--json",
    ],
    local.installed.consumer,
    childEnvironment(),
    120000,
  );
  assert.equal(preparedResult.code, 0);
  const wranglerPath = resolve(prepared, "wrangler.json");
  const assets =
    input.phase === "f"
      ? ((await import(
          pathToFileURL(resolve(dirname(local.installed.cliBin), "assets.js")).href
        )) as typeof import("../packages/fortipi-cli/dist/assets.js"))
      : undefined;
  const provider = await prepareRecoveryWrangler({
    prepared,
    intent,
    candidate: loaded.candidate,
    phase: input.phase,
    ...(assets ? { verifyPrepared: assets.verifyPrepared } : {}),
  });
  const verifyEffectiveWrangler = async () => {
    if (input.phase === "f")
      assert.equal(sha256(await regularBytes(wranglerPath)), provider.effectiveWranglerSha256);
  };
  const account = string(process.env.CLOUDFLARE_ACCOUNT_ID);
  assert.equal(sha256(account), target.accountBindingSha256);
  const read = cloudflareRequest(
    account,
    target.accountBindingSha256,
    string(process.env.CLOUDFLARE_API_TOKEN),
  );
  if (retained) {
    assert.equal(retained.recoveryId, intent.recoveryId);
    assert.equal(retained.phase, input.phase);
    assert.deepEqual(retained.target, target);
    if (input.phase === "f") {
      assertPhaseFObservation(retained);
      assert.equal(retained.ordinaryWranglerSha256, provider.ordinaryWranglerSha256);
      assert.equal(retained.effectiveWranglerSha256, provider.effectiveWranglerSha256);
    }
    const frontier = await authenticateCurrentRecoveryFrontier(
      intent,
      intent.preDeployCustodyExpectation,
      directory,
      read,
    );
    assert.ok(providerPhaseRank[frontier.phase] >= providerPhaseRank[input.phase]);
    if (frontier.phase === input.phase) {
      assert.equal(frontier.custody.workerVersionId, retained.workerVersionId);
      assert.equal(frontier.custody.deploymentId, retained.deploymentId);
    }
    assert.equal(
      retained.providerVersionSha256,
      await authenticateRecoveryProviderVersion(
        intent.workerName,
        retained.workerVersionId,
        provider.binding,
        read,
        provider.configSha256,
      ),
    );
    assert.equal(retained.providerConfigSha256, provider.configSha256);
    return;
  }
  const frontier = await authenticateCurrentRecoveryFrontier(
    intent,
    intent.preDeployCustodyExpectation,
    directory,
    read,
  );
  const expectedBeforePhase = input.phase === "b" ? "a" : "b";
  assert.ok(frontier.phase === expectedBeforePhase || frontier.phase === input.phase);
  let custody = frontier.custody;
  let versionId: string | undefined;
  if (custody.workerVersionId !== beforeVersionId) {
    await authenticateRecoveryProviderVersion(
      intent.workerName,
      custody.workerVersionId,
      provider.binding,
      read,
      provider.configSha256,
    );
    versionId = custody.workerVersionId;
  }
  if (!versionId) {
    const outputFile = resolve(directory, `recovery-phase-${input.phase}-wrangler.jsonl`);
    const reserved = await open(outputFile, "wx", 0o600);
    await reserved.close();
    let deploymentError: unknown;
    try {
      const wranglerModule = (await import(
        pathToFileURL(resolve(dirname(local.installed.cliBin), "wrangler.js")).href
      )) as {
        wrangler: {
          run(input: {
            args: string[];
            cwd: string;
            deploymentAuth: true;
            outputFile: string;
            timeoutMs: number;
          }): Promise<void>;
        };
      };
      await verifyEffectiveWrangler();
      await wranglerModule.wrangler.run({
        args: ["deploy", "--config", wranglerPath],
        cwd: prepared,
        deploymentAuth: true,
        outputFile,
        timeoutMs: 180000,
      });
    } catch (error) {
      deploymentError = error;
    } finally {
      await rm(outputFile, { force: true });
    }
    custody = await readControlCutoverCustody(intent.workerName, read);
    if (custody.workerVersionId === beforeVersionId && deploymentError) throw deploymentError;
    assert.notEqual(custody.workerVersionId, beforeVersionId);
    versionId = custody.workerVersionId;
  }
  const providerVersionSha256 = await authenticateRecoveryProviderVersion(
    intent.workerName,
    versionId,
    provider.binding,
    read,
    provider.configSha256,
  );
  await verifyEffectiveWrangler();
  const declared = object(object(target.operator).deployment);
  const cli = {
    workerName: intent.workerName,
    origin: string(declared.origin),
    targets: [string(declared.origin)],
    workerVersionId: versionId,
    sourceCommit: loaded.candidate.sourceCommit,
    packageVersion: loaded.candidate.version,
    assetManifestSha256: loaded.candidate.assetManifestSha256,
    configSha256: sha256(canonicalJson(object(target.operator).runtime)),
  };
  const observation: RecoveryProviderObservation = {
    recoveryId: intent.recoveryId,
    workerName: intent.workerName,
    workerVersionId: versionId,
    deploymentId: custody.deploymentId,
    providerConfigSha256: provider.configSha256,
    providerVersionSha256,
    preparedDirectory: prepared,
    target,
    cli,
    recordedAt: new Date().toISOString(),
  };
  await saveJson(input.out, {
    ...observation,
    ...(input.phase === "f"
      ? {
          schemaVersion: 2,
          state: "phase-f-provider-observed",
          phase: "f",
          ordinaryWranglerSha256: provider.ordinaryWranglerSha256,
          effectiveWranglerSha256: provider.effectiveWranglerSha256,
        }
      : { schemaVersion: 1, state: "phase-b-provider-observed", phase: "b" }),
  } satisfies RecoveryProviderPhaseObservation);
}

export async function completeRecoveryProviderPhase(input: {
  candidate: CandidateManifest;
  candidateSha256: string;
  observation: RecoveryProviderPhaseObservation;
  adminToken: string;
  transport?: typeof fetch;
}): Promise<DeploymentIdentity> {
  assert.equal(
    process.env.GITHUB_TOKEN ?? "",
    "",
    "Application phase cannot receive GitHub authority",
  );
  assert.equal(
    process.env.CLOUDFLARE_API_TOKEN ?? "",
    "",
    "Application phase cannot receive provider authority",
  );
  assert.equal(
    process.env.CLOUDFLARE_ACCOUNT_ID ?? "",
    "",
    "Application phase cannot receive provider authority",
  );
  assertCandidate(input.candidate);
  digest(input.candidateSha256);
  assert.equal(input.observation.workerName, input.observation.cli.workerName);
  assert.equal(input.observation.workerVersionId, input.observation.cli.workerVersionId);
  assert.ok(input.adminToken.length >= 32);
  const target = input.observation.target;
  assertTarget(target);
  const runtime = object(target.operator).runtime;
  if (input.observation.phase === "f") assertPhaseFObservation(input.observation);
  const effectiveDigest = sha256(
    await regularBytes(resolve(input.observation.preparedDirectory, "wrangler.json")),
  );
  let configSha256 = effectiveDigest;
  if (input.observation.phase === "f") {
    const proof = input.observation;
    assert.equal(effectiveDigest, proof.effectiveWranglerSha256);
    assert.equal(proof.cli.sourceCommit, input.candidate.sourceCommit);
    assert.equal(proof.cli.packageVersion, input.candidate.version);
    assert.equal(proof.cli.assetManifestSha256, input.candidate.assetManifestSha256);
    configSha256 = proof.ordinaryWranglerSha256;
  }
  const roles = new RoleContext(string(input.observation.cli.origin), input.adminToken);
  const configuration = await roles.call({
    operationId: "getConfiguration",
    path: {},
    query: {},
    body: undefined,
  });
  assert.equal(canonicalJson(configuration), canonicalJson(runtime));
  const planProvenance = operatorConfirmedFreePlan(target.accountBindingSha256);
  assert.ok(planProvenance, "Operator-confirmed Free plan required");
  const result: DeploymentIdentity = {
    schemaVersion: 1,
    candidateSha256: input.candidateSha256,
    sourceCommit: input.candidate.sourceCommit,
    accountBindingSha256: target.accountBindingSha256,
    slot: target.slot ?? "production",
    workerName: input.observation.workerName,
    origin: string(input.observation.cli.origin),
    workerVersionId: input.observation.workerVersionId,
    deploymentId: input.observation.deploymentId,
    versions: [{ versionId: input.observation.workerVersionId, percentage: 100 }],
    configSha256,
    runtimeConfigSha256: sha256(canonicalJson(configuration)),
    assetManifestSha256: input.candidate.assetManifestSha256,
    publicConfigurationVersion: Number(object(configuration).version),
    planProvenance,
    capabilities: { plan: "free", loaders: false, containers: false },
    backend: "free",
    imageDigest: null,
    checkedAt: new Date().toISOString(),
  };
  assertDeployment(result);
  return result;
}

export async function writeRecoveryArtifactReference(input: {
  intentPath: string;
  kind: RecoveryArtifactKind;
  artifactId: number;
  artifactName: string;
  artifactDigest: string;
  out: string;
}) {
  assert.ok(recoveryArtifactKinds.includes(input.kind));
  const intent = (await readJson(input.intentPath)) as PostCutoverRecoveryIntent;
  assert.equal(intent.kind, "post-cutover-deploy-recovery-intent");
  assert.ok(input.artifactId > 0);
  assert.match(input.artifactDigest, /^sha256:[a-f0-9]{64}$/);
  const prefixes: Record<RecoveryArtifactKind, string> = {
    intent: "post-cutover-recovery-intent",
    "phase-a": "post-cutover-recovery-phase-a",
    reclaim: "post-cutover-recovery-reclaim",
    "phase-b": "post-cutover-recovery-phase-b",
    "phase-f": "post-cutover-recovery-phase-f",
    state: "post-cutover-recovery-selection-state",
    terminal: "post-cutover-recovery-terminal",
  };
  const base = `${prefixes[input.kind]}-${intent.sourceCommit}-${intent.scope}-${intent.runId}-`;
  assert.ok(input.artifactName.startsWith(base));
  const runAttempt = Number(input.artifactName.slice(base.length));
  assert.ok(Number.isSafeInteger(runAttempt) && runAttempt > 0);
  assert.equal(runAttempt, integer(Number(process.env.GITHUB_RUN_ATTEMPT)));
  await saveJson(input.out, {
    runId: intent.runId,
    runAttempt,
    artifactId: input.artifactId,
    artifactName: input.artifactName,
    artifactDigest: input.artifactDigest,
    candidateSha256: intent.candidateSha256,
  } satisfies ArtifactReference);
}

export async function bindRecoveryArtifactReferences(input: {
  directory: string;
  selectionPath?: string;
}) {
  const draftPath = resolve(input.directory, "post-cutover-recovery-draft.json");
  const draft = (await readJson(draftPath)) as PostCutoverRecoveryDraft;
  assert.equal(draft.kind, "post-cutover-deploy-recovery-draft");
  const requiredKinds = recoveryArtifactKinds.filter(
    (kind): kind is Exclude<RecoveryArtifactKind, "state" | "terminal"> =>
      kind !== "state" && kind !== "terminal",
  );
  const references = Object.fromEntries(
    await Promise.all(
      requiredKinds.map(async (kind) => [
        kind,
        artifactReference(await readJson(resolve(input.directory, `artifact-${kind}.json`))),
      ]),
    ),
  ) as Record<Exclude<RecoveryArtifactKind, "state" | "terminal">, ArtifactReference>;
  let stateArtifact: ArtifactReference | undefined;
  try {
    stateArtifact = artifactReference(
      await readJson(resolve(input.directory, "artifact-state.json")),
    );
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
  }
  const selected = (state: RecoveryCheckpointState): ArtifactReference =>
    state === "intent-uploaded"
      ? references.intent
      : state === "phase-a-observed"
        ? references["phase-a"]
        : state === "phase-b-observed"
          ? references["phase-b"]
          : state === "phase-f-observed"
            ? references["phase-f"]
            : references.reclaim;
  draft.checkpoints = draft.checkpoints.map((checkpoint) => ({
    ...checkpoint,
    artifact: selected(checkpoint.state),
  }));
  if (stateArtifact) draft.stateArtifact = stateArtifact;
  assertPostCutoverRecoveryControl(draft, {
    sourceCommit: draft.intent.sourceCommit,
    candidateSha256: draft.intent.candidateSha256,
    scope: draft.intent.scope,
    workerName: draft.intent.workerName,
    backend: "free",
    runId: draft.intent.runId,
    maximumRunAttempt: draft.producer.runAttempt,
  });
  await saveJson(draftPath, draft, false);
  const completionPath = resolve(input.directory, "selection-complete.json");
  const completion = object(await readJson(completionPath));
  assert.equal(completion.schemaVersion, 1);
  assert.equal(completion.recoveryId, draft.intent.recoveryId);
  completion.draftSha256 = sha256(canonicalJson(draft));
  await saveJson(completionPath, completion, false);
  if (input.selectionPath) {
    const selection = object(await readJson(input.selectionPath));
    object(selection.history).recovery = draft;
    await saveJson(input.selectionPath, selection, false);
  }
}

async function authenticateRecoveryProducer(
  receipt: PostCutoverRecoveryReceipt,
  request: ReturnType<typeof githubRequest>,
  currentJob?: DeviceJobObservation,
) {
  const producer = receipt.producer;
  if (currentJob) {
    assert.equal(currentJob.job.name, "operate");
    assert.equal(currentJob.job.completedAt, null);
    assert.notEqual(currentJob.job.id, receipt.producerJobId);
    assert.deepEqual(currentJob.producer, producer);
  }
  assertProducer(producer);
  assert.equal(producer.workflowPath, ".github/workflows/deploy.yml");
  for (const suffix of ["", `/attempts/${producer.runAttempt}`]) {
    const run = object(
      await request(`/repos/${repository}/actions/runs/${producer.runId}${suffix}`),
    );
    assert.equal(run.id, producer.runId);
    assert.equal(run.run_attempt, producer.runAttempt);
    assert.equal(run.workflow_id, producer.workflowId);
    assert.equal(run.head_sha, receipt.intent.sourceCommit);
    assert.equal(run.head_branch, "main");
    assert.equal(run.status, currentJob ? "in_progress" : "completed");
    assert.equal(run.conclusion, currentJob ? null : "success");
    assert.equal(string(run.path).split("@")[0], producer.workflowPath);
  }
  const workflow = object(
    await request(
      `/repos/${repository}/contents/${producer.workflowPath}?ref=${receipt.intent.sourceCommit}`,
    ),
  );
  assert.equal(workflow.encoding, "base64");
  assert.equal(
    sha256(Buffer.from(string(workflow.content, 2_000_000).replaceAll("\n", ""), "base64")),
    producer.workflowSha256,
  );
  const jobs: Record<string, unknown>[] = [];
  for (let page = 1; page <= 20; page++) {
    const listing = object(
      await request(
        `/repos/${repository}/actions/runs/${producer.runId}/attempts/${producer.runAttempt}/jobs?per_page=100&page=${page}`,
      ),
    );
    const total = integer(listing.total_count);
    assert.ok(total <= 2000 && Array.isArray(listing.jobs) && listing.jobs.length <= 100);
    jobs.push(...listing.jobs.map(object));
    if (jobs.length === total) break;
    assert.ok(listing.jobs.length > 0 && page < 20);
  }
  const matches = jobs.filter(
    (job) => job.id === receipt.producerJobId && job.name === "initial-installed-deployment",
  );
  assert.equal(matches.length, 1);
  const job = matches[0];
  assert.ok(job);
  assert.equal(job.status, "completed");
  assert.equal(job.conclusion, "success");
  assert.equal(job.head_sha, receipt.intent.sourceCommit);
  const started = Date.parse(timestamp(job.started_at));
  const completed = Date.parse(timestamp(job.completed_at));
  if (currentJob) assert.ok(completed <= Date.parse(timestamp(currentJob.job.startedAt)));
  for (const reference of [
    ...receipt.checkpoints.flatMap((checkpoint) =>
      checkpoint.artifact ? [checkpoint.artifact] : [],
    ),
    receipt.stateArtifact,
  ]) {
    if (!reference) continue;
    assert.equal(reference.runId, producer.runId);
    assert.equal(reference.runAttempt, producer.runAttempt);
    const artifact = object(
      await request(`/repos/${repository}/actions/artifacts/${reference.artifactId}`),
    );
    assert.equal(artifact.id, reference.artifactId);
    assert.equal(artifact.name, reference.artifactName);
    assert.equal(artifact.digest, reference.artifactDigest);
    assert.equal(artifact.expired, false);
    const lineage = object(artifact.workflow_run);
    assert.equal(lineage.id, producer.runId);
    assert.equal(lineage.head_sha, receipt.intent.sourceCommit);
    const created = Date.parse(timestamp(artifact.created_at));
    assert.ok(created >= started && created <= completed);
  }
  return { started, completed };
}

async function recoveryTerminalReference(
  request: ReturnType<typeof githubRequest>,
  subject: { sourceCommit: string; scope: string; candidateSha256: string },
  producer: Producer,
): Promise<ArtifactReference> {
  const terminalName = `post-cutover-recovery-terminal-${subject.sourceCommit}-${subject.scope}-${producer.runId}-${producer.runAttempt}`;
  const terminalMatches = (await listRecoveryRunArtifacts(request, producer.runId)).filter(
    (artifact) => artifact.name === terminalName,
  );
  assert.equal(terminalMatches.length, 1, "Missing/duplicate dedicated terminal artifact");
  const terminalArtifact = terminalMatches[0];
  assert.ok(terminalArtifact);
  return artifactReference({
    runId: producer.runId,
    runAttempt: producer.runAttempt,
    artifactId: integer(terminalArtifact.id),
    artifactName: terminalName,
    artifactDigest: string(terminalArtifact.digest),
    candidateSha256: subject.candidateSha256,
  });
}

async function readTerminalMember(
  request: ReturnType<typeof githubRequest>,
  reference: ArtifactReference,
) {
  const bytes = await request.verifyArtifact(
    reference,
    "post-cutover-recovery/post-cutover-recovery-receipt.json",
  );
  assert.ok(bytes);
  return canonicalMember(bytes);
}

/** Use the concluded initial job of the same active recover attempt, not the active
 * operate job as the producer of V0. Historical verification still requires success. */
export async function authenticatePerformedRecoveryPhaseF(input: {
  loaded: LoadedDeviceCandidate;
  currentJob: DeviceJobObservation;
  request: ReturnType<typeof githubRequest>;
}) {
  const { loaded, currentJob, request } = input;
  const reference = await recoveryTerminalReference(
    request,
    {
      sourceCommit: loaded.candidate.sourceCommit,
      scope: loaded.candidate.scope,
      candidateSha256: loaded.hash,
    },
    currentJob.producer,
  );
  const receipt = await readTerminalMember(request, reference);
  assertPostCutoverRecoveryReceipt(receipt);
  assert.equal(receipt.intent.sourceCommit, loaded.candidate.sourceCommit);
  assert.equal(receipt.intent.scope, loaded.candidate.scope);
  assert.equal(receipt.intent.candidateSha256, loaded.hash);
  const phaseF = await authenticateRecoveryArtifacts(receipt, request, reference, currentJob);
  return { receipt, phaseF };
}

export async function authenticatePostCutoverRecoveryArtifacts(input: {
  receipt: PostCutoverRecoveryReceipt;
  request?: ReturnType<typeof githubRequest>;
}) {
  return authenticateRecoveryArtifacts(
    input.receipt,
    input.request ?? githubRequest(process.env.GITHUB_TOKEN),
  );
}

async function authenticateRecoveryArtifacts(
  receipt: PostCutoverRecoveryReceipt,
  request: ReturnType<typeof githubRequest>,
  currentTerminal?: ArtifactReference,
  currentJob?: DeviceJobObservation,
): Promise<PhaseFObservation> {
  assertPostCutoverRecoveryReceipt(receipt);
  const producerWindow = await authenticateRecoveryProducer(receipt, request, currentJob);
  const terminalReference =
    currentTerminal ?? (await recoveryTerminalReference(request, receipt.intent, receipt.producer));
  const savedTerminal = object(
    await request(`/repos/${repository}/actions/artifacts/${terminalReference.artifactId}`),
  );
  assert.equal(savedTerminal.id, terminalReference.artifactId);
  assert.equal(savedTerminal.name, terminalReference.artifactName);
  assert.equal(savedTerminal.digest, terminalReference.artifactDigest);
  assert.equal(savedTerminal.expired, false);
  const terminalLineage = object(savedTerminal.workflow_run);
  assert.equal(terminalLineage.id, receipt.producer.runId);
  assert.equal(terminalLineage.head_sha, receipt.intent.sourceCommit);
  const terminalCreated = Date.parse(timestamp(savedTerminal.created_at));
  assert.ok(
    terminalCreated >= producerWindow.started && terminalCreated <= producerWindow.completed,
  );
  assert.deepEqual(await readTerminalMember(request, terminalReference), receipt);
  assert.ok(receipt.stateArtifact);
  const stateStatusBytes = await request.verifyArtifact(
    receipt.stateArtifact,
    "post-cutover-recovery/recovery-status.json",
  );
  const stateDraftBytes = await request.verifyArtifact(
    receipt.stateArtifact,
    "post-cutover-recovery/post-cutover-recovery-draft.json",
  );
  assert.ok(stateStatusBytes && stateDraftBytes);
  const stateStatus = canonicalMember(stateStatusBytes);
  assert.equal(stateStatus.stage, "selection-complete");
  assert.equal(stateStatus.terminal, false);
  assert.equal(
    stateStatus.statusSha256,
    sha256(
      canonicalJson({
        recoveryId: stateStatus.recoveryId,
        terminal: stateStatus.terminal,
        checkpoints: stateStatus.checkpoints,
        stage: stateStatus.stage,
      }),
    ),
  );
  const stateDraft = canonicalMember(stateDraftBytes);
  const { stateArtifact: _stateArtifact, ...expectedStateDraft } = receipt;
  const { device: _device, ...withoutDevice } = expectedStateDraft;
  const normalizedDraft = {
    ...withoutDevice,
    kind: "post-cutover-deploy-recovery-draft",
    capacity: {
      afterReclaim: receipt.capacity.afterReclaim,
      stableAgent: receipt.capacity.stableAgent,
      selection: receipt.capacity.selection,
    },
    checkpoints: receipt.checkpoints.filter((checkpoint) => checkpoint.state !== "terminal"),
  };
  assert.deepEqual(stateDraft, normalizedDraft);
  const byState = new Map(receipt.checkpoints.map((checkpoint) => [checkpoint.state, checkpoint]));
  const member = async (state: RecoveryCheckpointState, name: string) => {
    const checkpoint = byState.get(state);
    assert.ok(checkpoint?.artifact);
    const bytes = await request.verifyArtifact(checkpoint.artifact, name);
    assert.ok(bytes);
    return canonicalMember(bytes);
  };
  assert.deepEqual(await member("intent-uploaded", "recovery-intent.json"), receipt.intent);
  const phaseA = await member("phase-a-observed", "phase-a-checkpoint.json");
  assert.equal(phaseA.recoveryId, receipt.intent.recoveryId);
  assert.equal(phaseA.workerVersionId, receipt.phases.a.workerVersionId);
  assert.equal(phaseA.deploymentId, receipt.phases.a.deploymentId);
  assert.equal(
    phaseA.providerVersionSha256,
    byState.get("phase-a-observed")?.providerVersionSha256,
  );
  assert.equal(phaseA.providerConfigSha256, byState.get("phase-a-observed")?.providerConfigSha256);
  assert.deepEqual(
    await member("phase-a-observed", "pre-deploy-custody.json"),
    receipt.preDeployCustody,
  );
  const reclaim = await member("control-released", "reclaim-checkpoint.json");
  assert.deepEqual(reclaim.reclaim, receipt.reclaim);
  const phaseB = await member("phase-b-observed", "phase-b-checkpoint.json");
  assert.equal(phaseB.recoveryId, receipt.intent.recoveryId);
  assert.equal(phaseB.phase, "b");
  assert.equal(phaseB.state, "phase-b-provider-observed");
  assert.equal(phaseB.workerVersionId, receipt.phases.b.workerVersionId);
  assert.equal(phaseB.deploymentId, receipt.phases.b.deploymentId);
  assert.equal(
    phaseB.providerVersionSha256,
    byState.get("phase-b-observed")?.providerVersionSha256,
  );
  assert.equal(phaseB.providerConfigSha256, byState.get("phase-b-observed")?.providerConfigSha256);
  const phaseF = await readAuthenticatedPhaseFCheckpoint(receipt, request);

  const candidateBytes = await request.verifyArtifact(
    receipt.intent.historical.candidate,
    "candidate.json",
  );
  assert.ok(candidateBytes);
  const candidate = JSON.parse(candidateBytes.toString("utf8")) as CandidateManifest;
  assertCandidate(candidate);
  assert.equal(candidateBytes.toString("utf8"), `${canonicalJson(candidate)}\n`);
  assert.equal(sha256(candidateBytes), receipt.intent.historical.candidate.candidateSha256);
  await verifyHistoricalCandidateProducer(candidate, receipt.intent.historical.candidate, request);
  const ownership = await readHistoricalSelectionOwnershipArtifacts(
    {
      loaded: { candidate, hash: receipt.intent.historical.candidate.candidateSha256 },
      currentSourceCommit: receipt.intent.sourceCommit,
      ownership: receipt.intent.historical.ownership,
      custody: receipt.intent.historical.custody,
    },
    request,
  );
  assert.equal(ownership.ownership.sha256, receipt.intent.historical.ownershipSha256);
  assert.equal(ownership.custody.sha256, receipt.intent.historical.custodySha256);
  const historicalJobs = await jobsForRun(request);
  const failedJob = exactHistoricalJob(
    historicalJobs,
    exactHistorical.failedDeploymentJobId,
    "initial-installed-deployment",
  );
  const cleanupJob = exactHistoricalJob(
    historicalJobs,
    exactHistorical.cleanupJobId,
    "live-device-cleanup",
  );
  await authenticateArtifactWindow(request, receipt.intent.historical.cutover, failedJob);
  await authenticateArtifactWindow(request, receipt.intent.historical.cleanup, cleanupJob);
  const cutover = await readHistoricalCutoverArtifacts(request, receipt.intent.historical.cutover);
  assert.equal(
    sha256(canonicalJson(cutover.receipt)),
    receipt.intent.historical.cutoverReceiptSha256,
  );
  assert.deepEqual(cutover.receipt, receipt.historicalCutover);
  const cleanupBytes = await request.verifyArtifact(
    receipt.intent.historical.cleanup,
    "selection-cleanup.json",
  );
  assert.ok(cleanupBytes);
  assert.equal(sha256(cleanupBytes), receipt.intent.historical.cleanupSha256);
  const cleanup = canonicalMember(cleanupBytes);
  assert.deepEqual(cleanup.body, object(receipt.intent.historicalAuthority).cleanup);
  return phaseF;
}

/** Resolve the closed F member using the authenticated terminal receipt's exact reference. */
export async function readAuthenticatedPhaseFCheckpoint(
  receipt: PostCutoverRecoveryReceipt,
  request: ReturnType<typeof githubRequest>,
): Promise<PhaseFObservation> {
  assertPostCutoverRecoveryReceipt(receipt);
  const pin = receipt.checkpoints.find(({ state }) => state === "phase-f-observed");
  assert.ok(pin?.artifact);
  assert.equal(pin.artifact.candidateSha256, receipt.intent.candidateSha256);
  const name = "phase-f-checkpoint.json";
  const archive = await request.verifyArtifactMembers(pin.artifact, { [name]: 1_048_576 });
  assert.deepEqual(archive.names, [name]);
  const bytes = archive.members[name];
  assert.ok(bytes);
  const proof: unknown = canonicalMember(bytes);
  assertPhaseFObservation(proof);
  const {
    intent,
    phases: { f },
  } = receipt;
  assert.equal(proof.recoveryId, intent.recoveryId);
  assert.deepEqual(proof.target, intent.target);
  assert.equal(proof.workerName, f.workerName);
  assert.equal(proof.workerVersionId, f.workerVersionId);
  assert.equal(proof.deploymentId, f.deploymentId);
  assert.equal(proof.ordinaryWranglerSha256, f.configSha256);
  assert.equal(proof.providerVersionSha256, pin.providerVersionSha256);
  assert.equal(proof.providerConfigSha256, pin.providerConfigSha256);
  assert.equal(proof.recordedAt, pin.recordedAt);
  assert.equal(proof.cli.sourceCommit, f.sourceCommit);
  assert.equal(proof.cli.assetManifestSha256, f.assetManifestSha256);
  assert.equal(proof.cli.configSha256, f.runtimeConfigSha256);
  assert.equal(proof.cli.workerName, f.workerName);
  assert.equal(proof.cli.workerVersionId, f.workerVersionId);
  assert.equal(proof.cli.origin, f.origin);
  return proof;
}

export async function writeRecoveryStatus(input: { directory: string; out: string }) {
  const intent = (await readJson(
    resolve(input.directory, "recovery-intent.json"),
  )) as PostCutoverRecoveryIntent;
  const checkpoints: string[] = [];
  for (const name of [
    "phase-a-checkpoint.json",
    "reclaim-checkpoint.json",
    "phase-b-checkpoint.json",
    "phase-f-checkpoint.json",
    "selection-partial.json",
    "post-cutover-recovery-draft.json",
    "selection-complete.json",
    "post-cutover-recovery-receipt.json",
    "artifact-terminal.json",
  ]) {
    try {
      await readJson(resolve(input.directory, name));
      checkpoints.push(name);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
    }
  }
  const terminal =
    checkpoints.includes("post-cutover-recovery-receipt.json") &&
    checkpoints.includes("artifact-terminal.json");
  const stage = terminal
    ? "terminal"
    : checkpoints.includes("selection-complete.json")
      ? "selection-complete"
      : checkpoints.includes("phase-f-checkpoint.json")
        ? "phase-f-provider-observed"
        : checkpoints.includes("selection-partial.json")
          ? "application-selection-complete"
          : checkpoints.includes("phase-b-checkpoint.json")
            ? "phase-b-provider-observed"
            : checkpoints.includes("reclaim-checkpoint.json")
              ? "reclaim-complete"
              : checkpoints.includes("phase-a-checkpoint.json")
                ? "phase-a-provider-observed"
                : "intent-authenticated";
  const authenticated = { recoveryId: intent.recoveryId, terminal, checkpoints, stage };
  await saveJson(input.out, {
    schemaVersion: 1,
    ...authenticated,
    statusSha256: sha256(canonicalJson(authenticated)),
  });
}

export async function executeFailedWorkspaceReclaim(input: {
  installationPath: string;
  intentPath: string;
  phaseACheckpointPath: string;
  targetPath: string;
  out: string;
}) {
  assert.equal(process.env.GITHUB_TOKEN ?? "", "", "Reclaim cannot receive GitHub authority");
  recoveryIntentEnvironment();
  const local = await loadLiveDeviceInstallation(input.installationPath);
  const { admin } = assertApplicationAuthorityOnly();
  assert.ok(local.recovery);
  assert.equal(local.recovery.path, resolve(input.intentPath));
  const loaded = local.loaded;
  const intent = local.recovery.intent;
  let retained: Record<string, unknown> | undefined;
  try {
    retained = object(await readJson(input.out));
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
  }
  const phaseA = object(await readJson(input.phaseACheckpointPath));
  assert.equal(phaseA.state, "phase-a-observed");
  assert.equal(phaseA.recoveryId, intent.recoveryId);
  const target = await readJson(input.targetPath);
  assertTarget(target);
  const origin = string(object(object(target.operator).deployment).origin);
  const roles = new RoleContext(origin, admin);
  const phaseADeployment = await completeRecoveryProviderPhase({
    candidate: loaded.candidate,
    candidateSha256: loaded.hash,
    observation: {
      schemaVersion: 1,
      state: "phase-a-provider-observed",
      recoveryId: intent.recoveryId,
      phase: "a",
      workerName: string(phaseA.workerName),
      workerVersionId: string(phaseA.workerVersionId),
      deploymentId: string(phaseA.deploymentId),
      providerConfigSha256: digest(phaseA.providerConfigSha256),
      providerVersionSha256: digest(phaseA.providerVersionSha256),
      preparedDirectory: string(phaseA.preparedDirectory, 4096),
      target: phaseA.target as TargetDescriptor,
      cli: {
        workerName: string(phaseA.workerName),
        origin,
        targets: [origin],
        workerVersionId: string(phaseA.workerVersionId),
        sourceCommit: loaded.candidate.sourceCommit,
        packageVersion: loaded.candidate.version,
        assetManifestSha256: loaded.candidate.assetManifestSha256,
        configSha256: sha256(canonicalJson(object(object(phaseA.target).operator).runtime)),
      },
      recordedAt: string(phaseA.recordedAt),
    },
    adminToken: admin,
  });
  const before = await roles.call({
    operationId: "getUsage",
    path: {},
    query: {},
    body: undefined,
  });
  const receipt = await roles.call({
    operationId: "reclaimFailedWorkspaceInitialization",
    path: {},
    query: {},
    body: intent.reclaim.input,
  });
  const replay = await roles.call({
    operationId: "reclaimFailedWorkspaceInitialization",
    path: {},
    query: {},
    body: intent.reclaim.input,
  });
  assert.deepEqual(replay, receipt, "Reclaim receipt must be an authenticated idempotent replay");
  const after = await roles.call({ operationId: "getUsage", path: {}, query: {}, body: undefined });
  assert.equal(receipt.authorityDigest, intent.reclaim.deployedDigest);
  assert.equal(receipt.reclaimRequestId, intent.reclaim.input.reclaimRequestId);
  assert.match(receipt.historicalPrincipalId, /^bootstrap_[a-f0-9]{32}$/);
  assert.equal(
    receipt.requestKey,
    `create:${receipt.historicalPrincipalId}:${intent.reclaim.input.createRequest.requestId}`,
  );
  assert.ok(receipt.state === "absent" || receipt.state === "reclaimed");
  if (receipt.state === "absent") {
    assert.equal(receipt.observation, "absent");
    assert.equal(receipt.workspaceId, undefined);
    assert.equal(receipt.workspaceTombstoneId, undefined);
  } else {
    assert.ok(receipt.workspaceId);
    assert.ok(receipt.workspaceTombstoneId);
  }
  assert.ok(
    after.reservedBytes === releaseCapacityBytes.control ||
      after.reservedBytes === releaseCapacityBytes.control + releaseCapacityBytes.agent,
  );
  if (retained) {
    assert.equal(retained.recoveryId, intent.recoveryId);
    assert.deepEqual(retained.reclaim, receipt);
    assert.equal(object(retained.capacity).after, after.reservedBytes);
    assert.deepEqual(retained.deployment, phaseADeployment);
    return;
  }
  assert.ok(before.reservedBytes >= after.reservedBytes);
  const recordedAt = new Date().toISOString();
  await saveJson(input.out, {
    schemaVersion: 1,
    recoveryId: intent.recoveryId,
    reclaim: receipt,
    deployment: phaseADeployment,
    capacity: { before: before.reservedBytes, after: after.reservedBytes },
    checkpoints: [
      {
        state: "reclaim-intent-persisted",
        recordedAt,
        evidenceSha256: recoveryCheckpointEvidenceSha256("reclaim-intent-persisted", {
          intent: intent as unknown as Record<string, unknown>,
        }),
      },
      ...(receipt.workspaceTombstoneId
        ? [
            {
              state: "workspace-tombstoned" as const,
              recordedAt,
              evidenceSha256: recoveryCheckpointEvidenceSha256("workspace-tombstoned", {
                intent: intent as unknown as Record<string, unknown>,
                reclaim: receipt as unknown as Record<string, unknown>,
              }),
            },
          ]
        : []),
      {
        state: "control-released",
        recordedAt,
        evidenceSha256: recoveryCheckpointEvidenceSha256("control-released", {
          intent: intent as unknown as Record<string, unknown>,
          reclaim: receipt as unknown as Record<string, unknown>,
          capacity: { afterReclaim: after.reservedBytes },
        }),
      },
    ],
  });
}

export function assertOrdinaryRecoveryMigrations(migrations: unknown): void {
  assertPreparedCutoverMigrations(migrations, cutoverReleaseTag, "forbid");
}

export function assertPostCutoverRecoveryReceipt(
  value: unknown,
  expected?: {
    sourceCommit: string;
    candidateSha256: string;
    scope: string;
    workerName: string;
  },
): asserts value is PostCutoverRecoveryReceipt {
  const receipt = object(value) as unknown as PostCutoverRecoveryReceipt;
  assertPostCutoverRecoveryControl(receipt, {
    sourceCommit: expected?.sourceCommit ?? receipt.intent.sourceCommit,
    candidateSha256: expected?.candidateSha256 ?? receipt.intent.candidateSha256,
    scope: expected?.scope ?? receipt.intent.scope,
    workerName: expected?.workerName ?? receipt.intent.workerName,
    backend: "free",
    runId: receipt.intent.runId,
    maximumRunAttempt: receipt.producer.runAttempt,
    terminal: true,
  });
  assert.equal(receipt.schemaVersion, 2);
  assert.equal(receipt.kind, "post-cutover-deploy-recovery-receipt");
  assert.equal(receipt.intent.kind, "post-cutover-deploy-recovery-intent");
  assertCutoverReceipt(receipt.historicalCutover);
  assertReceiptMatchesCustody(receipt.historicalCutover, receipt.preDeployCustody);
  for (const phase of [receipt.phases.a, receipt.phases.b, receipt.phases.f]) {
    assertDeployment(phase);
    assert.equal(phase.sourceCommit, receipt.intent.sourceCommit);
    assert.equal(phase.candidateSha256, receipt.intent.candidateSha256);
    assert.equal(phase.workerName, receipt.intent.workerName);
  }
  assert.equal(
    receipt.capacity.stableAgent,
    releaseCapacityBytes.control + releaseCapacityBytes.agent,
  );
  assert.equal(
    receipt.capacity.selection,
    releaseCapacityBytes.control +
      releaseCapacityBytes.agent +
      releaseCapacityBytes.selectionWorkspace,
  );
  assert.equal(receipt.capacity.device, releaseCapacityBytes.admission);
  assert.ok(
    receipt.capacity.afterReclaim === releaseCapacityBytes.control ||
      receipt.capacity.afterReclaim === releaseCapacityBytes.control + releaseCapacityBytes.agent,
  );
  assert.equal(receipt.reclaim.authorityDigest, receipt.intent.reclaim.deployedDigest);
  assert.deepEqual(
    receipt.checkpoints.map((checkpoint) => checkpoint.state),
    [
      "intent-uploaded",
      "phase-a-observed",
      "reclaim-intent-persisted",
      ...(receipt.reclaim.workspaceTombstoneId ? ["workspace-tombstoned" as const] : []),
      "control-released",
      "phase-b-observed",
      "phase-f-observed",
      "terminal",
    ],
  );
  assert.equal(
    new Set(receipt.checkpoints.map((checkpoint) => checkpoint.state)).size,
    receipt.checkpoints.length,
  );
  if (expected) {
    assert.equal(receipt.intent.sourceCommit, expected.sourceCommit);
    assert.equal(receipt.intent.candidateSha256, expected.candidateSha256);
    assert.equal(receipt.intent.scope, expected.scope);
    assert.equal(receipt.intent.workerName, expected.workerName);
  }
  assert.equal(canonicalJson(receipt).includes("Bearer "), false);
  assert.equal(Object.hasOwn(receipt, "token"), false);
}

if (import.meta.main) {
  try {
    const args = cliArgs();
    const operation = process.argv[2];
    if (operation === "descriptor") {
      const descriptor = JSON.parse(string(process.env.FORTIPI_POST_CUTOVER_RECOVERY, 4096));
      assertPostCutoverRecoveryDescriptor(descriptor);
      await saveJson(string(args.out), descriptor);
    } else if (operation === "preflight")
      await persistPostCutoverRecoveryIntent({
        candidatePath: string(args.candidate),
        descriptorPath: string(args.recovery),
        targetPath: string(args.target),
        proofsPath: string(args.proofs),
        confirmation: string(args.confirm),
        out: string(args.out),
      });
    else if (operation === "custody")
      await authenticateCurrentV5Custody({
        intentPath: string(args.intent),
        historicalCutoverPath: string(args.cutover),
        targetPath: string(args.target),
        out: string(args.out),
      });
    else if (operation === "phase-a")
      await deployRecoveryPhaseA({
        installationPath: string(args.installation),
        intentPath: string(args.intent),
        custodyPath: string(args.custody),
        targetPath: string(args.target),
        out: string(args.out),
      });
    else if (operation === "provider-phase") {
      assert.ok(args.phase === "b" || args.phase === "f");
      await deployRecoveryProviderPhase({
        phase: args.phase,
        installationPath: string(args.installation),
        intentPath: string(args.intent),
        previousPath: string(args.previous),
        out: string(args.out),
      });
    } else if (operation === "artifact-reference")
      await writeRecoveryArtifactReference({
        intentPath: string(args.intent),
        kind: string(args.kind) as RecoveryArtifactKind,
        artifactId: integer(Number(args["artifact-id"])),
        artifactName: string(args["artifact-name"]),
        artifactDigest: string(args["artifact-digest"]),
        out: string(args.out),
      });
    else if (operation === "intent-digest")
      await freezeRecoveryIntentDigest({
        intentPath: string(args.intent),
        githubEnvironmentPath: string(args["github-environment"]),
      });
    else if (operation === "intent-environment")
      await publishRecoveryIntentEnvironment({
        intentPath: string(args.intent),
        referencePath: string(args.reference),
        githubEnvironmentPath: string(args["github-environment"]),
      });
    else if (operation === "bind-artifacts")
      await bindRecoveryArtifactReferences({
        directory: string(args.directory),
        ...(args.selection ? { selectionPath: string(args.selection) } : {}),
      });
    else if (operation === "status")
      await writeRecoveryStatus({
        directory: string(args.directory),
        out: string(args.out),
      });
    else if (operation === "reclaim")
      await executeFailedWorkspaceReclaim({
        installationPath: string(args.installation),
        intentPath: string(args.intent),
        phaseACheckpointPath: string(args["phase-a"]),
        targetPath: string(args.target),
        out: string(args.out),
      });
    else throw new Error(failure);
  } catch {
    process.stderr.write(`${failure}.\n`);
    process.exitCode = 1;
  }
}
