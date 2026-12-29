import assert from "node:assert/strict";
import { mkdir, open, writeFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { verifyPrepared } from "../packages/fortipi-cli/dist/assets.js";
import {
  assertDeviceEvidenceData,
  type DeviceEvidenceData,
} from "../tests/clients/device-observer.ts";
import {
  type DeviceContinuityA,
  type DeviceContinuityBObservation,
  type DeviceContinuitySeed,
  type DeviceJobRead,
  runDeviceContinuityA,
  runDeviceContinuityB,
} from "../tests/clients/live-device.ts";
import { type IssuedRole, RoleContext } from "../tests/clients/roles.ts";
import {
  assertApplicationAuthorityOnly,
  assertProviderAuthorityOnly,
  assertTokenFreeAuthority,
} from "./credential-authority.ts";
import {
  assertApplicationDeploymentCheckpoint,
  authenticateApplicationDeployment,
  cloudflareRequest,
  observeDeployment,
  type TargetDescriptor,
} from "./deploy-smoke.ts";
import { projectUnsplitRollout } from "./deployment-observation.ts";
import {
  authenticateHistoricalOperateArtifact,
  authorizeCurrentDeviceJob,
  type CurrentDeviceJobContext,
  currentDeviceJobContext,
  type DeviceJob,
  type DeviceJobObservation,
  type DevicePhase,
  type DevicePhaseArtifact,
  type DevicePhaseMetadata,
  deviceTargetIdentitySha256,
  type LoadedDeviceCandidate,
  readDeviceCustodyArtifact,
  readDeviceOwnershipArtifact,
  readDevicePhaseArtifact,
  readSelectionCleanupArtifact,
} from "./device-phase-artifacts.ts";
import {
  allocateLiveDeviceReadRole,
  allocateLiveDeviceRoles,
  assertLiveDeviceOwnership,
  cleanupLiveDeviceRoles,
  type LiveDeviceCleanup,
  type LiveDeviceOwnership,
} from "./live-device-allocation.ts";
import {
  type LiveDeviceCustodyEnvelope,
  type LiveDeviceCustodyFrame,
  openLiveDeviceRole,
  sealLiveDeviceRole,
} from "./live-device-custody.ts";
import {
  installLiveDeviceCandidate,
  loadLiveDeviceInstallation,
  loadLiveDeviceInstallationForAuthorization,
} from "./live-device-installation.ts";
import { assertCutoverReceipt, type CutoverReceipt } from "./live-infrastructure-identity.ts";
import {
  authenticateOriginalLiveArchive,
  canonicalLiveJson,
  inventoriedLiveMember,
  readOriginalLiveRollout,
} from "./original-live-rollout.ts";
import type {
  PostCutoverRecoveryDraft,
  PostCutoverRecoveryReceipt,
} from "./post-cutover-deploy-recovery.ts";
import {
  assertPostCutoverRecoveryControl,
  recoveryCheckpointEvidenceSha256,
} from "./post-cutover-recovery-evidence.ts";
import {
  assertReleaseResourceCrossBinding,
  releaseCapacityBytes,
  releaseWorkspaceCreateBody,
  stableReleaseAgentRequestId,
} from "./release-resource-identities.ts";
import {
  type ArtifactReference,
  assertDeployment,
  assertProducer,
  canonicalJson,
  cliArgs,
  type DeploymentIdentity,
  freshness,
  githubRequest,
  integer,
  inventory,
  object,
  REPOSITORY,
  readJson,
  readProofBundle,
  regularBytes,
  saveJson,
  sha256,
  string,
} from "./verify-release-gates.ts";

const stable = ({ checkedAt: _time, ...identity }: DeploymentIdentity) => identity;
const maximum = 1_048_576;
const recoveryFile = "post-cutover-recovery-receipt.json";
const historicalInputFile = "original-live-input.json";
async function durableExclusive(path: string, data: Buffer): Promise<void> {
  const file = await open(path, "wx", 0o600);
  try {
    await file.writeFile(data);
    await file.sync();
  } finally {
    await file.close();
  }
  const directory = await open(dirname(path), "r");
  try {
    await directory.sync();
  } finally {
    await directory.close();
  }
}
type Setup = Awaited<ReturnType<typeof setup>>;
async function setup(installationPath: string, expected: DeviceJob) {
  const local = await loadLiveDeviceInstallation(installationPath);
  const { loaded, context, job } = local;
  assert.equal(context.job, expected);
  const prepared = await verifyPrepared(local.installed.prepared);
  assert.equal(prepared.sourceCommit, loaded.candidate.sourceCommit);
  assert.equal(prepared.assetManifestSha256, loaded.candidate.assetManifestSha256);
  assert.deepEqual(prepared.operator, local.target.operator);
  return {
    ...local,
    loaded,
    context,
    job,
    mode: context.operation === "verify" ? ("verify-existing" as const) : ("perform" as const),
  };
}
async function applicationAuthority(_state: Setup) {
  return assertApplicationAuthorityOnly().admin;
}
async function providerAuthority(state: Setup) {
  const provider = assertProviderAuthorityOnly();
  assert.ok(
    /^[a-f0-9]{32}$/.test(provider.account) &&
      sha256(provider.account) === state.target.accountBindingSha256,
  );
  return provider;
}
async function observeProvider(state: Setup, cli: unknown) {
  const provider = await providerAuthority(state);
  const read = cloudflareRequest(
    provider.account,
    state.target.accountBindingSha256,
    provider.token,
  );
  const current = await observeDeployment(
    state.loaded.candidate,
    state.loaded.hash,
    state.target,
    state.installed.prepared,
    cli,
    read,
  );
  if (state.mode === "verify-existing") {
    const active = projectUnsplitRollout(
      await read(`/workers/scripts/${encodeURIComponent(current.workerName)}/deployments`),
    );
    assert.equal(active?.workerVersionId, current.workerVersionId, "Device rollout changed");
    assert.equal(active?.deploymentId, current.deploymentId, "Device rollout changed");
  }
  return current;
}
async function authenticateApplication(state: Setup, deployment: DeploymentIdentity) {
  const admin = await applicationAuthority(state);
  const checkpoint = await authenticateApplicationDeployment(deployment, state.target, admin);
  assertApplicationDeploymentCheckpoint(checkpoint, deployment);
  return admin;
}
function name(
  prefix: string,
  loaded: LoadedDeviceCandidate,
  context: Pick<CurrentDeviceJobContext, "runId" | "runAttempt">,
) {
  return `${prefix}-${loaded.candidate.sourceCommit}-${loaded.candidate.scope}-${context.runId}-${context.runAttempt}`;
}
export async function findReference(
  prefix: string,
  loaded: LoadedDeviceCandidate,
  context: CurrentDeviceJobContext,
  expectedId?: number,
  allowPriorAttempts = false,
): Promise<ArtifactReference> {
  const request = githubRequest(process.env.GITHUB_TOKEN);
  const selected: { artifact: Record<string, unknown>; runAttempt: number }[] = [];
  const exactName = name(prefix, loaded, context);
  const attemptPrefix = `${prefix}-${loaded.candidate.sourceCommit}-${loaded.candidate.scope}-${context.runId}-`;
  for (let page = 1; page <= 20; page++) {
    const listing = object(
      await request(
        `/repos/${REPOSITORY}/actions/runs/${context.runId}/artifacts?per_page=100&page=${page}`,
      ),
    );
    assert.ok(Array.isArray(listing.artifacts) && listing.artifacts.length <= 100);
    const total = integer(listing.total_count);
    assert.ok(total <= 2000);
    for (const artifact of listing.artifacts.map(object)) {
      const artifactName = string(artifact.name);
      if (!allowPriorAttempts) {
        if (artifactName === exactName) selected.push({ artifact, runAttempt: context.runAttempt });
        continue;
      }
      if (!artifactName.startsWith(attemptPrefix)) continue;
      const runAttempt = Number(artifactName.slice(attemptPrefix.length));
      if (Number.isSafeInteger(runAttempt) && runAttempt >= 1 && runAttempt <= context.runAttempt)
        selected.push({ artifact, runAttempt });
    }
    if (page * 100 >= total) break;
    assert.ok(page < 20);
  }
  assert.ok(selected.length > 0, "One exact phase artifact required");
  selected.sort((left, right) => right.runAttempt - left.runAttempt);
  const chosen = selected[0];
  assert.ok(chosen);
  assert.equal(
    selected.filter((row) => row.runAttempt === chosen.runAttempt).length,
    1,
    "One exact phase artifact required",
  );
  const artifact = chosen.artifact;
  const artifactId = integer(artifact.id);
  if (expectedId !== undefined) assert.equal(artifactId, expectedId);
  assert.equal(artifact.expired, false);
  const artifactDigest = string(artifact.digest);
  assert.match(artifactDigest, /^sha256:[a-f0-9]{64}$/);
  return {
    runId: context.runId,
    runAttempt: chosen.runAttempt,
    artifactId,
    artifactName: string(artifact.name),
    artifactDigest,
    candidateSha256: loaded.hash,
  };
}
function payload(phase: DevicePhaseArtifact, path: string) {
  const result = phase.payloads[path];
  assert.ok(result);
  return result.data;
}
export async function initial(
  loaded: LoadedDeviceCandidate,
  context: CurrentDeviceJobContext,
  allowPriorAttempts = false,
) {
  const reference = await findReference(
    "deployment-initial",
    loaded,
    context,
    undefined,
    allowPriorAttempts,
  );
  // Bootstrap an expected identity as DATA, then authenticate the entire phase.
  // It authorizes no provider/role operation; fresh provider observation follows.
  const bytes = await githubRequest(process.env.GITHUB_TOKEN).verifyArtifact(
    reference,
    "deployment.json",
  );
  assert.ok(bytes && bytes.length <= maximum);
  const deployment: unknown = JSON.parse(bytes.toString("utf8"));
  assertDeployment(deployment);
  const input = {
    loaded,
    phase: "initial" as const,
    mode: context.operation === "verify" ? ("verify-existing" as const) : ("perform" as const),
    reference,
    context: { mode: "current" as const, current: context },
    deployment,
    expectedLinks: {},
  };
  const artifact = await readDevicePhaseArtifact(input, githubRequest(process.env.GITHUB_TOKEN));
  const ownership = payload(artifact, "ownership.json");
  assertLiveDeviceOwnership(ownership);
  assert.equal(ownership.state, "ready");
  assert.equal(ownership.sourceCommit, loaded.candidate.sourceCommit);
  assert.equal(ownership.candidateSha256, loaded.hash);
  assert.deepEqual(stable(ownership.deployment), stable(deployment));
  const seeded = object(payload(artifact, "seed.json"));
  assert.equal(seeded.schemaVersion, 1);
  const seed = object(seeded.seed) as unknown as DeviceContinuitySeed;
  return {
    artifact,
    input,
    ownership,
    seed,
    history: seeded.history as DeviceEvidenceData | undefined,
    cli: payload(artifact, "deployment.cli.json"),
    deployment,
  };
}
function assertCurrentRecoveryReceipt(
  receipt: PostCutoverRecoveryReceipt,
  state: Setup,
  deployment: DeploymentIdentity,
) {
  assert.equal(state.context.operation, "recover");
  assertPostCutoverRecoveryControl(receipt, {
    sourceCommit: state.loaded.candidate.sourceCommit,
    candidateSha256: state.loaded.hash,
    scope: state.loaded.candidate.scope,
    workerName: deployment.workerName,
    backend: deployment.backend,
    runId: state.job.producer.runId,
    maximumRunAttempt: state.job.producer.runAttempt,
    terminal: true,
  });
}

async function terminalRecoveryReceipt(
  recovery: PostCutoverRecoveryDraft,
  current: DeploymentIdentity,
  device: Pick<LiveDeviceOwnership, "state" | "agentId" | "deviceWorkspaceId" | "deployment">,
): Promise<PostCutoverRecoveryReceipt> {
  assert.equal(device.state, "ready");
  assert.ok(device.agentId && device.deviceWorkspaceId);
  assert.deepEqual(stable(device.deployment), stable(current));
  const terminalCapacity = {
    ...recovery.capacity,
    device: releaseCapacityBytes.admission,
  };
  const terminalDevice = {
    agentId: device.agentId,
    workspaceId: device.deviceWorkspaceId,
  };
  const receipt: PostCutoverRecoveryReceipt = {
    ...recovery,
    kind: "post-cutover-deploy-recovery-receipt",
    capacity: terminalCapacity,
    device: terminalDevice,
    checkpoints: [
      ...recovery.checkpoints,
      {
        state: "terminal",
        recordedAt: new Date().toISOString(),
        evidenceSha256: recoveryCheckpointEvidenceSha256("terminal", {
          intent: recovery.intent as unknown as Record<string, unknown>,
          phases: recovery.phases,
          reclaim: recovery.reclaim as unknown as Record<string, unknown>,
          capacity: terminalCapacity,
          device: terminalDevice,
        }),
        deployment: current,
      },
    ],
  };
  return receipt;
}

export async function reconstructRecoveryTerminalDevice(input: {
  roles: Pick<RoleContext, "call">;
  candidateSha256: string;
  selection: { agentId: string; workspaceId: string; model: unknown };
}) {
  const agent = object(
    await input.roles.call({
      operationId: "describeAgent",
      path: { agentId: input.selection.agentId },
      query: {},
      body: undefined,
    }),
  );
  assert.equal(agent.agentId, input.selection.agentId);
  assert.equal(agent.name, "selection-acceptance");
  assert.deepEqual(agent.model, input.selection.model);
  const expected = releaseWorkspaceCreateBody(input.candidateSha256, "deviceWorkspace").config;
  const workspaces: Record<string, unknown>[] = [];
  const cursors = new Set<string>();
  let pageToken: string | undefined;
  do {
    const page = object(
      await input.roles.call({
        operationId: "listWorkspaces",
        path: {},
        query: { limit: 100, ...(pageToken ? { pageToken } : {}) },
        body: undefined,
      }),
    );
    assert.ok(Array.isArray(page.items));
    workspaces.push(...page.items.map(object));
    pageToken = page.nextPageToken === undefined ? undefined : string(page.nextPageToken);
    if (pageToken) {
      assert.ok(!cursors.has(pageToken), "Workspace pagination cursor repeated");
      cursors.add(pageToken);
      assert.ok(cursors.size <= 100, "Workspace pagination bound");
    }
  } while (pageToken);
  const candidates = workspaces.filter(
    (workspace) =>
      workspace.workspaceId !== input.selection.workspaceId &&
      workspace.bindingVersion === 1 &&
      canonicalJson(workspace.config) === canonicalJson(expected),
  );
  assert.equal(candidates.length, 1, "Exact recovery device Workspace must be unique");
  const workspaceId = string(candidates[0]?.workspaceId);
  const workspace = object(
    await input.roles.call({
      operationId: "describeWorkspace",
      path: { workspaceId },
      query: {},
      body: undefined,
    }),
  );
  assert.deepEqual(workspace, candidates[0]);
  return { agentId: input.selection.agentId, workspaceId };
}

async function writeMetadata(
  state: Setup,
  phase: DevicePhase,
  directory: string,
  deployment: DeploymentIdentity,
  links: Pick<
    DevicePhaseMetadata,
    "initialReference" | "aReference" | "bReference" | "custody" | "cutover" | "recovery"
  > = {},
) {
  if (phase === "initial") {
    assert.notEqual(Boolean(links.cutover), Boolean(links.recovery));
    if (links.recovery !== undefined) {
      if (state.mode === "perform") assertCurrentRecoveryReceipt(links.recovery, state, deployment);
      else assert.notEqual(links.recovery.producer.runId, state.job.producer.runId);
    } else
      assertCutoverReceipt(links.cutover, {
        workerName: deployment.workerName,
        backend: deployment.backend,
      });
  }
  const files = await inventory(directory);
  assert.ok(files.every((file) => file.mode === 0o600 && file.size > 0 && file.size <= maximum));
  const metadata: DevicePhaseMetadata = {
    schemaVersion: 1,
    phase,
    mode: state.mode,
    sourceCommit: state.loaded.candidate.sourceCommit,
    candidateSha256: state.loaded.hash,
    scope: state.loaded.candidate.scope,
    producer: state.job.producer,
    jobId: state.job.job.id,
    deployment,
    checkedAt: new Date().toISOString(),
    files,
    ...links,
  };
  await saveJson(
    resolve(directory, phase === "initial" ? "device-initial.json" : "device-phase.json"),
    metadata,
  );
}
function frame(
  state: Setup,
  deployment: DeploymentIdentity,
  ownership: LiveDeviceOwnership,
  destination: "client" | "a" | "b",
  runAttempt = state.context.runAttempt,
): LiveDeviceCustodyFrame {
  const owned = ownership.roles.filter((role) => role.name === destination);
  assert.equal(owned.length, 1);
  const role = owned[0];
  assert.ok(role?.credential);
  assert.equal(role.issuance, "known");
  return {
    sourceCommit: state.loaded.candidate.sourceCommit,
    candidateSha256: state.loaded.hash,
    repositoryId: state.loaded.candidate.repositoryId,
    runId: state.context.runId,
    runAttempt,
    targetIdentitySha256: sha256(
      canonicalJson({
        purpose: "fortipi-device-role-v1",
        target: deviceTargetIdentitySha256(deployment),
        destination,
      }),
    ),
    credentialRef: role.credential,
    createdAt: ownership.createdAt,
    expiresAt: role.expiresAt,
  };
}
async function originalHistory(
  authority: {
    loaded: LoadedDeviceCandidate;
    job: DeviceJobObservation;
    target?: TargetDescriptor;
  },
  proofsPath: string,
  current: DeploymentIdentity,
  expected?: ArtifactReference,
) {
  const { loaded, job, target } = authority;
  const { proofs } = await readProofBundle(proofsPath);
  const matches = proofs.filter(({ receipt }) => receipt.kind === "live");
  assert.equal(matches.length, 1);
  const proof = matches[0];
  assert.ok(proof);
  if (expected) assert.deepEqual(proof.artifact, expected);
  assert.equal(
    proofs.filter(({ artifact }) => artifact.artifactId === proof.artifact.artifactId).length,
    1,
  );
  assert.notEqual(proof.artifact.runId, job.producer.runId);
  const request = githubRequest(process.env.GITHUB_TOKEN);
  await authenticateOriginalLiveArchive({
    candidate: loaded.candidate,
    candidateSha256: loaded.hash,
    proof,
    request,
  });
  const operated = await authenticateHistoricalOperateArtifact(
    { loaded, producer: proof.receipt.producer, reference: proof.artifact },
    request,
  );
  assert.ok(
    operated.job.completedAt &&
      Date.parse(operated.job.completedAt) <= Date.parse(job.job.startedAt),
  );
  const read = async (path: string) => canonicalLiveJson(await inventoriedLiveMember(proof, path));
  const devices = (await read("device-phases/device-evidence.json")) as DeviceEvidenceData;
  const phases = await authenticateHistoricalDevices(loaded, current, devices);
  const [initialPhase, a, b, cleanup] = phases;
  assert.ok(initialPhase && a && b && cleanup);
  for (const phase of phases) assert.deepEqual(phase.job.producer, operated.producer);
  const originalJobIds = [operated.job.id, ...phases.map((phase) => phase.job.job.id)];
  assert.equal(new Set(originalJobIds).size, originalJobIds.length);
  assert.ok(!originalJobIds.includes(job.job.id));
  assert.ok(
    cleanup.job.job.completedAt &&
      Date.parse(cleanup.job.job.completedAt) <= Date.parse(operated.job.startedAt),
  );
  const recovery = initialPhase.metadata.recovery;
  const cutover = initialPhase.metadata.cutover;
  assert.equal(
    proof.receipt.files.some(({ path }) => path === recoveryFile),
    recovery !== undefined,
  );
  const selectedTarget = target ?? recovery?.intent.target;
  assert.ok(selectedTarget);
  const rollout = await readOriginalLiveRollout({
    candidate: loaded.candidate,
    candidateSha256: loaded.hash,
    target: selectedTarget,
    proof,
    proofsPath,
    request,
  });
  assert.deepEqual(stable(rollout.after), stable(current));
  assert.deepEqual(stable(rollout.before), stable(devices.initial.deployment));
  let selectionHistory: unknown;
  if (recovery) {
    assert.deepEqual(await read(recoveryFile), recovery);
    assert.deepEqual(recovery.producer, operated.producer);
    assert.equal(recovery.producerJobId, initialPhase.job.job.id);
    assert.deepEqual(recovery.intent.target, selectedTarget);
    assert.deepEqual(stable(recovery.phases.f), stable(rollout.before));
    assert.notEqual(rollout.before.workerVersionId, rollout.after.workerVersionId);
    assert.notEqual(rollout.before.deploymentId, rollout.after.deploymentId);
    assert.deepEqual(recovery.device, {
      agentId: devices.initial.seed.agentId,
      workspaceId: devices.initial.seed.workspace.binding.workspaceId,
    });
    for (const [host, phase] of [
      [devices.a.host, a],
      [devices.b.hosts[1], b],
    ] as const) {
      assert.ok(host);
      assert.equal(host.jobId, phase.job.job.id);
      assert.equal(host.runnerId, phase.job.job.runnerId);
    }
    const { authenticatePostCutoverRecoveryArtifacts } = await import(
      "./post-cutover-deploy-recovery.ts"
    );
    await authenticatePostCutoverRecoveryArtifacts({ receipt: recovery, request });
    const selection = payload(initialPhase, "selection.json");
    assert.deepEqual(await read("device-phases/initial/selection.json"), selection);
    selectionHistory = object(selection).history;
    const selectionModule = await import("./live-selection-evidence.ts");
    const validate: typeof selectionModule.assertSelectionEvidence =
      selectionModule.assertSelectionEvidence;
    validate(selectionHistory, current);
    assert.deepEqual(selectionHistory.reviewedTarget, selectedTarget);
    assert.deepEqual(object(selectionHistory).recovery, recovery);
    assert.equal(object(selectionHistory).cutover, undefined);
    const claim = proof.receipt.claims.find(({ id }) => id === "selection-acceptance");
    assert.ok(claim?.outcome === "pass");
    const observation = object(object(await read(claim.result.path)).observation);
    assert.deepEqual(observation.initialReference, initialPhase.reference);
    const selectionCleanup = await readSelectionCleanupArtifact(
      {
        loaded,
        context: { historical: operated.producer },
        reference: observation.cleanupReference as ArtifactReference,
      },
      request,
    );
    assert.deepEqual(selectionCleanup.body, object(selectionHistory).cleanup);
  } else {
    assert.deepEqual(await read("cutover-receipt.json"), cutover);
  }
  return {
    devices,
    recovery,
    cutover,
    selectionHistory,
    cli: rollout.cli,
    reference: proof.artifact,
    originalJobIds,
  };
}
async function authenticateHistoricalDevices(
  loaded: LoadedDeviceCandidate,
  current: DeploymentIdentity,
  devices: DeviceEvidenceData,
) {
  assertDeviceEvidenceData(devices, current);
  const links: { initial?: ArtifactReference; a?: ArtifactReference; b?: ArtifactReference } = {};
  const artifacts: DevicePhaseArtifact[] = [];
  for (const phase of ["initial", "a", "b", "cleanup"] as const) {
    const artifact = await readDevicePhaseArtifact(
      {
        loaded,
        phase,
        mode: "perform",
        reference: devices.references[phase],
        context: { mode: "historical" },
        deployment: devices.initial.deployment,
        expectedLinks: { ...links },
      },
      githubRequest(process.env.GITHUB_TOKEN),
    );
    artifacts.push(artifact);
    if (phase !== "cleanup") links[phase] = artifact.reference;
  }
  const [initialPhase, a, b, cleanup] = artifacts;
  assert.ok(initialPhase && a && b && cleanup);
  assert.deepEqual(payload(initialPhase, "deployment.json"), devices.initial.deployment);
  assert.deepEqual(object(payload(initialPhase, "seed.json")).seed, devices.initial.seed);
  assert.deepEqual(payload(a, "device-a.json"), devices.a);
  assert.deepEqual(object(payload(b, "device-b.json")).observation, devices.b);
  assert.deepEqual(completeCleanup(payload(cleanup, "device-cleanup.json")), devices.cleanup);
  return artifacts;
}
function completeCleanup(value: unknown): DeviceEvidenceData["cleanup"] {
  const cleanup = object(value) as unknown as LiveDeviceCleanup;
  assert.equal(cleanup.state, "complete");
  assert.ok(Array.isArray(cleanup.roles));
  assert.ok(
    cleanup.roles.every((role) => role.state === "complete" || role.state === "not-issued"),
  );
  return cleanup.roles
    .filter((role) => role.credential !== undefined)
    .map((role) => {
      assert.ok(role.credential && role.receipt && role.state === "complete");
      assert.equal(role.receipt.state, "complete");
      assert.deepEqual(role.receipt.pendingRecipients, []);
      return { credential: role.credential, requestId: role.requestId, receipt: role.receipt };
    });
}

export async function initializeLiveDevices(input: {
  installationPath: string;
  deploymentPath: string;
  proofsPath: string;
  out: string;
  selectionPath?: string;
}) {
  const state = await setup(input.installationPath, "initial");
  assertApplicationAuthorityOnly();
  await mkdir(resolve(input.out), {
    mode: 0o700,
    recursive: state.context.operation === "recover",
  });
  const deployment = await readJson(input.deploymentPath);
  assertDeployment(deployment);
  const cli = await readJson(`${input.deploymentPath}.cli.json`);
  assert.equal(deployment.candidateSha256, state.loaded.hash);
  assert.equal(deployment.sourceCommit, state.loaded.candidate.sourceCommit);
  assert.equal(deployment.accountBindingSha256, state.target.accountBindingSha256);
  freshness(deployment.checkedAt, 0.25);
  const original =
    state.mode === "verify-existing"
      ? await originalHistory(state, input.proofsPath, deployment)
      : undefined;
  const history = original?.devices;
  if (original) assert.deepEqual(cli, original.cli);
  const recoveryDirectory = process.env.FORTIPI_POST_CUTOVER_RECOVERY_DIRECTORY;
  let historicalCutover: CutoverReceipt;
  let recoveryControl: PostCutoverRecoveryDraft | PostCutoverRecoveryReceipt | undefined;
  let reconstructedTerminal = false;
  if (state.context.operation === "recover") {
    assert.ok(recoveryDirectory);
    try {
      recoveryControl = (await readJson(
        resolve(recoveryDirectory, "post-cutover-recovery-receipt.json"),
      )) as PostCutoverRecoveryReceipt;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
      recoveryControl = (await readJson(
        resolve(recoveryDirectory, "post-cutover-recovery-draft.json"),
      )) as PostCutoverRecoveryDraft;
    }
    assert.ok(
      recoveryControl.kind === "post-cutover-deploy-recovery-draft" ||
        recoveryControl.kind === "post-cutover-deploy-recovery-receipt",
    );
    assert.ok(state.recovery);
    assert.equal(canonicalJson(recoveryControl.intent), canonicalJson(state.recovery.intent));
    assert.equal(recoveryControl.intent.sourceCommit, state.loaded.candidate.sourceCommit);
    assert.equal(recoveryControl.intent.candidateSha256, state.loaded.hash);
    historicalCutover = recoveryControl.historicalCutover;
  } else if (original?.recovery) {
    const retained = await readJson(resolve(dirname(input.deploymentPath), recoveryFile));
    assert.deepEqual(retained, original.recovery);
    historicalCutover = original.recovery.historicalCutover;
  } else {
    historicalCutover = (await readJson(
      resolve(dirname(input.deploymentPath), "cutover-receipt.json"),
    )) as CutoverReceipt;
    assertCutoverReceipt(historicalCutover, {
      sourceCommit: state.loaded.candidate.sourceCommit,
      candidateSha256: state.loaded.hash,
      scope: state.loaded.candidate.scope,
      workerName: deployment.workerName,
      backend: deployment.backend,
    });
    if (original) assert.deepEqual(historicalCutover, original.cutover);
  }
  const current = deployment;
  let selection =
    current.backend === "free" ? await readJson(string(input.selectionPath)) : undefined;
  let selectionAgent:
    | import("./release-resource-identities.ts").ReleaseSelectionIdentity
    | undefined;
  if (current.backend === "free") {
    const selectionModule = await import("./live-selection-evidence.ts");
    const validate: typeof selectionModule.assertSelectionEvidence =
      selectionModule.assertSelectionEvidence;
    validate(object(selection).history, current);
    const selectionHistory = object(object(selection).history);
    if (original?.recovery) {
      assert.deepEqual(selectionHistory, original.selectionHistory);
    } else if (recoveryControl) {
      assert.equal(selectionHistory.cutover, undefined);
      assert.deepEqual(selectionHistory.recovery, recoveryControl);
    } else {
      assert.deepEqual(selectionHistory.cutover, historicalCutover);
      assert.equal(selectionHistory.recovery, undefined);
    }
    assert.ok(object(selection).observation);
    if (!history) {
      const identities = await import("./release-resource-identities.ts");
      const resources = object(
        object(selection).resources ?? object(object(selection).history).resources,
      );
      assert.equal(resources.agentRequestId, identities.stableReleaseAgentRequestId);
      assert.equal(resources.agentName, "selection-acceptance");
      const model = object(resources.model);
      selectionAgent = {
        candidateSha256: current.candidateSha256,
        requestId: identities.stableReleaseAgentRequestId,
        name: "selection-acceptance",
        model: { providerId: string(model.providerId), modelId: string(model.modelId) },
        agentId: string(resources.agentId),
        workspaceRequestId: string(resources.workspaceRequestId),
        workspaceId: string(resources.workspaceId),
      };
    }
  }
  const admin = await authenticateApplication(state, current);
  const roles = new RoleContext(current.origin, admin);
  if (recoveryControl?.kind === "post-cutover-deploy-recovery-draft") {
    const recoveryDraft = recoveryControl;
    let retainedDocument: Record<string, unknown> | undefined;
    let retainedOwnership: LiveDeviceOwnership | undefined;
    try {
      retainedDocument = object(await readJson(resolve(input.out, "ownership/ownership.json")));
      retainedOwnership = retainedDocument.body as LiveDeviceOwnership;
      assertLiveDeviceOwnership(retainedOwnership);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
    }
    const publishReconstructedTerminal = async (
      receipt: PostCutoverRecoveryReceipt,
      retained: Record<string, unknown>,
      ownership: LiveDeviceOwnership,
    ) => {
      const retainedProducer = retained.producer;
      assertProducer(retainedProducer);
      assert.ok(integer(retained.jobId) > 0);
      const custody = object(await readJson(resolve(input.out, "custody/custody.json")));
      assert.equal(custody.schemaVersion, 1);
      const retainedRoles = object(custody.roles) as Record<
        "client" | "a" | "b",
        LiveDeviceCustodyEnvelope
      >;
      assert.deepEqual(Object.keys(retainedRoles).sort(), ["a", "b", "client"]);
      const currentRoles = Object.fromEntries(
        (["client", "a", "b"] as const).map((destination) => {
          const envelope = retainedRoles[destination];
          assert.ok(envelope);
          const currentFrame = frame(state, current, ownership, destination);
          const role = openLiveDeviceRole({
            key: admin,
            envelope,
            expectedFrame: {
              ...currentFrame,
              runId: retainedProducer.runId,
              runAttempt: retainedProducer.runAttempt,
            },
            now: Date.now(),
          });
          return [
            destination,
            sealLiveDeviceRole({
              key: admin,
              role,
              frame: currentFrame,
              now: Date.now(),
            }),
          ];
        }),
      );
      const checkedAt = new Date().toISOString();
      await saveJson(
        resolve(input.out, "ownership/ownership.json"),
        {
          ...retained,
          producer: state.job.producer,
          jobId: state.job.job.id,
          checkedAt,
          body: ownership,
        },
        false,
      );
      await saveJson(
        resolve(input.out, "custody/custody.json"),
        { schemaVersion: 1, roles: currentRoles },
        false,
      );
      const initialSelection = object(await readJson(resolve(input.out, "initial/selection.json")));
      object(initialSelection.history).recovery = receipt;
      await saveJson(resolve(input.out, "initial/selection.json"), initialSelection, false);
      await saveJson(
        resolve(string(recoveryDirectory), "post-cutover-recovery-receipt.json"),
        receipt,
      );
    };
    if (retainedDocument && retainedOwnership?.state === "ready") {
      assert.equal(
        recoveryControl.intent.historicalAuthority.stableAgentRequestId,
        stableReleaseAgentRequestId,
      );
      const usage = await roles.call({
        operationId: "getUsage",
        path: {},
        query: {},
        body: undefined,
      });
      assert.equal(usage.reservedBytes, releaseCapacityBytes.admission);
      assert.ok(retainedOwnership.agentId && retainedOwnership.deviceWorkspaceId);
      const retainedAgentId = retainedOwnership.agentId;
      const retainedWorkspaceId = retainedOwnership.deviceWorkspaceId;
      const agent = await roles.call({
        operationId: "describeAgent",
        path: { agentId: retainedAgentId },
        query: {},
        body: undefined,
      });
      assert.equal(agent.agentId, retainedAgentId);
      const workspace = await roles.call({
        operationId: "describeWorkspace",
        path: { workspaceId: retainedWorkspaceId },
        query: {},
        body: undefined,
      });
      assert.equal(workspace.workspaceId, retainedWorkspaceId);
      recoveryControl = await terminalRecoveryReceipt(recoveryDraft, current, retainedOwnership);
      await publishReconstructedTerminal(recoveryControl, retainedDocument, retainedOwnership);
      reconstructedTerminal = true;
    }
    if (!reconstructedTerminal) {
      const usage = await roles.call({
        operationId: "getUsage",
        path: {},
        query: {},
        body: undefined,
      });
      if (usage.reservedBytes === releaseCapacityBytes.admission) {
        assert.ok(
          selectionAgent && retainedDocument && retainedOwnership,
          "Retained device authority required for terminal reconstruction",
        );
        const device = await reconstructRecoveryTerminalDevice({
          roles,
          candidateSha256: state.loaded.hash,
          selection: selectionAgent,
        });
        assert.equal(retainedOwnership.agentId, device.agentId);
        assert.equal(retainedOwnership.deviceWorkspaceId, device.workspaceId);
        recoveryControl = await terminalRecoveryReceipt(recoveryDraft, current, retainedOwnership);
        await publishReconstructedTerminal(recoveryControl, retainedDocument, retainedOwnership);
        reconstructedTerminal = true;
      }
    }
  }
  if (recoveryControl?.kind === "post-cutover-deploy-recovery-receipt") {
    assertCurrentRecoveryReceipt(recoveryControl, state, current);
    const usage = await roles.call({
      operationId: "getUsage",
      path: {},
      query: {},
      body: undefined,
    });
    assert.equal(usage.reservedBytes, recoveryControl.capacity.device);
    const agent = await roles.call({
      operationId: "describeAgent",
      path: { agentId: recoveryControl.device.agentId },
      query: {},
      body: undefined,
    });
    assert.equal(agent.agentId, recoveryControl.device.agentId);
    const workspace = await roles.call({
      operationId: "describeWorkspace",
      path: { workspaceId: recoveryControl.device.workspaceId },
      query: {},
      body: undefined,
    });
    assert.equal(workspace.workspaceId, recoveryControl.device.workspaceId);
    if (reconstructedTerminal) {
      await state.installed.verifyUnchanged();
      return;
    }
    for (const path of [
      resolve(input.out, "ownership/ownership.json"),
      resolve(input.out, "custody/custody.json"),
      resolve(input.out, "initial/deployment.json"),
      resolve(input.out, "initial/deployment.cli.json"),
      resolve(input.out, "initial/seed.json"),
      resolve(input.out, "initial/ownership.json"),
      resolve(input.out, "initial/selection.json"),
    ])
      await regularBytes(path, maximum);
    await state.installed.verifyUnchanged();
    return;
  }
  const ownershipDirectory = resolve(input.out, "ownership");
  await mkdir(ownershipDirectory, { mode: 0o700 });
  let allocationId: string | undefined;
  const writeJournal = async (body: LiveDeviceOwnership) => {
    roles.assertSanitized(body);
    const first = allocationId === undefined;
    if (!first)
      assert.equal(body.allocationId, allocationId, "Cannot replace an uncertain allocation");
    await saveJson(
      resolve(ownershipDirectory, "ownership.json"),
      {
        schemaVersion: 1,
        sourceCommit: state.loaded.candidate.sourceCommit,
        candidateSha256: state.loaded.hash,
        scope: state.loaded.candidate.scope,
        producer: state.job.producer,
        jobId: state.job.job.id,
        checkedAt: new Date().toISOString(),
        body,
      },
      first,
    );
    allocationId = body.allocationId;
  };
  const publicDirectory = resolve(input.out, "initial"),
    custodyDirectory = resolve(input.out, "custody");
  await mkdir(publicDirectory, { mode: 0o700 });
  await mkdir(custodyDirectory, { mode: 0o700 });
  const persistReady = async (ready: {
    seed: DeviceContinuitySeed;
    clientRole: IssuedRole;
    aRole: IssuedRole;
    bRole: IssuedRole;
    ownership: LiveDeviceOwnership;
  }) => {
    const carried = { client: ready.clientRole, a: ready.aRole, b: ready.bRole };
    const envelopes = Object.fromEntries(
      Object.entries(carried).map(([destination, role]) => [
        destination,
        sealLiveDeviceRole({
          key: admin,
          role,
          frame: frame(state, current, ready.ownership, destination as "client" | "a" | "b"),
          now: Date.now(),
        }),
      ]),
    );
    const custody = { schemaVersion: 1, roles: envelopes };
    roles.assertSanitized(
      custody,
      Object.values(carried).map((role) => role.token),
    );
    const serialized = Buffer.from(`${canonicalJson(custody)}\n`);
    assert.ok(serialized.length <= 65536);
    await durableExclusive(resolve(custodyDirectory, "custody.json"), serialized);
    await saveJson(resolve(publicDirectory, "deployment.json"), current);
    await saveJson(resolve(publicDirectory, "deployment.cli.json"), cli);
    await saveJson(resolve(publicDirectory, "seed.json"), {
      schemaVersion: 1,
      seed: ready.seed,
    });
    await saveJson(resolve(publicDirectory, "ownership.json"), ready.ownership);
    if (selection) await saveJson(resolve(publicDirectory, "selection.json"), selection);
  };
  const allocated = history
    ? await allocateLiveDeviceReadRole({
        roles,
        deployment: current,
        devices: history,
        writeJournal,
      })
    : await allocateLiveDeviceRoles({
        installed: state.installed,
        deployment: current,
        roles,
        bootstrapRoles: new RoleContext(current.origin, admin),
        ...(selectionAgent ? { selection: selectionAgent } : {}),
        ...(recoveryControl?.kind === "post-cutover-deploy-recovery-draft"
          ? { requestIdentities: recoveryControl.intent.requests.device }
          : {}),
        writeJournal,
        persistReady,
      });
  const ownership = allocated.ownership;
  assertCutoverReceipt(historicalCutover, {
    workerName: current.workerName,
    backend: current.backend,
  });
  if (!recoveryControl && !original?.recovery)
    await saveJson(resolve(input.out, "cutover-receipt.json"), historicalCutover);
  const seed = history
    ? history.initial.seed
    : (allocated as Awaited<ReturnType<typeof allocateLiveDeviceRoles>>).seed;
  assert.equal(ownership.kind, history ? "read" : "perform");
  if (history) {
    const custody = { schemaVersion: 1, roles: {} };
    roles.assertSanitized(custody);
    const serialized = Buffer.from(`${canonicalJson(custody)}\n`);
    assert.ok(serialized.length <= 65536);
    await durableExclusive(resolve(custodyDirectory, "custody.json"), serialized);
    await saveJson(resolve(publicDirectory, "deployment.json"), current);
    await saveJson(resolve(publicDirectory, "deployment.cli.json"), cli);
    await saveJson(resolve(publicDirectory, "seed.json"), {
      schemaVersion: 1,
      seed,
      history,
    });
    await saveJson(resolve(publicDirectory, "ownership.json"), ownership);
    if (selection) await saveJson(resolve(publicDirectory, "selection.json"), selection);
    assert.ok(original);
    await saveJson(resolve(input.out, historicalInputFile), {
      proofsPath: resolve(input.proofsPath),
      reference: original.reference,
      producer: state.job.producer,
      jobId: state.job.job.id,
      deployment,
    });
  } else {
    await saveJson(resolve(publicDirectory, "ownership.json"), ownership, false);
  }
  if (state.context.operation === "recover") {
    assert.ok(
      recoveryDirectory &&
        ownership.agentId &&
        ownership.deviceWorkspaceId &&
        recoveryControl?.kind === "post-cutover-deploy-recovery-draft",
    );
    const usage = await roles.call({
      operationId: "getUsage",
      path: {},
      query: {},
      body: undefined,
    });
    assert.equal(usage.reservedBytes, releaseCapacityBytes.admission);
    const terminal = await terminalRecoveryReceipt(recoveryControl, current, ownership);
    assertCurrentRecoveryReceipt(terminal, state, current);
    recoveryControl = terminal;
    const selectionDocument = object(selection);
    object(selectionDocument.history).recovery = terminal;
    selection = selectionDocument;
    await saveJson(resolve(publicDirectory, "selection.json"), selection, false);
    await saveJson(resolve(recoveryDirectory, "post-cutover-recovery-receipt.json"), terminal);
  }
  await state.installed.verifyUnchanged();
}

export async function finalizeInitialDevices(input: {
  installationPath: string;
  out: string;
  custodyId: number;
}) {
  const state = await setup(input.installationPath, "initial");
  const directory = resolve(input.out, "initial");
  const deployment = await readJson(resolve(directory, "deployment.json"));
  assertDeployment(deployment);
  const reference = await findReference(
    "device-custody",
    state.loaded,
    state.context,
    input.custodyId,
  );
  const bytes = await regularBytes(resolve(input.out, "custody/custody.json"), 65536);
  // Upload output alone is insufficient: authenticate the API digest and real ZIP.
  const selected = await githubRequest(process.env.GITHUB_TOKEN).verifyArtifactMembers(reference, {
    "custody.json": 65536,
  });
  assert.deepEqual(selected.members["custody.json"], bytes);
  let cutover: CutoverReceipt | undefined;
  let recovery: PostCutoverRecoveryReceipt | undefined;
  if (state.mode === "verify-existing") {
    const carried = object(
      canonicalLiveJson(await regularBytes(resolve(input.out, historicalInputFile), maximum)),
    );
    assert.deepEqual(Object.keys(carried).sort(), [
      "deployment",
      "jobId",
      "producer",
      "proofsPath",
      "reference",
    ]);
    assert.deepEqual(carried.producer, state.job.producer);
    assert.equal(carried.jobId, state.job.job.id);
    assert.deepEqual(carried.deployment, deployment);
    const proofsPath = string(carried.proofsPath);
    assert.equal(resolve(proofsPath), proofsPath);
    const original = await originalHistory(
      state,
      proofsPath,
      deployment,
      object(carried.reference) as unknown as ArtifactReference,
    );
    assert.deepEqual(canonicalLiveJson(bytes), { schemaVersion: 1, roles: {} });
    assert.deepEqual(await readJson(resolve(directory, "seed.json")), {
      schemaVersion: 1,
      seed: original.devices.initial.seed,
      history: original.devices,
    });
    assert.deepEqual(await readJson(resolve(directory, "deployment.cli.json")), original.cli);
    const ownership = await readJson(resolve(directory, "ownership.json"));
    assertLiveDeviceOwnership(ownership);
    assert.equal(ownership.kind, "read");
    assert.equal(ownership.state, "ready");
    assert.equal(ownership.roles.length, 0);
    assert.deepEqual(ownership.deployment, deployment);
    if (original.recovery) {
      const selection = object(await readJson(resolve(directory, "selection.json")));
      assert.deepEqual(selection.history, original.selectionHistory);
      assert.ok(selection.observation);
    }
    const job = await authorizeCurrentDeviceJob(state, githubRequest(process.env.GITHUB_TOKEN));
    assert.deepEqual(job.producer, state.job.producer);
    assert.deepEqual(job.job, state.job.job);
    ({ recovery, cutover } = original);
  } else if (state.context.operation === "recover") {
    const recoveryDirectory = string(process.env.FORTIPI_POST_CUTOVER_RECOVERY_DIRECTORY);
    recovery = (await readJson(
      resolve(recoveryDirectory, "post-cutover-recovery-receipt.json"),
    )) as PostCutoverRecoveryReceipt;
    assertCurrentRecoveryReceipt(recovery, state, deployment);
  } else {
    cutover = (await readJson(resolve(input.out, "cutover-receipt.json"))) as CutoverReceipt;
    assertCutoverReceipt(cutover, {
      sourceCommit: state.loaded.candidate.sourceCommit,
      candidateSha256: state.loaded.hash,
      scope: state.loaded.candidate.scope,
      workerName: deployment.workerName,
      backend: deployment.backend,
    });
  }
  if (!recovery) assert.ok(cutover);
  await writeMetadata(state, "initial", directory, deployment, {
    custody: {
      reference,
      record: { path: "custody.json", mode: 0o600, size: bytes.length, sha256: sha256(bytes) },
    },
    ...(recovery ? { recovery } : cutover ? { cutover } : {}),
  });
}

function restrictedJobs(state: Setup): DeviceJobRead {
  const request = githubRequest(process.env.GITHUB_TOKEN);
  return Object.freeze({
    candidateSha256: state.loaded.hash,
    runId: state.context.runId,
    runAttempt: state.context.runAttempt,
    readJobs: async (page: number) => {
      assert.ok(Number.isSafeInteger(page) && page >= 1 && page <= 20);
      const listing = object(
        await request(
          `/repos/${REPOSITORY}/actions/runs/${state.context.runId}/attempts/${state.context.runAttempt}/jobs?per_page=100&page=${page}`,
        ),
      );
      assert.ok(Array.isArray(listing.jobs) && listing.jobs.length <= 100);
      const total_count = integer(listing.total_count);
      assert.ok(total_count <= 2000);
      return {
        total_count,
        jobs: listing.jobs.map(object).map((row) => ({
          id: integer(row.id),
          name: string(row.name),
          run_id: integer(row.run_id),
          head_sha: string(row.head_sha),
          status: string(row.status),
          conclusion: row.conclusion === null ? null : string(row.conclusion),
          runner_name: row.runner_name === null ? null : string(row.runner_name),
          runner_id: Number(row.runner_id),
          labels: Array.isArray(row.labels) ? row.labels.map((value) => string(value)) : [],
        })),
      };
    },
  });
}

export async function runLiveDevicePhase(input: {
  installationPath: string;
  phase: "a" | "b";
  out: string;
  providerDeploymentPath?: string;
}) {
  assertApplicationAuthorityOnly();
  const state = await setup(input.installationPath, input.phase);
  const started = await initial(state.loaded, state.context, true);
  assert.equal(started.ownership.kind, state.mode === "perform" ? "perform" : "read");
  const aReference =
    input.phase === "b"
      ? await findReference("device-a", state.loaded, state.context, undefined, true)
      : undefined;
  const previous = aReference
    ? await readDevicePhaseArtifact(
        {
          ...started.input,
          phase: "a",
          reference: aReference,
          expectedLinks: { initial: started.artifact.reference },
        },
        githubRequest(process.env.GITHUB_TOKEN),
      )
    : undefined;
  const custody = await readDeviceCustodyArtifact(
    started.input,
    githubRequest(process.env.GITHUB_TOKEN),
  );
  const document = object(JSON.parse(Buffer.from(custody.base64, "base64").toString("utf8")));
  assert.deepEqual(Object.keys(document).sort(), ["roles", "schemaVersion"]);
  assert.equal(document.schemaVersion, 1);
  const envelopes = object(document.roles);
  assert.deepEqual(
    Object.keys(envelopes).sort(),
    state.mode === "perform" ? ["a", "b", "client"] : [],
  );
  const current = input.providerDeploymentPath
    ? await readJson(input.providerDeploymentPath)
    : started.deployment;
  assertDeployment(current);
  assert.deepEqual(stable(current), stable(started.deployment));
  const admin = await authenticateApplication(state, current);
  const roles = new RoleContext(current.origin, admin);
  let result: unknown;
  const tokens: string[] = [];
  if (state.mode === "perform") {
    const clientRole = openLiveDeviceRole({
      key: admin,
      envelope: envelopes.client,
      expectedFrame: frame(
        state,
        current,
        started.ownership,
        "client",
        started.artifact.reference.runAttempt,
      ),
      now: Date.now(),
    });
    assert.equal(clientRole.role, "client");
    const remaining = (input.phase === "a" ? 30 : 15) * 60000;
    assert.ok(
      clientRole.expiresAt && clientRole.expiresAt - Date.now() >= remaining,
      "Insufficient original role lifetime; no remint",
    );
    const executorRole = openLiveDeviceRole({
      key: admin,
      envelope: envelopes[input.phase],
      expectedFrame: frame(
        state,
        current,
        started.ownership,
        input.phase,
        started.artifact.reference.runAttempt,
      ),
      now: Date.now(),
    });
    assert.equal(executorRole.role, "executor");
    tokens.push(clientRole.token, executorRole.token);
    assert.ok(executorRole.expiresAt && executorRole.expiresAt - Date.now() >= remaining);
    const phaseInput = {
      installed: state.installed,
      context: restrictedJobs(state),
      roles,
      deployment: current,
      seed: started.seed,
      clientRole,
      executorRole,
    };
    if (input.phase === "a") result = await runDeviceContinuityA(phaseInput);
    else {
      assert.ok(previous);
      result = await runDeviceContinuityB(
        phaseInput,
        payload(previous, "device-a.json") as DeviceContinuityA,
      );
    }
  } else {
    assert.ok(started.history);
    assertDeviceEvidenceData(started.history, current);
    result = {
      schemaVersion: 1,
      observation: {
        mode: "verify-existing",
        phase: input.phase,
        currentProviderDeploymentId: current.deploymentId,
        currentWorkerVersionId: current.workerVersionId,
        references: started.history.references,
        freshEffects: false,
      },
    };
  }
  roles.assertSanitized(result, tokens);
  const directory = resolve(input.out, input.phase);
  await mkdir(directory, { recursive: true, mode: 0o700 });
  await saveJson(resolve(directory, `device-${input.phase}.json`), result);
  await writeMetadata(state, input.phase, directory, current, {
    initialReference: started.artifact.reference,
    ...(aReference ? { aReference } : {}),
  });
  await state.installed.verifyUnchanged();
}

export async function cleanupLiveDevices(input: { installationPath: string; out: string }) {
  assertApplicationAuthorityOnly();
  const state = await setup(input.installationPath, "cleanup");
  const reference = await findReference(
    "device-ownership",
    state.loaded,
    state.context,
    undefined,
    true,
  );
  const journal = await readDeviceOwnershipArtifact(
    { loaded: state.loaded, reference, context: state.context },
    githubRequest(process.env.GITHUB_TOKEN),
  );
  const ownership = journal.journal.body;
  assertLiveDeviceOwnership(ownership);
  assert.equal(ownership.kind, state.mode === "verify-existing" ? "read" : "perform");
  if (state.mode === "verify-existing") assert.equal(ownership.roles.length, 0);
  assert.equal(ownership.candidateSha256, state.loaded.hash);
  assert.equal(ownership.sourceCommit, state.loaded.candidate.sourceCommit);
  assert.equal(ownership.deployment.accountBindingSha256, state.target.accountBindingSha256);
  const declared = object(object(state.target.operator).deployment);
  assert.equal(ownership.deployment.origin, declared.origin);
  assert.equal(ownership.deployment.workerName, declared.name);
  const admin = await applicationAuthority(state);
  const roles = new RoleContext(ownership.deployment.origin, admin);
  const cleanup: LiveDeviceCleanup =
    state.mode === "verify-existing"
      ? { state: "complete", roles: [] }
      : await cleanupLiveDeviceRoles({ roles, ownership });
  const directory = resolve(input.out, "cleanup");
  await mkdir(directory, { recursive: true, mode: 0o700 });
  roles.assertSanitized(cleanup);
  await saveJson(resolve(directory, "device-cleanup.json"), cleanup);
  // A failed initial can establish cleanup ownership only; it cannot become a
  // successful device phase or make operate run. Missing prior proofs stay absent.
  const links: Pick<DevicePhaseMetadata, "initialReference" | "aReference" | "bReference"> = {};
  if (journal.conclusion === "success")
    links.initialReference = await findReference(
      "deployment-initial",
      state.loaded,
      state.context,
      undefined,
      true,
    );
  for (const phase of ["a", "b"] as const) {
    try {
      links[phase === "a" ? "aReference" : "bReference"] = await findReference(
        `device-${phase}`,
        state.loaded,
        state.context,
        undefined,
        true,
      );
    } catch {
      /* Missing failed/skipped phase does not erase owned cleanup. */
    }
  }
  await writeMetadata(state, "cleanup", directory, ownership.deployment, links);
  assert.equal(cleanup.state, "complete", "Unknown or pending cleanup blocks acceptance");
}

/** Public data plus exact original phase bytes, after actual API/source/job/ZIP
 * authentication. Re-run this immediately before final retention. */
export async function authenticateDeviceEvidence(input: {
  loaded: LoadedDeviceCandidate;
  context: CurrentDeviceJobContext;
  deployment: DeploymentIdentity;
  proofsPath?: string;
}): Promise<{
  devices: DeviceEvidenceData;
  phases: DevicePhaseArtifact[];
  originalLiveReference?: ArtifactReference;
}> {
  assert.equal(input.context.job, "operate");
  assertDeployment(input.deployment);
  const job = await authorizeCurrentDeviceJob(input, githubRequest(process.env.GITHUB_TOKEN));
  const started = await initial(input.loaded, input.context, true);
  const phases: DevicePhaseArtifact[] = [started.artifact];
  const links = { initial: started.artifact.reference } as {
    initial: ArtifactReference;
    a?: ArtifactReference;
    b?: ArtifactReference;
  };
  for (const phase of ["a", "b", "cleanup"] as const) {
    const reference = await findReference(
      `device-${phase}`,
      input.loaded,
      input.context,
      undefined,
      true,
    );
    const artifact = await readDevicePhaseArtifact(
      { ...started.input, phase, reference, expectedLinks: { ...links } },
      githubRequest(process.env.GITHUB_TOKEN),
    );
    phases.push(artifact);
    if (phase !== "cleanup") links[phase] = reference;
  }
  const [original, a, b, cleanup] = phases;
  assert.ok(original && a && b && cleanup);
  const currentCleanup = completeCleanup(payload(cleanup, "device-cleanup.json"));
  let devices: DeviceEvidenceData;
  let originalLiveReference: ArtifactReference | undefined;
  if (input.context.operation !== "verify") {
    devices = {
      schemaVersion: 1,
      initial: { deployment: started.deployment, seed: started.seed },
      a: payload(a, "device-a.json") as DeviceContinuityA,
      b: object(payload(b, "device-b.json")).observation as DeviceContinuityBObservation,
      cleanup: currentCleanup,
      references: {
        initial: original.reference,
        a: a.reference,
        b: b.reference,
        cleanup: cleanup.reference,
      },
    };
  } else {
    assert.ok(started.history);
    devices = started.history;
    assert.equal(started.ownership.kind, "read");
    assert.equal(started.ownership.roles.length, 0);
    assert.deepEqual(payload(cleanup, "device-cleanup.json"), { state: "complete", roles: [] });
    for (const [artifact, path] of [
      [a, "device-a.json"],
      [b, "device-b.json"],
    ] as const) {
      const observation = object(object(payload(artifact, path)).observation);
      assert.equal(observation.mode, "verify-existing");
      assert.equal(observation.phase, path === "device-a.json" ? "a" : "b");
      assert.equal(observation.freshEffects, false);
      assert.equal(observation.currentProviderDeploymentId, input.deployment.deploymentId);
      assert.equal(observation.currentWorkerVersionId, input.deployment.workerVersionId);
      assert.deepEqual(observation.references, devices.references);
    }
    const recovery = started.artifact.metadata.recovery;
    if (recovery) {
      const history = await originalHistory(
        { loaded: input.loaded, job },
        string(input.proofsPath),
        input.deployment,
      );
      assertCarriedHistory(started, history);
      assert.ok(phases.every((phase) => !history.originalJobIds.includes(phase.job.job.id)));
      originalLiveReference = history.reference;
      await assertIndependentCustody(started);
    } else {
      const [historical] = await authenticateHistoricalDevices(
        input.loaded,
        input.deployment,
        devices,
      );
      assert.ok(historical && !historical.metadata.recovery);
      assert.notEqual(historical.reference.runId, input.context.runId);
      assert.deepEqual(historical.metadata.cutover, started.artifact.metadata.cutover);
    }
  }
  const recovery = started.artifact.metadata.recovery;
  if (input.context.operation === "recover") {
    assert.equal(started.artifact.metadata.cutover, undefined);
    assertPostCutoverRecoveryControl(recovery, {
      sourceCommit: input.loaded.candidate.sourceCommit,
      candidateSha256: input.loaded.hash,
      scope: input.loaded.candidate.scope,
      workerName: input.deployment.workerName,
      backend: input.deployment.backend,
      runId: input.context.runId,
      maximumRunAttempt: input.context.runAttempt,
      terminal: true,
    });
  } else if (input.context.operation !== "verify" || !recovery) {
    assert.equal(recovery, undefined);
    assertCutoverReceipt(started.artifact.metadata.cutover, {
      sourceCommit: input.loaded.candidate.sourceCommit,
      candidateSha256: input.loaded.hash,
      scope: input.loaded.candidate.scope,
      workerName: input.deployment.workerName,
      backend: input.deployment.backend,
    });
  }
  if (input.deployment.backend === "free") {
    const selectionHistory = object(
      object(started.artifact.payloads["selection.json"]?.data).history,
    );
    const selectionModule = await import("./live-selection-evidence.ts");
    const validate: typeof selectionModule.assertSelectionEvidence =
      selectionModule.assertSelectionEvidence;
    validate(selectionHistory, input.deployment);
    if (started.artifact.metadata.recovery) {
      assert.equal(selectionHistory.cutover, undefined);
      assert.deepEqual(selectionHistory.recovery, started.artifact.metadata.recovery);
    } else {
      assert.deepEqual(selectionHistory.cutover, started.artifact.metadata.cutover);
      assert.equal(selectionHistory.recovery, undefined);
    }
    const selectionResources = object(selectionHistory.resources);
    assertReleaseResourceCrossBinding({
      selection: {
        agentId: string(selectionResources.agentId),
        workspaceId: string(selectionResources.workspaceId),
      },
      device: {
        agentId: devices.initial.seed.agentId,
        workspaceId: devices.initial.seed.workspace.binding.workspaceId,
      },
      ...(input.context.operation !== "verify" ? { ownership: started.ownership } : {}),
    });
  }
  assertDeviceEvidenceData(devices, input.deployment);
  return { devices, phases, ...(originalLiveReference ? { originalLiveReference } : {}) };
}

function assertCarriedHistory(
  started: Awaited<ReturnType<typeof initial>>,
  original: Awaited<ReturnType<typeof originalHistory>>,
) {
  assert.deepEqual(started.history, original.devices);
  assert.deepEqual(started.seed, original.devices.initial.seed);
  assert.deepEqual(started.artifact.metadata.recovery, original.recovery);
  assert.deepEqual(started.artifact.metadata.cutover, original.cutover);
  assert.deepEqual(started.cli, original.cli);
  if (original.recovery)
    assert.deepEqual(
      object(payload(started.artifact, "selection.json")).history,
      original.selectionHistory,
    );
}

async function assertIndependentCustody(started: Awaited<ReturnType<typeof initial>>) {
  const custody = await readDeviceCustodyArtifact(
    started.input,
    githubRequest(process.env.GITHUB_TOKEN),
  );
  assert.deepEqual(canonicalLiveJson(Buffer.from(custody.base64, "base64")), {
    schemaVersion: 1,
    roles: {},
  });
}

export async function retainDevicePhaseBytes(
  directory: string,
  result: Awaited<ReturnType<typeof authenticateDeviceEvidence>>,
) {
  await mkdir(directory, { mode: 0o700 });
  for (const phase of result.phases) {
    const root = resolve(directory, phase.metadata.phase);
    await mkdir(root, { mode: 0o700 });
    const metadataName =
      phase.metadata.phase === "initial" ? "device-initial.json" : "device-phase.json";
    const bytes = Buffer.from(phase.metadataBase64, "base64");
    assert.equal(sha256(bytes), phase.metadataSha256);
    await writeFile(resolve(root, metadataName), bytes, { flag: "wx", mode: 0o600 });
    for (const [name, selected] of Object.entries(phase.payloads)) {
      const member = Buffer.from(selected.base64, "base64");
      assert.equal(member.length, selected.record.size);
      assert.equal(sha256(member), selected.record.sha256);
      assert.ok(!name.includes("/") && name.endsWith(".json"));
      await writeFile(resolve(root, name), member, { flag: "wx", mode: 0o600 });
    }
  }
  await saveJson(resolve(directory, "device-evidence.json"), result.devices);
  await saveJson(
    resolve(directory, "references.json"),
    result.phases.map((phase) => ({
      phase: phase.metadata.phase,
      reference: phase.reference,
      metadataSha256: phase.metadataSha256,
    })),
  );
}

export async function observeDevicePhaseDeployment(input: {
  installationPath: string;
  phase: "a" | "b";
  out: string;
}) {
  assertProviderAuthorityOnly();
  const state = await setup(input.installationPath, input.phase);
  const started = await initial(state.loaded, state.context, true);
  const current = await observeProvider(state, started.cli);
  assert.deepEqual(stable(current), stable(started.deployment));
  await saveJson(input.out, current);
}

export async function observeInitialDeployment(input: {
  installationPath: string;
  proofsPath: string;
  out: string;
}) {
  assertProviderAuthorityOnly();
  const state = await setup(input.installationPath, "operate");
  const started = await initial(state.loaded, state.context, true);
  if (state.mode === "verify-existing") {
    const history = await originalHistory(state, input.proofsPath, started.deployment);
    assertCarriedHistory(started, history);
    if (history.recovery) await assertIndependentCustody(started);
  }
  const current = await observeProvider(state, started.cli);
  assert.deepEqual(stable(current), stable(started.deployment));
  await saveJson(input.out, current);
  await saveJson(`${input.out}.cli.json`, started.cli);
}

if (import.meta.main) {
  try {
    const args = cliArgs(),
      operation = process.argv[2];
    const installationPath = args.installation ? resolve(string(args.installation)) : undefined;
    const out = resolve(string(args.out));
    if (operation === "install")
      await installLiveDeviceCandidate({
        candidatePath: resolve(string(args.candidate)),
        targetPath: resolve(string(args.target)),
        out,
      });
    else {
      assert.ok(installationPath);
      if (operation === "authorize") {
        const { loaded } = await loadLiveDeviceInstallationForAuthorization(installationPath);
        const context = currentDeviceJobContext();
        await saveJson(
          out,
          await authorizeCurrentDeviceJob(
            { loaded, context },
            githubRequest(process.env.GITHUB_TOKEN),
          ),
        );
      } else if (operation === "initial")
        await initializeLiveDevices({
          installationPath,
          out,
          deploymentPath: resolve(string(args.deployment)),
          proofsPath: resolve(string(args.proofs)),
          ...(args.selection ? { selectionPath: resolve(string(args.selection)) } : {}),
        });
      else if (operation === "initial-metadata")
        await finalizeInitialDevices({
          installationPath,
          out,
          custodyId: integer(Number(args["custody-id"])),
        });
      else if (operation === "phase") {
        assert.ok(args.phase === "a" || args.phase === "b");
        await runLiveDevicePhase({
          installationPath,
          out,
          phase: args.phase,
          providerDeploymentPath: resolve(string(args.provider)),
        });
      } else if (operation === "observe-phase") {
        assert.ok(args.phase === "a" || args.phase === "b");
        await observeDevicePhaseDeployment({ installationPath, out, phase: args.phase });
      } else if (operation === "cleanup") await cleanupLiveDevices({ installationPath, out });
      else if (operation === "observe")
        await observeInitialDeployment({
          installationPath,
          out,
          proofsPath: resolve(string(args.proofs)),
        });
      else if (operation === "collect") {
        assertTokenFreeAuthority();
        const state = await setup(installationPath, "operate");
        const deployment = await readJson(resolve(string(args.deployment)));
        assertDeployment(deployment);
        freshness(deployment.checkedAt, 0.25);
        const result = await authenticateDeviceEvidence({
          loaded: state.loaded,
          context: state.context,
          deployment,
          proofsPath: resolve(string(args.proofs)),
        });
        await saveJson(out, result.devices);
      } else throw new Error("Unknown device phase operation");
    }
  } catch {
    process.stderr.write(
      "Device phase unavailable or inconsistent; deployment verification remains incomplete.\n",
    );
    process.exitCode = 1;
  }
}
