import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { lstat, mkdir, realpath, writeFile } from "node:fs/promises";
import { dirname, isAbsolute, relative, resolve, sep } from "node:path";
import { pathToFileURL } from "node:url";
import {
  assertDeviceEvidenceData,
  type DeviceEvidenceData,
} from "../tests/clients/device-observer.ts";
import {
  type ApplicationRecoveryBefore,
  type ApplicationRecoveryBridge,
  openRecoveryCanary,
  type PublicRecoveryCanary,
} from "../tests/clients/platform-recovery.ts";
import { RoleContext } from "../tests/clients/roles.ts";
import type { Installed } from "../tests/distribution/install.ts";
import { validateApplicationRecoveryCheckpoints } from "./application-recovery-checkpoints.ts";
import {
  type ApplicationRecoveryProof,
  applicationRecoveryProofFile,
} from "./application-recovery-coordinator.ts";
import { createExistingApplicationRecoveryCoordinator } from "./application-recovery-existing.ts";
import { repository } from "./build-workspaces.ts";
import {
  assertApplicationAuthorityOnly,
  assertProviderAuthorityOnly,
} from "./credential-authority.ts";
import {
  assertApplicationDeploymentCheckpoint,
  authenticateApplicationDeployment,
  cloudflareRequest,
} from "./deploy-smoke.ts";
import { projectUnsplitRollout } from "./deployment-observation.ts";
import { loadLiveDeviceInstallation } from "./live-device-installation.ts";
import { readLocalInfrastructureProof } from "./live-infrastructure-local.ts";
import { authenticateSelectionEvidence } from "./live-selection-evidence.ts";
import { canonicalLiveJson, inventoriedLiveMember } from "./original-live-rollout.ts";
import {
  type ProviderPhaseResult,
  type RecoveryPorts,
  recoverProvider,
  recoveryDeployArgs,
  recoveryUploadArgs,
} from "./platform-recovery.ts";
import {
  assertPostCutoverRecoveryReceipt,
  authenticatePerformedRecoveryPhaseF,
  authenticatePostCutoverRecoveryArtifacts,
} from "./post-cutover-deploy-recovery.ts";
import {
  authenticateRecoveryProviderVersion,
  type PhaseFProviderEvidence,
  verifyPhaseFWrangler,
} from "./post-cutover-recovery-evidence.ts";
import { evidenceProducer, execute, runEvidence } from "./prepare-release.ts";
import type { AuthenticatedLiveClaim } from "./release-resource-identities.ts";
import {
  assertDeployment,
  assertGate,
  type CandidateManifest,
  canonicalJson,
  type DeploymentIdentity,
  dispatchEnvironment,
  type FileRecord,
  freshness,
  type GateReceipt,
  type GitHubRequest,
  githubRequest,
  integer,
  object,
  privilegedCheckout,
  REPOSITORY,
  REPOSITORY_ID,
  readJson,
  readProofBundle,
  regularBytes,
  saveJson,
  sha256,
  string,
  trustedMain,
  verifyPayload,
  verifyReadonlyRegularFile,
} from "./verify-release-gates.ts";

export interface LiveRecoveryEvidenceInput {
  candidatePath: string;
  installationPath: string;
  fixture: string;
  out: string;
  deploymentPath: string;
  proofsPath: string;
  providerDirectory?: string;
  devicesPath?: string;
}
export interface LiveRecoveryEvidenceResult {
  currentReceiptPath: string;
  recoveryFactsPath: string;
}
/** Optional in-process diagnostics only; labels carry no authority or input data. */
export type LiveRecoveryEvidenceObserver = (
  step:
    | "candidate-load"
    | "authorize"
    | "prepared"
    | "installed"
    | "local-proof"
    | "initial-observe",
  event: "enter" | "exit",
) => void;
const stable = ({ checkedAt: _time, ...value }: DeploymentIdentity) => value;
export async function authenticatedLiveClaims(
  directory: string,
  claims: GateReceipt["claims"],
): Promise<AuthenticatedLiveClaim[]> {
  assert.equal(new Set(claims.map((claim) => claim.id)).size, claims.length);
  const paths = new Set<string>();
  return Promise.all(
    claims.map(async (claim) => {
      assert.equal(claim.outcome, "pass");
      assert.ok(claim.result.size > 0 && claim.result.size <= 1_048_576);
      assert.equal(claim.result.mode, 420);
      assert.match(claim.result.sha256, /^[a-f0-9]{64}$/);
      assert.ok(!paths.has(claim.result.path));
      paths.add(claim.result.path);
      const resolved = resolve(directory, claim.result.path);
      within(directory, resolved);
      const bytes = await regularBytes(resolved, 1_048_576);
      assert.equal(bytes.length, claim.result.size);
      assert.equal(sha256(bytes), claim.result.sha256);
      return {
        id: claim.id,
        outcome: "pass" as const,
        result: {
          path: claim.result.path,
          size: claim.result.size,
          sha256: claim.result.sha256,
          mode: 420 as const,
        },
      };
    }),
  );
}

export async function retainedReleaseLedger(
  directory: string,
  claims: GateReceipt["claims"],
  devices: DeviceEvidenceData | undefined,
): Promise<{ releaseLedger?: unknown }> {
  const retained = devices?.initial.seed.retention;
  if (!devices || !retained) return {};
  const fileRecords = (value: unknown) => {
    assert.ok(Array.isArray(value));
    return value.map((entry) => {
      const row = object(entry);
      return {
        path: string(row.path, 1024),
        size: integer(row.size),
        sha256: string(row.sha256, 64),
      };
    });
  };
  const revision = async (id: "workspace-atomicity" | "ordinary-tools") => {
    const claim = claims.find((row) => row.id === id && row.outcome === "pass");
    if (!claim) return undefined;
    try {
      const claimPath = string(claim.result.path, 1024);
      assert.ok(
        Number.isSafeInteger(claim.result.size) &&
          claim.result.size >= 0 &&
          claim.result.size <= 1_048_576,
      );
      assert.match(claim.result.sha256, /^[a-f0-9]{64}$/);
      const resolved = resolve(directory, claimPath);
      within(directory, resolved);
      const bytes = await regularBytes(resolved, 1_048_576);
      assert.equal(bytes.length, claim.result.size);
      assert.equal(sha256(bytes), claim.result.sha256);
      const saved = object(JSON.parse(bytes.toString()));
      const observation = object(saved.observation);
      const row = object(observation.releaseRevision);
      const receipt = row.receipt ?? observation.receipt;
      assert.ok(receipt && typeof receipt === "object" && !Array.isArray(receipt));
      const commitId = string(object(receipt).commitId);
      const commitDigest = string(object(receipt).commitDigest, 64);
      return {
        version: integer(row.version),
        label: string(row.label),
        revision: string(row.revision),
        manifestHash: string(row.manifestHash),
        bindingVersion: integer(row.bindingVersion),
        fence: string(row.fence),
        workspaceId: string(row.workspaceId),
        files: fileRecords(observation.files ?? observation.canonicalFiles),
        commitId,
        commitDigest,
        receiptSha256: sha256(canonicalJson(receipt)),
        ...(id === "ordinary-tools"
          ? {
              jobId: string(observation.jobId),
              executionId: string(observation.executionId),
              taskId: string(object(observation.task).taskId),
              conversationId: string(observation.conversationId),
              eventThrough: integer(row.eventThrough),
              eventPrefixSha256: string(row.eventPrefixSha256, 64),
            }
          : {}),
      };
    } catch {
      return undefined;
    }
  };
  const seed = devices.initial.seed;
  const v1 = retained.v1;
  const v2 = retained.v2;
  const v5 = await revision("workspace-atomicity");
  const v6 = await revision("ordinary-tools");
  const workspaceId = seed.workspace.binding.workspaceId;
  if (
    !v5 ||
    !v6 ||
    v5.version !== 5 ||
    v5.label !== "workspace-atomicity" ||
    v6.version !== 6 ||
    v6.label !== "ordinary-tools" ||
    v5.workspaceId !== workspaceId ||
    v6.workspaceId !== workspaceId
  )
    return {};
  return {
    releaseLedger: {
      agentId: seed.agentId,
      workspaceId,
      bindingVersion: v1.bindingVersion,
      currentRevision: v6.revision,
      currentFence: v6.fence,
      revisions: [
        {
          version: 1,
          label: "create",
          revision: v1.revision,
          manifestHash: v1.manifestHash,
          bindingVersion: v1.bindingVersion,
          fence: null,
          files: [],
        },
        {
          version: 2,
          label: "seed",
          revision: v2.binding.revision,
          manifestHash: v2.binding.manifestHash,
          bindingVersion: v2.binding.bindingVersion,
          fence: v2.fence,
          files: v2.files,
          commitId: v2.receipt.commitId,
          commitDigest: v2.receipt.commitDigest,
          receiptSha256: sha256(canonicalJson(v2.receipt)),
        },
        {
          version: 3,
          label: "phase-a",
          revision: devices.a.workspace.binding.revision,
          manifestHash: devices.a.workspace.binding.manifestHash,
          bindingVersion: devices.a.workspace.binding.bindingVersion,
          fence: devices.a.oldLease.fence,
          files: devices.a.workspace.files,
          commitId: devices.a.commitId,
          commitDigest: devices.a.commitDigest,
          receiptSha256: devices.a.receiptSha256,
          jobId: devices.a.jobId,
          executionId: devices.a.executionId,
          taskId: devices.a.admission.taskId,
          conversationId: devices.a.conversationId,
          eventThrough: devices.a.eventThrough,
          eventPrefixSha256: devices.a.eventPrefixSha256,
        },
        {
          version: 4,
          label: "phase-b",
          revision: devices.b.replacement.workspace.binding.revision,
          manifestHash: devices.b.replacement.workspace.binding.manifestHash,
          bindingVersion: devices.b.replacement.workspace.binding.bindingVersion,
          fence: devices.b.replacement.oldLease.fence,
          files: devices.b.replacement.workspace.files,
          commitId: devices.b.replacement.commitId,
          commitDigest: devices.b.replacement.commitDigest,
          receiptSha256: devices.b.replacement.receiptSha256,
          jobId: devices.b.replacement.jobId,
          executionId: devices.b.replacement.executionId,
          taskId: devices.b.replacement.admission.taskId,
          conversationId: devices.a.conversationId,
          eventThrough: devices.b.replacement.eventThrough,
          eventPrefixSha256: devices.b.replacement.eventPrefixSha256,
        },
        v5,
        v6,
      ],
    },
  };
}
const maximum = 1_048_576;
function snapshot<T>(value: T): T {
  const copy: T = JSON.parse(canonicalJson(value));
  const freeze = (item: unknown): void => {
    if (!item || typeof item !== "object" || Object.isFrozen(item)) return;
    Object.values(item).forEach(freeze);
    Object.freeze(item);
  };
  freeze(copy);
  return copy;
}
function within(root: string, path: string) {
  const local = relative(root, path);
  assert.ok(local && !isAbsolute(local) && local !== ".." && !local.startsWith(`..${sep}`));
}
async function canonicalFile(path: string, limit = maximum) {
  const bytes = await regularBytes(path, limit);
  const value: unknown = JSON.parse(bytes.toString("utf8"));
  assert.equal(bytes.toString("utf8"), `${canonicalJson(value)}\n`);
  return { bytes, value };
}

type WranglerInstallation = Pick<Installed, "candidate" | "consumer" | "cliBin" | "prepared">;

async function verifyInstalledMembers(root: string, entries: readonly FileRecord[]) {
  const smallFileLimit = 256 * 1024;
  const batchLimit = 8;
  const batch: Promise<void>[] = [];
  const drain = async () => {
    const results = await Promise.allSettled(batch);
    batch.length = 0;
    for (const result of results) if (result.status === "rejected") throw result.reason;
  };
  const verify = async (file: FileRecord) => {
    const path = resolve(root, file.path);
    within(root, path);
    await verifyReadonlyRegularFile(path, file);
  };
  for (const file of entries) {
    if (file.size > smallFileLimit) {
      if (batch.length) await drain();
      await verify(file);
    } else {
      batch.push(verify(file));
      if (batch.length === batchLimit) await drain();
    }
  }
  if (batch.length) await drain();
}

/** Import only the authenticated, readonly installed closure, never checkout Wrangler. */
async function installedWrangler({ candidate, consumer, cliBin }: WranglerInstallation): Promise<{
  bin: string;
  environment: typeof import("../packages/fortipi-cli/dist/wrangler.js").wranglerEnvironment;
}> {
  assert.equal(await realpath(consumer), consumer);
  assert.ok(!consumer.startsWith(`${repository}${sep}`) && consumer !== repository);
  const verifyPackage = async (sourceName: "fortipi-cli" | "fortipi-contract") => {
    const root = await realpath(
      resolve(consumer, "node_modules", `@${candidate.scope}/${sourceName}`),
    );
    within(resolve(consumer, "node_modules"), root);
    for (let parent = root; parent !== consumer; parent = dirname(parent)) {
      const stat = await lstat(parent);
      assert.ok(stat.isDirectory() && !stat.isSymbolicLink());
      assert.equal(stat.mode & 0o222, 0);
    }
    const pkg = candidate.packages.filter((row) => row.sourceName === sourceName);
    assert.equal(pkg.length, 1);
    const entries = pkg[0]?.entries;
    assert.ok(entries);
    await verifyInstalledMembers(root, entries);
    return { root, entries };
  };
  // Wrangler imports profiles/config, which imports this separate public package.
  await verifyPackage("fortipi-contract");
  const { root, entries } = await verifyPackage("fortipi-cli");
  const entry = resolve(root, "dist/wrangler.js");
  assert.ok(entries.some((file) => file.path === "dist/wrangler.js"));
  assert.equal(await realpath(cliBin), resolve(root, "dist/bin.js"));
  const port = (await import(
    pathToFileURL(entry).href
  )) as typeof import("../packages/fortipi-cli/dist/wrangler.js");
  assert.equal(typeof port.wranglerEnvironment, "function");
  const bin = await port.wranglerBin(); // Existing exact Node/Wrangler pin guard.
  within(root, bin);
  assert.ok(entries.some((file) => resolve(root, file.path) === bin));
  return { bin, environment: port.wranglerEnvironment };
}

/** Release-only versions commands do not pass through the public CLI's deploy/secret allowlist. */
export async function installedRecoveryWrangler(
  installed: WranglerInstallation,
  operationId: string,
  phaseF?: PhaseFProviderEvidence,
): Promise<NonNullable<RecoveryPorts["wrangler"]>> {
  const { prepared } = installed;
  const upload = recoveryUploadArgs(prepared, operationId, phaseF);
  const { bin, environment } = await installedWrangler(installed);
  return {
    async run(request, deployVersionId) {
      assert.equal(request.cwd, prepared);
      assert.equal(request.deploymentAuth, true);
      const args =
        deployVersionId === undefined ? upload : recoveryDeployArgs(prepared, deployVersionId);
      assert.ok(
        request.args.length === args.length && args.every((value, i) => request.args[i] === value),
        "Unsupported installed Wrangler recovery command",
      );
      const result = await execute(
        process.execPath,
        [bin, ...args],
        prepared,
        environment({ args, cwd: prepared, deploymentAuth: true }),
        120_000,
      );
      assert.ok(
        result.code === 0 && !result.timedOut,
        "Installed Wrangler recovery command unconfirmed",
      );
      return "";
    },
  };
}

/** Verify the actual current operate attempt, source bytes and main before any CF use. */
async function authorize(candidate: CandidateManifest, request: GitHubRequest) {
  assert.equal(process.env.GITHUB_ACTIONS, "true");
  await dispatchEnvironment();
  assert.ok(
    process.env.OPERATION === "deploy" ||
      process.env.OPERATION === "recover" ||
      process.env.OPERATION === "verify",
  );
  assert.equal(process.env.SOURCE_SHA, candidate.sourceCommit);
  assert.equal(process.env.RELEASE_VERSION, candidate.version);
  assert.equal(process.env.RELEASE_SCOPE, candidate.scope);
  assert.equal(process.env.EXPECTED_TAG, candidate.tag);
  await privilegedCheckout(candidate);
  await trustedMain(candidate, request);
  const producer = await evidenceProducer(repository, candidate, "live", request);
  assert.equal(producer.workflowPath, ".github/workflows/deploy.yml");
  const base = `/repos/${REPOSITORY}`;
  for (const path of [
    `${base}/actions/runs/${producer.runId}`,
    `${base}/actions/runs/${producer.runId}/attempts/${producer.runAttempt}`,
  ]) {
    const run = object(await request(path));
    assert.equal(run.id, producer.runId);
    assert.equal(run.run_attempt, producer.runAttempt);
    assert.equal(run.workflow_id, producer.workflowId);
    assert.equal(run.head_sha, candidate.sourceCommit);
    assert.equal(run.head_branch, "main");
    assert.equal(run.event, "workflow_dispatch");
    assert.equal(run.status, "in_progress");
    assert.equal(run.conclusion, null);
    assert.equal(object(run.repository).id, REPOSITORY_ID);
    assert.equal(object(run.head_repository).id, REPOSITORY_ID);
    assert.equal(string(run.path).split("@")[0], producer.workflowPath);
    freshness(string(run.updated_at), 6);
  }
  const content = object(
    await request(`${base}/contents/${producer.workflowPath}?ref=${candidate.sourceCommit}`),
  );
  assert.equal(content.encoding, "base64");
  assert.ok(typeof content.content === "string");
  assert.equal(
    sha256(Buffer.from(content.content.replaceAll("\n", ""), "base64")),
    producer.workflowSha256,
  );
  const jobs: Record<string, unknown>[] = [];
  let total = Infinity;
  for (let page = 1; jobs.length < total; page++) {
    assert.ok(page <= 20);
    const response = object(
      await request(
        `${base}/actions/runs/${producer.runId}/attempts/${producer.runAttempt}/jobs?per_page=100&page=${page}`,
      ),
    );
    total = integer(response.total_count);
    assert.ok(Array.isArray(response.jobs) && response.jobs.length > 0);
    jobs.push(...response.jobs.map(object));
  }
  const matching = jobs.filter((job) => job.name === "operate");
  assert.equal(matching.length, 1);
  const job = matching[0];
  assert.ok(job);
  assert.equal(job.run_id, producer.runId);
  assert.equal(job.head_sha, candidate.sourceCommit);
  assert.equal(job.status, "in_progress");
  assert.equal(job.conclusion, null);
  freshness(string(job.started_at), 6);
}

interface PreparedRecoveryContext {
  schemaVersion: 1;
  operationId: string;
  deployment: DeploymentIdentity;
  canary: ApplicationRecoveryBefore;
  before: FileRecord;
}
interface LiveRecoveryProviderCheckpoint {
  schemaVersion: 1;
  mode: "perform" | "verify-existing";
  original: DeploymentIdentity;
  current: DeploymentIdentity;
  currentReceipt: unknown;
  perform?: ProviderPhaseResult;
  verifyExisting?: {
    operation: unknown;
    evidence: unknown;
    before: FileRecord;
    after: FileRecord;
  };
}
async function fileRecord(path: string): Promise<FileRecord> {
  const bytes = await regularBytes(path, maximum);
  return {
    path,
    size: bytes.length,
    mode: (await lstat(path)).mode & 0o777,
    sha256: sha256(bytes),
  };
}
export async function prepareLiveRecoveryApplication(input: {
  installationPath: string;
  deploymentPath: string;
  devicesPath: string;
  directory: string;
}) {
  const local = await loadLiveDeviceInstallation(input.installationPath);
  await local.preparedVerifier.read();
  const deployment = await readJson(input.deploymentPath);
  assertDeployment(deployment);
  assert.equal(deployment.candidateSha256, local.loaded.hash, "Deployment candidate differs");
  assert.equal(
    deployment.sourceCommit,
    local.loaded.candidate.sourceCommit,
    "Deployment source differs",
  );
  assert.equal(
    deployment.assetManifestSha256,
    local.loaded.candidate.assetManifestSha256,
    "Deployment asset manifest differs",
  );
  const devices = (await readJson(input.devicesPath)) as DeviceEvidenceData;
  assertDeviceEvidenceData(devices, deployment);
  const { admin } = assertApplicationAuthorityOnly();
  const application = await authenticateApplicationDeployment(deployment, local.target, admin);
  assertApplicationDeploymentCheckpoint(application, deployment);
  const roles = new RoleContext(deployment.origin, admin);
  const pending = await openRecoveryCanary({
    installed: local.installed,
    roles,
    agentId: devices.initial.seed.agentId,
    workspace: devices.initial.seed.workspace,
  });
  const canary = await pending.seed();
  const before: ApplicationRecoveryBefore = {
    ...canary,
    schemaVersion: 1,
    candidateSha256: deployment.candidateSha256,
    sourceCommit: deployment.sourceCommit,
    deploymentId: deployment.deploymentId,
    workerVersionId: deployment.workerVersionId,
    capturedAt: new Date().toISOString(),
  };
  const checkpointDirectory = resolve(input.directory, "application-recovery");
  await mkdir(checkpointDirectory, { recursive: true, mode: 0o700 });
  const beforePath = resolve(checkpointDirectory, "application-before.json");
  await saveJson(beforePath, before);
  const context: PreparedRecoveryContext = {
    schemaVersion: 1,
    operationId: randomBytes(16).toString("hex"),
    deployment,
    canary: before,
    before: await fileRecord(beforePath),
  };
  await saveJson(resolve(input.directory, "prepared-recovery.json"), context);
}
export async function observeLiveRecoveryProvider(input: {
  candidatePath: string;
  installationPath: string;
  deploymentPath: string;
  proofsPath: string;
  directory: string;
}) {
  const local = await loadLiveDeviceInstallation(input.installationPath);
  const provider = assertProviderAuthorityOnly();
  const loaded = local.loaded;
  assert.equal(local.candidatePath, input.candidatePath);
  const deployment = await readJson(input.deploymentPath);
  assertDeployment(deployment);
  const read = cloudflareRequest(
    provider.account,
    local.target.accountBindingSha256,
    provider.token,
  );
  const cli = await canonicalFile(`${input.deploymentPath}.cli.json`);
  const readPorts = { read, publicTransport: fetch, preparedVerifier: local.preparedVerifier };
  if (local.context.operation === "verify") {
    const bundle = await readProofBundle(input.proofsPath);
    const matches = bundle.proofs.filter(({ receipt }) => {
      const current = receipt.deployments[0];
      return (
        receipt.kind === "live" &&
        receipt.candidateSha256 === loaded.hash &&
        receipt.sourceCommit === loaded.candidate.sourceCommit &&
        receipt.deployments.length === 1 &&
        current !== undefined &&
        canonicalJson(stable(current as DeploymentIdentity)) === canonicalJson(stable(deployment))
      );
    });
    assert.equal(matches.length, 1);
    const proof = matches[0];
    assert.ok(proof);
    const request = githubRequest(process.env.GITHUB_TOKEN);
    const reader = createExistingApplicationRecoveryCoordinator(
      {
        candidatePath: input.candidatePath,
        candidateSha256: loaded.hash,
        sourceCommit: loaded.candidate.sourceCommit,
        preparedDirectory: local.installed.prepared,
        target: local.target,
        current: deployment,
        proof,
        proofsRoot: resolve(dirname(input.proofsPath), "proofs"),
      },
      request,
      async () => readPorts,
    );
    try {
      const result = await reader.verifyExisting();
      assert.equal(result.status, "lineage-confirmed");
      if (result.status !== "lineage-confirmed") throw new Error("Unavailable");
      const recoveryFile = "post-cutover-recovery-receipt.json";
      if (proof.receipt.files.some(({ path }) => path === recoveryFile)) {
        const receipt = canonicalLiveJson(await inventoriedLiveMember(proof, recoveryFile));
        assertPostCutoverRecoveryReceipt(receipt, {
          sourceCommit: loaded.candidate.sourceCommit,
          candidateSha256: loaded.hash,
          scope: loaded.candidate.scope,
          workerName: deployment.workerName,
        });
        assert.deepEqual(receipt.producer, proof.receipt.producer);
        assert.deepEqual(receipt.intent.target, local.target);
        const phaseF = verifyPhaseFWrangler(
          await regularBytes(resolve(local.installed.prepared, "wrangler.json")),
          receipt.intent,
          await authenticatePostCutoverRecoveryArtifacts({ receipt, request }),
        );
        assert.deepEqual(stable(receipt.phases.f), stable(result.operation.before));
        assert.equal(
          await authenticateRecoveryProviderVersion(
            receipt.phases.f.workerName,
            receipt.phases.f.workerVersionId,
            phaseF.binding,
            read,
            phaseF.providerConfigSha256,
          ),
          phaseF.providerVersionSha256,
        );
        // Historical authentication follows the canary observation. Recheck before retention.
        const active = projectUnsplitRollout(
          await read(`/workers/scripts/${encodeURIComponent(deployment.workerName)}/deployments`),
        );
        assert.ok(
          active?.workerVersionId === result.current.workerVersionId &&
            active.deploymentId === result.current.deploymentId,
          "Recovered canary rollout changed or unavailable",
        );
      }
      const checkpointDirectory = resolve(input.directory, "application-recovery");
      await mkdir(checkpointDirectory, { recursive: true, mode: 0o700 });
      const copied = async (record: FileRecord, name: string) => {
        const path = resolve(checkpointDirectory, name);
        await writeFile(path, await regularBytes(record.path, maximum), {
          flag: "wx",
          mode: 0o600,
        });
        return fileRecord(path);
      };
      const before = await copied(result.before, "application-before.json");
      const after = await copied(result.after, "application-after.json");
      const checkpoint: LiveRecoveryProviderCheckpoint = {
        schemaVersion: 1,
        mode: "verify-existing",
        original: deployment,
        current: result.current,
        currentReceipt: { ...object(cli.value), workerVersionId: result.current.workerVersionId },
        verifyExisting: {
          operation: result.operation,
          evidence: result.evidence,
          before,
          after,
        },
      };
      await saveJson(resolve(input.directory, "provider-checkpoint.json"), checkpoint);
    } finally {
      await reader.dispose();
    }
    return;
  }
  const context = (await readJson(
    resolve(input.directory, "prepared-recovery.json"),
  )) as PreparedRecoveryContext;
  assert.equal(context.schemaVersion, 1);
  assert.deepEqual(context.deployment, deployment);
  let phaseF: ReturnType<typeof verifyPhaseFWrangler> | undefined;
  if (local.context.operation === "recover") {
    const { receipt, phaseF: proof } = await authenticatePerformedRecoveryPhaseF({
      loaded,
      currentJob: local.job,
      request: githubRequest(process.env.GITHUB_TOKEN),
    });
    assert.deepEqual(receipt.intent.target, local.target);
    assert.deepEqual(stable(receipt.phases.f), stable(deployment));
    phaseF = verifyPhaseFWrangler(
      await regularBytes(resolve(local.installed.prepared, "wrangler.json")),
      receipt.intent,
      proof,
    );
  } else assert.equal(local.context.operation, "deploy");
  const result = await recoverProvider(
    {
      candidatePath: input.candidatePath,
      candidateSha256: loaded.hash,
      sourceCommit: loaded.candidate.sourceCommit,
      preparedDirectory: local.installed.prepared,
      target: local.target,
      before: deployment,
      operationId: context.operationId,
      journalDirectory: resolve(input.directory, "provider-recovery"),
      checkpointDirectory: resolve(input.directory, "application-recovery"),
      beforeCheckpoint: context.before,
      mode: "perform",
      ...(phaseF ? { phaseF } : {}),
    },
    {
      ...readPorts,
      wrangler: await installedRecoveryWrangler(local.installed, context.operationId, phaseF),
    },
  );
  const checkpoint: LiveRecoveryProviderCheckpoint = {
    schemaVersion: 1,
    mode: "perform",
    original: deployment,
    current: result.current,
    currentReceipt: { ...object(cli.value), workerVersionId: result.current.workerVersionId },
    perform: result,
  };
  await saveJson(resolve(input.directory, "provider-checkpoint.json"), checkpoint);
}

/** Application-only evidence consumes provider-authenticated token-free checkpoints. */
export async function runLiveRecoveryEvidence(
  input: LiveRecoveryEvidenceInput,
  observer?: LiveRecoveryEvidenceObserver,
): Promise<LiveRecoveryEvidenceResult> {
  const observeStep: LiveRecoveryEvidenceObserver = (step, event) => {
    try {
      observer?.(step, event);
    } catch {
      // Diagnostics cannot replace the original result or error.
    }
  };
  try {
    const bound = snapshot(input);
    assert.deepEqual(Object.keys(bound).sort(), [
      "candidatePath",
      "deploymentPath",
      "fixture",
      "installationPath",
      "out",
      "proofsPath",
      ...(bound.providerDirectory ? ["providerDirectory"] : []),
      ...(bound.devicesPath ? ["devicesPath"] : []),
    ]);
    for (const path of Object.values(bound)) assert.ok(isAbsolute(path) && resolve(path) === path);
    for (const path of [
      bound.deploymentPath,
      `${bound.deploymentPath}.provider-version.json`,
      `${bound.deploymentPath}.recovery-current.json`,
    ])
      assert.ok(path !== bound.out && !path.startsWith(`${bound.out}${sep}`));
    const request = githubRequest(process.env.GITHUB_TOKEN);
    observeStep("candidate-load", "enter");
    const local = await loadLiveDeviceInstallation(bound.installationPath);
    const loaded = local.loaded;
    assert.equal(local.candidatePath, bound.candidatePath);
    observeStep("candidate-load", "exit");
    observeStep("authorize", "enter");
    await authorize(loaded.candidate, request);
    observeStep("authorize", "exit");
    const operation = process.env.OPERATION;
    const target = local.target;
    const prepared = local.installed.prepared;
    assert.equal(await realpath(prepared), prepared);
    const fixture = resolve(repository, "tests/clients/fixtures/local.json");
    assert.equal(bound.fixture, fixture);
    assert.deepEqual(await readJson(fixture), { schemaVersion: 1, mode: "local", seed: 1010 });
    const original = await canonicalFile(bound.deploymentPath);
    assertDeployment(original.value);
    const before = original.value;
    const devices = bound.devicesPath
      ? ((await canonicalFile(bound.devicesPath)).value as unknown as DeviceEvidenceData)
      : undefined;
    if (devices) assertDeviceEvidenceData(devices, before);
    const selection = await authenticateSelectionEvidence({ loaded, deployment: before });
    assert.equal(before.candidateSha256, loaded.hash);
    assert.equal(before.sourceCommit, loaded.candidate.sourceCommit);
    assert.equal(before.accountBindingSha256, target.accountBindingSha256);
    assert.equal(before.backend, target.backend);
    assert.equal(before.slot, target.slot ?? "production");
    const deployment = object(object(target.operator).deployment);
    assert.equal(before.workerName, deployment.name);
    assert.equal(before.origin, deployment.origin);
    freshness(before.checkedAt, 0.25);
    const cli = await canonicalFile(`${bound.deploymentPath}.cli.json`);
    const receipt = object(cli.value);
    assert.deepEqual(Object.keys(receipt).sort(), [
      "assetManifestSha256",
      "configSha256",
      "origin",
      "packageVersion",
      "sourceCommit",
      "targets",
      "workerName",
      "workerVersionId",
    ]);
    assert.equal(receipt.workerVersionId, before.workerVersionId);
    assert.equal(receipt.workerName, before.workerName);
    assert.equal(receipt.origin, before.origin);
    assert.equal(receipt.sourceCommit, loaded.candidate.sourceCommit);
    assert.equal(receipt.packageVersion, loaded.candidate.version);
    assert.equal(receipt.assetManifestSha256, loaded.candidate.assetManifestSha256);
    assert.equal(receipt.configSha256, sha256(canonicalJson(object(target.operator).runtime)));
    assert.ok(
      Array.isArray(receipt.targets) &&
        receipt.targets.length === 1 &&
        (receipt.targets[0] === before.origin || `https://${receipt.targets[0]}` === before.origin),
    );
    observeStep("prepared", "enter");
    await local.preparedVerifier.read();
    observeStep("prepared", "exit");
    observeStep("installed", "enter");
    await installedWrangler(local.installed);
    observeStep("installed", "exit");
    const localInput = {
      candidate: loaded.candidate,
      candidateSha256: loaded.hash,
      proofsPath: bound.proofsPath,
      request,
    };
    // Authenticate the original completed LOCAL producer/archive before any
    // deployment or application credential access. JSON labels grant no authority.
    if (before.backend === "free") observeStep("local-proof", "enter");
    const localInfrastructure =
      before.backend === "free" ? await readLocalInfrastructureProof(localInput) : undefined;
    if (before.backend === "free") observeStep("local-proof", "exit");
    observeStep("authorize", "enter");
    await authorize(loaded.candidate, request);
    observeStep("authorize", "exit");
    assert.equal(process.env.OPERATION, operation);
    const { admin } = assertApplicationAuthorityOnly();
    assert.ok(bound.providerDirectory, "Provider checkpoint directory required");
    const providerDirectory = bound.providerDirectory;
    const providerCheckpoint = (await readJson(
      resolve(providerDirectory, "provider-checkpoint.json"),
    )) as LiveRecoveryProviderCheckpoint;
    assert.equal(providerCheckpoint.schemaVersion, 1);
    assert.equal(providerCheckpoint.mode, operation === "verify" ? "verify-existing" : "perform");
    assert.deepEqual(providerCheckpoint.original, before);
    observeStep("initial-observe", "enter");
    const application = await authenticateApplicationDeployment(before, target, admin);
    assertApplicationDeploymentCheckpoint(application, before);
    observeStep("initial-observe", "exit");
    const infrastructure = (deployment: DeploymentIdentity) =>
      deployment.backend === "free"
        ? {
            infrastructure: {
              async read() {
                return { unavailable: "metrics-unavailable" as const };
              },
            },
          }
        : {};
    const checkpointDirectory = resolve(bound.out, "application-recovery");
    const journalDirectory = resolve(bound.out, "provider-recovery");
    const currentReceiptPath = `${bound.deploymentPath}.provider-version.json`;
    const recoveryFactsPath = `${bound.out}.recovery-link.json`;
    const activeObservationPath = `${bound.deploymentPath}.recovery-current.json`;
    const retainOriginals = async () => {
      assert.equal(await realpath(bound.out), bound.out);
      assert.equal((await lstat(bound.out)).mode & 0o777, 0o700);
      await mkdir(journalDirectory, { mode: 0o700, recursive: true });
      assert.equal(await realpath(journalDirectory), journalDirectory);
      assert.equal((await lstat(journalDirectory)).mode & 0o777, 0o700);
      await writeFile(resolve(journalDirectory, "original-deployment.json"), original.bytes, {
        flag: "wx",
        mode: 0o600,
      });
      await writeFile(resolve(journalDirectory, "original-deployment.cli.json"), cli.bytes, {
        flag: "wx",
        mode: 0o600,
      });
    };
    const forbiddenValues = [admin, process.env.GITHUB_TOKEN ?? ""];
    let current: DeploymentIdentity;
    let linked: Record<string, unknown>;
    let currentReceipt: unknown;
    let childStartupObservation = before;
    if (operation !== "verify") {
      const preparedContext = (await readJson(
        resolve(providerDirectory, "prepared-recovery.json"),
      )) as PreparedRecoveryContext;
      const provider = providerCheckpoint.perform;
      assert.ok(provider);
      assert.deepEqual(provider.transition.before, before);
      const module = (await import(
        pathToFileURL(
          local.installed.resolveExport(`@${local.installed.candidate.scope}/fortipi-client/node`),
        ).href
      )) as typeof import("../packages/fortipi-client/dist/node.js");
      const client = new module.FortiPiClient({
        endpoint: before.origin,
        credentials: async () => admin,
      });
      let confirmed = false;
      let qualified = false;
      const bridge: ApplicationRecoveryBridge = {
        async prepared() {
          return {
            before: preparedContext.canary,
            canary: preparedContext.canary as PublicRecoveryCanary,
            client,
          };
        },
        async perform(record) {
          assert.equal(confirmed, false);
          assert.equal(record.sha256, preparedContext.before.sha256);
          await retainOriginals();
          for (const name of [
            "intent.json",
            "upload-attempt.json",
            "deployment-attempt.json",
            "transition.json",
          ])
            await writeFile(
              resolve(journalDirectory, name),
              await regularBytes(resolve(providerDirectory, "provider-recovery", name), maximum),
              { flag: "wx", mode: 0o600 },
            );
          confirmed = true;
          const transition = provider.transition;
          return {
            status: "operation-confirmed" as const,
            before: transition.before,
            after: transition.after,
            requestedStrategy: transition.requestedStrategy,
            strategyReadBack: transition.strategyReadBack,
            reset: transition.reset,
            incarnation: transition.incarnation,
            eviction: transition.eviction,
            physicalHostLoss: transition.physicalHostLoss,
            operationEvidenceSha256: provider.transitionSha256,
          };
        },
        async finish(record) {
          assert.equal(confirmed, true);
          assert.equal(qualified, false);
          const proof: ApplicationRecoveryProof = {
            schemaVersion: 1,
            sourceCommit: loaded.candidate.sourceCommit,
            candidateSha256: loaded.hash,
            operationId: provider.transition.operationId,
            transitionSha256: provider.transitionSha256,
            before: {
              ...preparedContext.before,
              path: "application-recovery/application-before.json",
            },
            after: { ...record, path: "application-recovery/application-after.json" },
          };
          await saveJson(resolve(journalDirectory, applicationRecoveryProofFile), proof);
          qualified = true;
          return {
            status: "qualified" as const,
            operationEvidenceSha256: provider.transitionSha256,
          };
        },
      };
      await runEvidence(
        "live",
        bound.candidatePath,
        bound.fixture,
        bound.out,
        bound.deploymentPath,
        {
          checkpointDirectory,
          coordinator: { mode: "perform", bridge },
          forbiddenValues,
          ...infrastructure(before),
        },
        devices,
        selection,
      );
      assert.ok(confirmed && qualified);
      const proofFile = await canonicalFile(
        resolve(journalDirectory, applicationRecoveryProofFile),
      );
      const proof = proofFile.value as ApplicationRecoveryProof;
      current = providerCheckpoint.current;
      currentReceipt = providerCheckpoint.currentReceipt;
      await validateApplicationRecoveryCheckpoints({
        checkpointDirectory,
        candidateSha256: loaded.hash,
        sourceCommit: loaded.candidate.sourceCommit,
        before: { ...proof.before, path: resolve(bound.out, proof.before.path) },
        after: { ...proof.after, path: resolve(bound.out, proof.after.path) },
        provider: { ...provider, current },
      });
      linked = {
        mode: "perform",
        operationId: proof.operationId,
        transitionSha256: proof.transitionSha256,
        proofSha256: sha256(proofFile.bytes),
        before: proof.before,
        after: proof.after,
        transitionBefore: provider.transition.before,
        transitionAfter: provider.transition.after,
      };
    } else {
      const verified = providerCheckpoint.verifyExisting;
      assert.ok(verified);
      current = providerCheckpoint.current;
      childStartupObservation = current;
      currentReceipt = providerCheckpoint.currentReceipt;
      await saveJson(activeObservationPath, current);
      const bundle = await readProofBundle(bound.proofsPath);
      const matches = bundle.proofs.filter(
        ({ artifact }) => canonicalJson(artifact) === canonicalJson(verified.evidence),
      );
      assert.equal(matches.length, 1);
      const proof = matches[0];
      assert.ok(proof);
      const originalProof = await canonicalFile(
        resolve(proof.directory, "claims/provider-recovery", applicationRecoveryProofFile),
      );
      const originalLiveClaims = await authenticatedLiveClaims(
        proof.directory,
        proof.receipt.claims,
      );
      let delivered = false;
      await runEvidence(
        "live",
        bound.candidatePath,
        bound.fixture,
        bound.out,
        activeObservationPath,
        {
          checkpointDirectory,
          coordinator: {
            mode: "verify-existing",
            bridge: {
              verifyExisting: async () => {
                assert.equal(delivered, false);
                delivered = true;
                await retainOriginals();
                await mkdir(checkpointDirectory, { recursive: true, mode: 0o700 });
                const copy = async (record: FileRecord, name: string) => {
                  const path = resolve(checkpointDirectory, name);
                  await writeFile(path, await regularBytes(record.path, maximum), {
                    flag: "wx",
                    mode: 0o600,
                  });
                  return { ...record, path };
                };
                return snapshot({
                  status: "lineage-confirmed" as const,
                  operation: verified.operation as never,
                  evidence: verified.evidence as never,
                  current,
                  before: await copy(verified.before, "application-before.json"),
                  after: await copy(verified.after, "application-after.json"),
                });
              },
            },
          },
          forbiddenValues,
          ...infrastructure(current),
        },
        devices,
        selection
          ? {
              ...selection,
              originalLiveClaims,
              ...(await retainedReleaseLedger(proof.directory, proof.receipt.claims, devices)),
            }
          : selection,
      );
      assert.ok(delivered);
      const originalRecord = originalProof.value as ApplicationRecoveryProof;
      linked = {
        mode: "verify-existing",
        evidence: verified.evidence,
        operationId: originalRecord.operationId,
        transitionSha256: object(verified.operation).operationEvidenceSha256,
        proofSha256: sha256(originalProof.bytes),
        before: originalRecord.before,
        after: originalRecord.after,
        transitionBefore: object(verified.operation).before,
        transitionAfter: object(verified.operation).after,
      };
    }
    if (localInfrastructure) {
      await authorize(loaded.candidate, request);
      assert.deepEqual(
        await readLocalInfrastructureProof(localInput),
        localInfrastructure,
        "Original LOCAL infrastructure predecessor changed during the child run",
      );
    }
    assert.deepEqual(await regularBytes(bound.deploymentPath, maximum), original.bytes);
    assert.deepEqual(await regularBytes(`${bound.deploymentPath}.cli.json`, maximum), cli.bytes);
    const childGate = await canonicalFile(resolve(bound.out, "gate.json"), 8_000_000);
    assertGate(childGate.value);
    assert.equal(childGate.value.kind, "live");
    assert.equal(childGate.value.sourceCommit, loaded.candidate.sourceCommit);
    assert.equal(childGate.value.candidateSha256, loaded.hash);
    assert.deepEqual(childGate.value.deployments, [childStartupObservation]);
    await verifyPayload(bound.out, childGate.value.files, ["gate.json"]);
    await saveJson(currentReceiptPath, currentReceipt);
    if (operation !== "verify") await saveJson(activeObservationPath, current);
    await saveJson(recoveryFactsPath, {
      schemaVersion: 1,
      sourceCommit: loaded.candidate.sourceCommit,
      candidateSha256: loaded.hash,
      original: before,
      childStartupObservation,
      current,
      childGateSha256: sha256(childGate.bytes),
      originalDeploymentSha256: sha256(original.bytes),
      originalCliSha256: sha256(cli.bytes),
      currentReceiptSha256: sha256(`${canonicalJson(currentReceipt)}\n`),
      receiptProvenance: "provider-confirmed-version; not a second CLI invocation",
      ...linked,
    });
    return { currentReceiptPath, recoveryFactsPath };
  } catch {
    throw new Error(
      "Live application recovery evidence unavailable or inconsistent; no claim qualified",
    );
  }
}

if (import.meta.main) {
  try {
    const args = (await import("./verify-release-gates.ts")).cliArgs();
    if (process.argv[2] === "prepare")
      await prepareLiveRecoveryApplication({
        installationPath: resolve(string(args.installation)),
        deploymentPath: resolve(string(args.deployment)),
        devicesPath: resolve(string(args.devices)),
        directory: resolve(string(args.directory)),
      });
    else if (process.argv[2] === "provider")
      await observeLiveRecoveryProvider({
        candidatePath: resolve(string(args.candidate)),
        installationPath: resolve(string(args.installation)),
        deploymentPath: resolve(string(args.deployment)),
        proofsPath: resolve(string(args.proofs)),
        directory: resolve(string(args.directory)),
      });
    else throw new Error("Unknown live recovery evidence operation");
  } catch {
    process.stderr.write("Live recovery authority checkpoint unavailable or inconsistent.\n");
    process.exitCode = 1;
  }
}
