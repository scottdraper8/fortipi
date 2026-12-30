import assert from "node:assert/strict";
import { Buffer } from "node:buffer";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { repository } from "./build-workspaces.ts";
import { assertCutoverReceipt, type CutoverReceipt } from "./live-infrastructure-identity.ts";
import type { PostCutoverRecoveryReceipt } from "./post-cutover-deploy-recovery.ts";
import { assertPostCutoverRecoveryControl } from "./post-cutover-recovery-evidence.ts";
import {
  type ArtifactReference,
  assertCandidate,
  assertDeployment,
  assertProducer,
  type CandidateManifest,
  canonicalJson,
  type DeploymentIdentity,
  digest,
  type FileRecord,
  freshness,
  type GitHubRequest,
  integer,
  object,
  type Producer,
  privilegedCheckout,
  REPOSITORY,
  REPOSITORY_ID,
  sha256,
  string,
  trustedMain,
} from "./verify-release-gates.ts";

export type DevicePhase = "initial" | "a" | "b" | "cleanup";
export type DeviceJob = DevicePhase | "operate" | "selection-recovery";
export interface LoadedDeviceCandidate {
  candidate: CandidateManifest;
  hash: string;
  directory?: string;
}
/** Nonsecret execution context projected by the trusted caller, never permission. */
export interface CurrentDeviceJobContext {
  job: DeviceJob;
  runId: number;
  runAttempt: number;
  repository: string;
  repositoryId: number;
  sourceCommit: string;
  ref: string;
  event: string;
  workflowRef: string;
  runnerName: string;
  runnerEnvironment: string;
  runnerOs: string;
  operation: "deploy" | "verify" | "recover";
}
export interface DeviceJobObservation {
  producer: Producer;
  job: {
    id: number;
    name: string;
    runnerId: number;
    runnerName: string;
    labels: readonly string[];
    startedAt: string;
    completedAt: string | null;
  };
  checkedAt: string;
}
/** Loaded candidates may include their harmless local directory. No read context
 * or verified/permission boolean is accepted or returned here. */
export interface DevicePhaseMetadata {
  schemaVersion: 1;
  phase: DevicePhase;
  mode: "perform" | "verify-existing";
  sourceCommit: string;
  candidateSha256: string;
  scope: string;
  producer: Producer;
  jobId: number;
  deployment: DeploymentIdentity;
  checkedAt: string;
  files: FileRecord[];
  initialReference?: ArtifactReference;
  aReference?: ArtifactReference;
  bReference?: ArtifactReference;
  custody?: { reference: ArtifactReference; record: FileRecord };
  cutover?: CutoverReceipt;
  recovery?: PostCutoverRecoveryReceipt;
}
export interface DevicePhaseReadInput {
  loaded: LoadedDeviceCandidate;
  phase: DevicePhase;
  mode: "perform" | "verify-existing";
  reference: ArtifactReference;
  context: { mode: "current"; current: CurrentDeviceJobContext } | { mode: "historical" };
  /** Independently observed original V0 for performed history; never from cipher. */
  deployment: DeploymentIdentity;
  expectedLinks: {
    initial?: ArtifactReference;
    a?: ArtifactReference;
    b?: ArtifactReference;
  };
}
/** Strict transport extension: all regular ZIP names, exact bounded selected
 * members from the digest-verified archive. This stays in trusted setup.
 * The existing byte-only verifyArtifact port cannot prove namespace closure. */
export type DevicePhaseRequest = GitHubRequest & {
  verifyArtifactMembers(
    reference: ArtifactReference,
    bounds: Readonly<Record<string, number>>,
  ): Promise<{ names: readonly string[]; members: Readonly<Record<string, Buffer>> }>;
};
export interface DeviceRecordBytes {
  record: FileRecord;
  /** Immutable exact bytes; consumers may decode a copy, never mutate the cache. */
  base64: string;
  data: unknown;
}
export interface DevicePhaseArtifact {
  reference: ArtifactReference;
  metadata: DevicePhaseMetadata;
  metadataSha256: string;
  metadataBase64: string;
  job: DeviceJobObservation;
  payloads: Readonly<Record<string, DeviceRecordBytes>>;
}
/** Cleanup ownership only; the body is a public allocation/revocation journal,
 * not device evidence, role custody or permission to mint another credential. */
export interface DeviceOwnershipJournal {
  schemaVersion: 1;
  sourceCommit: string;
  candidateSha256: string;
  scope: string;
  producer: Producer;
  jobId: number;
  checkedAt: string;
  body: Record<string, unknown>;
}
export interface DeviceOwnershipArtifact {
  reference: ArtifactReference;
  journal: DeviceOwnershipJournal;
  sha256: string;
  base64: string;
  job: DeviceJobObservation;
  conclusion: "success" | "failure" | "cancelled";
}
const jobs: Readonly<Record<DeviceJob, string>> = Object.freeze({
  initial: "initial-installed-deployment",
  a: "live-device-a",
  b: "live-device-b",
  cleanup: "live-device-cleanup",
  operate: "operate",
  "selection-recovery": "selection-cleanup-recovery",
});
const base = `/repos/${REPOSITORY}`;
const workflowPath = ".github/workflows/deploy.yml";
const recoveryWorkflowPath = ".github/workflows/selection-cleanup-recovery.yml";
const maximum = 1_048_576;
const cipherMaximum = 65_536;
const phaseFiles: Readonly<Record<DevicePhase, readonly string[]>> = {
  initial: ["deployment.json", "deployment.cli.json", "seed.json", "ownership.json"],
  a: ["device-a.json"],
  b: ["device-b.json"],
  cleanup: ["device-cleanup.json"],
};
function selectedPhaseFiles(bound: DevicePhaseReadInput) {
  return bound.phase === "initial" && bound.deployment.backend === "free"
    ? [...phaseFiles.initial, "selection.json"]
    : phaseFiles[bound.phase];
}
const metadataFile = (phase: DevicePhase) =>
  phase === "initial" ? "device-initial.json" : "device-phase.json";
const artifactPrefix: Readonly<Record<DevicePhase, string>> = {
  initial: "deployment-initial",
  a: "device-a",
  b: "device-b",
  cleanup: "device-cleanup",
};
const reason = "Device phase evidence unavailable or inconsistent";
function closed(value: object, keys: readonly string[]) {
  assert.deepEqual(Object.keys(value).sort(), [...keys].sort());
}
function immutable<T>(value: T): T {
  const copy: T = JSON.parse(canonicalJson(value));
  const freeze = (item: unknown): void => {
    if (item && typeof item === "object" && !Object.isFrozen(item)) {
      Object.values(item).forEach(freeze);
      Object.freeze(item);
    }
  };
  freeze(copy);
  return copy;
}
function time(value: unknown) {
  const text = string(value);
  assert.match(text, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/);
  assert.equal(
    new Date(text).toISOString(),
    text.includes(".") ? text : text.replace(/Z$/, ".000Z"),
  );
  return Date.parse(text);
}
function loadedCandidate(value: LoadedDeviceCandidate) {
  const bound = immutable(value);
  closed(bound, ["candidate", "hash", ...(bound.directory === undefined ? [] : ["directory"])]);
  if (bound.directory !== undefined) string(bound.directory, 4096);
  assertCandidate(bound.candidate);
  const bytes = Buffer.from(`${canonicalJson(bound.candidate)}\n`);
  assert.ok(bytes.length <= 8_000_000);
  assert.equal(sha256(bytes), digest(bound.hash));
  return bound;
}
function reference(value: ArtifactReference, hash: string) {
  closed(value, [
    "runId",
    "runAttempt",
    "artifactId",
    "artifactName",
    "artifactDigest",
    "candidateSha256",
  ]);
  for (const field of [value.runId, value.runAttempt, value.artifactId]) integer(field);
  string(value.artifactName);
  assert.match(value.artifactDigest, /^sha256:[a-f0-9]{64}$/);
  assert.equal(value.candidateSha256, digest(hash), "Artifact candidate binding differs");
}
export function deviceTargetIdentitySha256(value: DeploymentIdentity): string {
  const bound = immutable(value);
  assertDeployment(bound);
  const { checkedAt: _time, ...identity } = bound;
  return sha256(canonicalJson(identity));
}

/** Only nonsecret Actions/runner fields are read. Credential/key environments
 * are deliberately absent; the caller constructs the actual GH read port. */
export function currentDeviceJobContext(): CurrentDeviceJobContext {
  try {
    assert.equal(process.platform, "linux");
    assert.equal(process.env.GITHUB_ACTIONS, "true");
    assert.equal(process.env.GITHUB_SERVER_URL, "https://github.com");
    const selected = Object.entries(jobs).filter(([, name]) => name === process.env.GITHUB_JOB);
    assert.equal(selected.length, 1);
    const entry = selected[0];
    assert.ok(entry);
    const context: CurrentDeviceJobContext = {
      job: entry[0] as DeviceJob,
      runId: integer(Number(process.env.GITHUB_RUN_ID)),
      runAttempt: integer(Number(process.env.GITHUB_RUN_ATTEMPT)),
      repository: string(process.env.GITHUB_REPOSITORY),
      repositoryId: integer(Number(process.env.GITHUB_REPOSITORY_ID)),
      sourceCommit: string(process.env.GITHUB_SHA),
      ref: string(process.env.GITHUB_REF),
      event: string(process.env.GITHUB_EVENT_NAME),
      workflowRef: string(process.env.GITHUB_WORKFLOW_REF),
      runnerName: string(process.env.RUNNER_NAME),
      runnerEnvironment: string(process.env.RUNNER_ENVIRONMENT),
      runnerOs: string(process.env.RUNNER_OS),
      operation: string(process.env.OPERATION) as CurrentDeviceJobContext["operation"],
    };
    return immutable(context);
  } catch {
    throw new Error(reason);
  }
}
async function workflowSourceAt(
  sourceCommit: string,
  path: string,
  file: string,
  request: GitHubRequest,
) {
  assert.match(sourceCommit, /^[a-f0-9]{40}$/);
  assert.ok(path === workflowPath || path === recoveryWorkflowPath);
  const workflow = (
    await promisify(execFile)("git", ["show", `${sourceCommit}:${path}`], {
      cwd: repository,
      encoding: "buffer",
      timeout: 20000,
      maxBuffer: 4_000_000,
      env: { PATH: process.env.PATH, LANG: "C" },
    })
  ).stdout;
  const registered = object(await request(`${base}/actions/workflows/${file}`));
  const workflowId = integer(registered.id);
  assert.equal(registered.path, path);
  assert.equal(registered.state, "active");
  const content = object(await request(`${base}/contents/${path}?ref=${sourceCommit}`));
  assert.equal(content.encoding, "base64");
  assert.ok(typeof content.content === "string" && content.content.length <= 4_000_000);
  assert.equal(
    sha256(Buffer.from(content.content.replaceAll("\n", ""), "base64")),
    sha256(workflow),
  );
  return { workflowId, workflowSha256: sha256(workflow) };
}

async function source(loaded: LoadedDeviceCandidate, request: GitHubRequest) {
  await privilegedCheckout(loaded.candidate);
  await trustedMain(loaded.candidate, request);
  return workflowSourceAt(loaded.candidate.sourceCommit, workflowPath, "deploy.yml", request);
}
async function observedRun(
  request: GitHubRequest,
  producer: Producer,
  sourceCommit: string,
  path: string,
  state: "in_progress" | "completed",
  conclusions: readonly ("success" | "failure" | "cancelled")[] = ["success"],
  requireFresh = true,
  includeLatestRun = true,
) {
  let conclusion: string | null = null;
  const suffixes = includeLatestRun
    ? ["", `/attempts/${producer.runAttempt}`]
    : [`/attempts/${producer.runAttempt}`];
  for (const suffix of suffixes) {
    const value = object(await request(`${base}/actions/runs/${producer.runId}${suffix}`));
    assert.equal(value.id, producer.runId);
    assert.equal(value.run_attempt, producer.runAttempt, "Superseded device attempt");
    assert.equal(value.workflow_id, producer.workflowId);
    assert.equal(value.head_sha, sourceCommit);
    assert.equal(value.head_branch, "main");
    assert.equal(value.event, "workflow_dispatch");
    assert.equal(string(value.path).split("@")[0], path);
    assert.equal(object(value.repository).id, REPOSITORY_ID);
    assert.equal(object(value.head_repository).id, REPOSITORY_ID);
    assert.equal(value.status, state);
    conclusion = value.conclusion === null ? null : string(value.conclusion);
    if (state === "completed")
      assert.ok(
        conclusion !== null &&
          conclusions.includes(conclusion as "success" | "failure" | "cancelled"),
      );
    else assert.equal(conclusion, null);
    if (requireFresh) freshness(string(value.updated_at), 6);
  }
  return conclusion;
}
async function run(
  loaded: LoadedDeviceCandidate,
  request: GitHubRequest,
  producer: Producer,
  state: "in_progress" | "completed",
) {
  await observedRun(request, producer, loaded.candidate.sourceCommit, workflowPath, state);
}
async function selectedJob(request: GitHubRequest, producer: Producer, name: string) {
  const result: Record<string, unknown>[] = [];
  const ids = new Set<number>();
  for (let page = 1; page <= 20; page++) {
    const data = object(
      await request(
        `${base}/actions/runs/${producer.runId}/attempts/${producer.runAttempt}/jobs?per_page=100&page=${page}`,
      ),
    );
    const total = Number(data.total_count);
    assert.ok(Number.isSafeInteger(total) && total > 0 && total <= 2000);
    assert.ok(Array.isArray(data.jobs) && data.jobs.length <= 100);
    for (const raw of data.jobs) {
      const entry = object(raw);
      const id = integer(entry.id);
      assert.ok(!ids.has(id));
      ids.add(id);
      result.push(entry);
    }
    assert.ok(result.length <= total);
    if (result.length === total) break;
    assert.ok(data.jobs.length > 0 && page < 20);
  }
  const matching = result.filter((row) => row.name === name);
  assert.equal(matching.length, 1, "Missing/duplicate device job");
  const value = matching[0];
  assert.ok(value);
  return value;
}
function jobDetails(
  value: Record<string, unknown>,
  producer: Producer,
  name: string,
  state: "in_progress" | "completed",
) {
  assert.equal(value.run_id, producer.runId);
  assert.ok(Array.isArray(value.labels) && value.labels.length <= 20);
  const labels = value.labels.map((label) => string(label));
  assert.ok(labels.includes("ubuntu-24.04") && !labels.includes("self-hosted"));
  const startedAt = string(value.started_at);
  time(startedAt);
  const completedAt = state === "completed" ? string(value.completed_at) : null;
  if (completedAt) {
    assert.ok(time(completedAt) >= time(startedAt));
    freshness(completedAt, 6);
  } else freshness(startedAt, 6);
  return {
    id: integer(value.id),
    name,
    runnerId: integer(value.runner_id),
    runnerName: string(value.runner_name),
    labels,
    startedAt,
    completedAt,
    sourceCommit: string(value.head_sha),
  };
}
async function job(
  request: GitHubRequest,
  producer: Producer,
  name: string,
  state: "in_progress" | "completed",
) {
  const value = await selectedJob(request, producer, name);
  assert.equal(value.status, state);
  assert.equal(value.conclusion, state === "completed" ? "success" : null);
  return jobDetails(value, producer, name, state);
}

async function ownershipJob(
  request: GitHubRequest,
  producer: Producer,
): Promise<ReturnType<typeof jobDetails> & { conclusion: DeviceOwnershipArtifact["conclusion"] }> {
  const value = await selectedJob(request, producer, jobs.initial);
  assert.equal(value.status, "completed");
  assert.ok(
    value.conclusion === "success" ||
      value.conclusion === "failure" ||
      value.conclusion === "cancelled",
  );
  return {
    ...jobDetails(value, producer, jobs.initial, "completed"),
    conclusion: value.conclusion,
  };
}

/** Caller must still authenticate prior artifacts before reading keys. The
 * return is immutable API metadata, never a reusable permission/verified flag. */
export async function authorizeCurrentDeviceJob(
  input: { loaded: LoadedDeviceCandidate; context: CurrentDeviceJobContext },
  request: GitHubRequest,
): Promise<DeviceJobObservation> {
  try {
    const loaded = loadedCandidate(input.loaded);
    const context = immutable(input.context);
    closed(context, [
      "job",
      "runId",
      "runAttempt",
      "repository",
      "repositoryId",
      "sourceCommit",
      "ref",
      "event",
      "workflowRef",
      "runnerName",
      "runnerEnvironment",
      "runnerOs",
      "operation",
    ]);
    assert.ok(Object.hasOwn(jobs, context.job));
    integer(context.runId);
    integer(context.runAttempt);
    assert.equal(context.repository, REPOSITORY);
    assert.equal(context.repositoryId, REPOSITORY_ID);
    assert.equal(context.sourceCommit, loaded.candidate.sourceCommit);
    assert.equal(context.ref, "refs/heads/main");
    assert.equal(context.event, "workflow_dispatch");
    assert.equal(context.workflowRef, `${REPOSITORY}/${workflowPath}@refs/heads/main`);
    assert.equal(context.runnerEnvironment, "github-hosted");
    assert.equal(context.runnerOs, "Linux");
    assert.ok(
      context.operation === "deploy" ||
        context.operation === "verify" ||
        context.operation === "recover",
    );
    string(context.runnerName);
    const workflow = await source(loaded, request);
    const producer: Producer = {
      ...workflow,
      workflowPath,
      runId: context.runId,
      runAttempt: context.runAttempt,
    };
    await run(loaded, request, producer, "in_progress");
    const observed = await job(request, producer, jobs[context.job], "in_progress");
    assert.equal(observed.sourceCommit, loaded.candidate.sourceCommit);
    assert.equal(observed.runnerName, context.runnerName);
    const { sourceCommit: _source, ...publicJob } = observed;
    // Refresh source/attempt after all metadata awaits before returning.
    await privilegedCheckout(loaded.candidate);
    await run(loaded, request, producer, "in_progress");
    await trustedMain(loaded.candidate, request);
    return immutable({ producer, job: publicJob, checkedAt: new Date().toISOString() });
  } catch {
    throw new Error(reason);
  }
}

export async function authorizeSelectionRecoveryJob(
  context: CurrentDeviceJobContext,
  request: GitHubRequest,
): Promise<DeviceJobObservation> {
  try {
    const bound = immutable(context);
    closed(bound, [
      "job",
      "runId",
      "runAttempt",
      "repository",
      "repositoryId",
      "sourceCommit",
      "ref",
      "event",
      "workflowRef",
      "runnerName",
      "runnerEnvironment",
      "runnerOs",
      "operation",
    ]);
    assert.equal(bound.job, "selection-recovery");
    integer(bound.runId);
    integer(bound.runAttempt);
    assert.equal(bound.repository, REPOSITORY);
    assert.equal(bound.repositoryId, REPOSITORY_ID);
    assert.match(bound.sourceCommit, /^[a-f0-9]{40}$/);
    assert.equal(bound.ref, "refs/heads/main");
    assert.equal(bound.event, "workflow_dispatch");
    assert.equal(bound.workflowRef, `${REPOSITORY}/${recoveryWorkflowPath}@refs/heads/main`);
    assert.equal(bound.runnerEnvironment, "github-hosted");
    assert.equal(bound.runnerOs, "Linux");
    assert.equal(bound.operation, "recover");
    string(bound.runnerName);
    const head = (
        await promisify(execFile)("git", ["rev-parse", "HEAD"], {
          cwd: repository,
          encoding: "utf8",
          timeout: 20000,
          maxBuffer: 1024,
          env: { PATH: process.env.PATH, LANG: "C" },
        })
      ).stdout.trim(),
      dirty = (
        await promisify(execFile)("git", ["status", "--porcelain", "--untracked-files=no"], {
          cwd: repository,
          encoding: "utf8",
          timeout: 20000,
          maxBuffer: 1_000_000,
          env: { PATH: process.env.PATH, LANG: "C" },
        })
      ).stdout,
      recoveryDirty = (
        await promisify(execFile)(
          "git",
          [
            "status",
            "--porcelain",
            "--untracked-files=all",
            "--",
            recoveryWorkflowPath,
            "scripts/device-phase-artifacts.ts",
            "scripts/live-selection-evidence.ts",
            "scripts/selection-cleanup-recovery.ts",
            "tests/clients/roles.ts",
          ],
          {
            cwd: repository,
            encoding: "utf8",
            timeout: 20000,
            maxBuffer: 1_000_000,
            env: { PATH: process.env.PATH, LANG: "C" },
          },
        )
      ).stdout;
    assert.equal(head, bound.sourceCommit);
    assert.equal(dirty, "", "Dirty recovery source");
    assert.equal(recoveryDirty, "", "Untracked recovery source");
    const main = object(await request(`${base}/git/ref/heads/main`));
    assert.equal(object(main.object).sha, bound.sourceCommit);
    const workflow = await workflowSourceAt(
        bound.sourceCommit,
        recoveryWorkflowPath,
        "selection-cleanup-recovery.yml",
        request,
      ),
      producer: Producer = {
        ...workflow,
        workflowPath: recoveryWorkflowPath,
        runId: bound.runId,
        runAttempt: bound.runAttempt,
      };
    await observedRun(request, producer, bound.sourceCommit, recoveryWorkflowPath, "in_progress");
    const observed = await job(request, producer, jobs[bound.job], "in_progress");
    assert.equal(observed.sourceCommit, bound.sourceCommit);
    assert.equal(observed.runnerName, bound.runnerName);
    const { sourceCommit: _source, ...publicJob } = observed;
    const refreshed = object(await request(`${base}/git/ref/heads/main`));
    assert.equal(object(refreshed.object).sha, bound.sourceCommit);
    await observedRun(request, producer, bound.sourceCommit, recoveryWorkflowPath, "in_progress");
    return immutable({ producer, job: publicJob, checkedAt: new Date().toISOString() });
  } catch {
    throw new Error(reason);
  }
}

export async function readHistoricalSelectionOwnershipArtifacts(
  input: {
    loaded: LoadedDeviceCandidate;
    currentSourceCommit: string;
    ownership: ArtifactReference;
    custody: ArtifactReference;
  },
  request: DevicePhaseRequest,
) {
  try {
    const bound = immutable(input);
    closed(bound, ["loaded", "currentSourceCommit", "ownership", "custody"]);
    loadedCandidate(bound.loaded);
    assert.match(bound.currentSourceCommit, /^[a-f0-9]{40}$/);
    assert.notEqual(bound.loaded.candidate.sourceCommit, bound.currentSourceCommit);
    const comparison = object(
      await request(
        `${base}/compare/${bound.loaded.candidate.sourceCommit}%2E%2E%2E${bound.currentSourceCommit}`,
      ),
    );
    assert.equal(comparison.status, "ahead");
    assert.equal(object(comparison.merge_base_commit).sha, bound.loaded.candidate.sourceCommit);
    reference(bound.ownership, bound.loaded.hash);
    reference(bound.custody, bound.loaded.hash);
    assert.equal(bound.ownership.runId, bound.custody.runId);
    assert.equal(bound.ownership.runAttempt, bound.custody.runAttempt);
    const workflow = await workflowSourceAt(
        bound.loaded.candidate.sourceCommit,
        workflowPath,
        "deploy.yml",
        request,
      ),
      producer: Producer = {
        ...workflow,
        workflowPath,
        runId: bound.ownership.runId,
        runAttempt: bound.ownership.runAttempt,
      },
      conclusion = await observedRun(
        request,
        producer,
        bound.loaded.candidate.sourceCommit,
        workflowPath,
        "completed",
        ["failure", "cancelled"],
        false,
      ),
      original = await selectedJob(request, producer, jobs.initial);
    assert.equal(original.status, "completed");
    assert.ok(original.conclusion === "failure" || original.conclusion === "cancelled");
    assert.equal(original.conclusion, conclusion);
    const labels = Array.isArray(original.labels)
      ? original.labels.map((label) => string(label))
      : [];
    assert.ok(labels.includes("ubuntu-24.04") && !labels.includes("self-hosted"));
    const startedAt = string(original.started_at),
      completedAt = string(original.completed_at);
    assert.ok(time(completedAt) >= time(startedAt));
    const observed: DeviceJobObservation = {
      producer,
      job: {
        id: integer(original.id),
        name: jobs.initial,
        runnerId: integer(original.runner_id),
        runnerName: string(original.runner_name),
        labels,
        startedAt,
        completedAt,
      },
      checkedAt: new Date().toISOString(),
    };
    const selected: Record<string, { value: Record<string, unknown>; sha256: string }> = {};
    for (const [key, prefix, member] of [
      ["ownership", "selection-ownership", "selection-ownership.json"],
      ["custody", "selection-custody", "selection-custody.json"],
    ] as const) {
      const ref = bound[key];
      await savedArtifact(bound.loaded, ref, request, observed, prefix, maximum + 65536);
      const members = await memberSet(ref, { [member]: maximum }, member, request),
        bytes = members[member];
      assert.ok(bytes);
      const value = canonical(bytes, maximum);
      assert.equal(value.schemaVersion, 1);
      assert.equal(value.sourceCommit, bound.loaded.candidate.sourceCommit);
      assert.equal(value.candidateSha256, bound.loaded.hash);
      assert.equal(value.scope, bound.loaded.candidate.scope);
      assertProducer(value.producer);
      assert.deepEqual(value.producer, producer);
      assert.equal(value.jobId, observed.job.id);
      assert.ok(
        time(string(value.checkedAt)) >= time(startedAt) &&
          time(string(value.checkedAt)) <= time(completedAt),
      );
      selected[key] = { value, sha256: sha256(bytes) };
    }
    assert.notEqual(bound.ownership.artifactId, bound.custody.artifactId);
    const ownership = selected.ownership,
      custody = selected.custody;
    assert.ok(ownership && custody);
    return immutable({ ownership, custody, conclusion });
  } catch {
    throw new Error(reason);
  }
}

function canonical(bytes: Buffer, limit: number) {
  assert.ok(Buffer.isBuffer(bytes) && bytes.length > 0 && bytes.length <= limit);
  const value = object(JSON.parse(bytes.toString("utf8")));
  assert.ok(bytes.equals(Buffer.from(`${canonicalJson(value)}\n`)), "Noncanonical phase record");
  return value;
}
function record(value: FileRecord, path: string, limit: number) {
  closed(value, ["path", "mode", "size", "sha256"]);
  assert.equal(value.path, path);
  assert.equal(value.mode, 0o600);
  assert.ok(Number.isSafeInteger(value.size) && value.size > 0 && value.size <= limit);
  digest(value.sha256);
}
function artifactName(prefix: string, loaded: LoadedDeviceCandidate, ref: ArtifactReference) {
  return `${prefix}-${loaded.candidate.sourceCommit}-${loaded.candidate.scope}-${ref.runId}-${ref.runAttempt}`;
}
async function savedArtifact(
  loaded: LoadedDeviceCandidate,
  ref: ArtifactReference,
  request: GitHubRequest,
  observed: DeviceJobObservation,
  prefix: string,
  maximumArchiveBytes: number,
) {
  reference(ref, loaded.hash);
  assert.equal(ref.artifactName, artifactName(prefix, loaded, ref));
  assert.equal(ref.runId, observed.producer.runId);
  assert.equal(ref.runAttempt, observed.producer.runAttempt);
  const saved = object(await request(`${base}/actions/artifacts/${ref.artifactId}`));
  assert.equal(saved.id, ref.artifactId);
  assert.equal(saved.name, ref.artifactName);
  assert.equal(saved.digest, ref.artifactDigest);
  assert.equal(saved.expired, false);
  assert.ok(
    Number.isSafeInteger(saved.size_in_bytes) &&
      Number(saved.size_in_bytes) > 0 &&
      Number(saved.size_in_bytes) <= maximumArchiveBytes,
  );
  const lineage = object(saved.workflow_run);
  assert.equal(lineage.id, ref.runId);
  assert.equal(lineage.repository_id, REPOSITORY_ID);
  assert.equal(lineage.head_repository_id, REPOSITORY_ID);
  assert.equal(lineage.head_sha, loaded.candidate.sourceCommit);
  assert.equal(lineage.head_branch, "main");
  assert.ok(observed.job.completedAt);
  const created = time(saved.created_at);
  assert.ok(
    created >= time(observed.job.startedAt) && created <= time(observed.job.completedAt),
    "Artifact outside exact device job window",
  );
  const expires = time(saved.expires_at);
  assert.ok(expires > Date.now(), "Device artifact expired");
  return { created, expires };
}
/** Original live archives must come from operate, not merely any successful job. */
export async function authenticateHistoricalOperateArtifact(
  input: {
    loaded: LoadedDeviceCandidate;
    reference: ArtifactReference;
    producer: Producer;
  },
  request: GitHubRequest,
): Promise<DeviceJobObservation> {
  const { loaded, reference: ref, producer } = immutable(input);
  loadedCandidate(loaded);
  assert.deepEqual(producer, {
    ...(await source(loaded, request)),
    workflowPath,
    runId: ref.runId,
    runAttempt: ref.runAttempt,
  });
  await run(loaded, request, producer, "completed");
  const selected = await job(request, producer, jobs.operate, "completed");
  const { sourceCommit, ...publicJob } = selected;
  assert.equal(sourceCommit, loaded.candidate.sourceCommit);
  const observed = { producer, job: publicJob, checkedAt: new Date().toISOString() };
  await savedArtifact(loaded, ref, request, observed, "live", 1_500_000_000);
  return immutable(observed);
}

async function completed(
  bound: DevicePhaseReadInput,
  request: GitHubRequest,
): Promise<DeviceJobObservation> {
  let producer: Producer;
  if (bound.context.mode === "current") {
    closed(bound.context, ["mode", "current"]);
    assert.equal(bound.reference.runId, bound.context.current.runId);
    assert.ok(bound.reference.runAttempt <= bound.context.current.runAttempt);
    const current = await authorizeCurrentDeviceJob(
      { loaded: bound.loaded, context: bound.context.current },
      request,
    );
    producer = {
      ...current.producer,
      runAttempt: bound.reference.runAttempt,
    };
    if (producer.runAttempt !== current.producer.runAttempt)
      await observedRun(
        request,
        producer,
        bound.loaded.candidate.sourceCommit,
        workflowPath,
        "completed",
        ["success", "failure", "cancelled"],
        true,
        false,
      );
  } else {
    closed(bound.context, ["mode"]);
    assert.equal(bound.context.mode, "historical");
    const workflow = await source(bound.loaded, request);
    producer = {
      ...workflow,
      workflowPath,
      runId: bound.reference.runId,
      runAttempt: bound.reference.runAttempt,
    };
    await run(bound.loaded, request, producer, "completed");
  }
  const observed = await job(request, producer, jobs[bound.phase], "completed");
  assert.equal(observed.sourceCommit, bound.loaded.candidate.sourceCommit);
  let previousEnd = 0;
  for (const phase of priorPhases(bound)) {
    const ref = bound.expectedLinks[phase];
    assert.ok(ref);
    const priorProducer: Producer = {
      ...producer,
      runId: ref.runId,
      runAttempt: ref.runAttempt,
    };
    if (priorProducer.runAttempt !== producer.runAttempt)
      await observedRun(
        request,
        priorProducer,
        bound.loaded.candidate.sourceCommit,
        workflowPath,
        "completed",
        ["success", "failure", "cancelled"],
        true,
        false,
      );
    const prior = await job(request, priorProducer, jobs[phase], "completed");
    assert.equal(prior.sourceCommit, bound.loaded.candidate.sourceCommit);
    assert.ok(prior.completedAt);
    assert.ok(time(prior.startedAt) >= previousEnd);
    previousEnd = time(prior.completedAt);
    assert.ok(previousEnd <= time(observed.startedAt), "Device phases out of order");
    const { sourceCommit: _priorSource, ...priorJob } = prior;
    // This authenticates the link's producer/order, not its payload. Callers
    // still read each required prior phase before consuming its public data.
    await savedArtifact(
      bound.loaded,
      ref,
      request,
      { producer: priorProducer, job: priorJob, checkedAt: new Date().toISOString() },
      artifactPrefix[phase],
      (selectedPhaseFiles({ ...bound, phase }).length + 1) * maximum + 65_536,
    );
  }
  const { sourceCommit: _source, ...publicJob } = observed;
  return immutable({ producer, job: publicJob, checkedAt: new Date().toISOString() });
}
function priorPhases(bound: DevicePhaseReadInput): ("initial" | "a" | "b")[] {
  const links = bound.expectedLinks;
  assert.ok(!links.b || links.a, "B requires the A reference");
  const phases: ("initial" | "a" | "b")[] =
    bound.phase === "initial"
      ? []
      : bound.phase === "a"
        ? ["initial"]
        : bound.phase === "b"
          ? ["initial", "a"]
          : ["initial", ...(links.a ? (["a"] as const) : []), ...(links.b ? (["b"] as const) : [])];
  closed(links, phases);
  return phases;
}
async function recheck(
  bound: DevicePhaseReadInput,
  observed: DeviceJobObservation,
  request: GitHubRequest,
) {
  await privilegedCheckout(bound.loaded.candidate);
  if (bound.context.mode === "current") {
    if (observed.producer.runAttempt !== bound.context.current.runAttempt)
      await observedRun(
        request,
        observed.producer,
        bound.loaded.candidate.sourceCommit,
        workflowPath,
        "completed",
        ["success", "failure", "cancelled"],
        true,
        false,
      );
    await authorizeCurrentDeviceJob(
      { loaded: bound.loaded, context: bound.context.current },
      request,
    );
  } else await run(bound.loaded, request, observed.producer, "completed");
  await trustedMain(bound.loaded.candidate, request);
  assert.ok(observed.job.completedAt);
  freshness(observed.job.completedAt, 6);
}
async function memberSet(
  ref: ArtifactReference,
  bounds: Readonly<Record<string, number>>,
  metadata: string,
  request: DevicePhaseRequest,
) {
  assert.equal(
    typeof request.verifyArtifactMembers,
    "function",
    "Strict phase ZIP namespace port required",
  );
  const contents = await request.verifyArtifactMembers(ref, Object.freeze({ ...bounds }));
  assert.deepEqual(
    [...contents.names].sort(),
    Object.keys(bounds).sort(),
    "Unexpected device ZIP member",
  );
  assert.deepEqual(Object.keys(contents.members).sort(), Object.keys(bounds).sort());
  for (const [name, limit] of Object.entries(bounds)) {
    const bytes = contents.members[name];
    assert.ok(bytes);
    assert.ok(
      Buffer.isBuffer(bytes) && bytes.length > 0 && bytes.length <= limit,
      "Device member byte bound",
    );
  }
  // Preserve the existing actual API ZIP-digest/selected-member authentication.
  const actual = await request.verifyArtifact(ref, metadata);
  const limit = bounds[metadata];
  const selected = contents.members[metadata];
  assert.ok(limit !== undefined && selected);
  assert.ok(actual && actual.length <= limit && actual.equals(selected));
  return Object.fromEntries(
    Object.entries(contents.members).map(([name, bytes]) => [name, Buffer.from(bytes)]),
  );
}
function metadata(
  value: Record<string, unknown>,
  bound: DevicePhaseReadInput,
  observed: DeviceJobObservation,
) {
  const common = [
    "schemaVersion",
    "phase",
    "mode",
    "sourceCommit",
    "candidateSha256",
    "scope",
    "producer",
    "jobId",
    "deployment",
    "checkedAt",
    "files",
  ];
  const links = bound.expectedLinks;
  const allowedLinks = priorPhases(bound);
  const custody = bound.phase === "initial" && value.custody !== undefined;
  const control = bound.phase === "initial";
  closed(value, [
    ...common,
    ...allowedLinks.map((name) => `${name}Reference`),
    ...(custody ? ["custody"] : []),
    ...(control && value.recovery === undefined ? ["cutover"] : []),
    ...(control && value.recovery !== undefined ? ["recovery"] : []),
  ]);
  if (control) {
    assert.notEqual(Boolean(value.cutover), Boolean(value.recovery));
    if (value.recovery !== undefined) {
      assertPostCutoverRecoveryControl(value.recovery, {
        sourceCommit: bound.loaded.candidate.sourceCommit,
        candidateSha256: bound.loaded.hash,
        scope: bound.loaded.candidate.scope,
        workerName: string(bound.deployment.workerName),
        backend: bound.deployment.backend,
        ...(bound.mode === "perform"
          ? { runId: observed.producer.runId, maximumRunAttempt: observed.producer.runAttempt }
          : {}),
        terminal: true,
      });
      assert.equal(value.cutover, undefined);
    } else {
      assertCutoverReceipt(value.cutover, {
        sourceCommit: bound.loaded.candidate.sourceCommit,
        candidateSha256: bound.loaded.hash,
        scope: bound.loaded.candidate.scope,
        workerName: string(bound.deployment.workerName),
        backend: bound.deployment.backend,
      });
    }
  }
  assert.equal(value.schemaVersion, 1);
  assert.equal(value.phase, bound.phase);
  assert.ok(value.mode === "perform" || value.mode === "verify-existing");
  assert.equal(value.mode, bound.mode);
  assert.equal(value.sourceCommit, bound.loaded.candidate.sourceCommit);
  assert.equal(value.candidateSha256, bound.loaded.hash);
  assert.equal(value.scope, bound.loaded.candidate.scope);
  assertProducer(value.producer);
  assert.deepEqual(value.producer, observed.producer);
  assert.equal(value.jobId, observed.job.id);
  assertDeployment(value.deployment);
  assert.equal(
    deviceTargetIdentitySha256(value.deployment),
    deviceTargetIdentitySha256(bound.deployment),
  );
  assert.ok(observed.job.completedAt);
  const observedTimes = [value.checkedAt];
  if (bound.phase === "cleanup") {
    // Cleanup revokes saved roles; it retains the authenticated initial provider
    // observation rather than claiming another provider read without CF access.
    assert.equal(value.deployment.checkedAt, bound.deployment.checkedAt);
    freshness(value.deployment.checkedAt, 6);
  } else observedTimes.push(value.deployment.checkedAt);
  for (const at of observedTimes)
    assert.ok(
      time(at) >= time(observed.job.startedAt) && time(at) <= time(observed.job.completedAt),
    );
  freshness(string(value.checkedAt), 6);
  for (const name of allowedLinks) {
    const expected = links[name as keyof typeof links];
    assert.ok(expected);
    reference(expected, bound.loaded.hash);
    const actual = value[`${name}Reference`] as ArtifactReference;
    reference(actual, bound.loaded.hash);
    assert.deepEqual(actual, expected);
  }
  if (bound.phase === "initial" && value.mode === "perform")
    assert.ok(custody, "Initial role custody reference required");
  if (custody) {
    const selected = object(value.custody);
    closed(selected, ["reference", "record"]);
    reference(selected.reference as ArtifactReference, bound.loaded.hash);
    record(selected.record as FileRecord, "custody.json", cipherMaximum);
  }
  assert.ok(Array.isArray(value.files));
  assert.equal(value.files.length, selectedPhaseFiles(bound).length);
  for (const name of selectedPhaseFiles(bound)) {
    const selected: unknown[] = value.files.filter((file) => object(file).path === name);
    assert.equal(selected.length, 1);
    record(selected[0] as FileRecord, name, maximum);
  }
  return value as unknown as DevicePhaseMetadata;
}

/** Completed individual phase only. Current-run admission is limited to the
 * same source/attempt and successful completed job; this creates no Gate. */
export async function readDevicePhaseArtifact(
  input: DevicePhaseReadInput,
  request: DevicePhaseRequest,
): Promise<DevicePhaseArtifact> {
  try {
    const bound = immutable(input);
    closed(bound, [
      "loaded",
      "phase",
      "mode",
      "reference",
      "context",
      "deployment",
      "expectedLinks",
    ]);
    loadedCandidate(bound.loaded);
    assert.ok(Object.hasOwn(phaseFiles, bound.phase));
    assert.ok(bound.mode === "perform" || bound.mode === "verify-existing");
    reference(bound.reference, bound.loaded.hash); // Before any artifact payload access.
    priorPhases(bound);
    for (const linked of Object.values(bound.expectedLinks)) {
      reference(linked, bound.loaded.hash);
      assert.equal(linked.runId, bound.reference.runId);
      assert.ok(linked.runAttempt <= bound.reference.runAttempt);
      assert.notEqual(linked.artifactId, bound.reference.artifactId);
    }
    if (bound.context.mode === "current")
      assert.equal(
        bound.mode,
        bound.context.current.operation === "verify" ? "verify-existing" : "perform",
      );
    assertDeployment(bound.deployment);
    assert.equal(bound.deployment.sourceCommit, bound.loaded.candidate.sourceCommit);
    assert.equal(bound.deployment.candidateSha256, bound.loaded.hash);
    const observed = await completed(bound, request);
    const name = metadataFile(bound.phase);
    const bounds = Object.fromEntries(
      [name, ...selectedPhaseFiles(bound)].map((path) => [path, maximum]),
    );
    const checkArchive = () =>
      savedArtifact(
        bound.loaded,
        bound.reference,
        request,
        observed,
        artifactPrefix[bound.phase],
        Object.keys(bounds).length * maximum + 65_536,
      );
    const wire = await checkArchive();
    const refresh = async () => {
      await recheck(bound, observed, request);
      await checkArchive();
      assert.ok(wire.expires > Date.now());
      freshness(string(observed.job.completedAt), 6);
    };
    const members = await memberSet(bound.reference, bounds, name, request);
    // Refresh authority after downloading the ZIP, before parsing phase JSON.
    await refresh();
    const metaBytes = members[name];
    assert.ok(metaBytes);
    const parsed = metadata(canonical(metaBytes, maximum), bound, observed);
    const payloads: Record<string, DeviceRecordBytes> = {};
    for (const file of parsed.files) {
      const bytes = members[file.path];
      assert.ok(bytes);
      assert.equal(bytes.length, file.size);
      assert.equal(sha256(bytes), file.sha256);
      payloads[file.path] = {
        record: file,
        base64: bytes.toString("base64"),
        data: canonical(bytes, maximum),
      };
    }
    if (parsed.recovery && bound.mode === "verify-existing") {
      const recovery = parsed.recovery;
      assert.notEqual(recovery.producer.runId, observed.producer.runId);
      assert.notEqual(recovery.producerJobId, observed.job.id);
      for (const key of ["workflowPath", "workflowId", "workflowSha256"] as const)
        assert.equal(recovery.producer[key], observed.producer[key]);
      const history = object(object(payloads["seed.json"]?.data).history);
      const historical = object(history.references).initial as ArtifactReference;
      reference(historical, bound.loaded.hash);
      assert.equal(
        historical.artifactName,
        artifactName(artifactPrefix.initial, bound.loaded, historical),
      );
      assert.equal(historical.runId, recovery.producer.runId);
      assert.equal(historical.runAttempt, recovery.producer.runAttempt);
      assert.notEqual(historical.artifactId, bound.reference.artifactId);
      assert.notEqual(historical.artifactDigest, bound.reference.artifactDigest);
      const v0 = object(history.initial).deployment;
      assertDeployment(v0);
      assert.equal(deviceTargetIdentitySha256(recovery.phases.f), deviceTargetIdentitySha256(v0));
      assert.notEqual(v0.workerVersionId, parsed.deployment.workerVersionId);
      assert.notEqual(v0.deploymentId, parsed.deployment.deploymentId);
      assert.deepEqual(object(object(payloads["selection.json"]?.data).history).recovery, recovery);
      assert.ok(parsed.custody, "Independent initial custody reference required");

      const original = await readDevicePhaseArtifact(
        {
          loaded: bound.loaded,
          phase: "initial",
          mode: "perform",
          reference: historical,
          context: { mode: "historical" },
          deployment: v0,
          expectedLinks: {},
        },
        request,
      );
      assert.deepEqual(original.reference, historical);
      assert.deepEqual(original.metadata.recovery, recovery);
      assert.deepEqual(original.job.producer, recovery.producer);
      assert.equal(original.job.job.id, recovery.producerJobId);
      assert.deepEqual(original.metadata.deployment, v0);
      assert.deepEqual(original.payloads["deployment.json"]?.data, v0);
      assert.ok(
        original.job.job.completedAt &&
          time(original.job.job.completedAt) <= time(observed.job.startedAt),
        "Original initial job must precede verification",
      );

      const { sourceCommit, ...currentJob } = await job(
        request,
        observed.producer,
        jobs[bound.phase],
        "completed",
      );
      assert.equal(sourceCommit, bound.loaded.candidate.sourceCommit);
      assert.deepEqual(currentJob, observed.job);
      await refresh();
      freshness(parsed.checkedAt, 6);
    }
    return immutable({
      reference: bound.reference,
      metadata: parsed,
      metadataSha256: sha256(metaBytes),
      metadataBase64: metaBytes.toString("base64"),
      job: observed,
      payloads,
    });
  } catch {
    throw new Error(reason);
  }
}

/** Reauthenticates the initial artifact rather than accepting a serialized
 * "verified" object. Returns ciphertext only; no key lookup or decryption. */
export async function readDeviceCustodyArtifact(
  input: DevicePhaseReadInput,
  request: DevicePhaseRequest,
) {
  try {
    assert.equal(input.phase, "initial");
    assert.equal(input.context.mode, "current");
    const bound = immutable(input);
    const initial = await readDevicePhaseArtifact(bound, request);
    assert.equal(initial.metadata.mode, bound.mode);
    const custody = initial.metadata.custody;
    assert.ok(custody);
    reference(custody.reference, bound.loaded.hash);
    const observed = await completed(bound, request);
    const initialSaved = await savedArtifact(
      bound.loaded,
      bound.reference,
      request,
      observed,
      artifactPrefix.initial,
      5 * maximum + 65_536,
    );
    const saved = await savedArtifact(
      bound.loaded,
      custody.reference,
      request,
      observed,
      "device-custody",
      cipherMaximum + 65_536,
    );
    assert.notEqual(custody.reference.artifactId, bound.reference.artifactId);
    assert.ok(
      saved.created <= initialSaved.created,
      "Custody must precede initial metadata upload",
    );
    const members = await memberSet(
      custody.reference,
      { "custody.json": cipherMaximum },
      "custody.json",
      request,
    );
    await recheck(bound, observed, request);
    await savedArtifact(
      bound.loaded,
      custody.reference,
      request,
      observed,
      "device-custody",
      cipherMaximum + 65_536,
    );
    assert.ok(saved.expires > Date.now());
    const bytes = members["custody.json"];
    assert.ok(bytes);
    assert.equal(bytes.length, custody.record.size);
    assert.equal(sha256(bytes), custody.record.sha256);
    canonical(bytes, cipherMaximum);
    return immutable({
      reference: custody.reference,
      record: custody.record,
      base64: bytes.toString("base64"),
    });
  } catch {
    throw new Error(reason);
  }
}

/** Failed/cancelled initial jobs can convey cleanup ownership only. A missing,
 * skipped or unfinished initial job remains unavailable. Cleanup reruns may
 * authenticate the latest ownership artifact from an earlier run attempt. */
export async function readDeviceOwnershipArtifact(
  input: {
    loaded: LoadedDeviceCandidate;
    reference: ArtifactReference;
    context: CurrentDeviceJobContext;
  },
  request: DevicePhaseRequest,
): Promise<DeviceOwnershipArtifact> {
  try {
    const bound = immutable(input);
    closed(bound, ["loaded", "reference", "context"]);
    loadedCandidate(bound.loaded);
    reference(bound.reference, bound.loaded.hash);
    assert.equal(bound.context.job, "cleanup");
    assert.equal(bound.reference.runId, bound.context.runId);
    assert.ok(bound.reference.runAttempt <= bound.context.runAttempt);
    const current = await authorizeCurrentDeviceJob(bound, request);
    const originalProducer: Producer = {
      ...current.producer,
      runId: bound.reference.runId,
      runAttempt: bound.reference.runAttempt,
    };
    if (originalProducer.runAttempt !== current.producer.runAttempt)
      await observedRun(
        request,
        originalProducer,
        bound.loaded.candidate.sourceCommit,
        workflowPath,
        "completed",
        ["success", "failure", "cancelled"],
        true,
        false,
      );
    const original = await ownershipJob(request, originalProducer);
    assert.equal(original.sourceCommit, bound.loaded.candidate.sourceCommit);
    assert.ok(original.completedAt);
    assert.ok(time(original.completedAt) <= time(current.job.startedAt));
    const { sourceCommit: _source, conclusion, ...job } = original;
    const observed = { producer: originalProducer, job, checkedAt: new Date().toISOString() };
    const saved = await savedArtifact(
      bound.loaded,
      bound.reference,
      request,
      observed,
      "device-ownership",
      maximum + 65_536,
    );
    const members = await memberSet(
      bound.reference,
      { "ownership.json": maximum },
      "ownership.json",
      request,
    );
    // Keep the normal phase reader's completed-success policy untouched.
    await privilegedCheckout(bound.loaded.candidate);
    await run(bound.loaded, request, current.producer, "in_progress");
    await trustedMain(bound.loaded.candidate, request);
    freshness(original.completedAt, 6);
    await savedArtifact(
      bound.loaded,
      bound.reference,
      request,
      observed,
      "device-ownership",
      maximum + 65_536,
    );
    assert.ok(saved.expires > Date.now());
    const bytes = members["ownership.json"];
    assert.ok(bytes);
    const value = canonical(bytes, maximum);
    closed(value, [
      "schemaVersion",
      "sourceCommit",
      "candidateSha256",
      "scope",
      "producer",
      "jobId",
      "checkedAt",
      "body",
    ]);
    assert.equal(value.schemaVersion, 1);
    assert.equal(value.sourceCommit, bound.loaded.candidate.sourceCommit);
    assert.equal(value.candidateSha256, bound.loaded.hash);
    assert.equal(value.scope, bound.loaded.candidate.scope);
    assertProducer(value.producer);
    assert.deepEqual(value.producer, observed.producer);
    assert.equal(value.jobId, original.id);
    assert.ok(
      time(value.checkedAt) >= time(original.startedAt) &&
        time(value.checkedAt) <= time(original.completedAt),
    );
    freshness(string(value.checkedAt), 6);
    object(value.body);
    return immutable({
      reference: bound.reference,
      journal: value as unknown as DeviceOwnershipJournal,
      sha256: sha256(bytes),
      base64: bytes.toString("base64"),
      job: observed,
      conclusion,
    });
  } catch {
    throw new Error(reason);
  }
}

/** Selection cleanup has no successful-initial dependency. Authenticate the
 * exact original failed/successful job and BOTH archives before decryption. */
export async function readSelectionOwnershipArtifacts(
  input: {
    loaded: LoadedDeviceCandidate;
    context: CurrentDeviceJobContext;
    ownership: ArtifactReference;
    custody: ArtifactReference;
  },
  request: DevicePhaseRequest,
) {
  try {
    const bound = immutable(input);
    closed(bound, ["loaded", "context", "ownership", "custody"]);
    loadedCandidate(bound.loaded);
    assert.ok(bound.context.job === "cleanup" || bound.context.job === "operate");
    reference(bound.ownership, bound.loaded.hash);
    reference(bound.custody, bound.loaded.hash);
    assert.equal(bound.ownership.runId, bound.context.runId);
    assert.equal(bound.custody.runId, bound.context.runId);
    assert.equal(bound.ownership.runAttempt, bound.custody.runAttempt);
    if (bound.context.operation === "verify")
      assert.equal(bound.ownership.runAttempt, bound.context.runAttempt);
    else assert.ok(bound.ownership.runAttempt <= bound.context.runAttempt);
    const current = await authorizeCurrentDeviceJob(bound, request);
    const originalProducer: Producer = {
      ...current.producer,
      runAttempt: bound.ownership.runAttempt,
    };
    if (originalProducer.runAttempt !== current.producer.runAttempt)
      await observedRun(
        request,
        originalProducer,
        bound.loaded.candidate.sourceCommit,
        workflowPath,
        "completed",
        ["success", "failure", "cancelled"],
        true,
        false,
      );
    const original = await ownershipJob(request, originalProducer);
    assert.equal(original.sourceCommit, bound.loaded.candidate.sourceCommit);
    assert.ok(original.completedAt && time(original.completedAt) <= time(current.job.startedAt));
    const { sourceCommit: _source, conclusion, ...publicJob } = original;
    const observed = {
      producer: originalProducer,
      job: publicJob,
      checkedAt: new Date().toISOString(),
    };
    const selected: Record<string, { value: Record<string, unknown>; sha256: string }> = {};
    for (const [key, prefix, member] of [
      ["ownership", "selection-ownership", "selection-ownership.json"],
      ["custody", "selection-custody", "selection-custody.json"],
    ] as const) {
      const ref = bound[key];
      await savedArtifact(bound.loaded, ref, request, observed, prefix, maximum + 65536);
      const members = await memberSet(ref, { [member]: maximum }, member, request);
      await privilegedCheckout(bound.loaded.candidate);
      await trustedMain(bound.loaded.candidate, request);
      await run(bound.loaded, request, current.producer, "in_progress");
      await savedArtifact(bound.loaded, ref, request, observed, prefix, maximum + 65536);
      const bytes = members[member];
      assert.ok(bytes);
      const value = canonical(bytes, maximum);
      assert.equal(value.schemaVersion, 1);
      assert.equal(value.sourceCommit, bound.loaded.candidate.sourceCommit);
      assert.equal(value.candidateSha256, bound.loaded.hash);
      assert.equal(value.scope, bound.loaded.candidate.scope);
      assertProducer(value.producer);
      assert.deepEqual(value.producer, observed.producer);
      assert.equal(value.jobId, original.id);
      assert.ok(
        time(value.checkedAt) >= time(original.startedAt) &&
          time(value.checkedAt) <= time(original.completedAt),
      );
      selected[key] = { value, sha256: sha256(bytes) };
    }
    assert.notEqual(bound.ownership.artifactId, bound.custody.artifactId);
    freshness(original.completedAt, 6);
    assert.ok(selected.ownership && selected.custody);
    return immutable({
      ownership: selected.ownership,
      custody: selected.custody,
      conclusion,
      current,
      job: observed,
    });
  } catch {
    throw new Error(reason);
  }
}

/** Fixed successful cleanup record, independent of device allocation. */
export async function readSelectionCleanupArtifact(
  input: {
    loaded: LoadedDeviceCandidate;
    context: CurrentDeviceJobContext | { historical: Producer };
    reference: ArtifactReference;
  },
  request: DevicePhaseRequest,
) {
  try {
    const bound = immutable(input);
    closed(bound, ["loaded", "context", "reference"]);
    loadedCandidate(bound.loaded);
    reference(bound.reference, bound.loaded.hash);
    let current: DeviceJobObservation | undefined;
    let cleanupProducer: Producer;
    if ("historical" in bound.context) {
      closed(bound.context, ["historical"]);
      cleanupProducer = {
        ...(await source(bound.loaded, request)),
        workflowPath,
        runId: bound.reference.runId,
        runAttempt: bound.reference.runAttempt,
      };
      assert.deepEqual(cleanupProducer, bound.context.historical);
      await run(bound.loaded, request, cleanupProducer, "completed");
    } else {
      assert.equal(bound.context.job, "operate");
      if (bound.context.operation === "verify")
        assert.equal(bound.reference.runAttempt, bound.context.runAttempt);
      current = await authorizeCurrentDeviceJob(
        { loaded: bound.loaded, context: bound.context },
        request,
      );
      assert.equal(bound.reference.runId, bound.context.runId);
      assert.ok(bound.reference.runAttempt <= bound.context.runAttempt);
      cleanupProducer = { ...current.producer, runAttempt: bound.reference.runAttempt };
      if (cleanupProducer.runAttempt !== current.producer.runAttempt)
        await observedRun(
          request,
          cleanupProducer,
          bound.loaded.candidate.sourceCommit,
          workflowPath,
          "completed",
          ["success", "failure", "cancelled"],
          true,
          false,
        );
    }
    const selected = await job(request, cleanupProducer, jobs.cleanup, "completed");
    const { sourceCommit: _source, ...publicJob } = selected;
    assert.equal(selected.sourceCommit, bound.loaded.candidate.sourceCommit);
    assert.ok(selected.completedAt);
    if (current) assert.ok(time(selected.completedAt) <= time(current.job.startedAt));
    const observed = {
      producer: cleanupProducer,
      job: publicJob,
      checkedAt: new Date().toISOString(),
    };
    await savedArtifact(
      bound.loaded,
      bound.reference,
      request,
      observed,
      "selection-cleanup",
      maximum + 65536,
    );
    const members = await memberSet(
      bound.reference,
      { "selection-cleanup.json": maximum },
      "selection-cleanup.json",
      request,
    );
    await privilegedCheckout(bound.loaded.candidate);
    await trustedMain(bound.loaded.candidate, request);
    if (current) await run(bound.loaded, request, current.producer, "in_progress");
    else await run(bound.loaded, request, cleanupProducer, "completed");
    await savedArtifact(
      bound.loaded,
      bound.reference,
      request,
      observed,
      "selection-cleanup",
      maximum + 65536,
    );
    const bytes = members["selection-cleanup.json"];
    assert.ok(bytes);
    const value = canonical(bytes, maximum);
    closed(value, [
      "schemaVersion",
      "sourceCommit",
      "candidateSha256",
      "scope",
      "producer",
      "jobId",
      "checkedAt",
      "ownership",
      "custody",
      "body",
    ]);
    assert.equal(value.schemaVersion, 1);
    assert.equal(value.sourceCommit, bound.loaded.candidate.sourceCommit);
    assert.equal(value.candidateSha256, bound.loaded.hash);
    assert.equal(value.scope, bound.loaded.candidate.scope);
    assert.deepEqual(value.producer, current?.producer ?? cleanupProducer);
    assert.equal(value.jobId, selected.id);
    assert.ok(
      time(value.checkedAt) >= time(selected.startedAt) &&
        time(value.checkedAt) <= time(selected.completedAt),
    );
    freshness(string(value.checkedAt), 6);
    return immutable(value);
  } catch {
    throw new Error(reason);
  }
}
