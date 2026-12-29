import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdir, readFile, rm, stat, writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import test, { type TestContext } from "node:test";
import { readArtifactZip } from "../../artifact-zip.ts";
import { repository } from "../../build-workspaces.ts";
import {
  authenticateHistoricalOperateArtifact,
  authorizeCurrentDeviceJob,
  authorizeSelectionRecoveryJob,
  type CurrentDeviceJobContext,
  type DeviceOwnershipJournal,
  type DevicePhase,
  type DevicePhaseMetadata,
  type DevicePhaseReadInput,
  type DevicePhaseRequest,
  deviceTargetIdentitySha256,
  readDeviceCustodyArtifact,
  readDeviceOwnershipArtifact,
  readDevicePhaseArtifact,
  readHistoricalSelectionOwnershipArtifacts,
  readSelectionCleanupArtifact,
  readSelectionOwnershipArtifacts,
} from "../../device-phase-artifacts.ts";
import { cutoverReceiptFromCustody } from "../../live-infrastructure-identity.ts";
import { authenticateOriginalLiveArchive } from "../../original-live-rollout.ts";
import {
  type ArtifactReference,
  canonicalJson,
  type DeploymentIdentity,
  type FileRecord,
  type GateReceipt,
  git,
  githubRequest,
  inventory,
  REPOSITORY,
  REPOSITORY_ID,
  remoteHash,
  sha256,
  verifyProducer,
} from "../../verify-release-gates.ts";
import { candidate, directoryArchive, httpFixture, temporary } from "./fixtures.ts";
import { fixtureIntent, fixtureTerminalReceipt } from "./recovery-receipt-fixture.ts";

// Real HTTP, ZIP and Git-source guards; all Actions/provider identities and
// public records are synthetic. This is not actual GHA/device/provider proof.
const jobNames = {
  initial: "initial-installed-deployment",
  a: "live-device-a",
  b: "live-device-b",
  cleanup: "live-device-cleanup",
  operate: "operate",
  "selection-recovery": "selection-cleanup-recovery",
} as const;
const names = {
  initial: [
    "deployment.json",
    "deployment.cli.json",
    "seed.json",
    "ownership.json",
    "selection.json",
  ],
  a: ["device-a.json"],
  b: ["device-b.json"],
  cleanup: ["device-cleanup.json"],
} as const;
test("selection ownership and custody authenticate the failed initial job window before any decryption", async (t) => {
  const f = await fixture(t, "initial", true, true);
  f.fault("failed-job");
  const actual = await readSelectionOwnershipArtifacts(f.selectionInput, f.request);
  assert.equal(actual.conclusion, "failure");
  assert.deepEqual(actual.ownership.value, f.ownershipJournal);
  assert.equal(actual.custody.value.jobId, f.ownershipJournal.jobId);
  for (const fault of [
    "wrong-window",
    "attempt-after-zip",
    "foreign-repo",
    "skipped-job",
    "workflow-bytes",
  ]) {
    f.fault(fault);
    await assert.rejects(readSelectionOwnershipArtifacts(f.selectionInput, f.request));
  }
});

test("current immutable-main recovery job is independently authenticated before protected cleanup", async (t) => {
  const f = await fixture(t);
  f.recovery();
  const actual = await authorizeSelectionRecoveryJob(f.context, f.request);
  assert.equal(actual.producer.workflowPath, ".github/workflows/selection-cleanup-recovery.yml");
  assert.equal(actual.producer.workflowId, 72);
  assert.equal(actual.job.name, "selection-cleanup-recovery");
  for (const fault of ["main", "workflow-bytes", "attempt", "self-hosted"]) {
    f.fault(fault);
    await assert.rejects(authorizeSelectionRecoveryJob(f.context, f.request));
  }
});

test("historical selection recovery binds a failed ancestor run to exact separate ownership and custody artifacts", async (t) => {
  const f = await fixture(t, "initial", true, true);
  f.historical();
  f.fault("failed-job");
  const historical = {
    loaded: f.selectionInput.loaded,
    currentSourceCommit: "e".repeat(40),
    ownership: f.selectionInput.ownership,
    custody: f.selectionInput.custody,
  };
  const actual = await readHistoricalSelectionOwnershipArtifacts(historical, f.request);
  assert.equal(actual.conclusion, "failure");
  assert.deepEqual(actual.ownership.value, f.ownershipJournal);
  assert.equal(actual.custody.value.jobId, f.ownershipJournal.jobId);
  f.fault("cancelled-job");
  assert.equal(
    (await readHistoricalSelectionOwnershipArtifacts(historical, f.request)).conclusion,
    "cancelled",
  );
  for (const fault of [
    "wrong-window",
    "attempt-after-zip",
    "foreign-repo",
    "skipped-job",
    "workflow-bytes",
  ]) {
    f.fault(fault);
    await assert.rejects(readHistoricalSelectionOwnershipArtifacts(historical, f.request));
  }
  f.fault("");
  await assert.rejects(readHistoricalSelectionOwnershipArtifacts(historical, f.request));
  await assert.rejects(
    readHistoricalSelectionOwnershipArtifacts(
      { ...historical, currentSourceCommit: f.selectionInput.loaded.candidate.sourceCommit },
      f.request,
    ),
  );
});
function phaseCutoverReceipt(c: ReturnType<typeof candidate>, hash: string, workerName: string) {
  const activeBefore = "1".repeat(32);
  const retired = "2".repeat(32);
  const activeAfter = "3".repeat(32);
  const row = (id: string, className: string) => ({
    id,
    script: workerName,
    className,
    useSqlite: true,
    qualifying: true,
  });
  const beforeInventory = [row(activeBefore, "ControlPlane"), row(retired, "RetiredControlPlane")];
  const afterInventory = [
    row(activeAfter, "ControlPlane"),
    row(retired, "RetiredControlPlane"),
    row(activeBefore, "RetiredControlPlanePreview"),
  ];
  const recordedAt = "2026-12-21T00:00:00.000Z";
  return cutoverReceiptFromCustody(
    {
      sourceCommit: c.sourceCommit,
      candidateSha256: hash,
      scope: c.scope,
      runId: 81,
      runAttempt: 1,
      confirmation: `deploy ${c.tag} ${c.sourceCommit} ${c.scope} final-v0.1-control-cutover`,
      backend: "free",
      workerName,
    },
    {
      workerVersionId: "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
      deploymentId: "dddddddd-dddd-4ddd-8ddd-dddddddddddd",
      migrationTag: "v3-v0.1-control",
      activeControlPlaneId: activeBefore,
      retiredControlPlaneId: retired,
      inventory: beforeInventory,
      inventorySha256: sha256(canonicalJson(beforeInventory)),
    },
    {
      workerVersionId: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
      deploymentId: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
      migrationTag: "v5-v0.1-release-control",
      activeControlPlaneId: activeAfter,
      retiredControlPlaneId: retired,
      retiredPreviewId: activeBefore,
      inventory: afterInventory,
      inventorySha256: sha256(canonicalJson(afterInventory)),
    },
    recordedAt,
  );
}
async function fixture(
  t: TestContext,
  phase: DevicePhase = "a",
  ownershipOnly = false,
  selectionOwnership = false,
) {
  const root = await temporary("fortipi-device-artifacts-");
  t.after(() => rm(root, { recursive: true, force: true }));
  const c = candidate();
  c.sourceCommit = await git("rev-parse", "HEAD");
  const hash = sha256(`${canonicalJson(c)}\n`);
  const workflow = await readFile(resolve(repository, ".github/workflows/deploy.yml")),
    recoveryWorkflow = await readFile(
      resolve(repository, ".github/workflows/selection-cleanup-recovery.yml"),
    );
  const now = Date.now();
  // Actual GitHub API examples/records use whole UTC seconds, independently
  // of the repository-generated records' millisecond precision.
  const wireTime = (at: number) => new Date(at).toISOString().replace(/\.\d{3}Z$/, "Z");
  const producer = {
    workflowPath: ".github/workflows/deploy.yml",
    workflowSha256: sha256(workflow),
    workflowId: 71,
    runId: 81,
    runAttempt: 1,
  };
  const originalProducer = { ...producer, runId: 72, runAttempt: 2 };
  const originalStart = {
    initial: 120_000,
    a: 110_000,
    b: 100_000,
    cleanup: 90_000,
    operate: 80_000,
  };
  const originalJob = (name: keyof typeof originalStart) => ({
    id: 11 + Object.keys(originalStart).indexOf(name),
    name: jobNames[name],
    run_id: originalProducer.runId,
    head_sha: c.sourceCommit,
    status: "completed",
    conclusion: "success",
    started_at: wireTime(now - originalStart[name]),
    completed_at: wireTime(now - originalStart[name] + 5_000),
    runner_id: 71,
    runner_name: "GitHub-hosted-original",
    labels: ["ubuntu-24.04"],
  });
  const originalTime = (name: keyof typeof originalStart) =>
    wireTime(now - originalStart[name] + 3_000);
  const originals = new Map<
    number,
    {
      reference: ArtifactReference;
      bytes: Buffer;
      phase: keyof typeof originalStart;
    }
  >();
  const deployment: DeploymentIdentity = {
    schemaVersion: 1,
    candidateSha256: hash,
    sourceCommit: c.sourceCommit,
    accountBindingSha256: sha256("synthetic-account"),
    slot: "production",
    workerName: "device-test",
    origin: "https://device-test.example.workers.dev",
    workerVersionId: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
    deploymentId: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
    versions: [{ versionId: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", percentage: 100 }],
    configSha256: sha256("config"),
    runtimeConfigSha256: sha256("runtime"),
    assetManifestSha256: c.assetManifestSha256,
    publicConfigurationVersion: 1,
    capabilities: { plan: "free", loaders: false, containers: false },
    backend: "free",
    imageDigest: null,
    checkedAt: new Date(now - 3500).toISOString(),
  };
  const ref = (id: number, prefix: string): ArtifactReference => ({
    runId: 81,
    runAttempt: 1,
    artifactId: id,
    artifactName: `${prefix}-${c.sourceCommit}-${c.scope}-81-1`,
    artifactDigest: `sha256:${"f".repeat(64)}`,
    candidateSha256: hash,
  });
  const initialReference = ref(40, "deployment-initial"),
    aReference = ref(41, "device-a"),
    bReference = ref(42, "device-b");
  const primary = ownershipOnly
    ? ref(44, selectionOwnership ? "selection-ownership" : "device-ownership")
    : phase === "initial"
      ? initialReference
      : phase === "a"
        ? aReference
        : phase === "b"
          ? bReference
          : ref(43, "device-cleanup");
  const custodyRef = ref(39, selectionOwnership ? "selection-custody" : "device-custody");
  const directory = resolve(root, "phase");
  await mkdir(directory);
  const cipherDirectory = resolve(root, "cipher");
  await mkdir(cipherDirectory);
  const wireRecord = (path: string, bytes: Buffer): FileRecord => ({
    path,
    size: bytes.length,
    mode: 0o600,
    sha256: sha256(bytes),
  });
  const cipherBytes = Buffer.from(
    `${canonicalJson(selectionOwnership ? { schemaVersion: 1, sourceCommit: c.sourceCommit, candidateSha256: hash, scope: c.scope, producer, jobId: 91, checkedAt: new Date(now - 2500).toISOString(), body: { roles: {} } } : { schemaVersion: 1, nonce: "synthetic-encrypted-envelope", ciphertext: "opaque-authenticated-ciphertext" })}\n`,
  );
  await writeFile(
    resolve(cipherDirectory, selectionOwnership ? "selection-custody.json" : "custody.json"),
    cipherBytes,
  );
  const cipherZip = await directoryArchive(cipherDirectory);
  t.after(cipherZip.close);
  custodyRef.artifactDigest = `sha256:${sha256(cipherZip.bytes)}`;
  const files: FileRecord[] = [];
  const expectedPayloads: Record<string, Buffer> = {};
  for (const path of ownershipOnly ? [] : names[phase]) {
    const bytes = Buffer.from(`${canonicalJson({ publicRecord: path, seed: 1010 })}\n`);
    await writeFile(resolve(directory, path), bytes);
    files.push(wireRecord(path, bytes));
    expectedPayloads[path] = bytes;
  }
  const expectedLinks: DevicePhaseReadInput["expectedLinks"] = {};
  if (phase !== "initial") expectedLinks.initial = initialReference;
  if (phase === "b" || phase === "cleanup") expectedLinks.a = aReference;
  if (phase === "cleanup") expectedLinks.b = bReference;
  const metadata: DevicePhaseMetadata = {
    schemaVersion: 1,
    phase,
    mode: "perform",
    sourceCommit: c.sourceCommit,
    candidateSha256: hash,
    scope: c.scope,
    producer,
    jobId: 91,
    deployment,
    checkedAt: new Date(now - 2500).toISOString(),
    files,
    ...(expectedLinks.initial ? { initialReference } : {}),
    ...(expectedLinks.a ? { aReference } : {}),
    ...(expectedLinks.b ? { bReference } : {}),
    ...(phase === "initial"
      ? {
          custody: { reference: custodyRef, record: wireRecord("custody.json", cipherBytes) },
          cutover: phaseCutoverReceipt(c, hash, deployment.workerName),
        }
      : {}),
  };
  const ownershipJournal: DeviceOwnershipJournal = {
    schemaVersion: 1,
    sourceCommit: c.sourceCommit,
    candidateSha256: hash,
    scope: c.scope,
    producer,
    jobId: 91,
    checkedAt: new Date(now - 2500).toISOString(),
    body: {
      allocations: [{ requestId: "fixed-allocation-request", disposition: "unknown" }],
      cleanup: "pending",
    },
  };
  const metaName = ownershipOnly
    ? selectionOwnership
      ? "selection-ownership.json"
      : "ownership.json"
    : phase === "initial"
      ? "device-initial.json"
      : "device-phase.json";
  await writeFile(
    resolve(directory, metaName),
    `${canonicalJson(ownershipOnly ? ownershipJournal : metadata)}\n`,
  );
  let archive = await directoryArchive(directory);
  t.after(() => archive.close());
  primary.artifactDigest = `sha256:${sha256(archive.bytes)}`;
  let fault = "",
    reads = 0,
    selected = 0,
    apiCalls = 0,
    artifactLookups = 0,
    originalReads = 0,
    originalReadsAtFault = 0;
  const afterOriginalRead = () => originalReads > originalReadsAtFault;
  let historical = false;
  let activeJob = ownershipOnly ? "live-device-cleanup" : "operate";
  const context: CurrentDeviceJobContext = {
    job: ownershipOnly ? "cleanup" : "operate",
    runId: 81,
    runAttempt: 1,
    repository: REPOSITORY,
    repositoryId: REPOSITORY_ID,
    sourceCommit: c.sourceCommit,
    ref: "refs/heads/main",
    event: "workflow_dispatch",
    workflowRef: `${REPOSITORY}/.github/workflows/deploy.yml@refs/heads/main`,
    runnerName: "GitHub-hosted-current",
    runnerEnvironment: "github-hosted",
    runnerOs: "Linux",
    operation: "deploy",
  };
  const phases = ["initial", "a", "b", "cleanup"] as const;
  const prior = phases.slice(0, phases.indexOf(phase));
  const priorJobs = () =>
    prior.map((name, index) => ({
      id: 80 + index,
      name: jobNames[name],
      run_id: 81,
      head_sha: c.sourceCommit,
      status: "completed",
      conclusion: "success",
      started_at: wireTime(now - (prior.length - index) * 10000 - 10000),
      completed_at: wireTime(
        now - (fault === "wrong-order" ? 4000 : (prior.length - index) * 10000 + 2000),
      ),
      runner_id: 180 + index,
      runner_name: `GitHub-hosted-prior-${name}`,
      labels: ["ubuntu-24.04"],
    }));
  const server = await httpFixture((req, res) => {
    assert.equal(req.method, "GET");
    assert.equal(req.headers.authorization, undefined);
    apiCalls++;
    const path = req.url ?? "";
    const send = (value: unknown) => {
      res.setHeader("content-type", "application/json");
      res.end(JSON.stringify(value));
    };
    const originalId = /\/actions\/artifacts\/(\d+)(?:\/zip)?$|^\/original-(\d+)\.zip$/.exec(path);
    const original = originals.get(Number(originalId?.[1] ?? originalId?.[2]));
    if (original && path.endsWith("/zip")) {
      res.writeHead(302, {
        location: `https://fixture.blob.core.windows.net/original-${original.reference.artifactId}.zip`,
      });
      res.end();
      return;
    }
    if (original && path.startsWith("/original-")) {
      originalReads++;
      res.end(fault === "original-zip-drift" ? archive.bytes : original.bytes);
      return;
    }
    if (path.endsWith("/zip")) {
      const cipher = path.includes("/39/");
      res.writeHead(302, {
        location: `https://fixture.blob.core.windows.net/${cipher ? "cipher" : "phase"}.zip`,
      });
      res.end();
      return;
    }
    if (path === "/phase.zip" || path === "/cipher.zip") {
      reads++;
      res.end(path === "/cipher.zip" ? cipherZip.bytes : archive.bytes);
      return;
    }
    const base = `/repos/${REPOSITORY}`;
    if (path === base) return send({ id: REPOSITORY_ID, full_name: REPOSITORY });
    if (path.endsWith("/git/ref/heads/main"))
      return send({
        object: {
          sha:
            fault === "main" || (fault === "main-after-zip" && reads > 0)
              ? "c".repeat(40)
              : c.sourceCommit,
        },
      });
    if (path.includes("/git/matching-refs/")) return send([]);
    if (path.includes(`/compare/${c.sourceCommit}%2E%2E%2E`))
      return send({
        status: "ahead",
        ahead_by: 1,
        behind_by: 0,
        total_commits: 1,
        merge_base_commit: { sha: c.sourceCommit },
      });
    if (path.includes("/contents/"))
      return send({
        encoding: "base64",
        content: (fault === "workflow-bytes"
          ? Buffer.from("wrong source\n")
          : context.job === "selection-recovery"
            ? recoveryWorkflow
            : workflow
        ).toString("base64"),
      });
    if (path.includes("/actions/workflows/"))
      return send({
        id: context.job === "selection-recovery" ? 72 : 71,
        path:
          context.job === "selection-recovery"
            ? ".github/workflows/selection-cleanup-recovery.yml"
            : producer.workflowPath,
        state: "active",
      });
    if (path.includes(`/actions/runs/${originalProducer.runId}`)) {
      if (path.includes("/jobs?")) {
        assert.ok(path.includes(`/attempts/${originalProducer.runAttempt}/jobs?`));
        const jobs = ["initial", "a", "b", "cleanup", "operate"].map((name) => {
          const observed = originalJob(name as keyof typeof originalStart);
          return fault === `original-${name}-job`
            ? { ...observed, conclusion: "skipped" }
            : observed;
        });
        return send({ total_count: jobs.length, jobs });
      }
      return send({
        id: originalProducer.runId,
        run_attempt: originalProducer.runAttempt + Number(fault === "original-attempt"),
        workflow_id: originalProducer.workflowId,
        head_sha: c.sourceCommit,
        head_branch: "main",
        event: "workflow_dispatch",
        path: originalProducer.workflowPath,
        status: "completed",
        conclusion: "success",
        repository: { id: REPOSITORY_ID },
        head_repository: { id: REPOSITORY_ID },
        run_started_at: wireTime(now - 121_000),
        updated_at: wireTime(now - 70_000),
      });
    }
    if (path.includes("/jobs?"))
      return send({
        total_count: 2 + prior.length,
        jobs: [
          ...priorJobs(),
          {
            id: fault === "current-job-after-original" && afterOriginalRead() ? 92 : 91,
            name: fault === "job-name" ? "foreign-job" : jobNames[phase],
            run_id: 81,
            head_sha: c.sourceCommit,
            status: fault === "unfinished" ? "in_progress" : "completed",
            conclusion:
              fault === "unfinished"
                ? null
                : fault === "failed-job"
                  ? "failure"
                  : fault === "cancelled-job"
                    ? "cancelled"
                    : fault === "skipped-job"
                      ? "skipped"
                      : "success",
            started_at: wireTime(now - 5000),
            completed_at: wireTime(now - 1000),
            runner_id: 191,
            runner_name: "GitHub-hosted-phase",
            labels: fault === "self-hosted" ? ["ubuntu-24.04", "self-hosted"] : ["ubuntu-24.04"],
          },
          {
            id: 99,
            name: activeJob,
            run_id: 81,
            head_sha: c.sourceCommit,
            status: "in_progress",
            conclusion: null,
            started_at: wireTime(now - 500),
            completed_at: null,
            runner_id: 199,
            runner_name: "GitHub-hosted-current",
            labels: fault === "self-hosted" ? ["ubuntu-24.04", "self-hosted"] : ["ubuntu-24.04"],
          },
        ],
      });
    if (path.includes("/actions/artifacts/")) {
      artifactLookups++;
      if (original) {
        const { reference, phase, bytes } = original;
        const wrongWindow = phase === "cleanup" ? "operate" : "cleanup";
        return send({
          id: reference.artifactId,
          name: reference.artifactName,
          digest: reference.artifactDigest,
          expired: false,
          size_in_bytes: bytes.length,
          created_at: originalTime(fault === "original-window" ? wrongWindow : phase),
          expires_at: wireTime(
            fault === "original-expired" ||
              (fault === "original-expired-after-zip" && afterOriginalRead())
              ? now - 1
              : now + 60_000,
          ),
          workflow_run: {
            id: originalProducer.runId,
            repository_id: REPOSITORY_ID,
            head_repository_id: REPOSITORY_ID,
            head_sha: c.sourceCommit,
            head_branch: "main",
          },
        });
      }
      if (fault === "missing-artifact") {
        res.statusCode = 404;
        res.end();
        return;
      }
      const cipher = path.endsWith("/39"),
        selectedId = Number(path.split("/").at(-1)),
        chosen = cipher
          ? custodyRef
          : [initialReference, aReference, bReference, primary].find(
              (ref) => ref.artifactId === selectedId,
            );
      if (!chosen) {
        res.statusCode = 404;
        res.end();
        return;
      }
      const previousIndex = [40, 41, 42].indexOf(selectedId);
      const previous = !cipher && selectedId !== primary.artifactId;
      return send({
        id: chosen.artifactId,
        name: chosen.artifactName,
        digest: chosen.artifactDigest,
        expired: fault === "expired",
        size_in_bytes: cipher ? cipherZip.bytes.length : previous ? 200 : archive.bytes.length,
        created_at: wireTime(
          now -
            (previous
              ? (prior.length - previousIndex) * 10000 + 3000
              : fault === "wrong-window"
                ? 20000
                : cipher
                  ? fault === "cipher-after-initial"
                    ? 1000
                    : 3500
                  : 2000),
        ),
        expires_at: wireTime(
          (fault === "expires-after-zip" && reads > 0) ||
            (fault === "current-expired-after-original" && afterOriginalRead())
            ? now - 1
            : now + 60000,
        ),
        workflow_run: {
          id: 81,
          repository_id: REPOSITORY_ID,
          head_repository_id: fault === "foreign-repo" ? 1 : REPOSITORY_ID,
          head_sha: c.sourceCommit,
          head_branch: "main",
        },
      });
    }
    if (path.includes("/actions/runs/81"))
      return send({
        id: 81,
        run_attempt: fault === "attempt" || (fault === "attempt-after-zip" && reads > 0) ? 2 : 1,
        workflow_id: context.job === "selection-recovery" ? 72 : 71,
        head_sha: fault === "source" ? "d".repeat(40) : c.sourceCommit,
        head_branch: "main",
        event: "workflow_dispatch",
        path:
          context.job === "selection-recovery"
            ? ".github/workflows/selection-cleanup-recovery.yml"
            : producer.workflowPath,
        status: historical ? "completed" : "in_progress",
        conclusion: historical
          ? fault === "failed-job"
            ? "failure"
            : fault === "cancelled-job"
              ? "cancelled"
              : "success"
          : null,
        repository: { id: REPOSITORY_ID },
        head_repository: { id: REPOSITORY_ID },
        updated_at: wireTime(now - 1000),
      });
    res.statusCode = 404;
    res.end();
  });
  t.after(server.close);
  const plain = githubRequest(undefined, server.transport);
  // Test-side strict transport uses the existing real HTTP digest verifier and
  // native ZIP helper. Production requires the corresponding trusted adapter;
  // no mock names, archive-parser implementation or credentials are supplied.
  const request: DevicePhaseRequest = Object.assign(plain, {
    async verifyArtifactMembers(
      reference: ArtifactReference,
      bounds: Readonly<Record<string, number>>,
    ) {
      selected++;
      const path = resolve(root, `download-${selected}.zip`);
      const hash = await remoteHash(
        `https://api.github.com/repos/${REPOSITORY}/actions/artifacts/${reference.artifactId}/zip`,
        {},
        server.transport,
        path,
      );
      assert.equal(`sha256:${hash}`, reference.artifactDigest);
      assert.ok(
        (await stat(path)).size <= Object.values(bounds).reduce((a, b) => a + b, 0) + 65536,
      );
      const members: Record<string, Buffer> = {};
      let listed: string[] = [];
      for (const [name, limit] of Object.entries(bounds)) {
        const read = await readArtifactZip(path, name);
        listed = read.names;
        assert.ok(read.bytes.length <= limit);
        members[name] = read.bytes;
      }
      return { names: listed, members };
    },
  });
  const input: DevicePhaseReadInput = {
    loaded: { candidate: c, hash },
    phase,
    mode: "perform",
    reference: primary,
    context: { mode: "current", current: context },
    deployment,
    expectedLinks,
  };
  return {
    input,
    request,
    context,
    producer,
    originalProducer,
    originalJob,
    originalTime,
    productionRequest: () => githubRequest(undefined, server.transport),
    async addOriginal(prefix: string, phase: keyof typeof originalStart, directory: string) {
      const zip = await directoryArchive(directory);
      t.after(zip.close);
      const id = 1000 + originals.size;
      const { runId, runAttempt } = originalProducer;
      const reference = {
        ...ref(id, prefix),
        runId,
        runAttempt,
        artifactName: `${prefix}-${c.sourceCommit}-${c.scope}-${runId}-${runAttempt}`,
        artifactDigest: `sha256:${sha256(zip.bytes)}`,
      };
      originals.set(id, { reference, bytes: zip.bytes, phase });
      return reference;
    },
    metadata,
    ownershipJournal,
    ownershipInput: { loaded: input.loaded, reference: primary, context },
    selectionInput: { loaded: input.loaded, ownership: primary, custody: custodyRef, context },
    expectedPayloads,
    cipherBytes,
    counts: () => ({ reads, selected, apiCalls, artifactLookups, originalReads }),
    fault: (value: string) => {
      fault = value;
      originalReadsAtFault = originalReads;
    },
    activeJob: (name: string) => {
      activeJob = name;
    },
    historical: () => {
      historical = true;
      input.context = { mode: "historical" };
    },
    recovery: () => {
      context.job = "selection-recovery";
      context.operation = "recover";
      context.workflowRef = `${REPOSITORY}/.github/workflows/selection-cleanup-recovery.yml@refs/heads/main`;
      activeJob = "selection-cleanup-recovery";
    },
    async rewrite(change: (metadata: DevicePhaseMetadata) => void, extra = false) {
      change(metadata);
      await writeFile(resolve(directory, metaName), `${canonicalJson(metadata)}\n`);
      if (extra) await writeFile(resolve(directory, "unexpected.json"), "{}\n");
      await archive.close();
      archive = await directoryArchive(directory);
      primary.artifactDigest = `sha256:${sha256(archive.bytes)}`;
    },
    async replacePayload(bytes: Buffer, path = metadata.files[0]?.path) {
      const file = metadata.files.find((entry) => entry.path === path);
      assert.ok(file);
      await writeFile(resolve(directory, file.path), bytes);
      Object.assign(file, wireRecord(file.path, bytes));
      expectedPayloads[file.path] = bytes;
      await writeFile(resolve(directory, metaName), `${canonicalJson(metadata)}\n`);
      await archive.close();
      archive = await directoryArchive(directory);
      primary.artifactDigest = `sha256:${sha256(archive.bytes)}`;
    },
  };
}

const encoded = (value: unknown) => Buffer.from(`${canonicalJson(value)}\n`);

test("recovered verify admits initial metadata for A only after reading the exact performed initial ZIP", async (t) => {
  const f = await fixture(t, "initial");
  f.context.job = "a";
  f.context.operation = "verify";
  f.activeJob("live-device-a");
  f.input.mode = "verify-existing";
  const { loaded, deployment } = f.input;
  const operator = JSON.parse(
    await readFile(
      resolve(repository, "packages/fortipi-cli/templates/operator-config.example.json"),
      "utf8",
    ),
  );
  Object.assign(operator.deployment, { name: deployment.workerName, origin: deployment.origin });
  const target = {
    schemaVersion: 1 as const,
    backend: "free" as const,
    accountBindingSha256: deployment.accountBindingSha256,
    operator,
  };
  const intent = await fixtureIntent(loaded.candidate, target, loaded.hash, f.originalProducer);
  const workerVersionId = "44444444-4444-4444-8444-444444444444";
  const before = {
    ...deployment,
    workerVersionId,
    deploymentId: "55555555-5555-4555-8555-555555555555",
    versions: [{ versionId: workerVersionId, percentage: 100 }],
    checkedAt: f.originalTime("initial"),
  };
  const recovery = fixtureTerminalReceipt(intent, before, {
    binding: sha256("binding"),
    ordinaryWranglerSha256: before.configSha256,
    providerConfigSha256: sha256("provider config"),
    providerVersionSha256: sha256("provider version"),
  });
  const originalDirectory = await temporary("fortipi-performed-initial-");
  t.after(() => rm(originalDirectory, { recursive: true, force: true }));
  const historicalInitial = async (
    metadata: DevicePhaseMetadata,
    deployment: DeploymentIdentity,
  ) => {
    const files = await Promise.all(
      names.initial.map(async (path) => {
        const bytes = encoded(path === "deployment.json" ? deployment : { record: path });
        await writeFile(resolve(originalDirectory, path), bytes, { mode: 0o644 });
        return { path, size: bytes.length, sha256: sha256(bytes), mode: 0o600 };
      }),
    );
    await writeFile(
      resolve(originalDirectory, "device-initial.json"),
      encoded({ ...metadata, files }),
    );
    return f.addOriginal("deployment-initial", "initial", originalDirectory);
  };
  const originalMetadata = {
    ...f.metadata,
    producer: f.originalProducer,
    jobId: f.originalJob("initial").id,
    deployment: before,
    checkedAt: before.checkedAt,
    recovery,
  };
  delete originalMetadata.cutover;
  const reference = await historicalInitial(originalMetadata, before);
  const seed = (initial: ArtifactReference, deployment: DeploymentIdentity) =>
    encoded({ schemaVersion: 1, history: { initial: { deployment }, references: { initial } } });
  await f.rewrite((metadata) => {
    metadata.mode = "verify-existing";
    metadata.recovery = recovery;
    delete metadata.cutover;
  });
  await f.replacePayload(seed(reference, before), "seed.json");
  await f.replacePayload(encoded({ history: { recovery } }), "selection.json");
  const read = () => readDevicePhaseArtifact(f.input, f.productionRequest());
  const actual = await read();
  assert.deepEqual(actual.metadata.producer, f.producer);
  assert.deepEqual(actual.metadata.recovery, recovery);
  assert.equal(actual.metadata.deployment.workerVersionId, deployment.workerVersionId);
  assert.equal(f.counts().originalReads, 2, "Both production ZIP checks read the original archive");
  for (const [name, changed] of [
    ["non-attested", seed({ ...reference, artifactId: 12345 }, before)],
    ["attempt", seed({ ...reference, runAttempt: 1 }, before)],
    ["verify run", seed(f.input.reference, before)],
    [
      "verify artifact ID",
      seed({ ...reference, artifactId: f.input.reference.artifactId }, before),
    ],
    [
      "other verify ZIP digest",
      seed({ ...reference, artifactDigest: f.input.reference.artifactDigest }, before),
    ],
    [
      "other hash",
      seed({ ...reference, artifactDigest: `sha256:${sha256("another ZIP")}` }, before),
    ],
    ["different config", seed(reference, { ...before, configSha256: sha256("decorated") })],
    [
      "different observation",
      seed(reference, { ...before, checkedAt: f.originalJob("initial").started_at }),
    ],
  ] as const) {
    await f.replacePayload(changed, "seed.json");
    await assert.rejects(read(), /Device phase evidence unavailable/, name);
  }
  const differentReceipt = { ...recovery, producerJobId: recovery.producerJobId + 1 };
  for (const [metadata, payload] of [
    [{ ...originalMetadata, recovery: differentReceipt }, before],
    [{ ...originalMetadata, mode: "verify-existing" as const }, before],
    [originalMetadata, deployment],
  ] as const) {
    const substitute = await historicalInitial(metadata, payload);
    await f.replacePayload(seed(substitute, before), "seed.json");
    const count = f.counts().originalReads;
    await assert.rejects(read(), /Device phase evidence unavailable/);
    assert.equal(f.counts().originalReads, count + 2);
  }
  // Even agreeing receipts cannot name a job other than the attested producer job.
  const wrongJob = await historicalInitial(
    { ...originalMetadata, recovery: differentReceipt },
    before,
  );
  await f.rewrite((meta) => {
    meta.recovery = differentReceipt;
  });
  await f.replacePayload(encoded({ history: { recovery: differentReceipt } }), "selection.json");
  await f.replacePayload(seed(wrongJob, before), "seed.json");
  const readsBeforeWrongJob = f.counts().originalReads;
  await assert.rejects(read(), /Device phase evidence unavailable/);
  assert.equal(f.counts().originalReads, readsBeforeWrongJob + 2);
  await f.rewrite((meta) => {
    meta.recovery = recovery;
  });
  await f.replacePayload(encoded({ history: { recovery } }), "selection.json");
  await f.replacePayload(seed(reference, before), "seed.json");
  for (const fault of [
    "original-zip-drift",
    "current-job-after-original",
    "current-expired-after-original",
  ]) {
    f.fault(fault);
    const count = f.counts().originalReads;
    await assert.rejects(read(), /Device phase evidence unavailable/, fault);
    assert.ok(f.counts().originalReads > count, `${fault} must reach the original ZIP`);
  }
});

test("historical operate requires the actual live ZIP and exact operate job, not another successful job", async (t) => {
  const f = await fixture(t);
  const directory = await temporary("fortipi-historical-operate-");
  t.after(() => rm(directory, { recursive: true, force: true }));
  await writeFile(resolve(directory, "result.json"), encoded({ outcome: "pass" }), { mode: 0o644 });
  const files = await inventory(directory);
  const [result] = files;
  assert.ok(result);
  const { loaded, deployment } = f.input;
  const gate: GateReceipt = {
    schemaVersion: 1,
    kind: "live",
    sourceCommit: loaded.candidate.sourceCommit,
    candidateSha256: loaded.hash,
    scope: loaded.candidate.scope,
    producer: f.originalProducer,
    checkedAt: f.originalTime("operate"),
    claims: [{ id: "historical-result", outcome: "pass", result }],
    platforms: [],
    deployments: [deployment],
    files,
  };
  await writeFile(resolve(directory, "gate.json"), encoded(gate), { mode: 0o644 });
  const reference = await f.addOriginal("live", "operate", directory);
  const originalFiles = await inventory(directory);
  const proof = { artifact: reference, directory, receipt: gate };
  const request = f.productionRequest();
  const readArchive = () =>
    authenticateOriginalLiveArchive({
      candidate: loaded.candidate,
      candidateSha256: loaded.hash,
      proof,
      request,
    });
  const readJob = () =>
    authenticateHistoricalOperateArtifact({ loaded, producer: gate.producer, reference }, request);
  await readArchive();
  assert.equal(f.counts().originalReads, 1);
  const actual = await readJob();
  assert.deepEqual(actual.producer, f.originalProducer);
  assert.equal(actual.job.id, f.originalJob("operate").id);
  f.fault("original-window");
  await readArchive(); // The ZIP is inside the attempt and cleanup job, but not operate.
  await assert.rejects(readJob(), /outside exact device job window/);
  for (const [fault, error] of [
    ["original-attempt", /Superseded device attempt/],
    ["original-operate-job", /'skipped'/],
    ["original-expired", /Device artifact expired/],
  ] as const) {
    f.fault(fault);
    await assert.rejects(readJob(), error, fault);
  }
  f.fault("original-zip-drift");
  await assert.rejects(readArchive(), /archive digest mismatch/);
  assert.deepEqual(await inventory(directory), originalFiles);
});

test("historical selection cleanup admits the exact cleanup ZIP and rejects attempt, job, window and expiry drift", async (t) => {
  const f = await fixture(t);
  const directory = await temporary("fortipi-historical-selection-cleanup-");
  t.after(() => rm(directory, { recursive: true, force: true }));
  const { loaded } = f.input;
  const value = {
    schemaVersion: 1,
    sourceCommit: loaded.candidate.sourceCommit,
    candidateSha256: loaded.hash,
    scope: loaded.candidate.scope,
    producer: f.originalProducer,
    jobId: f.originalJob("cleanup").id,
    checkedAt: f.originalTime("cleanup"),
    ownership: f.selectionInput.ownership,
    custody: f.selectionInput.custody,
    body: { state: "complete" },
  };
  const member = resolve(directory, "selection-cleanup.json");
  await writeFile(member, encoded(value));
  const reference = await f.addOriginal("selection-cleanup", "cleanup", directory);
  const read = (ref = reference) =>
    readSelectionCleanupArtifact(
      { loaded, context: { historical: f.originalProducer }, reference: ref },
      f.productionRequest(),
    );
  assert.deepEqual(await read(), value);
  assert.equal(f.counts().originalReads, 2);
  for (const fault of [
    "original-attempt",
    "original-cleanup-job",
    "original-window",
    "original-expired",
  ]) {
    f.fault(fault);
    const before = f.counts().originalReads;
    await assert.rejects(read(), /unavailable/, fault);
    assert.equal(f.counts().originalReads, before, `${fault} must reject before archive download`);
  }
  for (const fault of ["original-zip-drift", "original-expired-after-zip"]) {
    f.fault(fault);
    const before = f.counts().originalReads;
    await assert.rejects(read(), /unavailable/, fault);
    assert.ok(f.counts().originalReads > before, `${fault} must reject after archive download`);
  }
  f.fault("");
  await writeFile(member, encoded({ ...value, jobId: f.originalJob("operate").id }));
  await assert.rejects(
    read(await f.addOriginal("selection-cleanup", "cleanup", directory)),
    /unavailable/,
  );
});

test("completed initial/A/B/cleanup records authenticate current jobs and immutable exact member bytes; historical run must complete", async (t) => {
  for (const phase of ["initial", "a", "b", "cleanup"] as const) {
    const f = await fixture(t, phase);
    const observation = await authorizeCurrentDeviceJob(
      { loaded: f.input.loaded, context: f.context },
      f.request,
    );
    assert.equal(observation.job.name, "operate");
    assert.ok(Object.isFrozen(observation.job));
    if (phase === "initial") {
      f.context.job = "a";
      f.activeJob("live-device-a");
      assert.equal(
        (await authorizeCurrentDeviceJob({ loaded: f.input.loaded, context: f.context }, f.request))
          .job.name,
        "live-device-a",
      );
      f.context.job = "operate";
      f.activeJob("operate");
    }
    const read = await readDevicePhaseArtifact(f.input, f.request);
    assert.equal(read.metadata.phase, phase);
    assert.ok(Object.isFrozen(read.metadata.files));
    for (const [path, payload] of Object.entries(read.payloads)) {
      assert.deepEqual(Buffer.from(payload.base64, "base64"), f.expectedPayloads[path]);
      assert.equal(
        createHash("sha256").update(Buffer.from(payload.base64, "base64")).digest("hex"),
        payload.record.sha256,
      );
      assert.ok(Object.isFrozen(payload));
    }
    const originalTime = read.metadata.deployment.checkedAt;
    assert.equal(
      deviceTargetIdentitySha256({ ...f.input.deployment, checkedAt: new Date().toISOString() }),
      deviceTargetIdentitySha256(f.input.deployment),
    );
    assert.equal(read.metadata.deployment.checkedAt, originalTime);
    const prior = f.counts().selected;
    f.historical();
    assert.equal((await readDevicePhaseArtifact(f.input, f.request)).metadata.phase, phase);
    assert.equal(f.counts().selected, prior + 1);
  }
});

test("cleanup retains the exact initial provider observation while its own timestamp belongs to the cleanup job", async (t) => {
  const f = await fixture(t, "cleanup");
  const initialTime = new Date(Date.parse(f.input.deployment.checkedAt) - 31000).toISOString();
  f.input.deployment = { ...f.input.deployment, checkedAt: initialTime };
  await f.rewrite((meta) => {
    meta.deployment = { ...meta.deployment, checkedAt: initialTime };
  });
  const original = await readDevicePhaseArtifact(f.input, f.request);
  assert.equal(original.metadata.deployment.checkedAt, initialTime);
  assert.ok(Date.parse(original.metadata.checkedAt) > Date.parse(initialTime));
  await f.rewrite((meta) => {
    meta.deployment.checkedAt = meta.checkedAt;
  });
  await assert.rejects(readDevicePhaseArtifact(f.input, f.request), /unavailable/);
  await f.rewrite((meta) => {
    meta.deployment.checkedAt = initialTime;
    meta.checkedAt = initialTime;
  });
  await assert.rejects(readDevicePhaseArtifact(f.input, f.request), /unavailable/);
  const a = await fixture(t, "a");
  a.input.deployment = { ...a.input.deployment, checkedAt: initialTime };
  await a.rewrite((meta) => {
    meta.deployment = { ...meta.deployment, checkedAt: initialTime };
  });
  await assert.rejects(readDevicePhaseArtifact(a.input, a.request), /unavailable/);
});

test("reference/source/latest attempt/job/runner/window guards reject before artifact payload; generic live producer still requires completed run", async (t) => {
  const f = await fixture(t);
  for (const fault of [
    "main",
    "workflow-bytes",
    "source",
    "attempt",
    "job-name",
    "unfinished",
    "failed-job",
    "self-hosted",
    "foreign-repo",
    "wrong-window",
    "wrong-order",
    "expired",
  ]) {
    f.fault(fault);
    const before = f.counts();
    await assert.rejects(readDevicePhaseArtifact(f.input, f.request), /unavailable/);
    assert.equal(f.counts().selected, before.selected, `${fault} reached payload`);
  }
  f.fault("");
  const originalRunner = f.context.runnerName;
  f.context.runnerName = "foreign-runner";
  await assert.rejects(
    authorizeCurrentDeviceJob({ loaded: f.input.loaded, context: f.context }, f.request),
    /unavailable/,
  );
  f.context.runnerName = originalRunner;
  f.context.job = "a";
  await assert.rejects(
    authorizeCurrentDeviceJob({ loaded: f.input.loaded, context: f.context }, f.request),
    /unavailable/,
  );
  f.context.job = "operate";
  const ref = f.input.reference;
  f.input.reference = { ...ref, candidateSha256: sha256("wrong candidate") };
  await assert.rejects(readDevicePhaseArtifact(f.input, f.request), /unavailable/);
  assert.equal(f.counts().selected, 0);
  f.input.reference = ref;
  await assert.rejects(
    verifyProducer(
      f.input.loaded.candidate,
      "live",
      f.producer,
      {
        ...ref,
        artifactName: `live-${f.input.loaded.candidate.sourceCommit}-${f.input.loaded.candidate.scope}-81-1`,
      },
      f.request,
    ),
    (error: unknown) =>
      error instanceof assert.AssertionError &&
      error.actual === "in_progress" &&
      error.expected === "completed",
  );
  assert.equal((await readDevicePhaseArtifact(f.input, f.request)).metadata.phase, "a");
});

test("actual ZIP digest/namespace/member hashes and post-await main/attempt/expiry refuse inconsistent phase bytes; custody is initial-bound and separate", async (t) => {
  for (const fault of ["main-after-zip", "attempt-after-zip", "expires-after-zip"]) {
    const f = await fixture(t);
    f.fault(fault);
    await assert.rejects(readDevicePhaseArtifact(f.input, f.request), /unavailable/);
    assert.equal(f.counts().selected, 1, `${fault} must occur after actual archive await`);
  }
  // Fresh fixture restores a positive transport and isolates digest/closure failures.
  const g = await fixture(t);
  const digest = g.input.reference.artifactDigest;
  g.input.reference.artifactDigest = `sha256:${sha256("wrong ZIP")}`;
  await assert.rejects(readDevicePhaseArtifact(g.input, g.request), /unavailable/);
  assert.equal(g.counts().selected, 1);
  g.input.reference.artifactDigest = digest;
  await g.rewrite((meta) => {
    const file = meta.files[0];
    assert.ok(file);
    file.sha256 = sha256("changed member");
  });
  await assert.rejects(readDevicePhaseArtifact(g.input, g.request), /unavailable/);
  await g.rewrite((meta) => {
    const file = meta.files[0];
    assert.ok(file);
    const bytes = g.expectedPayloads[file.path];
    assert.ok(bytes);
    file.sha256 = sha256(bytes);
  }, true);
  await assert.rejects(readDevicePhaseArtifact(g.input, g.request), /unavailable/);
  const initial = await fixture(t, "initial");
  const cipher = await readDeviceCustodyArtifact(initial.input, initial.request);
  assert.deepEqual(Buffer.from(cipher.base64, "base64"), initial.cipherBytes);
  assert.ok(Object.isFrozen(cipher.record));
  const lateCipher = await fixture(t, "initial");
  lateCipher.fault("cipher-after-initial");
  await assert.rejects(
    readDeviceCustodyArtifact(lateCipher.input, lateCipher.request),
    /unavailable/,
  );
  assert.equal(lateCipher.counts().selected, 1, "Reject cipher ordering before its payload");
  const verify = await fixture(t, "initial");
  verify.input.mode = "verify-existing";
  verify.context.operation = "verify";
  await verify.rewrite((meta) => {
    meta.mode = "verify-existing";
  });
  assert.deepEqual(
    Buffer.from((await readDeviceCustodyArtifact(verify.input, verify.request)).base64, "base64"),
    verify.cipherBytes,
  );
  const beforeOldCustody = verify.counts().selected;
  await verify.rewrite((meta) => {
    assert.ok(meta.custody);
    meta.custody.reference.runId = 80;
  });
  await assert.rejects(readDeviceCustodyArtifact(verify.input, verify.request), /unavailable/);
  assert.equal(verify.counts().selected, beforeOldCustody + 1, "Prior-run cipher is never read");
  initial.historical();
  await assert.rejects(readDeviceCustodyArtifact(initial.input, initial.request), /unavailable/);
});

test("public record byte boundary and closed metadata reject authenticated oversize/extra authority fields", async (t) => {
  const f = await fixture(t);
  const empty = Buffer.byteLength(`${canonicalJson({ pad: "" })}\n`);
  const bytes = Buffer.from(`${canonicalJson({ pad: "x".repeat(1_048_576 - empty) })}\n`);
  assert.equal(bytes.length, 1_048_576);
  await f.replacePayload(bytes);
  const read = await readDevicePhaseArtifact(f.input, f.request);
  assert.equal(Object.values(read.payloads)[0]?.record.size, 1_048_576);
  await f.replacePayload(Buffer.from(`${canonicalJson({ pad: "x".repeat(1_048_577 - empty) })}\n`));
  await assert.rejects(readDevicePhaseArtifact(f.input, f.request), /unavailable/);
  const g = await fixture(t);
  await g.rewrite((meta) => Object.assign(meta, { verified: true }));
  await assert.rejects(readDevicePhaseArtifact(g.input, g.request), /unavailable/);
  const initial = await fixture(t, "initial");
  await initial.rewrite((meta) => {
    assert.ok(meta.custody);
    meta.custody.record.size = 65_537;
  });
  await assert.rejects(readDeviceCustodyArtifact(initial.input, initial.request), /unavailable/);
});

test("initial metadata rejects a missing or mutated cutover receipt before payload use", async (t) => {
  const missing = await fixture(t, "initial");
  await missing.rewrite((meta) => {
    delete meta.cutover;
  });
  await assert.rejects(readDevicePhaseArtifact(missing.input, missing.request), /unavailable/);
  const mutated = await fixture(t, "initial");
  await mutated.rewrite((meta) => {
    assert.ok(meta.cutover);
    assert.equal(meta.cutover.kind, "final-v0.1-control-cutover-receipt");
    if (meta.cutover.kind === "final-v0.1-control-cutover-receipt")
      meta.cutover.after.activeControlPlaneId = "4".repeat(32);
  });
  await assert.rejects(readDevicePhaseArtifact(mutated.input, mutated.request), /unavailable/);
});

test("cleanup-only ownership accepts completed failed/cancelled initial jobs without granting phase/custody proof; missing and unfinished ownership remain unavailable", async (t) => {
  for (const [fault, expected] of [
    ["", "success"],
    ["failed-job", "failure"],
    ["cancelled-job", "cancelled"],
  ]) {
    const f = await fixture(t, "initial", true);
    f.fault(fault ?? "");
    const read = await readDeviceOwnershipArtifact(f.ownershipInput, f.request);
    assert.equal(read.conclusion, expected);
    assert.deepEqual(read.journal, f.ownershipJournal);
    assert.equal(
      createHash("sha256").update(Buffer.from(read.base64, "base64")).digest("hex"),
      read.sha256,
    );
    assert.equal(read.journal.body.cleanup, "pending");
    assert.ok(Object.isFrozen(read.journal.body));
    assert.equal(Object.hasOwn(read, "payloads"), false);
    if (fault) {
      const before = f.counts();
      await assert.rejects(readDevicePhaseArtifact(f.input, f.request), /unavailable/);
      await assert.rejects(readDeviceCustodyArtifact(f.input, f.request), /unavailable/);
      assert.equal(f.counts().selected, before.selected);
      assert.equal(f.counts().artifactLookups, before.artifactLookups);
    }
  }
  for (const fault of [
    "unfinished",
    "skipped-job",
    "missing-artifact",
    "attempt",
    "main-after-zip",
  ]) {
    const f = await fixture(t, "initial", true);
    f.fault(fault);
    await assert.rejects(readDeviceOwnershipArtifact(f.ownershipInput, f.request), /unavailable/);
    assert.equal(f.counts().selected, fault === "main-after-zip" ? 1 : 0);
  }
  const f = await fixture(t, "initial", true);
  f.ownershipInput.context.job = "a";
  await assert.rejects(readDeviceOwnershipArtifact(f.ownershipInput, f.request), /unavailable/);
  assert.equal(f.counts().apiCalls, 0);
  f.ownershipInput.context.job = "cleanup";
  f.ownershipInput.reference.candidateSha256 = sha256("wrong candidate");
  await assert.rejects(readDeviceOwnershipArtifact(f.ownershipInput, f.request), /unavailable/);
  assert.equal(f.counts().apiCalls, 0);
});
