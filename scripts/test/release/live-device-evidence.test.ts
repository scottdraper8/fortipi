// Coordinator protocol only: Installed/source/artifact/provider/continuation ports
// are controlled. Real coordinator, allocation, filesystem journals, role routing,
// canonical inventories and AES-GCM custody run. No GHA/CF/installed/native proof.
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { chmod, lstat, readdir, readFile, rm, writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import { mock, test } from "node:test";
import { promisify } from "node:util";
import type {
  CredentialMint,
  CredentialRef,
} from "../../../packages/fortipi-contract/dist/index.js";
import * as observer from "../../../tests/clients/device-observer.ts";
import * as device from "../../../tests/clients/live-device.ts";
import type { IssuedRole, RoleContext } from "../../../tests/clients/roles.ts";
import type { Installed } from "../../../tests/distribution/install.ts";
import type {
  CurrentDeviceJobContext,
  DevicePhase,
  DevicePhaseArtifact,
  DevicePhaseReadInput,
} from "../../device-phase-artifacts.ts";
import * as phaseReaders from "../../device-phase-artifacts.ts";
import type { LiveDeviceOwnership } from "../../live-device-allocation.ts";
import type {
  LiveDeviceCustodyEnvelope,
  LiveDeviceCustodyFrame,
} from "../../live-device-custody.ts";
import { openLiveDeviceRole } from "../../live-device-custody.ts";
import { cutoverReceiptFromCustody } from "../../live-infrastructure-identity.ts";
import type * as recovery from "../../post-cutover-deploy-recovery.ts";
import { childEnvironment } from "../../prepare-release.ts";
import { releaseWorkspaceRequestId } from "../../release-resource-identities.ts";
import * as gates from "../../verify-release-gates.ts";
import {
  candidate,
  continuedCanary,
  directoryArchive,
  httpFixture,
  recoveryCanary,
  temporary,
} from "./fixtures.ts";
import { fixtureIntent, fixtureTerminalReceipt } from "./recovery-receipt-fixture.ts";

const hash = (bytes: string | Uint8Array) => createHash("sha256").update(bytes).digest("hex");
const copy = <T>(value: T): T => structuredClone(value);
const encoded = (value: unknown) => Buffer.from(`${gates.canonicalJson(value)}\n`);
const bytesRecord = (path: string, bytes: Buffer) => ({
  path,
  mode: 0o600,
  size: bytes.length,
  sha256: hash(bytes),
});
const account = "a".repeat(32);
const admin = "synthetic-device-admin-1010".repeat(3);
const providerToken = "synthetic-provider-only-canary";
const origin = "https://device-test.coordinator-fixture.workers.dev";
const worker0 = "11111111-1111-4111-8111-111111111111";
const worker1 = "22222222-2222-4222-8222-222222222222";
const deployment0 = "33333333-3333-4333-8333-333333333333";
const deployment1 = "44444444-4444-4444-8444-444444444444";
const jobNames = {
  initial: "initial-installed-deployment",
  a: "live-device-a",
  b: "live-device-b",
  cleanup: "live-device-cleanup",
  operate: "operate",
  "selection-recovery": "selection-cleanup-recovery",
} as const;

function workspace(note: string, revision: string) {
  const multi = Buffer.alloc(2 * 1024 * 1024);
  for (let i = 0; i < multi.length; i++) multi[i] = (1010 + i * 31) % 256;
  const files = Object.entries({
    "notes.txt": Buffer.from(`${note}\n`),
    "binary.bin": Buffer.from([0, 255, 13, 10, 128, 1]),
    "multi.bin": multi,
  })
    .map(([path, bytes]) => ({ path, size: bytes.length, sha256: hash(bytes) }))
    .sort((a, b) => a.path.localeCompare(b.path));
  return {
    binding: {
      workspaceId: "workspace",
      bindingVersion: 1,
      config: { kind: "computer" as const },
      revision,
      manifestHash: hash(
        `fortipi:manifest:v1\n${gates.canonicalJson({ version: 1, entries: files.map((file) => ({ ...file, type: "file", mode: 420 })) })}`,
      ),
      availability: "available" as const,
    },
    files,
  };
}

function observations(
  seed: device.DeviceContinuitySeed,
  deployment: gates.DeploymentIdentity,
  client: CredentialRef,
  aRole: CredentialRef,
  bRole: CredentialRef,
  runId: number,
) {
  const phase = (
    name: "a" | "b",
    ref: CredentialRef,
    baseRevision: string,
    workspaceNote: string,
    revision: string,
  ) => ({
    workspace: workspace(workspaceNote, revision),
    admission: {
      operationId: `admission-${name}`,
      messageId: `message-${name}`,
      taskId: `task-${name}`,
      revision: `conversation-${name}`,
      eventSeq: name === "a" ? 1 : 2,
    },
    requestId:
      name === "a"
        ? ("00000000-0000-4000-8000-000000000001" as const)
        : ("00000000-0000-4000-8000-000000000002" as const),
    promptSha256: hash(`prompt-${name}`),
    jobId: `job-${name}`,
    executionId: `execution-${name}`,
    commitId: `commit-${name}`,
    commitDigest: hash(`commit-${name}`),
    receiptSha256: hash(`receipt-${name}`),
    eventThrough: name === "a" ? 1 : 2,
    eventPrefixSha256: hash(`prefix-${name}`),
    oldLease: {
      ownerKind: "job" as const,
      leaseId: `lease-${name}`,
      operationId: `operation-${name}`,
      credential: ref,
      registrationId: `registration-${name}`,
      leaseVersion: 1,
      workspaceId: "workspace",
      executorId: seed[name].executorId,
      executorGeneration: 1,
      fence: name === "a" ? "2" : "3",
      baseRevision,
      expiresAt: Date.now() + 3600000,
      jobId: `job-${name}`,
    },
  });
  const a: device.DeviceContinuityA = {
    schemaVersion: 1,
    phase: "a",
    sourceCommit: deployment.sourceCommit,
    candidateSha256: deployment.candidateSha256,
    deploymentId: deployment.deploymentId,
    workerVersionId: deployment.workerVersionId,
    logicalApplicationId: "logical-application",
    host: { runId, runAttempt: 1, jobId: 12, runnerId: 112, bootSha256: hash("boot-a") },
    agentId: seed.agentId,
    conversationId: seed.conversationId,
    executor: seed.a,
    clientCredential: client,
    initialWorkspace: seed.workspace,
    ...phase("a", aRole, "r0", "R1-on-A", "r1"),
    localRootSha256: hash("root-a"),
    retirementId: "retire-a",
    revocationId: "revoke-a",
  };
  const replacement = phase("b", bRole, "r1", "R2-on-B", "r2");
  const b: device.DeviceContinuityBObservation = {
    phase: "b",
    sourceCommit: a.sourceCommit,
    candidateSha256: a.candidateSha256,
    deploymentId: a.deploymentId,
    workerVersionId: a.workerVersionId,
    hosts: [a.host, { ...a.host, jobId: 13, runnerId: 113, bootSha256: hash("boot-b") }],
    originalAdmission: a.admission,
    originalJobId: a.jobId,
    originalExecutionId: a.executionId,
    originalReceiptSha256: a.receiptSha256,
    originalEventPrefixSha256: a.eventPrefixSha256,
    originalWorkspace: a.workspace,
    replacement,
    staleLease: {
      status: 409,
      code: "workspace.conflict",
      leaseId: a.oldLease.leaseId,
      fence: a.oldLease.fence,
      jobId: a.jobId,
      operationId: a.oldLease.operationId,
      expiresAt: a.oldLease.expiresAt,
      originalBaseRevision: "r0",
      currentRevision: "r2",
      positiveControl: {
        leaseId: "positive-lease",
        uploadId: "positive-upload",
        aborted: true,
        released: true,
        abortConfirmation: "acknowledged",
      },
      limitation: "composite",
    },
    retirementId: "retire-b",
    revocationId: "revoke-b",
    originalStarts: 1,
    replacementStarts: 1,
    aRootAbsentBeforeB: true,
    bMaterializedOriginalHashes: true,
    physicalHostLoss: "not-observed",
  };
  return { a, b };
}

function deviceCutoverReceipt(c: ReturnType<typeof candidate>, candidateHash: string) {
  const activeBefore = "1".repeat(32);
  const retired = "2".repeat(32);
  const activeAfter = "3".repeat(32);
  const row = (id: string, className: string) => ({
    id,
    script: "device-test",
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
  return cutoverReceiptFromCustody(
    {
      sourceCommit: c.sourceCommit,
      candidateSha256: candidateHash,
      scope: c.scope,
      runId: 101,
      runAttempt: 1,
      confirmation: `deploy ${c.tag} ${c.sourceCommit} ${c.scope} final-v0.1-control-cutover`,
      backend: "free",
      workerName: "device-test",
    },
    {
      workerVersionId: "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
      deploymentId: "dddddddd-dddd-4ddd-8ddd-dddddddddddd",
      migrationTag: "v3-v0.1-control",
      activeControlPlaneId: activeBefore,
      retiredControlPlaneId: retired,
      inventory: beforeInventory,
      inventorySha256: hash(gates.canonicalJson(beforeInventory)),
    },
    {
      workerVersionId: "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee",
      deploymentId: "ffffffff-ffff-4fff-8fff-ffffffffffff",
      migrationTag: "v5-v0.1-release-control",
      activeControlPlaneId: activeAfter,
      retiredControlPlaneId: retired,
      retiredPreviewId: activeBefore,
      inventory: afterInventory,
      inventorySha256: hash(gates.canonicalJson(afterInventory)),
    },
    "2026-12-21T00:00:00.000Z",
  );
}
async function controlled(which: string) {
  const root = await temporary("fortipi-device-coordinator-");
  const originalEnvironment = process.env;
  const originalFetch = globalThis.fetch;
  const c = candidate(),
    candidateHash = hash(encoded(c));
  const operator = gates.object(
    await gates.readJson(
      resolve(
        import.meta.dirname,
        "../../../packages/fortipi-cli/templates/operator-config.example.json",
      ),
    ),
  );
  Object.assign(gates.object(operator.deployment), { name: "device-test", origin });
  const target = {
    schemaVersion: 1 as const,
    accountBindingSha256: hash(account),
    backend: "free" as const,
    operator,
  };
  const v0: gates.DeploymentIdentity = {
    schemaVersion: 1,
    sourceCommit: c.sourceCommit,
    candidateSha256: candidateHash,
    accountBindingSha256: hash(account),
    origin,
    workerName: "device-test",
    slot: "production",
    deploymentId: deployment0,
    workerVersionId: worker0,
    versions: [{ versionId: worker0, percentage: 100 }],
    configSha256: hash("config"),
    runtimeConfigSha256: hash("runtime"),
    assetManifestSha256: c.assetManifestSha256,
    publicConfigurationVersion: 1,
    capabilities: { plan: "free", loaders: false, containers: false },
    backend: "free",
    imageDigest: null,
    checkedAt: new Date(Date.now() - 1000).toISOString(),
  };
  const v1 = {
    ...v0,
    deploymentId: deployment1,
    workerVersionId: worker1,
    versions: [{ versionId: worker1, percentage: 100 }],
    checkedAt: new Date().toISOString(),
  };
  const cli = {
    workerName: "device-test",
    origin,
    targets: [origin],
    workerVersionId: worker0,
    sourceCommit: c.sourceCommit,
    assetManifestSha256: c.assetManifestSha256,
    packageVersion: c.version,
    configSha256: v0.runtimeConfigSha256,
  };
  const events: string[] = [];
  const artifacts = new Map<number, DevicePhaseArtifact>();
  const references = new Map<string, gates.ArtifactReference>();
  const records = new Map<number, { bytes: Buffer; reference: gates.ArtifactReference }>();
  const issued = new Map<string, IssuedRole>();
  const mintRequests: CredentialMint[] = [];
  const revokeRequests: { requestId: string; credential: CredentialRef }[] = [];
  let runId = 101,
    job: CurrentDeviceJobContext["job"] = "initial",
    operation: "deploy" | "verify" | "recover" = "deploy",
    current = v0;
  let out = resolve(root, "perform"),
    journalPath = resolve(out, "ownership/ownership.json"),
    protectedReads = 0,
    auth = true,
    artifactAuth = true,
    authSerial = 0,
    keySerial = 0,
    rejectReplacement = false,
    replacementRejected = false;
  let mintFault = "",
    pendingCleanup = false,
    failedB = false,
    initialConclusion = "success",
    cipherSwap = false;
  let seed: device.DeviceContinuitySeed,
    publicObservations: ReturnType<typeof observations>,
    historical: observer.DeviceEvidenceData | undefined;
  let sideEffects = 0,
    readonlyCalls = 0,
    workspaceDescribeCalls = 0,
    nextArtifact = 1000;
  let originalGate: { reference: gates.ArtifactReference; at: number } | undefined;
  let terminal: recovery.PostCutoverRecoveryReceipt | undefined;
  let terminalReference: gates.ArtifactReference | undefined;
  let historyFault = "";
  let selectionHistory: Record<string, unknown> | undefined;
  let originalSelectionCleanup: gates.ArtifactReference | undefined;
  const zips = new Map<number, Awaited<ReturnType<typeof directoryArchive>>>();
  const server = await httpFixture((req, res) => {
    assert.equal(req.method, "GET");
    assert.equal(req.headers.authorization, undefined);
    const id = Number(req.url?.split("/").at(-2));
    const archive = zips.get(id);
    assert.ok(archive && req.url?.endsWith("/zip"));
    res.end(
      historyFault === "terminal ZIP" && id === terminalReference?.artifactId
        ? Buffer.from("not the terminal archive")
        : archive.bytes,
    );
  });
  const zipRequest = gates.githubRequest(undefined, server.transport);
  const zipReference = async (prefix: string, dir: string) => {
    const archive = await directoryArchive(dir);
    const ref = reference(prefix, archive.bytes);
    zips.set(ref.artifactId, archive);
    return ref;
  };
  const context = (): CurrentDeviceJobContext => ({
    job,
    operation,
    runId,
    runAttempt: 1,
    repository: gates.REPOSITORY,
    repositoryId: gates.REPOSITORY_ID,
    sourceCommit: c.sourceCommit,
    ref: "refs/heads/main",
    event: "workflow_dispatch",
    workflowRef: `${gates.REPOSITORY}/.github/workflows/deploy.yml@refs/heads/main`,
    runnerName: `runner-${job}`,
    runnerEnvironment: "github-hosted",
    runnerOs: "Linux",
  });
  const producer = () => ({
    workflowPath: ".github/workflows/deploy.yml",
    workflowSha256: hash("controlled workflow"),
    workflowId: 1,
    runId,
    runAttempt: 1,
  });
  const reference = (prefix: string, bytes: Buffer) => ({
    runId,
    runAttempt: 1,
    artifactId: ++nextArtifact,
    artifactName: `${prefix}-${c.sourceCommit}-${c.scope}-${runId}-1`,
    artifactDigest: `sha256:${hash(bytes)}`,
    candidateSha256: candidateHash,
  });
  const protectedKeys = new Set([
    "FORTIPI_ADMIN_TOKEN",
    "CLOUDFLARE_ACCOUNT_ID",
    "CLOUDFLARE_API_TOKEN",
  ]);
  const syntheticEnvironment = {
    PATH: originalEnvironment.PATH,
    LANG: "C.UTF-8",
    GITHUB_TOKEN: "synthetic-gh-read-only",
    FORTIPI_ADMIN_TOKEN: admin,
    CLOUDFLARE_ACCOUNT_ID: account,
    CLOUDFLARE_API_TOKEN: providerToken,
  };
  process.env = new Proxy(syntheticEnvironment, {
    get(env, key: string) {
      if (protectedKeys.has(key)) {
        protectedReads++;
        assert.ok(authSerial > keySerial, "Source authority must be refreshed before key lookup");
        events.push(`key:${key}`);
      }
      return Reflect.get(env, key);
    },
  });
  const stable = ({ checkedAt: _time, ...value }: gates.DeploymentIdentity) => value;
  const installed = {
    candidate: c,
    hash: candidateHash,
    prepared: resolve(root, "prepared"),
    async verifyUnchanged() {
      events.push("installed-rechecked");
    },
    resolveExport(name: string) {
      assert.equal(name, `@${c.scope}/fortipi-client/node`);
      return resolve(import.meta.dirname, "../../../packages/fortipi-client/dist/node.js");
    },
  } as unknown as Installed;
  const jobStarts = new Map<string, string>();
  const authority = async (input: {
    loaded: { candidate: gates.CandidateManifest; hash: string };
    context: CurrentDeviceJobContext;
  }) => {
    events.push(`authorize:${job}`);
    assert.ok(auth, "Controlled source/attempt refusal");
    assert.equal(input.loaded.hash, candidateHash);
    assert.deepEqual(input.context, context());
    authSerial++;
    const key = `${runId}/${job}`;
    const startedAt = jobStarts.get(key) ?? new Date().toISOString();
    jobStarts.set(key, startedAt);
    return {
      producer: producer(),
      checkedAt: new Date().toISOString(),
      job: {
        id:
          (runId === 101 ? 0 : 200) +
          (job === "initial"
            ? 11
            : job === "a"
              ? 12
              : job === "b"
                ? 13
                : job === "cleanup"
                  ? 14
                  : 15),
        name: jobNames[job],
        runnerId: 111,
        runnerName: `runner-${job}`,
        labels: ["ubuntu-24.04"],
        startedAt,
        completedAt: null,
      },
    };
  };
  const find = (ref: gates.ArtifactReference) => {
    const phase = artifacts.get(ref.artifactId);
    assert.ok(phase, "No fixture phase exists");
    assert.deepEqual(ref, phase.reference);
    return phase;
  };
  const readPhase = async (input: DevicePhaseReadInput) => {
    assert.ok(artifactAuth, "Controlled producer/ZIP refusal");
    const phase = find(input.reference);
    assert.equal(input.loaded.hash, candidateHash);
    assert.equal(input.phase, phase.metadata.phase);
    assert.equal(input.mode, phase.metadata.mode);
    assert.deepEqual(stable(input.deployment), stable(phase.metadata.deployment));
    if (input.context.mode === "current") assert.equal(input.reference.runId, runId);
    else assert.equal(input.reference.runId, 101);
    const actualLinks = Object.fromEntries(
      ["initial", "a", "b"]
        .filter((key) => Object.hasOwn(phase.metadata, `${key}Reference`))
        .map((key) => [key, Reflect.get(phase.metadata, `${key}Reference`)]),
    );
    assert.deepEqual(input.expectedLinks, actualLinks);
    const name = input.phase === "initial" ? "device-initial.json" : "device-phase.json";
    const bounds = Object.fromEntries(
      [name, ...Object.keys(phase.payloads)].map((path) => [path, 1_048_576]),
    );
    const archive = await zipRequest.verifyArtifactMembers(input.reference, bounds);
    assert.deepEqual(archive.members[name], Buffer.from(phase.metadataBase64, "base64"));
    for (const [path, entry] of Object.entries(phase.payloads))
      assert.deepEqual(archive.members[path], Buffer.from(entry.base64, "base64"));
    events.push(`phase-auth:${input.context.mode}:${input.phase}`);
    return copy(phase);
  };
  const request = Object.assign(
    async (path: string) => {
      const original = originalGate;
      if (original && operation === "verify") {
        const base = `/repos/${gates.REPOSITORY}`;
        if (path === `${base}/actions/workflows/1`)
          return { id: 1, path: ".github/workflows/deploy.yml", state: "active" };
        if (path === `${base}/actions/runs/101` || path === `${base}/actions/runs/101/attempts/1`)
          return {
            id: 101,
            run_attempt: 1,
            workflow_id: 1,
            head_sha: c.sourceCommit,
            head_branch: "main",
            event: "workflow_dispatch",
            path: ".github/workflows/deploy.yml",
            repository: { id: gates.REPOSITORY_ID },
            head_repository: { id: gates.REPOSITORY_ID },
            status: "completed",
            conclusion: "success",
            run_started_at: new Date(original.at - 100000).toISOString(),
            updated_at: new Date(original.at).toISOString(),
          };
        if (path.includes("/contents/.github/workflows/deploy.yml?ref="))
          return {
            encoding: "base64",
            content: Buffer.from("controlled workflow").toString("base64"),
          };
        if (path.includes("/actions/runs/101/attempts/1/jobs?"))
          return {
            total_count: 5,
            jobs: Object.values(jobNames).map((name, i) => ({
              id: i + 1,
              name,
              status: "completed",
              conclusion: "success",
              started_at: new Date(original.at - 100000).toISOString(),
              completed_at: new Date(original.at).toISOString(),
            })),
          };
        if (path === `${base}/actions/artifacts/${original.reference.artifactId}`)
          return {
            name: original.reference.artifactName,
            digest: original.reference.artifactDigest,
            expired: false,
            workflow_run: {
              id: 101,
              repository_id: gates.REPOSITORY_ID,
              head_repository_id: gates.REPOSITORY_ID,
              head_sha: c.sourceCommit,
              head_branch: "main",
            },
            created_at: new Date(original.at - 1000).toISOString(),
            expires_at: new Date(original.at + 3600000).toISOString(),
          };
      }
      assert.ok(path.includes(`/actions/runs/${runId}/`));
      if (path.includes("/artifacts?")) {
        const values = [...references.values()].filter((ref) => ref.runId === runId);
        return {
          total_count: values.length,
          artifacts: values.map((ref) => ({
            id: ref.artifactId,
            name: ref.artifactName,
            digest: ref.artifactDigest,
            expired: false,
          })),
        };
      }
      assert.ok(path.includes("/jobs?"));
      return {
        total_count: 1,
        jobs: [
          {
            id: 12,
            name: jobNames[job],
            run_id: runId,
            head_sha: c.sourceCommit,
            status: "in_progress",
            conclusion: null,
            runner_name: "synthetic-runner",
            runner_id: 12,
            labels: ["ubuntu-24.04"],
          },
        ],
      };
    },
    {
      async verifyArtifact(ref: gates.ArtifactReference, member?: string) {
        if (member === "gate.json") {
          assert.ok(artifactAuth && originalGate);
          assert.deepEqual(ref, originalGate.reference);
          events.push("original-live-producer");
          return zipRequest.verifyArtifact(ref, member);
        }
        if (ref.artifactId === terminalReference?.artifactId)
          return zipRequest.verifyArtifact(ref, member);
        assert.equal(member, "deployment.json");
        return zipRequest.verifyArtifact(ref, member);
      },
      async verifyArtifactMembers(
        ref: gates.ArtifactReference,
        bounds: Readonly<Record<string, number>>,
      ) {
        if (zips.has(ref.artifactId)) return zipRequest.verifyArtifactMembers(ref, bounds);
        assert.deepEqual(bounds, { "custody.json": 65536 });
        const row = records.get(ref.artifactId);
        assert.ok(row);
        assert.deepEqual(row.reference, ref);
        return { names: ["custody.json"], members: { "custody.json": Buffer.from(row.bytes) } };
      },
    },
  );

  // Installation/authority/provider seams are deliberate substitutions. They
  // cannot establish real candidate, API/ZIP, prepared package or CF identity.
  mock.module(new URL("../../live-device-installation.ts", import.meta.url), {
    exports: {
      async loadLiveDeviceInstallation() {
        events.push("installed-loaded");
        const loaded = { candidate: c, hash: candidateHash };
        const current = context();
        return {
          installed,
          target,
          candidatePath: resolve(root, "candidate.json"),
          loaded,
          context: current,
          job: await authority({ loaded, context: current }),
        };
      },
      async loadLiveDeviceInstallationForAuthorization() {
        return { loaded: { candidate: c, hash: candidateHash } };
      },
      async installLiveDeviceCandidate() {
        throw Error("Installation is outside this test");
      },
    },
  });
  // Selection owns its separate controls. This pre-existing device coordinator
  // fixture substitutes that already-qualified sidecar seam, never LIVE proof.
  const cutover = deviceCutoverReceipt(c, candidateHash);
  mock.module(new URL("../../live-selection-evidence.ts", import.meta.url), {
    exports: {
      assertSelectionEvidence(value: unknown) {
        const history = gates.object(value);
        assert.equal(history.controlledSelectionHistory, 1010);
        if (terminal && operation !== "deploy") assert.deepEqual(history.recovery, terminal);
        else assert.deepEqual(history.cutover, cutover);
        const resources = gates.object(history.resources);
        assert.equal(resources.agentRequestId, "ec36514c-d539-41a2-aeeb-3e2c12ea9c6d");
        assert.equal(resources.agentId, "agent");
        assert.equal(resources.workspaceId, "selection-workspace");
      },
    },
  });
  mock.module(new URL("../../../packages/fortipi-cli/dist/assets.js", import.meta.url), {
    exports: {
      async verifyPrepared(path: string) {
        assert.equal(path, installed.prepared);
        events.push("prepared-rechecked");
        return {
          sourceCommit: c.sourceCommit,
          assetManifestSha256: c.assetManifestSha256,
          operator,
        };
      },
    },
  });
  mock.module(new URL("../../verify-release-gates.ts", import.meta.url), {
    cache: true,
    exports: {
      ...gates,
      githubRequest: () => request,
    },
  });
  mock.module(new URL("../../device-phase-artifacts.ts", import.meta.url), {
    exports: {
      ...phaseReaders,
      currentDeviceJobContext: context,
      authorizeCurrentDeviceJob: authority,
      async authenticateHistoricalOperateArtifact(input: {
        reference: gates.ArtifactReference;
        producer: gates.Producer;
      }) {
        assert.ok(originalGate);
        assert.deepEqual(input.reference, originalGate.reference);
        assert.equal(input.producer.runId, 101);
        return {
          producer: input.producer,
          job: {
            id: 15,
            startedAt: new Date(originalGate.at - 1).toISOString(),
            completedAt: new Date(originalGate.at).toISOString(),
          },
        };
      },
      async readSelectionCleanupArtifact(input: {
        reference: gates.ArtifactReference;
        context: { historical: gates.Producer };
      }) {
        assert.deepEqual(input.reference, originalSelectionCleanup);
        assert.equal(input.context.historical.runId, 101);
        return { body: { state: "complete" } };
      },
      readDevicePhaseArtifact: readPhase,
      deviceTargetIdentitySha256: (value: gates.DeploymentIdentity) =>
        hash(gates.canonicalJson(stable(value))),
      async readDeviceCustodyArtifact(input: DevicePhaseReadInput) {
        assert.ok(artifactAuth);
        assert.equal(input.context.mode, "current");
        assert.equal(input.reference.runId, runId);
        assert.equal(input.mode, operation === "deploy" ? "perform" : "verify-existing");
        const custody = find(input.reference).metadata.custody;
        assert.ok(custody);
        const row = records.get(custody.reference.artifactId);
        assert.ok(row);
        assert.equal(row.reference.runId, runId);
        const document = JSON.parse(row.bytes.toString("utf8"));
        if (cipherSwap) document.roles.a = document.roles.b;
        events.push(`custody-auth:${runId}`);
        return {
          reference: row.reference,
          record: custody.record,
          base64: encoded(document).toString("base64"),
        };
      },
      async readDeviceOwnershipArtifact(input: {
        reference: gates.ArtifactReference;
        context: CurrentDeviceJobContext;
      }) {
        assert.ok(artifactAuth);
        assert.equal(input.context.job, "cleanup");
        assert.equal(input.reference.runId, runId);
        const row = records.get(input.reference.artifactId);
        assert.ok(row);
        events.push("ownership-auth");
        return {
          reference: row.reference,
          journal: JSON.parse(row.bytes.toString("utf8")),
          conclusion: initialConclusion,
        };
      },
    },
  });
  mock.module(new URL("../../credential-authority.ts", import.meta.url), {
    exports: {
      assertProviderAuthorityOnly() {
        return { account, token: providerToken };
      },
      assertApplicationAuthorityOnly() {
        return { admin };
      },
      assertTokenFreeAuthority() {},
    },
  });
  mock.module(new URL("../../deploy-smoke.ts", import.meta.url), {
    exports: {
      assertApplicationDeploymentCheckpoint() {},
      async authenticateApplicationDeployment(deployment: gates.DeploymentIdentity) {
        return {
          schemaVersion: 1,
          candidateSha256: deployment.candidateSha256,
          sourceCommit: deployment.sourceCommit,
          workerName: deployment.workerName,
          workerVersionId: deployment.workerVersionId,
          deploymentId: deployment.deploymentId,
          deploymentSha256: hash(gates.canonicalJson(deployment)),
          runtimeConfigSha256: deployment.runtimeConfigSha256,
          publicConfigurationVersion: deployment.publicConfigurationVersion,
          checkedAt: new Date().toISOString(),
        };
      },
      cloudflareRequest(actualAccount: string, actualHash: string, token: string) {
        assert.ok(
          actualAccount === account && actualHash === hash(account) && token === providerToken,
        );
        events.push("provider-read-port");
        return async (path: string) => {
          assert.equal(operation, "verify");
          assert.equal(path, "/workers/scripts/device-test/deployments");
          return {
            deployments: [
              {
                id: historyFault === "rollout" ? deployment0 : deployment1,
                strategy: "percentage",
                versions: [{ version_id: worker1, percentage: 100 }],
              },
            ],
          };
        };
      },
      async observeDeployment(
        _c: unknown,
        loadedHash: string,
        _target: unknown,
        _prepared: string,
        receipt: unknown,
      ) {
        assert.equal(loadedHash, candidateHash);
        assert.deepEqual(
          receipt,
          operation === "deploy" ? cli : { ...cli, workerVersionId: worker1 },
        );
        events.push(`provider-observed:${current.workerVersionId}`);
        keySerial = authSerial;
        return { ...current, checkedAt: new Date().toISOString() };
      },
    },
  });
  const recoveryModule = await import("../../post-cutover-deploy-recovery.ts");
  mock.module(new URL("../../post-cutover-deploy-recovery.ts", import.meta.url), {
    exports: {
      ...recoveryModule,
      // The fixed pre-release incident is outside this fixture. Authenticate the
      // actual terminal ZIP and use the production F checkpoint reader.
      async authenticatePostCutoverRecoveryArtifacts({
        receipt,
      }: {
        receipt: recovery.PostCutoverRecoveryReceipt;
      }) {
        assert.ok(terminalReference);
        const bytes = await request.verifyArtifact(
          terminalReference,
          "post-cutover-recovery/post-cutover-recovery-receipt.json",
        );
        assert.deepEqual(bytes, encoded(receipt));
        return recoveryModule.readAuthenticatedPhaseFCheckpoint(receipt, request);
      },
    },
  });
  mock.module(new URL("../../../tests/clients/live.ts", import.meta.url), {
    exports: {
      async liveContext(
        _installed: Installed,
        _deployment: gates.DeploymentIdentity,
        roles: RoleContext,
      ) {
        sideEffects++;
        events.push("seed-helper");
        const aux = () =>
          roles.issue({
            requestId: "seed-helper-opaque-request",
            role: "client",
            grants: [
              {
                grantId: "seed-helper-grant",
                version: 1,
                resources: {
                  agentIds: [],
                  conversationIds: [],
                  workspaceIds: [],
                  executorIds: [],
                  backendIds: [],
                  tools: [],
                  actions: [],
                },
              },
            ],
          });
        await aux();
        return {
          agent: { agentId: "agent" },
          conversations: [{ conversationId: "conversation" }],
          async workspace() {
            const writer = await aux(),
              reader = await aux();
            await roles.revoke(writer.credential.credentialId);
            await roles.revoke(reader.credential.credentialId);
            const published = workspace("old-v1", "r0");
            const receipt = {
              commitId: "seed-commit",
              operationId: "seed-operation",
              workspaceId: "workspace",
              commitDigest: hash("seed-commit-digest"),
              baseRevision: "empty",
              revision: published.binding.revision,
              manifestHash: published.binding.manifestHash,
              sourceFactId: "seed-source-fact",
              committedAt: Date.now(),
              providerKind: "computer" as const,
              storeRef: { stageId: "seed-stage" },
            };
            return {
              observation: {
                workspaceId: "workspace",
                publishedRevision: "r0",
                files: published.files,
                releaseRevision: {
                  version: 2,
                  label: "seed",
                  workspaceId: "workspace",
                  revision: published.binding.revision,
                  manifestHash: published.binding.manifestHash,
                  bindingVersion: published.binding.bindingVersion,
                  fence: "2",
                  receipt,
                },
              },
            };
          },
        };
      },
    },
  });
  mock.module(new URL("../../../tests/clients/live-device.ts", import.meta.url), {
    cache: true,
    exports: {
      ...device,
      async runDeviceContinuityA(input: device.DevicePhaseInput) {
        assert.equal(operation, "deploy");
        assert.deepEqual(input.seed, seed);
        assert.deepEqual(stable(input.deployment), stable(current));
        assert.ok(Object.isFrozen(input.context));
        assert.deepEqual(Object.keys(input.context).sort(), [
          "candidateSha256",
          "readJobs",
          "runAttempt",
          "runId",
        ]);
        const jobs = await input.context.readJobs(1);
        assert.equal(jobs.jobs[0]?.run_id, runId);
        assert.deepEqual(input.clientRole, issued.get("client"));
        assert.deepEqual(input.executorRole, issued.get("a"));
        sideEffects++;
        events.push("perform-a");
        const replacementRole = issued.get("b");
        assert.ok(replacementRole);
        publicObservations = observations(
          seed,
          current,
          input.clientRole.credential,
          input.executorRole.credential,
          replacementRole.credential,
          runId,
        );
        return publicObservations.a;
      },
      async runDeviceContinuityB(
        input: device.DevicePhaseInput,
        previous: device.DeviceContinuityA,
      ) {
        assert.equal(operation, "deploy");
        assert.deepEqual(previous, publicObservations.a);
        assert.deepEqual(input.clientRole, issued.get("client"));
        assert.deepEqual(input.executorRole, issued.get("b"));
        sideEffects++;
        events.push("perform-b");
        if (failedB) throw Error("Controlled B loss");
        return {
          observation: publicObservations.b,
          oracle: "Controlled public continuation",
          sensitivity: [],
        };
      },
    },
  });
  mock.module(new URL("../../../tests/clients/device-observer.ts", import.meta.url), {
    cache: true,
    exports: {
      ...observer,
      async observeDeviceContinuation(input: {
        devices: observer.DeviceEvidenceData;
        deployment: gates.DeploymentIdentity;
        credential: CredentialRef;
        client: { credentials: () => Promise<string> };
      }) {
        assert.equal(operation, "verify");
        assert.deepEqual(input.devices, historical);
        assert.deepEqual(stable(input.deployment), stable(v1));
        assert.deepEqual(input.credential, issued.get("client")?.credential);
        assert.notEqual(input.credential.credentialId, historical?.a.clientCredential.credentialId);
        assert.ok((await input.client.credentials()) === issued.get("client")?.token);
        readonlyCalls++;
        events.push("readonly-continuation");
        return {
          observation: {
            freshReplacement: false,
            freshInterruption: false,
            currentProviderDeploymentId: v1.deploymentId,
            currentWorkerVersionId: v1.workerVersionId,
            references: historical?.references,
          },
          oracle: "Controlled read-only continuation",
          sensitivity: [],
        };
      },
    },
  });
  mock.module(new URL("../../../packages/fortipi-client/dist/node.js", import.meta.url), {
    exports: {
      FortiPiClient: class {
        readonly credentials;
        constructor(options: { endpoint: string; credentials: () => Promise<string> }) {
          assert.equal(options.endpoint, origin);
          this.credentials = options.credentials;
        }
      },
    },
  });
  const allocation = await import("../../live-device-allocation.ts");
  mock.module(new URL("../../live-device-allocation.ts", import.meta.url), {
    cache: true,
    exports: {
      ...allocation,
      async allocateLiveDeviceRoles(
        input: Parameters<typeof allocation.allocateLiveDeviceRoles>[0],
      ) {
        const actual = await allocation.allocateLiveDeviceRoles({
          ...input,
          async writeJournal(value) {
            await input.writeJournal(value);
            if (rejectReplacement) {
              rejectReplacement = false;
              const before = await readFile(journalPath);
              try {
                await input.writeJournal({ ...value, allocationId: "foreign-allocation" });
              } catch {
                replacementRejected = true;
              }
              assert.equal(replacementRejected, true, "Changed allocation must be rejected");
              assert.deepEqual(
                await readFile(journalPath),
                before,
                "Rejected allocation must preserve journal bytes",
              );
              throw Error("Controlled stop after exclusive journal check");
            }
          },
        });
        seed = actual.seed;
        return actual;
      },
    },
  });

  globalThis.fetch = async (url, init) => {
    assert.ok(new Headers(init?.headers).get("authorization") === `Bearer ${admin}`);
    const path = new URL(String(url)).pathname;
    const journal = gates.object(await gates.readJson(journalPath)).body as LiveDeviceOwnership;
    const bytes = await readFile(journalPath);
    assert.deepEqual(
      bytes,
      encoded(JSON.parse(bytes.toString("utf8"))),
      "Complete canonical durable journal before each public request",
    );
    assert.equal((await lstat(journalPath)).mode & 0o777, 0o600);
    assert.deepEqual(
      await readdir(resolve(journalPath, "..")),
      ["ownership.json"],
      "Atomic updates leave no sibling temporary files",
    );
    const body = init?.body ? JSON.parse(String(init.body)) : undefined;
    if (path === "/v1/admin/credentials") {
      const row = journal.roles.find((row) => row.mintRequestId === body.requestId);
      assert.ok(row);
      assert.equal(row.issuance, "unknown");
      assert.equal(row.mintSha256, hash(gates.canonicalJson(body)));
      mintRequests.push(copy(body));
      events.push(`mint:${journal.kind}:${row.name}`);
      if (mintFault === row.name) throw Error("Controlled lost mint response");
      const role: IssuedRole = {
        state: "issued",
        credential: { credentialId: `${runId}-${row.name}`, generation: 1, grantVersion: 1 },
        token: `synthetic-device-${runId}-${row.name}-canary-${"x".repeat(32)}`,
        expiresAt: body.expiresAt,
        role: body.role,
      };
      issued.set(row.name, role);
      return Response.json(role);
    }
    if (path.endsWith("/revoke")) {
      const id = path.split("/").at(-2);
      const row = journal.roles.find((row) => row.credential?.credentialId === id);
      assert.ok(row?.credential);
      assert.deepEqual(body, {
        requestId: row.revokeRequestId,
        expectedGeneration: row.credential.generation,
      });
      revokeRequests.push({ requestId: body.requestId, credential: row.credential });
      events.push("revoke");
      return Response.json({
        operationId: `revoke-operation-${id}`,
        revocationId: `revocation-${id}`,
        state: pendingCleanup ? "pending" : "complete",
        pendingRecipients: pendingCleanup ? [{ kind: "workspace", id: "workspace" }] : [],
      });
    }
    if (path === "/v1/agents") {
      assert.equal(body.requestId, "ec36514c-d539-41a2-aeeb-3e2c12ea9c6d");
      assert.equal(body.name, "selection-acceptance");
      return Response.json({
        agentId: "agent",
        name: body.name,
        model: body.model,
        configVersion: 1,
        status: "idle",
      });
    }
    if (path === "/v1/agents/agent")
      return Response.json({
        agentId: "agent",
        name: "selection-acceptance",
        model: { providerId: "cloudflare", modelId: "reviewed-model" },
        configVersion: 1,
        status: "idle",
      });
    const emptyManifestHash = hash(
      `fortipi:manifest:v1\n${gates.canonicalJson({ version: 1, entries: [] })}`,
    );
    if (path === "/v1/workspaces" && init?.method === "POST")
      return Response.json({
        ...workspace("old-v1", "empty").binding,
        manifestHash: emptyManifestHash,
        workspaceId: "workspace",
      });
    if (path === "/v1/workspaces/workspace/manifest")
      return Response.json({
        workspaceId: "workspace",
        revision: "empty",
        manifestHash: emptyManifestHash,
        manifest: { version: 1, entries: [] },
      });
    assert.equal(path, "/v1/workspaces/workspace", "No unexpected coordinator network operation");
    const published = workspaceDescribeCalls++ > 0;
    return Response.json(
      published
        ? workspace("old-v1", "r0").binding
        : {
            ...workspace("old-v1", "empty").binding,
            manifestHash: emptyManifestHash,
          },
    );
  };
  const coordinator = await import("../../live-device-evidence.ts");
  const installationPath = resolve(root, "installed-substitution.json"),
    deploymentPath = resolve(root, "deployment.json"),
    proofsPath = resolve(root, "proofs.json"),
    selectionPath = resolve(root, "selection.json");
  const prepareDeployment = async () => {
    await gates.saveJson(
      selectionPath,
      {
        history: (operation === "verify" && selectionHistory) || {
          controlledSelectionHistory: 1010,
          cutover,
          resources: {
            agentRequestId: "ec36514c-d539-41a2-aeeb-3e2c12ea9c6d",
            agentName: "selection-acceptance",
            model: { providerId: "cloudflare", modelId: "reviewed-model" },
            agentId: "agent",
            workspaceRequestId: releaseWorkspaceRequestId(current.candidateSha256, "workspace"),
            workspaceId: "selection-workspace",
          },
        },
        observation: { controlledOnly: true },
      },
      false,
    );
    if (operation === "verify" && terminal)
      await gates.saveJson(resolve(root, "post-cutover-recovery-receipt.json"), terminal, false);
    else await gates.saveJson(resolve(root, "cutover-receipt.json"), cutover, false);
    await gates.saveJson(deploymentPath, current, false);
    await gates.saveJson(
      `${deploymentPath}.cli.json`,
      operation === "deploy" ? cli : { ...cli, workerVersionId: worker1 },
      false,
    );
  };
  const setJob = (next: typeof job) => {
    job = next;
    keySerial = authSerial;
  };
  const publishOwnership = async () => {
    const bytes = await readFile(journalPath),
      ref = reference("device-ownership", bytes);
    records.set(ref.artifactId, { bytes, reference: ref });
    references.set(ref.artifactName, ref);
  };
  const publishPhase = async (phase: DevicePhase) => {
    const directory = resolve(out, phase === "initial" ? "initial" : phase);
    const metadataName = phase === "initial" ? "device-initial.json" : "device-phase.json";
    const metadataBytes = await readFile(resolve(directory, metadataName));
    const metadata = JSON.parse(metadataBytes.toString("utf8"));
    const ref = await zipReference(
      phase === "initial" ? "deployment-initial" : `device-${phase}`,
      directory,
    );
    const payloads: DevicePhaseArtifact["payloads"] = Object.fromEntries(
      await Promise.all(
        metadata.files.map(async (record: gates.FileRecord) => {
          const bytes = await readFile(resolve(directory, record.path));
          assert.equal(hash(bytes), record.sha256);
          return [
            record.path,
            { record, base64: bytes.toString("base64"), data: JSON.parse(bytes.toString("utf8")) },
          ];
        }),
      ),
    );
    const artifact = {
      reference: ref,
      metadata,
      metadataBase64: metadataBytes.toString("base64"),
      metadataSha256: hash(metadataBytes),
      payloads,
      job: {
        producer: metadata.producer,
        checkedAt: metadata.checkedAt,
        job: {
          id: metadata.jobId,
          name: jobNames[phase],
          runnerId: phase === "a" ? 112 : phase === "b" ? 113 : 111,
          runnerName: `runner-${phase}`,
          labels: ["ubuntu-24.04"],
          startedAt: metadata.checkedAt,
          completedAt: metadata.checkedAt,
        },
      },
    };
    artifacts.set(ref.artifactId, artifact);
    references.set(ref.artifactName, ref);
    return artifact;
  };
  const initialize = async () => {
    setJob("initial");
    await prepareDeployment();
    await coordinator.initializeLiveDevices({
      installationPath,
      deploymentPath,
      proofsPath,
      out,
      selectionPath,
    });
    await publishOwnership();
    const bytes = await readFile(resolve(out, "custody/custody.json")),
      ref = reference("device-custody", bytes);
    records.set(ref.artifactId, { bytes, reference: ref });
    references.set(ref.artifactName, ref);
    const finalize = () =>
      coordinator.finalizeInitialDevices({ installationPath, out, custodyId: ref.artifactId });
    if (operation === "verify" && terminal) {
      const handoffPath = resolve(out, "original-live-input.json");
      const handoff = gates.object(await gates.readJson(handoffPath));
      const restore = () => gates.saveJson(handoffPath, handoff, false);
      for (const changes of [
        { jobId: 11 },
        { reference: { ...gates.object(handoff.reference), runAttempt: 2 } },
        {
          reference: {
            ...gates.object(handoff.reference),
            candidateSha256: hash("other candidate"),
          },
        },
      ]) {
        await gates.saveJson(handoffPath, { ...handoff, ...changes }, false);
        await assert.rejects(finalize());
        await restore();
      }
      records.set(ref.artifactId, {
        reference: ref,
        bytes: encoded({ schemaVersion: 1, roles: { swapped: true } }),
      });
      await assert.rejects(finalize());
      records.set(ref.artifactId, { reference: ref, bytes });
      historyFault = "terminal ZIP";
      await assert.rejects(finalize(), /archive digest mismatch/);
      historyFault = "";
      await assert.rejects(lstat(resolve(out, "initial/device-initial.json")), { code: "ENOENT" });
    }
    await finalize();
    if (which.startsWith("recovered") && operation === "deploy") {
      // Model the distinct, already-performed recover initial job. Never run recovery effects.
      const metaPath = resolve(out, "initial/device-initial.json");
      const metadata = gates.object(await gates.readJson(metaPath));
      const related = await fixtureIntent(c, target, candidateHash, producer());
      const phaseF = {
        schemaVersion: which === "recovered-legacy" ? 1 : 2,
        phase: "f",
        state: "phase-f-provider-observed",
        recoveryId: related.intent.recoveryId,
        workerName: v0.workerName,
        workerVersionId: worker0,
        deploymentId: deployment0,
        preparedDirectory: installed.prepared,
        target,
        cli,
        recordedAt: related.intent.recordedAt,
        ordinaryWranglerSha256: v0.configSha256,
        effectiveWranglerSha256: hash("effective"),
        providerConfigSha256: hash("provider config"),
        providerVersionSha256: hash("provider version"),
      };
      terminal = fixtureTerminalReceipt(related, v0, { ...phaseF, binding: hash("binding") });
      const f = terminal.checkpoints.find(({ state }) => state === "phase-f-observed");
      assert.ok(f);
      const fDir = resolve(root, "phase-f");
      await gates.saveJson(resolve(fDir, "phase-f-checkpoint.json"), phaseF);
      f.artifact = await zipReference("post-cutover-recovery-phase-f", fDir);
      const directory = resolve(root, "terminal");
      await gates.saveJson(
        resolve(directory, "post-cutover-recovery/post-cutover-recovery-receipt.json"),
        terminal,
      );
      terminalReference = await zipReference("post-cutover-recovery-terminal", directory);
      const selectionFile = resolve(out, "initial/selection.json");
      const selection = gates.object(await gates.readJson(selectionFile));
      selectionHistory = gates.object(selection.history);
      delete selectionHistory.cutover;
      Object.assign(selectionHistory, {
        recovery: terminal,
        cleanup: { state: "complete" },
        reviewedTarget: target,
      });
      await gates.saveJson(selectionFile, selection, false);
      delete metadata.cutover;
      await gates.saveJson(
        metaPath,
        {
          ...metadata,
          recovery: terminal,
          files: (await gates.inventory(resolve(out, "initial"))).filter(
            ({ path }) => path !== "device-initial.json",
          ),
        },
        false,
      );
    }
    return publishPhase("initial");
  };
  const runPhase = async (phase: "a" | "b") => {
    setJob(phase);
    await coordinator.runLiveDevicePhase({ installationPath, phase, out });
    return publishPhase(phase);
  };
  const cleanup = async () => {
    setJob("cleanup");
    await coordinator.cleanupLiveDevices({ installationPath, out });
    return publishPhase("cleanup");
  };
  const collect = async () => {
    setJob("operate");
    return coordinator.authenticateDeviceEvidence({
      loaded: { candidate: c, hash: candidateHash },
      context: context(),
      deployment: current,
      proofsPath,
    });
  };
  async function proofBundle(
    result: Awaited<ReturnType<typeof coordinator.authenticateDeviceEvidence>>,
  ) {
    const { devices } = result;
    const directory = resolve(root, "original-live");
    const claims = resolve(directory, "claims");
    const save = (path: string, value: unknown) => gates.saveJson(resolve(directory, path), value);
    const beforePath = "application-recovery/application-before.json";
    const afterPath = "application-recovery/application-after.json";
    const before = recoveryCanary(v0);
    const beforeHash = await save(`claims/${beforePath}`, before);
    await save(`claims/${afterPath}`, continuedCanary(before, beforeHash, worker1, v1.checkedAt));
    const operationId = "f".repeat(32);
    const journal = "claims/provider-recovery";
    const intentSha256 = await save(`${journal}/intent.json`, {
      schemaVersion: 1,
      candidateSha256: candidateHash,
      sourceCommit: c.sourceCommit,
      targetSha256: hash(gates.canonicalJson(target)),
      assetManifestSha256: v0.assetManifestSha256,
      preparedConfigSha256: v0.configSha256,
      before: v0,
      operationId,
      beforeCheckpointSha256: beforeHash,
      requestedStrategy: "immediate",
      strategyReadBack: false,
    });
    await save(`${journal}/upload-attempt.json`, { intentSha256 });
    await save(`${journal}/deployment-attempt.json`, {
      intentSha256,
      versionId: worker1,
      requestedStrategy: "immediate",
    });
    const common = {
      operationId,
      before: v0,
      after: v1,
      requestedStrategy: "immediate",
      strategyReadBack: false,
      reset: "inferred-from-provider-contract",
      incarnation: "not-observed",
      eviction: "not-observed",
      physicalHostLoss: "not-observed",
    };
    const transitionSha256 = await save(`${journal}/transition.json`, {
      ...common,
      schemaVersion: 1,
      phase: "provider-confirmed",
      intentSha256,
      candidateSha256: candidateHash,
      beforeCheckpointSha256: beforeHash,
      requiresApplicationVerification: true,
    });
    const checkpoint = async (path: string) =>
      bytesRecord(path, await readFile(resolve(claims, path)));
    const proof = {
      schemaVersion: 1,
      sourceCommit: c.sourceCommit,
      candidateSha256: candidateHash,
      operationId,
      transitionSha256,
      before: await checkpoint(beforePath),
      after: await checkpoint(afterPath),
    };
    const proofSha256 = await save(`${journal}/application-recovery.json`, proof);
    const originalDeploymentSha256 = await save(`${journal}/original-deployment.json`, v0);
    const originalCliSha256 = await save(`${journal}/original-deployment.cli.json`, cli);
    await save("deployment.cli.json", cli);
    const currentReceiptSha256 = await save("deployment.provider-version.json", {
      ...cli,
      workerVersionId: worker1,
    });
    await save("deployment.json", v1);
    const childClaims: gates.GateReceipt["claims"] = [];
    await save("claims/platform-recovery.json", {
      id: "platform-recovery",
      outcome: "pass",
      identity: { deployments: [v0] },
      observation: {
        mode: "perform",
        operation: {
          ...common,
          status: "operation-confirmed",
          operationEvidenceSha256: transitionSha256,
        },
      },
    });
    childClaims.push({
      id: "platform-recovery",
      outcome: "pass",
      result: await checkpoint("platform-recovery.json"),
    });
    if (terminal) {
      originalSelectionCleanup = reference("selection-cleanup", encoded({ state: "complete" }));
      await save("claims/selection-acceptance.json", {
        observation: {
          initialReference: devices.references.initial,
          cleanupReference: originalSelectionCleanup,
        },
      });
      childClaims.push({
        id: "selection-acceptance",
        outcome: "pass",
        result: await checkpoint("selection-acceptance.json"),
      });
      await save("post-cutover-recovery-receipt.json", terminal);
    } else await save("cutover-receipt.json", cutover);
    const child: gates.GateReceipt = {
      schemaVersion: 1,
      kind: "live",
      sourceCommit: c.sourceCommit,
      candidateSha256: candidateHash,
      scope: c.scope,
      producer: producer(),
      checkedAt: new Date().toISOString(),
      deployments: [v0],
      platforms: [],
      claims: childClaims,
      files: await gates.inventory(claims),
    };
    const childGateSha256 = await save("claims/gate.json", child);
    await save("recovery-link.json", {
      schemaVersion: 1,
      sourceCommit: c.sourceCommit,
      candidateSha256: candidateHash,
      mode: "perform",
      original: v0,
      childStartupObservation: v0,
      current: v1,
      childGateSha256,
      originalDeploymentSha256,
      originalCliSha256,
      currentReceiptSha256,
      receiptProvenance: "provider-confirmed-version; not a second CLI invocation",
      operationId,
      transitionSha256,
      proofSha256,
      before: proof.before,
      after: proof.after,
      transitionBefore: v0,
      transitionAfter: v1,
    });
    await coordinator.retainDevicePhaseBytes(resolve(directory, "device-phases"), result);
    const outer: gates.GateReceipt = {
      ...child,
      deployments: [v1],
      files: await gates.inventory(directory),
      claims: childClaims.map((claim) => ({
        ...claim,
        result: { ...claim.result, path: `claims/${claim.result.path}` },
      })),
    };
    await save("gate.json", outer);
    for (const path of [...outer.files.map(({ path }) => path), "gate.json"])
      await chmod(resolve(directory, path), 0o644);
    originalGate = { reference: await zipReference("live", directory), at: Date.now() };
    await gates.saveJson(proofsPath, {
      schemaVersion: 1,
      candidateArtifact: {},
      proofs: [{ artifact: originalGate.reference, directory }],
    });
    return { directory, beforePath, afterPath };
  }
  function assertCustody(initial: DevicePhaseArtifact, destinations: readonly string[]) {
    const ownership = initial.payloads["ownership.json"]?.data as LiveDeviceOwnership;
    const ref = initial.metadata.custody?.reference;
    assert.ok(ref);
    const saved = records.get(ref.artifactId);
    assert.ok(saved);
    const envelope = JSON.parse(saved.bytes.toString("utf8")).roles as Record<
      string,
      LiveDeviceCustodyEnvelope
    >;
    assert.deepEqual(Object.keys(envelope).sort(), [...destinations].sort());
    for (const destination of destinations) {
      const row = ownership.roles.find((row) => row.name === destination);
      assert.ok(row?.credential);
      // Independent plan oracle: target/purpose/destination + actual public ref
      // and run bind the expected AAD, never the envelope's own frame.
      const expectedFrame: LiveDeviceCustodyFrame = {
        sourceCommit: c.sourceCommit,
        candidateSha256: candidateHash,
        repositoryId: gates.REPOSITORY_ID,
        runId,
        runAttempt: 1,
        targetIdentitySha256: hash(
          gates.canonicalJson({
            purpose: "fortipi-device-role-v1",
            target: hash(gates.canonicalJson(stable(current))),
            destination,
          }),
        ),
        credentialRef: row.credential,
        createdAt: ownership.createdAt,
        expiresAt: row.expiresAt,
      };
      assert.deepEqual(envelope[destination]?.frame, expectedFrame);
      assert.deepEqual(
        openLiveDeviceRole({
          key: admin,
          envelope: envelope[destination],
          expectedFrame,
          now: Date.now(),
        }),
        issued.get(destination),
      );
    }
    for (const role of issued.values()) assert.ok(!saved.bytes.includes(Buffer.from(role.token)));
    assert.ok(!saved.bytes.includes(Buffer.from(admin)));
  }
  try {
    await prepareDeployment();
    if (which === "golden" || which.startsWith("recovered")) {
      const initial = await initialize();
      assertCustody(initial, ["client", "a", "b"]);
      const journalBytes = await readFile(journalPath),
        mintsBeforeReplay = mintRequests.length,
        keysBeforeReplay = protectedReads;
      await assert.rejects(
        coordinator.initializeLiveDevices({
          installationPath,
          deploymentPath,
          proofsPath,
          out,
          selectionPath,
        }),
        /EEXIST/,
      );
      assert.deepEqual(await readFile(journalPath), journalBytes);
      assert.equal(mintRequests.length, mintsBeforeReplay);
      assert.equal(protectedReads, keysBeforeReplay);
      await runPhase("a");
      await runPhase("b");
      await cleanup();
      if (terminal) operation = "recover";
      const performed = await collect();
      observer.assertDeviceEvidenceData(performed.devices, v0);
      historical = copy(performed.devices);
      assert.equal(performed.devices.initial.deployment.workerVersionId, worker0);
      assert.equal(performed.devices.a.clientCredential.credentialId, "101-client");
      const retained = resolve(root, "retained-perform");
      await coordinator.retainDevicePhaseBytes(retained, performed);
      for (const artifact of performed.phases) {
        const directory = resolve(retained, artifact.metadata.phase);
        const names = await readdir(directory);
        assert.ok(!names.includes("custody.json"));
        for (const [name, payload] of Object.entries(artifact.payloads))
          assert.deepEqual(
            await readFile(resolve(directory, name)),
            Buffer.from(payload.base64, "base64"),
          );
      }
      const originalDataBytes = encoded(performed.devices),
        effectCount = sideEffects;
      const retainedOriginal = await proofBundle(performed);
      const originalFiles = await gates.inventory(retainedOriginal.directory);
      runId = 201;
      operation = "verify";
      current = v1;
      out = resolve(root, "verify");
      journalPath = resolve(out, "ownership/ownership.json");
      issued.clear();
      const mintCount = mintRequests.length;
      const revokedCount = revokeRequests.length;
      if (terminal) await rm(resolve(root, "cutover-receipt.json"));
      if (which === "recovered-legacy") {
        await assert.rejects(initialize(), /Versioned phase F Wrangler proof required/);
        await assert.rejects(lstat(journalPath), { code: "ENOENT" });
        assert.equal(sideEffects, effectCount);
        assert.equal(mintRequests.length, mintCount);
        assert.equal(revokeRequests.length, revokedCount);
        assert.deepEqual(await gates.inventory(retainedOriginal.directory), originalFiles);
        return;
      }
      const verifyInitial = await initialize();
      assert.deepEqual(verifyInitial.metadata.recovery, terminal);
      if (terminal) {
        assert.equal(verifyInitial.metadata.cutover, undefined);
        assert.equal(verifyInitial.metadata.recovery?.producer.runId, 101);
        assert.equal(verifyInitial.metadata.producer.runId, 201);
        assert.notEqual(verifyInitial.metadata.jobId, terminal.producerJobId);
      }
      assertCustody(verifyInitial, []);
      const fresh = mintRequests.slice(mintCount);
      assert.equal(fresh.length, 0);
      await runPhase("a");
      await runPhase("b");
      await cleanup();
      setJob("operate");
      const observedPath = resolve(root, "observed.json");
      const observe = () =>
        coordinator.observeInitialDeployment({ installationPath, proofsPath, out: observedPath });
      if (terminal) {
        const checkpoint = resolve(
          retainedOriginal.directory,
          "claims",
          retainedOriginal.beforePath,
        );
        const downloaded = await readFile(checkpoint);
        await writeFile(checkpoint, Buffer.concat([downloaded, Buffer.from("\n")]));
        const providerReads = events.filter((event) => event === "provider-read-port").length;
        await assert.rejects(observe());
        assert.equal(
          events.filter((event) => event === "provider-read-port").length,
          providerReads,
        );
        await writeFile(checkpoint, downloaded);
        historyFault = "rollout";
        await assert.rejects(observe(), /Device rollout changed/);
        await assert.rejects(lstat(observedPath), { code: "ENOENT" });
        historyFault = "";
      }
      await observe();
      assert.deepEqual(
        stable((await gates.readJson(observedPath)) as gates.DeploymentIdentity),
        stable(v1),
      );
      const verified = await collect();
      assert.deepEqual(encoded(verified.devices), originalDataBytes);
      assert.equal(sideEffects, effectCount);
      assert.equal(revokeRequests.length, revokedCount);
      assert.equal(readonlyCalls, 0);
      if (terminal) assert.deepEqual(verified.originalLiveReference, originalGate?.reference);
      assert.deepEqual(await gates.inventory(retainedOriginal.directory), originalFiles);
      for (const path of [retainedOriginal.beforePath, retainedOriginal.afterPath])
        assert.equal(
          (await lstat(resolve(retainedOriginal.directory, "claims", path))).mode & 0o777,
          0o644,
        );
      assert.ok(verified.phases.every((phase) => phase.reference.runId === 201));
      assert.ok(Object.values(verified.devices.references).every((ref) => ref.runId === 101));
      assert.ok(events.includes("original-live-producer"));
      assert.ok(events.includes("custody-auth:201"));
      assert.equal(
        events.filter((event) => event === "custody-auth:101").length,
        2,
        "Verify never opens original custody",
      );
      await coordinator.retainDevicePhaseBytes(resolve(root, "retained-verify"), verified);
      assert.deepEqual(
        await readFile(resolve(retained, "device-evidence.json")),
        originalDataBytes,
      );
      process.stdout.write(
        "Perform/verify orchestration preserved source history, fresh READ scope and exact retained bytes.\n",
      );
    } else if (which === "authority") {
      auth = false;
      const before = protectedReads;
      await assert.rejects(
        coordinator.initializeLiveDevices({
          installationPath,
          deploymentPath,
          proofsPath,
          out,
          selectionPath,
        }),
      );
      assert.equal(protectedReads, before);
      assert.equal(mintRequests.length, 0);
      auth = true;
      await initialize();
      setJob("a");
      artifactAuth = false;
      const reads = protectedReads;
      await assert.rejects(coordinator.runLiveDevicePhase({ installationPath, phase: "a", out }));
      assert.equal(protectedReads, reads);
      assert.equal(events.includes("perform-a"), false);
      artifactAuth = true;
      cipherSwap = true;
      const effects = sideEffects;
      await assert.rejects(
        coordinator.runLiveDevicePhase({ installationPath, phase: "a", out }),
        /custody unavailable/,
      );
      assert.equal(sideEffects, effects);
      cipherSwap = false;
      await runPhase("a");
      failedB = true;
      await assert.rejects(runPhase("b"), /Controlled B loss/);
      await cleanup();
      const complete = gates.object(
        await gates.readJson(resolve(out, "cleanup/device-cleanup.json")),
      );
      assert.equal(complete.state, "complete");
      const mints = mintRequests.length;
      await assert.rejects(collect());
      assert.equal(mintRequests.length, mints);
      process.stdout.write(
        "Source/artifact refusal preceded key access; wrong destination and failed B cannot yield passing device evidence.\n",
      );
    } else {
      assert.equal(which, "journal");
      rejectReplacement = true;
      await assert.rejects(
        coordinator.initializeLiveDevices({
          installationPath,
          deploymentPath,
          proofsPath,
          out,
          selectionPath,
        }),
      );
      assert.equal(replacementRejected, true);
      assert.equal(mintRequests.length, 0);
      const kept = gates.object(await gates.readJson(journalPath));
      assert.notEqual(gates.object(kept.body).allocationId, "foreign-allocation");
      out = resolve(root, "uncertain");
      journalPath = resolve(out, "ownership/ownership.json");
      mintFault = "a";
      await assert.rejects(
        coordinator.initializeLiveDevices({
          installationPath,
          deploymentPath,
          proofsPath,
          out,
          selectionPath,
        }),
      );
      await publishOwnership();
      initialConclusion = "failure";
      const mints = mintRequests.length;
      await assert.rejects(cleanup(), /Unknown or pending cleanup/);
      assert.equal(mintRequests.length, mints);
      const uncertain = gates.object(
        await gates.readJson(resolve(out, "cleanup/device-cleanup.json")),
      );
      assert.equal(uncertain.state, "unknown");
      assert.equal(
        gates.object((uncertain.roles as unknown[]).find((row) => gates.object(row).name === "a"))
          .state,
        "unknown",
      );
      process.stdout.write(
        "Exclusive fixed allocation journal and uncertain issuance cleanup remained fail closed.\n",
      );
    }
    for (const event of events) assert.ok(!event.includes(admin) && !event.includes(providerToken));
    assert.ok(
      revokeRequests.length === 0 || revokeRequests.every((row) => row.requestId.length > 0),
    );
  } finally {
    process.env = originalEnvironment;
    globalThis.fetch = originalFetch;
    mock.restoreAll();
    await server.close();
    await Promise.all([...zips.values()].map((archive) => archive.close()));
    await rm(root, { recursive: true, force: true });
  }
}

const argument = process.argv.indexOf("--coordinator-case");
if (argument !== -1) {
  await controlled(process.argv[argument + 1] ?? "");
} else {
  for (const name of ["golden", "recovered", "recovered-legacy", "authority", "journal"])
    test(`controlled device coordinator ${name}`, { timeout: 30000 }, async () => {
      const result = await promisify(execFile)(
        process.execPath,
        ["--experimental-test-module-mocks", import.meta.filename, "--coordinator-case", name],
        { env: childEnvironment(), timeout: 25000, maxBuffer: 100000 },
      );
      if (name !== "recovered-legacy")
        assert.ok(
          result.stdout.includes(
            name === "golden" || name === "recovered"
              ? "exact retained bytes"
              : name === "authority"
                ? "preceded key access"
                : "fail closed",
          ),
        );
    });
}
