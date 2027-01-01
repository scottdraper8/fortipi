import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import {
  chmod,
  mkdir,
  mkdtemp,
  readdir,
  readFile,
  realpath,
  rm,
  symlink,
  truncate,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, resolve } from "node:path";
import { Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import test from "node:test";
import { promisify } from "node:util";
import type { RoleContext } from "../../../tests/clients/roles.ts";
import { repository } from "../../build-workspaces.ts";
import { readCurrentDeviceJobObservation } from "../../current-device-job-observation.ts";
import {
  initializeLiveDevices,
  reconstructRecoveryTerminalDevice,
} from "../../live-device-evidence.ts";
import {
  loadLiveDeviceInstallation,
  loadLiveDeviceInstallationForAuthorization,
} from "../../live-device-installation.ts";
import type { CutoverReceipt } from "../../live-infrastructure-identity.ts";
import { operateSelection } from "../../live-selection-evidence.ts";
import {
  assertPostCutoverFailedSelectionShape,
  completeRecoveryProviderPhase,
  deployRecoveryPhaseA,
  deployRecoveryProviderPhase,
  executeFailedWorkspaceReclaim,
  listRecoveryRunArtifacts,
  type PostCutoverRecoveryIntent,
  preparePostCutoverRecovery,
  priorRecoveryIntent,
  readHistoricalCutoverArtifacts,
  recoveryPhaseAResumeMode,
  rejectPriorTerminalRecovery,
  restorePriorRecoveryCheckpoints,
  writeRecoveryArtifactReference,
  writeRecoveryStatus,
} from "../../post-cutover-deploy-recovery.ts";
import {
  authenticateRecoveryProviderVersion,
  recoveryProviderBinding,
} from "../../post-cutover-recovery-evidence.ts";
import {
  assertRecoveryIntentCandidate,
  freezeRecoveryIntentDigest,
  publishRecoveryIntentEnvironment,
  readAuthenticatedRecoveryIntent,
} from "../../recovery-intent-authority.ts";
import { postCutoverRecoveryConfirmation } from "../../release-operation-confirmation.ts";
import { releaseWorkspaceCreateBody } from "../../release-resource-identities.ts";
import {
  canonicalJson,
  githubRequest,
  REPOSITORY,
  REPOSITORY_ID,
  sha256,
} from "../../verify-release-gates.ts";
import { directoryArchive, httpFixture } from "./fixtures.ts";

const intent = {
  recoveryId: "12345678-1234-8123-8123-123456789abc",
  sourceCommit: "a".repeat(40),
  candidateSha256: "b".repeat(64),
  targetSha256: "c".repeat(64),
  historicalAuthorityDigest: "d".repeat(64),
  reclaim: { deployedDigest: "e".repeat(64) },
};
const versionId = "11111111-1111-4111-8111-111111111111";
const recoveryArtifact = (name: string, id = 9) => ({
  id,
  name,
  digest: `sha256:${"c".repeat(64)}`,
  expired: false,
  created_at: "2026-12-23T00:01:00.000Z",
  workflow_run: {
    id: 77,
    repository_id: 1453249080,
    head_repository_id: 1453249080,
    head_sha: "a".repeat(40),
    head_branch: "main",
  },
});

const failedSelectionShape = () => ({
  body: {
    setupFailure: {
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
    },
    setupStage: "create-workspace",
    setupCase: null,
    setupStep: "enter-stage",
    reviewedModel: {
      providerId: "cloudflare",
      modelId: "@cf/meta/llama-3.3-70b-instruct-fp8-fast",
    },
    roles: [{ issuance: "not-attempted" }],
    stages: [],
    jobs: [],
    admissions: [],
    exports: [],
    mode: "perform",
    nativeClosure: "closed",
  },
});

test("historical cutover authentication uses the exact selection-scoped archive layout", async () => {
  const intent = { kind: "cutover-intent" };
  const intentBytes = Buffer.from(`${canonicalJson(intent)}\n`);
  const intentSha256 = createHash("sha256").update(canonicalJson(intent)).digest("hex");
  const receipt = { intentSha256, kind: "cutover-receipt" };
  const receiptBytes = Buffer.from(`${canonicalJson(receipt)}\n`);
  let selectedReceiptBytes = receiptBytes;
  let requested: string[] = [];
  const request = Object.assign(async () => ({}), {
    verifyArtifact: async () => undefined,
    verifyArtifactMembers: async (_reference: unknown, bounds: Record<string, number>) => {
      requested = Object.keys(bounds);
      return {
        names: requested,
        members: {
          "selection/cutover-intent.json": intentBytes,
          "selection/cutover-receipt.json": selectedReceiptBytes,
        },
      };
    },
  });
  const cutover = await readHistoricalCutoverArtifacts(request as never, {} as never);
  assert.deepEqual(requested, ["selection/cutover-intent.json", "selection/cutover-receipt.json"]);
  assert.deepEqual(cutover.intent, intent);
  assert.deepEqual(cutover.receipt, receipt);
  assert.deepEqual(cutover.intentBytes, intentBytes);
  assert.deepEqual(cutover.receiptBytes, receiptBytes);
  selectedReceiptBytes = Buffer.from(
    `${canonicalJson({ ...receipt, intentSha256: "0".repeat(64) })}\n`,
  );
  await assert.rejects(readHistoricalCutoverArtifacts(request as never, {} as never));
});

test("historical failed selection requires the perform-mode native lifecycle to be closed", () => {
  assert.doesNotThrow(() => assertPostCutoverFailedSelectionShape(failedSelectionShape() as never));
  for (const body of [
    { ...failedSelectionShape().body, mode: "readonly", nativeClosure: "not-started" },
    { ...failedSelectionShape().body, nativeClosure: "not-started" },
    { ...failedSelectionShape().body, jobs: [{}] },
  ])
    assert.throws(() => assertPostCutoverFailedSelectionShape({ body } as never));
});

test("phase A resume preserves immutable v5 custody and deploys only from an unchanged baseline", () => {
  const baseline = {
    workerVersionId: "11111111-1111-4111-8111-111111111111",
    deploymentId: "22222222-2222-4222-8222-222222222222",
    migrationTag: "v5-v0.1-release-control" as const,
    activeControlPlaneId: "1".repeat(32),
    retiredControlPlaneId: "2".repeat(32),
    retiredPreviewId: "3".repeat(32),
    inventory: [],
    inventorySha256: "4".repeat(64),
  };
  assert.equal(recoveryPhaseAResumeMode(baseline, baseline), "deploy");
  assert.equal(
    recoveryPhaseAResumeMode(baseline, {
      ...baseline,
      workerVersionId: "55555555-5555-4555-8555-555555555555",
      deploymentId: "66666666-6666-4666-8666-666666666666",
    }),
    "reconstruct",
  );
  assert.throws(() =>
    recoveryPhaseAResumeMode(baseline, {
      ...baseline,
      activeControlPlaneId: "7".repeat(32),
    }),
  );
});

test("uncertain provider result authenticates the exact phase-bound current version", async () => {
  const a = recoveryProviderBinding(intent, "a");
  const b = recoveryProviderBinding(intent, "b");
  const f = recoveryProviderBinding(intent, "f");
  assert.equal(new Set([a, b, f]).size, 3);
  const read = async () => ({
    id: versionId,
    resources: {
      bindings: [
        { name: "FORTIPI_POST_CUTOVER_RECOVERY_BINDING", type: "plain_text", text: a },
        {
          name: "FORTIPI_POST_CUTOVER_RECOVERY_CONFIG_SHA256",
          type: "plain_text",
          text: "f".repeat(64),
        },
        { name: "FORTIPI_ADMIN_TOKEN", type: "secret_text" },
      ],
      script_runtime: { migration_tag: "v5-v0.1-release-control" },
    },
  });
  await assert.doesNotReject(
    authenticateRecoveryProviderVersion("fortipi", versionId, a, read, "f".repeat(64)),
  );
  await assert.rejects(
    authenticateRecoveryProviderVersion("fortipi", versionId, b, read, "f".repeat(64)),
  );
  await assert.rejects(
    authenticateRecoveryProviderVersion("fortipi", versionId, a, read, "0".repeat(64)),
  );
});

test("recovery artifact discovery consumes every page before selecting a stage", async () => {
  const calls: string[] = [];
  const request = Object.assign(
    async (path: string) => {
      calls.push(path);
      const page = Number(new URL(`https://example.invalid${path}`).searchParams.get("page"));
      return page === 1
        ? {
            total_count: 101,
            artifacts: Array.from({ length: 100 }, (_, index) => ({
              id: index + 1,
              name: `other-${index}`,
            })),
          }
        : { total_count: 101, artifacts: [{ id: 101, name: "last-stage" }] };
    },
    { verifyArtifact: async () => undefined, verifyArtifactMembers: async () => ({}) },
  );
  const artifacts = await listRecoveryRunArtifacts(request as never, 77);
  assert.equal(artifacts.length, 101);
  assert.equal(artifacts.at(-1)?.name, "last-stage");
  assert.deepEqual(calls, [
    "/repos/scottdraper8/fortipi/actions/runs/77/artifacts?per_page=100&page=1",
    "/repos/scottdraper8/fortipi/actions/runs/77/artifacts?per_page=100&page=2",
  ]);
});

test("provider and application recovery commands reject credential coexistence before I/O", async () => {
  const keys = [
    "GITHUB_TOKEN",
    "CLOUDFLARE_API_TOKEN",
    "CLOUDFLARE_ACCOUNT_ID",
    "FORTIPI_ADMIN_TOKEN",
  ] as const;
  const previous = Object.fromEntries(keys.map((key) => [key, process.env[key]]));
  try {
    process.env.GITHUB_TOKEN = "";
    process.env.CLOUDFLARE_API_TOKEN = "provider";
    process.env.CLOUDFLARE_ACCOUNT_ID = "a".repeat(32);
    process.env.FORTIPI_ADMIN_TOKEN = "x".repeat(32);
    await assert.rejects(
      deployRecoveryProviderPhase({
        phase: "b",
        installationPath: "/does-not-exist",
        intentPath: "/does-not-exist",
        previousPath: "/does-not-exist",
        out: "/does-not-exist",
      }),
      /cannot receive application authority/,
    );
    delete process.env.FORTIPI_ADMIN_TOKEN;
    delete process.env.CLOUDFLARE_API_TOKEN;
    delete process.env.CLOUDFLARE_ACCOUNT_ID;
    process.env.GITHUB_TOKEN = "github";
    await assert.rejects(
      completeRecoveryProviderPhase({
        candidate: {} as never,
        candidateSha256: "b".repeat(64),
        observation: {} as never,
        adminToken: "x".repeat(32),
      }),
      /cannot receive GitHub authority/,
    );
  } finally {
    for (const key of keys) {
      const value = previous[key];
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  }
});

test("direct recovery effects require the current-job handoff before file I/O", async () => {
  const keys = [
    "GITHUB_ACTIONS",
    "GITHUB_TOKEN",
    "CLOUDFLARE_API_TOKEN",
    "CLOUDFLARE_ACCOUNT_ID",
    "FORTIPI_ADMIN_TOKEN",
    "FORTIPI_CURRENT_DEVICE_JOB_PATH",
    "FORTIPI_REQUIRE_RECOVERY_INTENT",
    "FORTIPI_POST_CUTOVER_RECOVERY_DIRECTORY",
    "FORTIPI_RECOVERY_INTENT_SHA256",
  ] as const;
  const previous = Object.fromEntries(keys.map((key) => [key, process.env[key]]));
  const beforeIo = (error: unknown) => {
    assert.notEqual((error as NodeJS.ErrnoException).code, "ENOENT");
    return true;
  };
  try {
    process.env.GITHUB_ACTIONS = "true";
    process.env.GITHUB_TOKEN = "";
    process.env.CLOUDFLARE_API_TOKEN = "provider";
    process.env.CLOUDFLARE_ACCOUNT_ID = "a".repeat(32);
    delete process.env.FORTIPI_ADMIN_TOKEN;
    delete process.env.FORTIPI_CURRENT_DEVICE_JOB_PATH;
    process.env.FORTIPI_REQUIRE_RECOVERY_INTENT = "true";
    process.env.FORTIPI_POST_CUTOVER_RECOVERY_DIRECTORY = "/does-not-exist";
    process.env.FORTIPI_RECOVERY_INTENT_SHA256 = "0".repeat(64);
    await assert.rejects(
      deployRecoveryPhaseA({
        installationPath: "/does-not-exist",
        intentPath: "/does-not-exist",
        custodyPath: "/does-not-exist",
        targetPath: "/does-not-exist",
        out: "/does-not-exist",
      }),
      beforeIo,
    );
    await assert.rejects(
      deployRecoveryProviderPhase({
        phase: "b",
        installationPath: "/does-not-exist",
        intentPath: "/does-not-exist",
        previousPath: "/does-not-exist",
        out: "/does-not-exist",
      }),
      beforeIo,
    );
    delete process.env.CLOUDFLARE_API_TOKEN;
    delete process.env.CLOUDFLARE_ACCOUNT_ID;
    process.env.FORTIPI_ADMIN_TOKEN = "x".repeat(32);
    await assert.rejects(
      executeFailedWorkspaceReclaim({
        installationPath: "/does-not-exist",
        intentPath: "/does-not-exist",
        phaseACheckpointPath: "/does-not-exist",
        targetPath: "/does-not-exist",
        out: "/does-not-exist",
      }),
      beforeIo,
    );
    await assert.rejects(
      operateSelection({
        installationPath: "/does-not-exist",
        out: "/does-not-exist",
        proofsPath: "/does-not-exist",
        confirmation: "synthetic",
        directory: "/does-not-exist",
        recoveryStage: "finalize",
      }),
      beforeIo,
    );
    await assert.rejects(
      initializeLiveDevices({
        installationPath: "/does-not-exist",
        deploymentPath: "/does-not-exist",
        proofsPath: "/does-not-exist",
        selectionPath: "/does-not-exist",
        out: "/does-not-exist",
      }),
      beforeIo,
    );
  } finally {
    for (const key of keys) {
      const value = previous[key];
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  }
});

test("installation loading requires a current-job handoff before descriptor I/O", async () => {
  const previous = process.env.FORTIPI_CURRENT_DEVICE_JOB_PATH;
  delete process.env.FORTIPI_CURRENT_DEVICE_JOB_PATH;
  try {
    await assert.rejects(loadLiveDeviceInstallation("/does-not-exist"), (error: unknown) => {
      assert.notEqual((error as NodeJS.ErrnoException).code, "ENOENT");
      return true;
    });
  } finally {
    if (previous === undefined) delete process.env.FORTIPI_CURRENT_DEVICE_JOB_PATH;
    else process.env.FORTIPI_CURRENT_DEVICE_JOB_PATH = previous;
  }
});

test("installation and current-job handoffs require canonical owner-only bytes", async () => {
  const directory = await realpath(await mkdtemp(resolve(tmpdir(), "fortipi-candidate-digest-")));
  try {
    const descriptor = resolve(directory, "installation.json");
    await writeFile(descriptor, `${canonicalJson({ schemaVersion: 1 })}\n`, { mode: 0o600 });
    await chmod(descriptor, 0o644);
    await assert.rejects(loadLiveDeviceInstallationForAuthorization(descriptor), /mode differs/);
    await chmod(descriptor, 0o600);
    await writeFile(descriptor, `${JSON.stringify({ schemaVersion: 1 }, null, 2)}\n`);
    await assert.rejects(loadLiveDeviceInstallationForAuthorization(descriptor));

    const sourceCommit = "a".repeat(40);
    const context = {
      job: "initial" as const,
      runId: 77,
      runAttempt: 1,
      repository: REPOSITORY,
      repositoryId: REPOSITORY_ID,
      sourceCommit,
      ref: "refs/heads/main",
      event: "workflow_dispatch",
      workflowRef: `${REPOSITORY}/.github/workflows/deploy.yml@refs/heads/main`,
      runnerName: "GitHub Actions 1",
      runnerEnvironment: "github-hosted",
      runnerOs: "Linux",
      operation: "deploy" as const,
    };
    const observationPath = resolve(directory, "current-device-job.json");
    const observation = {
      producer: {
        workflowPath: ".github/workflows/deploy.yml",
        workflowSha256: "b".repeat(64),
        workflowId: 1,
        runId: context.runId,
        runAttempt: context.runAttempt,
      },
      job: {
        id: 2,
        name: "initial-installed-deployment",
        runnerId: 3,
        runnerName: context.runnerName,
        labels: ["ubuntu-24.04"],
        startedAt: new Date().toISOString(),
        completedAt: null,
      },
      checkedAt: new Date().toISOString(),
    };
    await writeFile(observationPath, `${canonicalJson(observation)}\n`, { mode: 0o600 });
    const loaded = { candidate: { sourceCommit } as never, hash: "c".repeat(64) };
    await assert.doesNotReject(readCurrentDeviceJobObservation(observationPath, loaded, context));
    await chmod(observationPath, 0o644);
    await assert.rejects(
      readCurrentDeviceJobObservation(observationPath, loaded, context),
      /mode differs/,
    );
    await chmod(observationPath, 0o600);
    await assert.rejects(
      readCurrentDeviceJobObservation(
        observationPath,
        { candidate: { sourceCommit: "d".repeat(40) } as never, hash: loaded.hash },
        context,
      ),
    );
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test("recovery intent authority requires the bound digest and candidate source", async () => {
  const directory = await realpath(await mkdtemp(resolve(tmpdir(), "fortipi-recovery-intent-")));
  const keys = [
    "GITHUB_ACTIONS",
    "GITHUB_SHA",
    "GITHUB_ENV",
    "FORTIPI_REQUIRE_RECOVERY_INTENT",
    "FORTIPI_EXPECTED_RECOVERY_INTENT_SHA256",
    "FORTIPI_POST_CUTOVER_RECOVERY_DIRECTORY",
    "FORTIPI_RECOVERY_INTENT_SHA256",
  ] as const;
  const previous = Object.fromEntries(keys.map((key) => [key, process.env[key]]));
  try {
    await mkdir(directory, { recursive: true, mode: 0o700 });
    const intentPath = resolve(directory, "recovery-intent.json");
    const value = {
      schemaVersion: 2,
      kind: "post-cutover-deploy-recovery-intent",
      sourceCommit: "a".repeat(40),
      candidateSha256: "b".repeat(64),
      scope: "fortipi",
      runId: 77,
      runAttempt: 1,
    };
    const bytes = Buffer.from(`${canonicalJson(value)}\n`);
    await writeFile(intentPath, bytes, { mode: 0o600 });
    process.env.GITHUB_ACTIONS = "true";
    process.env.GITHUB_SHA = value.sourceCommit;
    process.env.FORTIPI_REQUIRE_RECOVERY_INTENT = "true";
    process.env.FORTIPI_POST_CUTOVER_RECOVERY_DIRECTORY = directory;

    delete process.env.FORTIPI_RECOVERY_INTENT_SHA256;
    await assert.rejects(
      readAuthenticatedRecoveryIntent({ directory: "/does-not-exist" }),
      (error: unknown) => {
        assert.notEqual((error as NodeJS.ErrnoException).code, "ENOENT");
        return true;
      },
    );
    process.env.FORTIPI_RECOVERY_INTENT_SHA256 = "0".repeat(64);
    await assert.rejects(
      readAuthenticatedRecoveryIntent({ directory, intentPath }),
      /digest differs/,
    );
    process.env.FORTIPI_RECOVERY_INTENT_SHA256 = sha256(bytes);
    const authenticated = await readAuthenticatedRecoveryIntent({ directory, intentPath });
    assert.deepEqual(authenticated.intent, value);
    const referencePath = resolve(directory, "artifact-intent.json");
    await writeFile(
      referencePath,
      `${canonicalJson({
        runId: value.runId,
        runAttempt: value.runAttempt,
        artifactId: 9,
        artifactName: `post-cutover-recovery-intent-${value.sourceCommit}-${value.scope}-${value.runId}-${value.runAttempt}`,
        artifactDigest: `sha256:${"e".repeat(64)}`,
        candidateSha256: value.candidateSha256,
      })}\n`,
      { mode: 0o600 },
    );
    const githubEnvironmentPath = resolve(directory, "github-environment");
    await writeFile(githubEnvironmentPath, "", { mode: 0o600 });
    process.env.GITHUB_ENV = githubEnvironmentPath;
    const frozenDigest = await freezeRecoveryIntentDigest({
      intentPath,
      githubEnvironmentPath,
    });
    process.env.FORTIPI_EXPECTED_RECOVERY_INTENT_SHA256 = frozenDigest;
    assert.equal(
      await publishRecoveryIntentEnvironment({
        intentPath,
        referencePath,
        githubEnvironmentPath,
      }),
      sha256(bytes),
    );
    assert.equal(
      await readFile(githubEnvironmentPath, "utf8"),
      `FORTIPI_EXPECTED_RECOVERY_INTENT_SHA256=${sha256(bytes)}\nFORTIPI_REQUIRE_RECOVERY_INTENT=true\nFORTIPI_RECOVERY_INTENT_SHA256=${sha256(bytes)}\n`,
    );
    await writeFile(
      intentPath,
      `${canonicalJson({ ...value, recordedAt: "2026-12-28T00:00:00.000Z" })}\n`,
    );
    await assert.rejects(
      publishRecoveryIntentEnvironment({ intentPath, referencePath, githubEnvironmentPath }),
      /changed after upload digest freeze/,
    );
    await writeFile(intentPath, bytes);
    assert.doesNotThrow(() =>
      assertRecoveryIntentCandidate(authenticated.intent, {
        candidate: { sourceCommit: value.sourceCommit } as never,
        hash: value.candidateSha256,
      }),
    );
    assert.throws(() =>
      assertRecoveryIntentCandidate(authenticated.intent, {
        candidate: { sourceCommit: "c".repeat(40) } as never,
        hash: value.candidateSha256,
      }),
    );
    assert.throws(() =>
      assertRecoveryIntentCandidate(authenticated.intent, {
        candidate: { sourceCommit: value.sourceCommit } as never,
        hash: "d".repeat(64),
      }),
    );

    await writeFile(intentPath, `${JSON.stringify(value, null, 2)}\n`);
    process.env.FORTIPI_RECOVERY_INTENT_SHA256 = sha256(await readFile(intentPath));
    await assert.rejects(
      readAuthenticatedRecoveryIntent({ directory, intentPath }),
      /Noncanonical/,
    );
    await writeFile(intentPath, bytes);
    await chmod(intentPath, 0o644);
    process.env.FORTIPI_RECOVERY_INTENT_SHA256 = sha256(bytes);
    await assert.rejects(
      readAuthenticatedRecoveryIntent({ directory, intentPath }),
      /mode differs/,
    );
  } finally {
    for (const key of keys) {
      const value = previous[key];
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
    await rm(directory, { recursive: true, force: true });
  }
});

test("forbidden GitHub stages fail before the transport is called", async () => {
  const previous = process.env.FORTIPI_FORBID_GITHUB_REQUESTS;
  let calls = 0;
  process.env.FORTIPI_FORBID_GITHUB_REQUESTS = "true";
  try {
    const request = githubRequest(undefined, async () => {
      calls++;
      return new Response("{}", { status: 200 });
    });
    await assert.rejects(request("/repos/scottdraper8/fortipi"), /forbidden/);
    assert.equal(calls, 0);
  } finally {
    if (previous === undefined) delete process.env.FORTIPI_FORBID_GITHUB_REQUESTS;
    else process.env.FORTIPI_FORBID_GITHUB_REQUESTS = previous;
  }
});

test("terminal reconstruction paginates and uses read-only application operations", async () => {
  const calls: string[] = [];
  const selection = {
    agentId: "selection-agent",
    workspaceId: "selection-workspace",
    model: { providerId: "cloudflare", modelId: "model" },
  };
  const deviceWorkspace = {
    workspaceId: "device-workspace",
    bindingVersion: 1,
    config: releaseWorkspaceCreateBody(intent.candidateSha256, "deviceWorkspace").config,
  };
  const roles = {
    async call(request: { operationId: string; query: Record<string, unknown> }) {
      calls.push(request.operationId);
      if (request.operationId === "describeAgent")
        return {
          agentId: selection.agentId,
          name: "selection-acceptance",
          configVersion: 1,
          model: selection.model,
          status: "idle",
        };
      if (request.operationId === "listWorkspaces")
        return request.query.pageToken
          ? { items: [deviceWorkspace] }
          : {
              items: [
                {
                  workspaceId: selection.workspaceId,
                  bindingVersion: 1,
                  config: { kind: "computer" },
                },
              ],
              nextPageToken: "second-page",
            };
      if (request.operationId === "describeWorkspace") return deviceWorkspace;
      throw new Error(`Unexpected operation ${request.operationId}`);
    },
  } as unknown as Pick<RoleContext, "call">;
  assert.deepEqual(
    await reconstructRecoveryTerminalDevice({
      roles,
      candidateSha256: intent.candidateSha256,
      selection,
    }),
    { agentId: selection.agentId, workspaceId: deviceWorkspace.workspaceId },
  );
  assert.deepEqual(calls, [
    "describeAgent",
    "listWorkspaces",
    "listWorkspaces",
    "describeWorkspace",
  ]);
});

test("recovery status advances through each authenticated resumable boundary", async () => {
  const directory = await mkdtemp(resolve(await realpath(tmpdir()), "fortipi-recovery-stage-"));
  try {
    await writeFile(
      resolve(directory, "recovery-intent.json"),
      `${canonicalJson({ recoveryId: intent.recoveryId })}\n`,
    );
    const boundaries = [
      {
        file: "phase-b-checkpoint.json",
        stage: "phase-b-provider-observed",
        checkpoints: ["phase-b-checkpoint.json"],
      },
      {
        file: "selection-partial.json",
        stage: "application-selection-complete",
        checkpoints: ["phase-b-checkpoint.json", "selection-partial.json"],
      },
      {
        file: "phase-f-checkpoint.json",
        stage: "phase-f-provider-observed",
        checkpoints: [
          "phase-b-checkpoint.json",
          "phase-f-checkpoint.json",
          "selection-partial.json",
        ],
      },
      {
        file: "post-cutover-recovery-draft.json",
        stage: "phase-f-provider-observed",
        checkpoints: [
          "phase-b-checkpoint.json",
          "phase-f-checkpoint.json",
          "selection-partial.json",
          "post-cutover-recovery-draft.json",
        ],
      },
      {
        file: "selection-complete.json",
        stage: "selection-complete",
        checkpoints: [
          "phase-b-checkpoint.json",
          "phase-f-checkpoint.json",
          "selection-partial.json",
          "post-cutover-recovery-draft.json",
          "selection-complete.json",
        ],
      },
    ];
    for (const [index, boundary] of boundaries.entries()) {
      await writeFile(resolve(directory, boundary.file), "{}\n");
      const out = resolve(directory, `recovery-status-${index}.json`);
      await writeRecoveryStatus({ directory, out });
      const status = JSON.parse(await readFile(out, "utf8"));
      assert.equal(status.stage, boundary.stage);
      assert.equal(status.terminal, false);
      assert.deepEqual(status.checkpoints, boundary.checkpoints);
      assert.equal(
        status.statusSha256,
        createHash("sha256")
          .update(
            canonicalJson({
              recoveryId: intent.recoveryId,
              terminal: false,
              checkpoints: status.checkpoints,
              stage: status.stage,
            }),
          )
          .digest("hex"),
      );
    }
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test("local recovery receipt stays resumable until its terminal artifact is bound", async () => {
  const directory = await mkdtemp(resolve(await realpath(tmpdir()), "fortipi-recovery-terminal-"));
  const previousAttempt = process.env.GITHUB_RUN_ATTEMPT;
  try {
    const recoveryIntent = {
      ...intent,
      kind: "post-cutover-deploy-recovery-intent",
      scope: "fortipi",
      runId: 77,
      runAttempt: 2,
    };
    await writeFile(
      resolve(directory, "recovery-intent.json"),
      `${canonicalJson(recoveryIntent)}\n`,
    );
    await writeFile(resolve(directory, "selection-complete.json"), "{}\n");
    await writeFile(resolve(directory, "post-cutover-recovery-receipt.json"), "{}\n");

    const resumablePath = resolve(directory, "resumable-status.json");
    await writeRecoveryStatus({ directory, out: resumablePath });
    const resumable = JSON.parse(await readFile(resumablePath, "utf8"));
    assert.equal(resumable.stage, "selection-complete");
    assert.equal(resumable.terminal, false);
    assert.deepEqual(resumable.checkpoints, [
      "selection-complete.json",
      "post-cutover-recovery-receipt.json",
    ]);

    process.env.GITHUB_RUN_ATTEMPT = "2";
    await writeRecoveryArtifactReference({
      intentPath: resolve(directory, "recovery-intent.json"),
      kind: "terminal",
      artifactId: 10,
      artifactName: `post-cutover-recovery-terminal-${recoveryIntent.sourceCommit}-${recoveryIntent.scope}-${recoveryIntent.runId}-2`,
      artifactDigest: `sha256:${"d".repeat(64)}`,
      out: resolve(directory, "artifact-terminal.json"),
    });
    const terminalPath = resolve(directory, "terminal-status.json");
    await writeRecoveryStatus({ directory, out: terminalPath });
    const terminal = JSON.parse(await readFile(terminalPath, "utf8"));
    assert.equal(terminal.stage, "terminal");
    assert.equal(terminal.terminal, true);
    assert.deepEqual(terminal.checkpoints, [
      "selection-complete.json",
      "post-cutover-recovery-receipt.json",
      "artifact-terminal.json",
    ]);
  } finally {
    if (previousAttempt === undefined) delete process.env.GITHUB_RUN_ATTEMPT;
    else process.env.GITHUB_RUN_ATTEMPT = previousAttempt;
    await rm(directory, { recursive: true, force: true });
  }
});

test("release dispatch accepts exact recover authority and confirmation", async () => {
  const sourceCommit = (
    await promisify(execFile)("git", ["rev-parse", "HEAD"], { cwd: repository })
  ).stdout.trim();
  const candidateSha256 = "5ea96b8034aeb44c344f8aaf7dc2b4d331ccfef007f3159fdcfe97a4136035b0";
  const reference = (
    runId: number,
    artifactId: number,
    artifactName: string,
    artifactDigest: string,
  ) => ({
    runId,
    runAttempt: 1,
    artifactId,
    artifactName,
    artifactDigest,
    candidateSha256,
  });
  const descriptor = {
    schemaVersion: 1,
    failedRunId: 51269222042,
    failedRunAttempt: 1,
    failedDeploymentJobId: 158370364786,
    cleanupJobId: 158374402024,
    candidate: reference(
      51253628839,
      17630983840,
      "candidate-bf71b008946f3a0ebad6c7951e0ba2ab710ccbe2-fortipi-51253628839-1",
      "sha256:6fb7ec3b59825eb8224743e2bc7ee01abb49032ef53cc855301aabbd00361663",
    ),
    cutover: reference(
      51269222042,
      17635732604,
      "control-cutover-bf71b008946f3a0ebad6c7951e0ba2ab710ccbe2-fortipi-51269222042-1",
      "sha256:b47b6ed8d51e3361a0b4995d4254df2fad4dbf6448ae7cfd838b98e010231351",
    ),
    ownership: reference(
      51269222042,
      17635667429,
      "selection-ownership-bf71b008946f3a0ebad6c7951e0ba2ab710ccbe2-fortipi-51269222042-1",
      "sha256:c9590503c59e976fb306fadc1db8280b2a602d03efefc6d36705064300719ed3",
    ),
    custody: reference(
      51269222042,
      17635458118,
      "selection-custody-bf71b008946f3a0ebad6c7951e0ba2ab710ccbe2-fortipi-51269222042-1",
      "sha256:bbad6ebfea3eb6aa5bb73019dd9eec8cf2292f952e23257d5c8972fd8fca3609",
    ),
    cleanup: reference(
      51269222042,
      17637236033,
      "selection-cleanup-bf71b008946f3a0ebad6c7951e0ba2ab710ccbe2-fortipi-51269222042-1",
      "sha256:a68e30aee419d9a4ebd0d0f7c3122690b642a5c283eb3b09a7fb710161445546",
    ),
  };
  const descriptorJson = canonicalJson(descriptor);
  assert.ok(descriptorJson.length > 1024 && descriptorJson.length < 4096);
  const descriptorDirectory = await mkdtemp(resolve(tmpdir(), "fortipi-recovery-descriptor-"));
  try {
    const descriptorPath = resolve(descriptorDirectory, "recovery.json");
    await promisify(execFile)(
      process.execPath,
      ["scripts/post-cutover-deploy-recovery.ts", "descriptor", "--out", descriptorPath],
      {
        cwd: repository,
        env: {
          ...process.env,
          FORTIPI_POST_CUTOVER_RECOVERY: descriptorJson,
        },
      },
    );
    assert.deepEqual(JSON.parse(await readFile(descriptorPath, "utf8")), descriptor);
  } finally {
    await rm(descriptorDirectory, { recursive: true, force: true });
  }
  const confirmation = postCutoverRecoveryConfirmation("v0.1.0", sourceCommit, "fortipi", {
    runId: 51269222042,
    runAttempt: 1,
    failedCandidateSha256: candidateSha256,
  });
  for (const authority of [
    { historicalPrincipalId: "historical-principal" },
    { workspaceId: "caller-selected-workspace" },
    { workspaceId: null },
  ])
    await assert.rejects(
      promisify(execFile)(process.execPath, ["scripts/verify-release-gates.ts", "dispatch"], {
        cwd: repository,
        env: {
          ...process.env,
          GITHUB_REPOSITORY: "scottdraper8/fortipi",
          GITHUB_REF: "refs/heads/main",
          GITHUB_EVENT_NAME: "workflow_dispatch",
          GITHUB_SHA: sourceCommit,
          SOURCE_SHA: sourceCommit,
          EXPECTED_TAG: "v0.1.0",
          RELEASE_VERSION: "0.1.0",
          RELEASE_SCOPE: "fortipi",
          OPERATION: "recover",
          CONFIRM: confirmation,
          FORTIPI_POST_CUTOVER_RECOVERY: JSON.stringify({ ...descriptor, ...authority }),
        },
      }),
    );
  await assert.doesNotReject(
    promisify(execFile)(process.execPath, ["scripts/verify-release-gates.ts", "dispatch"], {
      cwd: repository,
      env: {
        ...process.env,
        GITHUB_REPOSITORY: "scottdraper8/fortipi",
        GITHUB_REF: "refs/heads/main",
        GITHUB_EVENT_NAME: "workflow_dispatch",
        GITHUB_SHA: sourceCommit,
        SOURCE_SHA: sourceCommit,
        EXPECTED_TAG: "v0.1.0",
        RELEASE_VERSION: "0.1.0",
        RELEASE_SCOPE: "fortipi",
        OPERATION: "recover",
        CONFIRM: confirmation,
        FORTIPI_POST_CUTOVER_RECOVERY: JSON.stringify(descriptor),
      },
    }),
  );
});

test("prior recovery intent retains stable coordinates but uses the current producer", async () => {
  const priorProducer = {
    workflowPath: ".github/workflows/deploy.yml",
    workflowSha256: "1".repeat(64),
    workflowId: 1,
    runId: 77,
    runAttempt: 2,
  };
  const currentProducer = { ...priorProducer, workflowSha256: "2".repeat(64), runAttempt: 3 };
  const proposed = {
    schemaVersion: 2,
    kind: "post-cutover-deploy-recovery-intent",
    recoveryId: intent.recoveryId,
    sourceCommit: intent.sourceCommit,
    candidateSha256: intent.candidateSha256,
    scope: "fortipi",
    runId: 77,
    runAttempt: 3,
    producer: currentProducer,
    producerJobId: 303,
    recordedAt: "2026-12-23T01:00:00.000Z",
    stable: { requestId: "stable-recovery-request" },
  };
  const retained = {
    ...proposed,
    runAttempt: 2,
    producer: priorProducer,
    producerJobId: 202,
    recordedAt: "2026-12-23T00:00:00.000Z",
  };
  const artifact = recoveryArtifact(
    `post-cutover-recovery-intent-${proposed.sourceCommit}-${proposed.scope}-${proposed.runId}-2`,
  );
  const request = Object.assign(
    async (path: string) => {
      assert.match(path, /\/artifacts\?/);
      return { total_count: 1, artifacts: [artifact] };
    },
    {
      verifyArtifact: async (_reference: unknown, member: string) => {
        assert.equal(member, "recovery-intent.json");
        return Buffer.from(`${canonicalJson(retained)}\n`);
      },
    },
  );
  const resumed = await priorRecoveryIntent(request as never, proposed as never);
  assert.equal(resumed, proposed);
  assert.deepEqual(resumed?.producer, currentProducer);
  assert.equal(resumed?.producerJobId, 303);
  assert.deepEqual((resumed as unknown as { stable: unknown }).stable, proposed.stable);
});

const recoveryStateName = `post-cutover-recovery-state-${intent.sourceCommit}-fortipi-77`;
const elapsedSecond = "2026-12-23T00:01:00Z";
const lastMillisecond = "2026-12-23T00:01:00.999Z";
const nextMillisecond = "2026-12-23T00:01:01.000Z";
const recoveryMember = (name: string) => `post-cutover-recovery/${name}`;
const stateJob = {
  id: 202,
  name: "initial-installed-deployment",
  run_id: 77,
  run_attempt: 2,
  head_sha: intent.sourceCommit,
  status: "completed",
  conclusion: "failure",
  labels: ["ubuntu-24.04"],
  started_at: "2026-12-23T00:00:00Z",
  completed_at: elapsedSecond,
};
const currentStateIntent = {
  ...intent,
  schemaVersion: 2,
  kind: "post-cutover-deploy-recovery-intent",
  scope: "fortipi",
  runId: 77,
  runAttempt: 3,
  producerJobId: 303,
  producer: {
    workflowPath: ".github/workflows/deploy.yml",
    workflowSha256: "1".repeat(64),
    workflowId: 6,
    runId: 77,
    runAttempt: 3,
  },
  recordedAt: "2026-12-23T00:03:00.000Z",
};
const legacyPartial = Buffer.from(`{ "schemaVersion": 1, "recoveryId": "${intent.recoveryId}" }\n`);
const exactDeployment = Buffer.from('{ "exact": "deployment" }\r\n');
const exactReceipt = Buffer.from('{ "exact": "receipt" }\n');
const terminalMembers = {
  [recoveryMember("post-cutover-recovery-receipt.json")]: exactReceipt,
  [recoveryMember("artifact-terminal.json")]: Buffer.from("{}"),
};

type StateFixture = {
  artifact?: Partial<ReturnType<typeof recoveryArtifact>>;
  job?: Partial<typeof stateJob>;
  archived?: Partial<typeof currentStateIntent>;
  currentRecordedAt?: string;
  members?: Record<string, Buffer>;
  removeAfterStatus?: string;
  extraAfterStatus?: Record<string, Buffer>;
  oversizedDownload?: boolean;
  olderMembers?: Record<string, Buffer>;
  dedicatedPhaseB?: Buffer;
  priorIntent?: boolean;
  expectedArchiveScans?: number;
  inventory?: "count" | "declared-size";
};

async function withCumulativeState(
  input: StateFixture,
  check: (fixture: {
    restore(): Promise<void>;
    prepare(
      propose?: (intent: PostCutoverRecoveryIntent) => Promise<PostCutoverRecoveryIntent>,
    ): Promise<unknown>;
    terminalScan(): Promise<void>;
    readPriorIntent(): Promise<PostCutoverRecoveryIntent | undefined>;
    out: string;
    destination: string;
    downloads: string[];
    calls: string[];
    statusBytes: Buffer;
    scratch: string;
  }) => Promise<void>,
) {
  const directory = await mkdtemp(resolve(await realpath(tmpdir()), "fortipi-cumulative-state-"));
  const source = resolve(directory, "upload");
  const destination = resolve(directory, "restored");
  const out = resolve(destination, "post-cutover-recovery");
  const job = { ...stateJob, ...input.job };
  const archived = {
    ...currentStateIntent,
    producerJobId: stateJob.id,
    runAttempt: 2,
    producer: { ...currentStateIntent.producer, runAttempt: 2 },
    recordedAt: lastMillisecond,
    ...input.archived,
  };
  const writeMember = async (member: string, data: Buffer) => {
    const path = resolve(source, member);
    await mkdir(dirname(path), { recursive: true });
    await writeFile(path, data);
  };
  const writeStatus = () =>
    writeRecoveryStatus({
      directory: resolve(source, "post-cutover-recovery"),
      out: resolve(source, recoveryMember("recovery-status.json")),
    });
  const olderJob = { ...stateJob, id: 101, run_attempt: 1, completed_at: "2026-12-23T00:00:30Z" };
  const additional: Awaited<ReturnType<typeof directoryArchive>>[] = [];
  const previousAttempt = process.env.GITHUB_RUN_ATTEMPT;
  const previousTmp = process.env.TMPDIR;
  const scratch = resolve(directory, "scratch");
  try {
    process.env.GITHUB_RUN_ATTEMPT = "3";
    process.env.TMPDIR = scratch;
    await mkdir(scratch);
    await mkdir(destination);
    for (const [member, bytes] of Object.entries({
      [recoveryMember("recovery-intent.json")]: Buffer.from(`${canonicalJson(archived)}\n`),
      [recoveryMember("selection-partial.json")]: legacyPartial,
      [recoveryMember("recovery-phase-b-prepared/assets/linux/container/computerd")]:
        Buffer.from("ignored asset"),
      "deployment.json": exactDeployment,
      ...input.members,
    }))
      await writeMember(member, bytes);
    await writeStatus();
    const statusBytes = await readFile(resolve(source, recoveryMember("recovery-status.json")));
    if (input.removeAfterStatus) await rm(resolve(source, input.removeAfterStatus));
    for (const [member, bytes] of Object.entries(input.extraAfterStatus ?? {}))
      await writeMember(member, bytes);
    const preparedMember = (phase: string, path: string) =>
      recoveryMember(`recovery-phase-${phase}-prepared/assets/${path}`);
    if (input.inventory === "count") {
      for (let i = 0; i < 1500; i++)
        await writeMember(preparedMember("b", `licenses/${i}.txt`), Buffer.alloc(0));
    } else if (input.inventory === "declared-size") {
      const sparseMember = async (member: string, mib: number) => {
        await writeMember(member, Buffer.alloc(0));
        await truncate(resolve(source, member), mib * 1024 * 1024);
      };
      for (const phase of ["a", "b", "f"]) {
        await sparseMember(preparedMember(phase, "linux/container/computerd"), 128);
        await sparseMember(preparedMember(phase, "worker/index.js"), 32);
      }
      for (let i = 0; i < 33; i++) await sparseMember(preparedMember("b", `licenses/${i}.txt`), 1);
    }
    const archive = await directoryArchive(source);
    try {
      const artifact = {
        ...recoveryArtifact(`${recoveryStateName}-2`),
        created_at: elapsedSecond,
        digest: `sha256:${sha256(archive.bytes)}`,
        ...input.artifact,
      };
      const archives = [{ artifact, attempt: 2, job, bytes: archive.bytes }];
      if (input.olderMembers) {
        await writeMember(
          recoveryMember("recovery-intent.json"),
          Buffer.from(
            `${canonicalJson({
              ...archived,
              producer: { ...archived.producer, runAttempt: 1 },
              producerJobId: olderJob.id,
              runAttempt: 1,
              recordedAt: "2026-12-23T00:00:29.900Z",
            })}\n`,
          ),
        );
        for (const [member, bytes] of Object.entries(input.olderMembers))
          await writeMember(member, bytes);
        await rm(resolve(source, recoveryMember("recovery-status.json")));
        await writeStatus();
        const olderArchive = await directoryArchive(source);
        additional.push(olderArchive);
        archives.push({
          artifact: {
            ...recoveryArtifact(`${recoveryStateName}-1`, 8),
            created_at: olderJob.completed_at,
            digest: `sha256:${sha256(olderArchive.bytes)}`,
          },
          attempt: 1,
          job: olderJob,
          bytes: olderArchive.bytes,
        });
      }
      const auxiliary: typeof archives = [];
      const addAuxiliary = async (kind: string, id: number, name: string, bytes: Buffer) => {
        const payload = resolve(directory, kind);
        await mkdir(payload);
        await writeFile(resolve(payload, name), bytes);
        const bundle = await directoryArchive(payload);
        additional.push(bundle);
        auxiliary.push({
          artifact: {
            ...recoveryArtifact(
              `post-cutover-recovery-${kind}-${intent.sourceCommit}-fortipi-77-2`,
              id,
            ),
            digest: `sha256:${sha256(bundle.bytes)}`,
          },
          attempt: 2,
          job,
          bytes: bundle.bytes,
        });
      };
      if (input.priorIntent)
        await addAuxiliary(
          "intent",
          10,
          "recovery-intent.json",
          Buffer.from(`${canonicalJson(archived)}\n`),
        );
      if (input.dedicatedPhaseB)
        await addAuxiliary("phase-b", 11, "phase-b-checkpoint.json", input.dedicatedPhaseB);
      const catalog = [...archives, ...auxiliary];
      const api = `/repos/${REPOSITORY}/actions`;
      const zipPath = (id: number) => `${api}/artifacts/${id}/zip`;
      const blobPath = (id: number) => `/fixture-state-${id}.zip`;
      const calls: string[] = [];
      const downloads: string[] = [];
      const server = await httpFixture(async (request, response) => {
        assert.equal(request.method, "GET");
        assert.equal(request.headers.authorization, undefined);
        const path = request.url ?? "";
        calls.push(path);
        const selected = catalog.find(
          ({ artifact }) => path === zipPath(artifact.id) || path === blobPath(artifact.id),
        );
        const jobs = archives.find(
          ({ attempt }) => path === `${api}/runs/77/attempts/${attempt}/jobs?per_page=100&page=1`,
        );
        if (selected && path === zipPath(selected.artifact.id)) {
          if (archives.includes(selected)) downloads.push(path);
          response.writeHead(302, {
            location: `https://fixture.blob.core.windows.net${blobPath(selected.artifact.id)}`,
          });
          response.end();
        } else if (selected) {
          if (archives.includes(selected)) downloads.push(path);
          if (input.oversizedDownload) {
            const chunk = Buffer.alloc(1024 * 1024);
            await pipeline(
              Readable.from(
                (function* () {
                  for (let i = 0; i < 193; i++) yield chunk;
                })(),
              ),
              response,
            );
          } else response.end(selected.bytes);
        } else if (path === `${api}/runs/77/artifacts?per_page=100&page=1`) {
          response.end(
            JSON.stringify({
              total_count: catalog.length,
              artifacts: catalog.map(({ artifact }) => artifact),
            }),
          );
        } else if (jobs) {
          response.end(JSON.stringify({ total_count: 1, jobs: [jobs.job] }));
        } else {
          response.writeHead(404).end();
        }
      });
      try {
        const request = githubRequest(undefined, server.transport);
        const current = {
          ...currentStateIntent,
          recordedAt: input.currentRecordedAt ?? currentStateIntent.recordedAt,
        } as PostCutoverRecoveryIntent;
        await check({
          restore: () => restorePriorRecoveryCheckpoints(request, current, out),
          prepare: (propose = async (value) => value) =>
            preparePostCutoverRecovery({
              request,
              current,
              authenticateHistory: async () => ({
                intent: await propose(current),
                historicalCutover: {} as CutoverReceipt,
              }),
              out,
            }),
          terminalScan: () => rejectPriorTerminalRecovery(request, current),
          readPriorIntent: () => priorRecoveryIntent(request, current),
          out,
          destination,
          downloads,
          calls,
          statusBytes,
          scratch,
        });
        assert.ok(
          (await readdir(scratch)).every((name) => !name.startsWith("fortipi-artifact-")),
          "Operation leaked verified archive scratch",
        );
        if (downloads.length > 0)
          assert.deepEqual(
            downloads,
            Array.from({ length: input.expectedArchiveScans ?? 1 }).flatMap(() =>
              archives.flatMap(({ artifact }) => [zipPath(artifact.id), blobPath(artifact.id)]),
            ),
          );
      } finally {
        await server.close();
      }
    } finally {
      await archive.close();
    }
  } finally {
    if (previousAttempt === undefined) delete process.env.GITHUB_RUN_ATTEMPT;
    else process.env.GITHUB_RUN_ATTEMPT = previousAttempt;
    if (previousTmp === undefined) delete process.env.TMPDIR;
    else process.env.TMPDIR = previousTmp;
    for (const bundle of additional) await bundle.close();
    await rm(directory, { recursive: true, force: true });
  }
}

test("cumulative restore uses one ZIP at the inclusive REST second edge and retains exact legacy bytes", async () => {
  const phaseB = Buffer.from('{ "phase": "b" }\n');
  await withCumulativeState(
    { members: { [recoveryMember("phase-b-checkpoint.json")]: phaseB } },
    async (f) => {
      await f.restore();
      assert.equal(f.downloads.length, 2);
      assert.deepEqual(await readdir(f.out), [
        "phase-b-checkpoint.json",
        "recovery-status.json",
        "selection-partial.json",
      ]);
      assert.deepEqual(await readFile(resolve(f.out, "recovery-status.json")), f.statusBytes);
      assert.deepEqual(await readFile(resolve(f.out, "selection-partial.json")), legacyPartial);
      assert.deepEqual(await readFile(resolve(f.out, "phase-b-checkpoint.json")), phaseB);
      assert.deepEqual(await readFile(resolve(f.destination, "deployment.json")), exactDeployment);
    },
  );
});

test("recovery preparation shares authenticated ZIP custody across terminal scan, intent and restore", async () => {
  const initialMetadata = "devices/initial/device-initial.json";
  const seed = Buffer.from('{ "from": "prior initial" }\n');
  await withCumulativeState(
    {
      priorIntent: true,
      members: {
        [initialMetadata]: Buffer.from('{"schemaVersion":1,"phase":"initial"}'),
        "devices/initial/seed.json": seed,
      },
    },
    async (f) => {
      let historicalChecks = 0;
      await f.prepare(async (current) => {
        historicalChecks++;
        assert.equal(
          f.downloads.length,
          2,
          "Terminal scan must authenticate the ZIP before history",
        );
        assert.equal(
          (await readdir(f.scratch)).filter((name) => name.startsWith("fortipi-artifact-")).length,
          1,
        );
        assert.deepEqual(await readdir(f.destination), []);
        return current;
      });
      assert.equal(historicalChecks, 1);
      assert.equal(f.downloads.length, 2);
      assert.equal(f.calls.filter((path) => path.includes("/artifacts?")).length, 1);
      assert.equal(f.calls.filter((path) => path.includes("/attempts/2/jobs?")).length, 1);
      const priorIntent = f.calls.findIndex((path) => path.endsWith("/artifacts/10/zip"));
      assert.ok(priorIntent > f.calls.findIndex((path) => path.endsWith("/artifacts/9/zip")));
      assert.deepEqual(await readFile(resolve(f.out, "recovery-status.json")), f.statusBytes);
      assert.deepEqual(await readFile(resolve(f.destination, "devices/initial/seed.json")), seed);
      await assert.rejects(readFile(resolve(f.destination, initialMetadata)), { code: "ENOENT" });
    },
  );
});

test("successful terminal state stops preparation before history at the inclusive REST second edge", async () => {
  await withCumulativeState(
    {
      artifact: { created_at: lastMillisecond },
      job: { conclusion: "success" },
      members: terminalMembers,
    },
    async (f) => {
      await assert.rejects(
        f.prepare(async () => assert.fail("Historical gate must not run")),
        /Completed post-cutover recovery cannot be rerun/,
      );
      assert.equal(f.downloads.length, 2);
      assert.deepEqual(await readdir(f.destination), []);
    },
  );
  await withCumulativeState(
    {
      artifact: { created_at: nextMillisecond },
      job: { conclusion: "success" },
      members: terminalMembers,
    },
    async (f) => {
      await assert.rejects(
        f.prepare(async () => assert.fail("Historical gate must not run")),
        /Recovery state artifact outside prior producer window/,
      );
      assert.deepEqual(f.downloads, []);
    },
  );
});

test("preparation checks both exact current job and stable recovery provenance before saving intent", async () => {
  await withCumulativeState({}, async (f) => {
    await assert.rejects(
      f.prepare(async (current) => ({ ...current, producerJobId: current.producerJobId + 1 })),
      /Recovery state current job differs/,
    );
    assert.deepEqual(await readdir(f.destination), []);
  });
  await withCumulativeState({ archived: { targetSha256: "1".repeat(64) } }, async (f) => {
    await assert.rejects(f.prepare(), /Archived stable recovery intent differs/);
    assert.deepEqual(await readdir(f.destination), []);
  });
});

test("standalone cumulative readers authenticate their own ZIP and never inspect restore payloads", async () => {
  const fault = {
    removeAfterStatus: recoveryMember("selection-partial.json"),
    members: terminalMembers,
  };
  await withCumulativeState({ ...fault, priorIntent: true, expectedArchiveScans: 2 }, async (f) => {
    await f.terminalScan();
    assert.equal(f.downloads.length, 2);
    assert.equal((await f.readPriorIntent())?.producerJobId, currentStateIntent.producerJobId);
    assert.equal(f.downloads.length, 4, "Standalone operations must not share archive custody");
    assert.deepEqual(await readdir(f.destination), []);
  });
  await withCumulativeState({ ...fault, job: { conclusion: "success" } }, async (f) => {
    await assert.rejects(f.readPriorIntent(), /Completed post-cutover recovery cannot be rerun/);
    assert.equal(f.downloads.length, 2);
  });
});

test("cumulative restore ranks a higher stage above a newer attempt, with one ZIP per candidate", async () => {
  const selection = Buffer.from('{ "from": "older attempt" }\n');
  await withCumulativeState(
    { olderMembers: { [recoveryMember("selection-complete.json")]: selection } },
    async (f) => {
      await f.restore();
      assert.equal(f.downloads.length, 4);
      assert.deepEqual(await readFile(resolve(f.out, "selection-complete.json")), selection);
      assert.equal(
        JSON.parse(await readFile(resolve(f.out, "recovery-status.json"), "utf8")).stage,
        "selection-complete",
      );
    },
  );
});

test("losing cumulative packets cannot veto the winner with missing or invalid restore payload", async () => {
  for (const fault of [
    { removeAfterStatus: recoveryMember("selection-partial.json") },
    { extraAfterStatus: { [recoveryMember("selection-partial.json")]: Buffer.from("not JSON") } },
  ]) {
    const selection = Buffer.from('{ "from": "older attempt" }');
    await withCumulativeState(
      {
        ...fault,
        olderMembers: {
          [recoveryMember("selection-complete.json")]: selection,
          [recoveryMember("selection-partial.json")]: legacyPartial,
        },
      },
      async (f) => {
        await f.prepare(async (current) => {
          assert.equal(f.downloads.length, 4);
          assert.equal(
            (await readdir(f.scratch)).filter((name) => name.startsWith("fortipi-artifact-"))
              .length,
            1,
          );
          return current;
        });
        assert.equal(f.downloads.length, 4);
        assert.deepEqual(await readFile(resolve(f.out, "selection-complete.json")), selection);
        assert.deepEqual(await readFile(resolve(f.out, "selection-partial.json")), legacyPartial);
      },
    );
  }
});

test("a lower ranked cumulative candidate still needs a closed inventory", async () => {
  await withCumulativeState(
    { olderMembers: { "devices/initial/other.json": Buffer.from("{}") } },
    async (f) => {
      await assert.rejects(
        f.prepare(async () => assert.fail("Invalid inventory must stop preparation")),
        /Unexpected directory artifact member/,
      );
      assert.equal(f.downloads.length, 4);
      assert.deepEqual(await readdir(f.destination), []);
    },
  );
});

test("cumulative destination conflicts leave no new cumulative outputs", async () => {
  for (const matches of [true, false]) {
    const dedicated = Buffer.from('{ "phase": "dedicated" }\n');
    const cumulative = matches ? dedicated : Buffer.from('{ "phase": "cumulative" }\n');
    await withCumulativeState(
      {
        dedicatedPhaseB: dedicated,
        members: { [recoveryMember("phase-b-checkpoint.json")]: cumulative },
      },
      async (f) => {
        await mkdir(f.out);
        if (matches) {
          await f.restore();
          assert.deepEqual(await readFile(resolve(f.out, "recovery-status.json")), f.statusBytes);
        } else {
          await assert.rejects(f.restore(), /Conflicting cumulative recovery destination bytes/);
          assert.deepEqual(await readdir(f.out), ["phase-b-checkpoint.json"]);
          assert.deepEqual(await readdir(f.destination), ["post-cutover-recovery"]);
        }
        assert.deepEqual(await readFile(resolve(f.out, "phase-b-checkpoint.json")), dedicated);
      },
    );
  }
  for (const conflict of ["file", "parent", "bytes"] as const) {
    await withCumulativeState(
      { members: { "devices/initial/seed.json": exactDeployment } },
      async (f) => {
        const devices = resolve(f.destination, "devices");
        const outside = resolve(f.scratch, "outside");
        if (conflict === "parent") {
          await mkdir(outside);
          await symlink(outside, devices);
        } else {
          await mkdir(resolve(devices, "initial"), { recursive: true });
          const seed = resolve(devices, "initial/seed.json");
          if (conflict === "file") {
            await writeFile(outside, exactDeployment);
            await symlink(outside, seed);
          } else await writeFile(seed, Buffer.alloc(exactDeployment.length + 1));
        }
        const expected =
          conflict === "bytes" ? /Artifact byte bound/ : /Unsafe cumulative recovery destination/;
        await assert.rejects(f.restore(), expected);
        assert.deepEqual(await readdir(f.destination), ["devices"]);
      },
    );
  }
});

test("cumulative restore checks creation permissions before publishing any output", async () => {
  for (const existing of ["devices", "devices/initial"]) {
    await withCumulativeState(
      { members: { "devices/initial/seed.json": exactDeployment } },
      async (f) => {
        const parent = resolve(f.destination, existing);
        await mkdir(parent, { recursive: true, mode: 0o700 });
        await chmod(parent, 0o555);
        try {
          await assert.rejects(
            f.restore(),
            /Cumulative recovery parent is not writable and searchable/,
          );
          assert.deepEqual(await readdir(f.destination), ["devices"]);
          assert.deepEqual(await readdir(parent), []);
        } finally {
          await chmod(parent, 0o700);
        }
      },
    );
  }
  await withCumulativeState(
    { members: { "devices/initial/seed.json": exactDeployment } },
    async (f) => {
      const parent = resolve(f.destination, "devices/initial");
      const seed = resolve(parent, "seed.json");
      await mkdir(parent, { recursive: true, mode: 0o700 });
      await writeFile(seed, exactDeployment, { mode: 0o600 });
      await chmod(parent, 0o555);
      try {
        await f.restore();
        assert.deepEqual(await readFile(seed), exactDeployment);
        assert.deepEqual(await readFile(resolve(f.out, "recovery-status.json")), f.statusBytes);
      } finally {
        await chmod(parent, 0o700);
      }
    },
  );
});

test("cumulative intake refuses unprotected archive scratch before downloading", async () => {
  await withCumulativeState({}, async (f) => {
    await chmod(f.scratch, 0o777);
    await assert.rejects(f.restore(), /Unsafe directory artifact scratch/);
    assert.deepEqual(f.downloads, []);
    assert.deepEqual(await readdir(f.destination), []);
  });
});

test("cumulative restore ignores a current-attempt archive", async () => {
  await withCumulativeState({ artifact: { name: `${recoveryStateName}-3` } }, async (f) => {
    await f.restore();
    assert.deepEqual(f.downloads, []);
    assert.deepEqual(await readdir(f.destination), []);
  });
});

test("cumulative failed/cancelled terminal restores exact republish inputs, success refuses", async () => {
  const device = Buffer.from('{ "exact": "device" }\n');
  for (const conclusion of ["failure", "cancelled", "success"]) {
    await withCumulativeState(
      {
        job: { conclusion },
        members: {
          ...terminalMembers,
          "devices/ownership/ownership.json": device,
        },
      },
      async (f) => {
        if (conclusion === "success") {
          await assert.rejects(f.restore(), /Completed recovery cannot be restored for rerun/);
          assert.deepEqual(await readdir(f.destination), []);
        } else {
          await f.restore();
          assert.deepEqual(
            await readFile(resolve(f.out, "prior-post-cutover-recovery-receipt.json")),
            exactReceipt,
          );
          assert.deepEqual(await readFile(resolve(f.out, "recovery-status.json")), f.statusBytes);
          assert.deepEqual(
            await readFile(resolve(f.destination, "devices/ownership/ownership.json")),
            device,
          );
          await assert.rejects(readFile(resolve(f.out, "post-cutover-recovery-receipt.json")), {
            code: "ENOENT",
          });
        }
        assert.equal(f.downloads.length, 2);
      },
    );
  }
});

test("cumulative ZIP intake refuses independently invalid provenance, timestamps, digest and inventory before output", async (t) => {
  const padded = (length: number) => Buffer.from(JSON.stringify({ padding: "a".repeat(length) }));
  const faults: [string, StateFixture, RegExp, number][] = [
    [
      "noncanonical name",
      { artifact: { name: `${recoveryStateName}-02` } },
      /Noncanonical recovery state artifact name/,
      0,
    ],
    [
      "source",
      {
        artifact: {
          workflow_run: { ...recoveryArtifact("").workflow_run, head_sha: "0".repeat(40) },
        },
      },
      /Recovery state source differs/,
      0,
    ],
    [
      "producer name",
      { job: { name: "live-device-a" } },
      /Missing or duplicate recovery state producer job/,
      0,
    ],
    ["job attempt", { job: { run_attempt: 1 } }, /Recovery state job attempt differs/, 0],
    [
      "producer is current job",
      { job: { id: currentStateIntent.producerJobId } },
      /Recovery state producer is the current job/,
      0,
    ],
    [
      "artifact next millisecond",
      { artifact: { created_at: nextMillisecond } },
      /Recovery state artifact outside prior producer window/,
      0,
    ],
    [
      "archived producer id",
      { archived: { producerJobId: 201 } },
      /Archived recovery intent job differs/,
      2,
    ],
    [
      "archived scope",
      { archived: { scope: "other" } },
      /Archived recovery intent scope differs/,
      2,
    ],
    [
      "archived attempt",
      { archived: { runAttempt: 1 } },
      /Archived recovery intent attempt differs/,
      2,
    ],
    [
      "archived next millisecond",
      { archived: { recordedAt: nextMillisecond } },
      /Archived recovery intent outside prior producer window/,
      2,
    ],
    [
      "fractional job end",
      { job: { completed_at: "2026-12-23T00:01:00.998Z" } },
      /Archived recovery intent outside prior producer window/,
      2,
    ],
    [
      "fractional artifact creation",
      { artifact: { created_at: "2026-12-23T00:01:00.998Z" } },
      /Archived recovery intent outside prior producer window/,
      2,
    ],
    [
      "current bound",
      { currentRecordedAt: "2026-12-23T00:01:00.998Z" },
      /Archived recovery intent outside prior producer window/,
      2,
    ],
    [
      "digest",
      { artifact: { digest: `sha256:${"0".repeat(64)}` } },
      /GitHub archive digest mismatch/,
      2,
    ],
    [
      "missing claimed member",
      { removeAfterStatus: recoveryMember("selection-partial.json") },
      /Required recovery member missing: .*selection-partial\.json/,
      2,
    ],
    [
      "unsupported partial version",
      {
        members: { [recoveryMember("selection-partial.json")]: Buffer.from('{"schemaVersion":2}') },
      },
      /Unsupported archived selection partial/,
      2,
    ],
    [
      "unexpected member",
      { extraAfterStatus: { [recoveryMember("unrecognized.json")]: Buffer.from("{}") } },
      /Unexpected directory artifact member/,
      2,
    ],
    [
      "invalid optional JSON",
      { members: { "devices/initial/seed.json": Buffer.from("not JSON") } },
      /JSON/,
      2,
    ],
    [
      "member bound",
      { members: { "deployment.json": padded(65_536) } },
      /Directory artifact member byte bound/,
      2,
    ],
    [
      "aggregate bound",
      {
        members: Object.fromEntries(
          [
            ...[
              "phase-b-checkpoint.json",
              "phase-f-checkpoint.json",
              "post-cutover-recovery-draft.json",
              "selection-complete.json",
            ].map(recoveryMember),
            "selection/selection.json",
            "selection/ownership/selection-ownership.json",
            "selection/custody/selection-custody.json",
            "devices/ownership/ownership.json",
            "devices/initial/seed.json",
          ].map((name) => [name, padded(1_000_000)]),
        ),
      },
      /ZIP aggregate read byte bound/,
      2,
    ],
    ["inventory count bound", { inventory: "count" }, /ZIP inventory count bound/, 2],
    [
      "declared inventory byte bound",
      { inventory: "declared-size" },
      /ZIP inventory byte bound/,
      2,
    ],
    ["compressed archive bound", { oversizedDownload: true }, /Artifact download byte bound/, 2],
  ];
  for (const [name, input, expected, downloads] of faults)
    await t.test(name, async () => {
      await withCumulativeState(input, async (f) => {
        await assert.rejects(f.restore(), expected);
        assert.equal(f.downloads.length, downloads);
        assert.deepEqual(await readdir(f.destination), []);
      });
    });
});
