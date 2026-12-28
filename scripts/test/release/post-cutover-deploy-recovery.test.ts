import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { chmod, mkdir, mkdtemp, readFile, realpath, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { resolve } from "node:path";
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
import { operateSelection } from "../../live-selection-evidence.ts";
import {
  assertPostCutoverFailedSelectionShape,
  completeRecoveryProviderPhase,
  deployRecoveryPhaseA,
  deployRecoveryProviderPhase,
  executeFailedWorkspaceReclaim,
  listRecoveryRunArtifacts,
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

const intent = {
  recoveryId: "12345678-1234-8123-8123-123456789abc",
  sourceCommit: "a".repeat(40),
  candidateSha256: "b".repeat(64),
  targetSha256: "c".repeat(64),
  historicalAuthorityDigest: "d".repeat(64),
  reclaim: { deployedDigest: "e".repeat(64) },
};
const versionId = "11111111-1111-4111-8111-111111111111";
const terminalStatusBytes = (recoveryId: string) => {
  const status = {
    recoveryId,
    terminal: true,
    checkpoints: ["post-cutover-recovery-receipt.json", "artifact-terminal.json"],
    stage: "terminal",
  };
  return Buffer.from(
    `${canonicalJson({
      schemaVersion: 1,
      ...status,
      statusSha256: createHash("sha256").update(canonicalJson(status)).digest("hex"),
    })}\n`,
  );
};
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
const recoveryRequest = (input: {
  artifact: ReturnType<typeof recoveryArtifact>;
  statusBytes: Buffer;
  conclusion: "success" | "failure" | "cancelled";
  paginated?: boolean;
  members?: Record<string, Buffer>;
  calls?: string[];
  jobOverrides?: Record<string, unknown>;
}) => {
  const calls = input.calls ?? [];
  const fillers = Array.from({ length: 100 }, (_, index) => ({
    id: 1000 + index,
    name: `other-${index}`,
  }));
  const jobFillers = Array.from({ length: 100 }, (_, index) => ({
    id: 2000 + index,
    name: `other-job-${index}`,
  }));
  return Object.assign(
    async (path: string) => {
      calls.push(path);
      const page = Number(new URL(`https://example.invalid${path}`).searchParams.get("page"));
      if (path.includes("/artifacts?"))
        return input.paginated
          ? page === 1
            ? { total_count: 101, artifacts: fillers }
            : { total_count: 101, artifacts: [input.artifact] }
          : { total_count: 1, artifacts: [input.artifact] };
      if (path.includes("/jobs?")) {
        const producer = {
          id: 3000,
          name: "initial-installed-deployment",
          run_id: 77,
          head_sha: "a".repeat(40),
          status: "completed",
          conclusion: input.conclusion,
          labels: ["ubuntu-24.04"],
          started_at: "2026-12-23T00:00:00.000Z",
          completed_at: "2026-12-23T00:02:00.000Z",
          ...input.jobOverrides,
        };
        return input.paginated
          ? page === 1
            ? { total_count: 101, jobs: jobFillers }
            : { total_count: 101, jobs: [producer] }
          : { total_count: 1, jobs: [producer] };
      }
      throw new Error(`Unexpected request: ${path}`);
    },
    {
      verifyArtifact: async (_reference: unknown, member: string) => {
        if (member === "post-cutover-recovery/recovery-status.json") return input.statusBytes;
        return input.members?.[member];
      },
      verifyArtifactMembers: async () => ({ names: [], members: {} }),
    },
  );
};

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
    let statusBytes = await readFile(resumablePath);
    const resumable = JSON.parse(statusBytes.toString("utf8"));
    assert.equal(resumable.stage, "selection-complete");
    assert.equal(resumable.terminal, false);
    assert.deepEqual(resumable.checkpoints, [
      "selection-complete.json",
      "post-cutover-recovery-receipt.json",
    ]);

    const proposed = {
      sourceCommit: recoveryIntent.sourceCommit,
      scope: recoveryIntent.scope,
      runId: recoveryIntent.runId,
      runAttempt: 3,
      candidateSha256: recoveryIntent.candidateSha256,
    };
    const request = Object.assign(
      async () => ({
        total_count: 1,
        artifacts: [
          {
            id: 9,
            name: `post-cutover-recovery-state-${recoveryIntent.sourceCommit}-${recoveryIntent.scope}-${recoveryIntent.runId}-2`,
            digest: `sha256:${"c".repeat(64)}`,
          },
        ],
      }),
      {
        verifyArtifact: async (_reference: unknown, member: string) => {
          assert.equal(member, "post-cutover-recovery/recovery-status.json");
          return statusBytes;
        },
        verifyArtifactMembers: async () => ({}),
      },
    );
    await assert.doesNotReject(rejectPriorTerminalRecovery(request as never, proposed));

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
    statusBytes = await readFile(terminalPath);
    const terminal = JSON.parse(statusBytes.toString("utf8"));
    assert.equal(terminal.stage, "terminal");
    assert.equal(terminal.terminal, true);
    assert.deepEqual(terminal.checkpoints, [
      "selection-complete.json",
      "post-cutover-recovery-receipt.json",
      "artifact-terminal.json",
    ]);
    const terminalRequest = recoveryRequest({
      artifact: recoveryArtifact(
        `post-cutover-recovery-state-${recoveryIntent.sourceCommit}-${recoveryIntent.scope}-${recoveryIntent.runId}-2`,
      ),
      statusBytes,
      conclusion: "success",
    });
    await assert.rejects(
      rejectPriorTerminalRecovery(terminalRequest as never, proposed),
      /Completed post-cutover recovery cannot be rerun/,
    );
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

test("credential-free preflight rejects terminal recovery before any later authority call", async () => {
  let authorityCalls = 0;
  const proposed = {
    sourceCommit: "a".repeat(40),
    scope: "fortipi",
    runId: 77,
    runAttempt: 2,
    recoveryId: "12345678-1234-8123-8123-123456789abc",
    candidateSha256: "b".repeat(64),
  } as never;
  const request = recoveryRequest({
    artifact: recoveryArtifact(`post-cutover-recovery-state-${"a".repeat(40)}-fortipi-77-1`),
    statusBytes: terminalStatusBytes("12345678-1234-8123-8123-123456789abc"),
    conclusion: "success",
  });
  request.verifyArtifactMembers = async () => {
    authorityCalls++;
    throw new Error("must not reach later authority");
  };
  await assert.rejects(
    rejectPriorTerminalRecovery(request as never, proposed),
    /Completed post-cutover recovery cannot be rerun/,
  );
  assert.equal(authorityCalls, 0);
});

test("terminal recovery status blocks only a successful authenticated producer job", async () => {
  const sourceCommit = "a".repeat(40);
  const proposed = {
    sourceCommit,
    scope: "fortipi",
    runId: 77,
    runAttempt: 3,
    candidateSha256: "b".repeat(64),
  };
  for (const conclusion of ["failure", "cancelled", "success"] as const) {
    const calls: string[] = [];
    const request = recoveryRequest({
      artifact: recoveryArtifact(`post-cutover-recovery-state-${sourceCommit}-fortipi-77-2`),
      statusBytes: terminalStatusBytes(intent.recoveryId),
      conclusion,
      paginated: true,
      calls,
    });
    if (conclusion === "success")
      await assert.rejects(
        rejectPriorTerminalRecovery(request as never, proposed),
        /Completed post-cutover recovery cannot be rerun/,
      );
    else await assert.doesNotReject(rejectPriorTerminalRecovery(request as never, proposed));
    assert.deepEqual(
      calls.filter((path) => path.includes("/artifacts?")),
      [
        "/repos/scottdraper8/fortipi/actions/runs/77/artifacts?per_page=100&page=1",
        "/repos/scottdraper8/fortipi/actions/runs/77/artifacts?per_page=100&page=2",
      ],
    );
    assert.deepEqual(
      calls.filter((path) => path.includes("/jobs?")),
      [
        "/repos/scottdraper8/fortipi/actions/runs/77/attempts/2/jobs?per_page=100&page=1",
        "/repos/scottdraper8/fortipi/actions/runs/77/attempts/2/jobs?per_page=100&page=2",
      ],
    );
  }
  const unauthenticatedJob = recoveryRequest({
    artifact: recoveryArtifact(`post-cutover-recovery-state-${sourceCommit}-fortipi-77-2`),
    statusBytes: terminalStatusBytes(intent.recoveryId),
    conclusion: "failure",
    jobOverrides: { head_sha: "0".repeat(40) },
  });
  await assert.rejects(rejectPriorTerminalRecovery(unauthenticatedJob as never, proposed));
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

test("failed and cancelled terminal attempts restore exact state for effect-free republish", async () => {
  const previousAttempt = process.env.GITHUB_RUN_ATTEMPT;
  try {
    process.env.GITHUB_RUN_ATTEMPT = "3";
    for (const conclusion of ["failure", "cancelled"] as const) {
      const directory = await mkdtemp(
        resolve(await realpath(tmpdir()), "fortipi-terminal-resume-"),
      );
      try {
        const recoveryDirectory = resolve(directory, "post-cutover-recovery");
        const statusBytes = terminalStatusBytes(intent.recoveryId);
        const receiptBytes = Buffer.from(
          `${canonicalJson({
            kind: "post-cutover-deploy-recovery-receipt",
            recoveryId: intent.recoveryId,
            exact: conclusion,
          })}\n`,
        );
        const deploymentBytes = Buffer.from(`${canonicalJson({ exact: "deployment" })}\n`);
        const deviceBytes = Buffer.from(`${canonicalJson({ exact: "device" })}\n`);
        const calls: string[] = [];
        const request = recoveryRequest({
          artifact: recoveryArtifact(
            `post-cutover-recovery-state-${intent.sourceCommit}-fortipi-77-2`,
          ),
          statusBytes,
          conclusion,
          paginated: true,
          calls,
          members: {
            "post-cutover-recovery/post-cutover-recovery-receipt.json": receiptBytes,
            "deployment.json": deploymentBytes,
            "devices/ownership/ownership.json": deviceBytes,
          },
        });
        await restorePriorRecoveryCheckpoints(
          request as never,
          {
            recoveryId: intent.recoveryId,
            sourceCommit: intent.sourceCommit,
            candidateSha256: intent.candidateSha256,
            scope: "fortipi",
            runId: 77,
          } as never,
          recoveryDirectory,
        );
        await assert.rejects(
          readFile(resolve(recoveryDirectory, "post-cutover-recovery-receipt.json")),
          (error: NodeJS.ErrnoException) => error.code === "ENOENT",
        );
        assert.deepEqual(
          await readFile(resolve(recoveryDirectory, "prior-post-cutover-recovery-receipt.json")),
          receiptBytes,
        );
        assert.deepEqual(
          await readFile(resolve(recoveryDirectory, "recovery-status.json")),
          statusBytes,
        );
        assert.deepEqual(await readFile(resolve(directory, "deployment.json")), deploymentBytes);
        assert.deepEqual(
          await readFile(resolve(directory, "devices/ownership/ownership.json")),
          deviceBytes,
        );
        assert.equal(
          calls.every((path) => path.startsWith("/repos/scottdraper8/fortipi/")),
          true,
        );
      } finally {
        await rm(directory, { recursive: true, force: true });
      }
    }
  } finally {
    if (previousAttempt === undefined) delete process.env.GITHUB_RUN_ATTEMPT;
    else process.env.GITHUB_RUN_ATTEMPT = previousAttempt;
  }
});
