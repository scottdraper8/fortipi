// Provider setup adapted from the existing coordinator fixture. HTTP/ZIP lineage facts
// and provider effects are synthetic; package/prepare/history/file operations are real.
import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { EventEmitter, once } from "node:events";
import { writeFileSync, writeSync } from "node:fs";
import fs, {
  chmod,
  copyFile,
  cp,
  lstat,
  mkdir,
  readFile,
  realpath,
  writeFile,
} from "node:fs/promises";
import { syncBuiltinESMExports } from "node:module";
import { dirname, resolve } from "node:path";
import { after, before, mock, type TestContext, test } from "node:test";
import { setImmediate } from "node:timers/promises";
import { pathToFileURL } from "node:url";
import { promisify } from "node:util";
import type {
  ApplicationRecoveryAfter,
  ApplicationRecoveryBefore,
  ConfirmedPlatformRecovery,
} from "../../../tests/clients/platform-recovery.ts";
import { repository } from "../../build-workspaces.ts";
import { observeDeployment, type TargetDescriptor } from "../../deploy-smoke.ts";
import {
  type RecoveryInput,
  type RecoveryPorts,
  recoverProvider,
} from "../../platform-recovery.ts";
import * as prepare from "../../prepare-release.ts";
import {
  childEnvironment,
  execute,
  generateSbom,
  installCandidate,
  stageAndPack,
} from "../../prepare-release.ts";
import {
  type LiveRecoveryAwait,
  type LiveRecoveryInvocation,
  type LiveRecoveryPhase,
  liveRecoveryAwaitLine,
  liveRecoveryChildDeadlineMs,
  liveRecoveryFailureLine,
  liveRecoveryPhaseLine,
  liveRecoveryTraceLines,
} from "../../source-test-processes.ts";
import {
  type ArtifactReference,
  type CandidateManifest,
  canonicalJson,
  type DeploymentIdentity,
  type FileRecord,
  type GateReceipt,
  integratedClaims,
  inventory,
  object,
  REPOSITORY,
  REPOSITORY_ID,
  readJson,
  regularBytes,
  saveJson,
  sha256,
  verifyPayload,
} from "../../verify-release-gates.ts";
import {
  candidate,
  deviceProducerJobs,
  directoryArchive,
  discard,
  httpFixture,
  temporary,
} from "./fixtures.ts";
import { fixturePreparedVerifier } from "./prepared-fixture.ts";

// The outer fixture prepares local candidate bytes before it enters explicit workflow frames.
const hostedWorkflow = process.env.GITHUB_ACTIONS;
before(() => {
  delete process.env.GITHUB_ACTIONS;
});
after(() => {
  if (hostedWorkflow === undefined) delete process.env.GITHUB_ACTIONS;
  else process.env.GITHUB_ACTIONS = hostedWorkflow;
});

const v0 = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
const v1 = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb";
const other = "cccccccc-cccc-cccc-cccc-cccccccccccc";
const d0 = "dddddddd-dddd-dddd-dddd-dddddddddddd";
const d1 = "eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee";
const admin = "synthetic-application-only-credential";
let root: string;
let prepared: string;
let manifestPath: string;
let manifestHash: string;
let sourceCommit: string;
let target: TargetDescriptor;
let config: Record<string, unknown>;
let preparedReceipt: Record<string, unknown>;
let nextOperation = 0;
let retainedCandidate: CandidateManifest;
// Last entered callback only; it may have completed before a later guard fails.
let lastPhase: LiveRecoveryPhase = "packing";
// performance.now() is monotonic elapsed time from this child process's time origin.
const traceElapsed = () =>
  Math.min(liveRecoveryChildDeadlineMs, Math.max(0, Math.floor(performance.now())));
function observePhase(phase: LiveRecoveryPhase, event: "enter" | "caught" = "enter") {
  if (event === "enter") lastPhase = phase;
  try {
    process.stdout.write(`${liveRecoveryPhaseLine(phase, event, traceElapsed())}\n`);
  } catch {
    /* Diagnostic output cannot replace the existing result or error. */
  }
}
let invocation: LiveRecoveryInvocation | undefined;
let postChildEntered = false;
function observeAwait(step: LiveRecoveryAwait, event: "enter" | "exit") {
  if (!invocation) return;
  if (step === "outer" && event === "enter") postChildEntered = false;
  if (step === "post-child") {
    if (event === "exit" && !postChildEntered) return;
    postChildEntered = event === "enter";
  }
  try {
    process.stdout.write(`${liveRecoveryAwaitLine(invocation, step, event, traceElapsed())}\n`);
  } catch {
    /* Observations cannot replace the original result or error. */
  }
}

async function settlePreparation(operations: Promise<unknown>[]) {
  // Settle every writer before failure cleanup can remove its private tree.
  const results = await Promise.allSettled(operations);
  for (const result of results) if (result.status === "rejected") throw result.reason;
}

async function prepareCandidate() {
  observePhase("packing");
  const directory = resolve(root, "candidate");
  await mkdir(directory);
  const c = candidate(); // API identity only is synthetic; all five package archives below are actual.
  const packed = await stageAndPack(repository, resolve(directory, "packs"), c.scope, c.version);
  observePhase("sbom");
  await generateSbom(repository, directory, c.scope, c.version, packed.runtimeNotices);
  await mkdir(resolve(directory, "supply-chain"), { recursive: true });
  await copyFile(
    resolve(repository, "dist/supply-chain/inventory.json"),
    resolve(directory, "supply-chain/inventory.json"),
    1,
  );
  await mkdir(resolve(directory, "image"));
  for (const name of ["image-metadata.json", "sources-and-notices.tar"])
    await copyFile(
      resolve(repository, "apps/worker/dist/container", name),
      resolve(directory, "image", name),
      1,
    );
  const assets = object(
    await readJson(resolve(repository, "packages/fortipi-cli/worker-assets/asset-manifest.json")),
  );
  c.sourceCommit = String(assets.sourceCommit);
  c.assetManifestSha256 = packed.assetManifestSha256;
  const image = object(await readJson(resolve(directory, "image/image-metadata.json")));
  c.image = {
    sourceCommit: String(image.sourceCommit),
    metadataSha256: sha256(await regularBytes(resolve(directory, "image/image-metadata.json"))),
    imageId: String(image.imageId),
    builtManifestDigest: String(image.builtManifestDigest),
    sourceKitSha256: String(image.sourceKitSha256),
  };
  c.packages = packed.packages;
  c.files = await inventory(directory);
  manifestPath = resolve(directory, "candidate.json");
  await saveJson(manifestPath, c);
  manifestHash = sha256(await regularBytes(manifestPath));
  sourceCommit = c.sourceCommit;
  retainedCandidate = c;
}

async function prepareConfiguration() {
  const operator = await readJson(
    resolve(repository, "packages/fortipi-cli/templates/operator-config.example.json"),
  );
  target = {
    schemaVersion: 1,
    backend: "free",
    accountBindingSha256: sha256("a".repeat(32)),
    operator,
  };
  prepared = resolve(root, "target-prepared");
  observePhase("prepare");
  const result = await execute(
    process.execPath,
    [
      resolve(repository, "packages/fortipi-cli/dist/bin.js"),
      "prepare",
      "--config",
      resolve(repository, "packages/fortipi-cli/templates/operator-config.example.json"),
      "--directory",
      prepared,
      "--non-interactive",
      "--json",
    ],
    root,
    childEnvironment(),
    120000,
  );
  assert.equal(result.code, 0);
  preparedReceipt = object(JSON.parse(result.stdout));
  config = object(await readJson(resolve(prepared, "wrangler.json")));
}

async function preparePackages() {
  root = await temporary("fortipi-recovery-protocol-");
  // Both branches consume the committed build and write disjoint private trees.
  await settlePreparation([prepareCandidate(), prepareConfiguration()]);
}

async function fixture(fault = "") {
  const operationId = (++nextOperation).toString(16).padStart(32, "0");
  const evidenceRoot = resolve(root, operationId);
  const journalDirectory = resolve(evidenceRoot, "provider-recovery");
  const runtime = object(object(target.operator).runtime);
  const durable = object(config.durable_objects).bindings;
  assert.ok(Array.isArray(durable));
  let ids = [v0];
  let active = v0;
  let deploymentId = d0;
  let annotation = "";
  let unavailable = false;
  const calls: string[][] = [];
  const server = await httpFixture((request, response) => {
    assert.equal(
      request.headers.authorization,
      request.url === "/health" ? undefined : `Bearer ${admin}`,
    );
    response.setHeader("content-type", "application/json");
    response.end(
      JSON.stringify(
        request.url === "/health" ? { status: "ok", protocolVersion: "1.0" } : runtime,
      ),
    );
  });
  const read: RecoveryPorts["read"] = async (path) => {
    if (unavailable) throw new Error("synthetic-provider-secret-do-not-retain");
    if (path === "/workers/subdomain") return { subdomain: "example" };
    if (path.endsWith("/subdomain")) return { enabled: true };
    if (path.endsWith("/deployments"))
      return {
        deployments: [
          {
            id: deploymentId,
            strategy: "percentage",
            versions: [{ version_id: active, percentage: 100 }],
          },
        ],
      };
    if (path.endsWith("/versions?per_page=100")) return { items: ids.map((id) => ({ id })) };
    if (path === "/workers/durable_objects/namespaces?page=1&per_page=1000")
      return durable.map((raw, i) => ({
        class: object(raw).class_name,
        script: object(object(target.operator).deployment).name,
        id: sha256(
          `namespace-${i}${fault === "namespace" && ids.length > 1 ? "-replacement" : ""}`,
        ).slice(0, 32),
        use_sqlite: true,
      }));
    const id = path.split("/").at(-1);
    assert.ok(id === v0 || id === v1 || id === other);
    const changed = id === v1;
    const migrations = config.migrations;
    assert.ok(Array.isArray(migrations));
    return {
      id,
      annotations: { "workers/tag": annotation },
      resources: {
        script: {
          etag: changed && fault === "bytes" ? "different-modules" : "same-provider-module-hash",
          named_handlers: ["ControlPlane", "AgentSession", "WorkspaceObject", "WorkspaceProxy"].map(
            (name) => ({ name, handlers: ["fetch"] }),
          ),
        },
        script_runtime: {
          compatibility_date: config.compatibility_date,
          compatibility_flags: config.compatibility_flags,
          migration_tag: object(migrations.at(-1)).tag,
          exports: Object.fromEntries(
            durable.map((raw) => [
              String(object(raw).class_name),
              {
                type: "durable-object",
                storage: "sqlite",
                ...(changed ? { state: "created" } : {}),
              },
            ]),
          ),
        },
        bindings: [
          ...durable.map((raw) => ({ type: "durable_object_namespace", ...object(raw) })),
          { type: "ai", name: "AI" },
          { type: "json", name: "FORTIPI_CONFIG", json: runtime },
          ...(changed && fault === "secret"
            ? []
            : [{ type: "secret_text", name: "FORTIPI_ADMIN_TOKEN" }]),
          ...(changed && fault === "binding"
            ? [{ type: "kv_namespace", name: "OTHER", namespace_id: "unrelated" }]
            : []),
        ],
      },
    };
  };
  const beforeIdentity = await observeDeployment(
    retainedCandidate,
    manifestHash,
    target,
    prepared,
    {
      workerName: object(object(target.operator).deployment).name,
      origin: object(object(target.operator).deployment).origin,
      targets: [object(object(target.operator).deployment).origin],
      workerVersionId: v0,
      sourceCommit,
      packageVersion: "0.1.0",
      assetManifestSha256: preparedReceipt.assetManifestSha256,
      configSha256: preparedReceipt.configSha256,
    },
    read,
    server.transport,
  );
  const checkpointDirectory = resolve(evidenceRoot, "application-recovery");
  const beforePath = resolve(checkpointDirectory, "application-before.json");
  // Synthetic public canary DTOs qualify only this local coordinator protocol.
  const targetBackend = {
    kind: "executor" as const,
    executorId: "offline-executor",
    generation: 1,
  };
  const publicBefore: ApplicationRecoveryBefore = {
    schemaVersion: 1,
    candidateSha256: manifestHash,
    sourceCommit,
    deploymentId: d0,
    workerVersionId: v0,
    capturedAt: new Date().toISOString(),
    agentId: "original-agent",
    conversationId: "original-conversation",
    requestId: "original-request",
    jobId: "original-job",
    admission: {
      operationId: "send-operation",
      taskId: "original-task",
      messageId: "original-message",
      revision: "r1",
      eventSeq: 1,
    },
    approval: {
      approvalId: "original-approval",
      jobId: "original-job",
      agentId: "original-agent",
      conversationId: "original-conversation",
      requestingPrincipalId: "original-principal",
      version: 1,
      state: "pending",
      operation: {
        operationId: "dispatch-operation",
        operationDigest: sha256("dispatch"),
        tool: "shell",
        arguments: { command: "echo seed1010-recovery-no-start" },
        workspaceId: "original-workspace",
        baseRevision: "r1",
        target: targetBackend,
        trust: "host",
        capabilities: ["shell"],
        policyVersion: 1,
        grantVersion: 1,
        expiresAt: Date.now() + 600_000,
      },
    },
    target: targetBackend,
    eventThrough: 1,
    eventPrefixSha256: sha256("retained-event-prefix"),
    snapshotSha256: sha256("snapshot"),
    workspace: {
      binding: {
        workspaceId: "original-workspace",
        bindingVersion: 1,
        revision: "r1",
        manifestHash: sha256("manifest"),
        config: { kind: "computer" },
        availability: "available",
      },
      files: [{ path: "canary.txt", size: 6, sha256: sha256("canary") }],
    },
  };
  await saveJson(beforePath, publicBefore);
  const beforeBytes = await regularBytes(beforePath);
  const input: RecoveryInput = {
    candidatePath: manifestPath,
    candidateSha256: manifestHash,
    sourceCommit,
    preparedDirectory: prepared,
    target,
    before: beforeIdentity,
    operationId,
    journalDirectory,
    checkpointDirectory,
    beforeCheckpoint: {
      path: beforePath,
      size: beforeBytes.length,
      mode: 0o600,
      sha256: sha256(beforeBytes),
    },
  };
  const ports: RecoveryPorts = {
    read,
    publicTransport: server.transport,
    preparedVerifier: fixturePreparedVerifier(input),
    wrangler: {
      async run(request) {
        // Both write intents must be real, durable and exclusive before entering this effect port.
        const intent = object(await readJson(resolve(input.journalDirectory, "intent.json")));
        const operationId = String(intent.operationId);
        assert.equal(intent.candidateSha256, manifestHash);
        assert.equal(intent.beforeCheckpointSha256, input.beforeCheckpoint.sha256);
        const upload = request.args[1] === "upload";
        await regularBytes(
          resolve(
            input.journalDirectory,
            upload ? "upload-attempt.json" : "deployment-attempt.json",
          ),
        );
        assert.equal(request.cwd, prepared);
        assert.equal(request.deploymentAuth, true);
        assert.equal(request.input, undefined);
        assert.equal(request.outputFile, undefined);
        calls.push(request.args);
        if (upload) {
          assert.deepEqual(request.args, [
            "versions",
            "upload",
            "--config",
            resolve(prepared, "wrangler.json"),
            "--tag",
            `fortipi-recovery-${operationId}`,
          ]);
          annotation = `fortipi-recovery-${operationId}`;
          if (fault !== "same" && fault !== "upload-absent")
            ids = [v1, ...(fault === "latest" ? [other] : []), v0];
          if (fault === "ambiguous-upload") {
            unavailable = true;
            throw new Error("synthetic-runner-secret-do-not-retain");
          }
          if (fault === "upload-absent") throw new Error("uncertain-not-observed");
        } else {
          assert.deepEqual(request.args, [
            "versions",
            "deploy",
            `${v1}@100%`,
            "--config",
            resolve(prepared, "wrangler.json"),
            "--durable-objects-code-update-mode",
            "immediate",
            "--yes",
          ]);
          active = v1;
          deploymentId = d1;
          if (fault === "ambiguous-deploy") {
            unavailable = true;
            throw new Error("synthetic-runner-secret-do-not-retain");
          }
        }
        return "synthetic-untrusted-stdout-do-not-retain";
      },
    },
  };
  return {
    input,
    ports,
    transport: server.transport,
    publicBefore,
    evidenceRoot,
    calls,
    close: server.close,
    reconnect() {
      unavailable = false;
    },
    unrelated() {
      ids.unshift(other);
    },
    wrongActive() {
      active = v0;
    },
  };
}

type Fixture = Awaited<ReturnType<typeof fixture>>;
async function afterFile(f: Fixture, operation: ConfirmedPlatformRecovery) {
  const value: ApplicationRecoveryAfter = {
    schemaVersion: 1,
    candidateSha256: manifestHash,
    sourceCommit,
    beforeCheckpointSha256: f.input.beforeCheckpoint.sha256,
    workerVersionId: operation.after.workerVersionId,
    originalTaskId: f.publicBefore.admission.taskId,
    originalJobId: f.publicBefore.jobId,
    originalReceiptRetained: true,
    originalEventPrefixSha256: f.publicBefore.eventPrefixSha256,
    actualWorkspaceHashes: f.publicBefore.workspace.files,
    continuation: "public-approval-rejection",
    taskState: "completed",
    executionIdentityAbsentBeforeAndAfter: true,
    checkedAt: new Date().toISOString(),
  };
  const path = resolve(f.input.checkpointDirectory, "application-after.json");
  await saveJson(path, value);
  const bytes = await regularBytes(path);
  return { path, size: bytes.length, mode: 0o600, sha256: sha256(bytes) };
}

/** Controlled source protocol check. Candidate authentication and the full live
 * child are substituted at their already separate boundaries. Actual outer
 * guards, installed hashes/pins, provider helpers, histories and ZIP reader run.
 * No real Actions, Cloudflare operation or public continuation is claimed. */
async function controlled() {
  const nativeFetch = fetch;
  const ordinaryEnvironment = process.env;
  let closeFixture: (() => Promise<void>) | undefined;
  let originalZip: Awaited<ReturnType<typeof directoryArchive>> | undefined;
  let integratedZip: Awaited<ReturnType<typeof directoryArchive>> | undefined;
  const assertMethods = new Map<string, unknown>();
  try {
    await preparePackages();
    observePhase("fixture");
    const f = await fixture();
    closeFixture = f.close;
    await saveJson(resolve(f.evidenceRoot, "prepared-recovery.json"), {
      schemaVersion: 1,
      operationId: f.input.operationId,
      deployment: f.input.before,
      canary: f.publicBefore,
      before: f.input.beforeCheckpoint,
    });
    const performedProvider = await recoverProvider({ ...f.input, mode: "perform" }, f.ports);
    const verifiedProvider = await recoverProvider(
      {
        ...f.input,
        mode: "verify-existing",
        retainedTransitionSha256: performedProvider.transitionSha256,
      },
      f.ports,
    );
    const c = retainedCandidate;
    observePhase("consumer");
    const installedFixture = await installCandidate(manifestPath, resolve(root, "installed"));
    const consumer = installedFixture.consumer;
    const cliRoot = resolve(consumer, "node_modules", `@${c.scope}/fortipi-cli`);
    observePhase("setup");
    const installedWranglerUrl = pathToFileURL(resolve(cliRoot, "dist/wrangler.js"));
    observePhase("setup-wrangler-import");
    const actualWrangler = await import(installedWranglerUrl.href);
    observePhase("setup-wrangler-mock");
    mock.module(installedWranglerUrl, {
      cache: true,
      exports: { ...actualWrangler, wrangler: f.ports.wrangler },
    });
    const installationPath = resolve(root, "installation.json");
    observePhase("setup-installation");
    await saveJson(installationPath, {
      schemaVersion: 1,
      directory: await realpath(root),
      consumer: await realpath(consumer),
      prepared,
      target,
      candidatePath: manifestPath,
      candidateSha256: manifestHash,
      cliBin: resolve(cliRoot, "dist/bin.js"),
    });
    const deploymentPath = resolve(root, "deployment.json");
    observePhase("setup-deployment");
    await saveJson(deploymentPath, f.input.before);
    const cli = {
      workerName: f.input.before.workerName,
      origin: f.input.before.origin,
      targets: [f.input.before.origin],
      workerVersionId: v0,
      sourceCommit,
      packageVersion: c.version,
      assetManifestSha256: c.assetManifestSha256,
      configSha256: preparedReceipt.configSha256,
    };
    await saveJson(`${deploymentPath}.cli.json`, cli);
    await saveJson(resolve(f.evidenceRoot, "provider-checkpoint.json"), {
      schemaVersion: 1,
      mode: "perform",
      original: f.input.before,
      current: performedProvider.current,
      currentReceipt: { ...cli, workerVersionId: performedProvider.current.workerVersionId },
      perform: performedProvider,
    });
    const originalBytes = await readFile(deploymentPath);
    const originalCli = await readFile(`${deploymentPath}.cli.json`);
    const workflow = await readFile(resolve(repository, ".github/workflows/deploy.yml"));
    const ciWorkflow = await readFile(resolve(repository, ".github/workflows/ci.yml"));
    const proofsPath = resolve(root, "proofs.json");
    // Synthetic completed CI facts exercise the real producer/ZIP reader. They
    // deliberately do not satisfy the separate detailed infrastructure oracle.
    const integratedDirectory = resolve(root, "proofs/integrated/payload");
    observePhase("setup-integrated-files");
    for (const id of integratedClaims) {
      const claimPath = resolve(integratedDirectory, `claims/${id}.json`);
      await saveJson(claimPath, {
        id,
        outcome: "pass",
        identity: { sourceCommit, candidateSha256: manifestHash },
        observation: { fixture: "outer source protocol only" },
      });
      await chmod(claimPath, 0o644);
    }
    observePhase("setup-integrated-inventory");
    const integratedFiles = await inventory(integratedDirectory);
    const integratedGate: GateReceipt = {
      schemaVersion: 1,
      kind: "integrated",
      candidateSha256: manifestHash,
      sourceCommit,
      scope: c.scope,
      checkedAt: new Date().toISOString(),
      producer: {
        workflowPath: ".github/workflows/ci.yml",
        workflowSha256: sha256(ciWorkflow),
        workflowId: 11,
        runId: 61,
        runAttempt: 1,
      },
      platforms: [],
      deployments: [],
      files: integratedFiles,
      claims: integratedClaims.map((id) => {
        const result = integratedFiles.find((file) => file.path === `claims/${id}.json`);
        assert.ok(result);
        return { id, outcome: "pass", result };
      }),
    };
    await saveJson(resolve(integratedDirectory, "gate.json"), integratedGate);
    observePhase("setup-integrated-archive");
    integratedZip = await directoryArchive(integratedDirectory);
    const integratedReference: ArtifactReference = {
      runId: 61,
      runAttempt: 1,
      artifactId: 63,
      artifactName: `integrated-${sourceCommit}-${c.scope}-61-1`,
      artifactDigest: `sha256:${sha256(integratedZip.bytes)}`,
      candidateSha256: manifestHash,
    };
    observePhase("setup-proof-index");
    await saveJson(proofsPath, {
      schemaVersion: 1,
      candidateArtifact: integratedReference,
      proofs: [{ artifact: integratedReference, directory: integratedDirectory }],
    });
    let integratedDownloads = 0;
    let originalReference: ArtifactReference | undefined;
    let childCalls = 0;
    let childMode = "normal";
    let copiedRecords: string[] = [];
    let privateRecords: string[] = [];
    let cloudReads = 0;
    let authorityFault = "";
    let credentialReads = 0;
    const secrets = new Set([
      "CLOUDFLARE_ACCOUNT_ID",
      "CLOUDFLARE_API_TOKEN",
      "FORTIPI_ADMIN_TOKEN",
    ]);
    const frame = {
      GITHUB_ACTIONS: "true",
      GITHUB_TOKEN: "",
      NPM_TOKEN: "",
      GITHUB_REPOSITORY: REPOSITORY,
      GITHUB_REPOSITORY_ID: String(REPOSITORY_ID),
      GITHUB_REF: "refs/heads/main",
      GITHUB_EVENT_NAME: "workflow_dispatch",
      GITHUB_SHA: sourceCommit,
      GITHUB_WORKFLOW_REF: `${REPOSITORY}/.github/workflows/deploy.yml@refs/heads/main`,
      GITHUB_JOB: "operate",
      GITHUB_RUN_ID: "91",
      GITHUB_RUN_ATTEMPT: "1",
      RUNNER_NAME: "GitHub Actions 1",
      RUNNER_ENVIRONMENT: "github-hosted",
      RUNNER_OS: "Linux",
      OPERATION: "deploy",
      SOURCE_SHA: sourceCommit,
      EXPECTED_TAG: c.tag,
      RELEASE_VERSION: c.version,
      RELEASE_SCOPE: c.scope,
      CONFIRM: `deploy ${c.tag} ${sourceCommit} ${c.scope} final-v0.1-control-cutover`,
      FORTIPI_ADMIN_TOKEN: admin,
      FORTIPI_CURRENT_DEVICE_JOB_PATH: resolve(root, "current-device-job.json"),
    };
    await saveJson(frame.FORTIPI_CURRENT_DEVICE_JOB_PATH, {
      producer: {
        workflowPath: ".github/workflows/deploy.yml",
        workflowSha256: sha256(workflow),
        workflowId: 71,
        runId: Number(frame.GITHUB_RUN_ID),
        runAttempt: Number(frame.GITHUB_RUN_ATTEMPT),
      },
      job: {
        id: 72,
        name: "operate",
        runnerId: 73,
        runnerName: frame.RUNNER_NAME,
        labels: ["ubuntu-24.04"],
        startedAt: new Date().toISOString(),
        completedAt: null,
      },
      checkedAt: new Date().toISOString(),
    });
    Object.assign(process.env, frame);
    process.env = new Proxy(ordinaryEnvironment, {
      get(value, key) {
        if (typeof key === "string" && secrets.has(key)) credentialReads++;
        return Reflect.get(value, key);
      },
      set(value, key, next) {
        value[String(key)] = String(next);
        return true;
      },
    });
    globalThis.fetch = async (input, options) => {
      const url = new URL(input instanceof Request ? input.url : String(input));
      if (url.hostname === "127.0.0.1") return nativeFetch(input, options);
      if (url.hostname === "api.cloudflare.com") {
        cloudReads++;
        assert.equal(
          new Headers(options?.headers).get("authorization"),
          "Bearer synthetic-cf-only",
        );
        assert.equal(options?.method ?? "GET", "GET");
        const path = url.pathname.replace(`/client/v4/accounts/${"a".repeat(32)}`, "") + url.search;
        return Response.json({ success: true, result: await f.ports.read(path) });
      }
      if (url.hostname.endsWith(".workers.dev")) return f.transport(input, options);
      if (url.hostname === "fixture.blob.core.windows.net") {
        if (url.pathname === "/integrated.zip") {
          assert.ok(integratedZip);
          assert.ok(!new Headers(options?.headers).has("authorization"));
          integratedDownloads++;
          return new Response(Uint8Array.from(integratedZip.bytes));
        }
        assert.ok(originalZip);
        return new Response(Uint8Array.from(originalZip.bytes));
      }
      assert.equal(url.hostname, "api.github.com");
      const path = url.pathname + url.search;
      const now = Date.now();
      const base = `/repos/${REPOSITORY}`;
      const original =
        path.includes("/runs/81") ||
        path.includes("/workflows/71") ||
        path.includes("/artifacts/83");
      const integrated =
        path.includes("/runs/61") ||
        path.includes("/artifacts/63") ||
        path.includes("/workflows/11") ||
        path.includes("/.github/workflows/ci.yml");
      const historical = original || integrated;
      const runId = integrated ? 61 : original ? 81 : 91;
      const producerId = integrated ? 11 : original ? 71 : 21;
      if (path.endsWith("/zip"))
        return Response.redirect(
          `https://fixture.blob.core.windows.net/${integrated ? "integrated" : "original"}.zip`,
          302,
        );
      if (path === base) return Response.json({ id: REPOSITORY_ID, full_name: REPOSITORY });
      if (path.endsWith("/git/ref/heads/main"))
        return Response.json({ object: { sha: sourceCommit } });
      if (path.includes("/git/matching-refs/")) return Response.json([]);
      if (path.includes("/contents/"))
        return Response.json({
          encoding: "base64",
          content: (integrated ? ciWorkflow : workflow).toString("base64"),
        });
      if (path.includes("/actions/workflows/"))
        return Response.json({
          id: producerId,
          path: integrated ? ".github/workflows/ci.yml" : ".github/workflows/deploy.yml",
          state: "active",
        });
      if (path.includes("/jobs?")) {
        const names = integrated
          ? ["policy-and-integration"]
          : original
            ? deviceProducerJobs
            : ["operate"];
        return Response.json({
          total_count: names.length,
          jobs: names.map((name, index) => ({
            id: 101 + index,
            run_id: runId,
            head_sha: sourceCommit,
            name,
            status: historical
              ? "completed"
              : authorityFault === "failed-job"
                ? "completed"
                : "in_progress",
            conclusion: historical ? "success" : null,
            started_at: new Date(now - 5000).toISOString(),
            completed_at: new Date(now - 1000).toISOString(),
          })),
        });
      }
      if (path.endsWith("/actions/artifacts/83")) {
        assert.ok(originalReference);
        return Response.json({
          id: 83,
          name: originalReference.artifactName,
          digest: originalReference.artifactDigest,
          expired: false,
          created_at: new Date(now - 2000).toISOString(),
          expires_at: new Date(now + 60000).toISOString(),
          workflow_run: {
            id: 81,
            repository_id: REPOSITORY_ID,
            head_repository_id: REPOSITORY_ID,
            head_sha: sourceCommit,
            head_branch: "main",
          },
        });
      }
      if (path.endsWith("/actions/artifacts/63"))
        return Response.json({
          id: 63,
          name: integratedReference.artifactName,
          digest: integratedReference.artifactDigest,
          expired: false,
          created_at: new Date(now - 2000).toISOString(),
          expires_at: new Date(now + 60000).toISOString(),
          workflow_run: {
            id: 61,
            repository_id: REPOSITORY_ID,
            head_repository_id: REPOSITORY_ID,
            head_sha: sourceCommit,
            head_branch: "main",
          },
        });
      assert.ok(path.includes("/actions/runs/"), "Unexpected controlled API route");
      return Response.json({
        id: runId,
        workflow_id: producerId,
        run_attempt: authorityFault === "superseded" ? 2 : 1,
        head_sha:
          integrated && authorityFault === "integrated-source" ? "f".repeat(40) : sourceCommit,
        head_branch: "main",
        event: integrated ? "push" : "workflow_dispatch",
        status: historical ? "completed" : "in_progress",
        conclusion: historical ? "success" : null,
        repository: { id: REPOSITORY_ID },
        head_repository: { id: REPOSITORY_ID },
        path: integrated ? ".github/workflows/ci.yml" : ".github/workflows/deploy.yml",
        run_started_at: new Date(now - 10000).toISOString(),
        updated_at: new Date(now - 1000).toISOString(),
      });
    };
    let selectionCalls = 0;
    let refuseSelection = false;
    const selectionMarker = Object.freeze({ source: "controlled-selection-authenticator" });
    const evidence: typeof prepare.runEvidence = async (
      mode,
      candidatePath,
      fixturePath,
      out,
      deployment,
      recovery,
      _devices,
      selection,
    ) => {
      childCalls++;
      if (recovery?.coordinator.mode === "verify-existing") {
        const retainedSelection = object(selection);
        assert.equal(retainedSelection.source, selectionMarker.source);
        assert.ok(Array.isArray(retainedSelection.originalLiveClaims));
        assert.ok(
          retainedSelection.originalLiveClaims.every((claim) => object(claim).outcome === "pass"),
        );
        assert.equal(retainedSelection.releaseLedger, undefined);
      } else
        assert.equal(
          selection,
          selectionMarker,
          "Authenticated selection reaches the perform child unchanged",
        );
      assert.equal(mode, "live");
      assert.equal(candidatePath, manifestPath);
      assert.equal(fixturePath, resolve(repository, "tests/clients/fixtures/local.json"));
      assert.ok(deployment && recovery);
      observeAwait("child-setup", "enter");
      await mkdir(out, { mode: 0o700 });
      const startup = await readJson(deployment);
      observeAwait("child-setup", "exit");
      if (recovery.coordinator.mode === "perform" && childMode === "normal") {
        observeAwait("checkpoint-setup", "enter");
        await mkdir(recovery.checkpointDirectory, { mode: 0o700 });
        const beforePath = resolve(recovery.checkpointDirectory, "application-before.json");
        await saveJson(beforePath, f.publicBefore);
        const bytes = await regularBytes(beforePath);
        const before = { path: beforePath, size: bytes.length, mode: 0o600, sha256: sha256(bytes) };
        f.input.journalDirectory = resolve(out, "provider-recovery");
        f.input.beforeCheckpoint = before;
        observeAwait("checkpoint-setup", "exit");
        observePhase("perform");
        const result = await recovery.coordinator.bridge.perform(before);
        assert.equal(result.status, "operation-confirmed");
        if (result.status !== "operation-confirmed") throw Error("Controlled perform unavailable");
        f.input.checkpointDirectory = recovery.checkpointDirectory;
        f.input.beforeCheckpoint = before;
        const after = await afterFile(f, result);
        assert.equal((await recovery.coordinator.bridge.finish(after)).status, "qualified");
        assert.deepEqual(startup, f.input.before);
      } else if (recovery.coordinator.mode === "verify-existing") {
        observePhase("readonly");
        observeAwait("cached-bridge", "enter");
        const result = await recovery.coordinator.bridge.verifyExisting();
        observeAwait("cached-bridge", "exit");
        assert.equal(result.status, "lineage-confirmed");
        if (result.status !== "lineage-confirmed") throw Error("Controlled original unavailable");
        assert.deepEqual(startup, result.current, "Child must receive the exact fresh timestamp");
        copiedRecords = [result.before.path, result.after.path];
        assert.deepEqual(
          copiedRecords,
          [
            resolve(recovery.checkpointDirectory, "application-before.json"),
            resolve(recovery.checkpointDirectory, "application-after.json"),
          ],
          "Exact ec6 child path contract before any public read",
        );
        // This in-process observer sees the frozen parent cache before IPC serialization.
        assert.ok(
          Object.isFrozen(result) &&
            Object.isFrozen(result.before) &&
            Object.isFrozen(result.after),
        );
        for (const [index, record] of [result.before, result.after].entries()) {
          const bytes = await regularBytes(record.path);
          const original = await regularBytes(
            resolve(
              root,
              "proofs/original/payload/claims/application-recovery",
              index === 0 ? "application-before.json" : "application-after.json",
            ),
          );
          assert.deepEqual(bytes, original);
          assert.equal(bytes.length, record.size);
          assert.equal(sha256(bytes), record.sha256);
          assert.equal((await lstat(record.path)).mode & 0o777, record.mode);
          assert.equal(record.mode, 0o600);
        }
      }
      const claimPath = resolve(out, "claims/platform-recovery.json");
      if (childMode !== "omit-phases") {
        await saveJson(claimPath, {
          id: "platform-recovery",
          outcome: "pass",
          observation: { fixture: "controlled original live claim" },
        });
        await chmod(claimPath, 0o644);
      }
      const files = await inventory(out);
      const result = files.find((file) => file.path === "claims/platform-recovery.json");
      assert.ok(result || childMode === "omit-phases");
      // Synthetic child metadata only, used solely to observe inventory timing.
      const gate = {
        schemaVersion: 1,
        kind: "live",
        candidateSha256: manifestHash,
        sourceCommit,
        scope: c.scope,
        producer: await prepare.evidenceProducer(repository, c, "live"),
        checkedAt: new Date().toISOString(),
        deployments: [startup],
        files,
        claims: result ? [{ id: "platform-recovery", outcome: "pass", result }] : [],
        platforms: [],
      };
      await saveJson(resolve(out, "gate.json"), gate);
      if (childMode === "tamper-local")
        await writeFile(
          resolve(integratedDirectory, "claims/infrastructure-boundaries.json"),
          `${canonicalJson({ id: "infrastructure-boundaries", outcome: "pass", observation: { substituted: true } })}\n`,
        );
      // The child callback is returning; outer disposal/authentication and payload checks remain.
      observeAwait("post-child", "enter");
    };
    observePhase("setup-prepare-mock");
    mock.module(new URL("../../prepare-release.ts", import.meta.url), {
      cache: true,
      exports: {
        ...prepare,
        runEvidence: evidence,
        // The fixture install already verified the real archives. Leave the
        // metadata, job handoff and installed-byte checks active on each reload.
        loadCandidateFromAuthenticatedDigest: async (path: string, candidateSha256: string) => {
          assert.equal(path, manifestPath);
          assert.equal(candidateSha256, manifestHash);
          return { candidate: c, hash: manifestHash, directory: dirname(manifestPath) };
        },
      },
    });
    const readerUrl = new URL("../../application-recovery-existing.ts", import.meta.url);
    observePhase("setup-reader-import");
    const originalReader = (await import(
      readerUrl.href
    )) as typeof import("../../application-recovery-existing.ts");
    observePhase("setup-reader-mock");
    mock.module(readerUrl, {
      cache: true,
      exports: {
        ...originalReader,
        createExistingApplicationRecoveryCoordinator(
          ...args: Parameters<typeof originalReader.createExistingApplicationRecoveryCoordinator>
        ) {
          const reader = originalReader.createExistingApplicationRecoveryCoordinator(...args);
          return {
            ...reader,
            async verifyExisting() {
              observeAwait("original-reader", "enter");
              const result = await reader.verifyExisting();
              observeAwait("original-reader", "exit");
              if (result.status === "lineage-confirmed")
                privateRecords = [result.before.path, result.after.path];
              return result;
            },
          };
        },
      },
    });
    // This outer coordinator test controls the selection authenticator, like
    // the provider/child ports above. It proves refusal order and forwarding;
    // it does not qualify real selection artifacts or LIVE selection behavior.
    const selectionUrl = new URL("../../live-selection-evidence.ts", import.meta.url);
    observePhase("setup-selection-import");
    const originalSelection = await import(selectionUrl.href);
    observePhase("setup-selection-mock");
    mock.module(selectionUrl, {
      cache: true,
      exports: {
        ...originalSelection,
        async authenticateSelectionEvidence(input: {
          loaded: { hash: string };
          deployment: DeploymentIdentity;
        }) {
          selectionCalls++;
          assert.equal(input.loaded.hash, manifestHash);
          assert.equal(input.deployment.candidateSha256, manifestHash);
          if (refuseSelection) throw Error("Controlled selection authentication refusal");
          return selectionMarker;
        },
      },
    });
    observePhase("setup-outer-import");
    const { runLiveRecoveryEvidence } = await import("../../live-recovery-evidence.ts");
    // The outer privacy boundary intentionally hides causes. In this controlled
    // subprocess, retain only assertion method + allowlisted source locations.
    const failures: { method: string; frames: string[] }[] = [];
    for (const method of ["equal", "deepEqual", "ok"] as const) {
      const original = assert[method];
      assertMethods.set(method, original);
      // Do not use mock.method here: its call history retains every assertion
      // argument, including large package buffers from this controlled setup.
      Reflect.set(assert, method, (...args: unknown[]) => {
        try {
          return Reflect.apply(original, assert, args);
        } catch (error) {
          const frames = [
            ...(new Error().stack ?? "").matchAll(
              /\/(?:verify-release-gates|application-recovery-existing|live-recovery-evidence|application-recovery-checkpoints|platform-recovery|live-infrastructure-local)\.ts:\d+:\d+/g,
            ),
          ]
            .map((match) => match[0].slice(1))
            .slice(0, 4);
          failures.push({ method, frames });
          if (failures.length > 4) failures.shift();
          throw error;
        }
      });
    }
    const successful = async (
      input: Parameters<typeof runLiveRecoveryEvidence>[0],
      observer: Parameters<typeof runLiveRecoveryEvidence>[1] = observeAwait,
    ) => {
      failures.length = 0;
      try {
        return await runLiveRecoveryEvidence(input, observer);
      } catch (error) {
        process.stderr.write(
          `${JSON.stringify({ diagnostic: "controlled-recovery-assertion", failures: failures.slice(-4) })}\n`,
        );
        throw error;
      }
    };
    const common = {
      candidatePath: manifestPath,
      installationPath,
      fixture: resolve(repository, "tests/clients/fixtures/local.json"),
      deploymentPath,
      proofsPath,
      providerDirectory: f.evidenceRoot,
    };
    process.env.GITHUB_JOB = "wrong-job";
    observePhase("guard-frame");
    await assert.rejects(
      runLiveRecoveryEvidence({ ...common, out: resolve(root, "bad-frame") }),
      /unavailable/,
    );
    assert.equal(credentialReads, 0);
    assert.equal(cloudReads, 0);
    assert.equal(childCalls, 0);
    process.env.GITHUB_JOB = "operate";
    observePhase("guard-authority");
    for (const fault of ["superseded", "failed-job", "integrated-source"]) {
      authorityFault = fault;
      await assert.rejects(
        runLiveRecoveryEvidence({ ...common, out: resolve(root, fault) }),
        /unavailable/,
      );
      assert.equal(credentialReads, 0);
      assert.equal(cloudReads, 0);
      assert.equal(childCalls, 0);
    }
    authorityFault = "";
    observePhase("guard-installed");
    const installedBytes = await readFile(resolve(cliRoot, "dist/wrangler.js"));
    await chmod(resolve(cliRoot, "dist/wrangler.js"), 0o600);
    await writeFile(
      resolve(cliRoot, "dist/wrangler.js"),
      Buffer.concat([installedBytes, Buffer.from("\n")]),
    );
    await chmod(resolve(cliRoot, "dist/wrangler.js"), 0o444);
    try {
      await assert.rejects(
        runLiveRecoveryEvidence({ ...common, out: resolve(root, "bad-installed") }),
        /unavailable/,
      );
      assert.equal(credentialReads, 0);
      assert.equal(cloudReads, 0);
      assert.equal(childCalls, 0);
    } finally {
      await chmod(resolve(cliRoot, "dist/wrangler.js"), 0o600);
      await writeFile(resolve(cliRoot, "dist/wrangler.js"), installedBytes);
      await chmod(resolve(cliRoot, "dist/wrangler.js"), 0o444);
    }
    const selectionBefore = selectionCalls;
    observePhase("guard-selection");
    refuseSelection = true;
    failures.length = 0;
    await assert.rejects(
      runLiveRecoveryEvidence({ ...common, out: resolve(root, "selection-refused") }),
      /unavailable/,
    );
    assert.equal(selectionCalls, selectionBefore + 1);
    assert.equal(credentialReads, 0);
    assert.equal(cloudReads, 0);
    assert.equal(childCalls, 0);
    refuseSelection = false;
    const out = resolve(root, "claims");
    invocation = "initial-perform";
    observePhase("outer-perform");
    observeAwait("outer", "enter");
    const descriptorBytes = await regularBytes(installationPath);
    const replacement = {
      ...object(JSON.parse(descriptorBytes.toString("utf8"))),
      consumer: resolve(root, "other-consumer"),
    };
    let descriptorReplaced = false;
    const result = await successful({ ...common, out }, (step, event) => {
      observeAwait(step, event);
      if (step === "candidate-load" && event === "exit") {
        writeFileSync(installationPath, `${canonicalJson(replacement)}\n`);
        descriptorReplaced = true;
      }
    }).finally(() => writeFile(installationPath, descriptorBytes));
    assert.ok(descriptorReplaced, "The Wrangler check must use the already loaded installation");
    observeAwait("post-child", "exit");
    observeAwait("outer", "exit");
    assert.equal(
      integratedDownloads,
      2,
      "Original predecessor is authenticated before keys and again after the child",
    );
    assert.equal(f.calls.length, 2);
    const child = (await readJson(resolve(out, "gate.json"))) as GateReceipt;
    await verifyPayload(out, child.files, ["gate.json"]);
    assert.equal(result.currentReceiptPath, `${deploymentPath}.provider-version.json`);
    assert.equal(result.recoveryFactsPath, `${out}.recovery-link.json`);
    const link = object(await readJson(result.recoveryFactsPath));
    assert.deepEqual(link.childStartupObservation, f.input.before);
    assert.equal(object(link.current).workerVersionId, v1);
    assert.equal(
      link.transitionSha256,
      sha256(await readFile(resolve(out, "provider-recovery/transition.json"))),
    );
    assert.equal(
      link.proofSha256,
      sha256(await readFile(resolve(out, "provider-recovery/application-recovery.json"))),
    );
    assert.equal(link.originalCliSha256, sha256(originalCli));
    assert.equal(link.currentReceiptSha256, sha256(await readFile(result.currentReceiptPath)));
    assert.deepEqual(await readFile(deploymentPath), originalBytes);
    assert.deepEqual(await readFile(`${deploymentPath}.cli.json`), originalCli);
    assert.deepEqual(
      await readFile(resolve(out, "provider-recovery/original-deployment.cli.json")),
      originalCli,
    );
    const originalDirectory = resolve(root, "proofs/original/payload");
    await mkdir(originalDirectory, { recursive: true });
    await cp(out, resolve(originalDirectory, "claims"), { recursive: true });
    const retained: GateReceipt = {
      ...child,
      claims: child.claims.map((claim) => ({
        ...claim,
        result: { ...claim.result, path: `claims/${claim.result.path}` },
      })),
      producer: { ...child.producer, workflowId: 71, runId: 81 },
      deployments: [link.current as DeploymentIdentity],
      files: await inventory(originalDirectory),
    };
    await saveJson(resolve(originalDirectory, "gate.json"), retained);
    for (const file of await inventory(originalDirectory))
      await chmod(resolve(originalDirectory, file.path), 0o644);
    originalZip = await directoryArchive(originalDirectory);
    originalReference = {
      runId: 81,
      runAttempt: 1,
      artifactId: 83,
      artifactName: `live-${sourceCommit}-${c.scope}-81-1`,
      artifactDigest: `sha256:${sha256(originalZip.bytes)}`,
      candidateSha256: manifestHash,
    };
    const verifyProofsPath = resolve(root, "verify-proofs.json");
    await saveJson(verifyProofsPath, {
      schemaVersion: 1,
      candidateArtifact: originalReference,
      proofs: [
        { artifact: originalReference, directory: originalDirectory },
        { artifact: integratedReference, directory: integratedDirectory },
      ],
    });
    const verifyDeployment = resolve(root, "verify-deployment.json");
    await saveJson(verifyDeployment, link.current);
    await copyFile(result.currentReceiptPath, `${verifyDeployment}.cli.json`);
    const verifyProviderDirectory = resolve(root, "verify-provider");
    const verifyCheckpointDirectory = resolve(verifyProviderDirectory, "application-recovery");
    await mkdir(verifyCheckpointDirectory, { recursive: true, mode: 0o700 });
    const privateRecord = async (name: string) => {
      const path = resolve(verifyCheckpointDirectory, name);
      await writeFile(
        path,
        await regularBytes(resolve(originalDirectory, "claims/application-recovery", name)),
        { flag: "wx", mode: 0o600 },
      );
      const bytes = await regularBytes(path);
      return { path, size: bytes.length, mode: 0o600, sha256: sha256(bytes) };
    };
    const transition = verifiedProvider.transition;
    await saveJson(resolve(verifyProviderDirectory, "provider-checkpoint.json"), {
      schemaVersion: 1,
      mode: "verify-existing",
      original: link.current,
      current: verifiedProvider.current,
      currentReceipt: await readJson(`${verifyDeployment}.cli.json`),
      verifyExisting: {
        operation: {
          status: "operation-confirmed",
          before: transition.before,
          after: transition.after,
          requestedStrategy: transition.requestedStrategy,
          strategyReadBack: transition.strategyReadBack,
          reset: transition.reset,
          incarnation: transition.incarnation,
          eviction: transition.eviction,
          physicalHostLoss: transition.physicalHostLoss,
          operationEvidenceSha256: verifiedProvider.transitionSha256,
        },
        evidence: originalReference,
        before: await privateRecord("application-before.json"),
        after: await privateRecord("application-after.json"),
      },
    });
    const verifyInput = {
      ...common,
      deploymentPath: verifyDeployment,
      proofsPath: verifyProofsPath,
      providerDirectory: verifyProviderDirectory,
    };
    process.env.OPERATION = "verify";
    process.env.CONFIRM = `verify ${c.tag} ${sourceCommit} ${c.scope}`;
    const originalFiles = await inventory(originalDirectory);
    invocation = "positive";
    observeAwait("outer", "enter");
    const verified = await successful({ ...verifyInput, out: resolve(root, "verify-claims") });
    observeAwait("post-child", "exit");
    observeAwait("outer", "exit");
    assert.equal(f.calls.length, 2, "Verification must have no provider effects");
    assert.equal(integratedDownloads, 4);
    assert.equal(copiedRecords.length, 2);
    for (const path of copiedRecords) assert.equal((await lstat(path)).mode & 0o777, 0o600);
    assert.equal(
      privateRecords.length,
      0,
      "Application verification cannot invoke the provider reader",
    );
    for (const name of ["application-before.json", "application-after.json"]) {
      const path = resolve(verifyCheckpointDirectory, name);
      assert.ok(!copiedRecords.includes(path));
      assert.equal((await lstat(path)).mode & 0o777, 0o600);
    }
    assert.deepEqual(await inventory(originalDirectory), originalFiles);
    const verifiedLink = object(await readJson(verified.recoveryFactsPath));
    assert.deepEqual(verifiedLink.childStartupObservation, verifiedLink.current);
    assert.equal(verifiedLink.transitionSha256, link.transitionSha256);
    assert.equal(verifiedLink.proofSha256, link.proofSha256);
    const verifyGate = (await readJson(resolve(root, "verify-claims/gate.json"))) as GateReceipt;
    await verifyPayload(resolve(root, "verify-claims"), verifyGate.files, ["gate.json"]);
    const localResultPath = resolve(integratedDirectory, "claims/infrastructure-boundaries.json");
    const localResult = await readFile(localResultPath);
    const tamperDeployment = resolve(root, "tamper-deployment.json");
    await copyFile(verifyDeployment, tamperDeployment);
    await copyFile(`${verifyDeployment}.cli.json`, `${tamperDeployment}.cli.json`);
    childMode = "tamper-local";
    try {
      invocation = "tamper";
      observeAwait("outer", "enter");
      await assert.rejects(
        runLiveRecoveryEvidence({
          ...verifyInput,
          deploymentPath: tamperDeployment,
          out: resolve(root, "tampered-local"),
        }),
        /unavailable/,
      );
      // Exit means the existing expected-refusal assertion completed, not qualification.
      observeAwait("post-child", "exit");
      observeAwait("outer", "exit");
      assert.equal(f.calls.length, 2, "Changed predecessor cannot cause a provider write");
      assert.equal(
        integratedDownloads,
        6,
        "The changed payload must be refused by post-child authentication",
      );
      assert.equal(object(object(await readJson(localResultPath)).observation).substituted, true);
      await assert.rejects(lstat(resolve(root, "tampered-local.recovery-link.json")), {
        code: "ENOENT",
      });
    } finally {
      await writeFile(localResultPath, localResult);
    }
    process.env.OPERATION = "deploy";
    process.env.CONFIRM = frame.CONFIRM;
    childMode = "omit-phases";
    invocation = "omitted";
    const incomplete = resolve(root, "incomplete");
    observeAwait("outer", "enter");
    await assert.rejects(runLiveRecoveryEvidence({ ...common, out: incomplete }), /unavailable/);
    observeAwait("post-child", "exit");
    observeAwait("outer", "exit");
    assert.deepEqual(object(await readJson(resolve(incomplete, "gate.json"))).claims, []);
    await assert.rejects(lstat(`${incomplete}.recovery-link.json`), { code: "ENOENT" });
    assert.equal(f.calls.length, 2, "Missing phases cannot invent another provider operation");
    process.stdout.write(
      "Controlled outer perform/verify, immutable inventory, pre-credential guards and incomplete-phase refusal passed.\n",
    );
  } catch (error) {
    observePhase(lastPhase, "caught");
    throw error;
  } finally {
    observePhase("cleanup");
    process.env = ordinaryEnvironment;
    globalThis.fetch = nativeFetch;
    for (const [method, original] of assertMethods) Reflect.set(assert, method, original);
    mock.restoreAll();
    observePhase("cleanup-original-zip");
    await originalZip?.close();
    observePhase("cleanup-integrated-zip");
    await integratedZip?.close();
    observePhase("cleanup-server");
    await closeFixture?.();
    observePhase("cleanup-tree");
    if (root) await discard(root);
    observePhase("cleanup-complete");
  }
}

function reportChildTrace(stdout: unknown) {
  try {
    for (const line of liveRecoveryTraceLines(stdout)) writeSync(2, `${line}\n`);
  } catch {
    /* Diagnostics cannot replace the test result. */
  }
}

async function installedMemberFixture(t: TestContext, entries: FileRecord[]) {
  const consumer = await temporary("fortipi-installed-member-");
  t.after(() => discard(consumer));
  const c = candidate();
  const pkg = c.packages.find(({ sourceName }) => sourceName === "fortipi-contract");
  assert.ok(pkg);
  pkg.entries = entries;
  const modules = resolve(consumer, "node_modules");
  const scope = resolve(modules, `@${c.scope}`);
  const contract = resolve(scope, "fortipi-contract");
  await mkdir(contract, { recursive: true });
  for (const file of entries)
    await writeFile(resolve(contract, file.path), "data", { mode: 0o444 });
  for (const dir of [contract, scope, modules]) await chmod(dir, 0o555);
  const { installedRecoveryWrangler } = await import("../../live-recovery-evidence.ts");
  // Refusal fixtures deliberately have no CLI package or provider port.
  return {
    contract,
    verify: () =>
      installedRecoveryWrangler(
        {
          candidate: c,
          consumer,
          prepared: consumer,
          cliBin: resolve(scope, "fortipi-cli/dist/bin.js"),
        },
        "0".repeat(32),
      ),
  };
}

const installedRecord = (path: string): FileRecord => ({
  path,
  mode: 0o644,
  size: 4,
  sha256: sha256("data"),
});

if (process.argv.includes("--controlled-recovery")) {
  await controlled();
} else {
  test("installed members drain held descriptors and refuse in traversal order", {
    timeout: 10_000,
  }, async (t) => {
    const entries = ["first", "fast", "c", "d", "e", "f", "g", "h", "next"].map(installedRecord);
    const [first] = entries;
    assert.ok(first);
    first.sha256 = sha256("else");
    const fixture = await installedMemberFixture(t, entries);
    const open = fs.open;
    const events = new EventEmitter();
    const release = Promise.withResolvers<void>();
    const visited = new Set<string>();
    const closed = new Set<string>();
    const hook = t.mock.method(fs, "open", async (...args: Parameters<typeof fs.open>) => {
      const handle = await open(...args);
      const path = String(args[0]);
      if (dirname(path) !== fixture.contract) return handle;
      visited.add(path);
      const close = handle.close.bind(handle);
      t.mock.method(handle, "close", async () => {
        await close();
        closed.add(path);
        if (path === resolve(fixture.contract, "fast")) events.emit("fast-closed");
      });
      const read = handle.read.bind(handle);
      if (path === resolve(fixture.contract, "first")) {
        t.mock.method(handle, "read", async (...args: Parameters<typeof handle.read>) => {
          events.emit("held");
          await release.promise;
          return read(...args);
        });
      } else if (path === resolve(fixture.contract, "fast")) {
        t.mock.method(handle, "read", async () => {
          throw new Error("Faster later refusal");
        });
      }
      return handle;
    });
    syncBuiltinESMExports();
    const both = Promise.all([
      once(events, "held", { signal: t.signal }),
      once(events, "fast-closed", { signal: t.signal }),
    ]);
    let settled = false;
    const outcome = fixture
      .verify()
      .then(
        () => undefined,
        (error: unknown) => error,
      )
      .finally(() => {
        settled = true;
      });
    try {
      await both;
      await setImmediate();
      assert.equal(settled, false, "A later refusal must not outrun an open earlier descriptor");
    } finally {
      release.resolve();
      await outcome;
      hook.mock.restore();
      syncBuiltinESMExports();
    }
    const error = await outcome;
    assert.ok(error instanceof Error);
    assert.match(error.message, /Installed artifact digest/);
    assert.equal(visited.size, 8);
    assert.ok(!visited.has(resolve(fixture.contract, "next")));
    assert.deepEqual(closed, visited, "Every started descriptor must close before refusal");
  });

  test("installed member checks attest expected mode, exact size, digest and the opened descriptor", async (t) => {
    const member = installedRecord("member");
    const entries = [member, installedRecord("same-bytes")];
    const fixture = await installedMemberFixture(t, entries);
    const path = resolve(fixture.contract, member.path);
    await chmod(path, 0o644);
    await assert.rejects(fixture.verify(), /Writable installed artifact/);
    await chmod(path, 0o444);
    entries[0] = { ...member, mode: 0o755 };
    await assert.rejects(fixture.verify(), /Installed artifact executable mode/);
    entries[0] = member;
    const replaceBytes = async (data: string) => {
      await chmod(path, 0o644);
      await writeFile(path, data);
      await chmod(path, 0o444);
    };
    await replaceBytes("longer");
    await assert.rejects(fixture.verify(), /Installed artifact size/);
    await replaceBytes("else");
    const changed = await lstat(path);
    assert.equal(changed.mode & 0o777, 0o444);
    assert.equal(changed.size, member.size);
    await assert.rejects(fixture.verify(), /Installed artifact digest/);
    await replaceBytes("data");

    for (const fault of ["identity", "open-mode", "read-mode"] as const) {
      const open = fs.open;
      let readStarted = false;
      const hook = t.mock.method(
        fs,
        "open",
        async (...[name, ...options]: Parameters<typeof fs.open>) => {
          if (name !== path) return open(name, ...options);
          const target = fault === "identity" ? resolve(fixture.contract, "same-bytes") : path;
          const handle = await open(target, ...options);
          if (fault === "open-mode") await handle.chmod(0o644);
          const read = handle.read.bind(handle);
          t.mock.method(handle, "read", async (...args: Parameters<typeof handle.read>) => {
            readStarted = true;
            const result = await read(...args);
            if (fault === "read-mode" && result.bytesRead) await handle.chmod(0o644);
            return result;
          });
          return handle;
        },
      );
      syncBuiltinESMExports();
      try {
        await assert.rejects(
          fixture.verify(),
          fault === "identity" ? /Artifact changed during open/ : /Writable installed artifact/,
        );
        assert.equal(readStarted, fault === "read-mode", "Attest the opened handle before hashing");
      } finally {
        hook.mock.restore();
        syncBuiltinESMExports();
        await chmod(path, 0o444);
      }
    }
  });

  test("trusted outer recovery preserves original receipts and child byte closure across perform/readonly verification", {
    timeout: liveRecoveryChildDeadlineMs + 20000,
  }, async () => {
    try {
      const result = await promisify(execFile)(
        process.execPath,
        ["--experimental-test-module-mocks", import.meta.filename, "--controlled-recovery"],
        {
          cwd: repository,
          env: childEnvironment(),
          // CI spent 186.5s before perform and reached its first observation at
          // 219.7s. Budget genuine preparation (~220s), the whole ordered
          // behavior sequence (~220s) and cleanup (~20s) under one hard ceiling.
          // This fixture allowance does not change product/request deadlines.
          timeout: liveRecoveryChildDeadlineMs,
          maxBuffer: 2_000_000,
        },
      );
      reportChildTrace(result.stdout);
      assert.match(result.stdout, /pre-credential guards and incomplete-phase refusal passed/);
    } catch (error) {
      if (error !== null && typeof error === "object")
        reportChildTrace(Object.getOwnPropertyDescriptor(error, "stdout")?.value);
      try {
        // Raw fd2 reaches the selected-child closed diagnostic observer even
        // when another test file prevents TAP from flushing this file's output.
        writeSync(2, `# ${liveRecoveryFailureLine(error)}\n`);
      } catch {
        /* Preserve the original child or assertion failure. */
      }
      throw error;
    }
  });
}
