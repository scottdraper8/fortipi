import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { chmod, copyFile, lstat, mkdir, mkdtemp, readdir, writeFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import { promisify } from "node:util";
import { failedWorkspaceReclaimDigest } from "../../../packages/fortipi-contract/dist/index.js";
import { applicationRecoveryProofFile } from "../../application-recovery-proof.ts";
import { repository } from "../../build-workspaces.ts";
import type { TargetDescriptor } from "../../deploy-smoke.ts";
import {
  type CutoverInventoryEntry,
  cutoverReceiptFromCustody,
  cutoverReleaseTag,
  preCutoverMigrationTag,
} from "../../live-infrastructure-identity.ts";
import { operatorFreeDecision } from "../../operator-free-plan.ts";
import { originalLiveLayout } from "../../original-live-rollout.ts";
import * as recovery from "../../post-cutover-deploy-recovery.ts";
import {
  type PhaseFProviderEvidence,
  postCutoverRecoveryId,
  recoveryCheckpointEvidenceSha256,
  recoveryProviderVersionSha256,
  verifyPhaseFWrangler,
} from "../../post-cutover-recovery-evidence.ts";
import * as prepare from "../../prepare-release.ts";
import { postCutoverRecoveryConfirmation } from "../../release-operation-confirmation.ts";
import {
  releaseCapacityBytes,
  releaseWorkspaceCreateBody,
  stableReleaseAgentRequestId,
} from "../../release-resource-identities.ts";
import * as gates from "../../verify-release-gates.ts";
import {
  candidate,
  completedLiveArchive,
  continuedCanary,
  discard,
  fixtureEnvironment,
  httpFixture,
  recoveryCanary,
  temporary,
} from "./fixtures.ts";

const { canonicalJson, inventory, object, readJson, regularBytes, saveJson, sha256 } = gates;
const bindingVar = "FORTIPI_POST_CUTOVER_RECOVERY_BINDING";
const configVar = "FORTIPI_POST_CUTOVER_RECOVERY_CONFIG_SHA256";
const v0 = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const v1 = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
const d0 = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
const d1 = "dddddddd-dddd-4ddd-8ddd-dddddddddddd";
const account = "a".repeat(32);
const recoveredReceiptFile = "post-cutover-recovery-receipt.json";
const fixtureUuid = (digit: string) =>
  `${digit.repeat(8)}-${digit.repeat(4)}-4${digit.repeat(3)}-8${digit.repeat(3)}-${digit.repeat(12)}`;

// Synthetic authority facts with the real closed receipt shape. The historical
// artifact authentication port is substituted; the original live ZIP is not.
async function fixtureIntent(
  { sourceCommit, tag, scope }: gates.CandidateManifest,
  target: TargetDescriptor,
  candidateSha256: string,
) {
  const workerName = gates.string(object(object(target.operator).deployment).name);
  const recordedAt = new Date().toISOString();
  const failedCandidateSha256 = sha256("historical candidate");
  const historicalSource = "c".repeat(40);
  const ns = (digit: string, className: string): CutoverInventoryEntry => ({
    id: digit.repeat(32),
    script: workerName,
    className,
    useSqlite: true,
    qualifying: true,
  });
  const retired = ns("8", "RetiredControlPlane");
  const earlier = [ns("9", "ControlPlane"), retired];
  const later = [ns("1", "ControlPlane"), retired, ns("9", "RetiredControlPlanePreview")];
  const cutover = cutoverReceiptFromCustody(
    {
      sourceCommit: historicalSource,
      candidateSha256: failedCandidateSha256,
      scope,
      runId: 4,
      runAttempt: 1,
      confirmation: `deploy ${tag} ${historicalSource} ${scope} final-v0.1-control-cutover`,
      workerName,
      backend: "free",
    },
    {
      workerVersionId: fixtureUuid("5"),
      deploymentId: fixtureUuid("6"),
      migrationTag: preCutoverMigrationTag.free,
      activeControlPlaneId: "9".repeat(32),
      retiredControlPlaneId: retired.id,
      inventory: earlier,
      inventorySha256: sha256(canonicalJson(earlier)),
    },
    {
      workerVersionId: fixtureUuid("7"),
      deploymentId: fixtureUuid("8"),
      migrationTag: cutoverReleaseTag,
      activeControlPlaneId: "1".repeat(32),
      retiredControlPlaneId: retired.id,
      retiredPreviewId: "9".repeat(32),
      inventory: later,
      inventorySha256: sha256(canonicalJson(later)),
    },
    recordedAt,
  );
  const artifact = (name: string, artifactId: number) => ({
    runId: 4,
    runAttempt: 1,
    artifactId,
    artifactName: name,
    artifactDigest: `sha256:${sha256(name)}`,
    candidateSha256: failedCandidateSha256,
  });
  const descriptor = {
    schemaVersion: 1 as const,
    failedRunId: 4,
    failedRunAttempt: 1,
    failedDeploymentJobId: 1,
    cleanupJobId: 2,
    sourceCommit: historicalSource,
    candidate: artifact("candidate", 1),
    cutover: artifact("cutover", 2),
    ownership: artifact("ownership", 3),
    custody: artifact("custody", 4),
    cleanup: artifact("cleanup", 5),
  };
  const hashes = {
    cutoverReceiptSha256: sha256(canonicalJson(cutover)),
    ownershipSha256: sha256("ownership"),
    custodySha256: sha256("custody"),
    cleanupSha256: sha256("cleanup"),
  };
  const createRequest = releaseWorkspaceCreateBody(failedCandidateSha256, "workspace");
  const historicalAuthority = {
    descriptor,
    ...hashes,
    failure: { stage: "agent", code: "quota_exceeded" },
    cleanup: { state: "complete" },
    oldAgentRequest: { requestId: stableReleaseAgentRequestId },
    oldWorkspaceRequest: createRequest,
    currentV5: cutover.after,
    failedCandidateSha256,
    stableAgentRequestId: stableReleaseAgentRequestId,
    newSourceCommit: sourceCommit,
    newCandidateSha256: candidateSha256,
  };
  const historicalAuthorityDigest = sha256(canonicalJson(historicalAuthority));
  const targetSha256 = sha256(canonicalJson(target));
  const recoveryId = postCutoverRecoveryId({
    historicalAuthorityDigest,
    sourceCommit,
    candidateSha256,
    scope,
    targetSha256,
  });
  const workflowPath = ".github/workflows/deploy.yml";
  const producer = {
    workflowPath,
    workflowSha256: sha256(await regularBytes(resolve(repository, workflowPath))),
    workflowId: 1,
    runId: 10,
    runAttempt: 1,
  };
  const roles = (phase: string, count: number) =>
    Array.from({ length: count }, (_, i) => ({
      name: `${phase}-${i}`,
      mintRequestId: `${phase}-mint-${i}`,
      revokeRequestId: `${phase}-revoke-${i}`,
    }));
  const requests: recovery.PostCutoverRecoveryRequestIdentities = {
    selection: {
      executorIds: ["selection-a", "selection-b"],
      conversationRequestIds: Object.fromEntries(
        Array.from({ length: 6 }, (_, i) => [`case-${i}`, `conversation-${i}`]),
      ),
      roles: roles("selection", 15),
      executorRevocations: ["revoke-a", "revoke-b"],
    },
    device: {
      allocationId: "allocation",
      executorIds: { a: "device-a", b: "device-b" },
      roles: roles("device", 6).map((role) => ({ ...role, grantId: `${role.name}-grant` })),
    },
  };
  const input = {
    reclaimRequestId: "reclaim",
    historicalAuthorityDigest,
    failedRunId: descriptor.failedRunId,
    failedRunAttempt: descriptor.failedRunAttempt,
    failedCandidateSha256,
    recoveryCandidateSha256: candidateSha256,
    recoverySourceSha: sha256(sourceCommit),
    controlPlaneDeploymentId: sha256("historical deployment"),
    createRequest,
  };
  const intent: recovery.PostCutoverRecoveryIntent = {
    schemaVersion: 2,
    kind: "post-cutover-deploy-recovery-intent",
    producer,
    runId: producer.runId,
    runAttempt: producer.runAttempt,
    producerJobId: 11,
    scope,
    tag,
    sourceCommit,
    candidateSha256,
    recoveryId,
    workerName,
    confirmation: postCutoverRecoveryConfirmation(tag, sourceCommit, scope, {
      runId: descriptor.failedRunId,
      runAttempt: descriptor.failedRunAttempt,
      failedCandidateSha256,
    }),
    target,
    targetSha256,
    historicalAuthority,
    historicalAuthorityDigest,
    historical: { ...descriptor, ...hashes },
    preDeployCustodyExpectation: cutover.after,
    preDeployCustodySha256: sha256(canonicalJson(cutover.after)),
    selection: {
      executorIds: requests.selection.executorIds,
      phaseATarget: target,
      phaseATargetSha256: targetSha256,
    },
    requests,
    reclaim: { input, deployedDigest: await failedWorkspaceReclaimDigest(input) },
    recordedAt,
  };
  return { intent, cutover };
}

function fixtureTerminalReceipt(
  { intent, cutover }: Awaited<ReturnType<typeof fixtureIntent>>,
  before: gates.DeploymentIdentity,
  phaseF: PhaseFProviderEvidence,
): recovery.PostCutoverRecoveryReceipt {
  const { producer, sourceCommit, scope, candidateSha256, recordedAt } = intent;
  const phase = (version: string, deployment: string) => ({
    ...before,
    workerVersionId: fixtureUuid(version),
    deploymentId: fixtureUuid(deployment),
    versions: [{ versionId: fixtureUuid(version), percentage: 100 }],
  });
  const phases = { a: phase("1", "2"), b: phase("3", "4"), f: before };
  const { input, deployedDigest } = intent.reclaim;
  const principal = `bootstrap_${"a".repeat(32)}`;
  const reclaim = {
    reclaimRequestId: input.reclaimRequestId,
    authorityDigest: deployedDigest,
    createRequestDigest: sha256(canonicalJson(input.createRequest)),
    historicalPrincipalId: principal,
    requestKey: `create:${principal}:${input.createRequest.requestId}`,
    observation: "absent" as const,
    state: "absent" as const,
    releasedBytes: 0,
    persisted: true as const,
  };
  const { control, agent, selectionWorkspace, admission } = releaseCapacityBytes;
  const capacity = {
    afterReclaim: control,
    stableAgent: control + agent,
    selection: control + agent + selectionWorkspace,
    device: admission,
  };
  const device = { agentId: "agent", workspaceId: "workspace" };
  const artifact = (phase: string, artifactId: number) => ({
    runId: producer.runId,
    runAttempt: producer.runAttempt,
    artifactId,
    artifactName: `post-cutover-recovery-${phase}-${sourceCommit}-${scope}-${producer.runId}-${producer.runAttempt}`,
    artifactDigest: `sha256:${sha256(phase)}`,
    candidateSha256,
  });
  const checkpoint = (
    state: recovery.RecoveryCheckpointState,
    artifact?: gates.ArtifactReference,
    deployment?: gates.DeploymentIdentity,
    provider?: { configSha256: string; versionSha256: string },
  ) => ({
    state,
    recordedAt,
    evidenceSha256: recoveryCheckpointEvidenceSha256(state, {
      intent: object(intent),
      phases,
      reclaim,
      capacity,
      device,
      ...(provider ? { provider } : {}),
    }),
    ...(deployment ? { deployment } : {}),
    ...(artifact ? { artifact } : {}),
    ...(provider
      ? {
          providerConfigSha256: provider.configSha256,
          providerVersionSha256: provider.versionSha256,
        }
      : {}),
  });
  const digest = { configSha256: sha256("config"), versionSha256: sha256("version") };
  const reclaimArtifact = artifact("reclaim", 3);
  return {
    schemaVersion: 2,
    kind: "post-cutover-deploy-recovery-receipt",
    producer,
    producerJobId: intent.producerJobId,
    intent,
    historicalCutover: cutover,
    preDeployCustody: cutover.after,
    phases,
    reclaim,
    capacity,
    device,
    stateArtifact: artifact("selection-state", 6),
    checkpoints: [
      checkpoint("intent-uploaded", artifact("intent", 1)),
      checkpoint("phase-a-observed", artifact("phase-a", 2), phases.a, digest),
      checkpoint("reclaim-intent-persisted", reclaimArtifact),
      checkpoint("control-released", reclaimArtifact),
      checkpoint("phase-b-observed", artifact("phase-b", 4), phases.b, digest),
      checkpoint("phase-f-observed", artifact("phase-f", 5), phases.f, {
        configSha256: phaseF.providerConfigSha256,
        versionSha256: phaseF.providerVersionSha256,
      }),
      checkpoint("terminal", undefined, phases.f),
    ],
  };
}

// Isolated synthetic asset distribution. The checkout's compiled prepare/verify code
// is real; these bytes are not a release Worker, Linux image or publishable candidate.
async function fixturePreparation(isolated: string, root: string) {
  const cliDist = resolve(repository, "packages/fortipi-cli/dist");
  const dist = resolve(isolated, "dist");
  await mkdir(dist);
  for (const name of await readdir(cliDist))
    if (name.endsWith(".js")) await copyFile(resolve(cliDist, name), resolve(dist, name), 1);
  const assets = resolve(isolated, "worker-assets");
  const c = candidate();
  const base = object(await readJson(resolve(repository, "apps/worker/wrangler.jsonc")));
  for (const key of ["$schema", "name", "vars"]) delete base[key];
  await saveJson(resolve(assets, "templates/wrangler.base.json"), base);
  for (const path of [
    "templates/wrangler.container.json",
    "contracts/openapi.json",
    "contracts/schemas/synthetic.json",
    "linux/container/Dockerfile",
    "licenses/synthetic.txt",
    "worker/index.js",
  ]) {
    const file = resolve(assets, path);
    await mkdir(dirname(file), { recursive: true });
    await writeFile(file, "fixture bytes\n");
  }
  const image = {
    sourceCommit: c.sourceCommit,
    imageId: c.image.imageId,
    builtManifestDigest: c.image.builtManifestDigest,
    registryDigest: null,
    platform: "linux/amd64",
  };
  const metadataSha256 = await saveJson(resolve(assets, "linux/image-metadata.json"), image);
  const kinds: Record<string, string> = {
    worker: "worker",
    contracts: "contract",
    templates: "template",
    linux: "linux",
    licenses: "license",
  };
  const files = (await inventory(assets)).map(({ path, sha256, size }) => ({
    path,
    sha256,
    size,
    kind: kinds[path.split("/")[0] ?? ""],
  }));
  c.assetManifestSha256 = await saveJson(resolve(assets, "asset-manifest.json"), {
    schemaVersion: 1,
    packageVersion: c.version,
    sourceCommit: c.sourceCommit,
    lockSha256: c.hashes.lock,
    entry: "worker/index.js",
    files,
    toolchain: { node: "26.15.1", pnpm: "12.25.1", wrangler: "4.172.1", compiler: "7.0.2" },
    image: {
      ...image,
      metadataSha256,
      contextInventorySha256: sha256(
        canonicalJson(files.filter(({ path }) => path.startsWith("linux/container/"))),
      ),
    },
  });
  const target: TargetDescriptor = {
    schemaVersion: 1,
    backend: "free",
    accountBindingSha256: sha256(account),
    operator: await readJson(
      resolve(repository, "packages/fortipi-cli/templates/operator-config.example.json"),
    ),
  };
  const operatorPath = resolve(root, "operator.json");
  await saveJson(operatorPath, target.operator);
  const mod = (await import(
    pathToFileURL(resolve(dist, "assets.js")).href
  )) as typeof import("../../../packages/fortipi-cli/dist/assets.js");
  return { c, target, mod, operatorPath };
}

const controlled = process.argv.includes("--controlled-device-config");
if (!controlled) {
  test("controlled real preparation, phase F evidence and provider canary boundary", async () => {
    await promisify(execFile)(
      process.execPath,
      [
        "--experimental-test-module-mocks",
        fileURLToPath(import.meta.url),
        "--controlled-device-config",
      ],
      {
        env: prepare.childEnvironment(),
        timeout: 45_000,
      },
    );
  });
} else {
  test("V0 and V1 preserve exactly the two authenticated markers despite omission-by-default upload", async (t) => {
    fixtureEnvironment(t, {
      CLOUDFLARE_ACCOUNT_ID: account,
      CLOUDFLARE_API_TOKEN: "synthetic-provider-only",
    });
    const root = await temporary("fortipi-device-config-");
    t.after(() => discard(root));
    const isolated = await mkdtemp(
      resolve(repository, "packages/fortipi-cli/dist/controlled-config-"),
    );
    t.after(() => discard(isolated));
    const { c, target, mod, operatorPath } = await fixturePreparation(isolated, root);
    const prepared = resolve(root, "ordinary");
    const effective = resolve(root, "effective");
    const cliPrepare = await mod.prepare(operatorPath, prepared);
    await mod.prepare(operatorPath, effective);
    const candidateSha256 = sha256("controlled candidate");
    const history = await fixtureIntent(c, target, candidateSha256);
    const { intent } = history;
    const ordinaryPath = resolve(prepared, "wrangler.json");
    const ordinaryBytes = await regularBytes(ordinaryPath);
    const effectivePath = resolve(effective, "wrangler.json");
    await assert.rejects(
      recovery.prepareRecoveryWrangler({
        prepared: effective,
        intent,
        candidate: { ...c, assetManifestSha256: sha256("wrong assets") },
        phase: "f",
        verifyPrepared: mod.verifyPrepared,
      }),
    );
    assert.deepEqual(await regularBytes(effectivePath), ordinaryBytes);
    const decoration = await recovery.prepareRecoveryWrangler({
      prepared: effective,
      intent,
      candidate: c,
      phase: "f",
      verifyPrepared: mod.verifyPrepared,
    });
    const ordinary = object(JSON.parse(ordinaryBytes.toString("utf8")));
    const decorated = object(await readJson(effectivePath));
    const vars = object(decorated.vars);
    assert.equal(decoration.ordinaryWranglerSha256, sha256(ordinaryBytes));
    assert.equal(decoration.effectiveWranglerSha256, sha256(await regularBytes(effectivePath)));
    assert.notEqual(decoration.effectiveWranglerSha256, decoration.ordinaryWranglerSha256);
    const withoutSelfMarker = structuredClone(decorated);
    delete object(withoutSelfMarker.vars)[configVar];
    assert.equal(vars[configVar], sha256(canonicalJson(withoutSelfMarker)));
    assert.deepEqual(
      object(ordinary.vars),
      Object.fromEntries(
        Object.entries(vars).filter(([name]) => name !== bindingVar && name !== configVar),
      ),
    );
    const runtime = object(object(target.operator).runtime);
    const durable = object(ordinary.durable_objects).bindings as Record<string, unknown>[];
    const worker = object(object(target.operator).deployment);
    const cli = {
      workerName: worker.name,
      origin: worker.origin,
      targets: [worker.origin],
      workerVersionId: v0,
      sourceCommit: c.sourceCommit,
      packageVersion: c.version,
      assetManifestSha256: c.assetManifestSha256,
      configSha256: cliPrepare.configSha256,
    };
    const script = `/workers/scripts/${worker.name}`;
    const version = (id: string, variables: Record<string, unknown>, annotation = "") => ({
      id,
      annotations: { "workers/tag": annotation },
      resources: {
        script: {
          etag: "identical fixture module",
          named_handlers: ["ControlPlane", "AgentSession", "WorkspaceObject", "WorkspaceProxy"].map(
            (name) => ({ name }),
          ),
        },
        script_runtime: {
          compatibility_date: ordinary.compatibility_date,
          compatibility_flags: ordinary.compatibility_flags,
          migration_tag: "v5-v0.1-release-control",
          exports: Object.fromEntries(
            durable.map(({ class_name }) => [
              String(class_name),
              { type: "durable-object", storage: "sqlite" },
            ]),
          ),
        },
        bindings: [
          ...durable.map((row, i) => ({
            type: "durable_object_namespace",
            namespace_id: String(i + 1).repeat(32),
            ...row,
          })),
          { type: "ai", name: "AI" },
          { type: "secret_text", name: "FORTIPI_ADMIN_TOKEN" },
          ...Object.entries(variables).map(([name, value]) =>
            typeof value === "string"
              ? { type: "plain_text", name, text: value }
              : { type: "json", name, json: value },
          ),
        ] as Record<string, unknown>[],
      },
    });
    const initial = version(v0, vars);
    const proof = {
      ...decoration,
      providerConfigSha256: decoration.configSha256,
      providerVersionSha256: recoveryProviderVersionSha256(
        initial,
        v0,
        String(vars[bindingVar]),
        String(vars[configVar]),
      ),
    };
    const phaseF = verifyPhaseFWrangler(ordinaryBytes, intent, proof);
    const candidatePath = resolve(root, "candidate.json");
    const dev = await import("../../live-device-installation.ts");
    const installPath = resolve(root, "installation.json");
    const consumer = resolve(root, "consumer");
    const cliRoot = resolve(consumer, "node_modules", `@${c.scope}/fortipi-cli`);
    const contractRoot = resolve(consumer, "node_modules", `@${c.scope}/fortipi-contract`);
    const fakeBin = resolve(cliRoot, "dist/fixture-wrangler.js");
    const cliBin = resolve(cliRoot, "dist/bin.js");
    await mkdir(dirname(cliBin), { recursive: true });
    await mkdir(contractRoot, { recursive: true });
    await writeFile(resolve(contractRoot, "package.json"), "{}\n", { mode: 0o400 });
    await writeFile(cliBin, "// Fixture only.\n", { mode: 0o400 });
    await writeFile(fakeBin, "// Execution intercepted at the verified bin port.\n", {
      mode: 0o400,
    });
    await writeFile(
      resolve(cliRoot, "dist/wrangler.js"),
      `export const wranglerBin = async () => ${JSON.stringify(fakeBin)};\nexport const wranglerEnvironment = () => ({});\n`,
      { mode: 0o400 },
    );
    for (const dir of [
      dirname(cliBin),
      cliRoot,
      contractRoot,
      dirname(cliRoot),
      resolve(consumer, "node_modules"),
    ]) {
      await chmod(dir, 0o500);
      t.after(() => chmod(dir, 0o700).catch(() => {}));
    }
    for (const pkg of c.packages) {
      if (pkg.sourceName === "fortipi-cli") pkg.entries = await inventory(cliRoot);
      if (pkg.sourceName === "fortipi-contract") pkg.entries = await inventory(contractRoot);
    }
    await saveJson(installPath, { cliBin, consumer });
    const observed: {
      before?: gates.DeploymentIdentity;
      uploaded?: ReturnType<typeof version>;
      active: string;
      beforeReplaced: boolean;
      effects: string[][];
      fault: string;
    } = {
      active: v0,
      beforeReplaced: false,
      effects: [],
      fault: "",
    };
    const uploadedVersion = () => observed.uploaded;
    let applicationReads = 0;
    let versionLists = 0;
    let uploadedVersionLists = 0;
    const providerReads: string[] = [];
    const launchFrontiers: string[][] = [];
    const rolloutPath = `${script}/deployments`;
    const historicalVersionPath = `${script}/versions/${v0}`;
    let terminal: recovery.PostCutoverRecoveryReceipt | undefined;
    let liveArchive: Awaited<ReturnType<typeof completedLiveArchive>> | undefined;
    let verifying:
      | {
          directory: string;
          fault: "unchanged" | "version" | "deployment" | "split" | "unavailable";
          historicalAuthenticated: boolean;
          lateRollout: boolean;
        }
      | undefined;
    const server = await httpFixture(async (req, res) => {
      assert.equal(req.method, "GET");
      const endpoint = (req.url ?? "").replace(`/client/v4/accounts/${account}`, "");
      if (endpoint.startsWith("/workers/")) providerReads.push(endpoint);
      const responding = (result: unknown) => res.end(JSON.stringify({ success: true, result }));
      if (endpoint === "/health") res.end(JSON.stringify({ status: "ok", protocolVersion: "1.0" }));
      else if (endpoint === "/v1/admin/configuration") {
        applicationReads++;
        assert.equal(req.headers.authorization, "Bearer controlled-application-only-credential");
        res.end(JSON.stringify(runtime));
      } else if (endpoint === "/workers/subdomain")
        responding({ subdomain: new URL(String(worker.origin)).hostname.split(".")[1] });
      else if (endpoint === `${script}/subdomain`) responding({ enabled: true });
      else if (endpoint === rolloutPath && verifying?.lateRollout) {
        await assert.rejects(lstat(verifying.directory), { code: "ENOENT" });
        const { fault } = verifying;
        if (fault === "unavailable") {
          res.writeHead(503).end();
          return;
        }
        responding({
          deployments: [
            {
              id: fault === "deployment" ? d0 : d1,
              strategy: "percentage",
              versions:
                fault === "split"
                  ? [
                      { version_id: v1, percentage: 90 },
                      { version_id: v0, percentage: 10 },
                    ]
                  : [{ version_id: fault === "version" ? v0 : v1, percentage: 100 }],
            },
          ],
        });
      } else if (endpoint === rolloutPath)
        responding({
          deployments: [
            {
              id:
                observed.active === v0 &&
                !observed.beforeReplaced &&
                !(observed.uploaded && observed.fault === "rollout drift")
                  ? d0
                  : d1,
              strategy: "percentage",
              versions: [{ version_id: observed.active, percentage: 100 }],
            },
          ],
        });
      else if (endpoint === `${script}/versions?per_page=100`) {
        if (observed.uploaded) {
          if (
            ++uploadedVersionLists === 3 &&
            observed.fault === "rollout changed during deploy list"
          )
            observed.beforeReplaced = true;
        } else if (
          ++versionLists === 3 &&
          observed.fault === "rollout changed during upload list"
        ) {
          observed.beforeReplaced = true;
        }
        // Changing the active rollout does not change the returned version-list order.
        responding({ items: (observed.uploaded ? [v1, v0] : [v0]).map((id) => ({ id })) });
      } else if (endpoint === historicalVersionPath) {
        if (verifying?.historicalAuthenticated) {
          assert.equal(verifying.lateRollout, false);
          verifying.lateRollout = true;
        }
        const baseline = structuredClone(initial);
        if (observed.fault === "V0 missing")
          baseline.resources.bindings = baseline.resources.bindings.filter(
            ({ name }) => name !== bindingVar,
          );
        if (observed.fault === "V0 version digest")
          baseline.resources.bindings.push({
            name: "DRIFT",
            type: "plain_text",
            text: "unexpected",
          });
        responding(baseline);
      } else if (endpoint === `${script}/versions/${v1}`) responding(observed.uploaded);
      else if (endpoint === "/workers/durable_objects/namespaces?page=1&per_page=1000")
        responding(
          durable.map(({ class_name }, i) => ({
            script: worker.name,
            class: class_name,
            id: (observed.uploaded && observed.fault === "namespace" ? "9" : String(i + 1)).repeat(
              32,
            ),
            use_sqlite: true,
          })),
        );
      else assert.fail("Unexpected controlled read");
    });
    t.after(server.close);
    const loopbackFetch = fetch;
    let writeRequests = 0;
    t.mock.method(globalThis, "fetch", (input: string, init?: RequestInit) => {
      if ((init?.method ?? "GET") !== "GET" || init?.body !== undefined) writeRequests++;
      assert.equal(writeRequests, 0);
      const { hostname, protocol } = new URL(input);
      if (protocol === "http:" && hostname === "127.0.0.1") return loopbackFetch(input, init);
      if (hostname === "api.github.com" || hostname === "fixture.blob.core.windows.net") {
        assert.ok(liveArchive);
        return liveArchive.transport(input, init);
      }
      assert.ok(
        hostname === "api.cloudflare.com" || hostname === new URL(String(worker.origin)).hostname,
      );
      return server.transport(input, init);
    });
    await t.test(
      "phase F completes with ordinary identity only after effective byte verification",
      async (app) => {
        fixtureEnvironment(app, {});
        const decision = operatorFreeDecision();
        assert.ok(decision);
        const observation: recovery.RecoveryProviderPhaseObservation = {
          schemaVersion: 2,
          phase: "f",
          state: "phase-f-provider-observed",
          workerName: String(cli.workerName),
          workerVersionId: v0,
          deploymentId: d0,
          recoveryId: intent.recoveryId,
          ordinaryWranglerSha256: proof.ordinaryWranglerSha256,
          effectiveWranglerSha256: proof.effectiveWranglerSha256,
          providerConfigSha256: proof.providerConfigSha256,
          providerVersionSha256: proof.providerVersionSha256,
          preparedDirectory: effective,
          target: { ...target, accountBindingSha256: decision.accountBindingSha256 },
          cli: {
            ...cli,
            workerName: String(cli.workerName),
            origin: String(cli.origin),
            targets: [String(cli.origin)],
          },
          recordedAt: new Date().toISOString(),
        };
        const input = {
          candidate: c,
          candidateSha256,
          observation,
          adminToken: "controlled-application-only-credential",
        };
        await assert.rejects(
          recovery.completeRecoveryProviderPhase({
            ...input,
            observation: {
              ...observation,
              effectiveWranglerSha256: sha256("different effective bytes"),
            },
          }),
        );
        assert.equal(applicationReads, 0);
        const completed = await recovery.completeRecoveryProviderPhase(input);
        assert.equal(completed.configSha256, sha256(ordinaryBytes));
        assert.equal(completed.runtimeConfigSha256, cli.configSha256);
        assert.equal(applicationReads, 1);
      },
    );
    // Only this controlled test replaces candidate, checkout and historical authority.
    // The package-backed clean-source and original ZIP suites still run independently.
    t.mock.module(new URL("../../verify-release-gates.ts", import.meta.url), {
      cache: true,
      exports: {
        ...gates,
        async privilegedCheckout(value: unknown) {
          assert.equal(value, c);
        },
      },
    });
    let adapterCwd: string | undefined;
    let verifyLaunches = 0;
    const adapterLaunches: string[][] = [];
    t.mock.module(new URL("../../prepare-release.ts", import.meta.url), {
      cache: true,
      exports: {
        ...prepare,
        async loadWorkflowCandidate(path: string) {
          assert.equal(path, candidatePath);
          return { candidate: c, hash: candidateSha256 };
        },
        async execute(
          binary: string,
          [bin, ...args]: string[],
          cwd: string,
          env: NodeJS.ProcessEnv,
          timeout: number,
        ) {
          if (verifying) verifyLaunches++;
          assert.equal(verifyLaunches, 0);
          assert.equal(binary, process.execPath);
          assert.equal(bin, fakeBin);
          assert.equal(cwd, adapterCwd ?? prepared);
          assert.deepEqual(env, {});
          assert.equal(timeout, 120_000);
          if (adapterCwd) {
            adapterLaunches.push(args);
            return { code: 0, timedOut: false };
          }
          launchFrontiers.push(providerReads.slice(-2));
          observed.effects.push(args);
          if (args[1] === "upload") {
            assert.deepEqual(args.slice(0, 5), [
              "versions",
              "upload",
              "--config",
              ordinaryPath,
              "--tag",
            ]);
            // Model Wrangler 4.172.1 without keep_vars: absent plain-text variables disappear.
            const [flag1, binding, flag2, config] = args.slice(6);
            assert.equal(args.length, 10);
            assert.deepEqual(
              [flag1, binding, flag2, config],
              [
                "--var",
                `${bindingVar}:${vars[bindingVar]}`,
                "--var",
                `${configVar}:${vars[configVar]}`,
              ],
            );
            const explicit = Object.fromEntries(
              [binding, config].map((arg) => String(arg).split(":")),
            );
            const uploaded = version(v1, { ...object(ordinary.vars), ...explicit }, args[5]);
            const bindings = uploaded.resources.bindings;
            const marker = bindings.find(({ name }) => name === configVar);
            assert.ok(marker);
            if (observed.fault === "V1 omitted")
              uploaded.resources.bindings = bindings.filter((row) => row !== marker);
            if (observed.fault === "V1 changed") marker.text = "changed";
            if (observed.fault === "V1 duplicate") bindings.push({ ...marker });
            if (observed.fault === "other binding")
              bindings.push({ name: "OTHER", type: "plain_text", text: "drift" });
            if (observed.fault === "module") uploaded.resources.script.etag = "drift";
            if (observed.fault === "runtime")
              uploaded.resources.script_runtime.migration_tag = "drift";
            if (observed.fault === "secret name")
              bindings.push({ name: "OTHER_SECRET", type: "secret_text" });
            observed.uploaded = uploaded;
          } else {
            assert.deepEqual(args, [
              "versions",
              "deploy",
              `${v1}@100%`,
              "--config",
              ordinaryPath,
              "--durable-objects-code-update-mode",
              "immediate",
              "--yes",
            ]);
            observed.active = v1;
          }
          return { code: 0, timedOut: false };
        },
      },
    });
    t.mock.module(new URL("../../live-device-installation.ts", import.meta.url), {
      exports: {
        ...dev,
        async loadLiveDeviceInstallation() {
          return {
            candidatePath,
            target,
            loaded: { candidate: c, hash: candidateSha256 },
            installed: { prepared },
            context: { operation: verifying ? "verify" : "recover" },
          };
        },
      },
    });
    t.mock.module(new URL("../../post-cutover-deploy-recovery.ts", import.meta.url), {
      exports: {
        ...recovery,
        async authenticatePerformedRecoveryPhaseF() {
          return { receipt: { intent, phases: { f: observed.before } }, phaseF: proof };
        },
        async authenticatePostCutoverRecoveryArtifacts({ receipt }: { receipt: unknown }) {
          assert.ok(verifying && terminal);
          assert.equal(verifying.historicalAuthenticated, false);
          assert.deepEqual(receipt, terminal);
          assert.ok(providerReads.includes(rolloutPath));
          verifying.historicalAuthenticated = true;
          return proof;
        },
      },
    });
    t.mock.module(new URL("../../../packages/fortipi-cli/dist/assets.js", import.meta.url), {
      exports: { ...mod },
    });
    const { installedRecoveryWrangler, observeLiveRecoveryProvider } = await import(
      "../../live-recovery-evidence.ts"
    );
    const paid = structuredClone(cliPrepare.operator);
    const paidDeploymentId = "d".repeat(64);
    paid.deployment.deploymentId = paidDeploymentId;
    Object.assign(paid.runtime.infrastructure, {
      profile: "verified",
      accountPlan: "paid",
      capabilities: [
        {
          capability: "loader",
          state: "available",
          accountPlan: "paid",
          deploymentId: paidDeploymentId,
          observedAt: 1,
        },
      ],
    });
    paid.runtime.execution = {
      kind: "cloud-js",
      backendId: "js",
      modules: [],
      egress: [],
      onInterrupt: "fail",
    };
    const paidOperator = resolve(root, "paid-operator.json");
    const paidPrepared = resolve(root, "paid-prepared");
    await saveJson(paidOperator, paid);
    await mod.prepare(paidOperator, paidPrepared);
    assert.deepEqual(
      object(await readJson(resolve(paidPrepared, "wrangler.json"))).worker_loaders,
      [{ binding: "LOADER" }],
    );
    for (const mode of ["ordinary Free", "ordinary paid", "recovered Free"]) {
      await t.test(`installed launch adapter admits only exact ${mode} argv`, async (app) => {
        fixtureEnvironment(app, {});
        const cwd = mode === "ordinary paid" ? paidPrepared : prepared;
        adapterCwd = cwd;
        adapterLaunches.length = 0;
        app.after(() => {
          adapterCwd = undefined;
        });
        const operationId = "1".repeat(32);
        const recovered = mode === "recovered Free";
        const port = await installedRecoveryWrangler(
          { cliBin, consumer },
          c,
          cwd,
          operationId,
          recovered ? phaseF : undefined,
        );
        const request = (args: string[]) => ({ args, cwd, deploymentAuth: true });
        const config = resolve(cwd, "wrangler.json");
        const markers = [
          "--var",
          `${bindingVar}:${vars[bindingVar]}`,
          "--var",
          `${configVar}:${vars[configVar]}`,
        ];
        const upload = [
          "versions",
          "upload",
          "--config",
          config,
          "--tag",
          `fortipi-recovery-${operationId}`,
        ];
        const allowedUpload = recovered ? [...upload, ...markers] : upload;
        const deploy = [
          "versions",
          "deploy",
          `${v1}@100%`,
          "--config",
          config,
          "--durable-objects-code-update-mode",
          "immediate",
          "--yes",
        ];
        await port.run(request(allowedUpload));
        await port.run(request(deploy), v1);
        const replace = (args: string[], at: number, value: string) => args.with(at, value);
        for (const args of [
          [...allowedUpload, "--keep-vars"],
          [...allowedUpload, "--config", resolve(root, "other.json")],
          [...allowedUpload, "--var", "UNRELATED:value"],
          [...allowedUpload, "--env", "other"],
          replace(allowedUpload, 3, resolve(root, "other.json")),
          replace(allowedUpload, 5, `fortipi-recovery-${"2".repeat(32)}`),
          ...(recovered
            ? [
                upload,
                [...upload, ...markers.slice(0, 2)],
                [...upload, ...markers.slice(0, 2), ...markers.slice(0, 2)],
                replace(allowedUpload, 7, `${bindingVar}:${"0".repeat(64)}`),
                replace(allowedUpload, 9, `${configVar}:${"0".repeat(64)}`),
              ]
            : [[...upload, ...markers]]),
          deploy,
        ])
          await assert.rejects(
            port.run(request(args)),
            /Unsupported installed Wrangler recovery command/,
          );
        for (const args of [
          [...deploy, "--no-yes"],
          [...deploy, "--config", resolve(root, "other.json")],
          [...deploy, `${v0}@100%`],
          replace(deploy, 2, `${v1}@99%`),
          replace(deploy, 2, `${v0}@100%`),
          replace(deploy, 6, "gradual"),
          deploy.slice(0, -1),
          allowedUpload,
        ])
          await assert.rejects(
            port.run(request(args), v1),
            /Unsupported installed Wrangler recovery command/,
          );
        await assert.rejects(port.run({ ...request(deploy), cwd: root }, v1));
        await assert.rejects(port.run({ ...request(allowedUpload), deploymentAuth: false }));
        assert.deepEqual(adapterLaunches, [allowedUpload, deploy]);
      });
    }
    const { observeDeployment } = await import("../../deploy-smoke.ts");
    const { recoverProvider } = await import("../../platform-recovery.ts");
    const read = async (path: string) =>
      object(await (await server.transport(`${server.origin}${path}`)).json()).result;
    const before = await observeDeployment(
      c,
      candidateSha256,
      target,
      prepared,
      cli,
      read,
      server.transport,
    );
    assert.equal(before.configSha256, proof.ordinaryWranglerSha256);
    const deploymentPath = resolve(root, "deployment.json");
    await saveJson(deploymentPath, before);
    await saveJson(`${deploymentPath}.cli.json`, cli);
    observed.before = before;
    for (const [i, fault] of [
      "rollout changed during upload list",
      "rollout changed during deploy list",
      "",
      "V0 missing",
      "V0 version digest",
      "V1 omitted",
      "V1 changed",
      "V1 duplicate",
      "other binding",
      "module",
      "runtime",
      "namespace",
      "secret name",
      "rollout drift",
    ].entries()) {
      observed.fault = fault;
      observed.active = v0;
      observed.beforeReplaced = false;
      delete observed.uploaded;
      observed.effects = [];
      versionLists = 0;
      uploadedVersionLists = 0;
      providerReads.length = 0;
      launchFrontiers.length = 0;
      const finalReads = [`${script}/versions?per_page=100`, `${script}/deployments`];
      const directory = resolve(root, `case-${i}`);
      const operationId = String(i + 1).padStart(32, "0");
      const checkpointDirectory = resolve(directory, "application-recovery");
      const path = resolve(checkpointDirectory, "application-before.json");
      const checkpoint = recoveryCanary(before);
      const checkpointSha256 = await saveJson(path, checkpoint);
      const record = {
        path,
        mode: 0o600,
        size: (await regularBytes(path)).length,
        sha256: checkpointSha256,
      };
      await saveJson(resolve(directory, "prepared-recovery.json"), {
        schemaVersion: 1,
        operationId,
        deployment: before,
        before: record,
      });
      const run = () =>
        observeLiveRecoveryProvider({
          candidatePath,
          installationPath: installPath,
          deploymentPath,
          proofsPath: resolve(root, "unused-proofs.json"),
          directory,
        });
      if (fault) {
        await assert.rejects(run, /Platform recovery unavailable/, fault);
        assert.equal(
          observed.effects.length,
          fault.startsWith("V0 ") || fault === "rollout changed during upload list" ? 0 : 1,
          fault,
        );
        if (fault.startsWith("rollout changed during")) {
          assert.equal(observed.active, v0);
          assert.equal(observed.beforeReplaced, true);
          assert.deepEqual(providerReads.slice(-2), finalReads);
        }
        continue;
      }
      await run();
      const saved = object(
        object(await readJson(resolve(directory, "provider-checkpoint.json"))).perform,
      );
      const result = object(saved.transition);
      assert.deepEqual(result.before, before);
      assert.equal(object(result.after).workerVersionId, v1);
      assert.equal(object(result.after).deploymentId, d1);
      assert.equal(object(result.after).configSha256, before.configSha256);
      assert.equal(observed.effects.length, 2);
      assert.deepEqual(launchFrontiers, [finalReads, finalReads]);
      const journalDirectory = resolve(directory, "provider-recovery");
      const files = await inventory(journalDirectory);
      const request = {
        candidatePath,
        candidateSha256,
        sourceCommit: c.sourceCommit,
        preparedDirectory: prepared,
        target,
        before,
        operationId,
        checkpointDirectory,
        journalDirectory,
        beforeCheckpoint: record,
      };
      const ports = { read, publicTransport: server.transport };
      const verify = () =>
        recoverProvider(
          {
            ...request,
            mode: "verify-existing",
            retainedTransitionSha256: String(saved.transitionSha256),
          },
          ports,
        );
      assert.deepEqual((await verify()).transition, result);
      const resumed = await recoverProvider({ ...request, mode: "perform", phaseF }, ports);
      assert.deepEqual(resumed.transition, result);
      const retained = resumed.transition.after;
      const layout = originalLiveLayout;
      const original = resolve(root, "proofs/live");
      const afterPath = resolve(checkpointDirectory, "application-after.json");
      await saveJson(afterPath, continuedCanary(checkpoint, record.sha256, v1, retained.checkedAt));
      await mkdir(resolve(original, layout.journal), { recursive: true });
      for (const name of layout.journalNames)
        await copyFile(resolve(journalDirectory, name), resolve(original, layout.journal, name), 1);
      const beforeMember = resolve(original, layout.claims, layout.beforePath);
      const afterMember = resolve(original, layout.claims, layout.afterPath);
      await mkdir(dirname(beforeMember), { recursive: true });
      await copyFile(record.path, beforeMember, 1);
      await copyFile(afterPath, afterMember, 1);
      const afterRecord = (await inventory(checkpointDirectory, "application-recovery")).find(
        ({ path }) => path === layout.afterPath,
      );
      assert.ok(afterRecord);
      const applicationProofPath = `${layout.journal}/${applicationRecoveryProofFile}`;
      await saveJson(resolve(original, applicationProofPath), {
        schemaVersion: 1,
        sourceCommit: c.sourceCommit,
        candidateSha256,
        operationId,
        transitionSha256: resumed.transitionSha256,
        before: { ...record, path: layout.beforePath },
        after: afterRecord,
      });
      terminal = fixtureTerminalReceipt(history, before, phaseF);
      await saveJson(resolve(original, recoveredReceiptFile), terminal);
      const members = await inventory(original);
      const proofRecord = members.find(({ path }) => path === applicationProofPath);
      assert.ok(proofRecord);
      const gate: gates.GateReceipt = {
        schemaVersion: 1,
        kind: "live",
        candidateSha256,
        sourceCommit: c.sourceCommit,
        scope: c.scope,
        producer: terminal.producer,
        checkedAt: retained.checkedAt,
        deployments: [retained],
        platforms: [],
        claims: [{ id: "platform-recovery", outcome: "pass", result: proofRecord }],
        files: members,
      };
      await saveJson(resolve(original, "gate.json"), gate);
      for (const name of [...members.map(({ path }) => path), "gate.json"])
        await chmod(resolve(original, name), 0o644);
      const archive = await completedLiveArchive(original, gate, false);
      t.after(() => archive.close());
      liveArchive = archive;
      const originalFiles = await inventory(original);
      const proofsPath = resolve(root, "proofs.json");
      await saveJson(proofsPath, {
        schemaVersion: 1,
        candidateArtifact: {},
        proofs: [{ artifact: archive.reference, directory: original }],
      });
      const retainedPath = resolve(root, "retained-deployment.json");
      await saveJson(retainedPath, retained);
      const retainedCli = { ...cli, workerVersionId: v1 };
      await saveJson(`${retainedPath}.cli.json`, retainedCli);
      for (const fault of ["unchanged", "version", "deployment", "split", "unavailable"] as const)
        await t.test(`verify-existing final V1 rollout: ${fault}`, async (verifyTest) => {
          const directory = resolve(root, `verify-${fault}`);
          verifying = { directory, fault, historicalAuthenticated: false, lateRollout: false };
          verifyTest.after(() => {
            verifying = undefined;
          });
          providerReads.length = 0;
          const downloads = archive.downloads();
          const run = () =>
            observeLiveRecoveryProvider({
              candidatePath,
              installationPath: installPath,
              deploymentPath: retainedPath,
              proofsPath,
              directory,
            });
          if (fault === "unchanged") {
            await run();
            const saved = object(await readJson(resolve(directory, "provider-checkpoint.json")));
            assert.equal(saved.mode, "verify-existing");
            assert.deepEqual(saved.original, retained);
            assert.deepEqual(object(saved.current), {
              ...retained,
              checkedAt: object(saved.current).checkedAt,
            });
            assert.deepEqual(saved.currentReceipt, retainedCli);
            const evidence = object(saved.verifyExisting);
            assert.deepEqual(evidence.evidence, archive.reference);
            assert.equal(
              object(evidence.operation).operationEvidenceSha256,
              resumed.transitionSha256,
            );
            const copies = await inventory(
              resolve(directory, "application-recovery"),
              "application-recovery",
            );
            assert.deepEqual(copies, [afterRecord, { ...record, path: layout.beforePath }]);
          } else {
            await assert.rejects(
              run,
              fault === "unavailable"
                ? /Cloudflare metadata HTTP 503/
                : /Recovered canary rollout changed or unavailable/,
            );
            await assert.rejects(lstat(directory), { code: "ENOENT" });
          }
          assert.equal(verifying.lateRollout, true);
          assert.equal(archive.downloads(), downloads + 1);
          assert.deepEqual(
            providerReads.filter((path) => path === rolloutPath),
            [rolloutPath, rolloutPath],
          );
          assert.deepEqual(providerReads.slice(-2), [historicalVersionPath, rolloutPath]);
          assert.deepEqual(await inventory(original), originalFiles);
          assert.equal(writeRequests, 0);
          assert.equal(verifyLaunches, 0);
          assert.equal(observed.effects.length, 2);
        });
      const marker = uploadedVersion()?.resources.bindings.find(({ name }) => name === configVar);
      assert.ok(marker);
      marker.text = "drift after rollout";
      await assert.rejects(verify, /Platform recovery unavailable/);
      assert.deepEqual(await inventory(journalDirectory), files);
      assert.equal(observed.effects.length, 2);
      assert.deepEqual(await regularBytes(ordinaryPath), ordinaryBytes);
    }
  });
}
