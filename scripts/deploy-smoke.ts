import assert from "node:assert/strict";
import { cp, mkdir, realpath, writeFile } from "node:fs/promises";
import { dirname, resolve, sep } from "node:path";
import { validateRecoveryRetention } from "./application-recovery-retention.ts";
import { repository } from "./build-workspaces.ts";
import {
  assertApplicationAuthorityOnly,
  assertProviderAuthorityOnly,
  assertTokenFreeAuthority,
} from "./credential-authority.ts";
import {
  collectDeploymentCliErrorCode,
  type DeploymentPhase,
  deploymentFailureLine,
  type ProviderObservationCheckpoint,
  projectUnsplitRollout,
} from "./deployment-observation.ts";
import {
  assertCutoverIntent,
  assertCutoverReceipt,
  assertPreparedCutoverMigrations,
  assertReceiptMatchesCustody,
  authorizeCutoverBeforeEffects,
  authorizePostCutoverDeploymentBeforeEffects,
  type CutoverDeployPhase,
  type CutoverReceipt,
  cutoverReceiptFromCustody,
  readControlCutoverCustody,
  releaseOperationConfirmation,
} from "./live-infrastructure-identity.ts";
import { operatorConfirmedFreePlan } from "./operator-free-plan.ts";
import type { RecoveryCheckpoint } from "./post-cutover-deploy-recovery.ts";
import {
  assertPostCutoverRecoveryControl,
  authenticateRecoveryProviderVersion,
  configureRecoveryProviderVersion,
  recoveryProviderBinding,
  verifyPhaseFWrangler,
} from "./post-cutover-recovery-evidence.ts";
import {
  childEnvironment,
  execute,
  installCandidate,
  loadWorkflowCandidate,
  producer,
  resolveCandidateReadContext,
} from "./prepare-release.ts";
import { assertTarget, type TargetDescriptor } from "./target-descriptor.ts";
import {
  assertDeployment,
  assertGate,
  type CandidateManifest,
  canonicalJson,
  cliArgs,
  type DeploymentIdentity,
  digest,
  freshness,
  type GateReceipt,
  githubRequest,
  integer,
  inventory,
  object,
  privilegedCheckout,
  readJson,
  readProofBundle,
  regularBytes,
  reserveReadinessContext,
  safePath,
  saveJson,
  selectReadinessAccessProof,
  sha256,
  string,
  trustedMain,
  verifyPayload,
  verifyProducer,
} from "./verify-release-gates.ts";

export { assertTarget, type TargetDescriptor } from "./target-descriptor.ts";

export type CloudflareRead = (path: string) => Promise<unknown>;
export interface ConfigurationObservationOptions {
  attempts?: number;
  intervalMs?: number;
}
export interface ApplicationDeploymentCheckpoint {
  schemaVersion: 1;
  candidateSha256: string;
  sourceCommit: string;
  workerName: string;
  workerVersionId: string;
  deploymentId: string;
  deploymentSha256: string;
  runtimeConfigSha256: string;
  publicConfigurationVersion: number;
  checkedAt: string;
}
async function observePublicConfiguration(
  origin: string,
  expected: Record<string, unknown>,
  adminToken: string,
  transport: typeof fetch,
  options: ConfigurationObservationOptions,
): Promise<Record<string, unknown>> {
  const attempts = options.attempts ?? 16;
  const intervalMs = options.intervalMs ?? 2000;
  assert.ok(Number.isSafeInteger(attempts) && attempts >= 1 && attempts <= 16);
  assert.ok(Number.isSafeInteger(intervalMs) && intervalMs >= 0 && intervalMs <= 2000);
  const expectedJson = canonicalJson(expected);
  for (let attempt = 0; attempt < attempts; attempt++) {
    try {
      const response = await transport(`${origin}/v1/admin/configuration`, {
        headers: { Authorization: `Bearer ${adminToken}` },
        redirect: "error",
        signal: AbortSignal.timeout(15000),
      });
      if (response.status === 401 || response.status === 403)
        throw new Error("Application configuration authorization rejected");
      if (response.status === 200 && canonicalJson(object(await response.json())) === expectedJson)
        return expected;
      await response.body?.cancel();
    } catch (error) {
      if (
        error instanceof Error &&
        error.message === "Application configuration authorization rejected"
      )
        throw error;
    }
    if (attempt + 1 < attempts)
      await new Promise<void>((resolveDelay) => setTimeout(resolveDelay, intervalMs));
  }
  throw new Error("Current public configuration differs from prepared runtime");
}
export function cloudflareRequest(
  account: string | undefined,
  accountBindingSha256: string,
  token: string,
  transport: typeof fetch = fetch,
): CloudflareRead {
  assert.ok(
    typeof account === "string" && /^[a-f0-9]{32}$/.test(account),
    "Production account identity unavailable",
  );
  assert.ok(sha256(account) === accountBindingSha256, "Production account hash binding mismatch");
  let count = 0;
  return async (path) => {
    assert.ok(
      (path === "/workers/subdomain" ||
        path === "/workers/durable_objects/namespaces?page=1&per_page=1000" ||
        /^\/(?:workers\/scripts|containers\/applications)\//.test(path)) &&
        !path.includes("..") &&
        ++count <= 32,
    );
    let response: Response;
    try {
      response = await transport(
        `https://api.cloudflare.com/client/v4/accounts/${account}${path}`,
        {
          headers: { Authorization: `Bearer ${token}` },
          redirect: "error",
          signal: AbortSignal.timeout(20000),
        },
      );
    } catch {
      throw new Error("Cloudflare metadata transport unavailable");
    }
    assert.ok(response.ok, `Cloudflare metadata HTTP ${response.status}`);
    let value: Record<string, unknown>;
    try {
      value = object(await response.json());
    } catch {
      throw new Error("Cloudflare metadata JSON unavailable");
    }
    assert.equal(value.success, true, "Cloudflare metadata unavailable");
    if (path.startsWith("/containers/applications/")) {
      const app = object(value.result);
      assert.ok(app.account_id === account, "Container account binding mismatch");
      assert.equal(app.scheduling_policy, "durable_object");
      const image = object(app.configuration).image;
      assert.ok(typeof image === "string");
      const match = image.match(/@(sha256:[a-f0-9]{64})$/);
      assert.ok(match, "Actual selected image digest uninspectable");
      const applicationId = path.slice("/containers/applications/".length);
      assert.match(
        applicationId,
        /^(?:[a-f0-9]{32}|[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12})$/i,
      );
      assert.equal(app.id, applicationId, "Container application identity mismatch");
      const namespaceId = string(object(app.durable_objects).namespace_id);
      assert.match(
        namespaceId,
        /^(?:[a-f0-9]{32}|[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12})$/i,
      );
      return {
        accountBindingSha256,
        applicationId,
        namespaceId,
        name: app.name,
        imageDigest: match[1],
      };
    }
    return value.result;
  };
}
/** Read active provider rollout and version metadata; retain no raw API bodies. */
export async function observeDeployment(
  candidate: CandidateManifest,
  candidateHash: string,
  target: TargetDescriptor,
  preparedDirectory: string,
  cliReceipt: unknown,
  request: CloudflareRead,
  transport: typeof fetch = fetch,
  checkpoint: (value: ProviderObservationCheckpoint) => void = () => {},
): Promise<DeploymentIdentity> {
  checkpoint("receipt");
  assertTarget(target);
  digest(candidateHash);
  const cli = object(cliReceipt);
  assert.deepEqual(
    Object.keys(cli).sort(),
    [
      "workerName",
      "origin",
      "targets",
      "workerVersionId",
      "sourceCommit",
      "packageVersion",
      "assetManifestSha256",
      "configSha256",
    ].sort(),
    "Unexpected CLI receipt fields",
  );
  const operator = object(target.operator);
  const deployment = object(operator.deployment);
  const config = object(operator.runtime);
  assert.equal(cli.workerName, deployment.name);
  assert.equal(cli.origin, deployment.origin);
  assert.equal(cli.sourceCommit, candidate.sourceCommit);
  assert.equal(cli.packageVersion, candidate.version);
  assert.equal(cli.assetManifestSha256, candidate.assetManifestSha256);
  assert.equal(cli.configSha256, sha256(canonicalJson(config)));
  assert.match(string(cli.workerVersionId), /^[a-f0-9-]{36}$/);
  checkpoint("prepared");
  const prepared = object(await readJson(resolve(preparedDirectory, "prepare-receipt.json")));
  assert.equal(prepared.assetManifestSha256, candidate.assetManifestSha256);
  assert.equal(prepared.sourceCommit, candidate.sourceCommit);
  assert.deepEqual(prepared.operator, target.operator);
  checkpoint("route");
  const path = `/workers/scripts/${string(deployment.name)}`;
  const accountSubdomain = string(object(await request("/workers/subdomain")).subdomain);
  assert.match(accountSubdomain, /^[a-z0-9][a-z0-9-]*$/);
  assert.equal(
    deployment.origin,
    `https://${string(deployment.name)}.${accountSubdomain}.workers.dev`,
    "Application origin is not this account's Worker route",
  );
  assert.equal(
    object(await request(`${path}/subdomain`)).enabled,
    true,
    "Worker route is disabled",
  );
  checkpoint("rollout");
  const rollouts = object(await request(`${path}/deployments`));
  assert.ok(Array.isArray(rollouts.deployments) && rollouts.deployments.length > 0);
  const active = object(rollouts.deployments[0]);
  assert.equal(active.strategy, "percentage");
  assert.deepEqual(
    active.versions,
    [{ version_id: cli.workerVersionId, percentage: 100 }],
    "Split or stale active rollout",
  );
  checkpoint("version");
  const version = object(await request(`${path}/versions/${string(cli.workerVersionId)}`));
  assert.equal(version.id, cli.workerVersionId);
  const resources = object(version.resources);
  const script = object(resources.script);
  assert.ok(Array.isArray(script.named_handlers));
  const names = script.named_handlers.map((v) => object(v).name);
  for (const name of ["ControlPlane", "AgentSession", "WorkspaceObject", "WorkspaceProxy"])
    assert.ok(names.includes(name), "Missing actual Worker/DO export");
  checkpoint("runtime");
  const runtime = object(resources.script_runtime);
  const wrangler = object(await readJson(resolve(preparedDirectory, "wrangler.json")));
  assert.equal(String(runtime.compatibility_date).slice(0, 10), wrangler.compatibility_date);
  assert.deepEqual(runtime.compatibility_flags, wrangler.compatibility_flags);
  assert.ok(Array.isArray(wrangler.migrations));
  assert.equal(
    runtime.migration_tag,
    object(wrangler.migrations.at(-1)).tag,
    "Migration identity mismatch",
  );
  const declared = runtime.exports === undefined ? undefined : object(runtime.exports);
  if (declared)
    for (const name of ["ControlPlane", "AgentSession", "WorkspaceObject"]) {
      const definition = object(declared[name]);
      assert.equal(definition.type, "durable-object");
      assert.equal(definition.storage, "sqlite");
      assert.equal(definition.state === undefined ? "created" : definition.state, "created");
    }
  checkpoint("bindings");
  assert.ok(Array.isArray(resources.bindings), "Uninspectable version bindings");
  const bindings = resources.bindings.map(object);
  const expected = object(wrangler.durable_objects);
  assert.ok(Array.isArray(expected.bindings));
  const durableBindings = bindings.filter((binding) => binding.type === "durable_object_namespace");
  assert.equal(
    durableBindings.length,
    expected.bindings.length,
    "Unexpected Durable Object binding",
  );
  const selectedDurableBindings = new Map<string, Record<string, unknown>>();
  for (const desired of expected.bindings.map(object)) {
    const binding = durableBindings.filter((b) => b.name === desired.name);
    assert.equal(binding.length, 1);
    const selected = binding[0];
    assert.ok(selected);
    assert.equal(selected.type, "durable_object_namespace");
    assert.equal(selected.class_name, desired.class_name);
    assert.ok(
      selected.script_name === undefined || selected.script_name === deployment.name,
      "Durable Object binding owner mismatch",
    );
    selectedDurableBindings.set(string(desired.name), selected);
  }
  const listedNamespaces = await request(
    "/workers/durable_objects/namespaces?page=1&per_page=1000",
  );
  assert.ok(
    Array.isArray(listedNamespaces) && listedNamespaces.length < 1000,
    "Namespace inventory unavailable",
  );
  const namespaceInventory = listedNamespaces.map(object);
  const selectedNamespaceIds = new Map<string, string>();
  for (const desired of expected.bindings.map(object)) {
    const name = string(desired.name);
    const className = string(desired.class_name);
    const selected = object(selectedDurableBindings.get(name));
    if (selected.namespace_id !== undefined)
      assert.match(
        string(selected.namespace_id),
        /^(?:[a-f0-9]{32}|[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12})$/i,
      );
    const candidates = namespaceInventory.filter((row) =>
      selected.namespace_id === undefined
        ? row.script === deployment.name && row.class === className
        : row.id === selected.namespace_id,
    );
    assert.equal(candidates.length, 1, "Namespace attribution unavailable or ambiguous");
    const namespace = object(candidates[0]);
    const namespaceId = string(namespace.id);
    assert.match(
      namespaceId,
      /^(?:[a-f0-9]{32}|[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12})$/i,
    );
    assert.equal(namespace.script, deployment.name, "Namespace owner mismatch");
    assert.equal(namespace.class, className, "Namespace class mismatch");
    assert.equal(namespace.use_sqlite, true, "Namespace storage mismatch");
    assert.equal(namespace.preview, undefined, "Preview namespace is not deployable identity");
    assert.equal(
      namespace.dispatch_namespace,
      undefined,
      "Dispatch namespace is not deployable identity",
    );
    selectedNamespaceIds.set(name, namespaceId);
  }
  const variable = bindings.filter((b) => b.name === "FORTIPI_CONFIG");
  assert.equal(variable.length, 1);
  assert.equal(variable[0]?.type, "json");
  const actual =
    typeof variable[0]?.json === "string" ? JSON.parse(variable[0].json) : variable[0]?.json;
  assert.equal(
    canonicalJson(actual),
    canonicalJson(config),
    "Active runtime configuration mismatch",
  );
  const expectedOrigins = deployment.allowedOrigins ?? [];
  assert.deepEqual(
    object(wrangler.vars).FORTIPI_ALLOWED_ORIGINS ?? [],
    expectedOrigins,
    "Prepared browser Origin allowlist mismatch",
  );
  const origins = bindings.filter((binding) => binding.name === "FORTIPI_ALLOWED_ORIGINS");
  assert.ok(origins.length <= 1, "Duplicate browser Origin binding");
  if (origins.length === 0) assert.deepEqual(expectedOrigins, [], "Missing browser Origin binding");
  else {
    assert.equal(origins[0]?.type, "json", "Invalid browser Origin binding type");
    const observed =
      typeof origins[0]?.json === "string" ? JSON.parse(origins[0].json) : origins[0]?.json;
    assert.deepEqual(observed, expectedOrigins, "Active browser Origin allowlist mismatch");
  }
  assert.ok(bindings.some((b) => b.type === "ai" && b.name === "AI"));
  checkpoint("backend");
  const loaders = bindings.filter((b) => b.type === "worker_loader");
  assert.equal(loaders.length, target.backend === "cloud-js" ? 1 : 0);
  assert.equal(Boolean(wrangler.worker_loaders), target.backend === "cloud-js");
  assert.equal(Boolean(wrangler.containers), target.backend === "linux");
  let imageDigest: string | null = null;
  if (target.backend === "linux") {
    assert.ok(names.includes("LinuxContainerHost"), "Missing actual container DO export");
    let declaredContainer: string | undefined;
    if (declared) {
      const definition = object(declared.LinuxContainerHost);
      assert.equal(definition.type, "durable-object");
      assert.equal(definition.storage, "sqlite");
      assert.equal(definition.state === undefined ? "created" : definition.state, "created");
      declaredContainer = string(definition.container);
    }
    assert.ok(Array.isArray(runtime.containers), "Container runtime metadata unavailable");
    assert.equal(runtime.containers.length, 1, "Unexpected container runtime metadata");
    const deployedContainer = object(runtime.containers[0]);
    assert.equal(deployedContainer.class_name, "LinuxContainerHost");
    const deployedImages = object(deployedContainer.images);
    assert.deepEqual(Object.keys(deployedImages).sort(), ["computerd"]);
    assert.match(
      string(deployedImages.computerd),
      new RegExp(`@${candidate.image.builtManifestDigest}$`),
      "Runtime container image mismatch",
    );
    const runtimeContainerName = string(deployedContainer.name);
    const expectedApplicationName = string(target.containerApplicationName);
    if (declaredContainer !== undefined)
      assert.equal(declaredContainer, expectedApplicationName, "Container export name mismatch");
    assert.equal(runtimeContainerName, expectedApplicationName, "Container metadata name mismatch");
    const applicationId = string(target.containerApplicationId);
    const application = object(await request(`/containers/applications/${applicationId}`));
    assert.equal(application.accountBindingSha256, target.accountBindingSha256);
    assert.equal(application.applicationId, applicationId);
    const applicationName = string(application.name);
    assert.equal(applicationName, expectedApplicationName, "Container application name mismatch");
    // The Durable Object namespace is the authoritative application-to-version link.
    assert.equal(
      selectedNamespaceIds.get("LINUX_CONTAINERS"),
      application.namespaceId,
      "Container namespace mismatch",
    );
    imageDigest = string(application.imageDigest);
    assert.equal(
      imageDigest,
      object(config.execution).imageDigest,
      "Actual selected image differs from prepared runtime",
    );
    assert.equal(
      imageDigest,
      candidate.image.builtManifestDigest,
      "Selected image differs from qualified candidate",
    );
  } else {
    assert.ok(
      runtime.containers === undefined ||
        (Array.isArray(runtime.containers) && runtime.containers.length === 0),
      "Unexpected container runtime metadata",
    );
    if (declared?.LinuxContainerHost)
      assert.equal(
        object(declared.LinuxContainerHost).container,
        undefined,
        "Unexpected paid container export",
      );
  }
  checkpoint("health");
  const health = await transport(`${string(deployment.origin)}/health`, {
    redirect: "error",
    signal: AbortSignal.timeout(15000),
  });
  assert.equal(health.status, 200);
  const publicHealth = object(await health.json());
  assert.equal(publicHealth.status, "ok");
  assert.equal(publicHealth.protocolVersion, "1.0");
  checkpoint("configuration");
  const publicConfigurationVersion = Number(config.version);
  assert.ok(Number.isSafeInteger(publicConfigurationVersion) && publicConfigurationVersion >= 0);
  const planProvenance =
    target.backend === "free" ? operatorConfirmedFreePlan(target.accountBindingSha256) : undefined;
  checkpoint("identity");
  const result: DeploymentIdentity = {
    schemaVersion: 1,
    candidateSha256: candidateHash,
    sourceCommit: candidate.sourceCommit,
    accountBindingSha256: target.accountBindingSha256,
    slot: target.slot ?? "production",
    workerName: string(deployment.name),
    origin: string(deployment.origin),
    workerVersionId: string(cli.workerVersionId),
    deploymentId: string(active.id),
    versions: [{ versionId: string(cli.workerVersionId), percentage: 100 }],
    configSha256: sha256(await regularBytes(resolve(preparedDirectory, "wrangler.json"))),
    runtimeConfigSha256: sha256(canonicalJson(config)),
    assetManifestSha256: candidate.assetManifestSha256,
    publicConfigurationVersion,
    ...(planProvenance ? { planProvenance } : {}),
    capabilities: {
      plan: target.backend === "free" ? (planProvenance ? "free" : "unknown") : "paid",
      loaders: target.backend === "cloud-js",
      containers: target.backend === "linux",
    },
    backend: target.backend,
    imageDigest,
    checkedAt: new Date().toISOString(),
  };
  assertDeployment(result);
  return result;
}

export async function authenticateApplicationDeployment(
  deployment: DeploymentIdentity,
  target: TargetDescriptor,
  adminToken: string,
  transport: typeof fetch = fetch,
  options: ConfigurationObservationOptions = {},
): Promise<ApplicationDeploymentCheckpoint> {
  assertDeployment(deployment);
  assertTarget(target);
  assert.equal(deployment.accountBindingSha256, target.accountBindingSha256);
  assert.equal(deployment.backend, target.backend);
  assert.equal(deployment.slot, target.slot ?? "production");
  const declared = object(object(target.operator).deployment);
  assert.equal(deployment.workerName, declared.name);
  assert.equal(deployment.origin, declared.origin);
  const config = object(object(target.operator).runtime);
  const observed = await observePublicConfiguration(
    deployment.origin,
    config,
    adminToken,
    transport,
    options,
  );
  assert.equal(sha256(canonicalJson(observed)), deployment.runtimeConfigSha256);
  assert.equal(Number(observed.version), deployment.publicConfigurationVersion);
  return {
    schemaVersion: 1,
    candidateSha256: deployment.candidateSha256,
    sourceCommit: deployment.sourceCommit,
    workerName: deployment.workerName,
    workerVersionId: deployment.workerVersionId,
    deploymentId: deployment.deploymentId,
    deploymentSha256: sha256(canonicalJson(deployment)),
    runtimeConfigSha256: deployment.runtimeConfigSha256,
    publicConfigurationVersion: deployment.publicConfigurationVersion,
    checkedAt: new Date().toISOString(),
  };
}

export function assertApplicationDeploymentCheckpoint(
  value: unknown,
  deployment: DeploymentIdentity,
): asserts value is ApplicationDeploymentCheckpoint {
  const checkpoint = object(value);
  assert.deepEqual(Object.keys(checkpoint).sort(), [
    "candidateSha256",
    "checkedAt",
    "deploymentId",
    "deploymentSha256",
    "publicConfigurationVersion",
    "runtimeConfigSha256",
    "schemaVersion",
    "sourceCommit",
    "workerName",
    "workerVersionId",
  ]);
  assert.equal(checkpoint.schemaVersion, 1);
  assert.equal(checkpoint.candidateSha256, deployment.candidateSha256);
  assert.equal(checkpoint.sourceCommit, deployment.sourceCommit);
  assert.equal(checkpoint.workerName, deployment.workerName);
  assert.equal(checkpoint.workerVersionId, deployment.workerVersionId);
  assert.equal(checkpoint.deploymentId, deployment.deploymentId);
  assert.equal(checkpoint.deploymentSha256, sha256(canonicalJson(deployment)));
  assert.equal(checkpoint.runtimeConfigSha256, deployment.runtimeConfigSha256);
  assert.equal(checkpoint.publicConfigurationVersion, deployment.publicConfigurationVersion);
  freshness(string(checkpoint.checkedAt), 0.25);
}
export async function installDeployment(
  candidatePath: string,
  targetPath: string,
  directory: string,
  out: string,
  assertFresh?: () => void,
): Promise<void> {
  const { candidate } = await loadWorkflowCandidate(candidatePath);
  assert.ok(candidate.publishable, "Synthetic artifacts cannot deploy");
  const target = await readJson(targetPath);
  assertTarget(target);
  const installed = await installCandidate(
    candidatePath,
    directory,
    ["fortipi-cli"],
    false,
    await resolveCandidateReadContext(candidatePath),
    assertFresh,
  );
  const config = resolve(directory, "operator.json");
  await saveJson(config, target.operator);
  const prepared = resolve(directory, "prepared");
  assertFresh?.();
  const result = await execute(
    process.execPath,
    [
      installed.cliBin,
      "prepare",
      "--config",
      config,
      "--directory",
      prepared,
      "--non-interactive",
      "--json",
    ],
    installed.consumer,
    childEnvironment(),
    120000,
  );
  assert.equal(result.code, 0);
  const receipt = object(JSON.parse(result.stdout));
  assert.equal(receipt.assetManifestSha256, candidate.assetManifestSha256);
  await saveJson(out, {
    schemaVersion: 1,
    ...installed,
    prepared,
    target,
    candidatePath: resolve(candidatePath),
  });
}
const cutoverIntentFile = "cutover-intent.json";
const cutoverReceiptFile = "cutover-receipt.json";
export async function operateDeployment(
  operation: "deploy" | "verify" | "recover",
  installationPath: string,
  out: string,
  confirmation: string,
  proofSources: string | { lineage: string; deployment: string; deploymentSha256: string },
  previous?: string,
  cutover: { directory: string; phase: CutoverDeployPhase } = {
    directory: dirname(out),
    phase: "sole",
  },
  postCutover?: {
    historicalReceipt: CutoverReceipt;
    intent?: {
      recoveryId: string;
      sourceCommit: string;
      candidateSha256: string;
      targetSha256: string;
      historicalAuthorityDigest: string;
      reclaim: { deployedDigest: string };
    };
  },
): Promise<void> {
  const providerAuthority = assertProviderAuthorityOnly();
  const proofsPath = typeof proofSources === "string" ? proofSources : proofSources.lineage;
  let phase: DeploymentPhase = "load";
  let processResult: unknown = null;
  let cliErrorCode: string | null = null;
  let wranglerFailure: unknown = null;
  let providerObservationCheckpoint: ProviderObservationCheckpoint | null = null;
  try {
    const installed = object(await readJson(installationPath));
    const candidatePath = string(installed.candidatePath);
    const { candidate, hash } = await loadWorkflowCandidate(candidatePath);
    assert.equal(hash, installed.candidateSha256);
    await privilegedCheckout(candidate);
    await trustedMain(candidate, githubRequest(process.env.GITHUB_TOKEN));
    const target = installed.target;
    assertTarget(target);
    phase = "gate";
    const gate = await execute(
      process.execPath,
      [
        "scripts/verify-release-gates.ts",
        "deployment",
        "--candidate",
        candidatePath,
        "--proofs",
        typeof proofSources === "string" ? proofSources : proofSources.deployment,
        ...(typeof proofSources === "string"
          ? []
          : ["--proofs-sha256", proofSources.deploymentSha256]),
        "--account-binding-sha256",
        target.accountBindingSha256,
      ],
      repository,
      childEnvironment({ GITHUB_TOKEN: process.env.GITHUB_TOKEN }),
      300000,
    );
    processResult = gate;
    assert.equal(gate.code, 0, "Deployment prerequisites unavailable");
    phase = "load";
    processResult = null;
    cliErrorCode = null;
    wranglerFailure = null;
    assertTarget(target);
    const declared = object(object(target.operator).deployment);
    assert.equal(
      confirmation,
      releaseOperationConfirmation(
        operation,
        candidate.tag,
        candidate.sourceCommit,
        candidate.scope,
        operation === "recover"
          ? {
              runId: postCutover?.historicalReceipt.runId ?? 0,
              runAttempt: postCutover?.historicalReceipt.runAttempt ?? 0,
              failedCandidateSha256: postCutover?.historicalReceipt.candidateSha256 ?? "",
            }
          : undefined,
      ),
    );
    const cutoverBinding = {
      sourceCommit: candidate.sourceCommit,
      candidateSha256: hash,
      scope: candidate.scope,
      runId: integer(Number(process.env.GITHUB_RUN_ID)),
      runAttempt: integer(Number(process.env.GITHUB_RUN_ATTEMPT)),
      confirmation,
      backend: target.backend,
      workerName: string(declared.name),
    };
    const preparedWranglerPath = resolve(string(installed.prepared), "wrangler.json");
    const preparedWrangler = object(await readJson(preparedWranglerPath));
    let recoveryProvider:
      | {
          binding: string;
          configSha256: string;
          beforeVersionId: string;
          read: CloudflareRead;
          phase: "b" | "f";
          recoveryId: string;
          directory: string;
        }
      | undefined;
    if (operation === "recover") {
      assert.ok(postCutover?.intent);
      assert.equal(
        cutover.phase,
        "b",
        "Phase F requires the dedicated recovery provider checkpoint",
      );
      const provider = configureRecoveryProviderVersion(
        preparedWrangler,
        postCutover.intent,
        cutover.phase,
      );
      await writeFile(preparedWranglerPath, `${canonicalJson(preparedWrangler)}\n`, {
        mode: 0o600,
      });
      const recoveryDirectory = string(process.env.FORTIPI_POST_CUTOVER_RECOVERY_DIRECTORY);
      const beforeCheckpoint = object(
        await readJson(
          resolve(
            recoveryDirectory,
            cutover.phase === "b" ? "phase-a-checkpoint.json" : "phase-b-checkpoint.json",
          ),
        ),
      );
      const beforeDeployment =
        cutover.phase === "b" ? beforeCheckpoint : object(beforeCheckpoint.deployment);
      recoveryProvider = {
        ...provider,
        phase: cutover.phase,
        recoveryId: postCutover.intent.recoveryId,
        directory: recoveryDirectory,
        beforeVersionId: string(beforeDeployment.workerVersionId),
        read: cloudflareRequest(
          providerAuthority.account,
          target.accountBindingSha256,
          providerAuthority.token,
        ),
      };
    }
    const cutoverMode =
      operation === "verify"
        ? "verify"
        : operation === "recover" || cutover.phase === "b" || cutover.phase === "f"
          ? "forbid"
          : "perform";
    const account = providerAuthority.account;
    assert.equal(
      sha256(account),
      target.accountBindingSha256,
      "Production account hash binding mismatch",
    );
    assert.ok(!(await realpath(string(installed.consumer))).startsWith(`${repository}${sep}`));
    const providerRead = cloudflareRequest(
      account,
      target.accountBindingSha256,
      providerAuthority.token,
    );
    let cli: unknown;
    let verification:
      | {
          rollout: DeploymentIdentity;
          historical: CutoverReceipt;
          checkedAt: string;
          controlPath: string;
          control: unknown;
        }
      | undefined;
    if (operation === "deploy" || operation === "recover") {
      await trustedMain(candidate, githubRequest(process.env.GITHUB_TOKEN));
      if (operation === "recover") {
        assert.ok(postCutover);
        await authorizePostCutoverDeploymentBeforeEffects({
          binding: cutoverBinding,
          historicalReceipt: postCutover.historicalReceipt,
          read: cloudflareRequest(account, target.accountBindingSha256, providerAuthority.token),
          migrations: preparedWrangler.migrations,
        });
      } else
        await authorizeCutoverBeforeEffects({
          mode: cutoverMode,
          binding: cutoverBinding,
          read: cloudflareRequest(account, target.accountBindingSha256, providerAuthority.token),
          migrations: preparedWrangler.migrations,
          recordedAt: new Date().toISOString(),
          ...(cutoverMode === "perform"
            ? {
                persistIntent: async (intent) => {
                  await saveJson(resolve(cutover.directory, cutoverIntentFile), intent);
                },
              }
            : {
                loadReceipt: async () => readJson(resolve(cutover.directory, cutoverReceiptFile)),
              }),
        });
      phase = "cli";
      let reconciledVersionId: string | undefined;
      if (recoveryProvider) {
        const current = await readControlCutoverCustody(
          cutoverBinding.workerName,
          recoveryProvider.read,
        );
        if (current.workerVersionId !== recoveryProvider.beforeVersionId) {
          await authenticateRecoveryProviderVersion(
            cutoverBinding.workerName,
            current.workerVersionId,
            recoveryProvider.binding,
            recoveryProvider.read,
            recoveryProvider.configSha256,
          );
          reconciledVersionId = current.workerVersionId;
        }
      }
      let stderr: ReturnType<typeof collectDeploymentCliErrorCode> | undefined;
      try {
        stderr = collectDeploymentCliErrorCode();
      } catch {}
      const result = reconciledVersionId
        ? undefined
        : await execute(
            process.execPath,
            [
              string(installed.cliBin),
              "deploy",
              "--directory",
              string(installed.prepared),
              "--bootstrap",
              "existing",
              "--non-interactive",
              "--json",
            ],
            string(installed.consumer),
            childEnvironment({
              CLOUDFLARE_API_TOKEN: providerAuthority.token,
              CLOUDFLARE_ACCOUNT_ID: account,
            }),
            180000,
            false,
            undefined,
            stderr?.observe,
          );
      try {
        const observation = stderr?.finishObservation();
        cliErrorCode = observation?.code ?? null;
        wranglerFailure = observation?.wrangler ?? null;
      } catch {}
      processResult = result ?? null;
      if (recoveryProvider && result?.code !== 0) {
        const current = await readControlCutoverCustody(
          cutoverBinding.workerName,
          recoveryProvider.read,
        );
        assert.notEqual(current.workerVersionId, recoveryProvider.beforeVersionId);
        await authenticateRecoveryProviderVersion(
          cutoverBinding.workerName,
          current.workerVersionId,
          recoveryProvider.binding,
          recoveryProvider.read,
          recoveryProvider.configSha256,
        );
        reconciledVersionId = current.workerVersionId;
      } else if (result)
        assert.equal(result.code, 0, "Installed deployment failed/uncertain; no rollback inferred");
      phase = "cli-receipt";
      processResult = null;
      cliErrorCode = null;
      wranglerFailure = null;
      cli = reconciledVersionId
        ? {
            workerName: string(declared.name),
            origin: string(declared.origin),
            targets: [string(declared.origin)],
            workerVersionId: reconciledVersionId,
            sourceCommit: candidate.sourceCommit,
            packageVersion: candidate.version,
            assetManifestSha256: candidate.assetManifestSha256,
            configSha256: sha256(canonicalJson(object(target.operator).runtime)),
          }
        : JSON.parse(string(result?.stdout));
      assert.deepEqual(
        Object.keys(object(cli)).sort(),
        [
          "workerName",
          "origin",
          "targets",
          "workerVersionId",
          "sourceCommit",
          "packageVersion",
          "assetManifestSha256",
          "configSha256",
        ].sort(),
        "Unexpected CLI receipt fields; nothing persisted",
      );
      phase = "identity-save";
      processResult = null;
      cliErrorCode = null;
      wranglerFailure = null;
      await saveJson(`${out}.cli.json`, cli);
    } else {
      phase = "cli-receipt";
      processResult = null;
      cliErrorCode = null;
      wranglerFailure = null;
      assert.ok(previous, "Verification requires the prior exact retained version receipt");
      const { inventoriedLiveMember, readOriginalLiveDeployment, readOriginalLiveRollout } =
        await import("./original-live-rollout.ts");
      const { proofs } = await readProofBundle(proofsPath);
      const recoveryFile = "post-cutover-recovery-receipt.json";
      const receiptPath = (receipt: GateReceipt) =>
        receipt.files.some((file) =>
          [recoveryFile, "deployment.provider-version.json", "recovery-link.json"].includes(
            file.path,
          ),
        )
          ? "deployment.provider-version.json"
          : "deployment.cli.json";
      const matches = proofs.filter(
        ({ directory, receipt }) =>
          receipt.kind === "live" && resolve(directory, receiptPath(receipt)) === resolve(previous),
      );
      assert.equal(matches.length, 1, "One exact original live version receipt required");
      const proof = matches[0];
      assert.ok(proof);
      const { receipt, directory, artifact } = proof;
      assert.equal(
        proofs.filter((entry) => entry.artifact.artifactId === artifact.artifactId).length,
        1,
        "Duplicate original live artifact",
      );
      assert.equal(artifact.candidateSha256, hash);
      assert.equal(receipt.candidateSha256, hash);
      assert.equal(receipt.sourceCommit, candidate.sourceCommit);
      assert.equal(receipt.scope, candidate.scope);
      freshness(receipt.checkedAt, 6);
      const gateBytes = await regularBytes(resolve(directory, "gate.json"), 8_000_000);
      assert.equal(gateBytes.toString("utf8"), `${canonicalJson(receipt)}\n`);
      const request = githubRequest(process.env.GITHUB_TOKEN);
      await verifyProducer(
        candidate,
        "live",
        receipt.producer,
        artifact,
        request,
        Date.now(),
        sha256(gateBytes),
      );
      await verifyPayload(directory, receipt.files, ["gate.json"]);
      const recovered = receipt.files.some((file) => file.path === recoveryFile);
      const read = async (path: string) =>
        JSON.parse((await inventoriedLiveMember(proof, path)).toString("utf8"));
      const controlPath = recovered ? recoveryFile : cutoverReceiptFile;
      const retained = object(await read(controlPath));
      const rollout =
        receiptPath(receipt) === "deployment.provider-version.json"
          ? await readOriginalLiveRollout({
              candidate,
              candidateSha256: hash,
              target,
              proof,
              proofsPath,
              request,
            })
          : {
              after: await readOriginalLiveDeployment(proof),
              cli: await read("deployment.cli.json"),
            };
      cli = rollout.cli;
      let historical: CutoverReceipt;
      if (!recovered) {
        const authorized = await authorizeCutoverBeforeEffects({
          mode: "verify",
          binding: cutoverBinding,
          read: providerRead,
          migrations: preparedWrangler.migrations,
          recordedAt: new Date().toISOString(),
          loadReceipt: async () => retained,
        });
        assert.ok(authorized.receipt);
        historical = authorized.receipt;
      } else {
        assertPostCutoverRecoveryControl(retained, {
          sourceCommit: candidate.sourceCommit,
          candidateSha256: hash,
          scope: candidate.scope,
          workerName: cutoverBinding.workerName,
          backend: cutoverBinding.backend,
          terminal: true,
        });
        assert.deepEqual(retained.producer, receipt.producer);
        assert.ok("before" in rollout);
        const recoveryModule: typeof import("./post-cutover-deploy-recovery.ts") = await import(
          "./post-cutover-deploy-recovery.ts"
        );
        recoveryModule.assertPostCutoverRecoveryReceipt(retained);
        const { intent, phases } = retained;
        assert.deepEqual(intent.target, target);
        const proof = await recoveryModule.authenticatePostCutoverRecoveryArtifacts({
          receipt: retained,
          request,
        });
        const stablePhase = ({ checkedAt: _time, ...value }: DeploymentIdentity) => value;
        assert.deepEqual(
          stablePhase(rollout.before),
          stablePhase(phases.f),
          "Recovery did not start at phase F",
        );
        const phaseF = verifyPhaseFWrangler(
          await regularBytes(preparedWranglerPath),
          intent,
          proof,
        );
        for (const phase of ["a", "b", "f"] as const) {
          const checkpoint: RecoveryCheckpoint | undefined = retained.checkpoints.find(
            ({ state }) => state === `phase-${phase}-observed`,
          );
          assert.ok(checkpoint?.providerConfigSha256);
          assert.equal(
            await authenticateRecoveryProviderVersion(
              cutoverBinding.workerName,
              phases[phase].workerVersionId,
              recoveryProviderBinding(intent, phase),
              providerRead,
              checkpoint.providerConfigSha256,
            ),
            checkpoint.providerVersionSha256,
          );
        }
        // The version digest above authenticates V0 only. V1 has its own version identity.
        await authenticateRecoveryProviderVersion(
          cutoverBinding.workerName,
          rollout.after.workerVersionId,
          phaseF.binding,
          providerRead,
          phaseF.providerConfigSha256,
        );
        const originalCutover = retained.historicalCutover;
        assertCutoverReceipt(originalCutover, {
          workerName: cutoverBinding.workerName,
          backend: cutoverBinding.backend,
        });
        historical = originalCutover;
        const custody = await readControlCutoverCustody(cutoverBinding.workerName, providerRead);
        assertReceiptMatchesCustody(historical, custody);
        assertPreparedCutoverMigrations(
          preparedWrangler.migrations,
          custody.migrationTag,
          "forbid",
        );
        assert.equal(
          custody.workerVersionId,
          rollout.after.workerVersionId,
          "Current custody is not the linked canary rollout",
        );
        assert.equal(
          custody.deploymentId,
          rollout.after.deploymentId,
          "Current custody is not the linked canary rollout",
        );
      }
      verification = {
        rollout: rollout.after,
        historical,
        checkedAt: receipt.checkedAt,
        controlPath,
        control: retained,
      };
    }
    phase = "provider-observation";
    processResult = null;
    cliErrorCode = null;
    wranglerFailure = null;
    const token = providerAuthority.token;
    const identity = await observeDeployment(
      candidate,
      hash,
      target,
      string(installed.prepared),
      cli,
      providerRead,
      fetch,
      (value) => {
        providerObservationCheckpoint = value;
      },
    );
    if (verification) {
      assertObservedDeployment([verification.rollout], identity);
      const custody = await readControlCutoverCustody(identity.workerName, providerRead);
      assertReceiptMatchesCustody(verification.historical, custody);
      assert.equal(
        custody.workerVersionId,
        identity.workerVersionId,
        "Rollout changed during verify",
      );
      assert.equal(custody.deploymentId, identity.deploymentId, "Rollout changed during verify");
      // Custody starts by reading the rollout; confirm it again after the namespace reads.
      const rollout = projectUnsplitRollout(
        await providerRead(
          `/workers/scripts/${encodeURIComponent(identity.workerName)}/deployments`,
        ),
      );
      assert.ok(
        rollout?.workerVersionId === identity.workerVersionId &&
          rollout.deploymentId === identity.deploymentId,
        "Rollout changed during verify",
      );
      freshness(verification.checkedAt, 6);
    }
    phase = "identity-save";
    processResult = null;
    cliErrorCode = null;
    wranglerFailure = null;
    if (verification)
      await saveJson(resolve(dirname(out), verification.controlPath), verification.control);
    await saveJson(out, identity);
    if (recoveryProvider) {
      const providerCustody = await readControlCutoverCustody(
        identity.workerName,
        recoveryProvider.read,
      );
      assert.equal(providerCustody.workerVersionId, identity.workerVersionId);
      assert.equal(providerCustody.deploymentId, identity.deploymentId);
      const providerVersionSha256 = await authenticateRecoveryProviderVersion(
        identity.workerName,
        identity.workerVersionId,
        recoveryProvider.binding,
        recoveryProvider.read,
        recoveryProvider.configSha256,
      );
      await saveJson(
        resolve(recoveryProvider.directory, `phase-${recoveryProvider.phase}-checkpoint.json`),
        {
          schemaVersion: 1,
          recoveryId: recoveryProvider.recoveryId,
          state: `phase-${recoveryProvider.phase}-observed`,
          deployment: identity,
          providerConfigSha256: recoveryProvider.configSha256,
          providerVersionSha256,
          recordedAt: new Date().toISOString(),
        },
      );
    }
    if (operation === "deploy") {
      const read = cloudflareRequest(account, target.accountBindingSha256, token);
      const custody = await readControlCutoverCustody(cutoverBinding.workerName, read);
      const primary = resolve(cutover.directory, cutoverReceiptFile);
      if (cutoverMode === "perform") {
        const intent = await readJson(resolve(cutover.directory, cutoverIntentFile));
        assertCutoverIntent(intent, cutoverBinding);
        assert.equal(custody.workerVersionId, identity.workerVersionId);
        assert.equal(custody.deploymentId, identity.deploymentId);
        const receipt = cutoverReceiptFromCustody(
          cutoverBinding,
          intent.before,
          custody,
          intent.recordedAt,
        );
        await saveJson(primary, receipt);
        const sibling = resolve(dirname(out), cutoverReceiptFile);
        if (sibling !== primary) await saveJson(sibling, receipt);
      } else {
        const receipt = await readJson(primary);
        assertCutoverReceipt(receipt);
        assertReceiptMatchesCustody(receipt, custody);
        const sibling = resolve(dirname(out), cutoverReceiptFile);
        if (sibling !== primary) await saveJson(sibling, receipt);
      }
    }
  } catch (error) {
    try {
      const line = deploymentFailureLine(
        phase,
        processResult,
        cliErrorCode,
        wranglerFailure,
        providerObservationCheckpoint,
      );
      if (line !== null) process.stderr.write(`${line}\n`);
    } catch {}
    throw error;
  }
}
/** A fresh observation may refresh time, never silently replace the target on
 * which application claims were observed. Recovery needs its explicit lineage. */
export function assertObservedDeployment(
  observations: DeploymentIdentity[],
  deployment: DeploymentIdentity,
): void {
  assert.equal(observations.length, 1, "One actual application target required");
  const original = observations[0];
  assert.ok(original);
  assertDeployment(original);
  assertDeployment(deployment);
  const stable = ({ checkedAt: _time, ...identity }: DeploymentIdentity) => identity;
  assert.deepEqual(
    stable(original),
    stable(deployment),
    "Evidence target changed without authenticated recovery",
  );
}

/** Bind owner10's detailed results to owner9's actual installed deployment observation. */
export async function retainEvidence(
  candidatePath: string,
  claimsDirectory: string,
  deploymentPath: string,
  cliPath: string,
  out: string,
  kind: "live" | "independent",
  readinessOut: string,
  recovery?: { factsPath: string; currentReceiptPath: string; proofsPath: string },
  devicesPath?: string,
): Promise<void> {
  const loaded = await loadWorkflowCandidate(candidatePath);
  const child = await readJson(resolve(claimsDirectory, "gate.json"));
  assertGate(child);
  assert.equal(child.candidateSha256, loaded.hash);
  assert.equal(child.sourceCommit, loaded.candidate.sourceCommit);
  await verifyPayload(claimsDirectory, child.files, ["gate.json"]);
  const deployment = await readJson(deploymentPath);
  assertDeployment(deployment);
  assert.equal(deployment.candidateSha256, loaded.hash);
  freshness(deployment.checkedAt, 0.25);
  const retainedRecovery = recovery
    ? await validateRecoveryRetention({
        candidate: loaded.candidate,
        candidateSha256: loaded.hash,
        kind,
        child,
        claimsDirectory,
        deployment,
        originalCliPath: cliPath,
        ...recovery,
        request: githubRequest(process.env.GITHUB_TOKEN),
      })
    : undefined;
  if (!recovery) assertObservedDeployment(child.deployments, deployment);
  const devices = devicesPath
    ? await (async () => {
        const helpers = await import("./live-device-evidence.ts");
        const { currentDeviceJobContext } = await import("./device-phase-artifacts.ts");
        const context = currentDeviceJobContext();
        assert.equal(context.operation === "verify", kind === "independent");
        const result = await helpers.authenticateDeviceEvidence({
          loaded,
          context,
          deployment,
          ...(recovery ? { proofsPath: recovery.proofsPath } : {}),
        });
        if (result.originalLiveReference) {
          assert.ok(retainedRecovery && kind === "independent");
          assert.deepEqual(retainedRecovery.evidence, result.originalLiveReference);
        }
        const bytes = await regularBytes(devicesPath, 1_048_576);
        assert.equal(bytes.toString("utf8"), `${canonicalJson(result.devices)}\n`);
        const row = child.claims.find((claim) => claim.id === "cloud-local-portability");
        assert.ok(row && row.outcome === "pass");
        const record = object(await readJson(resolve(claimsDirectory, row.result.path)));
        assert.deepEqual(object(record.observation).references, result.devices.references);
        if (deployment.backend === "free") {
          const { authenticateSelectionEvidence } = await import("./live-selection-evidence.ts");
          // Performed selection predates the canary; verify observes the current rollout.
          const selection = await authenticateSelectionEvidence({
            loaded,
            deployment: retainedRecovery?.performedPredecessor ?? deployment,
          });
          assert.ok(selection);
          const claim = child.claims.find((claim) => claim.id === "selection-acceptance");
          assert.ok(claim?.outcome === "pass");
          const saved = object(await readJson(resolve(claimsDirectory, claim.result.path)));
          assert.deepEqual(object(saved.observation).initialReference, selection.initial);
          assert.deepEqual(object(saved.observation).cleanupReference, selection.cleanup);
          assert.equal(object(saved.observation).casesSha256, selection.observation.casesSha256);
        }
        return { helpers, result };
      })()
    : undefined;
  await mkdir(out, { mode: 0o700 });
  await cp(claimsDirectory, resolve(out, "claims"), {
    recursive: true,
    errorOnExist: true,
    force: false,
  });
  await cp(deploymentPath, resolve(out, "deployment.json"));
  await cp(cliPath, resolve(out, "deployment.cli.json"));
  const retainRecovery = async (directory: string) => {
    if (!recovery || !retainedRecovery) return;
    await cp(recovery.currentReceiptPath, resolve(directory, "deployment.provider-version.json"));
    await writeFile(resolve(directory, "recovery-link.json"), retainedRecovery.bytes, {
      flag: "wx",
      mode: 0o600,
    });
  };
  await retainRecovery(out);
  if (devices)
    await devices.helpers.retainDevicePhaseBytes(resolve(out, "device-phases"), devices.result);
  const initialPhase = devices?.result.phases.find((phase) => phase.metadata.phase === "initial");
  const carriedCutover = initialPhase?.metadata.cutover;
  const carriedRecovery = initialPhase?.metadata.recovery;
  if (carriedRecovery !== undefined) {
    assertPostCutoverRecoveryControl(carriedRecovery, {
      sourceCommit: loaded.candidate.sourceCommit,
      candidateSha256: loaded.hash,
      scope: loaded.candidate.scope,
      workerName: deployment.workerName,
      backend: deployment.backend,
      terminal: true,
    });
    assert.equal(carriedCutover, undefined);
    assert.ok(initialPhase);
    const selectionHistory = object(object(initialPhase.payloads["selection.json"]?.data).history);
    assert.equal(selectionHistory.cutover, undefined);
    assert.deepEqual(selectionHistory.recovery, carriedRecovery);
    await saveJson(resolve(out, "post-cutover-recovery-receipt.json"), carriedRecovery);
  } else {
    const retainedCutover =
      carriedCutover ?? (await readJson(resolve(dirname(deploymentPath), "cutover-receipt.json")));
    assertCutoverReceipt(retainedCutover, {
      sourceCommit: loaded.candidate.sourceCommit,
      candidateSha256: loaded.hash,
      scope: loaded.candidate.scope,
      workerName: deployment.workerName,
      backend: deployment.backend,
    });
    if (deployment.backend === "free" && initialPhase)
      assert.deepEqual(
        object(object(initialPhase.payloads["selection.json"]?.data).history).cutover,
        retainedCutover,
      );
    await saveJson(resolve(out, "cutover-receipt.json"), retainedCutover);
  }
  const sourceProducer = await producer(repository, true, "deploy.yml");
  const result: GateReceipt = {
    ...child,
    kind,
    producer: sourceProducer,
    claims: child.claims.map((c) => ({
      ...c,
      result: { ...c.result, path: `claims/${c.result.path}` },
    })),
    deployments: [deployment],
    files: await inventory(out),
  };
  assertGate(result);
  await saveJson(resolve(out, "gate.json"), result);
  await mkdir(readinessOut, { mode: 0o700 });
  await cp(deploymentPath, resolve(readinessOut, "deployment.json"));
  await cp(cliPath, resolve(readinessOut, "deployment.cli.json"));
  await retainRecovery(readinessOut);
  const files = await inventory(readinessOut);
  const record = files.find((f) => f.path === "deployment.json");
  assert.ok(record);
  const ready: GateReceipt = {
    schemaVersion: 1,
    kind: "readiness",
    candidateSha256: loaded.hash,
    sourceCommit: loaded.candidate.sourceCommit,
    scope: loaded.candidate.scope,
    producer: sourceProducer,
    checkedAt: deployment.checkedAt,
    claims: [{ id: "current-deployment", outcome: "pass", result: record }],
    platforms: [],
    deployments: [deployment],
    files,
  };
  assertGate(ready);
  await saveJson(resolve(readinessOut, "gate.json"), ready);
}
export async function prepareReadiness(
  candidatePath: string,
  proofsPath: string,
  targetsPath: string,
  directory: string,
  out: string,
): Promise<void> {
  assertTokenFreeAuthority();
  const descriptors = await readJson(targetsPath);
  assert.ok(Array.isArray(descriptors));
  assert.equal(descriptors.length, 1, "Each readiness job uses exactly one protected target slot");
  const { target, previous } = object(descriptors[0]);
  assertTarget(target);
  const prior = object(previous);
  const artifactId = integer(prior.artifactId);
  const file = safePath(string(prior.path));
  const loaded = await loadWorkflowCandidate(candidatePath);
  const { candidateArtifact, proofs } = await readProofBundle(proofsPath);
  assert.equal(candidateArtifact.candidateSha256, loaded.hash);
  const originals = proofs.filter((p) => p.artifact.artifactId === artifactId);
  const original = originals[0];
  assert.ok(
    originals.length === 1 && original?.receipt.kind === "live",
    "Expected one prior live deployment producer",
  );
  const prerequisites = proofs.filter(
    ({ receipt }) => receipt.kind === "integrated" || receipt.kind === "native",
  );
  for (const kind of ["integrated", "native"]) {
    assert.equal(
      prerequisites.filter(({ receipt }) => receipt.kind === kind).length,
      1,
      `Missing/duplicate ${kind} prerequisite`,
    );
  }
  const { proof: access, assertFresh } = await selectReadinessAccessProof(
    loaded.candidate,
    loaded.hash,
    proofs,
    githubRequest(process.env.GITHUB_TOKEN),
    target.accountBindingSha256,
  );
  const publishContext = await reserveReadinessContext(directory, out);
  const deploymentProofsPath = resolve(directory, "deployment-proofs.json");
  const deploymentProofsSha256 = await saveJson(deploymentProofsPath, {
    schemaVersion: 1,
    candidateArtifact,
    proofs: [...prerequisites, access].map(({ artifact, directory }) => ({ artifact, directory })),
  });
  const targetPath = resolve(directory, `${target.backend}.json`);
  await saveJson(targetPath, target);
  const installation = resolve(directory, `${target.backend}-installation.json`);
  await installDeployment(
    candidatePath,
    targetPath,
    resolve(directory, target.backend),
    installation,
    assertFresh,
  );
  await publishContext(
    {
      schemaVersion: 2,
      candidateSha256: loaded.hash,
      candidatePath: resolve(candidatePath),
      proofsPath: resolve(proofsPath),
      deploymentProofsPath,
      deploymentProofsSha256,
      installations: [{ path: installation, previous: resolve(original.directory, file) }],
    },
    assertFresh,
  );
}
export async function refreshReadiness(contextPath: string, out: string): Promise<void> {
  const context = object(await readJson(contextPath));
  assert.equal(context.schemaVersion, 2, "Unsupported readiness context version");
  const deploymentSha256 = digest(context.deploymentProofsSha256);
  const loaded = await loadWorkflowCandidate(string(context.candidatePath));
  assert.equal(context.candidateSha256, loaded.hash);
  assert.ok(Array.isArray(context.installations));
  const deployments: DeploymentIdentity[] = [];
  for (const value of context.installations) {
    const item = object(value);
    const path = `${string(item.path)}.observed.json`;
    await operateDeployment(
      "verify",
      string(item.path),
      path,
      `verify ${loaded.candidate.tag} ${loaded.candidate.sourceCommit} ${loaded.candidate.scope}`,
      {
        lineage: string(context.proofsPath),
        deployment: string(context.deploymentProofsPath),
        deploymentSha256,
      },
      string(item.previous),
    );
    const deployment = await readJson(path);
    assertDeployment(deployment);
    deployments.push(deployment);
  }
  assert.equal(
    deployments.length,
    1,
    "Each job observes one target; the release gate requires all three",
  );
  await saveJson(out, {
    schemaVersion: 1,
    candidateSha256: loaded.hash,
    sourceCommit: loaded.candidate.sourceCommit,
    checkedAt: new Date().toISOString(),
    deployments,
  });
}
if (import.meta.main) {
  try {
    const a = cliArgs();
    const operation = process.argv[2];
    if (operation === "previous") {
      const previous = object(JSON.parse(string(process.env.PREVIOUS_REFERENCE, 60000)));
      const bundle = object(await readJson(string(a.proofs)));
      assert.ok(Array.isArray(bundle.proofs));
      const selected = bundle.proofs
        .map(object)
        .find((p) => object(p.artifact).artifactId === integer(previous.artifactId));
      assert.ok(selected);
      const path = resolve(string(selected.directory), safePath(string(previous.path)));
      await regularBytes(path);
      await writeFile(string(process.env.GITHUB_ENV), `FORTIPI_PREVIOUS_CLI_RECEIPT=${path}\n`, {
        flag: "a",
      });
    } else if (operation === "operate") {
      const mode = process.env.OPERATION;
      assert.ok(mode === "deploy" || mode === "verify");
      await operateDeployment(
        mode,
        string(a.installation),
        string(a.out),
        string(a.confirm),
        string(a.proofs),
        process.env.FORTIPI_PREVIOUS_CLI_RECEIPT,
      );
      if (mode === "verify") {
        assert.ok(process.env.FORTIPI_PREVIOUS_CLI_RECEIPT);
        await cp(process.env.FORTIPI_PREVIOUS_CLI_RECEIPT, `${string(a.out)}.cli.json`);
      }
    } else if (operation === "observe-installed") {
      const provider = assertProviderAuthorityOnly();
      const installed = object(await readJson(string(a.installation)));
      const loaded = await loadWorkflowCandidate(string(installed.candidatePath));
      await privilegedCheckout(loaded.candidate);
      await trustedMain(loaded.candidate, githubRequest(process.env.GITHUB_TOKEN));
      const target = installed.target;
      assertTarget(target);
      const observation = await observeDeployment(
        loaded.candidate,
        loaded.hash,
        target,
        string(installed.prepared),
        await readJson(string(a.cli)),
        cloudflareRequest(provider.account, target.accountBindingSha256, provider.token),
      );
      await saveJson(string(a.out), observation, false);
    } else if (operation === "authenticate-installed") {
      const application = assertApplicationAuthorityOnly();
      const installed = object(await readJson(string(a.installation)));
      const target = installed.target;
      assertTarget(target);
      const deployment = await readJson(string(a.deployment));
      assertDeployment(deployment);
      await saveJson(
        string(a.out),
        await authenticateApplicationDeployment(deployment, target, application.admin),
        false,
      );
    } else if (operation === "install")
      await installDeployment(
        string(a.candidate),
        string(a.target),
        string(a.directory),
        string(a.out),
      );
    else if (operation === "deploy" || operation === "verify")
      await operateDeployment(
        operation,
        string(a.installation),
        string(a.out),
        string(a.confirm),
        string(a.proofs),
        a.previous,
      );
    else if (operation === "evidence") {
      assertApplicationAuthorityOnly();
      assert.ok(a.devices, "Actual device phase evidence is required");
      const { runLiveRecoveryEvidence } = await import("./live-recovery-evidence.ts");
      await runLiveRecoveryEvidence({
        candidatePath: resolve(string(a.candidate)),
        installationPath: resolve(string(a.installation)),
        fixture: resolve(string(a.fixture)),
        out: resolve(string(a.out)),
        deploymentPath: resolve(string(a.deployment)),
        proofsPath: resolve(string(a.proofs)),
        providerDirectory: resolve(string(a.provider)),
        ...(a.devices ? { devicesPath: resolve(string(a.devices)) } : {}),
      });
    } else if (operation === "retain" || operation === "retain-operation") {
      assertTokenFreeAuthority();
      if (operation === "retain-operation")
        assert.ok(a.devices, "Actual device phase evidence is required");
      const retainedOperation = process.env.OPERATION;
      const kind =
        operation === "retain-operation"
          ? retainedOperation === "verify"
            ? "independent"
            : "live"
          : a.kind;
      assert.ok(kind === "live" || kind === "independent");
      if (operation === "retain-operation") {
        assert.ok(
          retainedOperation === "deploy" ||
            retainedOperation === "recover" ||
            retainedOperation === "verify",
        );
        assert.equal(a.kind, kind, "Retained artifact name kind must match receipt kind");
      }
      await retainEvidence(
        string(a.candidate),
        string(a.claims),
        string(a.deployment),
        operation === "retain-operation" ? `${string(a.deployment)}.cli.json` : string(a.cli),
        string(a.out),
        kind,
        string(a.readiness),
        a.recovery
          ? {
              factsPath: resolve(string(a.recovery)),
              currentReceiptPath: resolve(string(a.current)),
              proofsPath: resolve(string(a.proofs)),
            }
          : undefined,
        a.devices ? resolve(string(a.devices)) : undefined,
      );
    } else if (operation === "prepare-readiness")
      await prepareReadiness(
        string(a.candidate),
        string(a.proofs),
        string(a.targets),
        string(a.directory),
        string(a.out),
      );
    else if (operation === "readiness") await refreshReadiness(string(a.context), string(a.out));
    else throw new Error("Expected install, deploy, verify or evidence");
  } catch {
    console.error(
      "Deployment identity or required proof unavailable/invalid; deployment/verification remains incomplete.",
    );
    process.exitCode = 1;
  }
}
