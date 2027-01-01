import assert from "node:assert/strict";
import { lstat, open, realpath } from "node:fs/promises";
import { dirname, resolve, sep } from "node:path";
import { pathToFileURL } from "node:url";
import type { AssetManifest } from "../packages/fortipi-cli/dist/asset-manifest.js";
import type { PrepareReceipt } from "../packages/fortipi-cli/dist/assets.js";
import { runtimeImports } from "../tests/distribution/consumer-runtime.ts";
import { type Installed, install } from "../tests/distribution/install.ts";
import { installedPackageInventory } from "../tests/distribution/installed-inventory.ts";
import { repository } from "./build-workspaces.ts";
import { assertExclusiveCredentialBoundary } from "./credential-authority.ts";
import { readCurrentDeviceJobObservation } from "./current-device-job-observation.ts";
import { assertTarget, type TargetDescriptor } from "./deploy-smoke.ts";
import {
  currentDeviceJobContext,
  type DeviceJobObservation,
  type LoadedDeviceCandidate,
} from "./device-phase-artifacts.ts";
import { stageOrdinaryWranglerConfig } from "./ordinary-wrangler-stage.ts";
import {
  candidateMetadata,
  childEnvironment,
  execute,
  loadCandidateFromAuthenticatedDigest,
  loadWorkflowCandidate,
  resolveCandidateReadContext,
} from "./prepare-release.ts";
import {
  assertRecoveryIntentCandidate,
  readAuthenticatedRecoveryIntent,
  recoveryIntentEnvironment,
} from "./recovery-intent-authority.ts";
import {
  canonicalJson,
  object,
  readJson,
  regularBytes,
  saveJson,
  sha256,
  string,
} from "./verify-release-gates.ts";

const preparedName = "target-prepared";

/** In-process only; this port cannot select a module or a prepared directory. */
export interface PreparedVerifier {
  readonly candidateSha256: string;
  readonly preparedDirectory: string;
  readonly targetSha256: string;
  read(): Promise<PrepareReceipt>;
  readWorkerFiles(): Promise<AssetManifest["files"]>;
}

type OrdinaryInstalledStage = (
  priorVersionId: string,
  priorVersion: unknown,
) => ReturnType<typeof stageOrdinaryWranglerConfig>;
const ordinaryInstalledStages = new WeakMap<PreparedVerifier, OrdinaryInstalledStage>();

function assertOrdinaryProviderPreparationAuthority() {
  assert.ok(
    !Object.hasOwn(process.env, "FORTIPI_ADMIN_TOKEN"),
    "Ordinary provider preparation cannot receive application authority",
  );
  assertExclusiveCredentialBoundary();
}

/** Stage only through the verified install that owns the prepared files. No provider request. */
export async function stageInstalledOrdinaryProviderConfig(
  verifier: PreparedVerifier,
  priorVersionId: string,
  priorVersion: unknown,
) {
  assertOrdinaryProviderPreparationAuthority();
  const stage = ordinaryInstalledStages.get(verifier);
  assert.ok(stage, "Verified installed preparation required");
  return stage(priorVersionId, priorVersion);
}

async function verifyOwnedDirectory(path: string, access: "protected" | "immutable" = "protected") {
  assert.ok(path !== repository && !path.startsWith(`${repository}${sep}`));
  const stat = await lstat(path);
  assert.ok(stat.isDirectory() && !stat.isSymbolicLink(), "Invalid installation directory");
  assert.equal(stat.uid, process.getuid?.(), "Installation directory owner differs");
  if (access === "immutable")
    assert.equal(stat.mode & 0o222, 0, "Installed package directory must remain read-only");
  else assert.equal(stat.mode & 0o022, 0, "Installation directory is group/other writable");
}

function directoryAncestry(root: string, leaf: string): string[] {
  assert.ok(leaf.startsWith(`${root}${sep}`));
  const paths: string[] = [];
  for (let path = leaf; path !== root; path = dirname(path)) paths.push(path);
  return paths.reverse();
}

async function verifyInstallRoot(directory: string) {
  const ancestors: string[] = [];
  for (let parent = dirname(directory); ; parent = dirname(parent)) {
    ancestors.push(parent);
    if (dirname(parent) === parent) break;
  }
  const uid = process.getuid?.();
  for (const parent of ancestors.reverse()) {
    const stat = await lstat(parent);
    assert.ok(
      stat.isDirectory() && !stat.isSymbolicLink(),
      "Invalid installation ancestor directory",
    );
    assert.ok(stat.uid === 0 || stat.uid === uid, "Untrusted installation ancestor owner");
    // The CLI allows root-owned sticky parents. The next entry must still have a trusted owner.
    assert.ok(
      (stat.mode & 0o022) === 0 || (stat.uid === 0 && (stat.mode & 0o1000) !== 0),
      "Installation ancestor is group/other writable without sticky protection",
    );
  }
  await verifyOwnedDirectory(directory);
  assert.equal(await realpath(directory), directory, "Installation root must not traverse links");
}

/** Separate credential-free Actions step. Nothing here reads deployment or
 * application credentials. Each host installs from its own exact candidate. */
export async function installLiveDeviceCandidate(input: {
  candidatePath: string;
  targetPath: string;
  out: string;
}): Promise<void> {
  const target = await readJson(input.targetPath);
  assertTarget(target);
  const installed = await install(
    input.candidatePath,
    await resolveCandidateReadContext(input.candidatePath),
  );
  const operator = resolve(installed.directory, "operator.json");
  const prepared = resolve(installed.directory, preparedName);
  await saveJson(operator, target.operator);
  const result = await execute(
    process.execPath,
    [
      installed.cliBin,
      "prepare",
      "--config",
      operator,
      "--directory",
      prepared,
      "--non-interactive",
      "--json",
    ],
    installed.consumer,
    childEnvironment(),
    120000,
  );
  assert.ok(result.code === 0 && !result.timedOut, "Installed target preparation failed");
  const receipt = object(JSON.parse(result.stdout));
  assert.equal(receipt.assetManifestSha256, installed.candidate.assetManifestSha256);
  await installed.verifyUnchanged();
  await saveJson(input.out, {
    schemaVersion: 1,
    candidatePath: resolve(input.candidatePath),
    candidateSha256: installed.hash,
    cliBin: installed.cliBin,
    directory: installed.directory,
    consumer: installed.consumer,
    prepared,
    target,
  });
}

async function readInstallationDescriptor(path: string): Promise<Record<string, unknown>> {
  assert.equal(resolve(path), path, "Installation descriptor path must be canonical");
  assert.equal(await realpath(path), path, "Installation descriptor must not traverse links");
  const handle = await open(path, "r");
  let bytes: Buffer;
  try {
    const stat = await handle.stat();
    assert.ok(stat.isFile() && stat.nlink === 1);
    assert.equal(stat.uid, process.getuid?.() ?? stat.uid, "Installation descriptor owner differs");
    assert.equal(stat.mode & 0o777, 0o600, "Installation descriptor mode differs");
    assert.ok(stat.size > 0 && stat.size <= 65536, "Installation descriptor size differs");
    bytes = await handle.readFile();
  } finally {
    await handle.close();
  }
  const value = object(JSON.parse(bytes.toString("utf8")));
  assert.equal(bytes.toString("utf8"), `${canonicalJson(value)}\n`);
  return value;
}

function assertInstallationDescriptor(value: Record<string, unknown>): string {
  assert.deepEqual(Object.keys(value).sort(), [
    "candidatePath",
    "candidateSha256",
    "cliBin",
    "consumer",
    "directory",
    "prepared",
    "schemaVersion",
    "target",
  ]);
  assert.equal(value.schemaVersion, 1);
  const candidatePath = string(value.candidatePath);
  assert.equal(resolve(candidatePath), candidatePath);
  return candidatePath;
}

/** Pre-credential setup authenticates the current job through GitHub before the
 * credential-isolated loader can consume the resulting local handoff. */
export async function loadLiveDeviceInstallationForAuthorization(path: string): Promise<{
  loaded: LoadedDeviceCandidate;
}> {
  const value = await readInstallationDescriptor(path);
  const candidatePath = assertInstallationDescriptor(value);
  const loaded = await loadWorkflowCandidate(candidatePath);
  assert.equal(loaded.hash, value.candidateSha256);
  return { loaded: { candidate: loaded.candidate, hash: loaded.hash } };
}

/** Re-open only this host's earlier private install. The current-job handoff and,
 * during recovery, the bound intent digest are required before any file access.
 * Installed bytes are rechecked before importing modules or reading credentials. */
export async function loadLiveDeviceInstallation(path: string): Promise<{
  installed: Installed;
  preparedVerifier: PreparedVerifier;
  target: TargetDescriptor;
  candidatePath: string;
  loaded: LoadedDeviceCandidate;
  context: ReturnType<typeof currentDeviceJobContext>;
  job: DeviceJobObservation;
  recovery?: Awaited<ReturnType<typeof readAuthenticatedRecoveryIntent>>;
}> {
  assertExclusiveCredentialBoundary();
  const currentJobPath = string(process.env.FORTIPI_CURRENT_DEVICE_JOB_PATH, 4096);
  assert.equal(
    resolve(currentJobPath),
    currentJobPath,
    "Current-job handoff path must be canonical",
  );
  const context = currentDeviceJobContext();
  const recoveryRequired = process.env.FORTIPI_REQUIRE_RECOVERY_INTENT;
  assert.ok(
    recoveryRequired === undefined || recoveryRequired === "true",
    "Recovery intent requirement differs",
  );
  const recoveryAuthority = recoveryRequired === "true" ? recoveryIntentEnvironment() : undefined;

  const value = await readInstallationDescriptor(path);
  const candidatePath = assertInstallationDescriptor(value);
  const metadata = await candidateMetadata(candidatePath);
  assert.equal(metadata.hash, value.candidateSha256);
  const loaded: LoadedDeviceCandidate = {
    candidate: metadata.candidate,
    hash: metadata.hash,
  };
  const job = await readCurrentDeviceJobObservation(currentJobPath, loaded, context);
  const recovery = recoveryAuthority
    ? await readAuthenticatedRecoveryIntent({ directory: recoveryAuthority.directory })
    : undefined;
  if (recovery) assertRecoveryIntentCandidate(recovery.intent, loaded);
  const authenticated = await loadCandidateFromAuthenticatedDigest(candidatePath, metadata.hash);
  assert.equal(authenticated.hash, metadata.hash);
  const target = value.target;
  assertTarget(target);
  const directory = string(value.directory),
    consumer = string(value.consumer),
    prepared = string(value.prepared);
  assert.equal(resolve(directory), directory);
  assert.equal(resolve(consumer), consumer);
  assert.equal(prepared, resolve(directory, preparedName));
  const consumerAncestry = directoryAncestry(directory, consumer);
  const modules = resolve(consumer, "node_modules");
  const verifyInstallPaths = async () => {
    await verifyInstallRoot(directory);
    await verifyOwnedDirectory(prepared);
    for (const parent of consumerAncestry) await verifyOwnedDirectory(parent);
  };
  const verifyPackagePath = async (root: string) => {
    assert.ok(root.startsWith(`${modules}${sep}`));
    for (const parent of directoryAncestry(consumer, root))
      await verifyOwnedDirectory(parent, "immutable");
    assert.equal(await realpath(root), root);
  };
  const verifyUnchanged = async () => {
    await verifyInstallPaths();
    for (const pkg of authenticated.candidate.packages) {
      const root = resolve(modules, pkg.name);
      await verifyPackagePath(root);
      await installedPackageInventory(root, pkg.entries);
    }
  };
  await verifyUnchanged();
  const ports = await runtimeImports(authenticated.candidate, consumer);
  assert.equal(string(value.cliBin), resolve(ports.cliRoot, "dist/bin.js"));
  const installed: Installed = {
    ...authenticated,
    ...ports,
    directory,
    consumer,
    cliBin: resolve(ports.cliRoot, "dist/bin.js"),
    candidateSha256: authenticated.hash,
    manifestPath: candidatePath,
    prepared,
    verifyUnchanged,
    observation: {
      independentInstalls: 5,
      combinedInstall: true,
      outsideCheckout: true,
      strictDeclarations: true,
      publicExports: ports.exports.length,
      prepared: true,
      genuineDryBuild: true,
    },
  };
  const cli = authenticated.candidate.packages.find((pkg) => pkg.sourceName === "fortipi-cli");
  const verifierMember = "dist/assets.js";
  assert.ok(cli);
  assert.ok(cli.entries.some(({ path }) => path === verifierMember));
  const cliRoot = resolve(modules, cli.name);
  assert.equal(ports.cliRoot, cliRoot);
  // The fixed member and its dependencies were checked by the installed inventory above.
  const { verifyPrepared, verifyAssets } = (await import(
    pathToFileURL(resolve(cliRoot, verifierMember)).href
  )) as typeof import("../packages/fortipi-cli/dist/assets.js");
  assert.equal(typeof verifyPrepared, "function");
  assert.equal(typeof verifyAssets, "function");
  const { sourceCommit, version, assetManifestSha256 } = authenticated.candidate;
  const operator = canonicalJson(target.operator);
  const preparedAssets = resolve(prepared, "assets");
  const installedAssets = resolve(cliRoot, "worker-assets");
  const verifyReadPaths = async () => {
    await verifyInstallPaths();
    await verifyPackagePath(cliRoot);
    await verifyOwnedDirectory(preparedAssets);
  };
  const preparedVerifier: PreparedVerifier = Object.freeze({
    candidateSha256: authenticated.hash,
    preparedDirectory: prepared,
    targetSha256: sha256(canonicalJson(target)),
    async read() {
      await verifyReadPaths();
      await verifyOwnedDirectory(installedAssets, "immutable");
      const config = await verifyPrepared(prepared);
      assert.equal(config.sourceCommit, sourceCommit);
      assert.equal(config.packageVersion, version);
      assert.equal(config.assetManifestSha256, assetManifestSha256);
      assert.equal(canonicalJson(config.operator), operator, "Prepared operator differs");
      assert.equal(config.history, undefined, "Ordinary preparation required");
      return config;
    },
    async readWorkerFiles() {
      await verifyReadPaths();
      const assets = await verifyAssets(preparedAssets);
      assert.equal(assets.manifestSha256, assetManifestSha256);
      return assets.manifest.files.filter(({ kind }) => kind === "worker");
    },
  });
  ordinaryInstalledStages.set(preparedVerifier, async (priorVersionId, priorVersion) => {
    await verifyUnchanged();
    await verifyReadPaths();
    const ordinary = resolve(prepared, "wrangler.json");
    const receipt = resolve(prepared, "prepare-receipt.json");
    const preparedSha256 = sha256(await regularBytes(ordinary, 1_048_576));
    const prepareReceiptSha256 = sha256(await regularBytes(receipt, 1_048_576));
    const config = await preparedVerifier.read();
    const entry = (await preparedVerifier.readWorkerFiles()).find(
      ({ path }) => path === "worker/index.js",
    );
    assert.ok(entry, "Original Worker entry required");
    assertOrdinaryProviderPreparationAuthority();
    const staged = await stageOrdinaryWranglerConfig({
      preparedDirectory: prepared,
      preparedSha256,
      prepareReceiptSha256,
      workerEntrySha256: entry.sha256,
      workerName: config.operator.deployment.name,
      priorVersionId,
      priorVersion,
      requireModelOAuthKey:
        config.operator.runtime.models?.some(
          (model) => "auth" in model && model.auth.kind === "oauth",
        ) ?? false,
    });
    const verifyStaged = async () => {
      assertOrdinaryProviderPreparationAuthority();
      await verifyUnchanged();
      await preparedVerifier.readWorkerFiles();
      await staged.verifyStaged();
    };
    await verifyStaged();
    return Object.freeze({ ...staged, verifyStaged });
  });
  return {
    installed,
    preparedVerifier,
    target,
    candidatePath,
    loaded,
    context,
    job,
    ...(recovery ? { recovery } : {}),
  };
}
