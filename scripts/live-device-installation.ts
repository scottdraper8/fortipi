import assert from "node:assert/strict";
import { lstat, open, realpath } from "node:fs/promises";
import { dirname, resolve, sep } from "node:path";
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
import { canonicalJson, object, readJson, saveJson, string } from "./verify-release-gates.ts";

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
  const prepared = resolve(installed.directory, "target-prepared");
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
  for (const root of [directory, consumer, prepared]) {
    assert.equal(await realpath(root), root);
    assert.ok(root !== repository && !root.startsWith(`${repository}${sep}`));
    const stat = await lstat(root);
    assert.ok(stat.isDirectory() && !stat.isSymbolicLink());
    assert.equal(stat.uid, process.getuid?.() ?? stat.uid);
  }
  assert.ok(consumer.startsWith(`${directory}${sep}`) && prepared.startsWith(`${directory}${sep}`));
  const verifyUnchanged = async () => {
    for (const pkg of authenticated.candidate.packages) {
      const root = resolve(consumer, "node_modules", pkg.name);
      assert.equal(await realpath(root), root);
      assert.ok(root.startsWith(`${consumer}${sep}node_modules${sep}`));
      for (let parent = root; parent !== consumer; parent = dirname(parent)) {
        const stat = await lstat(parent);
        assert.ok(stat.isDirectory() && !stat.isSymbolicLink());
        assert.equal(stat.mode & 0o222, 0);
      }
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
  return {
    installed,
    target,
    candidatePath,
    loaded,
    context,
    job,
    ...(recovery ? { recovery } : {}),
  };
}
