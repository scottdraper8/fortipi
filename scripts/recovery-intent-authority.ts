import assert from "node:assert/strict";
import { lstat, open, realpath } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import type { LoadedDeviceCandidate } from "./device-phase-artifacts.ts";
import type { PostCutoverRecoveryIntent } from "./post-cutover-deploy-recovery.ts";
import { canonicalJson, digest, integer, object, sha256, string } from "./verify-release-gates.ts";

const intentFile = "recovery-intent.json";
const requirementKey = "FORTIPI_REQUIRE_RECOVERY_INTENT";
const expectedDigestKey = "FORTIPI_EXPECTED_RECOVERY_INTENT_SHA256";

function currentUid(statUid: number): number {
  return process.getuid?.() ?? statUid;
}

function exactKeys(value: Record<string, unknown>, keys: readonly string[]): void {
  assert.deepEqual(Object.keys(value).sort(), [...keys].sort());
}

async function assertPrivateDirectory(path: string): Promise<void> {
  assert.equal(resolve(path), path, "Recovery directory must be canonical");
  assert.equal(await realpath(path), path, "Recovery directory must not traverse links");
  const stat = await lstat(path);
  assert.ok(stat.isDirectory() && !stat.isSymbolicLink());
  assert.equal(stat.uid, currentUid(stat.uid), "Recovery directory owner differs");
  assert.equal(stat.mode & 0o777, 0o700, "Recovery directory mode differs");
}

async function privateCanonicalValue(
  path: string,
  maximum: number,
): Promise<{ bytes: Buffer; value: Record<string, unknown> }> {
  assert.equal(resolve(path), path, "Authority file path must be canonical");
  assert.equal(await realpath(path), path, "Authority file must not traverse links");
  const handle = await open(path, "r");
  let bytes: Buffer;
  try {
    const stat = await handle.stat();
    assert.ok(stat.isFile() && stat.nlink === 1);
    assert.equal(stat.uid, currentUid(stat.uid), "Authority file owner differs");
    assert.equal(stat.mode & 0o777, 0o600, "Authority file mode differs");
    assert.ok(stat.size > 0 && stat.size <= maximum, "Authority file size differs");
    bytes = await handle.readFile();
  } finally {
    await handle.close();
  }
  const value = object(JSON.parse(bytes.toString("utf8")));
  assert.equal(bytes.toString("utf8"), `${canonicalJson(value)}\n`, "Noncanonical authority file");
  return { bytes, value };
}

function recoveryIntent(value: Record<string, unknown>): PostCutoverRecoveryIntent {
  assert.equal(value.schemaVersion, 2);
  assert.equal(value.kind, "post-cutover-deploy-recovery-intent");
  assert.match(string(value.sourceCommit), /^[a-f0-9]{40}$/);
  assert.match(string(value.candidateSha256), /^[a-f0-9]{64}$/);
  assert.equal(value.sourceCommit, process.env.GITHUB_SHA);
  return structuredClone(value) as unknown as PostCutoverRecoveryIntent;
}

export function recoveryIntentEnvironment(): { directory: string; sha256: string } {
  assert.equal(process.env.GITHUB_ACTIONS, "true");
  assert.equal(process.env[requirementKey], "true", "Recovery intent authority required");
  const directory = string(process.env.FORTIPI_POST_CUTOVER_RECOVERY_DIRECTORY, 4096);
  assert.equal(resolve(directory), directory, "Recovery directory handoff must be canonical");
  return {
    directory,
    sha256: digest(string(process.env.FORTIPI_RECOVERY_INTENT_SHA256, 64)),
  };
}

export function assertRecoveryIntentCandidate(
  intent: PostCutoverRecoveryIntent,
  loaded: LoadedDeviceCandidate,
): void {
  assert.equal(
    intent.sourceCommit,
    loaded.candidate.sourceCommit,
    "Recovery intent source differs",
  );
  assert.equal(intent.candidateSha256, loaded.hash, "Recovery intent candidate differs");
}

export async function readAuthenticatedRecoveryIntent(
  input: { directory?: string; intentPath?: string } = {},
): Promise<{
  intent: PostCutoverRecoveryIntent;
  path: string;
  sha256: string;
  bytes: Buffer;
}> {
  const authority = recoveryIntentEnvironment();
  const directory = input.directory ?? authority.directory;
  assert.equal(resolve(directory), authority.directory, "Recovery directory handoff differs");
  const path = resolve(authority.directory, intentFile);
  if (input.intentPath !== undefined) assert.equal(resolve(input.intentPath), path);

  await assertPrivateDirectory(authority.directory);
  const authenticated = await privateCanonicalValue(path, 8_000_000);
  assert.equal(sha256(authenticated.bytes), authority.sha256, "Recovery intent digest differs");
  return {
    intent: recoveryIntent(authenticated.value),
    path,
    sha256: authority.sha256,
    bytes: authenticated.bytes,
  };
}

async function appendEnvironment(path: string, value: string): Promise<void> {
  const environment = await open(path, "a");
  try {
    await environment.writeFile(value);
    await environment.sync();
  } finally {
    await environment.close();
  }
}

function githubEnvironment(path: string): string {
  const canonical = resolve(path);
  assert.equal(path, canonical);
  assert.equal(canonical, resolve(string(process.env.GITHUB_ENV, 4096)));
  return canonical;
}

export async function freezeRecoveryIntentDigest(input: {
  intentPath: string;
  githubEnvironmentPath: string;
}): Promise<string> {
  assert.equal(process.env.GITHUB_ACTIONS, "true");
  const environmentPath = githubEnvironment(input.githubEnvironmentPath);
  const intentPath = resolve(input.intentPath);
  const directory = dirname(intentPath);
  assert.equal(intentPath, resolve(directory, intentFile));
  await assertPrivateDirectory(directory);
  const authenticated = await privateCanonicalValue(intentPath, 8_000_000);
  recoveryIntent(authenticated.value);
  const intentSha256 = sha256(authenticated.bytes);
  await appendEnvironment(environmentPath, `${expectedDigestKey}=${intentSha256}\n`);
  return intentSha256;
}

export async function publishRecoveryIntentEnvironment(input: {
  intentPath: string;
  referencePath: string;
  githubEnvironmentPath: string;
}): Promise<string> {
  assert.equal(process.env.GITHUB_ACTIONS, "true");
  const githubEnvironmentPath = githubEnvironment(input.githubEnvironmentPath);
  const intentPath = resolve(input.intentPath);
  const directory = dirname(intentPath);
  assert.equal(intentPath, resolve(directory, intentFile));
  await assertPrivateDirectory(directory);
  const authenticated = await privateCanonicalValue(intentPath, 8_000_000);
  const intent = recoveryIntent(authenticated.value);
  const reference = (await privateCanonicalValue(resolve(input.referencePath), 65_536)).value;
  exactKeys(reference, [
    "artifactDigest",
    "artifactId",
    "artifactName",
    "candidateSha256",
    "runAttempt",
    "runId",
  ]);
  assert.equal(integer(reference.runId), intent.runId);
  assert.equal(integer(reference.runAttempt), intent.runAttempt);
  assert.ok(integer(reference.artifactId) > 0);
  assert.match(string(reference.artifactDigest), /^sha256:[a-f0-9]{64}$/);
  assert.equal(reference.candidateSha256, intent.candidateSha256);
  assert.ok(
    string(reference.artifactName, 512).startsWith(
      `post-cutover-recovery-intent-${intent.sourceCommit}-${intent.scope}-${intent.runId}-`,
    ),
  );
  const intentSha256 = sha256(authenticated.bytes);
  assert.equal(
    intentSha256,
    digest(string(process.env[expectedDigestKey], 64)),
    "Recovery intent changed after upload digest freeze",
  );
  await appendEnvironment(
    githubEnvironmentPath,
    `${requirementKey}=true\nFORTIPI_RECOVERY_INTENT_SHA256=${intentSha256}\n`,
  );
  return intentSha256;
}
