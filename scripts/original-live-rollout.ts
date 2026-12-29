import assert from "node:assert/strict";
import { mkdir, mkdtemp, realpath, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, resolve } from "node:path";
import { applicationRecoveryProofFile } from "./application-recovery-proof.ts";
import { validateRecoveryRetention } from "./application-recovery-retention.ts";
import type { TargetDescriptor } from "./target-descriptor.ts";
import {
  assertDeployment,
  assertGate,
  type CandidateManifest,
  canonicalJson,
  type DeploymentIdentity,
  digest,
  type FileRecord,
  type GitHubRequest,
  object,
  type ProofInput,
  regularBytes,
  safePath,
  sha256,
} from "./verify-release-gates.ts";

export const liveMemberLimit = 1_048_576;
const claims = "claims";
export const originalLiveLayout = {
  claims,
  journal: `${claims}/provider-recovery`,
  beforePath: "application-recovery/application-before.json",
  afterPath: "application-recovery/application-after.json",
  journalNames: [
    "intent.json",
    "upload-attempt.json",
    "deployment-attempt.json",
    "transition.json",
  ],
} as const;
const { journal, beforePath, afterPath, journalNames } = originalLiveLayout;

export function canonicalLiveJson(bytes: Buffer): unknown {
  const json = bytes.toString("utf8");
  const value: unknown = JSON.parse(json);
  assert.equal(json, `${canonicalJson(value)}\n`);
  return value;
}

export async function inventoriedLiveMember(
  proof: ProofInput,
  path: string,
  limit = liveMemberLimit,
): Promise<Buffer> {
  safePath(path);
  const records = proof.receipt.files.filter((file) => file.path === path);
  const record = records[0];
  assert.ok(
    records.length === 1 && record && record.size > 0 && record.size <= limit,
    "Missing/bad live member",
  );
  const bytes = await regularBytes(resolve(proof.directory, path), limit);
  assert.equal(bytes.length, record.size);
  assert.equal(sha256(bytes), record.sha256);
  return bytes;
}

export function assertLiveCheckpointRecord(file: FileRecord, path: string): void {
  assert.deepEqual(Object.keys(file).sort(), ["mode", "path", "sha256", "size"]);
  assert.equal(file.path, path);
  assert.equal(file.mode, 0o600);
  assert.ok(Number.isSafeInteger(file.size) && file.size > 0 && file.size <= liveMemberLimit);
  digest(file.sha256);
}

export async function readOriginalLiveDeployment(proof: ProofInput): Promise<DeploymentIdentity> {
  const deployment = canonicalLiveJson(await inventoriedLiveMember(proof, "deployment.json"));
  assertDeployment(deployment);
  assert.deepEqual(proof.receipt.deployments, [deployment]);
  return deployment;
}

/** The caller has authenticated the live producer, ZIP gate and payload. Only
 * the inventoried lineage files enter the private checkpoint validator. */
export async function readOriginalLiveRollout(input: {
  candidate: CandidateManifest;
  candidateSha256: string;
  target: TargetDescriptor;
  proof: ProofInput;
  proofsPath: string;
  request: GitHubRequest;
}): Promise<{ before: DeploymentIdentity; after: DeploymentIdentity; cli: unknown }> {
  const { proof, target } = input;
  const member = (path: string, limit?: number) => inventoriedLiveMember(proof, path, limit);
  const after = await readOriginalLiveDeployment(proof);
  const deployment = object(object(target.operator).deployment);
  assert.equal(after.accountBindingSha256, target.accountBindingSha256);
  assert.equal(after.slot, target.slot ?? "production", "Original live slot differs");
  assert.equal(after.backend, target.backend);
  assert.equal(after.workerName, deployment.name);
  assert.equal(after.origin, deployment.origin);
  const childBytes = await member(`${claims}/gate.json`, 8_000_000);
  const child = canonicalLiveJson(childBytes);
  assertGate(child);
  const claim = child.claims.find(({ id }) => id === "platform-recovery");
  assert.ok(claim);
  assert.deepEqual(
    proof.receipt.claims.find(({ id }) => id === claim.id),
    { ...claim, result: { ...claim.result, path: `${claims}/${claim.result.path}` } },
  );

  const applicationProofPath = `provider-recovery/${applicationRecoveryProofFile}`;
  const applicationProofBytes = await member(`${claims}/${applicationProofPath}`);
  const applicationProof = object(canonicalLiveJson(applicationProofBytes));
  const nestedMember = (path: string): FileRecord => {
    const outerPath = `${claims}/${path}`;
    const nested = child.files.find((file) => file.path === path);
    const outer = proof.receipt.files.find((file) => file.path === outerPath);
    assert.ok(nested && outer, "Missing inventoried recovery member");
    assert.deepEqual(outer, { ...nested, path: outerPath }, "Recovery inventories disagree");
    return nested;
  };
  // Downloaded modes are transport metadata. Authenticate the logical modes before copying.
  nestedMember(applicationProofPath);
  for (const [key, path] of [
    ["before", beforePath],
    ["after", afterPath],
  ] as const) {
    const recorded = applicationProof[key] as FileRecord;
    assertLiveCheckpointRecord(recorded, path);
    assert.deepEqual(nestedMember(path), recorded, "Checkpoint inventory differs from proof");
  }

  const directory = await mkdtemp(resolve(await realpath(tmpdir()), "fortipi-live-rollout-"));
  try {
    const copy = async (path: string, bytes: Buffer) => {
      const dest = resolve(directory, path);
      await mkdir(dirname(dest), { recursive: true, mode: 0o700 });
      await writeFile(dest, bytes, { flag: "wx", mode: 0o600 });
    };
    await copy(`${claims}/gate.json`, childBytes);
    await copy(`${claims}/${applicationProofPath}`, applicationProofBytes);
    for (const path of new Set([
      ...journalNames.map((name) => `provider-recovery/${name}`),
      "provider-recovery/original-deployment.json",
      "provider-recovery/original-deployment.cli.json",
      beforePath,
      afterPath,
      claim.result.path,
    ])) {
      nestedMember(path);
      await copy(`${claims}/${path}`, await member(`${claims}/${path}`));
    }
    for (const path of [
      "deployment.cli.json",
      "deployment.provider-version.json",
      "recovery-link.json",
    ])
      await copy(path, await member(path));

    await validateRecoveryRetention({
      candidate: input.candidate,
      candidateSha256: input.candidateSha256,
      proofsPath: input.proofsPath,
      request: input.request,
      kind: "live",
      child,
      claimsDirectory: resolve(directory, claims),
      deployment: after,
      originalCliPath: resolve(directory, "deployment.cli.json"),
      currentReceiptPath: resolve(directory, "deployment.provider-version.json"),
      factsPath: resolve(directory, "recovery-link.json"),
    });
    const load = async (path: string) =>
      canonicalLiveJson(await regularBytes(resolve(directory, path), liveMemberLimit));
    const transition = object(await load(`${journal}/transition.json`));
    const before = transition.before;
    assertDeployment(before);
    const intent = object(await load(`${journal}/intent.json`));
    assert.equal(intent.schemaVersion, 1);
    assert.equal(intent.candidateSha256, input.candidateSha256);
    assert.equal(intent.sourceCommit, input.candidate.sourceCommit);
    assert.equal(intent.assetManifestSha256, before.assetManifestSha256);
    assert.equal(intent.preparedConfigSha256, before.configSha256);
    assert.equal(intent.targetSha256, sha256(canonicalJson(input.target)));
    assert.equal(intent.operationId, transition.operationId);
    assert.equal(intent.beforeCheckpointSha256, transition.beforeCheckpointSha256);
    assert.deepEqual(intent.before, before);
    assert.equal(intent.requestedStrategy, "immediate");
    assert.equal(intent.strategyReadBack, false);
    const attempted = { intentSha256: transition.intentSha256 };
    assert.deepEqual(await load(`${journal}/upload-attempt.json`), attempted);
    assert.deepEqual(await load(`${journal}/deployment-attempt.json`), {
      ...attempted,
      versionId: after.workerVersionId,
      requestedStrategy: "immediate",
    });
    assert.equal(object(await load("deployment.cli.json")).workerVersionId, before.workerVersionId);
    return { before, after, cli: await load("deployment.provider-version.json") };
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
}
