import assert from "node:assert/strict";

export const finalCutoverConfirmationSuffix = "final-v0.1-control-cutover";

export const exactPostCutoverRecoveryAuthority = Object.freeze({
  runId: 51269222042,
  runAttempt: 1,
  failedDeploymentJobId: 158370364786,
  cleanupJobId: 158374402024,
  sourceCommit: "bf71b008946f3a0ebad6c7951e0ba2ab710ccbe2",
  candidateSha256: "5ea96b8034aeb44c344f8aaf7dc2b4d331ccfef007f3159fdcfe97a4136035b0",
  candidate: {
    runId: 51253628839,
    runAttempt: 1,
    artifactId: 17630983840,
    artifactName: "candidate-bf71b008946f3a0ebad6c7951e0ba2ab710ccbe2-fortipi-51253628839-1",
    artifactDigest: "sha256:6fb7ec3b59825eb8224743e2bc7ee01abb49032ef53cc855301aabbd00361663",
    candidateSha256: "5ea96b8034aeb44c344f8aaf7dc2b4d331ccfef007f3159fdcfe97a4136035b0",
  },
  cutover: {
    runId: 51269222042,
    runAttempt: 1,
    artifactId: 17635732604,
    artifactName: "control-cutover-bf71b008946f3a0ebad6c7951e0ba2ab710ccbe2-fortipi-51269222042-1",
    artifactDigest: "sha256:b47b6ed8d51e3361a0b4995d4254df2fad4dbf6448ae7cfd838b98e010231351",
    candidateSha256: "5ea96b8034aeb44c344f8aaf7dc2b4d331ccfef007f3159fdcfe97a4136035b0",
  },
  ownership: {
    runId: 51269222042,
    runAttempt: 1,
    artifactId: 17635667429,
    artifactName:
      "selection-ownership-bf71b008946f3a0ebad6c7951e0ba2ab710ccbe2-fortipi-51269222042-1",
    artifactDigest: "sha256:c9590503c59e976fb306fadc1db8280b2a602d03efefc6d36705064300719ed3",
    candidateSha256: "5ea96b8034aeb44c344f8aaf7dc2b4d331ccfef007f3159fdcfe97a4136035b0",
  },
  custody: {
    runId: 51269222042,
    runAttempt: 1,
    artifactId: 17635458118,
    artifactName:
      "selection-custody-bf71b008946f3a0ebad6c7951e0ba2ab710ccbe2-fortipi-51269222042-1",
    artifactDigest: "sha256:bbad6ebfea3eb6aa5bb73019dd9eec8cf2292f952e23257d5c8972fd8fca3609",
    candidateSha256: "5ea96b8034aeb44c344f8aaf7dc2b4d331ccfef007f3159fdcfe97a4136035b0",
  },
  cleanup: {
    runId: 51269222042,
    runAttempt: 1,
    artifactId: 17637236033,
    artifactName:
      "selection-cleanup-bf71b008946f3a0ebad6c7951e0ba2ab710ccbe2-fortipi-51269222042-1",
    artifactDigest: "sha256:a68e30aee419d9a4ebd0d0f7c3122690b642a5c283eb3b09a7fb710161445546",
    candidateSha256: "5ea96b8034aeb44c344f8aaf7dc2b4d331ccfef007f3159fdcfe97a4136035b0",
  },
});

export function postCutoverRecoveryDescriptorConfirmation(value: unknown) {
  assert.ok(value && typeof value === "object" && !Array.isArray(value));
  const descriptor = value as Record<string, unknown>;
  assert.deepEqual(Object.keys(descriptor).sort(), [
    "candidate",
    "cleanup",
    "cleanupJobId",
    "custody",
    "cutover",
    "failedDeploymentJobId",
    "failedRunAttempt",
    "failedRunId",
    "ownership",
    "schemaVersion",
  ]);
  assert.equal(descriptor.schemaVersion, 1);
  assert.equal(descriptor.failedRunId, exactPostCutoverRecoveryAuthority.runId);
  assert.equal(descriptor.failedRunAttempt, exactPostCutoverRecoveryAuthority.runAttempt);
  assert.equal(
    descriptor.failedDeploymentJobId,
    exactPostCutoverRecoveryAuthority.failedDeploymentJobId,
  );
  assert.equal(descriptor.cleanupJobId, exactPostCutoverRecoveryAuthority.cleanupJobId);
  for (const key of ["candidate", "cutover", "ownership", "custody", "cleanup"] as const)
    assert.deepEqual(descriptor[key], exactPostCutoverRecoveryAuthority[key]);
  return {
    runId: exactPostCutoverRecoveryAuthority.runId,
    runAttempt: exactPostCutoverRecoveryAuthority.runAttempt,
    failedCandidateSha256: exactPostCutoverRecoveryAuthority.candidateSha256,
  };
}

export interface PostCutoverRecoveryConfirmation {
  runId: number;
  runAttempt: number;
  failedCandidateSha256: string;
}

export function postCutoverRecoveryConfirmation(
  versionTag: string,
  source: string,
  scope: string,
  historical: PostCutoverRecoveryConfirmation,
): string {
  assert.match(versionTag, /^v(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-[0-9A-Za-z.-]+)?$/);
  assert.match(source, /^[a-f0-9]{40}$/);
  assert.match(scope, /^[a-z0-9][a-z0-9._-]*$/);
  assert.ok(Number.isSafeInteger(historical.runId) && historical.runId > 0);
  assert.ok(Number.isSafeInteger(historical.runAttempt) && historical.runAttempt > 0);
  assert.match(historical.failedCandidateSha256, /^[a-f0-9]{64}$/);
  return `recover deploy ${versionTag} ${source} ${scope} from ${historical.runId} ${historical.runAttempt} ${historical.failedCandidateSha256}`;
}

export function releaseOperationConfirmation(
  operation: string,
  versionTag: string,
  source: string,
  scope: string,
  recovery?: PostCutoverRecoveryConfirmation,
): string {
  if (operation === "recover") {
    assert.ok(recovery, "Post-cutover recovery authority required");
    return postCutoverRecoveryConfirmation(versionTag, source, scope, recovery);
  }
  assert.equal(recovery, undefined);
  const base = `${operation} ${versionTag} ${source} ${scope}`;
  return operation === "deploy" ? `${base} ${finalCutoverConfirmationSuffix}` : base;
}
