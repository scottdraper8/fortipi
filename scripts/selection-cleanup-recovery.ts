import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { RoleContext } from "../tests/clients/roles.ts";
import { assertTarget, type TargetDescriptor } from "./deploy-smoke.ts";
import {
  authorizeSelectionRecoveryJob,
  currentDeviceJobContext,
  readHistoricalSelectionOwnershipArtifacts,
} from "./device-phase-artifacts.ts";
import type { LiveDeviceCustodyEnvelope } from "./live-device-custody.ts";
import {
  assertSelectionCleanupIntent,
  assertSelectionOwnership,
  recoverSelectionCredentialCleanup,
  type SelectionOwnedRole,
  type SelectionOwnership,
} from "./live-selection-evidence.ts";
import type { ArtifactReference, Producer } from "./verify-release-gates.ts";
import {
  assertCandidate,
  assertDeployment,
  assertProducer,
  canonicalJson,
  cliArgs,
  freshness,
  githubRequest,
  object,
  readJson,
  saveJson,
  sha256,
  string,
  verifyHistoricalCandidateProducer,
} from "./verify-release-gates.ts";

const failure = "Selection cleanup recovery unavailable or inconsistent";

interface SelectionRecoveryAuthorization {
  schemaVersion: 1;
  sourceCommit: string;
  candidateSha256: string;
  scope: string;
  checkedAt: string;
  producer: Producer;
  jobId: number;
  target: TargetDescriptor;
  historical: {
    sourceCommit: string;
    candidate: ArtifactReference;
    ownership: ArtifactReference;
    custody: ArtifactReference;
    producer: Producer;
    jobId: number;
    conclusion: string;
    ownershipSha256: string;
    custodySha256: string;
  };
  ownership: SelectionOwnership;
}

function exactKeys(value: Record<string, unknown>, keys: readonly string[]) {
  assert.deepEqual(Object.keys(value).sort(), [...keys].sort());
}

function reference(value: unknown): ArtifactReference {
  const row = object(value);
  exactKeys(row, [
    "artifactDigest",
    "artifactId",
    "artifactName",
    "candidateSha256",
    "runAttempt",
    "runId",
  ]);
  assert.ok(
    Number.isSafeInteger(row.runId) &&
      Number.isSafeInteger(row.runAttempt) &&
      Number.isSafeInteger(row.artifactId),
  );
  assert.ok(
    (row.runId as number) > 0 && (row.runAttempt as number) > 0 && (row.artifactId as number) > 0,
  );
  assert.ok(typeof row.artifactName === "string" && row.artifactName.length <= 512);
  assert.match(string(row.artifactDigest), /^sha256:[a-f0-9]{64}$/);
  assert.match(string(row.candidateSha256), /^[a-f0-9]{64}$/);
  return structuredClone(row) as unknown as ArtifactReference;
}

function custodyDocument(value: Record<string, unknown>) {
  exactKeys(value, [
    "body",
    "candidateSha256",
    "checkedAt",
    "jobId",
    "producer",
    "schemaVersion",
    "scope",
    "sourceCommit",
  ]);
  const body = object(value.body);
  exactKeys(body, ["roles"]);
  return object(body.roles) as Record<string, LiveDeviceCustodyEnvelope>;
}

function assertAuthorization(value: unknown): asserts value is SelectionRecoveryAuthorization {
  const authorization = object(value);
  exactKeys(authorization, [
    "candidateSha256",
    "checkedAt",
    "historical",
    "jobId",
    "ownership",
    "producer",
    "schemaVersion",
    "scope",
    "sourceCommit",
    "target",
  ]);
  assert.equal(authorization.schemaVersion, 1);
  assert.match(string(authorization.sourceCommit), /^[a-f0-9]{40}$/);
  assert.match(string(authorization.candidateSha256), /^[a-f0-9]{64}$/);
  assert.ok(typeof authorization.scope === "string" && authorization.scope.length > 0);
  freshness(string(authorization.checkedAt), 0.25);
  assertProducer(authorization.producer);
  assert.ok(Number.isSafeInteger(authorization.jobId) && Number(authorization.jobId) > 0);
  assertTarget(authorization.target);
  const historical = object(authorization.historical);
  exactKeys(historical, [
    "candidate",
    "conclusion",
    "custody",
    "custodySha256",
    "jobId",
    "ownership",
    "ownershipSha256",
    "producer",
    "sourceCommit",
  ]);
  assert.match(string(historical.sourceCommit), /^[a-f0-9]{40}$/);
  assert.notEqual(historical.sourceCommit, authorization.sourceCommit);
  reference(historical.candidate);
  reference(historical.ownership);
  reference(historical.custody);
  assertProducer(historical.producer);
  assert.ok(Number.isSafeInteger(historical.jobId) && Number(historical.jobId) > 0);
  assert.ok(["failure", "cancelled"].includes(string(historical.conclusion)));
  assert.match(string(historical.ownershipSha256), /^[a-f0-9]{64}$/);
  assert.match(string(historical.custodySha256), /^[a-f0-9]{64}$/);
  assertSelectionOwnership(authorization.ownership);
  assertSelectionCleanupIntent(authorization.ownership);
  assert.equal(authorization.ownership.body.cleanup?.state, "blocked");
  assert.equal(authorization.ownership.sourceCommit, historical.sourceCommit);
  assert.equal(authorization.ownership.candidateSha256, authorization.candidateSha256);
  assert.equal(authorization.ownership.scope, authorization.scope);
  assert.deepEqual(authorization.ownership.producer, historical.producer);
  assert.equal(authorization.ownership.jobId, historical.jobId);
  assert.deepEqual(authorization.ownership.body.reviewedTarget, authorization.target);
}

async function canonicalAuthorization(path: string) {
  const bytes = await readFile(path);
  assert.ok(bytes.length > 0 && bytes.length <= 1_048_576);
  const value: unknown = JSON.parse(bytes.toString("utf8"));
  assertAuthorization(value);
  assert.ok(bytes.equals(Buffer.from(`${canonicalJson(value)}\n`)));
  return { value, sha256: sha256(bytes) };
}

export async function authorizeHistoricalSelectionCleanup(input: {
  candidateReferencePath: string;
  ownershipReferencePath: string;
  custodyReferencePath: string;
  targetPath: string;
  out: string;
}) {
  const paths = {
      candidateReferencePath: resolve(input.candidateReferencePath),
      ownershipReferencePath: resolve(input.ownershipReferencePath),
      custodyReferencePath: resolve(input.custodyReferencePath),
      targetPath: resolve(input.targetPath),
      out: resolve(input.out),
    },
    context = currentDeviceJobContext(),
    request = githubRequest(process.env.GITHUB_TOKEN),
    candidateReference = reference(await readJson(paths.candidateReferencePath)),
    ownershipReference = reference(await readJson(paths.ownershipReferencePath)),
    custodyReference = reference(await readJson(paths.custodyReferencePath)),
    target = (await readJson(paths.targetPath)) as TargetDescriptor;
  assertTarget(target);
  const current = await authorizeSelectionRecoveryJob(context, request);
  assert.equal(candidateReference.candidateSha256, ownershipReference.candidateSha256);
  assert.equal(candidateReference.candidateSha256, custodyReference.candidateSha256);
  const candidateArchive = await request.verifyArtifactMembers(
    candidateReference,
    Object.freeze({ "candidate.json": 8_000_000 }),
  );
  assert.deepEqual(candidateArchive.names, ["candidate.json"]);
  const candidateBytes = candidateArchive.members["candidate.json"];
  assert.ok(candidateBytes);
  const candidate: unknown = JSON.parse(candidateBytes.toString("utf8"));
  assertCandidate(candidate);
  assert.equal(candidateBytes.toString("utf8"), `${canonicalJson(candidate)}\n`);
  const candidateSha256 = sha256(candidateBytes);
  assert.equal(candidateSha256, candidateReference.candidateSha256);
  await verifyHistoricalCandidateProducer(candidate, candidateReference, request);
  const authenticated = await readHistoricalSelectionOwnershipArtifacts(
    {
      loaded: { candidate, hash: candidateSha256 },
      currentSourceCommit: context.sourceCommit,
      ownership: ownershipReference,
      custody: custodyReference,
    },
    request,
  );
  const ownership = authenticated.ownership.value;
  assertSelectionOwnership(ownership);
  assertSelectionCleanupIntent(ownership);
  assert.equal(ownership.body.cleanup?.state, "blocked");
  assert.deepEqual(ownership.body.reviewedTarget, target);
  const declared = object(object(target.operator).deployment),
    deployment = ownership.body.issuanceDeployment;
  assertDeployment(deployment);
  assert.equal(deployment.sourceCommit, ownership.sourceCommit);
  assert.equal(deployment.candidateSha256, candidateSha256);
  assert.equal(deployment.origin, declared.origin);
  assert.equal(deployment.workerName, declared.name);
  assert.equal(deployment.accountBindingSha256, target.accountBindingSha256);
  const custody = authenticated.custody.value;
  assert.equal(custody.sourceCommit, ownership.sourceCommit);
  assert.equal(custody.candidateSha256, ownership.candidateSha256);
  assert.equal(custody.scope, ownership.scope);
  assert.deepEqual(custody.producer, ownership.producer);
  assert.equal(custody.jobId, ownership.jobId);
  assert.ok(authenticated.conclusion !== null);
  const envelopes = custodyDocument(custody),
    expectedCustodyRoles = ownership.body.roles
      .filter((role) => role.issuance === "known")
      .map((role) => role.name)
      .sort();
  assert.deepEqual(Object.keys(envelopes).sort(), expectedCustodyRoles);
  for (const [name, envelope] of Object.entries(envelopes)) {
    const role: SelectionOwnedRole | undefined = ownership.body.roles.find(
      (candidateRole) => candidateRole.name === name,
    );
    assert.ok(role?.credential && role.custodySha256);
    assert.equal(sha256(canonicalJson(envelope)), role.custodySha256);
  }
  await saveJson(paths.out, {
    schemaVersion: 1,
    sourceCommit: context.sourceCommit,
    candidateSha256,
    scope: ownership.scope,
    checkedAt: new Date().toISOString(),
    producer: current.producer,
    jobId: current.job.id,
    target,
    historical: {
      sourceCommit: ownership.sourceCommit,
      candidate: candidateReference,
      ownership: ownershipReference,
      custody: custodyReference,
      producer: ownership.producer,
      jobId: ownership.jobId,
      conclusion: authenticated.conclusion,
      ownershipSha256: authenticated.ownership.sha256,
      custodySha256: authenticated.custody.sha256,
    },
    ownership,
  } satisfies SelectionRecoveryAuthorization);
}

export async function executeAuthorizedSelectionCleanup(input: {
  authorizationPath: string;
  out: string;
  confirmation: string;
}) {
  const authorizationPath = resolve(input.authorizationPath),
    out = resolve(input.out),
    context = currentDeviceJobContext(),
    authorization = await canonicalAuthorization(authorizationPath);
  assert.equal(context.job, "selection-recovery");
  assert.equal(context.operation, "recover");
  assert.equal(context.sourceCommit, authorization.value.sourceCommit);
  assert.equal(context.runId, authorization.value.producer.runId);
  assert.equal(context.runAttempt, authorization.value.producer.runAttempt);
  assert.equal(
    context.workflowRef,
    `${context.repository}/${authorization.value.producer.workflowPath}@refs/heads/main`,
  );
  assert.equal(context.runnerEnvironment, "github-hosted");
  assert.equal(context.runnerOs, "Linux");
  const historical = authorization.value.historical;
  assert.equal(
    input.confirmation,
    `recover selection cleanup ${historical.ownership.runId} ${historical.ownership.runAttempt} ${authorization.value.candidateSha256}`,
  );
  const admin = process.env.FORTIPI_ADMIN_TOKEN;
  assert.ok(admin && admin.length >= 32);
  const declared = object(object(authorization.value.target.operator).deployment),
    roles = new RoleContext(string(declared.origin), admin),
    result = await recoverSelectionCredentialCleanup({
      ownership: authorization.value.ownership,
      roles,
    });
  await saveJson(out, {
    schemaVersion: 1,
    recoveryOnly: true,
    qualified: false,
    sourceCommit: context.sourceCommit,
    historicalSourceCommit: authorization.value.historical.sourceCommit,
    candidateSha256: authorization.value.candidateSha256,
    scope: authorization.value.scope,
    producer: authorization.value.producer,
    jobId: authorization.value.jobId,
    checkedAt: new Date().toISOString(),
    authorizationSha256: authorization.sha256,
    historical: authorization.value.historical,
    body: result,
  });
  assert.equal(result.state, "complete", failure);
}

if (import.meta.main) {
  try {
    const args = cliArgs(),
      operation = process.argv[2];
    if (operation === "authorize")
      await authorizeHistoricalSelectionCleanup({
        candidateReferencePath: string(args.candidate),
        ownershipReferencePath: string(args.ownership),
        custodyReferencePath: string(args.custody),
        targetPath: string(args.target),
        out: string(args.out),
      });
    else if (operation === "recover")
      await executeAuthorizedSelectionCleanup({
        authorizationPath: string(args.authorization),
        out: string(args.out),
        confirmation: string(args.confirm),
      });
    else throw new Error(failure);
  } catch {
    process.stderr.write(`${failure}.\n`);
    process.exitCode = 1;
  }
}
