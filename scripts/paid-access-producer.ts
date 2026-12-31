import assert from "node:assert/strict";
import { assertTarget } from "./target-descriptor.ts";
import {
  type ArtifactReference,
  assertCandidate,
  type BoundedGitHubRequest,
  canonicalJson,
  digest,
  freshness,
  integer,
  object,
  type Producer,
  REPOSITORY,
  REPOSITORY_ID,
  readPaidCloudflareAccessArchive,
  sha256,
  string,
  trustedMain,
  verifyProducer,
} from "./verify-release-gates.ts";

const base = `/repos/${REPOSITORY}`;
const workflowFile = "access-paid-preflight.yml";
const workflowPath = `.github/workflows/${workflowFile}`;
const pageSize = 100;
const maximumArtifactPages = 5;
// The paid reader allows two 8 KiB members; bounded ZIP transport adds 64 KiB of overhead.
const maximumArchiveBytes = 2 * 8192 + 65_536;
const maximumWorkflowBytes = 65_536;
const maximumTargetBytes = 65_536;

interface PaidProducerInput {
  candidate: unknown;
  candidateSha256: string;
  candidateArtifact: ArtifactReference;
  paidArtifact: ArtifactReference;
  gateSha256: string;
}

function monotonicClock(clock: () => number) {
  let last = Number.MIN_SAFE_INTEGER;
  return () => {
    const now = clock();
    assert.ok(Number.isSafeInteger(now) && now >= last, "Paid verification clock moved backwards");
    last = now;
    return now;
  };
}

function time(value: unknown): number {
  const text = string(value, 24);
  const instant = new Date(text);
  assert.ok(Number.isFinite(instant.getTime()), "Invalid GitHub timestamp");
  const canonical = instant.toISOString();
  assert.ok(
    text === canonical || text === canonical.replace(/\.000Z$/, "Z"),
    "Invalid GitHub timestamp",
  );
  return instant.getTime();
}

function window(startedAt: unknown, completedAt: unknown) {
  const start = time(startedAt);
  const end = time(completedAt);
  assert.ok(start <= end, "Reversed producer window");
  return { start, end };
}

type Window = ReturnType<typeof window>;
const contains = ({ start, end }: Window, first: number, last = first) =>
  start <= first && last <= end;

function successfulRun(value: unknown, producer: Producer, sourceCommit: string): Window {
  const run = object(value);
  assert.equal(run.id, producer.runId, "Paid run identity differs");
  assert.equal(run.run_attempt, producer.runAttempt, "Superseded paid attempt");
  assert.equal(run.workflow_id, producer.workflowId, "Paid run workflow differs");
  assert.equal(run.event, "workflow_dispatch", "Paid run event differs");
  assert.equal(run.head_sha, sourceCommit, "Paid run head differs");
  assert.equal(run.head_branch, "main", "Paid run branch differs");
  assert.equal(object(run.repository).id, REPOSITORY_ID, "Paid run repository differs");
  assert.equal(object(run.head_repository).id, REPOSITORY_ID, "Paid run head repository differs");
  assert.ok(
    [workflowPath, `${workflowPath}@main`, `${workflowPath}@refs/heads/main`].includes(
      string(run.path),
    ),
    "Paid run workflow path differs",
  );
  assert.ok(run.status === "completed" && run.conclusion === "success", "Paid run not successful");
  return window(run.run_started_at, run.updated_at);
}

async function runHistory(
  request: BoundedGitHubRequest,
  runPath: string,
  attemptPath: string,
  producer: Producer,
  sourceCommit: string,
) {
  const attempt = successfulRun(await request(attemptPath), producer, sourceCommit);
  // The run endpoint reports the latest attempt, not just the requested history.
  const run = successfulRun(await request(runPath), producer, sourceCommit);
  assert.ok(contains(run, attempt.start, attempt.end), "Paid attempt outside run window");
  return { run, attempt };
}

function paidJob(
  jobs: Record<string, unknown>[],
  name: string,
  producer: Producer,
  sourceCommit: string,
  attempt: Window,
) {
  const [job, duplicate] = jobs.filter((row) => row.name === name);
  assert.ok(job && !duplicate, `Expected one ${name} job`);
  assert.equal(job.run_id, producer.runId, "Paid job run differs");
  assert.equal(job.head_sha, sourceCommit, "Paid job head differs");
  assert.equal(job.head_branch, "main", "Paid job branch differs");
  if (Object.hasOwn(job, "run_attempt"))
    assert.equal(job.run_attempt, producer.runAttempt, "Paid job attempt differs");
  assert.ok(job.status === "completed" && job.conclusion === "success", `${name} not successful`);
  const interval = window(job.started_at, job.completed_at);
  assert.ok(contains(attempt, interval.start, interval.end), `${name} outside attempt window`);
  return { id: integer(job.id), ...interval };
}

async function listedArchive(request: BoundedGitHubRequest, path: string, ref: ArtifactReference) {
  let total: number | undefined;
  const ids = new Set<number>();
  let selected: Record<string, unknown> | undefined;
  for (let page = 1; page <= maximumArtifactPages; page++) {
    const data = object(await request(`${path}/artifacts?per_page=${pageSize}&page=${page}`));
    total ??= integer(data.total_count);
    assert.ok(total <= maximumArtifactPages * pageSize, "Paid artifact pagination bound");
    assert.equal(data.total_count, total, "Paid artifact listing count changed");
    assert.ok(
      Array.isArray(data.artifacts) &&
        data.artifacts.length === Math.min(pageSize, total - ids.size),
      "Incomplete paid artifact listing",
    );
    for (const entry of data.artifacts) {
      const row = object(entry);
      const id = integer(row.id);
      const name = string(row.name);
      assert.ok(!ids.has(id), "Repeated artifact ID in paid listing");
      ids.add(id);
      if (name !== ref.artifactName) continue;
      // Do not filter on expiry; an expired artifact with the same name is ambiguous too.
      assert.ok(!selected, "Duplicate paid artifact name");
      selected = row;
    }
    if (ids.size === total) break;
  }
  assert.ok(
    selected && ids.size === total && selected.id === ref.artifactId,
    "Missing nominated paid artifact",
  );
  return selected;
}

function archiveLineage(value: unknown, ref: ArtifactReference, sourceCommit: string): void {
  const run = object(value);
  assert.equal(run.id, ref.runId, "Paid artifact run differs");
  assert.equal(run.repository_id, REPOSITORY_ID, "Paid artifact repository differs");
  assert.equal(run.head_repository_id, REPOSITORY_ID, "Paid artifact head repository differs");
  assert.equal(run.head_sha, sourceCommit, "Paid artifact head differs");
  assert.equal(run.head_branch, "main", "Paid artifact branch differs");
}

function archiveMetadata(row: Record<string, unknown>, ref: ArtifactReference, writer: Window) {
  assert.equal(row.id, ref.artifactId, "Paid artifact ID differs");
  assert.equal(row.name, ref.artifactName, "Paid artifact name differs");
  assert.equal(row.digest, ref.artifactDigest, "Paid artifact digest differs");
  assert.equal(row.expired, false, "Expired paid artifact");
  const size = integer(row.size_in_bytes);
  assert.ok(size <= maximumArchiveBytes, "Paid artifact size bound");
  const creation = string(row.created_at, 24);
  const createdAt = time(creation);
  // A seconds-only timestamp cannot order events within that encoded second.
  const creationUpperBound = createdAt + (creation.length === 20 ? 999 : 0);
  const expiresAt = time(row.expires_at);
  assert.ok(contains(writer, createdAt), "Paid artifact created outside writer window");
  assert.ok(expiresAt > createdAt, "Invalid paid artifact expiry");
  return { size, createdAt, creationUpperBound, expiresAt };
}

/**
 * Observe original paid producer evidence, not permission to run paid validation.
 * The caller must independently review and pin the exact workflow bytes and protected
 * environment policy: literal admission and writer jobs, credential-free prerequisite,
 * static paid-validation environment and sole writer upload. REST job names cannot
 * establish that topology or environment protection by themselves. The expected
 * gate digest is also caller-supplied, not learned from the downloaded ZIP.
 */
async function authenticatePaidAccessProducer(
  input: PaidProducerInput,
  approvedWorkflowSha256: string,
  request: BoundedGitHubRequest,
  clock: () => number,
) {
  const sampleClock = monotonicClock(clock);
  const { candidate, candidateArtifact, paidArtifact, candidateSha256, gateSha256 } =
    structuredClone(input);
  assertCandidate(candidate);
  const { sourceCommit, scope } = candidate;
  assert.equal(
    sha256(`${canonicalJson(candidate)}\n`),
    digest(candidateSha256),
    "Candidate metadata digest differs",
  );
  assert.equal(
    candidateArtifact.candidateSha256,
    candidateSha256,
    "Candidate archive reference differs",
  );
  assert.equal(
    paidArtifact.candidateSha256,
    candidateSha256,
    "Paid archive reference candidate differs",
  );
  digest(gateSha256);
  const workflowSha256 = digest(approvedWorkflowSha256);
  const runId = integer(paidArtifact.runId);
  const runAttempt = integer(paidArtifact.runAttempt);
  const artifactId = integer(paidArtifact.artifactId);
  assert.match(string(paidArtifact.artifactDigest, 71), /^sha256:[a-f0-9]{64}$/);
  assert.equal(
    paidArtifact.artifactName,
    `paid-cloudflare-access-${sourceCommit}-${scope}-${runId}-${runAttempt}`,
    "Paid access artifact name differs",
  );

  await trustedMain(candidate, request);
  const candidateExpiresAt = await verifyProducer(
    candidate,
    "candidate",
    candidate.producer,
    candidateArtifact,
    request,
    sampleClock(),
  );
  const workflow = object(await request(`${base}/actions/workflows/${workflowFile}`));
  assert.equal(workflow.path, workflowPath, "Paid workflow path differs");
  assert.equal(workflow.state, "active", "Paid workflow not active");
  const producer: Producer = {
    workflowPath,
    workflowSha256,
    workflowId: integer(workflow.id),
    runId,
    runAttempt,
  };
  const content = object(await request(`${base}/contents/${workflowPath}?ref=${sourceCommit}`));
  assert.equal(content.type, "file", "Paid workflow content is not a file");
  assert.equal(content.path, workflowPath, "Paid workflow content path differs");
  assert.equal(content.encoding, "base64");
  assert.ok(
    typeof content.content === "string" && content.content.length <= 2 * maximumWorkflowBytes,
    "Paid workflow content bound",
  );
  const encoded = content.content.replaceAll("\n", "");
  const bytes = Buffer.from(encoded, "base64");
  assert.ok(
    bytes.length > 0 &&
      bytes.length <= maximumWorkflowBytes &&
      bytes.toString("base64") === encoded,
    "Invalid paid workflow bytes",
  );
  assert.equal(sha256(bytes), workflowSha256, "Paid workflow source digest differs");

  const runPath = `${base}/actions/runs/${runId}`;
  const attemptPath = `${runPath}/attempts/${runAttempt}`;
  const history = await runHistory(request, runPath, attemptPath, producer, sourceCommit);
  const listing = object(await request(`${attemptPath}/jobs?per_page=${pageSize}&page=1`));
  assert.ok(
    listing.total_count === 2 && Array.isArray(listing.jobs) && listing.jobs.length === 2,
    "Expected exactly two paid attempt jobs",
  );
  const jobs = listing.jobs.map(object);
  const admission = paidJob(jobs, "admit-paid", producer, sourceCommit, history.attempt);
  const writer = paidJob(jobs, "cloudflare-paid", producer, sourceCommit, history.attempt);
  assert.notEqual(admission.id, writer.id, "Duplicate paid job ID");
  assert.ok(admission.end <= writer.start, "Paid writer started before admission completed");

  const listed = await listedArchive(request, runPath, paidArtifact);
  const saved = object(await request(`${base}/actions/artifacts/${artifactId}`));
  archiveLineage(saved.workflow_run, paidArtifact, sourceCommit);
  if (Object.hasOwn(listed, "workflow_run"))
    archiveLineage(listed.workflow_run, paidArtifact, sourceCommit);
  const metadata = archiveMetadata(saved, paidArtifact, writer);
  assert.deepEqual(
    archiveMetadata(listed, paidArtifact, writer),
    metadata,
    "Paid artifact listing differs from detail",
  );

  const assertFresh = (now: number) => {
    assert.ok(candidateExpiresAt > now, "Expired candidate artifact");
    assert.ok(metadata.expiresAt > now, "Expired paid artifact");
    freshness(new Date(history.run.end).toISOString(), 24, now);
    freshness(new Date(history.attempt.end).toISOString(), 24, now);
    freshness(new Date(metadata.createdAt).toISOString(), 24, now);
  };
  const beforeRead = sampleClock();
  assertFresh(beforeRead);
  const result = await readPaidCloudflareAccessArchive(
    { candidateSha256, sourceCommit, scope },
    paidArtifact,
    gateSha256,
    request,
    beforeRead,
  );
  assert.deepEqual(result.producer, producer, "Paid gate producer differs from original history");
  const checkedAt = time(result.checkedAt);
  assert.ok(contains(writer, checkedAt), "Paid result checked outside writer window");
  assert.ok(checkedAt <= metadata.creationUpperBound, "Paid result checked after archive creation");

  await trustedMain(candidate, request);
  const finalHistory = await runHistory(request, runPath, attemptPath, producer, sourceCommit);
  assert.deepEqual(finalHistory, history, "Original paid run or attempt window changed");
  const observedAt = sampleClock();
  assertFresh(observedAt);
  freshness(result.checkedAt, 24, observedAt);
  return {
    proof: { ...result, writerJobId: writer.id, expiresAt: metadata.expiresAt },
    candidateExpiresAt,
    sampleClock,
  };
}

export async function verifyPaidAccessProducer(
  input: PaidProducerInput,
  approvedWorkflowSha256: string,
  request: BoundedGitHubRequest,
  clock: () => number = Date.now,
) {
  return (await authenticatePaidAccessProducer(input, approvedWorkflowSha256, request, clock))
    .proof;
}

/** Bind checked read access to this target for same-process use, not deployment authority. */
export async function bindPaidAccessToTarget(
  input: PaidProducerInput,
  targetJson: unknown,
  approvedWorkflowSha256: string,
  request: BoundedGitHubRequest,
  clock: () => number = Date.now,
) {
  assert.ok(
    typeof targetJson === "string" &&
      targetJson.length <= maximumTargetBytes &&
      Buffer.byteLength(targetJson) <= maximumTargetBytes,
    "Paid target requires bounded canonical JSON",
  );
  const expected: unknown = JSON.parse(targetJson);
  assertTarget(expected);
  assert.ok(`${canonicalJson(expected)}\n` === targetJson, "Paid target JSON is not canonical");
  assert.equal(expected.slot, "paid-validation", "Original paid access requires a paid target");
  const targetSha256 = sha256(targetJson);
  const { proof, candidateExpiresAt, sampleClock } = await authenticatePaidAccessProducer(
    input,
    approvedWorkflowSha256,
    request,
    clock,
  );
  assert.ok(
    proof.accountBindingSha256 === expected.accountBindingSha256,
    "Paid access account differs from target",
  );
  const { checkedAt, expiresAt } = proof;
  function readCurrentTarget(currentTargetJson: unknown) {
    const now = sampleClock();
    assert.ok(candidateExpiresAt > now, "Expired candidate artifact");
    assert.ok(expiresAt > now, "Expired paid artifact");
    freshness(checkedAt, 24, now);
    assert.ok(currentTargetJson === targetJson, "Bound paid target differs");
    return structuredClone(expected);
  }
  readCurrentTarget(targetJson);
  return Object.freeze({ targetSha256, proof: Object.freeze(proof), readCurrentTarget });
}
