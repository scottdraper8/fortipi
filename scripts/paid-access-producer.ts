import assert from "node:assert/strict";
import { assertTokenFreeAuthority } from "./credential-authority.ts";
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
  verifyCandidateProducerTimes,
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

interface PaidCandidateInput {
  candidate: unknown;
  candidateSha256: string;
  candidateArtifact: ArtifactReference;
}

interface PaidProducerInput extends PaidCandidateInput {
  paidArtifact: ArtifactReference;
  gateSha256: string;
}

interface PaidTargetInput extends PaidCandidateInput {
  targetJson: unknown;
}

interface PaidAdmissionInput extends PaidTargetInput {
  dispatchJson: unknown;
}

type PaidAdmissionContext = { runId: number; runAttempt: number; runnerName?: string };

function paidCandidate(input: PaidCandidateInput) {
  const { candidate, candidateArtifact, candidateSha256 } = input;
  assertCandidate(candidate);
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
  return { candidate, candidateArtifact, candidateSha256 };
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

function paidRun(value: unknown, producer: Producer, sourceCommit: string) {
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
  return run;
}

function successfulRun(value: unknown, producer: Producer, sourceCommit: string): Window {
  const run = paidRun(value, producer, sourceCommit);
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
  assertPaidJobIdentity(job, producer, sourceCommit);
  assert.ok(job.status === "completed" && job.conclusion === "success", `${name} not successful`);
  const interval = window(job.started_at, job.completed_at);
  assert.ok(contains(attempt, interval.start, interval.end), `${name} outside attempt window`);
  return { id: integer(job.id), ...interval };
}

function assertPaidJobIdentity(
  job: Record<string, unknown>,
  producer: Producer,
  sourceCommit: string,
) {
  assert.equal(job.run_id, producer.runId, "Paid job run differs");
  assert.equal(job.head_sha, sourceCommit, "Paid job head differs");
  assert.equal(job.head_branch, "main", "Paid job branch differs");
  if (Object.hasOwn(job, "run_attempt"))
    assert.equal(job.run_attempt, producer.runAttempt, "Paid job attempt differs");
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

async function readPinnedPaidWorkflow(
  sourceCommit: string,
  workflowSha256: string,
  request: BoundedGitHubRequest,
) {
  const workflow = object(await request(`${base}/actions/workflows/${workflowFile}`));
  assert.equal(workflow.path, workflowPath, "Paid workflow path differs");
  assert.equal(workflow.state, "active", "Paid workflow not active");
  const workflowId = integer(workflow.id);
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
  return { workflowPath, workflowSha256, workflowId };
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
  const original = structuredClone(input);
  const { candidate, candidateArtifact, candidateSha256 } = paidCandidate(original);
  const { paidArtifact, gateSha256 } = original;
  const { sourceCommit, scope } = candidate;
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
  const workflow = await readPinnedPaidWorkflow(sourceCommit, workflowSha256, request);
  const producer: Producer = { ...workflow, runId, runAttempt };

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

function paidTarget(targetJson: unknown) {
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
  return { target: expected, targetSha256: sha256(targetJson) };
}

function paidAdmissionDispatch(dispatchJson: unknown, sourceCommit: string) {
  assert.ok(
    typeof dispatchJson === "string" &&
      dispatchJson.length <= 4096 &&
      Buffer.byteLength(dispatchJson) <= 4096,
    "Invalid paid dispatch input",
  );
  const dispatch = object(JSON.parse(dispatchJson));
  const { runId, runAttempt } = dispatch;
  const expected = {
    purpose: "deployment",
    repository: REPOSITORY,
    repositoryId: REPOSITORY_ID,
    ref: "refs/heads/main",
    sourceCommit,
    event: "workflow_dispatch",
    workflowRef: `${REPOSITORY}/${workflowPath}@refs/heads/main`,
    workflowCommit: sourceCommit,
    job: "admit-paid",
    runId: integer(runId),
    runAttempt: integer(runAttempt),
  };
  assert.ok(dispatchJson === `${canonicalJson(expected)}\n`, "Paid dispatch identity differs");
  return expected;
}

function hostedPaidInvocation() {
  assertTokenFreeAuthority();
  for (const key of [
    "NPM_TOKEN",
    "NODE_AUTH_TOKEN",
    "ACTIONS_ID_TOKEN_REQUEST_URL",
    "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
  ])
    assert.ok(!Object.hasOwn(process.env, key), "Paid admission received publication authority");

  const env = process.env;
  assert.ok(
    env.GITHUB_ACTIONS === "true" &&
      env.RUNNER_ENVIRONMENT === "github-hosted" &&
      env.RUNNER_OS === "Linux" &&
      env.RUNNER_ARCH === "X64",
    "Paid admission requires GitHub-hosted Linux x64",
  );
  assert.ok(
    env.GITHUB_REPOSITORY === REPOSITORY && env.GITHUB_REPOSITORY_ID === String(REPOSITORY_ID),
    "Paid admission repository differs",
  );
  assert.ok(
    env.GITHUB_REF === "refs/heads/main" &&
      env.GITHUB_EVENT_NAME === "workflow_dispatch" &&
      env.GITHUB_JOB === "admit-paid" &&
      env.GITHUB_WORKFLOW_REF === `${REPOSITORY}/${workflowPath}@refs/heads/main`,
    "Paid admission job differs",
  );
  assert.ok(
    env.GITHUB_SHA &&
      /^[a-f0-9]{40}$/.test(env.GITHUB_SHA) &&
      env.GITHUB_WORKFLOW_SHA === env.GITHUB_SHA,
    "Paid admission source differs",
  );
  const currentInteger = (value: string | undefined) => {
    const result = integer(Number(value));
    assert.ok(String(result) === value, "Invalid paid run coordinate");
    return result;
  };
  return {
    sourceCommit: env.GITHUB_SHA,
    runId: currentInteger(env.GITHUB_RUN_ID),
    runAttempt: currentInteger(env.GITHUB_RUN_ATTEMPT),
    runnerName: string(env.RUNNER_NAME, 128),
  };
}

async function readPaidAdmissionJob(
  producer: Producer,
  sourceCommit: string,
  request: BoundedGitHubRequest,
  clock: () => number,
  runnerName?: string,
) {
  const runPath = `${base}/actions/runs/${producer.runId}`;
  const attemptPath = `${runPath}/attempts/${producer.runAttempt}`;
  const executingStart = async (path: string) => {
    const run = paidRun(await request(path), producer, sourceCommit);
    assert.ok(
      run.status === "in_progress" && run.conclusion === null,
      "Paid admission attempt is not executing",
    );
    return time(run.run_started_at);
  };
  const runStart = await executingStart(runPath);
  const attemptStart = await executingStart(attemptPath);
  assert.ok(runStart <= attemptStart, "Paid admission attempt precedes its run");
  const list = object(await request(`${attemptPath}/jobs?per_page=${pageSize}&page=1`));
  assert.ok(
    (list.total_count === 1 || list.total_count === 2) &&
      Array.isArray(list.jobs) &&
      list.jobs.length === list.total_count,
    "Invalid paid admission job listing",
  );
  const jobs = list.jobs.map(object);
  const [admission, duplicate] = jobs.filter(({ name }) => name === "admit-paid");
  assert.ok(admission && !duplicate, "Expected exactly one current paid admission job");
  assertPaidJobIdentity(admission, producer, sourceCommit);
  const jobId = integer(admission.id);
  assert.ok(
    admission.status === "in_progress" &&
      admission.conclusion === null &&
      admission.completed_at === null,
    "Paid admission job is not executing",
  );
  const startedAt = time(admission.started_at);
  assert.ok(
    attemptStart <= startedAt && startedAt <= clock(),
    "Paid admission job outside attempt window",
  );
  for (const other of jobs.filter((row) => row !== admission)) {
    assertPaidJobIdentity(other, producer, sourceCommit);
    assert.ok(
      integer(other.id) !== jobId &&
        other.name === "cloudflare-paid" &&
        (other.status === "queued" || other.status === "pending" || other.status === "waiting") &&
        other.conclusion === null &&
        other.completed_at === null,
      "Paid writer must not execute ahead of admission",
    );
  }
  const runner =
    runnerName === undefined
      ? undefined
      : {
          id: integer(admission.runner_id),
          name: string(admission.runner_name, 128),
        };
  if (runner) {
    assert.ok(runner.name === runnerName, "Paid admission runner differs");
    assert.deepEqual(admission.labels, ["ubuntu-24.04"], "Paid admission runner label differs");
  }
  assert.equal(await executingStart(runPath), runStart, "Latest paid run start changed");
  return { jobId, startedAt, attemptStart, runStart, runner };
}

async function verifyCurrentPaidAdmission<T extends PaidTargetInput>(
  input: T,
  readContext: (original: T, sourceCommit: string) => PaidAdmissionContext,
  approvedWorkflowSha256: string,
  request: BoundedGitHubRequest,
  clock: () => number,
) {
  const original = structuredClone(input);
  const { candidate, candidateArtifact, candidateSha256 } = paidCandidate(original);
  const { sourceCommit, scope } = candidate;
  const { runId, runAttempt, runnerName } = readContext(original, sourceCommit);
  const { target, targetSha256 } = paidTarget(original.targetJson);
  const workflowSha256 = digest(approvedWorkflowSha256);
  const sampleClock = monotonicClock(clock);
  await trustedMain(candidate, request);
  const workflow = await readPinnedPaidWorkflow(sourceCommit, workflowSha256, request);
  const producer: Producer = { ...workflow, runId, runAttempt };
  const admission = await readPaidAdmissionJob(
    producer,
    sourceCommit,
    request,
    sampleClock,
    runnerName,
  );
  const { expiresAt, freshThrough } = await verifyCandidateProducerTimes(
    candidate,
    candidateArtifact,
    request,
    sampleClock(),
  );
  await trustedMain(candidate, request);
  const latest = await readPaidAdmissionJob(
    producer,
    sourceCommit,
    request,
    sampleClock,
    runnerName,
  );
  assert.deepEqual(latest, admission, "Current paid admission job changed");
  const observedAt = sampleClock();
  assert.ok(expiresAt > observedAt, "Expired candidate artifact");
  assert.ok(observedAt <= freshThrough, "Stale candidate producer");
  return {
    candidateSha256,
    sourceCommit,
    scope,
    producer,
    admissionJobId: admission.jobId,
    ...(admission.runner && { runner: admission.runner }),
    targetSha256,
    accountBindingSha256: target.accountBindingSha256,
    candidateExpiresAt: expiresAt,
    candidateFreshThrough: freshThrough,
  };
}

/** Current read-only admission, not writer permission or a completed producer proof. */
export async function authenticateCurrentPaidAdmission(
  input: PaidAdmissionInput,
  approvedWorkflowSha256: string,
  request: BoundedGitHubRequest,
  clock: () => number = Date.now,
) {
  return verifyCurrentPaidAdmission(
    input,
    ({ dispatchJson }, source) => paidAdmissionDispatch(dispatchJson, source),
    approvedWorkflowSha256,
    request,
    clock,
  );
}

/** Bind the current read-only observation to the invoking hosted runner, without granting authority. */
export async function authenticateHostedPaidAdmission(
  input: PaidTargetInput,
  approvedWorkflowSha256: string,
  request: BoundedGitHubRequest,
  clock: () => number = Date.now,
) {
  const invocation = hostedPaidInvocation();
  const proof = await verifyCurrentPaidAdmission(
    input,
    (_, source) => {
      assert.ok(source === invocation.sourceCommit, "Paid admission source differs");
      return invocation;
    },
    approvedWorkflowSha256,
    request,
    clock,
  );
  assert.deepEqual(hostedPaidInvocation(), invocation, "Paid admission invoking context changed");
  assert.ok(proof.runner);
  return { ...proof, runner: proof.runner };
}

/** Bind checked read access to this target for same-process use, not deployment authority. */
export async function bindPaidAccessToTarget(
  input: PaidProducerInput,
  targetJson: unknown,
  approvedWorkflowSha256: string,
  request: BoundedGitHubRequest,
  clock: () => number = Date.now,
) {
  const { target: expected, targetSha256 } = paidTarget(targetJson);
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
