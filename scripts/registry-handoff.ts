import assert from "node:assert/strict";
import type { PublicationJournal } from "./prepare-release.ts";
import {
  type ArtifactReference,
  assertCandidate,
  type BoundedGitHubRequest,
  type CandidateManifest,
  canonicalJson,
  digest,
  integer,
  object,
  REPOSITORY,
  REPOSITORY_ID,
  sha256,
  string,
} from "./verify-release-gates.ts";

const workflowPath = ".github/workflows/release.yml";
const successorSlot = "registry-verify";
const repo = `/repos/${REPOSITORY}`;
const actions = `${repo}/actions`;
const journalMember = "journal.json";
const journalBounds = Object.freeze({ [journalMember]: 16_384 });
type ReadGitHub = ((path: string) => Promise<unknown>) &
  Pick<BoundedGitHubRequest, "verifyArtifactMembers">;

interface CurrentRun {
  runId: number;
  runAttempt: number;
  sourceCommit: string;
  jobSlot: string;
}

function time(value: unknown): number {
  const text = string(value, 24);
  const timestamp = Date.parse(text);
  assert.ok(
    /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/.test(text) &&
      Number.isFinite(timestamp) &&
      new Date(timestamp).toISOString() ===
        (text.length === 24 ? text : text.replace("Z", ".000Z")),
    "Invalid publication timestamp",
  );
  return timestamp;
}

async function pages(request: ReadGitHub, path: string, key: "jobs" | "artifacts") {
  const rows = new Map<number, Record<string, unknown>>();
  let total: number | undefined;
  for (let page = 1; page <= 20; page++) {
    const data = object(await request(`${path}?per_page=100&page=${page}`));
    const count = data.total_count;
    assert.ok(
      typeof count === "number" && Number.isSafeInteger(count) && count >= 0 && count <= 2000,
      "Invalid publication API count",
    );
    total ??= count;
    assert.ok(count === total, "Publication API count changed during pagination");
    const items = data[key];
    assert.ok(
      Array.isArray(items) && items.length === Math.min(100, total - rows.size),
      "Incomplete publication API page",
    );
    for (const item of items) {
      const row = object(item);
      const id = integer(row.id);
      string(row.name);
      assert.ok(!rows.has(id), "Duplicate publication API ID");
      rows.set(id, row);
    }
    if (rows.size === total) return [...rows.values()];
  }
  throw new Error("Publication API pagination bound");
}

function activeRun(value: unknown, current: CurrentRun, workflowId: number) {
  const run = object(value);
  assert.ok(
    run.id === current.runId &&
      run.run_attempt === current.runAttempt &&
      run.workflow_id === workflowId &&
      run.head_sha === current.sourceCommit &&
      run.head_branch === "main" &&
      run.event === "workflow_dispatch" &&
      [workflowPath, `${workflowPath}@main`, `${workflowPath}@refs/heads/main`].includes(
        string(run.path),
      ) &&
      object(run.repository).id === REPOSITORY_ID &&
      object(run.head_repository).id === REPOSITORY_ID,
    "Publication parent identity differs",
  );
  assert.ok(
    run.status === "in_progress" && run.conclusion === null,
    "Publication parent is not active",
  );
  return time(run.run_started_at);
}

function sameAttempt(job: Record<string, unknown>, current: CurrentRun): boolean {
  return (
    job.run_id === current.runId &&
    job.run_attempt === current.runAttempt &&
    job.head_sha === current.sourceCommit
  );
}

function activeSuccessor(
  jobs: Record<string, unknown>[],
  current: CurrentRun,
  publisherCompleted: number,
  now: number,
) {
  const matches = jobs.filter((job) => job.name === current.jobSlot);
  const [job] = matches;
  assert.ok(matches.length === 1 && job, "Missing or duplicate registry successor job");
  assert.ok(sameAttempt(job, current), "Registry successor job identity differs");
  assert.ok(
    job.status === "in_progress" && job.conclusion === null && job.completed_at === null,
    "Registry successor job is not active",
  );
  const started = time(job.started_at);
  assert.ok(publisherCompleted <= started && started <= now, "Invalid registry successor window");
  return { id: job.id, started };
}

function closed(value: Record<string, unknown>, keys: readonly string[]) {
  assert.ok(
    Object.keys(value).length === keys.length && keys.every((key) => Object.hasOwn(value, key)),
    "Unexpected publication journal fields",
  );
}

function readJournal(
  bytes: Buffer,
  candidate: CandidateManifest,
  hash: string,
  publisherStarted: number,
  latestUpdate: number,
): PublicationJournal {
  let parsed: unknown;
  try {
    parsed = JSON.parse(bytes.toString("utf8"));
  } catch {
    throw new Error("Invalid publication journal JSON");
  }
  const journal = object(parsed);
  closed(journal, ["schemaVersion", "candidateSha256", "sourceCommit", "scope", "packages"]);
  assert.ok(
    journal.schemaVersion === 1 &&
      journal.candidateSha256 === hash &&
      journal.sourceCommit === candidate.sourceCommit &&
      journal.scope === candidate.scope,
    "Publication journal candidate differs",
  );
  assert.ok(
    Array.isArray(journal.packages) && journal.packages.length === 5,
    "Expected five journal packages",
  );
  const remaining = new Map(candidate.packages.map((pkg) => [pkg.name, pkg]));
  for (const value of journal.packages) {
    const row = object(value);
    closed(row, ["name", "version", "sha256", "state", "updatedAt", "attemptedBy"]);
    const name = string(row.name);
    const pkg = remaining.get(name);
    assert.ok(
      pkg && row.version === pkg.version && row.sha256 === pkg.sha256,
      "Unmatched journal package",
    );
    remaining.delete(name);
    assert.ok(row.state === "available", "Journal package is not available");
    const updated = time(row.updatedAt);
    assert.ok(
      publisherStarted <= updated && updated <= latestUpdate,
      "Journal package update outside publisher upload window",
    );
    if (row.attemptedBy !== null) {
      const attempt = object(row.attemptedBy);
      closed(attempt, ["runId", "runAttempt"]);
      integer(attempt.runId);
      integer(attempt.runAttempt);
    }
  }
  assert.ok(
    bytes.equals(Buffer.from(`${canonicalJson(journal)}\n`)),
    "Noncanonical publication journal",
  );
  return parsed as PublicationJournal;
}

/** Read-only handoff. The caller must authenticate the candidate separately and supply a trusted
 * GitHub REST/ZIP reader and clock. The invoking run ID, attempt, SHA and GITHUB_JOB slot must come
 * from the trusted release workflow context, never from upload outputs or caller-controlled inputs.
 * The slot must be a single job whose REST name equals its workflow job key, not a matrix or alias.
 * The upload reference and publisher ID are corroborated here; journal attribution is preserved,
 * not authenticated as historical provenance. */
export async function authenticateRegistryHandoff(
  { candidate, hash }: { candidate: CandidateManifest; hash: string },
  current: CurrentRun,
  publisherJobId: number,
  upload: ArtifactReference,
  request: ReadGitHub,
  clock = Date.now,
): Promise<{
  publisherJobId: number;
  artifact: ArtifactReference;
  journalSha256: string;
  journal: PublicationJournal;
}> {
  const bound = structuredClone(candidate);
  assertCandidate(bound);
  assert.ok(
    bound.publishable && bound.producer.workflowPath === workflowPath,
    "Expected release candidate",
  );
  assert.ok(
    sha256(`${canonicalJson(bound)}\n`) === digest(hash),
    "Candidate metadata hash differs",
  );
  const { workflowId, workflowSha256 } = bound.producer;
  const identity = { ...current };
  const runId = integer(identity.runId);
  const runAttempt = integer(identity.runAttempt);
  assert.ok(identity.sourceCommit === bound.sourceCommit, "Current source differs from candidate");
  assert.ok(identity.jobSlot === successorSlot, "Expected invoking registry successor slot");
  integer(publisherJobId);
  const artifactId = integer(upload.artifactId);
  const artifactDigest = string(upload.artifactDigest, 71);
  const name = `publication-${bound.sourceCommit}-${bound.scope}-${runId}-${runAttempt}`;
  assert.ok(
    upload.runId === runId &&
      upload.runAttempt === runAttempt &&
      upload.candidateSha256 === hash &&
      upload.artifactName === name &&
      /^sha256:[a-f0-9]{64}$/.test(artifactDigest),
    "Publication upload outputs differ from current identity",
  );
  const artifact = Object.freeze({
    runId,
    runAttempt,
    artifactId,
    artifactDigest,
    artifactName: name,
    candidateSha256: hash,
  });

  const runPath = `${actions}/runs/${runId}`;
  const attemptPath = `${runPath}/attempts/${runAttempt}`;
  const parentStart = activeRun(await request(runPath), identity, workflowId);
  const attemptStart = activeRun(await request(attemptPath), identity, workflowId);
  const workflow = object(await request(`${actions}/workflows/${workflowId}`));
  assert.ok(
    workflow.id === workflowId && workflow.path === workflowPath && workflow.state === "active",
  );
  const content = object(
    await request(`${repo}/contents/${workflowPath}?ref=${bound.sourceCommit}`),
  );
  assert.ok(
    content.encoding === "base64" &&
      typeof content.content === "string" &&
      content.content.length <= 4_000_000,
  );
  const encoded = content.content.replaceAll("\n", "");
  const workflowBytes = Buffer.from(encoded, "base64");
  assert.ok(
    workflowBytes.toString("base64") === encoded && sha256(workflowBytes) === workflowSha256,
    "Publication workflow bytes differ",
  );

  const readJobs = () => pages(request, `${attemptPath}/jobs`, "jobs");
  const jobs = await readJobs();
  const publishers = jobs.filter((job) => job.name === "publish");
  const [job] = publishers;
  assert.ok(publishers.length === 1 && job, "Missing or duplicate publisher job");
  assert.ok(
    job.id === publisherJobId && sameAttempt(job, identity),
    "Publisher job identity differs",
  );
  assert.ok(
    job.status === "completed" && job.conclusion === "success",
    "Publisher job did not succeed",
  );
  const started = time(job.started_at);
  const completedAt = string(job.completed_at, 24);
  const completed = time(completedAt);
  const now = clock();
  assert.ok(
    parentStart < started && attemptStart < started && started <= completed && completed <= now,
    "Invalid publisher job window",
  );
  const successor = activeSuccessor(jobs, identity, completed, now);

  const matches = (await pages(request, `${runPath}/artifacts`, "artifacts")).filter(
    (row) => row.name === name,
  );
  assert.ok(matches.length === 1, "Missing or duplicate publication artifact");
  const matchUpload = (item: Record<string, unknown>) => {
    assert.ok(
      item.id === artifactId && item.name === name && item.digest === artifactDigest,
      "Publication artifact metadata differs from upload",
    );
  };
  const listed = object(matches[0]);
  matchUpload(listed);
  const saved = object(await request(`${actions}/artifacts/${artifactId}`));
  matchUpload(saved);
  for (const value of [
    saved.workflow_run,
    ...(Object.hasOwn(listed, "workflow_run") ? [listed.workflow_run] : []),
  ]) {
    const origin = object(value);
    assert.ok(
      origin.id === runId &&
        origin.repository_id === REPOSITORY_ID &&
        origin.head_repository_id === REPOSITORY_ID &&
        origin.head_branch === "main" &&
        origin.head_sha === bound.sourceCommit,
      "Publication artifact origin differs",
    );
  }
  const createdAt = string(saved.created_at, 24);
  const created = time(createdAt);
  const expires = time(saved.expires_at);
  assert.ok(
    started <= created && created <= completed,
    "Publication artifact outside publisher job window",
  );
  assert.ok(saved.expired === false && expires > clock(), "Publication artifact expired");
  for (const field of ["expired", "created_at", "expires_at"]) {
    assert.ok(
      !Object.hasOwn(listed, field) || listed[field] === saved[field],
      "Publication artifact listing and detail differ",
    );
  }
  // The bounded reader requires exactly journal.json among regular members, ignoring directories.
  const { members } = await request.verifyArtifactMembers(artifact, journalBounds);
  const bytes = members[journalMember];
  assert.ok(bytes);
  // REST may truncate timestamps; neither interval overrides a more precise cutoff.
  const latestUpdate = Math.min(
    created + (createdAt.includes(".") ? 0 : 999),
    completed + (completedAt.includes(".") ? 0 : 999),
    clock(),
  );
  const journal = readJournal(bytes, bound, hash, started, latestUpdate);

  // A slow download must not authorize a finished successor or a changed run window.
  const refreshedJobs = await readJobs();
  const refreshed = activeSuccessor(refreshedJobs, identity, completed, clock());
  assert.ok(
    refreshed.id === successor.id && refreshed.started === successor.started,
    "Registry successor job changed",
  );
  assert.ok(
    activeRun(await request(attemptPath), identity, workflowId) === attemptStart,
    "Publication attempt window changed",
  );
  assert.ok(
    activeRun(await request(runPath), identity, workflowId) === parentStart,
    "Publication parent window changed",
  );
  assert.ok(expires > clock(), "Publication artifact expired during verification");
  return { publisherJobId, artifact, journalSha256: sha256(bytes), journal };
}
