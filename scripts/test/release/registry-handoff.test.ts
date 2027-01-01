import assert from "node:assert/strict";
import { mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import test, { type TestContext } from "node:test";
import type { PublicationJournal } from "../../prepare-release.ts";
import { authenticateRegistryHandoff } from "../../registry-handoff.ts";
import {
  canonicalJson,
  githubRequest,
  REPOSITORY,
  REPOSITORY_ID,
  sha256,
} from "../../verify-release-gates.ts";
import { candidate, directoryArchive, httpFixture, temporary } from "./fixtures.ts";

const now = Date.parse("2026-12-29T12:00:00Z");
const iso = (delta: number) => new Date(now + delta).toISOString();
const publisherStart = -30_000;
const publisherEnd = -15_000;
const zipCreated = -16_000;
const successorSlot = "registry-verify";
const repo = `/repos/${REPOSITORY}`;
const actions = `${repo}/actions`;
const runPath = `${actions}/runs/20`;
const attemptPath = `${runPath}/attempts/3`;
const page = "?per_page=100&page=";
const jobs = `${attemptPath}/jobs${page}`;
const artifacts = `${runPath}/artifacts${page}`;
const detail = `${actions}/artifacts/81`;
const zipPath = `${detail}/zip`;
const canonical = (journal: unknown) => `${canonicalJson(journal)}\n`;

async function fixture(t: TestContext) {
  const c = candidate();
  c.createdAt = iso(-360_000);
  const workflow = await readFile(
    new URL("../../../.github/workflows/release.yml", import.meta.url),
  );
  c.producer.workflowSha256 = sha256(workflow);
  const hash = sha256(canonical(c));
  const context = {
    runId: 20,
    runAttempt: 3,
    sourceCommit: c.sourceCommit,
    jobSlot: successorSlot,
  };
  const journal: PublicationJournal = {
    schemaVersion: 1,
    candidateSha256: hash,
    sourceCommit: c.sourceCommit,
    scope: c.scope,
    packages: c.packages.map((pkg, index) => ({
      name: pkg.name,
      version: pkg.version,
      sha256: pkg.sha256,
      state: "available",
      updatedAt: iso(-16_500),
      attemptedBy:
        [null, { runId: 19, runAttempt: 2 }, { runId: 20, runAttempt: 3 }][index % 3] ?? null,
    })),
  };
  const ref = {
    runId: 20,
    runAttempt: 3,
    candidateSha256: hash,
    artifactId: 81,
    artifactName: `publication-${c.sourceCommit}-${c.scope}-20-3`,
    artifactDigest: "",
  };
  const parent = {
    id: 20,
    run_attempt: 3,
    workflow_id: 1,
    head_sha: c.sourceCommit,
    head_branch: "main",
    repository: { id: REPOSITORY_ID },
    head_repository: { id: REPOSITORY_ID },
    event: "workflow_dispatch",
    path: ".github/workflows/release.yml@refs/heads/main",
    status: "in_progress",
    conclusion: null,
    run_started_at: iso(-60_000),
  };
  const attempt = { ...parent, run_started_at: iso(-45_000) };
  const publisher = {
    id: 42,
    name: "publish",
    run_id: 20,
    run_attempt: 3,
    head_sha: c.sourceCommit,
    started_at: iso(publisherStart),
    completed_at: iso(publisherEnd),
    conclusion: "success",
    status: "completed",
  };
  const successor = {
    ...publisher,
    id: 43,
    name: successorSlot,
    started_at: iso(publisherEnd),
    completed_at: null,
    status: "in_progress",
    conclusion: null,
  };
  const content = { encoding: "base64", content: workflow.toString("base64") };
  const metadata = {
    id: 81,
    name: ref.artifactName,
    digest: "",
    expired: false,
    created_at: iso(zipCreated),
    expires_at: iso(60_000),
    workflow_run: {
      id: 20,
      repository_id: REPOSITORY_ID,
      head_repository_id: REPOSITORY_ID,
      head_branch: "main",
      head_sha: c.sourceCommit,
    },
  };
  const listed = { ...metadata, workflow_run: { ...metadata.workflow_run } };
  const responses = new Map<string, unknown>([
    [runPath, parent],
    [attemptPath, attempt],
    [`${actions}/workflows/1`, { id: 1, path: c.producer.workflowPath, state: "active" }],
    [`${repo}/contents/${c.producer.workflowPath}?ref=${c.sourceCommit}`, content],
    [`${jobs}1`, { total_count: 2, jobs: [publisher, successor] }],
    [`${artifacts}1`, { total_count: 1, artifacts: [listed] }],
    [detail, metadata],
  ]);
  const requests: string[] = [];
  const state: { time: number; bytes: Buffer; afterZip: () => void } = {
    time: now,
    bytes: Buffer.alloc(0),
    afterZip: () => {},
  };
  const server = await httpFixture((request, response) => {
    const path = request.url ?? "";
    requests.push(path);
    assert.equal(request.method, "GET");
    assert.equal(request.headers.authorization, undefined);
    if (path === zipPath) {
      state.afterZip();
      response.end(state.bytes);
    } else if (responses.has(path)) response.end(JSON.stringify(responses.get(path)));
    else response.writeHead(404).end();
  });
  t.after(server.close);
  const request = githubRequest(undefined, server.transport);
  async function zip(files: Record<string, string>, directories: string[] = []) {
    const root = await temporary("fortipi-handoff-zip-");
    try {
      for (const directory of directories) await mkdir(resolve(root, directory));
      for (const [name, data] of Object.entries(files)) await writeFile(resolve(root, name), data);
      const archive = await directoryArchive(root);
      t.after(archive.close);
      return archive.bytes;
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  }
  function bindZip(bytes: Buffer) {
    state.bytes = bytes;
    ref.artifactDigest = metadata.digest = listed.digest = `sha256:${sha256(bytes)}`;
  }
  bindZip(await zip({ "journal.json": canonical(journal) }));
  return {
    journal,
    parent,
    attempt,
    publisher,
    successor,
    content,
    metadata,
    listed,
    origin: metadata.workflow_run,
    listedOrigin: listed.workflow_run,
    ref,
    context,
    responses,
    requests,
    state,
    zip,
    bindZip,
    read: (jobId = 42) =>
      authenticateRegistryHandoff(
        { candidate: c, hash },
        context,
        jobId,
        ref,
        request,
        () => state.time,
      ),
  };
}

test("active successor authenticates the same-attempt publisher ZIP on a rerun with distinct start times", async (t) => {
  const f = await fixture(t);
  const result = await f.read();
  assert.equal(result.publisherJobId, 42);
  assert.deepEqual(result.artifact, f.ref);
  assert.equal(result.journalSha256, sha256(canonical(f.journal)));
  assert.deepEqual(
    result.journal,
    f.journal,
    "Neither null nor historical attribution may be restamped",
  );
  assert.deepEqual(f.requests.slice(-4), [zipPath, `${jobs}1`, attemptPath, runPath]);
  assert.equal(f.requests.filter((path) => path === zipPath).length, 1);
  assert.ok(
    !f.requests.some((path) => path.includes("/runs/19")),
    "Journal attribution is not admitted or certified here",
  );
});

test("current publication proof rejects mismatched frame, job, and upload before downloading", async (t) => {
  const head_sha = "b".repeat(40);
  const digest = `sha256:${"0".repeat(64)}`;
  const cases = [
    [
      "completed parent",
      "parent",
      { status: "completed", conclusion: "success" },
      /parent is not active/,
    ],
    ["superseded attempt", "parent", { run_attempt: 4 }, /parent identity/],
    ["attempt source", "attempt", { head_sha }, /parent identity/],
    ["caller source", "context", { sourceCommit: head_sha }, /current source differs/i],
    [
      "workflow path ref",
      "parent",
      { path: ".github/workflows/release.yml@refs/heads/other" },
      /parent identity/,
    ],
    [
      "workflow bytes",
      "content",
      { content: Buffer.from("wrong workflow").toString("base64") },
      /workflow bytes/,
    ],
    ["failed job", "publisher", { conclusion: "failure" }, /job did not succeed/],
    ["wrong job run", "publisher", { run_id: 21 }, /job identity/],
    ["wrong job attempt", "publisher", { run_attempt: 2 }, /job identity/],
    ["wrong job source", "publisher", { head_sha }, /job identity/],
    ["wrong artifact attempt", "ref", { runAttempt: 2 }, /upload outputs/],
    ["wrong supplied artifact name", "ref", { artifactName: "unexpected" }, /upload outputs/],
    ["wrong supplied digest", "ref", { artifactDigest: digest }, /metadata differs from upload/],
    ["wrong returned artifact id", "metadata", { id: 82 }, /metadata differs from upload/],
    ["wrong returned digest", "metadata", { digest }, /metadata differs from upload/],
    ["wrong artifact repository", "origin", { repository_id: 1 }, /artifact origin/],
    ["wrong artifact head", "listedOrigin", { head_sha }, /artifact origin/],
    ["expired artifact", "metadata", { expires_at: iso(0) }, /artifact expired/],
    ["contradictory expiration", "listed", { expired: true }, /listing and detail differ/],
    [
      "artifact before job",
      "metadata",
      { created_at: iso(publisherStart - 1) },
      /outside publisher job window/,
    ],
    [
      "artifact after job",
      "metadata",
      { created_at: iso(publisherEnd + 1) },
      /outside publisher job window/,
    ],
  ] as const;
  for (const [name, target, change, error] of cases) {
    await t.test(name, async (t) => {
      const f = await fixture(t);
      Object.assign(f[target], change);
      await assert.rejects(f.read(), error);
      assert.ok(!f.requests.includes(zipPath));
    });
  }
  await t.test("supplied job id belongs to successor", async (t) => {
    const f = await fixture(t);
    await assert.rejects(f.read(f.successor.id), /job identity/);
    assert.ok(!f.requests.includes(zipPath));
  });
});

test("only the trusted invoking registry slot can authorize the handoff", async (t) => {
  const f = await fixture(t);
  Object.assign(f.ref, { jobSlot: successorSlot });
  f.context.jobSlot = "publish";
  await assert.rejects(f.read(), /expected invoking registry successor slot/i);
  Reflect.deleteProperty(f.context, "jobSlot");
  await assert.rejects(f.read(), /expected invoking registry successor slot/i);
  assert.deepEqual(f.requests, []);
});

test("attempt jobs must contain one exact active registry successor after the publisher", async (t) => {
  const f = await fixture(t);
  const listing = `${jobs}1`;
  f.responses.set(listing, { total_count: 1, jobs: [f.publisher] });
  await assert.rejects(f.read(), /missing or duplicate registry successor job/i);
  f.responses.set(listing, {
    total_count: 3,
    jobs: [f.publisher, f.successor, { ...f.successor, id: 44 }],
  });
  await assert.rejects(f.read(), /missing or duplicate registry successor job/i);

  const cases = [
    ["wrong name", { name: "registry-verify (other)" }, /missing or duplicate registry successor/i],
    ["wrong run", { run_id: 21 }, /registry successor job identity/i],
    ["wrong attempt", { run_attempt: 2 }, /registry successor job identity/i],
    ["wrong source", { head_sha: "b".repeat(40) }, /registry successor job identity/i],
    ["finished status", { status: "completed" }, /registry successor job is not active/i],
    ["terminal conclusion", { conclusion: "success" }, /registry successor job is not active/i],
    ["terminal completion", { completed_at: iso(0) }, /registry successor job is not active/i],
    ["missing completion", { completed_at: undefined }, /registry successor job is not active/i],
    ["before publisher completion", { started_at: iso(publisherEnd - 1) }, /successor window/],
    ["after now", { started_at: iso(1) }, /successor window/],
  ] as const;
  for (const [name, change, error] of cases) {
    await t.test(name, async () => {
      f.responses.set(listing, {
        total_count: 2,
        jobs: [f.publisher, { ...f.successor, ...change }],
      });
      await assert.rejects(f.read(), error);
    });
  }
  assert.ok(!f.requests.includes(zipPath));
});

test("parent and attempt starts independently precede publisher and stay fixed across ZIP", async (t) => {
  for (const frame of ["parent", "attempt"] as const) {
    await t.test(frame, async (t) => {
      const f = await fixture(t);
      const original = f[frame].run_started_at;
      f[frame].run_started_at = iso(publisherStart + 1);
      await assert.rejects(f.read(), /invalid publisher job window/i);
      assert.ok(!f.requests.includes(zipPath));
      f[frame].run_started_at = original;
      f.state.afterZip = () => {
        f[frame].run_started_at = iso(-50_000);
      };
      await assert.rejects(f.read(), new RegExp(`publication ${frame} window changed`, "i"));
      assert.ok(f.requests.includes(zipPath));
    });
  }
});

test("API pagination requires numeric stable totals, complete pages, and unique identities", async (t) => {
  const f = await fixture(t);
  f.responses.set(`${jobs}1`, { total_count: "2", jobs: [f.publisher, f.successor] });
  await assert.rejects(f.read(), /invalid publication API count/i);
  f.responses.set(`${jobs}1`, { total_count: 2001, jobs: [] });
  await assert.rejects(f.read(), /invalid publication API count/i);
  f.responses.set(`${jobs}1`, { total_count: 3, jobs: [f.publisher, f.successor] });
  await assert.rejects(f.read(), /incomplete publication API page/i);
  f.responses.set(`${jobs}1`, { total_count: 1, jobs: [f.successor] });
  await assert.rejects(f.read(), /missing or duplicate publisher job/i);
  f.responses.set(`${jobs}1`, { total_count: 2, jobs: [f.publisher, { ...f.publisher, id: 44 }] });
  await assert.rejects(f.read(), /duplicate publisher job/i);
  f.responses.set(`${jobs}1`, { total_count: 2, jobs: [f.publisher, f.successor] });

  const others = Array.from({ length: 99 }, (_, index) => ({
    id: 100 + index,
    name: `other-${index}`,
  }));
  f.responses.set(`${artifacts}1`, { total_count: 101, artifacts: [f.listed, ...others] });
  f.responses.set(`${artifacts}2`, { total_count: 100, artifacts: [] });
  await assert.rejects(f.read(), /count changed during pagination/);
  f.responses.set(`${artifacts}2`, {
    total_count: 101,
    artifacts: [{ ...f.listed, name: "other" }],
  });
  await assert.rejects(f.read(), /duplicate publication API ID/i);
  f.responses.set(`${artifacts}2`, { total_count: 101, artifacts: [{ ...f.listed, id: 202 }] });
  await assert.rejects(f.read(), /duplicate publication artifact/i);
  assert.ok(!f.requests.includes(zipPath));
  f.responses.set(`${artifacts}2`, { total_count: 101, artifacts: [{ id: 202, name: "other" }] });
  await f.read();
});

test("real ZIP transport rejects changed, extra, missing, and duplicate journal members", async (t) => {
  const f = await fixture(t);
  const bytes = canonical(f.journal);
  f.state.bytes = await f.zip({ "journal.json": bytes.replace("available", "unknown") });
  await assert.rejects(f.read(), /archive digest mismatch/);
  f.bindZip(await f.zip({ "journal.json": bytes, "extra.json": "{}" }));
  await assert.rejects(f.read(), /extra\.json/);
  f.bindZip(await f.zip({ "replica.json": bytes }));
  await assert.rejects(f.read(), /metadata missing/i);
  const duplicate = await f.zip({ "journal.json": bytes, "replica.json": bytes });
  let replacements = 0;
  for (
    let offset = duplicate.indexOf("replica.json");
    offset !== -1;
    offset = duplicate.indexOf("replica.json", offset + 12)
  ) {
    duplicate.write("journal.json", offset);
    replacements++;
  }
  assert.equal(replacements, 2, "Rename both the local and central ZIP entry headers");
  f.bindZip(duplicate);
  await assert.rejects(f.read(), /duplicate normalized ZIP path/i);
  f.bindZip(await f.zip({ "journal.json": bytes.padEnd(16_385, " ") }));
  await assert.rejects(f.read(), /selected\.bytes\.length/);
});

test("ZIP directories are ignored but cannot supply the required regular journal member", async (t) => {
  const f = await fixture(t);
  f.bindZip(await f.zip({ "journal.json": canonical(f.journal) }, ["ignored"]));
  assert.deepEqual((await f.read()).journal, f.journal);
  f.bindZip(await f.zip({}, ["journal.json"]));
  await assert.rejects(f.read(), /metadata missing/i);
});

test("every available row must be refreshed in the publisher upload window without restamping its attribution", async (t) => {
  const f = await fixture(t);
  const unattributed = f.journal.packages[0];
  const historical = f.journal.packages[4];
  assert.ok(unattributed && historical);
  assert.equal(unattributed.attemptedBy, null);
  assert.deepEqual(historical.attemptedBy, { runId: 19, runAttempt: 2 });
  const rebind = async () => f.bindZip(await f.zip({ "journal.json": canonical(f.journal) }));

  unattributed.updatedAt = iso(publisherStart - 1);
  await rebind();
  await assert.rejects(f.read(), /journal package update outside publisher upload window/i);
  unattributed.updatedAt = iso(publisherStart);
  historical.updatedAt = iso(zipCreated + 1);
  await rebind();
  await assert.rejects(f.read(), /journal package update outside publisher upload window/i);
  historical.updatedAt = iso(zipCreated);
  await rebind();
  assert.deepEqual((await f.read()).journal, f.journal);

  f.publisher.started_at = iso(publisherStart).replace(".000Z", "Z");
  f.listed.created_at = f.metadata.created_at = iso(zipCreated).replace(".000Z", "Z");
  historical.updatedAt = iso(zipCreated + 999);
  await rebind();
  assert.deepEqual((await f.read()).journal, f.journal);
  unattributed.updatedAt = iso(publisherStart - 1);
  await rebind();
  await assert.rejects(f.read(), /journal package update outside publisher upload window/i);
  unattributed.updatedAt = iso(publisherStart);
  historical.updatedAt = iso(zipCreated + 1000);
  await rebind();
  await assert.rejects(f.read(), /journal package update outside publisher upload window/i);

  f.publisher.completed_at = iso(zipCreated + 250);
  historical.updatedAt = f.publisher.completed_at;
  await rebind();
  assert.deepEqual((await f.read()).journal, f.journal);
  historical.updatedAt = iso(zipCreated + 251);
  await rebind();
  await assert.rejects(f.read(), /journal package update outside publisher upload window/i);
});

test("digest-authenticated journals must be canonical, closed, and complete", async (t) => {
  const f = await fixture(t);
  const j = f.journal;
  const first = j.packages[0];
  assert.ok(first);
  const withFirst = (fields: object) => ({
    ...j,
    packages: [{ ...first, ...fields }, ...j.packages.slice(1)],
  });
  const bad = [
    ["not JSON", "{", /invalid publication journal JSON/i],
    ["noncanonical JSON", JSON.stringify(j), /noncanonical publication journal/i],
    [
      "duplicate JSON key",
      canonical(j).replace('"schemaVersion":1', '"schemaVersion":1,"schemaVersion":1'),
      /noncanonical publication journal/i,
    ],
    ["extra top-level metadata", canonical({ ...j, proof: {} }), /journal fields/],
    ["wrong candidate", canonical({ ...j, candidateSha256: "b".repeat(64) }), /journal candidate/],
    ["missing row", canonical({ ...j, packages: j.packages.slice(1) }), /five journal packages/],
    [
      "duplicate row",
      canonical({ ...j, packages: [first, ...j.packages.slice(0, 4)] }),
      /unmatched journal package/i,
    ],
    [
      "foreign row",
      canonical(withFirst({ name: "@foreign/fortipi-contract" })),
      /unmatched journal package/i,
    ],
    ["wrong version", canonical(withFirst({ version: "0.1.1" })), /unmatched journal package/i],
    [
      "wrong digest",
      canonical(withFirst({ sha256: "b".repeat(64) })),
      /unmatched journal package/i,
    ],
    ["unfinished row", canonical(withFirst({ state: "accepted" })), /not available/],
    ["extra row metadata", canonical(withFirst({ integrity: "unexpected" })), /journal fields/],
    [
      "extra attempt metadata",
      canonical(withFirst({ attemptedBy: { runId: 19, runAttempt: 1, extra: true } })),
      /journal fields/,
    ],
    [
      "malformed attemptedBy",
      canonical(withFirst({ attemptedBy: { runId: "19", runAttempt: 1 } })),
      /invalid positive identity/i,
    ],
  ] as const;
  for (const [name, data, error] of bad) {
    await t.test(name, async () => {
      f.bindZip(await f.zip({ "journal.json": data }));
      await assert.rejects(f.read(), error);
    });
  }
});

test("ZIP download cannot carry an expired archive or superseded run across the read boundary", async (t) => {
  const f = await fixture(t);
  f.state.afterZip = () => {
    f.state.time = now + 60_000;
  };
  await assert.rejects(f.read(), /artifact expired during verification/);
  f.state.time = now;
  f.state.afterZip = () => {
    f.parent.run_attempt++;
  };
  await assert.rejects(f.read(), /parent identity/);
});

test("ZIP download cannot outlive the exact active successor", async (t) => {
  const f = await fixture(t);
  f.state.afterZip = () => {
    f.successor.status = "completed";
  };
  await assert.rejects(f.read(), /registry successor job is not active/i);
  f.successor.status = "in_progress";
  f.state.afterZip = () => {
    f.successor.id++;
  };
  await assert.rejects(f.read(), /registry successor job changed/i);
});
