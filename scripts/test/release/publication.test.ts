import assert from "node:assert/strict";
import childProcess, { spawn } from "node:child_process";
import { X509Certificate } from "node:crypto";
import { once } from "node:events";
import { glob, mkdir, open, readFile, rm, stat, writeFile } from "node:fs/promises";
import { syncBuiltinESMExports } from "node:module";
import { resolve } from "node:path";
import test, { type TestContext } from "node:test";
import { pathToFileURL } from "node:url";
import { parse } from "yaml";
import { repository } from "../../build-workspaces.ts";
import { readFinalizationPublicationAssets } from "../../collect-release-assets.ts";
import { operatorFreeDecision } from "../../operator-free-plan.ts";
import { pnpmExecutable } from "../../pnpm-executable.ts";
import {
  bindPublicationJournal,
  execute,
  type PublicationJournal,
  publicationEnvironment,
  publishPackages,
  verifyProvenance,
  verifyPublishingLineage,
} from "../../prepare-release.ts";
import {
  type ArtifactReference,
  type CandidateManifest,
  canonicalJson,
  type DeploymentIdentity,
  githubRequest,
  object,
  type ProofInput,
  REPOSITORY,
  REPOSITORY_ID,
  readJson,
  sha256,
} from "../../verify-release-gates.ts";
import {
  candidate,
  fact,
  fixtureEnvironment,
  fixtureFiles,
  httpFixture,
  jsonArchive,
  temporary,
} from "./fixtures.ts";

const actions = `/repos/${REPOSITORY}/actions`;
const queuedId = 22;
const publisherEnv = {
  GITHUB_ACTIONS: "true",
  GITHUB_JOB: "publish",
  GITHUB_RUN_ID: "20",
  GITHUB_RUN_ATTEMPT: "1",
  GITHUB_WORKFLOW_REF: `${REPOSITORY}/.github/workflows/release.yml@refs/heads/main`,
};

async function publisherFixture(t: TestContext) {
  const c = candidate();
  fixtureEnvironment(t, { ...publisherEnv, GITHUB_WORKFLOW_SHA: c.sourceCommit });
  const directory = await temporary("fortipi-publisher-unit-");
  t.after(() => rm(directory, { recursive: true, force: true }));
  const workflow = await readFile(resolve(repository, c.producer.workflowPath), "utf8");
  c.producer.workflowSha256 = sha256(workflow);
  const hash = sha256("candidate");
  await fixtureFiles(directory, c);
  const loaded = { candidate: c, directory, hash };
  const now = Date.now();
  const iso = (delta: number) => new Date(now + delta).toISOString();
  const state = {
    time: now,
    history: "skipped-job",
    waitingStatus: "",
    queuedCreated: -500,
    olderPublisher: false,
    workflow,
    runId: 20,
    attempt: 1,
    mainMatches: true,
    deploymentTime: -3_000,
    failReadiness: false,
    accept: false,
    holdEffect: false,
    expiry: 60_000,
  };
  const readyDir = resolve(directory, "readiness");
  const readyJobs = ["free", "cloud-js", "linux"] as const;
  const free = operatorFreeDecision();
  assert.ok(free);
  const archive = new Map<number, Buffer>();
  const refs: ArtifactReference[] = [];
  const available = new Set<string>();
  const reads: string[] = [];
  const launches: string[] = [];
  const effectChild = resolve(repository, "scripts/test/release/publish-child.ts");
  const observer = t.mock.method(
    childProcess,
    "spawn",
    new Proxy(spawn, {
      apply(target, receiver, args) {
        const argv = args[1];
        if (Array.isArray(argv) && argv[0] === effectChild) launches.push(String(argv.at(-1)));
        return Reflect.apply(target, receiver, args);
      },
    }),
  );
  syncBuiltinESMExports();
  t.after(() => {
    observer.mock.restore();
    syncBuiltinESMExports();
  });
  const uploads: Buffer[] = [];
  const firstEffect = Promise.withResolvers<void>();
  const finishEffect = Promise.withResolvers<void>();
  let predecessor: ArtifactReference | undefined;
  const requests: string[] = [];
  const override = new Map<string, (data: Record<string, unknown>) => unknown>();
  const unavailable = new Set<string>();
  const run = (id: number, attempt: number, active: boolean) => ({
    id,
    run_attempt: attempt,
    workflow_id: 1,
    head_sha: c.sourceCommit,
    head_branch: "main",
    event: "workflow_dispatch",
    path: ".github/workflows/release.yml",
    repository: { id: REPOSITORY_ID },
    head_repository: { id: REPOSITORY_ID },
    status: id === queuedId ? state.waitingStatus : active ? "in_progress" : "completed",
    conclusion: id === queuedId || active ? null : "failure",
    created_at: iso(id === queuedId ? state.queuedCreated : -120_000),
    run_started_at: id === queuedId ? null : iso(id === 31 ? -100_000 : -60_000),
    updated_at: iso(id === queuedId ? state.queuedCreated : id === 31 ? -65_000 : -30_000),
  });
  const server = await httpFixture(async (request, response) => {
    const { pathname: path, searchParams } = new URL(request.url ?? "/", "http://fixture");
    requests.push(path);
    if (unavailable.has(path)) {
      response.writeHead(503).end();
      return;
    }
    const base = `/repos/${REPOSITORY}`;
    const artifact = path.match(/\/actions\/artifacts\/(\d+)(\/zip)?$/);
    const jobs = path.match(/\/runs\/(\d+)\/attempts\/(\d+)\/jobs$/);
    const runDetail = path.match(/\/runs\/(\d+)(?:\/attempts\/(\d+))?$/);
    const runArtifacts = path.match(/\/runs\/(\d+)\/artifacts$/);
    let data: unknown;
    if (artifact) {
      const id = Number(artifact[1]);
      const ref =
        refs.find((r) => r.artifactId === id) ??
        (id === predecessor?.artifactId ? predecessor : undefined);
      assert.ok(ref);
      if (artifact[2]) {
        response.end(archive.get(id));
        return;
      }
      data = {
        id,
        name: ref.artifactName,
        digest: ref.artifactDigest,
        expired: false,
        workflow_run: {
          id: ref.runId,
          head_sha: c.sourceCommit,
          head_branch: "main",
          repository_id: REPOSITORY_ID,
          head_repository_id: REPOSITORY_ID,
        },
        created_at: iso(id === predecessor?.artifactId ? -35_000 : -2_000),
        expires_at: iso(state.expiry),
      };
    } else if (jobs) {
      const runId = Number(jobs[1]);
      const attempt = Number(jobs[2]);
      const current = runId === state.runId && attempt === state.attempt;
      const identity = { run_id: runId, run_attempt: attempt, head_sha: c.sourceCommit };
      const skipped = runId === 19;
      const publisher = {
        ...identity,
        id: 1,
        name: "publish",
        status: current ? "in_progress" : "completed",
        conclusion: current ? null : skipped ? "skipped" : "failure",
        runner_id: skipped ? null : 77,
        runner_name: skipped ? "" : "GitHub Actions fixture",
        started_at: iso(current ? -1000 : runId === 31 ? -90_000 : -50_000),
        completed_at: current ? null : iso(skipped ? -51_000 : runId === 31 ? -70_000 : -34_000),
        ...(skipped
          ? { steps: [] }
          : state.history === "missing-step"
            ? {}
            : {
                steps: [
                  { name: "Publish retained bytes and verify provenance", conclusion: "skipped" },
                ],
              }),
      };
      const rows = [
        ...(state.history === "missing-job" && runId === 19 ? [] : [publisher]),
        ...readyJobs.map((backend, i) => ({
          ...identity,
          id: 2 + i,
          name: `readiness (${backend})`,
          status: "completed",
          conclusion: "success",
          started_at: iso(-10_000),
          completed_at: iso(-1500),
        })),
      ];
      data =
        runId === queuedId
          ? { total_count: 0, jobs: [] }
          : { total_count: rows.length, jobs: rows };
    } else if (path === base) data = { id: REPOSITORY_ID, full_name: REPOSITORY };
    else if (path.endsWith("/git/ref/heads/main"))
      data = { object: { sha: state.mainMatches ? c.sourceCommit : "b".repeat(40) } };
    else if (path.includes("/git/matching-refs/")) data = [];
    else if (
      path === `${base}/contents/${c.producer.workflowPath}` &&
      searchParams.get("ref") === c.sourceCommit
    )
      data = { encoding: "base64", content: Buffer.from(state.workflow).toString("base64") };
    else if (path === `${actions}/workflows/${c.producer.workflowId}`)
      data = { id: c.producer.workflowId, path: c.producer.workflowPath, state: "active" };
    else if (path === `${actions}/workflows/${c.producer.workflowId}/runs`) {
      const runs = [run(state.runId, state.attempt, true)];
      if (state.history !== "none") runs.push(run(19, 1, false));
      if (state.runId !== 20) runs.push(run(20, 1, false));
      if (state.olderPublisher) runs.push(run(31, 1, false));
      if (state.waitingStatus) runs.unshift(run(queuedId, 1, false));
      data = { total_count: runs.length, workflow_runs: runs };
    } else if (runArtifacts) {
      const name = searchParams.get("name");
      const artifacts = [...refs, ...(predecessor ? [predecessor] : [])]
        .filter((r) => r.runId === Number(runArtifacts[1]) && (!name || r.artifactName === name))
        .map((ref) => ({ id: ref.artifactId, name: ref.artifactName, digest: ref.artifactDigest }));
      data = { total_count: artifacts.length, artifacts };
    } else if (runDetail) {
      const id = Number(runDetail[1]);
      const attempt = runDetail[2] ? Number(runDetail[2]) : id === state.runId ? state.attempt : 1;
      const active = id === state.runId && attempt === state.attempt;
      data = run(id, attempt + Number(active && state.failReadiness), active);
    } else if (path === "/upload" && request.method === "PUT") {
      const chunks: Buffer[] = [];
      for await (const chunk of request) chunks.push(Buffer.from(chunk));
      const bytes = Buffer.concat(chunks);
      const pkg = c.packages.find((p) => p.sha256 === sha256(bytes));
      assert.ok(pkg);
      uploads.push(bytes);
      if (state.accept) available.add(pkg.name);
      firstEffect.resolve();
      if (state.holdEffect) await finishEffect.promise;
      response.statusCode = 202;
      response.end();
      return;
    } else if (path.startsWith("/archive/")) {
      const pkg = c.packages.find((p) => p.sourceName === path.slice(9));
      assert.ok(pkg);
      response.end(await readFile(resolve(directory, pkg.tarball)));
      return;
    } else {
      const pkg = c.packages.find((p) => path === `/${encodeURIComponent(p.name)}/${p.version}`);
      if (pkg) reads.push(pkg.name);
      if (!pkg || !available.has(pkg.name)) {
        response.writeHead(404).end();
        return;
      }
      data = {
        name: pkg.name,
        version: pkg.version,
        dist: {
          integrity: pkg.integrity,
          tarball: `https://registry.npmjs.org/archive/${pkg.sourceName}`,
        },
      };
    }
    const change = override.get(path);
    if (change) data = change(object(data));
    response.setHeader("content-type", "application/json");
    response.end(JSON.stringify(data));
  });
  t.after(() => server.close());
  const readiness = async (attempt: number, olderReceiptSlot?: (typeof readyJobs)[number]) => {
    state.attempt = attempt;
    process.env.GITHUB_RUN_ATTEMPT = String(attempt);
    for (const [i, backend] of readyJobs.entries()) {
      const d: DeploymentIdentity = {
        schemaVersion: 1,
        candidateSha256: hash,
        sourceCommit: c.sourceCommit,
        accountBindingSha256: backend === "free" ? free.accountBindingSha256 : sha256(backend),
        ...(backend === "free" ? { planProvenance: free } : {}),
        slot: backend === "free" ? "production" : "paid-validation",
        workerName: `fortipi-${backend}`,
        origin: `https://${backend}.example.workers.dev`,
        workerVersionId: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
        deploymentId: "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
        versions: [{ versionId: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", percentage: 100 }],
        configSha256: sha256("config"),
        runtimeConfigSha256: sha256("runtime"),
        assetManifestSha256: c.assetManifestSha256,
        publicConfigurationVersion: 1,
        capabilities: {
          plan: backend === "free" ? "free" : "paid",
          loaders: backend === "cloud-js",
          containers: backend === "linux",
        },
        backend,
        imageDigest: backend === "linux" ? c.image.builtManifestDigest : null,
        checkedAt: iso(state.deploymentTime),
      };
      const ready = {
        schemaVersion: 1,
        candidateSha256: hash,
        sourceCommit: c.sourceCommit,
        checkedAt: iso(backend === olderReceiptSlot ? -3_000 : -2_000),
        deployments: [d],
      };
      const packet = await jsonArchive(ready, "readiness.json");
      t.after(packet.close);
      const artifactName = `refresh-${backend}-${c.sourceCommit}-${c.scope}-20-${attempt}`;
      const artifactId = 70 + attempt * 3 + i;
      refs.push({
        artifactName,
        artifactId,
        candidateSha256: hash,
        artifactDigest: `sha256:${sha256(packet.bytes)}`,
        runId: 20,
        runAttempt: attempt,
      });
      archive.set(artifactId, packet.bytes);
      const dir = resolve(readyDir, artifactName);
      await mkdir(dir, { recursive: true });
      await writeFile(resolve(dir, "readiness.json"), `${canonicalJson(ready)}\n`);
    }
  };
  const retain = async (journalPath: string, zip?: Buffer) => {
    if (!zip) {
      const packet = await jsonArchive(await readJson(journalPath), "journal.json");
      t.after(packet.close);
      zip = packet.bytes;
    }
    const artifactId = 90;
    archive.set(artifactId, zip);
    predecessor = {
      artifactId,
      runId: 20,
      runAttempt: 1,
      candidateSha256: hash,
      artifactName: `publication-${c.sourceCommit}-${c.scope}-20-1`,
      artifactDigest: `sha256:${sha256(zip)}`,
    };
    const file = resolve(directory, "prior.json");
    await writeFile(file, JSON.stringify(predecessor));
    return file;
  };
  const options = (journalPath: string): Parameters<typeof publishPackages>[1] => ({
    journalPath,
    readinessDirectory: readyDir,
    github: () => githubRequest(undefined, server.transport),
    transport: server.transport,
    clock: () => state.time,
    prepare: async () => ({
      proofs: [],
      command: (pkg) => [
        process.execPath,
        [effectChild, server.origin, journalPath, resolve(directory, pkg.tarball), pkg.name],
        directory,
        publicationEnvironment("synthetic-publication-role", resolve(directory, "empty-auth")),
        15000,
      ],
    }),
  });
  return {
    loaded,
    state,
    options,
    readiness,
    readyDir,
    retain,
    available,
    reads,
    launches,
    uploads,
    server,
    requests,
    override,
    unavailable,
    firstEffect,
    finishEffect,
  };
}

const journalAt = async (path: string) => (await readJson(path)) as PublicationJournal;

test("SIGKILL retains upload intent; workflow ZIP excludes ephemeral locks and recovery never reuploads", {
  timeout: 20000,
}, async (t) => {
  const f = await publisherFixture(t);
  await f.readiness(1);
  f.state.holdEffect = true;
  const root = f.loaded.directory;
  const publication = resolve(root, "publication");
  const journalPath = resolve(publication, "journal.json");
  const moduleUrl = (name: string) =>
    JSON.stringify(pathToFileURL(resolve(repository, `scripts/${name}.ts`)).href);
  const child = spawn(
    process.execPath,
    [
      "--input-type=module",
      "-e",
      `
      const {publishPackages}=await import(${moduleUrl("prepare-release")});
      const {githubRequest}=await import(${moduleUrl("verify-release-gates")});
      const transport=(url,opts)=>{const u=new URL(url);return fetch(${JSON.stringify(f.server.origin)}+u.pathname+u.search,opts);};
      await publishPackages(${JSON.stringify(f.loaded)}, {
        journalPath: ${JSON.stringify(journalPath)}, readinessDirectory: ${JSON.stringify(f.readyDir)},
        github:()=>githubRequest(undefined,transport), transport,
        prepare:async()=>({proofs:[],command:()=>[process.execPath,["--input-type=module","-e",
          ${JSON.stringify(`await fetch(${JSON.stringify(`${f.server.origin}/upload`)}, {method:"PUT",body:${JSON.stringify("registry fixture contract")},signal:AbortSignal.timeout(15000)});`)}
        ],${JSON.stringify(root)},{},15000]})
      });
    `,
    ],
    {
      cwd: root,
      env: {
        ...publisherEnv,
        GITHUB_WORKFLOW_SHA: f.loaded.candidate.sourceCommit,
        PATH: process.env.PATH,
        LANG: "C",
      },
      stdio: "ignore",
    },
  );
  const closed = once(child, "close");
  try {
    await Promise.race([
      f.firstEffect.promise,
      closed.then((result) => {
        throw new Error(`Publisher exited before effect: ${result}`);
      }),
    ]);
    const durable = await readFile(journalPath);
    const journal = object(JSON.parse(durable.toString("utf8")));
    assert.ok(Array.isArray(journal.packages));
    assert.equal(object(journal.packages[0]).state, "upload-intent");
    child.kill("SIGKILL");
    assert.deepEqual(await closed, [null, "SIGKILL"]);
    assert.ok((await stat(`${journalPath}.lock`)).isFile());
    // Use the actual workflow's selectors and the actual strict ZIP reader, not a mirrored payload predicate.
    const jobs = object(
      object(parse(await readFile(resolve(repository, ".github/workflows/release.yml"), "utf8")))
        .jobs,
    );
    let priorJournal: string | undefined;
    for (const jobName of ["publish", "finalize"]) {
      const steps = object(jobs[jobName]).steps;
      assert.ok(Array.isArray(steps));
      const upload = steps
        .map(object)
        .find(
          (s) =>
            String(s.uses).startsWith("actions/upload-artifact") &&
            String(object(s.with).name).startsWith(
              jobName === "publish" ? "publication-" : "release-",
            ),
        );
      assert.ok(upload);
      const paths = String(object(upload.with).path)
        .replaceAll("$" + "{{ runner.temp }}", root)
        .split(/\s+/);
      const selected = new Set<string>();
      for (const pattern of paths) {
        for await (const path of glob(pattern)) {
          if ((await stat(path)).isDirectory()) {
            for await (const file of glob(`${path}/**/*`))
              if ((await stat(file)).isFile()) selected.add(file);
          } else selected.add(path);
        }
      }
      const archive = resolve(root, `${jobName}.zip`);
      const packed = await execute(
        "/usr/bin/zip",
        ["-q", archive, ...[...selected].map((p) => p.slice(publication.length + 1)).sort()],
        publication,
      );
      assert.equal(packed.code, 0);
      priorJournal = await f.retain(journalPath, await readFile(archive));
      const ref = (await readJson(priorJournal)) as ArtifactReference;
      assert.deepEqual(
        await githubRequest(undefined, f.server.transport).verifyArtifact(ref, "journal.json"),
        durable,
      );
    }
    assert.deepEqual(await readFile(journalPath), durable);
    const restored = resolve(root, "recovered-journal.json");
    await f.readiness(2);
    await assert.rejects(
      publishPackages(f.loaded, { ...f.options(restored), priorJournal }),
      /Uncertain prior upload/,
    );
    assert.deepEqual(await readFile(restored), durable);
    assert.equal(f.uploads.length, 1);
    assert.equal(f.launches.length, 0);
  } finally {
    child.kill("SIGKILL");
    await closed;
    f.finishEffect.resolve();
  }
});

test("fresh admission retains before setup; missing or unproved predecessors cannot mint resume authority", async (t) => {
  const f = await publisherFixture(t);
  const root = f.loaded.directory;
  const fresh = resolve(root, "fresh.json");
  const resume = resolve(root, "resume.json");
  const forbidden = async (): Promise<never> => assert.fail("setup must not run without admission");
  f.state.mainMatches = false;
  await assert.rejects(
    publishPackages(f.loaded, { ...f.options(fresh), prepare: forbidden }),
    /Main advanced beyond candidate/,
  );
  await assert.rejects(stat(fresh), { code: "ENOENT" });
  f.state.mainMatches = true;
  f.state.history = "missing-job";
  await assert.rejects(
    publishPackages(f.loaded, { ...f.options(fresh), prepare: forbidden }),
    /publisher job history/,
  );
  await assert.rejects(stat(fresh), { code: "ENOENT" });
  f.state.history = "skipped-job";
  const skippedJobs = `${actions}/runs/19/attempts/1/jobs`;
  for (const [changes, error] of [
    [{ runner_id: 77 }, /must be unassigned/],
    [{ runner_id: undefined }, /must be unassigned/],
    [{ runner_name: "assigned" }, /must be unassigned/],
    [{ runner_name: undefined }, /must be unassigned/],
    [{ steps: [{ conclusion: "success" }] }, /empty step array/],
    [{ steps: { length: 0 } }, /empty step array/],
    [{ steps: undefined }, /empty step array/],
  ] as const) {
    f.override.set(skippedJobs, (data) => ({
      ...data,
      jobs: (data.jobs as Record<string, unknown>[]).map((job) =>
        job.name === "publish" ? { ...job, ...changes } : job,
      ),
    }));
    await assert.rejects(
      publishPackages(f.loaded, { ...f.options(fresh), prepare: forbidden }),
      error,
    );
    await assert.rejects(stat(fresh), { code: "ENOENT" });
  }
  f.override.delete(skippedJobs);
  await assert.rejects(
    publishPackages(f.loaded, {
      ...f.options(fresh),
      prepare: async () => {
        assert.ok(
          (await journalAt(fresh)).packages.every(
            (p) => p.state === "never-attempted" && p.attemptedBy === null,
          ),
        );
        throw new Error("initial readiness refused");
      },
    }),
    /initial readiness refused/,
  );
  const original = await readFile(fresh);
  const priorJournal = await f.retain(fresh);
  f.state.runId = 21;
  process.env.GITHUB_RUN_ID = "21";
  for (const history of ["skipped-job", "missing-step"]) {
    f.state.history = history;
    await assert.rejects(
      publishPackages(f.loaded, { ...f.options(resume), prepare: forbidden }),
      /Lost publication journal/,
    );
    await assert.rejects(stat(resume), { code: "ENOENT" });
  }
  for (const p of f.loaded.candidate.packages) f.available.add(p.name);
  f.reads.length = 0;
  await assert.rejects(
    publishPackages(f.loaded, { ...f.options(resume), prepare: forbidden }),
    /Registry bytes match/,
  );
  assert.deepEqual(
    f.reads,
    f.loaded.candidate.packages.map((p) => p.name),
  );
  await assert.rejects(stat(resume), { code: "ENOENT" });
  f.state.runId = 20;
  process.env.GITHUB_RUN_ID = "20";
  await f.readiness(2);
  const wrong = resolve(root, "wrong.json");
  await writeFile(
    wrong,
    JSON.stringify({ ...object(await readJson(priorJournal)), runAttempt: 2 }),
  );
  await assert.rejects(
    publishPackages(f.loaded, { ...f.options(resume), priorJournal: wrong, prepare: forbidden }),
    /latest started publisher/,
  );
  await assert.rejects(stat(resume), { code: "ENOENT" });
  await assert.rejects(
    publishPackages(f.loaded, {
      ...f.options(resume),
      priorJournal,
      prepare: async () => {
        assert.deepEqual(await readFile(resume), original);
        throw new Error("npm identity refused");
      },
    }),
    /npm identity refused/,
  );
  assert.deepEqual(await readFile(resume), original);
  assert.deepEqual(f.launches, []);
});

test("admission is unchanged only by an authenticated queued or pending successor", async (t) => {
  const f = await publisherFixture(t);
  const { directory, candidate: c } = f.loaded;
  f.state.history = "none";
  const stop = new Error("stop after journal admission");
  const options = (name: string) => ({
    ...f.options(resolve(directory, name)),
    prepare: async (): Promise<never> => {
      throw stop;
    },
  });
  const alone = options("alone.json");
  await assert.rejects(publishPackages(f.loaded, alone), stop);
  const baseline = await readFile(alone.journalPath);
  assert.ok(
    (await journalAt(alone.journalPath)).packages.every(
      (row) => row.state === "never-attempted" && row.attemptedBy === null,
    ),
  );
  const listed = `${actions}/workflows/${c.producer.workflowId}/runs`;
  const currentJobs = `${actions}/runs/20/attempts/1/jobs`;
  const queuedRun = `${actions}/runs/${queuedId}`;
  const queuedAttempt = `${queuedRun}/attempts/1`;
  const queuedJobs = `${queuedAttempt}/jobs`;
  // GitHub documents concurrency wait as pending; the REST snapshots here are synthetic.
  for (const status of ["queued", "pending"]) {
    f.state.waitingStatus = status;
    f.requests.length = 0;
    const contended = options(`${status}.json`);
    await assert.rejects(publishPackages(f.loaded, contended), stop);
    assert.deepEqual(await readFile(contended.journalPath), baseline);
    const currentIndex = f.requests.indexOf(currentJobs);
    assert.ok(currentIndex >= 0 && currentIndex < f.requests.indexOf(listed));
    assert.ok(
      f.requests.includes(queuedRun) &&
        f.requests.includes(queuedAttempt) &&
        f.requests.includes(queuedJobs),
    );
  }

  const denied = options("denied.json");
  for (const [path, changes, error] of [
    [`${actions}/runs/20`, { id: 123 }, /123 !== 20/],
    [`${actions}/runs/20/attempts/1`, { run_attempt: 2 }, /Superseded current/],
    [currentJobs, { total_count: 0, jobs: [] }, /publisher job history/],
    [`${actions}/workflows/1`, { path: ".github/workflows/other.yml" }, /other\.yml/],
    [queuedRun, { workflow_id: 2 }, /2 !== 1/],
    [queuedRun, { run_attempt: 2 }, /attempt changed/],
    [queuedRun, { status: "queued" }, /status differs/],
    [queuedAttempt, { id: 21 }, /21 !== 22/],
    [queuedAttempt, { run_attempt: 2 }, /must be a first attempt/],
    [queuedAttempt, { status: "in_progress" }, /status differs/],
    [queuedAttempt, { status: undefined }, /status differs/],
    [queuedAttempt, { run_started_at: "2026-01-01T00:00:00Z" }, /distinct start time/],
    [
      queuedJobs,
      { total_count: 1, jobs: [{ id: 204, name: "publish", status: "in_progress" }] },
      /has job history/,
    ],
  ] as const) {
    f.override.set(path, (data) => ({ ...data, ...changes }));
    await assert.rejects(publishPackages(f.loaded, denied), error);
    await assert.rejects(stat(denied.journalPath), { code: "ENOENT" });
    f.override.delete(path);
  }
  f.state.waitingStatus = "waiting";
  await assert.rejects(publishPackages(f.loaded, denied), /not quiescent/);
  f.state.waitingStatus = "pending";
  // Exact, empty histories still cannot clear a run created earlier or in the same API tick.
  for (const created of [-2_000, -1_000]) {
    f.state.queuedCreated = created;
    await assert.rejects(publishPackages(f.loaded, denied), /could precede/);
  }
  f.state.queuedCreated = -500;
  for (const path of [queuedRun, queuedAttempt, queuedJobs]) {
    f.unavailable.add(path);
    await assert.rejects(publishPackages(f.loaded, denied), /GitHub HTTP 503/);
    f.unavailable.delete(path);
  }
  f.state.workflow = f.state.workflow.replace(
    "cancel-in-progress: false",
    "cancel-in-progress: true",
  );
  await assert.rejects(publishPackages(f.loaded, denied), /Publisher workflow bytes differ/);
  c.producer.workflowSha256 = sha256(f.state.workflow);
  await assert.rejects(publishPackages(f.loaded, denied), /pinned workflow concurrency group/);
  await assert.rejects(stat(denied.journalPath), { code: "ENOENT" });
  assert.deepEqual(f.reads, []);
  assert.deepEqual(f.launches, []);
});

test("the exact latest journal can attribute packages only to authenticated started predecessors", async (t) => {
  const f = await publisherFixture(t);
  f.state.history = "none";
  const { directory, candidate: c } = f.loaded;
  const stop = new Error("stop after journal admission");
  const options = (journalPath: string, priorJournal?: string) => ({
    ...f.options(journalPath),
    priorJournal,
    prepare: async (): Promise<never> => {
      throw stop;
    },
  });
  const initial = resolve(directory, "initial.json");
  await assert.rejects(publishPackages(f.loaded, options(initial)), stop);
  const last = await f.retain(initial);
  const ref = object(await readJson(last));
  const older = resolve(directory, "older.json");
  await writeFile(
    older,
    JSON.stringify({
      ...ref,
      runId: 31,
      artifactName: `publication-${c.sourceCommit}-${c.scope}-31-1`,
    }),
  );
  f.state.runId = 21;
  process.env.GITHUB_RUN_ID = "21";
  f.state.olderPublisher = true;
  const resumed = resolve(directory, "resumed.json");
  await assert.rejects(
    publishPackages(f.loaded, options(resumed, older)),
    /latest started publisher/,
  );
  await assert.rejects(stat(resumed), { code: "ENOENT" });
  const artifact = { id: ref.artifactId, name: ref.artifactName, digest: ref.artifactDigest };
  const list = `${actions}/runs/20/artifacts`;
  const metadata = `${actions}/artifacts/${ref.artifactId}`;
  for (const [path, change, error] of [
    [
      list,
      { total_count: 1, artifacts: [{ ...artifact, name: `${artifact.name}-other` }] },
      /exact publication artifact name/,
    ],
    [
      list,
      { total_count: 2, artifacts: [artifact, { ...artifact, id: 91 }] },
      /exact publication artifact name/,
    ],
    [list, { total_count: 1, artifacts: [{ ...artifact, id: 91 }] }, /artifact ID differs/],
    [
      list,
      { total_count: 1, artifacts: [{ ...artifact, digest: `sha256:${sha256("wrong")}` }] },
      /artifact digest differs/,
    ],
    [metadata, { id: 91 }, /metadata ID differs/],
  ] as const) {
    f.override.set(path, (data) => ({ ...data, ...change }));
    f.requests.length = 0;
    await assert.rejects(publishPackages(f.loaded, options(resumed, last)), error);
    await assert.rejects(stat(resumed), { code: "ENOENT" });
    assert.ok(!f.requests.includes(`${metadata}/zip`));
    f.override.delete(path);
  }
  const journal = await journalAt(initial);
  const [earlier, latest, alreadyMatching] = journal.packages;
  assert.ok(earlier && latest && alreadyMatching);
  latest.state = "available";
  latest.attemptedBy = { runId: 20, runAttempt: 1 };
  alreadyMatching.state = "available";
  f.state.history = "skipped-job";
  f.state.waitingStatus = "pending";
  const retainAttribution = async (runId: number, runAttempt: number) => {
    earlier.attemptedBy = { runId, runAttempt };
    const zip = await jsonArchive(journal, "journal.json");
    t.after(zip.close);
    return f.retain(initial, zip.bytes);
  };
  for (const [runId, runAttempt, state] of [
    [19, 1, "unknown"], // Completed, but skipped and unassigned.
    [20, 2, "available"], // Known run, nonexistent predecessor attempt.
    [21, 1, "unknown"], // Current publisher, not a predecessor.
    [queuedId, 1, "unknown"], // Pending successor, not started.
    [99, 1, "unknown"], // Not in the authenticated same-source history.
  ] as const) {
    earlier.state = state;
    const claimed = await retainAttribution(runId, runAttempt);
    await assert.rejects(
      publishPackages(f.loaded, options(resumed, claimed)),
      /not an authenticated started predecessor/,
    );
    await assert.rejects(stat(resumed), { code: "ENOENT" });
  }
  const valid = await retainAttribution(31, 1);
  const olderJobs = `${actions}/runs/31/attempts/1/jobs`;
  f.override.set(olderJobs, (data) => ({
    ...data,
    jobs: (data.jobs as Record<string, unknown>[]).map((job) =>
      job.name === "publish" ? { ...job, runner_id: null } : job,
    ),
  }));
  await assert.rejects(
    publishPackages(f.loaded, options(resumed, valid)),
    /Invalid positive identity/,
  );
  await assert.rejects(stat(resumed), { code: "ENOENT" });
  f.override.delete(olderJobs);
  await assert.rejects(publishPackages(f.loaded, options(resumed, valid)), stop);
  assert.equal(await readFile(resumed, "utf8"), `${canonicalJson(journal)}\n`);
  assert.deepEqual(f.reads, []);
  assert.deepEqual(f.launches, []);
});

test("competing journal writers cannot enter setup or replace a synced journal", {
  timeout: 10000,
}, async (t) => {
  const f = await publisherFixture(t);
  const journal = resolve(f.loaded.directory, "journal.json");
  const ready = Promise.withResolvers<void>();
  const finish = Promise.withResolvers<void>();
  const holder = assert.rejects(
    publishPackages(f.loaded, {
      ...f.options(journal),
      prepare: async () => {
        ready.resolve();
        await finish.promise;
        throw new Error("writer released");
      },
    }),
    /writer released/,
  );
  const competitor = {
    ...f.options(journal),
    prepare: async (): Promise<never> => assert.fail("competing writer entered setup"),
  };
  try {
    await Promise.race([ready.promise, holder.then(() => assert.fail("writer exited early"))]);
    const kept = await readFile(journal);
    await assert.rejects(publishPackages(f.loaded, competitor), {
      code: "EEXIST",
      path: `${journal}.lock`,
    });
    finish.resolve();
    await holder;
    await assert.rejects(publishPackages(f.loaded, competitor), { code: "EEXIST", path: journal });
    assert.deepEqual(await readFile(journal), kept);
    assert.deepEqual(f.launches, []);
  } finally {
    finish.resolve();
    await holder;
  }
});

for (const afterFirst of [false, true]) {
  test(`per-package readiness refusal ${afterFirst ? "after a prior upload" : "before the first upload"} leaves the row untouched`, async (t) => {
    const f = await publisherFixture(t);
    await f.readiness(1);
    f.state.accept = true;
    const journal = resolve(f.loaded.directory, "journal.json");
    const options = f.options(journal);
    let initial: PublicationJournal | undefined;
    await assert.rejects(
      publishPackages(f.loaded, {
        ...options,
        prepare: async () => {
          initial = await journalAt(journal);
          f.state.failReadiness = !afterFirst;
          const configured = await options.prepare();
          return {
            ...configured,
            command: (pkg) => {
              // The second version was checked after the first child's upload/reconciliation.
              if (f.uploads.length) f.state.failReadiness = true;
              return configured.command(pkg);
            },
          };
        },
      }),
      { code: "ERR_ASSERTION" },
    );
    assert.ok(initial);
    const count = Number(afterFirst);
    const final = await journalAt(journal);
    assert.deepEqual(final.packages.slice(count), initial.packages.slice(count));
    assert.deepEqual(
      f.launches,
      final.packages.slice(0, count).map((p) => p.name),
    );
    assert.equal(f.uploads.length, count);
    assert.equal(f.reads.length, afterFirst ? 3 : 1);
    if (afterFirst) assert.equal(final.packages[0]?.state, "available");
  });
}

for (const bound of ["artifact", "one readiness slot", "deployment", "proof"] as const) {
  test(`expiry of authenticated ${bound} during journal sync prevents spawn and retains intent`, async (t) => {
    const f = await publisherFixture(t);
    if (bound === "one readiness slot") f.state.deploymentTime = -2_000;
    await f.readiness(1, bound === "one readiness slot" ? "cloud-js" : undefined);
    const { directory, candidate: c, hash } = f.loaded;
    const journal = resolve(directory, "journal.json");
    const options = f.options(journal);
    if (bound !== "artifact") f.state.expiry = 3_600_000;
    const delta = {
      artifact: 60_000,
      "one readiness slot": 897_001,
      deployment: 897_001,
      proof: 10,
    }[bound];
    let duringIntent = false;
    const file = await open(resolve(directory, "sync-probe"), "wx");
    const prototype = Object.getPrototypeOf(file) as typeof file;
    const originalSync = prototype.sync;
    await file.close();
    const mockSync = t.mock.method(prototype, "sync", async function (this: typeof file) {
      await originalSync.call(this);
      if (duringIntent) {
        for await (const path of glob(`${journal}.*.tmp`)) {
          if ((await journalAt(path)).packages[0]?.state === "upload-intent") {
            f.state.time += delta;
            duringIntent = false;
          }
        }
      }
    });
    const proof: ProofInput = {
      directory,
      artifact: {
        runId: 18,
        runAttempt: 1,
        artifactId: 61,
        artifactName: "live-fixture",
        artifactDigest: `sha256:${sha256("live")}`,
        candidateSha256: hash,
      },
      receipt: {
        schemaVersion: 1,
        kind: "live",
        candidateSha256: hash,
        sourceCommit: c.sourceCommit,
        scope: c.scope,
        producer: c.producer,
        claims: [],
        platforms: [],
        deployments: [],
        files: [],
        checkedAt: new Date(f.state.time - 6 * 3600_000 + 9).toISOString(),
      },
    };
    await assert.rejects(
      publishPackages(f.loaded, {
        ...options,
        prepare: async () => ({
          ...(await options.prepare()),
          proofs: bound === "proof" ? [proof] : [],
        }),
        clock: () => {
          duringIntent = true;
          return f.state.time;
        },
      }),
      bound === "artifact" ? /artifact expired/ : /Stale\/future proof/,
    );
    mockSync.mock.restore();
    if (bound === "one readiness slot") {
      const ages = await Promise.all(
        ["free", "cloud-js", "linux"].map(async (slot) => {
          const receipt = object(
            await readJson(
              resolve(
                f.readyDir,
                `refresh-${slot}-${c.sourceCommit}-${c.scope}-20-1/readiness.json`,
              ),
            ),
          );
          return f.state.time - Date.parse(String(receipt.checkedAt));
        }),
      );
      assert.deepEqual(
        ages.map((age) => age > 15 * 60_000),
        [false, true, false],
      );
    }
    const saved = await journalAt(journal);
    assert.equal(saved.packages[0]?.state, "upload-intent");
    assert.deepEqual(saved.packages[0]?.attemptedBy, { runId: 20, runAttempt: 1 });
    assert.deepEqual(f.launches, []);
    assert.deepEqual(f.uploads, []);
    const priorJournal = await f.retain(journal);
    await f.readiness(2);
    const recovery = resolve(directory, "recovery.json");
    await assert.rejects(
      publishPackages(f.loaded, { ...f.options(recovery), priorJournal }),
      /Uncertain prior upload/,
    );
    assert.deepEqual(await journalAt(recovery), saved);
    assert.deepEqual(f.launches, []);
  });
}

test("availability lag never resends and later package keeps its own publisher attempt", async (t) => {
  const f = await publisherFixture(t);
  await f.readiness(1);
  const { directory, candidate: c } = f.loaded;
  const journal = resolve(directory, "journal.json");
  await assert.rejects(publishPackages(f.loaded, f.options(journal)), /accepted but unavailable/);
  assert.equal((await journalAt(journal)).packages[0]?.state, "accepted-but-unavailable");
  const priorJournal = await f.retain(journal);
  await f.readiness(2);
  const retry = resolve(directory, "retry.json");
  await assert.rejects(
    publishPackages(f.loaded, { ...f.options(retry), priorJournal }),
    /Uncertain prior upload/,
  );
  assert.deepEqual(f.launches, [c.packages[0]?.name]);
  for (const pkg of c.packages.filter((_, i) => i !== 1)) f.available.add(pkg.name);
  f.state.accept = true;
  const reconciled = resolve(directory, "reconciled", "journal.json");
  const syncedSha256 = await publishPackages(f.loaded, { ...f.options(reconciled), priorJournal });
  const journalBytes = await readFile(reconciled);
  assert.equal(sha256(journalBytes), syncedSha256);
  const saved = await journalAt(reconciled);
  const rows = saved.packages;
  assert.ok(rows.every((p) => p.state === "available"));
  assert.deepEqual(
    rows.map((p) => p.attemptedBy),
    [{ runId: 20, runAttempt: 1 }, { runId: 20, runAttempt: 2 }, null, null, null],
  );
  assert.deepEqual(
    f.launches,
    c.packages.slice(0, 2).map((p) => p.name),
  );
  assert.deepEqual(
    f.uploads.map(sha256),
    c.packages.slice(0, 2).map((p) => p.sha256),
  );
  assert.ok(!journalBytes.toString("utf8").includes("synthetic-publication-role"));
  const verified = c.packages.map((p, index) => ({
    name: p.name,
    version: p.version,
    sha256: p.sha256,
    runId: index < 2 ? 20 : 9,
    runAttempt: index === 1 ? 2 : 1,
    statementSha256: sha256(`statement ${p.name}`),
    certificateSha256: sha256(`certificate ${p.name}`),
  }));
  await bindPublicationJournal(reconciled, f.loaded, syncedSha256, verified);
  const first = verified[0];
  assert.ok(first);
  for (const [changed, refusal] of [
    [{ ...first, runId: 19 }, /publisher run differs/],
    [{ ...first, runAttempt: 2 }, /publisher attempt differs/],
  ] as const)
    await assert.rejects(
      bindPublicationJournal(reconciled, f.loaded, syncedSha256, [changed, ...verified.slice(1)]),
      refusal,
    );
  assert.deepEqual(await readFile(reconciled), journalBytes);
  assert.deepEqual(
    (await journalAt(reconciled)).packages.slice(2).map((p) => p.attemptedBy),
    [null, null, null],
  );

  const other = resolve(directory, "other.json");
  await writeFile(other, journalBytes, { mode: 0o600 });
  await assert.rejects(
    bindPublicationJournal(other, f.loaded, syncedSha256, verified),
    /journal name/,
  );
  const alternate = resolve(directory, "alternate", "journal.json");
  await mkdir(resolve(directory, "alternate"), { mode: 0o700 });
  for (const [alter, refusal] of [
    [
      (p: PublicationJournal) => {
        p.packages[0]!.state = "unknown";
      },
      /package is not available/,
    ],
    [
      (p: PublicationJournal) => {
        p.packages.pop();
      },
      assert.AssertionError,
    ],
    [
      (p: PublicationJournal) => {
        p.packages[1] = p.packages[0]!;
      },
      /duplicate publication package/,
    ],
  ] as const) {
    const changed = structuredClone(saved);
    alter(changed);
    const bytes = Buffer.from(`${canonicalJson(changed)}\n`);
    await writeFile(alternate, bytes, { mode: 0o600 });
    await assert.rejects(
      bindPublicationJournal(alternate, f.loaded, syncedSha256, verified),
      /changed after sync/,
    );
    await assert.rejects(
      bindPublicationJournal(alternate, f.loaded, sha256(bytes), verified),
      refusal,
    );
  }
});

test("pinned pnpm consumes structured registry auth from a sterile environment; raw token configuration fails before transport", async () => {
  const root = await temporary("fortipi-pnpm-auth-");
  let requests = 0;
  const routes: string[] = [];
  let authorized = false;
  const token = "synthetic-local-token";
  const server = await httpFixture((request, response) => {
    requests++;
    routes.push(String(request.url));
    authorized = request.headers.authorization === `Bearer ${token}`;
    response.setHeader("content-type", "application/json");
    response.end(
      JSON.stringify({
        name: "@fortipi-auth-check/example",
        "dist-tags": { latest: "0.0.0" },
        time: { "0.0.0": "2020-01-01T00:00:00.000Z" },
        versions: {
          "0.0.0": {
            name: "@fortipi-auth-check/example",
            version: "0.0.0",
            dist: {
              tarball: `${server.origin}/unused.tgz`,
              integrity: `sha512-${Buffer.alloc(64).toString("base64")}`,
            },
          },
        },
      }),
    );
  });
  try {
    const empty = resolve(root, "empty-auth");
    await writeFile(empty, "", { flag: "wx" });
    const env = publicationEnvironment(token, empty);
    const source = object(JSON.parse(String(env.pnpm_config__auth)));
    assert.deepEqual(Object.keys(source), ["https://registry.npmjs.org"]);
    env.pnpm_config__auth = JSON.stringify({
      [server.origin]: source["https://registry.npmjs.org"],
    });
    env.HOME = root;
    env.XDG_CONFIG_HOME = root;
    const pnpm = await pnpmExecutable();
    const args = [
      "--ignore-workspace",
      "--npmrc-auth-file",
      empty,
      "view",
      "@fortipi-auth-check/example",
      "version",
      "--json",
      "--registry",
      server.origin,
    ];
    const valid = await execute(pnpm, args, root, env, 30000);
    assert.equal(valid.code, 0, JSON.stringify({ routes }));
    assert.equal(authorized, true);
    assert.equal(JSON.parse(valid.stdout), "0.0.0");
    assert.equal(requests, 1);
    const invalid = await execute(pnpm, args, root, { ...env, pnpm_config__auth: token }, 30000);
    assert.notEqual(invalid.code, 0);
    assert.equal(requests, 1, "Malformed raw token must not reach transport");
  } finally {
    await server.close();
    await rm(root, { recursive: true, force: true });
  }
});

async function syntheticAudit(c: CandidateManifest, root: string) {
  // Synthetic certificate tests the post-verifier decoder only, never Sigstore trust or actual npm acceptance.
  const generated = await execute(
    "openssl",
    [
      "req",
      "-x509",
      "-newkey",
      "rsa:2048",
      "-nodes",
      "-days",
      "1",
      "-config",
      "/dev/null",
      "-subj",
      "/CN=synthetic-test",
      "-addext",
      "subjectAltName=URI:https://github.com/scottdraper8/fortipi/.github/workflows/release.yml@refs/heads/main",
      "-keyout",
      "/dev/null",
    ],
    root,
  );
  assert.equal(generated.code, 0);
  const cert = new X509Certificate(generated.stdout);
  return {
    verified: c.packages.map((p, index) => ({
      name: p.name,
      version: p.version,
      attestationBundles: [
        {
          predicateType: "https://slsa.dev/provenance/v1",
          bundle: {
            dsseEnvelope: {
              payload: Buffer.from(
                JSON.stringify({
                  subject: [
                    {
                      name: `pkg:npm/${p.name.replace(/^@/, "%40")}@${p.version}`,
                      digest: {
                        sha512: Buffer.from(p.integrity.slice(7), "base64").toString("hex"),
                      },
                    },
                  ],
                  predicate: {
                    buildDefinition: {
                      externalParameters: {
                        workflow: {
                          repository: "https://github.com/scottdraper8/fortipi",
                          ref: "refs/heads/main",
                          path: ".github/workflows/release.yml",
                        },
                      },
                      resolvedDependencies: [{ digest: { gitCommit: c.sourceCommit } }],
                    },
                    runDetails: {
                      metadata: {
                        invocationId: `https://github.com/scottdraper8/fortipi/actions/runs/${index === 0 ? 8 : 9}/attempts/1`,
                      },
                    },
                  },
                }),
              ).toString("base64"),
            },
            verificationMaterial: { certificate: { rawBytes: cert.raw.toString("base64") } },
          },
        },
      ],
    })),
  };
}

test("post-npm verified bundle decoding binds every retained subject/source and keeps historical publisher attempts distinct", async () => {
  const root = await temporary("fortipi-provenance-");
  const c = candidate();
  try {
    const audit = await syntheticAudit(c, root);
    const observed = verifyProvenance(audit, c);
    assert.deepEqual(
      observed.map((p) => p.runId),
      [8, 9, 9, 9, 9],
    );
    const original = audit.verified[0];
    assert.ok(original);
    assert.deepEqual(verifyProvenance({ verified: [...audit.verified, original] }, c), observed);
    assert.deepEqual(
      verifyProvenance(
        {
          verified: [
            {
              ...original,
              attestationBundles: [...original.attestationBundles, ...original.attestationBundles],
            },
            ...audit.verified.slice(1),
          ],
        },
        c,
      ),
      observed,
    );
    const alternative = structuredClone(original);
    const repeatedEnvelope = alternative.attestationBundles[0]?.bundle.dsseEnvelope;
    assert.ok(repeatedEnvelope);
    const repeated = JSON.parse(Buffer.from(repeatedEnvelope.payload, "base64").toString("utf8"));
    repeated.predicate.runDetails.metadata.invocationId =
      "https://github.com/scottdraper8/fortipi/actions/runs/8/attempts/2";
    repeatedEnvelope.payload = Buffer.from(JSON.stringify(repeated)).toString("base64");
    for (const verified of [
      [...audit.verified, alternative],
      [alternative, ...audit.verified],
      [
        {
          ...original,
          attestationBundles: [...original.attestationBundles, ...alternative.attestationBundles],
        },
        ...audit.verified.slice(1),
      ],
    ])
      assert.throws(() => verifyProvenance({ verified }, c), /Ambiguous verified provenance/);
    const bad = structuredClone(audit);
    const envelope = bad.verified[0]?.attestationBundles[0]?.bundle.dsseEnvelope;
    assert.ok(envelope);
    const statement = JSON.parse(Buffer.from(envelope.payload, "base64").toString("utf8"));
    statement.subject[0].digest.sha512 = "0".repeat(128);
    envelope.payload = Buffer.from(JSON.stringify(statement)).toString("base64");
    assert.throws(() => verifyProvenance(bad, c), /subject differs/);
    assert.throws(
      () => verifyProvenance({ verified: [...audit.verified, ...bad.verified] }, c),
      /subject differs/,
    );
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test("finalization uses detached, original publication metadata and the authenticated registry inventory", async (t) => {
  const root = await temporary("fortipi-finalization-publication-");
  t.after(() => rm(root, { recursive: true, force: true }));
  const c = candidate();
  const hash = sha256("retained candidate");
  const identity = { runId: 20, runAttempt: 2 };
  const now = Date.now();
  const time = (delta = 0) => new Date(now + delta).toISOString();
  const bytes = (value: unknown) => Buffer.from(`${canonicalJson(value)}\n`);
  const audit = await syntheticAudit(c, root);
  const verified = verifyProvenance(audit, c);
  const journal: PublicationJournal = {
    schemaVersion: 1,
    candidateSha256: hash,
    sourceCommit: c.sourceCommit,
    scope: c.scope,
    packages: c.packages.map((p, i) => ({
      name: p.name,
      version: p.version,
      sha256: p.sha256,
      state: "available",
      updatedAt: time(),
      attemptedBy: i === 0 ? { runId: 8, runAttempt: 1 } : null,
    })),
  };
  const bundleBytes = bytes({ schemaVersion: 1, candidateSha256: hash, packages: audit.verified });
  const provenance = {
    schemaVersion: 1,
    candidateSha256: hash,
    sourceCommit: c.sourceCommit,
    publicationRunId: identity.runId,
    publicationRunAttempt: identity.runAttempt,
    checkedAt: time(),
    bundlesSha256: sha256(bundleBytes),
    journalSha256: sha256(bytes(journal)),
    verifiedPackages: verified,
  };
  const originals = resolve(root, "original");
  const downloaded = resolve(root, "downloaded");
  const workJournal = resolve(downloaded, "journal.json");
  const evidencePath = "registry-evidence/local/result.json";
  const evidence = bytes({ result: "original" });
  const alteredEvidence = bytes({ result: "modified" });
  assert.equal(evidence.length, alteredEvidence.length);
  const inventory = (result: Buffer) =>
    bytes({
      schemaVersion: 1,
      candidateSha256: hash,
      files: [fact("local/result.json", result)],
    });
  for (const directory of [originals, downloaded]) {
    await mkdir(resolve(directory, "registry-evidence/local"), { recursive: true, mode: 0o700 });
    await writeFile(resolve(directory, evidencePath), evidence);
  }
  for (const member of ["journal.json", "provenance.json", "verified-bundles.json"])
    await writeFile(resolve(downloaded, member), bytes({ result: "not from the publisher" }));
  await writeFile(
    resolve(downloaded, "registry-evidence-inventory.json"),
    inventory(alteredEvidence),
  );

  const artifact = {
    id: 50,
    name: `publication-${c.sourceCommit}-${c.scope}-20-2`,
    workflow_run: { id: 20, head_sha: c.sourceCommit },
    created_at: time(),
    expired: false,
    expires_at: time(120_000),
  };
  const publisher = {
    id: 51,
    name: "publish",
    run_id: 20,
    run_attempt: 2,
    head_sha: c.sourceCommit,
    status: "completed",
    conclusion: "success",
    started_at: time(-1000),
    completed_at: time(),
  };
  const archive = resolve(root, "publication.zip");
  async function pack(metadata: unknown = provenance, journalBytes = bytes(journal)) {
    for (const [name, value] of Object.entries({
      "journal.json": journalBytes,
      "provenance.json": bytes(metadata),
      "verified-bundles.json": bundleBytes,
      "registry-evidence-inventory.json": inventory(evidence),
    }))
      await writeFile(resolve(originals, name), value);
    await rm(archive, { force: true });
    assert.equal((await execute("/usr/bin/zip", ["-qr", archive, "."], originals)).code, 0);
    return readFile(archive);
  }
  const originalZip = await pack();
  const memberReads: string[] = [];
  let archiveReads = 0;
  let observedAt = now;
  async function read({
    zip = originalZip,
    job = publisher,
    path = workJournal,
    artifactDigest = `sha256:${sha256(zip)}`,
    expiresAt = artifact.expires_at,
  } = {}) {
    memberReads.length = 0;
    archiveReads = 0;
    const request = githubRequest(undefined, async (url, init) => {
      assert.ok(!init?.method || init.method === "GET");
      switch (String(url)) {
        case `https://api.github.com${actions}/runs/20/artifacts?per_page=100&page=1`:
          return Response.json({
            total_count: 1,
            artifacts: [{ ...artifact, digest: artifactDigest, expires_at: expiresAt }],
          });
        case `https://api.github.com${actions}/runs/20/attempts/2/jobs?per_page=100&page=1`:
          return Response.json({ total_count: 1, jobs: [job] });
        case `https://api.github.com${actions}/artifacts/50/zip`:
          archiveReads++;
          return new Response(new Uint8Array(zip));
        default:
          throw new Error("Unexpected publication fixture request");
      }
    });
    const originalRead = request.openArtifactSelection;
    assert.ok(originalRead);
    let previous: Buffer | undefined;
    request.openArtifactSelection = async (reference, maximum, policy) => {
      assert.deepEqual(reference, {
        ...identity,
        artifactId: 50,
        artifactName: artifact.name,
        artifactDigest,
        candidateSha256: hash,
      });
      const selected = await originalRead(reference, maximum, policy);
      return {
        ...selected,
        async read(name) {
          memberReads.push(name);
          previous?.fill(0);
          previous = await selected.read(name);
          return previous;
        },
        async close() {
          previous?.fill(0);
          await selected.close();
        },
      };
    };
    const assets = await readFinalizationPublicationAssets(
      { candidate: c, hash },
      path,
      identity,
      request,
      () => observedAt,
    );
    return assets;
  }

  const { metadata, registryEvidence, assertFresh } = await read();
  assert.equal(archiveReads, 1);
  observedAt = now + 120_000;
  assert.throws(assertFresh, /Original publication archive expired/);
  await assert.rejects(read(), /Original publication archive expired/);
  assert.equal(archiveReads, 0);
  observedAt = now;
  const longerArchive = await read({ expiresAt: time(20 * 60_000) });
  observedAt = now + 16 * 60_000;
  assert.throws(longerArchive.assertFresh, /Stale\/future proof/);
  observedAt = now;
  await read();
  assert.deepEqual(memberReads, [
    "journal.json",
    "provenance.json",
    "verified-bundles.json",
    "registry-evidence-inventory.json",
  ]);
  assert.deepEqual(
    await Promise.all(
      [...metadata, ...registryEvidence].map(async (asset) => [
        asset.name,
        asset.sha256,
        await asset.bytes(),
      ]),
    ),
    [
      ["provenance.json", sha256(bytes(provenance)), bytes(provenance)],
      ["verified-bundles.json", sha256(bundleBytes), bundleBytes],
      ["journal.json", sha256(bytes(journal)), bytes(journal)],
      ["registry-evidence__local__result.json", sha256(evidence), evidence],
    ],
  );
  await writeFile(resolve(downloaded, evidencePath), alteredEvidence);
  const [registryAsset] = registryEvidence;
  assert.ok(registryAsset);
  assert.notEqual(
    sha256(await registryAsset.bytes()),
    registryAsset.sha256,
    "Late changes must fail the final asset SHA guard",
  );
  await assert.rejects(read(), /Artifact payload differs from retained inventory/);
  await writeFile(resolve(downloaded, evidencePath), evidence);

  await assert.rejects(
    read({ path: resolve(downloaded, "other.json") }),
    /fixed publication journal/,
  );
  assert.deepEqual(memberReads, []);
  for (const invalid of [
    { run_id: 19 },
    { run_attempt: 1 },
    { head_sha: "f".repeat(40) },
    { conclusion: "failure" },
    { status: "in_progress" },
    { started_at: time(1) },
    { completed_at: time(1000) },
  ]) {
    await assert.rejects(read({ job: { ...publisher, ...invalid } }), assert.AssertionError);
    assert.deepEqual(memberReads, [], "Unqualified job cannot authorize member reads");
  }
  await assert.rejects(
    read({ artifactDigest: `sha256:${sha256("different archive")}` }),
    /archive digest mismatch/,
  );
  for (const [metadata, refusal] of [
    [{ checkedAt: time(-16 * 60_000) }, /outside the original publisher-to-artifact window/],
    [{ checkedAt: time(1_000) }, /outside the original publisher-to-artifact window/],
    [{ candidateSha256: sha256("foreign candidate") }, assert.AssertionError],
    [{ sourceCommit: "f".repeat(40) }, assert.AssertionError],
    [{ publicationRunAttempt: 1 }, assert.AssertionError],
    [{ journalSha256: sha256("different journal") }, /changed after sync/],
    [{ bundlesSha256: sha256("different bundles") }, /Retained bundle SHA differs/],
    [{ verifiedPackages: [...verified, verified[0]] }, /Retained provenance records differ/],
  ] as const) {
    await assert.rejects(read({ zip: await pack({ ...provenance, ...metadata }) }), refusal);
  }
  const [first, , ...rest] = journal.packages;
  assert.ok(first);
  for (const [journalBytes, refusal] of [
    [
      bytes({
        ...journal,
        packages: [
          { ...first, attemptedBy: { runId: 8, runAttempt: 2 } },
          ...journal.packages.slice(1),
        ],
      }),
      /publisher attempt differs/,
    ],
    [bytes({ ...journal, packages: [first, first, ...rest] }), /duplicate publication package/],
    [
      Buffer.concat([bytes(journal), Buffer.alloc(16_384, 32)]),
      /Directory artifact member byte bound/,
    ],
  ] as const) {
    await assert.rejects(
      read({
        zip: await pack({ ...provenance, journalSha256: sha256(journalBytes) }, journalBytes),
      }),
      refusal,
    );
  }
});

test("post-audit lineage requires one exact started publisher job", async () => {
  const c = candidate();
  const p = c.packages[0];
  assert.ok(p);
  const record = {
    name: p.name,
    version: p.version,
    sha256: p.sha256,
    runId: 8,
    runAttempt: 1,
    statementSha256: sha256("fixture statement"),
    certificateSha256: sha256("fixture certificate"),
  };
  const publisher = {
    id: 80,
    name: "publish",
    run_id: 8,
    run_attempt: 1,
    head_sha: c.sourceCommit,
    started_at: "2026-12-25T01:00:00Z",
    conclusion: "failure",
  };
  const attempt = {
    id: 8,
    run_attempt: 1,
    event: "workflow_dispatch",
    head_sha: c.sourceCommit,
    head_branch: "main",
    workflow_id: c.producer.workflowId,
    path: c.producer.workflowPath,
    repository: { id: REPOSITORY_ID },
    head_repository: { id: REPOSITORY_ID },
    status: "completed",
  };
  const check = (jobs: (typeof publisher)[]) =>
    verifyPublishingLineage(
      c,
      record,
      githubRequest(undefined, async (url) => {
        const path = new URL(String(url));
        if (path.pathname === `${actions}/runs/8/attempts/1/jobs`)
          return Response.json({ total_count: jobs.length, jobs });
        assert.ok(
          path.pathname === `${actions}/runs/8` || path.pathname === `${actions}/runs/8/attempts/1`,
        );
        return Response.json(attempt);
      }),
    );
  await check([publisher]);
  await assert.rejects(
    check([publisher, { ...publisher, id: 81 }]),
    /ambiguous publisher job history/,
  );
  await assert.rejects(check([{ ...publisher, run_attempt: 2 }]), assert.AssertionError);
  await assert.rejects(check([{ ...publisher, run_id: 9 }]), assert.AssertionError);
  await assert.rejects(check([{ ...publisher, head_sha: "0".repeat(40) }]), assert.AssertionError);
  await assert.rejects(check([{ ...publisher, conclusion: "skipped" }]), /lineage unavailable/);
});
