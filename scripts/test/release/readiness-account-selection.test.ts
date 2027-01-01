import assert from "node:assert/strict";
import childProcess, { execFile, spawn } from "node:child_process";
import { lstatSync, type Stats } from "node:fs";
import fs, {
  lstat,
  mkdir,
  mkdtemp,
  readdir,
  readFile,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { syncBuiltinESMExports } from "node:module";
import { resolve } from "node:path";
import test, { type TestContext } from "node:test";
import { promisify } from "node:util";
import { create as createTar } from "tar";
import { writeAccessGate } from "../../access-evidence.ts";
import { repository } from "../../build-workspaces.ts";
import { cloudflareAccessChecks, npmAccessChecks } from "../../check-access.ts";
import { prepareReadiness, type TargetDescriptor } from "../../deploy-smoke.ts";
import { childEnvironment } from "../../prepare-release.ts";
import {
  type ArtifactReference,
  type GateKind,
  type GateReceipt,
  githubRequest,
  inventory,
  object,
  type Producer,
  REPOSITORY,
  REPOSITORY_ID,
  readJson,
  readProofBundle,
  reserveReadinessContext,
  saveJson,
  selectReadinessAccessProof,
  sha256,
  sha512,
} from "../../verify-release-gates.ts";
import {
  candidate,
  directoryArchive,
  fixtureEnvironment,
  httpFixture,
  temporary,
  workflow,
} from "./fixtures.ts";

const freeAccount = sha256("Free access fixture account");
const paidAccount = sha256("shared paid access fixture account");
const workflows = {
  candidate: ["release.yml", ["candidate"]],
  access: ["access-preflight.yml", ["cloudflare", "npm"]],
  "cloudflare-access": ["access-preflight.yml", ["cloudflare"]],
} as const;

async function setup(t: TestContext) {
  const root = await temporary("fortipi-account-readiness-");
  t.after(() => rm(root, { recursive: true, force: true }));
  // The real installer refuses an output inside the checkout, after selection and before pnpm.
  const scratch = resolve(repository, ".agent-docs/tmp");
  await mkdir(scratch, { recursive: true });
  const output = await mkdtemp(resolve(scratch, "readiness-preinstall-"));
  t.after(() => rm(output, { recursive: true, force: true }));
  const now = Date.now();
  const at = (offset: number) => new Date(now + offset).toISOString();
  const c = candidate();
  const capsule = resolve(root, "candidate");
  const packageDir = resolve(root, "packing/package");
  await mkdir(packageDir, { recursive: true });
  await mkdir(resolve(capsule, "packs"), { recursive: true });
  for (const pkg of c.packages) {
    await saveJson(
      resolve(packageDir, "package.json"),
      { name: pkg.name, version: pkg.version },
      false,
    );
    if (pkg.sourceName === "fortipi-cli") {
      const hash = await saveJson(resolve(packageDir, "worker-assets/asset-manifest.json"), {});
      c.assetManifestSha256 = hash;
    }
    pkg.entries = await inventory(packageDir);
    const pack = resolve(capsule, pkg.tarball);
    await createTar({ cwd: resolve(packageDir, ".."), file: pack, gzip: true }, ["package"]);
    const bytes = await readFile(pack);
    pkg.sha256 = sha256(bytes);
    pkg.integrity = sha512(bytes);
  }
  await saveJson(resolve(capsule, "sbom.json"), {});
  await mkdir(resolve(capsule, "image"));
  await writeFile(resolve(capsule, "image/sources-and-notices.tar"), "fixture source kit", {
    mode: 0o600,
  });
  c.files = await inventory(capsule);
  const candidatePath = resolve(capsule, "candidate.json");
  const hash = await saveJson(candidatePath, c);
  const packets = new Map<
    number,
    { artifact: ArtifactReference; bytes: Buffer; producer: Producer; kind: keyof typeof workflows }
  >();
  async function archive(kind: keyof typeof workflows, producer: Producer, directory: string) {
    const zip = await directoryArchive(directory);
    t.after(zip.close);
    const artifact: ArtifactReference = {
      runId: producer.runId,
      runAttempt: producer.runAttempt,
      artifactId: producer.runId + 100,
      artifactDigest: `sha256:${sha256(zip.bytes)}`,
      artifactName: `${kind}-${c.sourceCommit}-${c.scope}-${producer.runId}-${producer.runAttempt}`,
      candidateSha256: hash,
    };
    packets.set(artifact.artifactId, { artifact, bytes: zip.bytes, producer, kind });
    return artifact;
  }
  const candidateArtifact = await archive("candidate", c.producer, capsule);
  async function access(runId: number, binding: string, full = false, checkedAt = at(-2000)) {
    const directory = resolve(root, `access-${runId}`);
    const producer = {
      ...c.producer,
      workflowPath: ".github/workflows/access-preflight.yml",
      workflowId: 2,
      runId,
    };
    const receipt = await writeAccessGate(
      c,
      hash,
      producer,
      directory,
      {
        schemaVersion: 1,
        kind: "cloudflare",
        accountBindingSha256: binding,
        checkedAt,
        checks: cloudflareAccessChecks,
      },
      full
        ? {
            schemaVersion: 1,
            kind: "npm",
            scope: c.scope,
            checkedAt: at(-1000),
            checks: npmAccessChecks,
          }
        : undefined,
    );
    return {
      artifact: await archive(
        receipt.kind === "access" ? "access" : "cloudflare-access",
        producer,
        directory,
      ),
      directory,
    };
  }
  const full = await access(20, freeAccount, true);
  const paid = await access(21, paidAccount);
  async function lineage(kind: GateKind, id: number, member = "result.json") {
    const directory = resolve(root, `${kind}-${id}`);
    await saveJson(resolve(directory, member), { fixture: kind });
    const files = await inventory(directory);
    const result = files[0];
    assert.ok(result);
    await saveJson(resolve(directory, "gate.json"), {
      schemaVersion: 1,
      kind,
      candidateSha256: hash,
      sourceCommit: c.sourceCommit,
      scope: c.scope,
      producer: { ...c.producer, runId: id },
      checkedAt: at(-1000),
      claims: [{ id: "fixture", outcome: "pass", result }],
      platforms: [],
      deployments: [],
      files,
    } satisfies GateReceipt);
    return { artifact: { ...candidateArtifact, runId: id, artifactId: id + 100 }, directory };
  }
  const integrated = await lineage("integrated", 30);
  const native = await lineage("native", 31);
  const member = "deployment.cli.json";
  const live = await lineage("live", 32, member);
  const independent = await lineage("independent", 33);
  const rows = [live, full, integrated, paid, independent, native];
  const bundlePath = resolve(root, "proofs.json");
  await saveJson(bundlePath, { schemaVersion: 1, candidateArtifact, proofs: rows });
  const downloads: number[] = [];
  const expiries = new Map<number, string>();
  let clock = now;
  const state: { fault?: "attempt" | "zip"; zipDelayMs?: number } = {};
  t.mock.method(Date, "now", () => clock);
  const server = await httpFixture((req, res) => {
    assert.equal(req.method, "GET");
    assert.equal(req.headers.authorization, undefined);
    const path = req.url ?? "";
    const base = `/repos/${REPOSITORY}`;
    const zipId = /^\/zips\/(\d+)$/.exec(path)?.[1];
    if (zipId) {
      const id = Number(zipId);
      downloads.push(id);
      if (id === paid.artifact.artifactId) clock += state.zipDelayMs ?? 0;
      const record = packets.get(
        state.fault === "zip" && id === paid.artifact.artifactId ? full.artifact.artifactId : id,
      );
      assert.ok(record);
      res.end(record.bytes);
      return;
    }
    const run = /\/actions\/runs\/(\d+)/.exec(path)?.[1];
    const artifact = /\/actions\/artifacts\/(\d+)/.exec(path)?.[1];
    const workflowId = /\/actions\/workflows\/(\d+)/.exec(path)?.[1];
    let result: unknown;
    if (path === base) result = { id: REPOSITORY_ID, full_name: REPOSITORY };
    else if (path === `${base}/git/ref/heads/main`) result = { object: { sha: c.sourceCommit } };
    else if (path.startsWith(`${base}/git/matching-refs/tags/`)) result = [];
    else if (path.startsWith(`${base}/contents/`))
      result = { encoding: "base64", content: Buffer.from(workflow).toString("base64") };
    else if (workflowId)
      result = {
        id: Number(workflowId),
        state: "active",
        path: `.github/workflows/${workflows[workflowId === "1" ? "candidate" : "access"][0]}`,
      };
    else if (artifact) {
      const record = packets.get(Number(artifact));
      assert.ok(record);
      if (path.endsWith("/zip")) {
        res.writeHead(302, { location: `https://fixture.blob.core.windows.net/zips/${artifact}` });
        res.end();
        return;
      }
      result = {
        name: record.artifact.artifactName,
        digest: record.artifact.artifactDigest,
        expired: false,
        created_at: at(-3000),
        expires_at: expiries.get(record.artifact.artifactId) ?? at(120000),
        workflow_run: {
          id: record.producer.runId,
          repository_id: REPOSITORY_ID,
          head_repository_id: REPOSITORY_ID,
          head_branch: "main",
          head_sha: c.sourceCommit,
        },
      };
    } else if (run) {
      const record = packets.get(Number(run) + 100);
      assert.ok(record);
      const jobs = workflows[record.kind][1];
      result = path.includes("/jobs?")
        ? {
            total_count: jobs.length,
            jobs: jobs.map((name) => ({
              name,
              status: "completed",
              conclusion: "success",
              started_at: at(-10000),
              completed_at: at(-500),
            })),
          }
        : {
            id: record.producer.runId,
            run_attempt:
              state.fault === "attempt" &&
              record.kind === "cloudflare-access" &&
              path.includes("/attempts/")
                ? record.producer.runAttempt + 1
                : record.producer.runAttempt,
            workflow_id: record.producer.workflowId,
            head_sha: c.sourceCommit,
            head_branch: "main",
            event: "workflow_dispatch",
            path: record.producer.workflowPath,
            repository: { id: REPOSITORY_ID },
            head_repository: { id: REPOSITORY_ID },
            status: "completed",
            conclusion: "success",
            run_started_at: at(-12000),
            updated_at: at(-500),
          };
    } else {
      res.writeHead(404).end();
      return;
    }
    res.setHeader("content-type", "application/json");
    res.end(JSON.stringify(result));
  });
  t.after(server.close);
  t.mock.method(globalThis, "fetch", (input: string | URL | Request, options?: RequestInit) => {
    const url = new URL(input instanceof Request ? input.url : input);
    assert.ok(
      ["api.github.com", "fixture.blob.core.windows.net"].includes(url.hostname),
      "Unexpected non-GitHub transport",
    );
    return server.transport(input, options);
  });
  fixtureEnvironment(t, {
    GITHUB_ACTIONS: "true",
    FORTIPI_CANDIDATE_REFERENCE: JSON.stringify(candidateArtifact),
  });
  async function targets(backend: TargetDescriptor["backend"], binding: string) {
    const operator = object(
      await readJson(
        resolve(repository, "packages/fortipi-cli/templates/operator-config.example.json"),
      ),
    );
    if (backend !== "free") {
      const deploymentId = "d".repeat(64);
      object(operator.deployment).deploymentId = deploymentId;
      const runtime = object(operator.runtime);
      Object.assign(object(runtime.infrastructure), {
        profile: "verified",
        accountPlan: "paid",
        capabilities: [
          {
            capability: backend === "linux" ? "containers" : "loader",
            state: "available",
            accountPlan: "paid",
            deploymentId,
            observedAt: 1,
          },
        ],
      });
      runtime.execution =
        backend === "linux"
          ? {
              kind: "linux",
              backendId: "linux",
              host: "container",
              imageDigest: c.image.builtManifestDigest,
              runtime: { cpuMs: 1, memoryBytes: 1, timeoutMs: 1 },
            }
          : { kind: "cloud-js", backendId: "js", modules: [], egress: [], onInterrupt: "fail" };
    }
    const target = {
      schemaVersion: 1,
      backend,
      accountBindingSha256: binding,
      operator,
      ...(backend === "free"
        ? { slot: "production" }
        : { paidAuthorized: true, slot: "paid-validation" }),
      ...(backend === "linux"
        ? { containerApplicationId: "c".repeat(32), containerApplicationName: "fixture-container" }
        : {}),
    } satisfies TargetDescriptor;
    const path = resolve(root, `${backend}-targets.json`);
    await saveJson(
      path,
      [{ target, previous: { artifactId: live.artifact.artifactId, path: member } }],
      false,
    );
    return path;
  }
  async function attempt(
    backend: TargetDescriptor["backend"],
    expected: RegExp,
    selectedRows?: typeof rows,
  ) {
    const targetsPath = await targets(backend, backend === "free" ? freeAccount : paidAccount);
    if (selectedRows)
      await saveJson(
        bundlePath,
        { schemaVersion: 1, candidateArtifact, proofs: selectedRows },
        false,
      );
    const directory = resolve(output, backend);
    const context = resolve(directory, "readiness-context.json");
    await assert.rejects(
      prepareReadiness(candidatePath, bundlePath, targetsPath, directory, context),
      expected,
    );
    await assert.rejects(lstat(context), { code: "ENOENT" });
    return directory;
  }
  return {
    access,
    advanceTo: (offset: number) => {
      clock = now + offset;
    },
    at,
    c,
    hash,
    root,
    candidatePath,
    candidateArtifact,
    rows,
    bundlePath,
    full,
    paid,
    integrated,
    native,
    attempt,
    targets,
    downloads,
    expiries,
    state,
  };
}

test("Free and both paid targets derive private views from the original access archives", async (t) => {
  const f = await setup(t);
  const paths = [f.bundlePath, f.candidatePath];
  for (const { directory } of f.rows)
    for (const file of await inventory(directory)) paths.push(resolve(directory, file.path));
  const before = await Promise.all(paths.map((path) => readFile(path)));
  for (const backend of ["free", "cloud-js", "linux"] as const) {
    f.downloads.length = 0;
    const out = await f.attempt(backend, /Installed consumer must be outside checkout/);
    assert.deepEqual(
      f.downloads.filter((id) => id !== f.candidateArtifact.artifactId),
      [f.full.artifact.artifactId, f.paid.artifact.artifactId],
    );
    const path = resolve(out, "deployment-proofs.json");
    if (process.platform !== "win32") assert.equal((await lstat(path)).mode & 0o777, 0o600);
    assert.deepEqual(await readJson(path), {
      schemaVersion: 1,
      candidateArtifact: f.candidateArtifact,
      proofs: [f.integrated, f.native, backend === "free" ? f.full : f.paid],
    });
  }
  assert.deepEqual(await Promise.all(paths.map((path) => readFile(path))), before);
  const { proofs } = await readProofBundle(f.bundlePath);
  assert.deepEqual(
    proofs.filter(({ receipt }) => receipt.kind === "access").map(({ artifact }) => artifact),
    [f.full.artifact],
  );
});

test("invalid access evidence never creates an installation root or readiness context", async (t) => {
  const f = await setup(t);
  const noAccess = f.rows.filter((row) => row !== f.full && row !== f.paid);
  async function refuses(rows: typeof f.rows, expected: RegExp) {
    const directory = await f.attempt("free", expected, rows);
    await assert.rejects(lstat(directory), { code: "ENOENT" });
  }
  await refuses(noAccess, /one or two access prerequisites/);
  await refuses([...noAccess, f.paid], /must match the target account/);
  const unpaidView = await f.attempt("cloud-js", /must match the target account/, [
    ...noAccess,
    f.full,
  ]);
  await assert.rejects(lstat(unpaidView), { code: "ENOENT" });
  await refuses([...noAccess, f.full, f.full], /Duplicate publication access/);
  await refuses([...noAccess, f.paid, f.paid], /Duplicate access artifact/);
  const duplicateMatch = await f.access(22, freeAccount);
  await refuses([...noAccess, f.full, f.paid, duplicateMatch], /one or two access prerequisites/);
  await refuses([...noAccess, f.full, duplicateMatch], /must match the target account/);
  const crossCandidate = {
    ...f.paid,
    artifact: { ...f.paid.artifact, candidateSha256: sha256("other candidate") },
  };
  await refuses(
    [...noAccess, f.full, crossCandidate],
    /Proof reference differs from candidate hash/,
  );
  const gate = resolve(f.paid.directory, "gate.json");
  const receipt = object(await readJson(gate));
  const gateBytes = await readFile(gate);
  for (const [key, value, expected] of [
    ["scope", "other-scope", /Proof scope differs from candidate/],
    ["sourceCommit", "b".repeat(40), /Proof source differs from candidate/],
    ["checkedAt", f.at(-86400001), /Stale\/future proof/],
    ["checkedAt", f.at(-1000), /Receipt bytes differ from actual producer archive/],
  ] as const) {
    await saveJson(gate, { ...receipt, [key]: value }, false);
    await refuses(f.rows, expected);
  }
  await writeFile(gate, gateBytes);
  const result = resolve(f.paid.directory, "cloudflare.json");
  const resultBytes = await readFile(result);
  await writeFile(result, Buffer.from(resultBytes).fill(32, 0, 1));
  await refuses(f.rows, /Artifact payload differs/);
  await writeFile(result, resultBytes);
  f.state.fault = "attempt";
  await refuses(f.rows, /Superseded attempt/);
  f.state.fault = "zip";
  await refuses(f.rows, /GitHub archive digest mismatch/);
});

test("prepare readiness refuses off-root or renamed context paths and existing roots", async (t) => {
  const f = await setup(t);
  const directory = resolve(f.root, "readiness");
  const targets = await f.targets("free", freeAccount);
  for (const out of [resolve(f.root, "readiness-context.json"), resolve(directory, "other.json")]) {
    await assert.rejects(
      prepareReadiness(f.candidatePath, f.bundlePath, targets, directory, out),
      /Readiness context must be readiness-context\.json in its root/,
    );
    await assert.rejects(lstat(directory), { code: "ENOENT" });
    await assert.rejects(lstat(out), { code: "ENOENT" });
  }
  await mkdir(directory, { mode: 0o700 });
  await assert.rejects(
    prepareReadiness(
      f.candidatePath,
      f.bundlePath,
      targets,
      directory,
      resolve(directory, "readiness-context.json"),
    ),
    { code: "EEXIST" },
  );
  assert.deepEqual(await readdir(directory), []);
});

test("context publication never replaces an existing destination after reservation", async (t) => {
  const root = await temporary("fortipi-context-publication-");
  t.after(() => rm(root, { recursive: true, force: true }));
  const directory = resolve(root, "readiness");
  const context = resolve(directory, "readiness-context.json");
  const publish = await reserveReadinessContext(directory, context);
  const fresh = t.mock.fn();
  await writeFile(context, "original context", { mode: 0o600 });
  await assert.rejects(publish({ schemaVersion: 2 }, fresh), /Readiness context exists/);
  assert.equal(await readFile(context, "utf8"), "original context");
  if (process.platform !== "win32") {
    await rm(context);
    await symlink(resolve(directory, "missing"), context);
    await assert.rejects(publish({ schemaVersion: 2 }, fresh), /Readiness context exists/);
    assert.ok((await lstat(context)).isSymbolicLink());
  }
  assert.deepEqual(await readdir(directory), ["readiness-context.json"]);
  assert.equal(fresh.mock.callCount(), 0);
});

const deadlines = [
  { kind: "receipt age", elapsed: 60001, error: /Stale\/future proof/ },
  { kind: "artifact expiry", elapsed: 60000, error: /Expired access artifact/ },
] as const;

async function nearingExpiry(t: TestContext, kind: (typeof deadlines)[number]["kind"]) {
  const f = await setup(t);
  const early = await f.access(
    22,
    freeAccount,
    true,
    kind === "receipt age" ? f.at(-86400000 + 60000) : undefined,
  );
  if (kind === "artifact expiry") f.expiries.set(early.artifact.artifactId, f.at(60000));
  const rows = f.rows.map((row) => (row === f.full ? early : row));
  await saveJson(
    f.bundlePath,
    { schemaVersion: 1, candidateArtifact: f.candidateArtifact, proofs: rows },
    false,
  );
  return { ...f, early };
}

for (const { kind, elapsed, error } of deadlines) {
  test(`${kind} of an earlier match is checked after the later ZIP`, async (t) => {
    const f = await nearingExpiry(t, kind);
    f.state.zipDelayMs = elapsed;
    const directory = await f.attempt("free", error);
    assert.ok(
      f.downloads.includes(f.early.artifact.artifactId) &&
        f.downloads.includes(f.paid.artifact.artifactId),
    );
    await assert.rejects(lstat(directory), { code: "ENOENT" });
  });

  test(`${kind} during installer setup refuses the actual pnpm launch`, async (t) => {
    const f = await nearingExpiry(t, kind);
    const directory = resolve(f.root, "readiness");
    const context = resolve(directory, "readiness-context.json");
    const targets = await f.targets("free", freeAccount);
    const manifest = resolve(directory, "free/consumer/package.json");
    const nativeWrite = fs.writeFile;
    let staged = false;
    let launched = false;
    const delayed = t.mock.method(
      fs,
      "writeFile",
      async (...args: Parameters<typeof writeFile>) => {
        await nativeWrite(...args);
        if (args[0] === manifest) {
          staged = true;
          f.advanceTo(elapsed);
        }
      },
    );
    const blocked = t.mock.method(
      childProcess,
      "spawn",
      new Proxy(spawn, {
        apply(target, receiver, args) {
          if (Array.isArray(args[1]) && args[1][0] === "--ignore-workspace") {
            launched = true;
            throw new Error("Unexpected retained installer spawn");
          }
          return Reflect.apply(target, receiver, args);
        },
      }),
    );
    syncBuiltinESMExports();
    try {
      await assert.rejects(
        prepareReadiness(f.candidatePath, f.bundlePath, targets, directory, context),
        error,
      );
    } finally {
      delayed.mock.restore();
      blocked.mock.restore();
      syncBuiltinESMExports();
    }
    assert.ok(staged, "Clock must cross the boundary after the consumer manifest is written");
    assert.equal(launched, false);
    await assert.rejects(lstat(context), { code: "ENOENT" });
  });

  test(`${kind} during context staging refuses publication`, async (t) => {
    const f = await nearingExpiry(t, kind);
    const { proofs } = await readProofBundle(f.bundlePath);
    const { assertFresh } = await selectReadinessAccessProof(
      f.c,
      f.hash,
      proofs,
      githubRequest(undefined),
      freeAccount,
    );
    const parent = resolve(f.root, "publication");
    const context = resolve(parent, "readiness-context.json");
    const publish = await reserveReadinessContext(parent, context);
    const nativeOpen = fs.open;
    let staged = false;
    let closed = false;
    const delayed = t.mock.method(fs, "open", async (...args: Parameters<typeof fs.open>) => {
      const handle = await nativeOpen(...args);
      if (typeof args[0] === "string" && args[0].startsWith(`${context}.`)) {
        const sync = handle.sync.bind(handle);
        const close = handle.close.bind(handle);
        t.mock.method(handle, "sync", async () => {
          await sync();
          assert.equal((await handle.stat()).nlink, 1);
          staged = true;
          f.advanceTo(elapsed);
        });
        t.mock.method(handle, "close", async () => {
          await close();
          closed = true;
        });
      }
      return handle;
    });
    syncBuiltinESMExports();
    const record = { schemaVersion: 2 };
    try {
      await assert.rejects(
        publish(record, () => {
          assert.ok(closed, "Staging file must close before the final freshness check");
          assertFresh();
        }),
        error,
      );
    } finally {
      delayed.mock.restore();
      syncBuiltinESMExports();
    }
    assert.ok(staged, "Clock must cross the boundary after context data is synced");
    assert.deepEqual(await readdir(parent), []);

    f.advanceTo(0);
    let atNextMicrotask: Stats | undefined;
    await publish(record, () => {
      assertFresh();
      queueMicrotask(() => {
        atNextMicrotask = lstatSync(context, { throwIfNoEntry: false });
      });
    });
    assert.equal(
      atNextMicrotask?.nlink,
      1,
      "Publish with one link before yielding after freshness",
    );
    assert.deepEqual(await readJson(context), record);
    assert.deepEqual(await readdir(parent), ["readiness-context.json"]);
    if (process.platform !== "win32") {
      assert.equal((await lstat(parent)).mode & 0o777, 0o700);
      assert.equal((await lstat(context)).mode & 0o777, 0o600);
    }
  });
}

test("the verifier rejects changed bytes and a valid same-account replacement", async (t) => {
  const f = await setup(t);
  const directory = await f.attempt("cloud-js", /Installed consumer must be outside checkout/);
  const path = resolve(directory, "deployment-proofs.json");
  const original = await readFile(path);
  const lineage = await readFile(f.bundlePath);
  const digest = sha256(original);
  const prepared = await readProofBundle(path, digest);
  async function refusesInChild() {
    await assert.rejects(
      promisify(execFile)(
        process.execPath,
        [
          "scripts/verify-release-gates.ts",
          "deployment",
          "--candidate",
          f.candidatePath,
          "--proofs",
          path,
          "--proofs-sha256",
          digest,
          "--account-binding-sha256",
          paidAccount,
        ],
        { cwd: repository, env: childEnvironment(), timeout: 10000 },
      ),
      /Deployment proof bundle digest mismatch/,
    );
  }

  await writeFile(path, Buffer.concat([original, Buffer.from("\n")]));
  assert.deepEqual(await readProofBundle(path), prepared);
  await refusesInChild();

  const replacement = await f.access(22, paidAccount);
  const replacementDigest = await saveJson(
    path,
    {
      schemaVersion: 1,
      candidateArtifact: f.candidateArtifact,
      proofs: [f.integrated, f.native, replacement],
    },
    false,
  );
  const { proofs } = await readProofBundle(path, replacementDigest);
  const alternate = await selectReadinessAccessProof(
    f.c,
    f.hash,
    proofs,
    githubRequest(undefined),
    paidAccount,
  );
  assert.deepEqual(alternate.proof.artifact, replacement.artifact);
  assert.ok(f.downloads.includes(replacement.artifact.artifactId));
  const alternateBytes = await readFile(path);
  await writeFile(path, original);
  const nativeRead = fs.readFile;
  let reads = 0;
  const replaced = t.mock.method(
    fs,
    "readFile",
    async (...args: Parameters<typeof fs.readFile>) => {
      const bytes = await nativeRead(...args);
      if (args[0] === path && ++reads === 1) await writeFile(path, alternateBytes);
      return bytes;
    },
  );
  syncBuiltinESMExports();
  try {
    assert.deepEqual(await readProofBundle(path, digest), prepared);
  } finally {
    replaced.mock.restore();
    syncBuiltinESMExports();
  }
  assert.equal(reads, 1, "The digest and parser must share the same read");
  assert.deepEqual(await readFile(path), alternateBytes);
  await refusesInChild();
  assert.deepEqual(await readFile(f.bundlePath), lineage);
});
