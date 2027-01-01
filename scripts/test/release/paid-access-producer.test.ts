import assert from "node:assert/strict";
import { readFile, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { after, before, type TestContext, test } from "node:test";
import {
  authenticateCurrentPaidAdmission,
  authenticateHostedPaidAdmission,
  bindPaidAccessToTarget,
  verifyPaidAccessProducer,
} from "../../paid-access-producer.ts";
import { canonicalJson, githubRequest, object, sha256 } from "../../verify-release-gates.ts";
import {
  candidate,
  directoryArchive,
  fact,
  metadataArchive,
  temporary,
  workflow,
} from "./fixtures.ts";

const repo = "/repos/scottdraper8/fortipi";
const repositoryId = 1453249080;
const paidWorkflowPath = ".github/workflows/access-paid-preflight.yml";
// Inert source bytes. The fictional actions do not run and no workflow is installed.
const paidSource = `on: workflow_dispatch
permissions: {}
jobs:
  admit-paid:
    runs-on: ubuntu-24.04
    steps:
      - uses: synthetic-fixture/admission@0000000000000000000000000000000000000000
  cloudflare-paid:
    needs: admit-paid
    environment: paid-validation
    runs-on: ubuntu-24.04
    steps:
      - uses: synthetic-fixture/upload-archive@0000000000000000000000000000000000000000
`;
const approvedWorkflowSha256 = "7c64a2a65a8c0b3d40cab294444486e26769e814d1db64186e2888f7380ebe47";
const mainPath = `${repo}/git/ref/heads/main`;
const workflowRoute = `${repo}/actions/workflows/access-paid-preflight.yml`;
const original = candidate();
const now = Date.parse("2026-01-02T03:04:05.000Z");
const at = (seconds: number) => new Date(now + seconds * 1000).toISOString();
const restTime = (seconds: number) => at(seconds).replace(".000Z", "Z");
original.createdAt = at(-240);
const contentPath = `${repo}/contents/${paidWorkflowPath}?ref=${original.sourceCommit}`;
const producer = {
  workflowPath: paidWorkflowPath,
  workflowSha256: approvedWorkflowSha256,
  workflowId: 41,
  runId: 123,
  runAttempt: 2,
};
const runPath = `${repo}/actions/runs/123`;
const attemptPath = `${runPath}/attempts/2`;
const jobsPath = `${attemptPath}/jobs?per_page=100&page=1`;
const listPath = (page: number) => `${runPath}/artifacts?per_page=100&page=${page}`;
const paidDetail = `${repo}/actions/artifacts/967`;
const paidZip = `${paidDetail}/zip`;
const candidateDetail = `${repo}/actions/artifacts/70`;
const candidateZip = `${candidateDetail}/zip`;
const checkedAt = at(-40);
const accountBindingSha256 = "3".repeat(64);
const encode = (value: unknown) => Buffer.from(`${canonicalJson(value)}\n`);

async function paidPacket(projectedProducer = producer, time = checkedAt) {
  const payload = encode({
    schemaVersion: 2,
    kind: "cloudflare",
    slot: "paid-validation",
    accountBindingSha256,
    checkedAt: time,
    checks: [
      "account-metadata",
      "workers-list",
      "workers-ai-catalog",
      "analytics-datasets-enabled",
      "workers-dev-subdomain",
    ],
  });
  const result = fact("cloudflare.json", payload);
  const gate = encode({
    schemaVersion: 1,
    kind: "paid-cloudflare-access",
    candidateSha256: sha256(encode(original)),
    sourceCommit: original.sourceCommit,
    scope: original.scope,
    producer: projectedProducer,
    checkedAt: time,
    claims: [{ id: "cloudflare-read-access", outcome: "pass", result }],
    files: [result],
    platforms: [],
    deployments: [],
  });
  const directory = await temporary("fortipi-paid-producer-members-");
  try {
    await writeFile(join(directory, "gate.json"), gate, { mode: 0o600 });
    await writeFile(join(directory, "cloudflare.json"), payload, { mode: 0o600 });
    const zip = await directoryArchive(directory);
    return { ...zip, gateSha256: sha256(gate) };
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
}

let exactCandidate: Awaited<ReturnType<typeof metadataArchive>>;
let exactPaid: Awaited<ReturnType<typeof paidPacket>>;
before(async () => {
  exactCandidate = await metadataArchive(original);
  exactPaid = await paidPacket();
});
after(async () => {
  await exactCandidate?.close();
  await exactPaid?.close();
});

function fixture(t: TestContext, paid = exactPaid, retained = exactCandidate) {
  const { sourceCommit, scope } = original;
  const candidateSha256 = exactCandidate.metadataSha256;
  const candidateArtifact = {
    candidateSha256,
    runId: 10,
    runAttempt: 2,
    artifactId: 70,
    artifactName: `candidate-${sourceCommit}-${scope}-10-2`,
    artifactDigest: `sha256:${sha256(retained.bytes)}`,
  };
  const paidArtifact = {
    candidateSha256,
    runId: 123,
    runAttempt: 2,
    artifactId: 967,
    artifactName: `paid-cloudflare-access-${sourceCommit}-${scope}-123-2`,
    artifactDigest: `sha256:${sha256(paid.bytes)}`,
  };
  const lineage = {
    id: 123,
    head_branch: "main",
    head_sha: sourceCommit,
    repository_id: repositoryId,
    head_repository_id: repositoryId,
  };
  const metadata = {
    id: 967,
    name: paidArtifact.artifactName,
    digest: paidArtifact.artifactDigest,
    size_in_bytes: paid.bytes.length,
    expired: false,
    created_at: restTime(-30),
    expires_at: restTime(172_800),
  };
  const paidRun = {
    id: 123,
    workflow_id: 41,
    run_attempt: 2,
    event: "workflow_dispatch",
    path: `${paidWorkflowPath}@main`,
    status: "completed",
    conclusion: "success",
    repository: { id: repositoryId },
    head_repository: { id: repositoryId },
    head_sha: sourceCommit,
    head_branch: "main",
    run_started_at: restTime(-100),
    updated_at: restTime(-10),
  };
  const candidatePath = `${repo}/actions/runs/10`;
  const candidateRun = {
    ...paidRun,
    id: 10,
    workflow_id: 1,
    path: ".github/workflows/release.yml",
    run_started_at: restTime(-300),
    updated_at: restTime(-120),
  };
  const job = {
    run_id: 123,
    head_sha: sourceCommit,
    head_branch: "main",
    status: "completed",
    conclusion: "success",
  };
  const admission = {
    ...job,
    id: 91,
    name: "admit-paid",
    started_at: restTime(-90),
    completed_at: restTime(-60),
    run_attempt: 2,
  };
  const writer = {
    ...job,
    id: 92,
    name: "cloudflare-paid",
    started_at: restTime(-60),
    completed_at: restTime(-20),
  };
  const routes = new Map<string, unknown>([
    [repo, { id: repositoryId, full_name: "scottdraper8/fortipi" }],
    [mainPath, { object: { sha: sourceCommit } }],
    [`${repo}/git/matching-refs/tags/v0.1.0`, []],
    [
      `${repo}/actions/workflows/1`,
      { id: 1, path: ".github/workflows/release.yml", state: "active" },
    ],
    [candidatePath, candidateRun],
    [`${candidatePath}/attempts/2`, candidateRun],
    [
      `${repo}/contents/.github/workflows/release.yml?ref=${sourceCommit}`,
      { encoding: "base64", content: Buffer.from(workflow).toString("base64") },
    ],
    [
      `${candidatePath}/attempts/2/jobs?per_page=100&page=1`,
      {
        total_count: 1,
        jobs: [
          {
            name: "candidate",
            status: "completed",
            conclusion: "success",
            started_at: restTime(-280),
            completed_at: restTime(-130),
          },
        ],
      },
    ],
    [
      candidateDetail,
      {
        name: candidateArtifact.artifactName,
        digest: candidateArtifact.artifactDigest,
        expired: false,
        created_at: restTime(-240),
        expires_at: restTime(172_800),
        workflow_run: { ...lineage, id: 10 },
      },
    ],
    [workflowRoute, { id: 41, path: paidWorkflowPath, state: "active" }],
    [
      contentPath,
      {
        type: "file",
        path: paidWorkflowPath,
        encoding: "base64",
        content: `${Buffer.from(paidSource).toString("base64")}\n`,
      },
    ],
    [runPath, paidRun],
    [attemptPath, { ...paidRun, run_started_at: restTime(-95) }],
    [jobsPath, { total_count: 2, jobs: [writer, admission] }],
    [listPath(1), { total_count: 1, artifacts: [metadata] }],
    [paidDetail, { ...metadata, workflow_run: lineage }],
  ]);
  const requests: string[] = [];
  const afterRead = new Map<string, () => void>();
  let afterCandidateDownload: () => void = () => {};
  let afterDownload: () => void = () => {};
  let clock = now;
  const transport: typeof fetch = async (url, options) => {
    assert.equal(typeof url, "string");
    const address = new URL(String(url));
    assert.equal(address.origin, "https://api.github.com");
    assert.equal(options?.method ?? "GET", "GET");
    assert.equal(new Headers(options?.headers).has("authorization"), false);
    const path = `${address.pathname}${address.search}`;
    requests.push(path);
    if (path === candidateZip) {
      afterCandidateDownload();
      return new Response(Uint8Array.from(retained.bytes));
    }
    if (path === paidZip) {
      afterDownload();
      return new Response(Uint8Array.from(paid.bytes));
    }
    assert.ok(routes.has(path), `Unexpected synthetic GET ${path}`);
    const result = routes.get(path);
    afterRead.get(path)?.();
    return Response.json(result);
  };
  const request = githubRequest(undefined, transport);
  const bounded = t.mock.method(request, "verifyArtifactMembers");
  const input = {
    candidate: structuredClone(original),
    candidateSha256,
    candidateArtifact,
    paidArtifact,
    gateSha256: paid.gateSha256,
  };
  return {
    admission,
    writer,
    metadata,
    lineage,
    routes,
    requests,
    input,
    onRead(path: string, callback: () => void) {
      afterRead.set(path, callback);
    },
    onCandidateZip(callback: () => void) {
      afterCandidateDownload = callback;
    },
    onPaidZip(callback: () => void) {
      afterDownload = callback;
    },
    setClock(seconds: number) {
      clock = now + seconds * 1000;
    },
    patch(path: string, change: Record<string, unknown>) {
      assert.ok(routes.has(path));
      routes.set(path, { ...Object(routes.get(path)), ...change });
    },
    archives(count: number) {
      assert.equal(requests.filter((path) => path === paidZip).length, count);
      assert.equal(bounded.mock.callCount(), count);
      for (const call of bounded.mock.calls) {
        assert.deepEqual(call.arguments, [
          paidArtifact,
          { "gate.json": 8192, "cloudflare.json": 8192 },
          { rejectDirectories: true },
        ]);
      }
    },
    verify(workflowDigest = approvedWorkflowSha256) {
      return verifyPaidAccessProducer(input, workflowDigest, request, () => clock);
    },
    bind(target: unknown) {
      return bindPaidAccessToTarget(input, target, approvedWorkflowSha256, request, () => clock);
    },
    admitHosted(targetJson: unknown) {
      return authenticateHostedPaidAdmission(
        { ...input, targetJson },
        approvedWorkflowSha256,
        request,
        () => clock,
      );
    },
    admit(targetJson: unknown, dispatchJson: unknown, workflowDigest = approvedWorkflowSha256) {
      return authenticateCurrentPaidAdmission(
        { ...input, targetJson, dispatchJson },
        workflowDigest,
        request,
        () => clock,
      );
    },
  };
}

async function reviewedTarget(backend: "cloud-js" | "linux" | "free") {
  const operator = object(
    JSON.parse(
      await readFile(
        new URL(
          "../../../packages/fortipi-cli/templates/operator-config.example.json",
          import.meta.url,
        ),
        "utf8",
      ),
    ),
  );
  const target = { schemaVersion: 1, backend, accountBindingSha256, operator };
  if (backend === "free") return { ...target, slot: "production" };
  const deploymentId = "d".repeat(64);
  const runtime = object(operator.runtime);
  object(operator.deployment).deploymentId = deploymentId;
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
          imageDigest: original.image.builtManifestDigest,
          runtime: { cpuMs: 1, memoryBytes: 1, timeoutMs: 1 },
        }
      : { kind: "cloud-js", backendId: "js", modules: [], egress: [], onInterrupt: "fail" };
  return {
    ...target,
    slot: "paid-validation",
    paidAuthorized: true,
    ...(backend === "linux" && {
      containerApplicationId: "c".repeat(32),
      containerApplicationName: "fixture-container",
    }),
  };
}

const dispatch = {
  purpose: "deployment",
  repository: "scottdraper8/fortipi",
  repositoryId,
  ref: "refs/heads/main",
  sourceCommit: original.sourceCommit,
  workflowCommit: original.sourceCommit,
  event: "workflow_dispatch",
  workflowRef: `scottdraper8/fortipi/${paidWorkflowPath}@refs/heads/main`,
  job: "admit-paid",
  runId: producer.runId,
  runAttempt: producer.runAttempt,
};

function runningAdmission(f: ReturnType<typeof fixture>, queueWriter = false) {
  f.patch(runPath, { status: "in_progress", conclusion: null });
  f.patch(attemptPath, { status: "in_progress", conclusion: null });
  const admission = { ...f.admission, status: "in_progress", conclusion: null, completed_at: null };
  const writer = {
    ...f.writer,
    status: "queued",
    conclusion: null,
    started_at: null,
    completed_at: null,
  };
  const jobs = queueWriter ? [admission, writer] : [admission];
  f.routes.set(jobsPath, { total_count: jobs.length, jobs });
  return { admission, writer };
}

const hostedEnv = {
  GITHUB_ACTIONS: "true",
  GITHUB_REPOSITORY: dispatch.repository,
  GITHUB_REPOSITORY_ID: String(dispatch.repositoryId),
  GITHUB_REF: dispatch.ref,
  GITHUB_EVENT_NAME: dispatch.event,
  GITHUB_SHA: dispatch.sourceCommit,
  GITHUB_WORKFLOW_REF: dispatch.workflowRef,
  GITHUB_WORKFLOW_SHA: dispatch.workflowCommit,
  GITHUB_RUN_ID: String(dispatch.runId),
  GITHUB_RUN_ATTEMPT: String(dispatch.runAttempt),
  GITHUB_JOB: dispatch.job,
  RUNNER_ENVIRONMENT: "github-hosted",
  RUNNER_OS: "Linux",
  RUNNER_ARCH: "X64",
  RUNNER_NAME: "Hosted linux runner fixture",
};

function hostedJob(f: ReturnType<typeof fixture>) {
  const { admission } = runningAdmission(f);
  return {
    ...admission,
    runner_id: 92,
    runner_name: hostedEnv.RUNNER_NAME,
    labels: ["ubuntu-24.04"],
  };
}

test("hosted paid admission binds both REST observations to the invoking runner", async (t) => {
  const env = { ...hostedEnv };
  t.mock.property(process, "env", env);
  const target = encode(await reviewedTarget("cloud-js")).toString("utf8");
  const f = fixture(t);
  const job = hostedJob(f);
  const list = (change = {}) =>
    f.routes.set(jobsPath, { total_count: 1, jobs: [{ ...job, ...change }] });
  list();
  const current = await f.admitHosted(target);
  assert.deepEqual(current.runner, { id: job.runner_id, name: job.runner_name });
  assert.equal(current.admissionJobId, job.id);
  assert.equal(f.requests.filter((path) => path === jobsPath).length, 2);
  assert.equal(f.requests.filter((path) => path === candidateZip).length, 1);
  for (const change of [
    { runner_id: null },
    { runner_name: "another runner" },
    { labels: ["self-hosted", "ubuntu-24.04"] },
    { labels: ["ubuntu-latest"] },
  ]) {
    const before = f.requests.filter((path) => path === candidateZip).length;
    list(change);
    await assert.rejects(f.admitHosted(target));
    assert.equal(f.requests.filter((path) => path === candidateZip).length, before);
  }
  list();
  f.onCandidateZip(() => list({ runner_id: job.runner_id + 1 }));
  await assert.rejects(f.admitHosted(target), /Current paid admission job changed/);
  list();
  f.onCandidateZip(() => {
    env.RUNNER_NAME = "Changed while verifying";
  });
  await assert.rejects(f.admitHosted(target), /invoking context changed/);
});

test("hosted paid admission refuses untrusted environment and even empty write authority before network", async (t) => {
  const target = encode(await reviewedTarget("linux")).toString("utf8");
  const f = fixture(t);
  const context = {
    GITHUB_ACTIONS: "false",
    GITHUB_REPOSITORY_ID: `0${hostedEnv.GITHUB_REPOSITORY_ID}`,
    GITHUB_REF: "refs/heads/alternate",
    GITHUB_EVENT_NAME: "push",
    GITHUB_SHA: "e".repeat(40),
    GITHUB_WORKFLOW_SHA: "e".repeat(40),
    GITHUB_WORKFLOW_REF: "unexpected.yml@refs/heads/main",
    GITHUB_RUN_ID: `0${hostedEnv.GITHUB_RUN_ID}`,
    GITHUB_RUN_ATTEMPT: `${hostedEnv.GITHUB_RUN_ATTEMPT}.0`,
    GITHUB_JOB: "cloudflare-paid",
    RUNNER_ENVIRONMENT: "self-hosted",
    RUNNER_OS: "Windows",
    RUNNER_ARCH: "ARM64",
    RUNNER_NAME: "",
  };
  const env: NodeJS.ProcessEnv = { ...hostedEnv };
  t.mock.property(process, "env", env);
  for (const [key, value] of Object.entries(context)) {
    env[key] = value;
    await assert.rejects(f.admitHosted(target), Error, key);
    Object.assign(env, hostedEnv);
  }
  env.GITHUB_SHA = env.GITHUB_WORKFLOW_SHA = "e".repeat(40);
  await assert.rejects(f.admitHosted(target), /Paid admission source differs/);
  Object.assign(env, hostedEnv);
  for (const key of [
    "CLOUDFLARE_API_TOKEN",
    "CLOUDFLARE_ACCOUNT_ID",
    "FORTIPI_ADMIN_TOKEN",
    "NPM_TOKEN",
    "NODE_AUTH_TOKEN",
    "ACTIONS_ID_TOKEN_REQUEST_TOKEN",
    "ACTIONS_ID_TOKEN_REQUEST_URL",
  ]) {
    env[key] = "";
    await assert.rejects(f.admitHosted(target), /received .*authority/);
    delete env[key];
  }
  assert.deepEqual(f.requests, []);
});

test("current admission binds the exact candidate ZIP and in-progress uncredentialed job", async (t) => {
  for (const queueWriter of [false, true]) {
    const f = fixture(t);
    runningAdmission(f, queueWriter);
    f.patch(`${repo}/actions/runs/10/attempts/2`, { updated_at: restTime(-121) });
    const target = encode(await reviewedTarget(queueWriter ? "linux" : "cloud-js")).toString(
      "utf8",
    );
    const observed = await f.admit(target, encode(dispatch).toString("utf8"));
    assert.deepEqual(observed, {
      candidateSha256: f.input.candidateSha256,
      sourceCommit: original.sourceCommit,
      scope: original.scope,
      producer,
      admissionJobId: 91,
      targetSha256: sha256(Buffer.from(target)),
      accountBindingSha256,
      candidateExpiresAt: Date.parse(at(172_800)),
      candidateFreshThrough: Date.parse(at(86_279)),
    });
    assert.deepEqual(
      f.requests.filter((path) => path.endsWith("/zip")),
      [candidateZip],
    );
    assert.ok(f.requests.indexOf(contentPath) < f.requests.indexOf(jobsPath));
    assert.ok(f.requests.indexOf(jobsPath) < f.requests.indexOf(candidateZip));
    assert.ok(f.requests.lastIndexOf(jobsPath) > f.requests.indexOf(candidateZip));
    assert.equal(f.requests.filter((path) => path === runPath).length, 4);
    assert.ok(f.requests.lastIndexOf(runPath) > f.requests.lastIndexOf(jobsPath));
    assert.equal(f.requests.filter((path) => path === mainPath).length, 2);
    f.archives(0);
  }
});

test("dispatch and paid slot validation occur before any authority read", async (t) => {
  const f = fixture(t);
  const target = encode(await reviewedTarget("cloud-js")).toString("utf8");
  for (const change of [
    { purpose: "publication" },
    { repositoryId: 1 },
    { sourceCommit: "f".repeat(40) },
    { ref: "refs/heads/alternate" },
    { workflowCommit: "e".repeat(40) },
    { workflowRef: `${repo}/${paidWorkflowPath}@refs/heads/main` },
    { event: "push" },
    { job: "cloudflare-paid" },
    { runId: 0 },
    { runAttempt: "2" },
    { extra: true },
  ]) {
    await assert.rejects(f.admit(target, encode({ ...dispatch, ...change }).toString("utf8")));
    assert.deepEqual(f.requests, []);
  }
  await assert.rejects(
    f.admit(
      encode(await reviewedTarget("free")).toString("utf8"),
      encode(dispatch).toString("utf8"),
    ),
    /paid target/,
  );
  assert.deepEqual(f.requests, []);
});

test("wrong current workflow or job and premature writer never open the candidate ZIP", async (t) => {
  const target = encode(await reviewedTarget("cloud-js")).toString("utf8");
  for (const fault of [
    "workflow digest",
    "superseded",
    "alias",
    "completed admission",
    "active writer",
    "duplicate job",
    "future start",
  ] as const) {
    const f = fixture(t);
    const { admission, writer } = runningAdmission(f);
    let workflowDigest = approvedWorkflowSha256;
    switch (fault) {
      case "workflow digest":
        workflowDigest = "f".repeat(64);
        break;
      case "superseded":
        f.patch(attemptPath, { run_attempt: 1 });
        break;
      case "alias":
        f.routes.set(jobsPath, { total_count: 1, jobs: [{ ...admission, name: "alias" }] });
        break;
      case "completed admission":
        f.routes.set(jobsPath, { total_count: 1, jobs: [f.admission] });
        break;
      case "active writer":
        f.routes.set(jobsPath, {
          total_count: 2,
          jobs: [admission, { ...writer, status: "in_progress" }],
        });
        break;
      case "duplicate job":
        f.routes.set(jobsPath, {
          total_count: 2,
          jobs: [admission, { ...writer, id: admission.id }],
        });
        break;
      case "future start":
        f.routes.set(jobsPath, {
          total_count: 1,
          jobs: [{ ...admission, started_at: restTime(1) }],
        });
        break;
    }
    await assert.rejects(f.admit(target, encode(dispatch).toString("utf8"), workflowDigest));
    assert.ok(f.requests.length > 0);
    assert.equal(f.requests.includes(candidateZip), false);
    f.archives(0);
  }
});

test("the final latest-run observation catches supersession during the final job read", async (t) => {
  const f = fixture(t);
  runningAdmission(f);
  let jobReads = 0;
  f.onRead(jobsPath, () => {
    if (++jobReads === 2) f.patch(runPath, { run_attempt: 3 });
  });
  const target = encode(await reviewedTarget("cloud-js")).toString("utf8");
  await assert.rejects(
    f.admit(target, encode(dispatch).toString("utf8")),
    /Superseded paid attempt/,
  );
  assert.equal(jobReads, 2);
  assert.equal(f.requests.filter((path) => path === candidateZip).length, 1);
  assert.equal(f.requests.at(-1), runPath);
  f.archives(0);
});

test("candidate bytes cannot authorize a changed admission or expire during the recheck", async (t) => {
  const target = encode(await reviewedTarget("cloud-js")).toString("utf8");
  for (const fault of ["job", "branch", "expiry", "age"] as const) {
    const f = fixture(t);
    const { admission } = runningAdmission(f);
    if (fault === "expiry") f.patch(candidateDetail, { expires_at: restTime(1) });
    f.onCandidateZip(() => {
      if (fault === "job")
        f.routes.set(jobsPath, { total_count: 1, jobs: [{ ...admission, id: admission.id + 7 }] });
      if (fault === "branch") f.routes.set(mainPath, { object: { sha: "e".repeat(40) } });
      if (fault === "expiry") f.setClock(1);
      if (fault === "age") f.setClock(86_280.001);
    });
    const message = {
      job: /Current paid admission job changed/,
      branch: /Main advanced beyond candidate/,
      expiry: /Expired candidate artifact/,
      age: /Stale candidate producer/,
    }[fault];
    await assert.rejects(f.admit(target, encode(dispatch).toString("utf8")), message);
    assert.equal(f.requests.filter((path) => path === candidateZip).length, 1);
    f.archives(0);
  }
});

test("paid access returns the same validated target bytes for each backend", async (t) => {
  for (const backend of ["cloud-js", "linux"] as const) {
    const f = fixture(t);
    const target = await reviewedTarget(backend);
    const reviewed = structuredClone(target);
    const targetJson = encode(reviewed).toString("utf8");
    f.onPaidZip(() => {
      object(target.operator.deployment).origin = "https://changed.fixture.workers.dev";
    });
    const observation = await f.bind(targetJson);
    assert.deepEqual(
      f.requests.filter((path) => path.endsWith("/zip")),
      [candidateZip, paidZip],
    );
    assert.equal(observation.targetSha256, sha256(encode(reviewed)));
    assert.equal(observation.proof.accountBindingSha256, accountBindingSha256);
    assert.equal(observation.proof.slot, "paid-validation");
    const bound = observation.readCurrentTarget(targetJson);
    assert.deepEqual(bound, reviewed);
    object(object(bound.operator).deployment).origin = "https://other.fixture.workers.dev";
    assert.deepEqual(observation.readCurrentTarget(targetJson), reviewed);
    assert.throws(
      () => observation.readCurrentTarget(encode(target).toString("utf8")),
      /Bound paid target differs/,
    );
    const other = await reviewedTarget(backend === "linux" ? "cloud-js" : "linux");
    assert.throws(
      () => observation.readCurrentTarget(encode(other).toString("utf8")),
      /Bound paid target differs/,
    );
    f.archives(1);
  }
});

test("invalid and non-paid targets make no request; a wrong paid account fails after authentication", async (t) => {
  const f = fixture(t);
  const target = await reviewedTarget("cloud-js");
  const { slot: _slot, ...withoutSlot } = target;
  for (const bad of [
    await reviewedTarget("free"),
    withoutSlot,
    { ...target, slot: "production" },
    { ...target, paidAuthorized: false },
    { ...target, operator: {} },
  ]) {
    await assert.rejects(f.bind(encode(bad).toString("utf8")));
    assert.deepEqual(f.requests, []);
  }
  const nonData = structuredClone(target);
  Object.defineProperty(object(nonData.operator.deployment), "accountId", {
    value: "synthetic-hidden-field",
    enumerable: false,
  });
  for (const bad of [
    nonData,
    ` ${encode(target).toString("utf8")}`,
    encode(target)
      .toString("utf8")
      .replace('"schemaVersion":1,', '"schemaVersion":1,"schemaVersion":1,'),
    " ".repeat(65_537),
  ]) {
    await assert.rejects(
      f.bind(bad),
      /Paid target (requires bounded canonical JSON|JSON is not canonical)/,
    );
    assert.deepEqual(f.requests, []);
  }
  await assert.rejects(
    f.bind(encode({ ...target, accountBindingSha256: `${"3".repeat(63)}e` }).toString("utf8")),
    /Paid access account differs from target/,
  );
  f.archives(1);
  assert.deepEqual(f.requests.slice(-2), [attemptPath, runPath]);
});

test("paid target authentication refuses time rollback or late producer drift", async (t) => {
  const target = encode(await reviewedTarget("cloud-js")).toString("utf8");
  const rollback = fixture(t);
  rollback.onCandidateZip(() => rollback.setClock(-1));
  await assert.rejects(rollback.bind(target), /clock moved backwards/);
  assert.ok(rollback.requests.includes(candidateZip));
  rollback.archives(0);

  const changed = fixture(t);
  changed.onPaidZip(() => changed.patch(runPath, { run_attempt: 3 }));
  await assert.rejects(changed.bind(target), /Superseded paid attempt/);
  changed.archives(1);
});

test("paid target handoff rechecks each independent validity boundary without I/O", async (t) => {
  const target = encode(await reviewedTarget("cloud-js")).toString("utf8");
  for (const reason of [
    "candidate expiry",
    "paid expiry",
    "receipt age",
    "clock rollback",
  ] as const) {
    const f = fixture(t);
    if (reason === "candidate expiry") f.patch(candidateDetail, { expires_at: restTime(1) });
    if (reason === "paid expiry") {
      const metadata = { ...f.metadata, expires_at: restTime(1) };
      f.patch(paidDetail, metadata);
      f.routes.set(listPath(1), { total_count: 1, artifacts: [metadata] });
    }
    const binding = await f.bind(target);
    const requests = f.requests.length;
    binding.readCurrentTarget(target);
    if (reason === "candidate expiry" || reason === "paid expiry") {
      f.setClock(1);
      assert.throws(
        () => binding.readCurrentTarget(target),
        reason === "candidate expiry" ? /Expired candidate artifact/ : /Expired paid artifact/,
      );
    } else if (reason === "receipt age") {
      f.setClock(86_360);
      binding.readCurrentTarget(target);
      f.setClock(86_360.001);
      assert.throws(() => binding.readCurrentTarget(target), /Stale\/future proof/);
    } else {
      f.setClock(1);
      binding.readCurrentTarget(target);
      f.setClock(0);
      assert.throws(() => binding.readCurrentTarget(target), /clock moved backwards/);
    }
    assert.equal(f.requests.length, requests);
  }
});

test("reads the actual candidate and one paid ZIP, with optional job attempt omitted and original artifact REST lineage", async (t) => {
  const f = fixture(t);
  const unselected = Array.from({ length: 100 }, (_, i) => ({
    ...f.metadata,
    id: 1000 + i,
    name: `old-${i}`,
    expired: true,
  }));
  f.routes.set(listPath(1), { total_count: 101, artifacts: unselected });
  f.routes.set(listPath(2), { total_count: 101, artifacts: [f.metadata] });
  assert.deepEqual(await f.verify(), {
    slot: "paid-validation",
    accountBindingSha256,
    checkedAt,
    producer,
    writerJobId: 92,
    expiresAt: Date.parse(at(172_800)),
  });
  const zip = f.requests.indexOf(paidZip);
  assert.deepEqual(
    f.requests.filter((path) => path.endsWith("/zip")),
    [candidateZip, paidZip],
  );
  for (const path of [contentPath, jobsPath, listPath(1), listPath(2), paidDetail])
    assert.ok(f.requests.indexOf(path) >= 0 && f.requests.indexOf(path) < zip, path);
  for (const path of [mainPath, attemptPath, runPath]) {
    assert.ok(f.requests.indexOf(path) >= 0 && f.requests.indexOf(path) < zip, path);
    assert.ok(f.requests.lastIndexOf(path) > zip, path);
    assert.equal(f.requests.filter((read) => read === path).length, 2, path);
  }
  f.archives(1);
});

test("candidate bytes and both references must agree before a paid archive read", async (t) => {
  const altered = await metadataArchive({ ...original, createdAt: at(-239) });
  t.after(() => altered.close());
  const swap = fixture(t, exactPaid, altered);
  await assert.rejects(swap.verify(), /Candidate bytes differ from actual producer archive/);
  assert.ok(swap.requests.includes(candidateZip));
  swap.archives(0);
  for (const key of ["candidateArtifact", "paidArtifact"] as const) {
    const f = fixture(t);
    f.input[key].candidateSha256 = sha256("different candidate");
    await assert.rejects(f.verify(), /reference.*differs/);
    assert.deepEqual(f.requests, []);
  }
  const f = fixture(t);
  f.input.candidate.createdAt = at(-239);
  await assert.rejects(f.verify(), /Candidate metadata digest differs/);
  assert.deepEqual(f.requests, []);
});

test("current publishable candidate and existing publisher constraints precede paid proof", async (t) => {
  const tag = fixture(t);
  tag.routes.set(`${repo}/git/matching-refs/tags/v0.1.0`, [
    { ref: "refs/tags/v0.1.0", object: { type: "commit", sha: "b".repeat(40) } },
  ]);
  await assert.rejects(tag.verify(), /Existing tag conflicts/);
  tag.archives(0);
  const f = fixture(t);
  const synthetic = f.input.candidate;
  synthetic.publishable = false;
  synthetic.scope = "fortipi-ci-test";
  for (const pkg of synthetic.packages) pkg.name = `@${synthetic.scope}/${pkg.sourceName}`;
  const hash = sha256(encode(synthetic));
  f.input.candidateSha256 = hash;
  for (const ref of [f.input.candidateArtifact, f.input.paidArtifact]) {
    ref.candidateSha256 = hash;
    ref.artifactName = ref.artifactName.replace(original.scope, synthetic.scope);
  }
  await assert.rejects(f.verify(), /Synthetic candidate is never privileged/);
  assert.deepEqual(f.requests, []);
});

test("wrong workflow identity, digest, path, dispatch, head, attempt or success never reach the paid ZIP", async (t) => {
  for (const [path, change, error] of [
    [workflowRoute, { state: "disabled_manually" }, /workflow not active/],
    [workflowRoute, { path: ".github/workflows/access-preflight.yml" }, /workflow path differs/],
    [workflowRoute, { id: 42 }, /run workflow differs/],
    [
      contentPath,
      { content: Buffer.from(`${paidSource}# unapproved\n`).toString("base64") },
      /workflow source digest differs/,
    ],
    [runPath, { event: "push" }, /run event differs/],
    [attemptPath, { event: "push" }, /run event differs/],
    [runPath, { run_attempt: 3 }, /Superseded paid attempt/],
    [attemptPath, { run_attempt: 1 }, /Superseded paid attempt/],
    [attemptPath, { head_sha: "b".repeat(40) }, /run head differs/],
    [runPath, { head_repository: { id: 1 } }, /head repository differs/],
    [attemptPath, { head_branch: "other" }, /run branch differs/],
    [runPath, { path: `${paidWorkflowPath}@refs/heads/replay` }, /run workflow path differs/],
    [attemptPath, { conclusion: "cancelled" }, /run not successful/],
    [runPath, { status: "in_progress" }, /run not successful/],
  ] as const) {
    const f = fixture(t);
    f.patch(path, change);
    await assert.rejects(f.verify(), error);
    f.archives(0);
  }
  const f = fixture(t);
  await assert.rejects(f.verify(sha256("unapproved digest")), /workflow source digest differs/);
  f.archives(0);
});

test("only two distinct successful original jobs can establish the ordered writer window", async (t) => {
  for (const [change, error] of [
    [{ name: "other" }, /one cloudflare-paid job/],
    [{ id: 91 }, /Duplicate paid job ID/],
    [{ run_id: 124 }, /job run differs/],
    [{ run_attempt: 1 }, /job attempt differs/],
    [{ head_sha: "b".repeat(40) }, /job head differs/],
    [{ head_branch: "other" }, /job branch differs/],
    [{ conclusion: "skipped" }, /not successful/],
    [{ started_at: restTime(-70) }, /before admission completed/],
    [{ completed_at: restTime(0) }, /outside attempt window/],
    [{ started_at: restTime(-10) }, /Reversed producer window/],
  ] as const) {
    const f = fixture(t);
    f.patch(jobsPath, { jobs: [f.admission, { ...f.writer, ...change }] });
    await assert.rejects(f.verify(), error);
    f.archives(0);
  }
  for (const [total, count] of [
    [3, 3],
    [2, 1],
    [3, 2],
  ]) {
    const f = fixture(t);
    f.routes.set(jobsPath, {
      total_count: total,
      jobs: [f.admission, f.writer, { ...f.writer, id: 93, name: "alias" }].slice(0, count),
    });
    await assert.rejects(f.verify(), /exactly two paid attempt jobs/);
    f.archives(0);
  }
  const f = fixture(t);
  f.patch(attemptPath, { run_started_at: restTime(-110) });
  await assert.rejects(f.verify(), /attempt outside run window/);
  f.archives(0);
});

test("complete bounded run listing catches an expired same-name archive on a later page", async (t) => {
  for (const variant of [
    "duplicate",
    "short",
    "changed-count",
    "repeated-id",
    "over-limit",
  ] as const) {
    const f = fixture(t);
    const first = [
      f.metadata,
      ...Array.from({ length: 99 }, (_, i) => ({
        ...f.metadata,
        id: 1000 + i,
        name: `other-${i}`,
      })),
    ];
    const other = { ...f.metadata, id: 968, name: "other", expired: true };
    const later =
      variant === "duplicate"
        ? { ...other, name: f.metadata.name }
        : variant === "repeated-id"
          ? { ...other, id: 1000 }
          : other;
    f.routes.set(listPath(1), {
      total_count: variant === "over-limit" ? 501 : 101,
      artifacts: first,
    });
    f.routes.set(listPath(2), {
      total_count: variant === "changed-count" ? 100 : 101,
      artifacts: variant === "short" ? [] : [later],
    });
    const error = {
      duplicate: /Duplicate paid artifact name/,
      short: /Incomplete paid artifact listing/,
      "changed-count": /listing count changed/,
      "repeated-id": /Repeated artifact ID/,
      "over-limit": /pagination bound/,
    }[variant];
    await assert.rejects(f.verify(), error);
    assert.ok(f.requests.includes(listPath(2)) === (variant !== "over-limit"));
    assert.ok(!f.requests.includes(paidDetail));
    f.archives(0);
  }
});

test("a malformed unrelated archive name invalidates the completed listing before any paid ZIP read", async (t) => {
  for (const name of [undefined, 12, ""]) {
    const f = fixture(t);
    f.patch(listPath(1), {
      total_count: 2,
      artifacts: [f.metadata, { ...f.metadata, id: 968, name }],
    });
    await assert.rejects(f.verify(), /Invalid string/);
    assert.ok(!f.requests.includes(paidDetail));
    f.archives(0);
  }
});

test("the nominated archive must match original writer metadata before any paid member read", async (t) => {
  const nomination = fixture(t);
  nomination.patch(listPath(1), { artifacts: [{ ...nomination.metadata, id: 968 }] });
  await assert.rejects(nomination.verify(), /Missing nominated paid artifact/);
  assert.ok(!nomination.requests.includes(paidDetail));
  nomination.archives(0);
  for (const [change, error] of [
    [{ id: 968 }, /artifact ID differs/],
    [{ name: "alias" }, /artifact name differs/],
    [{ digest: `sha256:${sha256("other ZIP")}` }, /artifact digest differs/],
    [{ size_in_bytes: 0 }, /positive identity/],
    [{ size_in_bytes: 81_921 }, /artifact size bound/],
    [{ expired: true }, /Expired paid artifact/],
    [{ expires_at: restTime(120) }, /listing differs/],
    [{ created_at: at(-30) }, /listing differs/],
    [{ created_at: restTime(-80) }, /created outside writer window/],
  ] as const) {
    const f = fixture(t);
    f.patch(paidDetail, change);
    await assert.rejects(f.verify(), error);
    f.archives(0);
  }
  const expired = fixture(t);
  expired.patch(paidDetail, { expires_at: restTime(0) });
  expired.patch(listPath(1), { artifacts: [{ ...expired.metadata, expires_at: restTime(0) }] });
  await assert.rejects(expired.verify(), /Expired paid artifact/);
  expired.archives(0);
  for (const [change, error] of [
    [{ id: 124 }, /artifact run differs/],
    [{ head_repository_id: 1 }, /artifact head repository differs/],
    [{ repository_id: 1 }, /artifact repository differs/],
    [{ head_sha: "b".repeat(40) }, /artifact head differs/],
    [{ head_branch: "other" }, /artifact branch differs/],
  ] as const) {
    const f = fixture(t);
    f.patch(paidDetail, { workflow_run: { ...f.lineage, ...change } });
    await assert.rejects(f.verify(), error);
    f.archives(0);
  }
});

test("an exact ZIP cannot supply its own gate hash or substitute a foreign producer", async (t) => {
  const f = fixture(t);
  f.input.gateSha256 = sha256("other gate bytes");
  await assert.rejects(f.verify(), /gate digest differs/);
  f.archives(1);
  for (const change of [{ workflowId: 42 }, { workflowSha256: sha256("different workflow") }]) {
    const paid = await paidPacket({ ...producer, ...change });
    t.after(() => paid.close());
    const foreign = fixture(t, paid);
    await assert.rejects(foreign.verify(), /producer differs from original history/);
    foreign.archives(1);
    assert.ok(!foreign.requests.includes(`${repo}/actions/workflows/42`));
  }
  const legacy = await paidPacket({
    ...producer,
    workflowPath: ".github/workflows/access-preflight.yml",
  });
  t.after(() => legacy.close());
  const oldPath = fixture(t, legacy);
  await assert.rejects(oldPath.verify(), /Paid access workflow path differs/);
  oldPath.archives(1);
});

test("matching gate and payload timestamps must still be from the original writer window", async (t) => {
  const paid = await paidPacket(producer, at(-80));
  t.after(() => paid.close());
  const f = fixture(t, paid);
  await assert.rejects(f.verify(), /result checked outside writer window/);
  f.archives(1);
});

test("a result inside the writer window must still precede archive creation at its reported precision", async (t) => {
  const lastMillisecond = at(-30).replace(".000Z", ".999Z");
  for (const [creation, observation, accepted] of [
    [restTime(-45), at(-40), false],
    [at(-30), lastMillisecond, false],
    [at(-30), at(-30), true],
    [restTime(-30), lastMillisecond, true],
    [restTime(-30), at(-29), false],
  ] as const) {
    const paid = await paidPacket(producer, observation);
    t.after(() => paid.close());
    const f = fixture(t, paid);
    f.patch(paidDetail, { created_at: creation });
    f.patch(listPath(1), { artifacts: [{ ...f.metadata, created_at: creation }] });
    if (accepted) assert.equal((await f.verify()).checkedAt, observation);
    else await assert.rejects(f.verify(), /Paid result checked after archive creation/);
    f.archives(1);
  }
});

test("re-observation refuses main, latest attempt or original run-window drift during the ZIP read", async (t) => {
  for (const [route, change, error] of [
    [mainPath, { object: { sha: "b".repeat(40) } }, /Main advanced/],
    [runPath, { run_attempt: 3 }, /Superseded paid attempt/],
    [attemptPath, { conclusion: "failure" }, /run not successful/],
    [runPath, { updated_at: restTime(-9) }, /window changed/],
  ] as const) {
    const f = fixture(t);
    f.onPaidZip(() => f.patch(route, change));
    await assert.rejects(f.verify(), error);
    assert.ok(f.requests.lastIndexOf(route) > f.requests.indexOf(paidZip));
    f.archives(1);
  }
});

test("final time fences the original expiry and the age of the original result", async (t) => {
  const expired = fixture(t);
  expired.patch(paidDetail, { expires_at: restTime(5) });
  expired.patch(listPath(1), { artifacts: [{ ...expired.metadata, expires_at: restTime(5) }] });
  expired.onPaidZip(() => expired.setClock(5));
  await assert.rejects(expired.verify(), /Expired paid artifact/);
  expired.archives(1);

  const candidateExpiry = fixture(t);
  candidateExpiry.patch(`${repo}/actions/artifacts/70`, { expires_at: restTime(5) });
  candidateExpiry.onPaidZip(() => candidateExpiry.setClock(5));
  await assert.rejects(candidateExpiry.verify(), /Expired candidate artifact/);
  candidateExpiry.archives(1);

  const stale = fixture(t);
  stale.onPaidZip(() => stale.setClock(86_361));
  await assert.rejects(stale.verify(), /Stale\/future proof/);
  stale.archives(1);
});
