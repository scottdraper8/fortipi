import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { once } from "node:events";
import { appendFile, chmod, mkdir, readFile, rename, rm, writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import test from "node:test";
import { pathToFileURL } from "node:url";
import { create as createTar } from "tar";
import {
  attachWranglerCommandFailure,
  attachWranglerFailure,
  attachWranglerStartupCandidate,
  errorDiagnostic,
  CliError as SourceCliError,
} from "../../../packages/fortipi-cli/src/errors.ts";
import { controlledCompatibility } from "../../../tools/compatibility-watch/fixtures/release.ts";
import { compatibilityDetail } from "../../../tools/compatibility-watch/release.ts";
import { repository } from "../../build-workspaces.ts";
import { cloudflareAccessChecks, npmAccessChecks } from "../../check-access.ts";
import {
  collectDeploymentCliErrorCode,
  deploymentEndpointObservation,
  deploymentFailureLine,
  deploymentProviderObservations,
  inspectDeployment,
} from "../../deployment-observation.ts";
import {
  operatorConfirmedFreePlan,
  operatorFreeDecision,
  operatorFreeStatement,
} from "../../operator-free-plan.ts";
import {
  assertEvidenceReceipt,
  type CandidateReadContext,
  childEnvironment,
  currentNativeJobReference,
  evidenceProducer,
  execute,
  loadCandidate,
  openPlatformRecoveryCandidate,
  producer as packingProducer,
  verifyRetainedCandidate,
} from "../../prepare-release.ts";
import {
  type ArtifactReference,
  assertActualFreeDeployment,
  assertCandidateImageMetadata,
  assertDeployment,
  assertGate,
  assertSyntheticLocalGate,
  canonicalJson,
  type DeploymentIdentity,
  freshness,
  type GateKind,
  type GateReceipt,
  githubRequest,
  integratedClaims,
  inventory,
  liveClaims,
  object,
  type ProofInput,
  parseJsonObject,
  REPOSITORY,
  REPOSITORY_ID,
  readJson,
  regularBytes,
  SYNTHETIC_SCOPE,
  saveJson,
  sha256,
  string,
  trustedMain,
  verifyCurrentReadiness,
  verifyDeploymentGates,
  verifyHistoricalCandidateProducer,
  verifyPayload,
  verifyProducer,
  verifyReleaseGates,
} from "../../verify-release-gates.ts";
import {
  actualCapsule,
  candidate,
  deviceProducerJobs,
  directoryArchive,
  fact,
  fixtureEnvironment,
  httpFixture,
  jsonArchive,
  metadataArchive,
  source,
  temporary,
  workflow,
} from "./fixtures.ts";

test("release dispatch confirmation resolves without a module cycle", {
  timeout: 10_000,
}, async () => {
  const source = execFileSync("git", ["rev-parse", "HEAD"], {
    cwd: repository,
    encoding: "utf8",
  }).trim();
  const child = spawn(process.execPath, ["scripts/verify-release-gates.ts", "dispatch"], {
    cwd: repository,
    env: {
      PATH: process.env.PATH,
      GITHUB_REPOSITORY: REPOSITORY,
      GITHUB_REF: "refs/heads/main",
      GITHUB_EVENT_NAME: "workflow_dispatch",
      GITHUB_SHA: source,
      SOURCE_SHA: source,
      EXPECTED_TAG: "v0.1.0",
      RELEASE_VERSION: "0.1.0",
      RELEASE_SCOPE: "fortipi",
      OPERATION: "candidate",
      CONFIRM: `candidate v0.1.0 ${source} fortipi`,
    },
    stdio: ["ignore", "ignore", "pipe"],
  });
  let stderr = "";
  child.stderr.on("data", (data: Buffer) => {
    stderr += data.toString();
  });
  try {
    const [code, signal] = await once(child, "exit", { signal: AbortSignal.timeout(8_000) });
    assert.equal(signal, null, stderr);
    assert.equal(code, 0, stderr);
  } finally {
    if (child.exitCode === null && child.signalCode === null) child.kill("SIGTERM");
  }
});

test("candidate image identity matches authenticated metadata", () => {
  const c = candidate();
  const metadata = Buffer.from(
    `${canonicalJson({
      sourceCommit: c.image.sourceCommit,
      imageId: c.image.imageId,
      builtManifestDigest: c.image.builtManifestDigest,
      sourceKitSha256: c.image.sourceKitSha256,
    })}\n`,
  );
  c.image.metadataSha256 = sha256(metadata);
  assert.doesNotThrow(() => assertCandidateImageMetadata(c, metadata));
  const mutations: ((value: typeof c) => void)[] = [
    (value) => {
      value.image.sourceCommit = "b".repeat(40);
    },
    (value) => {
      value.image.metadataSha256 = "0".repeat(64);
    },
    (value) => {
      value.image.imageId = `sha256:${"0".repeat(64)}`;
    },
    (value) => {
      value.image.builtManifestDigest = `sha256:${"0".repeat(64)}`;
    },
    (value) => {
      value.image.sourceKitSha256 = "0".repeat(64);
    },
  ];
  for (const mutate of mutations) {
    const changed = structuredClone(c);
    mutate(changed);
    assert.throws(() => assertCandidateImageMetadata(changed, metadata), /candidate image/i);
  }
  const synthetic = structuredClone(c);
  synthetic.scope = SYNTHETIC_SCOPE;
  synthetic.publishable = false;
  synthetic.sourceCommit = "b".repeat(40);
  assert.doesNotThrow(() => assertCandidateImageMetadata(synthetic, metadata));
});

test("evidence origin binds the actual workflow/job and synthetic observations cannot authorize a privileged gate", async () => {
  const keys = [
    "OPERATION",
    "GITHUB_ACTIONS",
    "GITHUB_REPOSITORY",
    "GITHUB_REPOSITORY_ID",
    "GITHUB_SHA",
    "GITHUB_REF",
    "GITHUB_WORKFLOW_REF",
    "GITHUB_JOB",
    "GITHUB_EVENT_NAME",
    "GITHUB_RUN_ID",
    "GITHUB_RUN_ATTEMPT",
  ];
  const saved = Object.fromEntries(keys.map((key) => [key, process.env[key]]));
  const c = candidate();
  const hash = sha256("retained candidate fixture");
  const record = fact("claims/result.json");
  const receipt = (
    producer: GateReceipt["producer"],
    kind: GateKind = "integrated",
  ): GateReceipt => ({
    schemaVersion: 1,
    kind,
    candidateSha256: hash,
    sourceCommit: c.sourceCommit,
    scope: c.scope,
    producer,
    checkedAt: new Date().toISOString(),
    claims: [{ id: "boundary", outcome: "pass", result: record }],
    platforms: [],
    deployments: [],
    files: [record],
  });
  const server = await httpFixture((request, response) => {
    assert.equal(request.headers.authorization, undefined);
    const name = request.url?.split("/").at(-1);
    assert.ok(["ci.yml", "release.yml", "deploy.yml"].includes(name ?? ""));
    response.setHeader("content-type", "application/json");
    response.end(JSON.stringify({ id: 44, path: `.github/workflows/${name}`, state: "active" }));
  });
  try {
    for (const [workflowName, job, mode] of [
      ["ci", "policy-and-integration", "local"],
      ["release", "native", "native"],
      ["release", "publish", "local"],
      ["deploy", "operate", "live"],
    ] as const) {
      Object.assign(process.env, {
        GITHUB_ACTIONS: "true",
        GITHUB_REPOSITORY: REPOSITORY,
        GITHUB_REPOSITORY_ID: String(REPOSITORY_ID),
        GITHUB_SHA: c.sourceCommit,
        GITHUB_REF: "refs/heads/main",
        GITHUB_JOB: job,
        GITHUB_WORKFLOW_REF: `${REPOSITORY}/.github/workflows/${workflowName}.yml@refs/heads/main`,
        GITHUB_EVENT_NAME: "workflow_dispatch",
        GITHUB_RUN_ID: "20",
        GITHUB_RUN_ATTEMPT: "3",
      });
      const producer = await evidenceProducer(
        repository,
        c,
        mode,
        githubRequest(undefined, server.transport),
      );
      assert.equal(producer.workflowPath, `.github/workflows/${workflowName}.yml`);
      assert.equal(
        producer.workflowSha256,
        sha256(await readFile(resolve(repository, producer.workflowPath))),
      );
      assert.equal(producer.workflowId, 44);
      assert.equal(producer.runId, 20);
      const gate = receipt(producer, mode === "local" ? "integrated" : mode);
      assertEvidenceReceipt(gate, { candidate: c, hash }, producer, mode);
      assert.throws(
        () =>
          assertEvidenceReceipt(
            { ...gate, producer: c.producer },
            { candidate: c, hash },
            producer,
            mode,
          ),
        /producer differs/,
      );
      assert.throws(() =>
        assertEvidenceReceipt(
          { ...gate, candidateSha256: sha256("other candidate") },
          { candidate: c, hash },
          producer,
          mode,
        ),
      );
      process.env.GITHUB_SHA = "b".repeat(40);
      await assert.rejects(
        evidenceProducer(repository, c, mode, githubRequest(undefined, server.transport)),
      );
      process.env.GITHUB_SHA = c.sourceCommit;
      process.env.GITHUB_JOB = "candidate";
      await assert.rejects(
        evidenceProducer(repository, c, mode, githubRequest(undefined, server.transport)),
      );
    }
    c.publishable = false;
    c.scope = SYNTHETIC_SCOPE;
    c.packages = c.packages.map((p) => ({
      ...p,
      name: p.name.replace("@release-fixture/", `@${SYNTHETIC_SCOPE}/`),
    }));
    for (const event of ["push", "pull_request"] as const) {
      const ref = event === "push" ? "refs/heads/main" : "refs/pull/7/merge";
      Object.assign(process.env, {
        GITHUB_EVENT_NAME: event,
        GITHUB_JOB: "policy-and-integration",
        GITHUB_REF: ref,
        GITHUB_WORKFLOW_REF: `${REPOSITORY}/.github/workflows/ci.yml@${ref}`,
      });
      assert.equal(
        (await evidenceProducer(repository, c, "local", githubRequest(undefined, server.transport)))
          .workflowId,
        44,
      );
    }
    Object.assign(process.env, {
      GITHUB_EVENT_NAME: "workflow_dispatch",
      GITHUB_REF: "refs/heads/main",
      GITHUB_JOB: "native",
      GITHUB_WORKFLOW_REF: `${REPOSITORY}/.github/workflows/release.yml@refs/heads/main`,
      OPERATION: "candidate",
    });
    assert.equal(
      (await evidenceProducer(repository, c, "native", githubRequest(undefined, server.transport)))
        .workflowId,
      44,
    );
    process.env.GITHUB_JOB = "candidate";
    assert.equal(
      (
        await packingProducer(
          repository,
          false,
          "release.yml",
          githubRequest(undefined, server.transport),
        )
      ).workflowId,
      44,
    );
    assert.equal(c.publishable, false);
    delete process.env.GITHUB_ACTIONS;
    const local = await evidenceProducer(repository, c, "local");
    const gate = receipt(local);
    assertSyntheticLocalGate(gate, c, "local");
    assertEvidenceReceipt(gate, { candidate: c, hash }, local, "local");
    assert.throws(() => assertGate(gate));
    assert.throws(() => assertSyntheticLocalGate(gate, c, "native"));
    assert.throws(() =>
      assertSyntheticLocalGate({ ...gate, producer: { ...local, runId: 1 } }, c, "local"),
    );
    assert.throws(() =>
      assertSyntheticLocalGate(
        { ...gate, claims: [{ ...gate.claims[0], outcome: "fail" }] },
        c,
        "local",
      ),
    );
    assert.throws(
      () => assertSyntheticLocalGate({ ...gate, files: [] }, c, "local"),
      /Missing artifact inventory/,
    );
    assert.throws(
      () =>
        assertSyntheticLocalGate(
          { ...gate, files: [{ ...record, sha256: sha256("changed") }] },
          c,
          "local",
        ),
      /Uninventoried/,
    );
    assert.throws(() => assertSyntheticLocalGate(gate, { ...c, publishable: true }, "local"));
    await assert.rejects(
      verifyProducer(
        c,
        "integrated",
        local,
        {
          runId: 0,
          runAttempt: 0,
          artifactId: 1,
          artifactName: "local",
          artifactDigest: `sha256:${hash}`,
          candidateSha256: hash,
        },
        githubRequest(undefined, server.transport),
      ),
    );
  } finally {
    for (const [key, value] of Object.entries(saved))
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    await server.close();
  }
});

test("actual evidence child environment carries producer metadata and only the live coordinator receives admin", async () => {
  const producer = candidate().producer;
  const code = `
    const {evidenceEnvironment,execute}=await import(${JSON.stringify(pathToFileURL(resolve(repository, "scripts/prepare-release.ts")).href)});
    for(const mode of ['local','live']) {
      const result=await execute(process.execPath,['--input-type=module','-e',
        "console.log(JSON.stringify({producer:JSON.parse(process.env.FORTIPI_EVIDENCE_PRODUCER),admin:!!process.env.FORTIPI_ADMIN_TOKEN,github:!!process.env.GITHUB_TOKEN,cf:!!process.env.CLOUDFLARE_API_TOKEN,npm:!!process.env.NPM_TOKEN,model:!!process.env.OPENAI_API_KEY}))"],
        ${JSON.stringify(repository)},evidenceEnvironment(${JSON.stringify(producer)},mode));
      if(result.code!==0)throw Error('child failed');process.stdout.write(result.stdout);
    }`;
  const result = await execute(process.execPath, ["--input-type=module", "-e", code], repository, {
    PATH: process.env.PATH,
    GITHUB_TOKEN: "synthetic-gh",
    CLOUDFLARE_API_TOKEN: "synthetic-cf",
    NPM_TOKEN: "synthetic-npm",
    OPENAI_API_KEY: "synthetic-model",
    FORTIPI_ADMIN_TOKEN: "synthetic-admin",
  });
  assert.equal(result.code, 0);
  const rows = result.stdout
    .trim()
    .split("\n")
    .map((line) => JSON.parse(line));
  assert.deepEqual(
    rows,
    [false, true].map((admin) => ({
      producer,
      admin,
      github: false,
      cf: false,
      npm: false,
      model: false,
    })),
  );
});

test("native installed-product evidence receives authenticated custody without a GitHub token", async () => {
  const c = candidate();
  const reference: ArtifactReference = {
    runId: c.producer.runId,
    runAttempt: c.producer.runAttempt,
    artifactId: 1,
    artifactName: "candidate-fixture",
    artifactDigest: `sha256:${sha256("fixture")}`,
    candidateSha256: sha256("candidate"),
  };
  const nativeJob = {
    schemaVersion: 1,
    runId: reference.runId,
    runAttempt: reference.runAttempt,
    sourceCommit: c.sourceCommit,
    candidateSha256: reference.candidateSha256,
    jobId: 7,
    runnerId: 8,
    runnerName: "synthetic-native-runner",
    label: "macos-26",
    startedAt: "2026-12-15T12:00:00.000Z",
  };
  const code = `
    const {evidenceEnvironment,childEnvironment,execute}=await import(${JSON.stringify(pathToFileURL(resolve(repository, "scripts/prepare-release.ts")).href)});
    const trusted=evidenceEnvironment(${JSON.stringify(c.producer)},'native',{
      kind:'current',reference:${JSON.stringify(reference)},request:()=>{throw Error('No API call in environment test')}
    },${JSON.stringify(nativeJob)});
    const result=await execute(process.execPath,['--input-type=module','-e',
      "const {childEnvironment,execute,resolveCandidateReadContext}=await import("+${JSON.stringify(JSON.stringify(pathToFileURL(resolve(repository, "scripts/prepare-release.ts")).href))}+"); const context=await resolveCandidateReadContext('unused'); const result=await execute(process.execPath,['-e', 'console.log(JSON.stringify({github:!!process.env.GITHUB_TOKEN,reference:!!process.env.FORTIPI_CANDIDATE_REFERENCE,runnerName:!!process.env.RUNNER_NAME,admin:!!process.env.FORTIPI_ADMIN_TOKEN,cf:!!process.env.CLOUDFLARE_API_TOKEN,npm:!!process.env.NPM_TOKEN,model:!!process.env.OPENAI_API_KEY}))'],process.cwd(),childEnvironment());if(result.code!==0)throw Error('client failed');console.log(JSON.stringify({trustedGithub:!!process.env.GITHUB_TOKEN,contextKind:context.kind,preauthenticated:!!process.env.FORTIPI_CANDIDATE_PREAUTHENTICATED,nativeJob:JSON.parse(process.env.FORTIPI_NATIVE_JOB_REFERENCE),runnerName:process.env.RUNNER_NAME,runnerLabel:process.env.FORTIPI_NATIVE_RUNNER_LABEL,imageOs:process.env.FORTIPI_RUNNER_IMAGE_OS,imageVersion:process.env.FORTIPI_RUNNER_IMAGE_VERSION,operation:process.env.OPERATION,reference:JSON.parse(process.env.FORTIPI_CANDIDATE_REFERENCE),client:JSON.parse(result.stdout)}));"
    ],${JSON.stringify(repository)},trusted);
    if(result.code!==0)throw Error('trusted setup failed');process.stdout.write(result.stdout);`;
  const result = await execute(process.execPath, ["--input-type=module", "-e", code], repository, {
    PATH: process.env.PATH,
    GITHUB_ACTIONS: "true",
    GITHUB_JOB: "native",
    GITHUB_TOKEN: "synthetic-github-role",
    RUNNER_NAME: "synthetic-native-runner",
    CLOUDFLARE_API_TOKEN: "synthetic-cloudflare-role",
    NPM_TOKEN: "synthetic-npm-role",
    OPENAI_API_KEY: "synthetic-model-role",
    FORTIPI_ADMIN_TOKEN: "synthetic-admin-role",
    OPERATION: "candidate",
    FORTIPI_NATIVE_RUNNER_LABEL: "macos-26",
    ImageOS: "macos26",
    ImageVersion: "20261215.1",
  });
  assert.equal(result.code, 0, result.stdout);
  assert.deepEqual(JSON.parse(result.stdout), {
    trustedGithub: false,
    contextKind: "preauthenticated",
    preauthenticated: true,
    nativeJob,
    runnerName: "synthetic-native-runner",
    runnerLabel: "macos-26",
    imageOs: "macos26",
    imageVersion: "20261215.1",
    operation: "candidate",
    reference,
    client: {
      github: false,
      reference: false,
      runnerName: false,
      admin: false,
      cf: false,
      npm: false,
      model: false,
    },
  });
});

test("preauthenticated native candidate custody rejects changed metadata bytes before payload access", async () => {
  const directory = await temporary("fortipi-preauthenticated-candidate-");
  try {
    const c = candidate();
    const path = resolve(directory, "candidate.json");
    await writeFile(path, `${canonicalJson(c)}\n`);
    const reference: ArtifactReference = {
      runId: 20,
      runAttempt: 3,
      artifactId: 40,
      artifactName: `candidate-${source}-release-fixture-20-3`,
      artifactDigest: `sha256:${"d".repeat(64)}`,
      candidateSha256: "c".repeat(64),
    };
    await assert.rejects(
      loadCandidate(path, { kind: "preauthenticated", reference }),
      /Preauthenticated candidate hash differs/,
    );
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test("native job custody rejects mismatched, stale, completed and ambiguous jobs", async (context) => {
  const runnerLabel =
    process.platform === "linux"
      ? "ubuntu-26.04"
      : process.platform === "darwin"
        ? "macos-26"
        : "windows-2025";
  fixtureEnvironment(context, {
    RUNNER_NAME: "synthetic-native-runner",
    FORTIPI_NATIVE_RUNNER_LABEL: runnerLabel,
  });
  const c = candidate();
  const candidateSha256 = "c".repeat(64);
  const reference: ArtifactReference = {
    runId: 20,
    runAttempt: 3,
    artifactId: 40,
    artifactName: `candidate-${source}-release-fixture-20-3`,
    artifactDigest: `sha256:${"d".repeat(64)}`,
    candidateSha256,
  };
  const base = {
    id: 70,
    run_id: reference.runId,
    head_sha: c.sourceCommit,
    status: "in_progress",
    conclusion: null,
    name: `native (${runnerLabel})`,
    runner_id: 80,
    runner_name: "synthetic-native-runner",
    labels: [runnerLabel],
    started_at: new Date(Date.now() - 60_000).toISOString(),
  };
  const current = (
    jobs: Record<string, unknown>[],
    total_count = jobs.length,
  ): CandidateReadContext => ({
    kind: "current",
    reference,
    request: Object.assign(async () => ({ jobs, total_count }), {
      verifyArtifact: async () => undefined,
    }),
  });
  assert.deepEqual(await currentNativeJobReference(c, candidateSha256, current([base])), {
    schemaVersion: 1,
    runId: 20,
    runAttempt: 3,
    sourceCommit: c.sourceCommit,
    candidateSha256,
    jobId: 70,
    runnerId: 80,
    runnerName: "synthetic-native-runner",
    label: runnerLabel,
    startedAt: base.started_at,
  });
  const changed = (updates: Record<string, unknown>) => ({ ...base, ...updates });
  for (const jobs of [
    [changed({ run_id: 21 })],
    [changed({ head_sha: "f".repeat(40) })],
    [changed({ status: "queued" })],
    [changed({ conclusion: "success" })],
    [changed({ runner_name: "other-runner" })],
    [changed({ labels: ["unsupported-runner"] })],
    [changed({ labels: [runnerLabel, "self-hosted"] })],
    [changed({ started_at: new Date(Date.now() - 46 * 60_000).toISOString() })],
    [base, changed({ id: 71 })],
  ]) {
    await assert.rejects(currentNativeJobReference(c, candidateSha256, current(jobs)));
  }
  await assert.rejects(
    currentNativeJobReference(c, candidateSha256, current([base], 101)),
    /Native job pagination is incomplete/,
  );
});

test("workflow operations refuse a missing artifact reference before opening candidate payloads", async () => {
  // GitHub toJSON formats descriptor objects; this checks JSON text, not producer authority.
  const reference = {
    kind: "native",
    artifact: {
      runId: 20,
      runAttempt: 3,
      artifactId: 40,
      artifactName: "native-" + source + "-release-fixture-20-3",
      artifactDigest: "sha256:" + "d".repeat(64),
      candidateSha256: "c".repeat(64),
    },
  };
  const formatted = JSON.stringify(reference, null, 2);
  for (const text of [
    JSON.stringify(reference),
    formatted,
    formatted.replaceAll("\n", "\r\n"),
    JSON.stringify(reference, null, "\t"),
  ]) {
    assert.deepEqual(parseJsonObject(text), reference);
  }
  assert.deepEqual(parseJsonObject(" ".repeat(1022) + "{}"), {});
  for (const value of [
    undefined,
    null,
    {},
    [],
    42,
    "",
    " \r\n\t",
    "null",
    "[]",
    "true",
    '"text"',
    "{",
    "{} trailing",
    "{}\n{}",
    "prefix\n{}",
    '{"kind":"unescaped\nnewline"}',
    " ".repeat(1023) + "{}",
  ]) {
    assert.throws(() => parseJsonObject(value));
  }
  assert.throws(() => string("scalar\nline"), /Invalid string/);
  const code = `
    const {loadWorkflowCandidate}=await import(${JSON.stringify(pathToFileURL(resolve(repository, "scripts/prepare-release.ts")).href)});
    try { await loadWorkflowCandidate('deliberately-absent-candidate.json'); process.exitCode=2; }
    catch(error) { if(!String(error.message).includes('artifact reference required'))throw error; console.log('reference-required-before-file-read'); }`;
  const result = await execute(process.execPath, ["--input-type=module", "-e", code], repository, {
    PATH: process.env.PATH,
    GITHUB_ACTIONS: "true",
    GITHUB_JOB: "operate",
  });
  assert.equal(result.code, 0, result.stdout);
  assert.equal(result.stdout.trim(), "reference-required-before-file-read");
  const directory = await temporary("fortipi-target-descriptor-");
  try {
    const operator = await readJson(
      resolve(repository, "packages/fortipi-cli/templates/operator-config.example.json"),
    );
    const target = {
      schemaVersion: 1,
      accountBindingSha256: "a".repeat(64),
      slot: "production",
      backend: "free",
      operator,
    };
    for (const kind of ["target", "targets"] as const)
      for (const accepted of [true, false]) {
        const submitted = accepted ? target : { ...target, slot: "unrecognized" };
        const value = kind === "target" ? submitted : [{ target: submitted }];
        const path = resolve(directory, `${kind}-${accepted}.json`);
        const descriptor = await execute(
          process.execPath,
          ["scripts/prepare-release.ts", "descriptor", "--out", path, "--kind", kind],
          repository,
          childEnvironment({
            [kind === "target" ? "TARGET_REFERENCE" : "TARGETS_REFERENCE"]: JSON.stringify(
              value,
              null,
              2,
            ),
          }),
        );
        assert.equal(descriptor.timedOut, false);
        assert.equal(descriptor.code, accepted ? 0 : 1, `${kind} descriptor validation`);
        if (accepted) assert.deepEqual(await readJson(path), value);
        else await assert.rejects(readFile(path, "utf8"), { code: "ENOENT" });
      }
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test("descriptor CLI accepts bounded formatted image JSON without weakening data validation", async () => {
  const directory = await temporary("fortipi-image-descriptor-");
  try {
    const image = {
      sourceCommit: source,
      runId: 21,
      runAttempt: 1,
      artifactId: 40,
      artifactDigest: `sha256:${"b".repeat(64)}`,
      metadataSha256: "c".repeat(64),
    };
    const compact = JSON.stringify(image);
    const formatted = `\r\n${JSON.stringify(image, null, "\t").replaceAll("\n", "\r\n")}\r\n`;
    const atLimit = " ".repeat(60_000 - compact.length) + compact;
    const rows = [
      { name: "compact", text: compact, valid: true },
      { name: "formatted", text: formatted, valid: true },
      { name: "bounded", text: atLimit, valid: true },
      { name: "oversized", text: `${atLimit} `, valid: false },
      { name: "appended", text: `${formatted}{}`, valid: false },
      { name: "control", text: '{"note":"raw\nline"}', valid: false },
      { name: "array", text: `[${formatted}]`, valid: false },
      {
        name: "forbidden-key",
        text: JSON.stringify({ ...image, nested: { token: "fixture-placeholder" } }, null, 2),
        valid: false,
      },
    ];
    for (const { name, text, valid } of rows) {
      const path = resolve(directory, `${name}.json`);
      const result = await execute(
        process.execPath,
        ["scripts/prepare-release.ts", "descriptor", "--kind", "image", "--out", path],
        repository,
        childEnvironment({ IMAGE_REFERENCE: text }),
      );
      assert.equal(result.timedOut, false, name);
      assert.equal(result.code, valid ? 0 : 1, name);
      if (valid) assert.equal(await readFile(path, "utf8"), `${canonicalJson(image)}\n`, name);
      else await assert.rejects(readFile(path, "utf8"), { code: "ENOENT" }, name);
    }
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test("real HTTP GitHub verification binds current attempt, paginated jobs, workflow bytes and independent archive digest", async (t) => {
  const c = candidate();
  const now = Date.now();
  let mutate = "";
  let duringDownload: (() => Promise<void>) | undefined;
  const calls: string[] = [];
  let leaked = false;
  const packet = await metadataArchive(c);
  let archiveBytes = packet.bytes;
  const substituted = await metadataArchive({ ...c, producer: { ...c.producer, runId: 11 } });
  const ref: ArtifactReference = {
    runId: 10,
    runAttempt: 2,
    artifactId: 70,
    artifactName: `candidate-${source}-${c.scope}-10-2`,
    artifactDigest: `sha256:${sha256(packet.bytes)}`,
    candidateSha256: packet.metadataSha256,
  };
  const server = await httpFixture(async (request, response) => {
    const path = request.url ?? "";
    calls.push(path);
    let value: unknown;
    const run = {
      id: 10,
      run_attempt: mutate === "superseded" ? 3 : 2,
      workflow_id: 1,
      head_sha: source,
      head_branch: "main",
      event: "workflow_dispatch",
      repository: { id: REPOSITORY_ID },
      head_repository: { id: mutate === "fork" ? 7 : REPOSITORY_ID },
      status: "completed",
      conclusion: "success",
      path: ".github/workflows/release.yml@refs/heads/main",
      run_started_at: new Date(now - 60000).toISOString(),
      updated_at: new Date(now - 1000).toISOString(),
    };
    if (path.endsWith("/zip")) {
      response.writeHead(302, { location: "https://fixture.blob.core.windows.net/retained.zip" });
      response.end();
      return;
    }
    if (path === "/retained.zip") {
      leaked = Boolean(request.headers.authorization);
      await duringDownload?.();
      response.end(
        mutate === "bytes"
          ? Buffer.from("changed")
          : mutate === "substitute"
            ? substituted.bytes
            : archiveBytes,
      );
      return;
    }
    if (path === `/repos/${REPOSITORY}`) value = { id: REPOSITORY_ID, full_name: REPOSITORY };
    else if (path.endsWith("/git/ref/heads/main"))
      value = { object: { sha: mutate === "main" ? "b".repeat(40) : source } };
    else if (path.includes("matching-refs"))
      value =
        mutate === "tag"
          ? [{ ref: "refs/tags/v0.1.0", object: { sha: "b".repeat(40), type: "commit" } }]
          : [];
    else if (path.endsWith("/actions/workflows/1"))
      value = { id: 1, path: ".github/workflows/release.yml", state: "active" };
    else if (path.includes("/contents/"))
      value = { encoding: "base64", content: `${Buffer.from(workflow).toString("base64")}\n` };
    else if (path.includes("/jobs?"))
      value = {
        total_count: 101,
        jobs:
          new URL(`http://fixture${path}`).searchParams.get("page") === "1"
            ? Array.from({ length: 100 }, (_, i) => ({
                name: `unrelated-${i}`,
                status: "completed",
                conclusion: "success",
                started_at: new Date(now - 50000).toISOString(),
                completed_at: new Date(now - 2000).toISOString(),
              }))
            : [
                {
                  name: "candidate",
                  status: "completed",
                  conclusion: mutate === "skipped" ? "skipped" : "success",
                  started_at: new Date(now - 50000).toISOString(),
                  completed_at: new Date(now - 2000).toISOString(),
                },
              ],
      };
    else if (path.endsWith("/actions/artifacts/70"))
      value = {
        name: ref.artifactName,
        expired: false,
        digest:
          mutate === "substitute" ? `sha256:${sha256(substituted.bytes)}` : ref.artifactDigest,
        workflow_run: {
          id: 10,
          repository_id: REPOSITORY_ID,
          head_repository_id: REPOSITORY_ID,
          head_sha: source,
          head_branch: "main",
        },
        created_at: new Date(now - 10000).toISOString(),
        expires_at: new Date(now + 48 * 3600000).toISOString(),
      };
    else if (path.includes("/actions/runs/10")) value = run;
    else {
      response.statusCode = 404;
      response.end();
      return;
    }
    response.setHeader("content-type", "application/json");
    response.end(JSON.stringify(value));
  });
  const retained = await temporary("fortipi-retained-order-");
  const retainedPath = resolve(retained, "candidate.json");
  await saveJson(retainedPath, c);
  try {
    const api = githubRequest("synthetic-github-role", server.transport);
    await trustedMain(c, api);
    await verifyProducer(c, "candidate", c.producer, ref, api, now);
    await verifyRetainedCandidate(c, packet.metadataSha256, ref, api);
    // Deliberately absent payload: producer rejection must precede any payload walk/read.
    mutate = "superseded";
    await assert.rejects(
      loadCandidate(retainedPath, {
        reference: ref,
        request: githubRequest(undefined, server.transport),
      }),
      /Superseded attempt/,
    );
    mutate = "";
    calls.length = 0;
    await assert.rejects(
      loadCandidate(retainedPath, {
        reference: ref,
        request: githubRequest(undefined, server.transport),
      }),
      /Artifact payload differs|ENOENT/,
    );
    assert.ok(calls.includes("/retained.zip"), "Producer archive must be authenticated first");
    const beforeDenied = calls.length;
    await assert.rejects(
      loadCandidate(retainedPath, {
        kind: "current",
        reference: ref,
        request: githubRequest(undefined, server.transport),
      }),
      (error: unknown) => error instanceof Error && !/ENOENT/.test(error.message),
    );
    assert.equal(
      calls.length,
      beforeDenied,
      "Denied current context must not fall back to source or payload",
    );
    await assert.rejects(
      verifyRetainedCandidate(c, sha256("different retained candidate"), ref, api),
      /Retained candidate hash mismatch/,
    );
    assert.ok(calls.some((p) => p.endsWith("page=2")));
    assert.equal(leaked, false, "GitHub role must not reach signed storage origin");
    for (const [fault, reason] of [
      ["superseded", /Superseded/],
      ["fork", /strictly equal/],
      ["skipped", /Skipped\/failed/],
      ["bytes", /archive digest mismatch/],
    ] as const) {
      mutate = fault;
      await assert.rejects(
        verifyProducer(
          c,
          "candidate",
          c.producer,
          ref,
          githubRequest("synthetic-github-role", server.transport),
          now,
        ),
        reason,
      );
    }
    mutate = "main";
    await assert.rejects(
      trustedMain(c, githubRequest(undefined, server.transport)),
      /Main advanced/,
    );
    mutate = "tag";
    await assert.rejects(
      trustedMain(c, githubRequest(undefined, server.transport)),
      /tag conflicts/,
    );
    mutate = "";
    await verifyProducer(
      c,
      "candidate",
      c.producer,
      ref,
      githubRequest(undefined, server.transport),
      now,
    );
    const historicalNow = now + 25 * 3600000;
    await assert.rejects(
      verifyProducer(
        c,
        "candidate",
        c.producer,
        ref,
        githubRequest(undefined, server.transport),
        historicalNow,
      ),
      /Stale\/future proof/,
    );
    await verifyHistoricalCandidateProducer(
      c,
      ref,
      githubRequest(undefined, server.transport),
      historicalNow,
    );
    mutate = "substitute";
    await assert.rejects(
      verifyProducer(
        c,
        "candidate",
        c.producer,
        { ...ref, artifactDigest: `sha256:${sha256(substituted.bytes)}` },
        githubRequest(undefined, server.transport),
        now,
      ),
      /Candidate bytes differ/,
    );
    // A synthetic successful producer over actual small package archives tests
    // the reader protocol; this fixture is not source/license approval.
    mutate = "";
    const actual = structuredClone(c);
    const sources = await temporary("fortipi-reader-pack-source-");
    let realZip: Awaited<ReturnType<typeof directoryArchive>> | undefined;
    try {
      for (const pkg of actual.packages) {
        const sourceRoot = resolve(sources, pkg.sourceName);
        const files: Record<string, Buffer> = {
          "package.json": Buffer.from(JSON.stringify({ name: pkg.name, version: pkg.version })),
        };
        if (pkg.sourceName === "fortipi-cli") {
          files["worker-assets/asset-manifest.json"] = Buffer.from("assets");
          files["node_modules/reader-fixture/index.js"] = Buffer.from("export const value = 1;\n");
        }
        pkg.entries = [];
        for (const [path, bytes] of Object.entries(files)) {
          const destination = resolve(sourceRoot, "package", path);
          await mkdir(resolve(destination, ".."), { recursive: true, mode: 0o700 });
          await writeFile(destination, bytes, { mode: 0o600 });
          pkg.entries.push({ path, size: bytes.length, mode: 0o600, sha256: sha256(bytes) });
        }
        pkg.entries.sort((a, b) => a.path.localeCompare(b.path, "en"));
        const tarball = resolve(retained, pkg.tarball);
        await mkdir(resolve(tarball, ".."), { recursive: true });
        await createTar({ cwd: sourceRoot, file: tarball, gzip: true }, ["package"]);
        const bytes = await regularBytes(tarball);
        pkg.sha256 = sha256(bytes);
        pkg.integrity = `sha512-${(await import("node:crypto")).createHash("sha512").update(bytes).digest("base64")}`;
      }
      await mkdir(resolve(retained, "image"), { recursive: true });
      await writeFile(resolve(retained, "sbom.json"), "{}");
      await writeFile(resolve(retained, "image/sources-and-notices.tar"), "sourcekit");
      await rm(retainedPath);
      actual.files = await inventory(retained);
      ref.candidateSha256 = await saveJson(retainedPath, actual);
      realZip = await directoryArchive(retained);
      archiveBytes = realZip.bytes;
      ref.artifactDigest = `sha256:${sha256(archiveBytes)}`;
      const loaded = await loadCandidate(retainedPath, {
        reference: ref,
        request: githubRequest(undefined, server.transport),
      });
      assert.deepEqual(loaded.candidate, actual);
      await assert.rejects(loadCandidate(retainedPath), /Unsafe artifact path/);
      await t.test(
        "recovery reauthenticates retained authority and checks metadata after the ZIP await",
        async (scope) => {
          fixtureEnvironment(scope, {
            GITHUB_ACTIONS: "true",
            GITHUB_JOB: "policy-and-integration",
            FORTIPI_CANDIDATE_REFERENCE: canonicalJson(ref),
          });
          const transport = globalThis.fetch;
          scope.mock.method(globalThis, "fetch", (input: string | URL, init: RequestInit) => {
            const url = new URL(input);
            return transport(`${server.origin}${url.pathname}${url.search}`, init);
          });
          calls.length = 0;
          const operation = await openPlatformRecoveryCandidate(retainedPath, ref.candidateSha256);
          await operation.recheck();
          assert.equal(calls.filter((path) => path === "/retained.zip").length, 2);
          mutate = "superseded";
          try {
            await assert.rejects(operation.recheck(), /Superseded attempt/);
          } finally {
            mutate = "";
          }
          let replaced = false;
          duringDownload = async () => {
            await saveJson(
              retainedPath,
              {
                ...actual,
                createdAt: new Date(Date.parse(actual.createdAt) + 1).toISOString(),
              },
              false,
            );
            replaced = true;
          };
          try {
            await assert.rejects(
              operation.recheck(),
              /Artifact payload differs from retained inventory/,
            );
            assert.ok(replaced);
          } finally {
            duringDownload = undefined;
            await saveJson(retainedPath, actual, false);
          }
        },
      );
      const cli = actual.packages.find((pkg) => pkg.sourceName === "fortipi-cli");
      const member = cli?.entries.find((entry) => entry.path.startsWith("node_modules/"));
      assert.ok(member);
      const originalHash = member.sha256;
      member.sha256 = sha256("wrong producer member hash");
      ref.candidateSha256 = await saveJson(retainedPath, actual, false);
      await realZip.close();
      realZip = await directoryArchive(retained);
      archiveBytes = realZip.bytes;
      ref.artifactDigest = `sha256:${sha256(archiveBytes)}`;
      await assert.rejects(
        loadCandidate(retainedPath, {
          reference: ref,
          request: githubRequest(undefined, server.transport),
        }),
        /Authorized archive hash differs/,
      );
      member.sha256 = originalHash;
      assert.ok(cli);
      const oversized = resolve(retained, cli.tarball);
      await appendFile(oversized, Buffer.alloc(2 * 1024 * 1024));
      const oversizedBytes = await regularBytes(oversized);
      cli.sha256 = sha256(oversizedBytes);
      cli.integrity = `sha512-${(await import("node:crypto")).createHash("sha512").update(oversizedBytes).digest("base64")}`;
      const retainedFile = actual.files.find((file) => file.path === cli.tarball);
      assert.ok(retainedFile);
      retainedFile.sha256 = cli.sha256;
      retainedFile.size = oversizedBytes.length;
      ref.candidateSha256 = await saveJson(retainedPath, actual, false);
      await realZip.close();
      realZip = await directoryArchive(retained);
      archiveBytes = realZip.bytes;
      ref.artifactDigest = `sha256:${sha256(archiveBytes)}`;
      await assert.rejects(
        loadCandidate(retainedPath, {
          reference: ref,
          request: githubRequest(undefined, server.transport),
        }),
        /Archive compressed input bound/,
      );
    } finally {
      await realZip?.close();
      await rm(sources, { recursive: true, force: true });
    }
  } finally {
    await server.close();
    await packet.close();
    await substituted.close();
    await rm(retained, { recursive: true, force: true });
  }
});

test("current readiness uses completed per-slot job and actual archive while its parent run is still in progress", async () => {
  const c = candidate();
  const now = Date.now();
  const hash = sha256("current candidate");
  const root = await temporary("fortipi-current-readiness-");
  const d: DeploymentIdentity = {
    schemaVersion: 1,
    candidateSha256: hash,
    sourceCommit: source,
    accountBindingSha256: sha256("synthetic-account"),
    slot: "paid-validation",
    workerName: "fortipi-paid",
    origin: "https://fortipi-paid.example.workers.dev",
    workerVersionId: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
    deploymentId: "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
    versions: [{ versionId: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", percentage: 100 }],
    configSha256: sha256("prepared"),
    runtimeConfigSha256: sha256("runtime"),
    assetManifestSha256: c.assetManifestSha256,
    publicConfigurationVersion: 1,
    capabilities: { plan: "paid", loaders: true, containers: false },
    backend: "cloud-js",
    imageDigest: null,
    checkedAt: new Date(now - 2000).toISOString(),
  };
  const ready = {
    schemaVersion: 1,
    candidateSha256: hash,
    sourceCommit: source,
    checkedAt: d.checkedAt,
    deployments: [d],
  };
  const path = resolve(root, "readiness.json");
  await writeFile(path, `${canonicalJson(ready)}\n`);
  let zip = await jsonArchive(ready, "readiness.json");
  let zipDelay = 0;
  const ref: ArtifactReference = {
    runId: 20,
    runAttempt: 2,
    artifactId: 80,
    artifactName: `refresh-cloud-js-${source}-${c.scope}-20-2`,
    artifactDigest: `sha256:${sha256(zip.bytes)}`,
    candidateSha256: hash,
  };
  let fault = "";
  const originalRun = process.env.GITHUB_RUN_ID,
    originalAttempt = process.env.GITHUB_RUN_ATTEMPT;
  process.env.GITHUB_RUN_ID = "20";
  process.env.GITHUB_RUN_ATTEMPT = "2";
  const server = await httpFixture((request, response) => {
    const route = request.url ?? "";
    let value: unknown;
    if (route.endsWith("/zip")) {
      response.writeHead(302, { location: "https://fixture.blob.core.windows.net/ready.zip" });
      response.end();
      return;
    }
    if (route === "/ready.zip") {
      setTimeout(() => response.end(zip.bytes), zipDelay);
      return;
    }
    if (route === `/repos/${REPOSITORY}`) value = { id: REPOSITORY_ID, full_name: REPOSITORY };
    else if (route.endsWith("/git/ref/heads/main")) value = { object: { sha: source } };
    else if (route.includes("matching-refs")) value = [];
    else if (route.includes("/contents/"))
      value = { encoding: "base64", content: Buffer.from(workflow).toString("base64") };
    else if (route.includes("/jobs?"))
      value = {
        total_count: 1,
        jobs: [
          {
            name: "readiness (cloud-js)",
            status: "completed",
            conclusion: fault === "skipped" ? "skipped" : "success",
            started_at: new Date(now - 10000).toISOString(),
            completed_at: new Date(now - 1000).toISOString(),
          },
        ],
      };
    else if (route.endsWith("/actions/artifacts/80"))
      value = {
        name: ref.artifactName,
        expired: false,
        digest: ref.artifactDigest,
        workflow_run: {
          id: 20,
          head_sha: source,
          head_branch: "main",
          repository_id: REPOSITORY_ID,
          head_repository_id: REPOSITORY_ID,
        },
        created_at: new Date(now - 3000).toISOString(),
        expires_at: new Date(now + 60000).toISOString(),
      };
    else if (route.includes("/actions/runs/20"))
      value = {
        id: 20,
        run_attempt: fault === "superseded" ? 3 : 2,
        workflow_id: 1,
        head_sha: source,
        head_branch: "main",
        event: "workflow_dispatch",
        path: ".github/workflows/release.yml",
        repository: { id: REPOSITORY_ID },
        head_repository: { id: REPOSITORY_ID },
        status: "in_progress",
        conclusion: null,
      };
    else {
      response.statusCode = 404;
      response.end();
      return;
    }
    response.setHeader("content-type", "application/json");
    response.end(JSON.stringify(value));
  });
  try {
    assert.deepEqual(
      await verifyCurrentReadiness(
        c,
        hash,
        path,
        ref,
        githubRequest(undefined, server.transport),
        "readiness",
        now,
      ),
      [d],
    );
    fault = "skipped";
    await assert.rejects(
      verifyCurrentReadiness(
        c,
        hash,
        path,
        ref,
        githubRequest(undefined, server.transport),
        "readiness",
        now,
      ),
    );
    fault = "superseded";
    await assert.rejects(
      verifyCurrentReadiness(
        c,
        hash,
        path,
        ref,
        githubRequest(undefined, server.transport),
        "readiness",
        now,
      ),
    );
    fault = "";
    await writeFile(
      path,
      `${canonicalJson({ ...ready, deployments: [{ ...d, accountBindingSha256: sha256("borrowed target") }] })}\n`,
    );
    await assert.rejects(
      verifyCurrentReadiness(
        c,
        hash,
        path,
        ref,
        githubRequest(undefined, server.transport),
        "readiness",
        now,
      ),
      /bytes differ/,
    );
    await writeFile(path, `${canonicalJson(ready)}\n`);
    await assert.rejects(
      verifyCurrentReadiness(
        c,
        hash,
        path,
        ref,
        githubRequest(undefined, server.transport),
        "readiness",
        now + 16 * 60000,
      ),
    );
    const replaceReadiness = async (checkedAt: string) => {
      const old = zip;
      d.checkedAt = checkedAt;
      ready.checkedAt = checkedAt;
      zip = await jsonArchive(ready, "readiness.json");
      await old.close();
      ref.artifactDigest = `sha256:${sha256(zip.bytes)}`;
      await writeFile(path, `${canonicalJson(ready)}\n`);
    };
    // Actual clock and delayed HTTP/ZIP: no mocked Date or refreshed old proof.
    await replaceReadiness(new Date(Date.now() - 899000).toISOString());
    zipDelay = 1800;
    await assert.rejects(
      verifyCurrentReadiness(
        c,
        hash,
        path,
        ref,
        githubRequest(undefined, server.transport),
        "readiness",
      ),
      /Stale\/future proof/,
    );
    assert.ok(Date.now() - Date.parse(ready.checkedAt) > 900000);
    zipDelay = 0;
    await replaceReadiness(new Date().toISOString());
    assert.deepEqual(
      await verifyCurrentReadiness(
        c,
        hash,
        path,
        ref,
        githubRequest(undefined, server.transport),
        "readiness",
      ),
      [d],
    );
  } finally {
    if (originalRun === undefined) delete process.env.GITHUB_RUN_ID;
    else process.env.GITHUB_RUN_ID = originalRun;
    if (originalAttempt === undefined) delete process.env.GITHUB_RUN_ATTEMPT;
    else process.env.GITHUB_RUN_ATTEMPT = originalAttempt;
    await server.close();
    await zip.close();
    await rm(root, { recursive: true, force: true });
  }
});

test("complete API/ZIP proof set requires all three target rows with distinct accounts and independent producers", async () => {
  // These are synthetic producer/claim observations over real HTTP and ZIP transport, not runtime acceptance.
  const root = await temporary("fortipi-full-gate-");
  const { basis, report } = await controlledCompatibility(repository);
  const source = basis.sourceCommit;
  const c = candidate();
  c.sourceCommit = source;
  c.hashes.lock = String(basis.cohort.rootLock);
  c.hashes.toolchainPolicy = basis.validationInputs.sourcePolicySha256;
  const authenticatedImage = object(
    JSON.parse(
      (
        await regularBytes(resolve(repository, "apps/worker/dist/container/image-metadata.json"))
      ).toString(),
    ),
  );
  authenticatedImage.sourceCommit = source;
  const imageMetadata = Buffer.from(`${canonicalJson(authenticatedImage)}\n`);
  c.image = {
    sourceCommit: source,
    metadataSha256: sha256(imageMetadata),
    imageId: string(authenticatedImage.imageId),
    builtManifestDigest: string(authenticatedImage.builtManifestDigest),
    sourceKitSha256: string(authenticatedImage.sourceKitSha256),
  };
  const compatibilityBytes = Buffer.from(`${canonicalJson(report)}\n`);
  c.files.push({
    path: "compatibility.json",
    size: compatibilityBytes.length,
    mode: 0o600,
    sha256: sha256(compatibilityBytes),
  });
  c.files.push({
    path: "image/image-metadata.json",
    size: imageMetadata.length,
    mode: 0o600,
    sha256: sha256(imageMetadata),
  });
  const advisoryReview = await regularBytes(
    resolve(repository, "dist/supply-chain/advisory-review.json"),
  );
  c.files.push({
    path: "supply-chain/advisory-review.json",
    size: advisoryReview.length,
    mode: 0o600,
    sha256: sha256(advisoryReview),
  });
  const candidateZip = await metadataArchive(c, {
    "compatibility.json": compatibilityBytes,
    "image/image-metadata.json": imageMetadata,
    "supply-chain/advisory-review.json": advisoryReview,
  });
  const hash = candidateZip.metadataSha256;
  const now = Date.now();
  const proofs: ProofInput[] = [];
  const packets = new Map<number, { bytes: Buffer; close: () => Promise<void> }>();
  packets.set(70, candidateZip);
  const candidateRef: ArtifactReference = {
    runId: 10,
    runAttempt: 2,
    artifactId: 70,
    artifactName: `candidate-${source}-${c.scope}-10-2`,
    artifactDigest: `sha256:${sha256(candidateZip.bytes)}`,
    candidateSha256: hash,
  };
  const rules: Record<GateKind, { path: string; jobs: string[] }> = {
    candidate: { path: "release.yml", jobs: ["candidate"] },
    integrated: { path: "ci.yml", jobs: ["policy-and-integration"] },
    native: {
      path: "release.yml",
      jobs: [
        "native (ubuntu-24.04)",
        "native (ubuntu-26.04)",
        "native (macos-15)",
        "native (macos-26)",
        "native (windows-2022)",
        "native (windows-2025)",
        "native-receipt",
      ],
    },
    access: { path: "access-preflight.yml", jobs: ["cloudflare", "npm"] },
    "cloudflare-access": { path: "access-preflight.yml", jobs: ["cloudflare"] },
    live: { path: "deploy.yml", jobs: deviceProducerJobs },
    independent: { path: "deploy.yml", jobs: deviceProducerJobs },
    readiness: { path: "deploy.yml", jobs: ["operate"] },
  };
  const runs = new Map<
    number,
    { kind: GateKind; artifact: ArtifactReference; workflowId: number }
  >();
  runs.set(10, { kind: "candidate", artifact: candidateRef, workflowId: 1 });
  const freeDecision = operatorFreeDecision();
  assert.ok(freeDecision, "Intended-account Free decision must be bound before this fixture");
  const deployments: DeploymentIdentity[] = (["free", "cloud-js", "linux"] as const).map(
    (backend, index) => ({
      schemaVersion: 1,
      candidateSha256: hash,
      sourceCommit: source,
      accountBindingSha256:
        backend === "free"
          ? freeDecision.accountBindingSha256
          : sha256(`synthetic account ${index}`),
      ...(backend === "free" ? { planProvenance: freeDecision } : {}),
      slot: index === 0 ? "production" : "paid-validation",
      workerName: `fortipi-${backend}`,
      origin: `https://fortipi-${backend}.example.workers.dev`,
      workerVersionId: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
      deploymentId: "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
      versions: [{ versionId: "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa", percentage: 100 }],
      configSha256: sha256(`prepared ${backend}`),
      runtimeConfigSha256: sha256(`runtime ${backend}`),
      assetManifestSha256: c.assetManifestSha256,
      publicConfigurationVersion: 1,
      capabilities: {
        plan: backend === "free" ? "free" : "paid",
        loaders: backend === "cloud-js",
        containers: backend === "linux",
      },
      backend,
      imageDigest: backend === "linux" ? c.image.builtManifestDigest : null,
      checkedAt: new Date(now - 2000).toISOString(),
    }),
  );
  const add = async (kind: Exclude<GateKind, "candidate">, deployment?: DeploymentIdentity) => {
    const id = 20 + proofs.length;
    const path = resolve(root, String(id));
    await mkdir(path);
    const ids =
      kind === "integrated"
        ? [...integratedClaims]
        : kind === "native"
          ? ["portable-daemon-linux", "portable-daemon-darwin", "portable-daemon-win32"]
          : kind === "access" || kind === "cloudflare-access"
            ? ["cloudflare-read-access", ...(kind === "access" ? ["npm-read-access"] : [])]
            : kind === "readiness"
              ? ["readiness"]
              : liveClaims.filter(
                  (value) => value !== "real-cloud-tools" || deployment?.backend !== "free",
                );
    for (const claim of ids) {
      const cf = claim === "cloudflare-read-access";
      const npm = claim === "npm-read-access";
      const value =
        claim === "compatibility-review"
          ? {
              id: claim,
              outcome: "pass",
              identity: { sourceCommit: source, candidateSha256: hash },
              observation: compatibilityDetail(report, compatibilityBytes, hash),
            }
          : claim === "live-infrastructure-discovery"
            ? {
                id: claim,
                outcome: "pass",
                identity: { candidateSha256: hash },
                observation: {
                  providerDeploymentId: deployment?.deploymentId,
                  logicalApplicationId: "c".repeat(64),
                  authenticatedRuntimeConfigSha256: deployment?.runtimeConfigSha256,
                },
              }
            : claim === "public-clients"
              ? {
                  id: claim,
                  outcome: "pass",
                  identity: { candidateSha256: hash },
                  observation: {
                    clients: [
                      {
                        id: "websocket-security",
                        observation: {
                          offeredExtension: "permessage-deflate",
                          status: 101,
                          negotiatedExtension: false,
                          malformedRsv1PingRejected: true,
                          closeCode: 1002,
                          pongObserved: false,
                          candidateSha256: hash,
                          runtimeConfigSha256: deployment?.runtimeConfigSha256,
                          providerDeploymentId: deployment?.deploymentId,
                          logicalApplicationId: "c".repeat(64),
                        },
                      },
                      {
                        id: "live-installed-node",
                        observation: { correlatedCommittedMessages: true },
                      },
                      {
                        id: "installed-browser",
                        observation: {
                          nativeWebSockets: 1,
                          revocation: { normalBrowserTransport: true },
                        },
                      },
                    ],
                  },
                }
              : cf || npm
                ? {
                    schemaVersion: 1,
                    kind: cf ? "cloudflare" : "npm",
                    checkedAt: new Date(now - 2000).toISOString(),
                    checks: cf ? cloudflareAccessChecks : npmAccessChecks,
                    ...(cf
                      ? { accountBindingSha256: freeDecision.accountBindingSha256 }
                      : { scope: c.scope }),
                  }
                : {};
      if (claim === "compatibility-review") await mkdir(resolve(path, "claims"));
      await writeFile(
        resolve(
          path,
          claim === "compatibility-review"
            ? "claims/compatibility-review.json"
            : cf
              ? "cloudflare.json"
              : npm
                ? "npm.json"
                : `${claim}.json`,
        ),
        `${canonicalJson(value)}\n`,
        { mode: 0o600 },
      );
    }
    const files = await inventory(path);
    const receipt: GateReceipt = {
      schemaVersion: 1,
      kind,
      candidateSha256: hash,
      sourceCommit: source,
      scope: c.scope,
      producer: {
        workflowPath: `.github/workflows/${rules[kind].path}`,
        workflowSha256: sha256(workflow),
        workflowId: id,
        runId: id,
        runAttempt: 1,
      },
      checkedAt: new Date(now - 2000).toISOString(),
      claims: ids.map((id) => {
        const result = files.find(
          (f) =>
            f.path ===
            (id === "compatibility-review"
              ? "claims/compatibility-review.json"
              : id === "cloudflare-read-access"
                ? "cloudflare.json"
                : id === "npm-read-access"
                  ? "npm.json"
                  : `${id}.json`),
        );
        assert.ok(result);
        return { id, outcome: "pass", result };
      }),
      platforms: kind === "native" ? ["linux", "darwin", "win32"] : [],
      deployments: deployment ? [deployment] : [],
      files,
    };
    await saveJson(resolve(path, "gate.json"), receipt);
    const zip = await directoryArchive(path);
    packets.set(id + 100, zip);
    const artifact: ArtifactReference = {
      runId: id,
      runAttempt: 1,
      artifactId: id + 100,
      artifactName: `${kind}-${source}-${c.scope}-${id}-1`,
      artifactDigest: `sha256:${sha256(zip.bytes)}`,
      candidateSha256: hash,
    };
    proofs.push({ receipt, artifact, directory: path });
    runs.set(id, { kind, artifact, workflowId: id });
  };
  for (const kind of ["integrated", "native", "access"] as const) await add(kind);
  for (const kind of ["live", "independent", "readiness"] as const)
    for (const d of deployments) await add(kind, d);
  let accessFault: "run" | "attempt" | "job" | null = null;
  const server = await httpFixture((request, response) => {
    const route = request.url ?? "";
    let value: unknown;
    const runMatch = route.match(/\/actions\/runs\/(\d+)/);
    const artifactMatch = route.match(/\/actions\/artifacts\/(\d+)/);
    const workflowMatch = route.match(/\/actions\/workflows\/(\d+)/);
    if (route.startsWith("/zips/")) {
      const packet = packets.get(Number(route.split("/")[2]));
      assert.ok(packet);
      response.end(packet.bytes);
      return;
    }
    if (artifactMatch && route.endsWith("/zip")) {
      response.writeHead(302, {
        location: `https://fixture.blob.core.windows.net/zips/${artifactMatch[1]}`,
      });
      response.end();
      return;
    }
    if (route === `/repos/${REPOSITORY}`) value = { id: REPOSITORY_ID, full_name: REPOSITORY };
    else if (route.endsWith("/git/ref/heads/main")) value = { object: { sha: source } };
    else if (route.includes("matching-refs")) value = [];
    else if (route.includes("/contents/"))
      value = { encoding: "base64", content: Buffer.from(workflow).toString("base64") };
    else if (workflowMatch) {
      const item = [...runs.values()].find((r) => r.workflowId === Number(workflowMatch[1]));
      assert.ok(item);
      value = {
        id: item.workflowId,
        path: `.github/workflows/${rules[item.kind].path}`,
        state: "active",
      };
    } else if (artifactMatch) {
      const item = [...runs.values()].find(
        (r) => r.artifact.artifactId === Number(artifactMatch[1]),
      );
      assert.ok(item);
      value = {
        name: item.artifact.artifactName,
        digest: item.artifact.artifactDigest,
        expired: false,
        workflow_run: {
          id: item.artifact.runId,
          repository_id: REPOSITORY_ID,
          head_repository_id: REPOSITORY_ID,
          head_sha: source,
          head_branch: "main",
        },
        created_at: new Date(now - 3000).toISOString(),
        expires_at: new Date(now + 60000).toISOString(),
      };
    } else if (runMatch) {
      const item = runs.get(Number(runMatch[1]));
      assert.ok(item);
      value = route.includes("/jobs?")
        ? {
            total_count: rules[item.kind].jobs.length,
            jobs: rules[item.kind].jobs.map((name) => ({
              name,
              status: "completed",
              conclusion:
                item.kind === "cloudflare-access" && accessFault === "job" ? "skipped" : "success",
              started_at: new Date(now - 10000).toISOString(),
              completed_at: new Date(now - 1000).toISOString(),
            })),
          }
        : {
            id: item.artifact.runId,
            run_attempt: item.artifact.runAttempt,
            workflow_id: item.workflowId,
            head_sha: source,
            head_branch: "main",
            event: "workflow_dispatch",
            repository: { id: REPOSITORY_ID },
            head_repository: { id: REPOSITORY_ID },
            path: `.github/workflows/${rules[item.kind].path}`,
            status: "completed",
            conclusion:
              item.kind === "cloudflare-access" &&
              ((accessFault === "run" && !route.includes("/attempts/")) ||
                (accessFault === "attempt" && route.includes("/attempts/")))
                ? "failure"
                : "success",
            run_started_at: new Date(now - 20000).toISOString(),
            updated_at: new Date(now - 1000).toISOString(),
          };
    } else {
      response.statusCode = 404;
      response.end();
      return;
    }
    response.setHeader("content-type", "application/json");
    response.end(JSON.stringify(value));
  });
  try {
    // This whole file runs in the existing serial lane: no ordinary reader races.
    // No canonical generated image input remains; the authenticated ZIP is the only source.
    const canonicalMetadata = resolve(repository, "apps/worker/dist/container/image-metadata.json");
    const withheld = resolve(root, "withheld-image-metadata.json");
    const canonicalAdvisory = resolve(repository, "dist/supply-chain/advisory-review.json");
    const withheldAdvisory = resolve(root, "withheld-advisory-review.json");
    await rename(canonicalMetadata, withheld);
    try {
      await rename(canonicalAdvisory, withheldAdvisory);
      try {
        await verifyReleaseGates(
          c,
          hash,
          candidateRef,
          proofs,
          githubRequest(undefined, server.transport),
          now,
        );
      } finally {
        await rename(withheldAdvisory, canonicalAdvisory);
      }
    } finally {
      await rename(withheld, canonicalMetadata);
    }

    // Independent required-behavior oracle: authenticated integrated AND live
    // archives cannot omit the public duplex/lifetime proof while all old rows pass.
    for (const kind of ["integrated", "live"] as const) {
      const proof = proofs.find((p) => p.receipt.kind === kind);
      assert.ok(proof);
      const receipt = proof.receipt,
        originalDigest = proof.artifact.artifactDigest;
      const gatePath = resolve(proof.directory, "gate.json"),
        originalBytes = await readFile(gatePath);
      const originalPacket = packets.get(proof.artifact.artifactId);
      assert.ok(originalPacket);
      proof.receipt = {
        ...receipt,
        claims: receipt.claims.filter((c) => c.id !== "public-subagents"),
      };
      await saveJson(gatePath, proof.receipt, false);
      const omitted = await directoryArchive(proof.directory);
      packets.set(proof.artifact.artifactId, omitted);
      proof.artifact.artifactDigest = `sha256:${sha256(omitted.bytes)}`;
      try {
        await assert.rejects(
          verifyReleaseGates(
            c,
            hash,
            candidateRef,
            proofs,
            githubRequest(undefined, server.transport),
            now,
          ),
          /Missing required claim: public-subagents/,
        );
      } finally {
        proof.receipt = receipt;
        proof.artifact.artifactDigest = originalDigest;
        packets.set(proof.artifact.artifactId, originalPacket);
        await writeFile(gatePath, originalBytes);
        await omitted.close();
      }
    }

    // Authenticated evidence remains insufficient when the structured WebSocket
    // observation does not prove the required protocol behavior and identities.
    {
      const proof = proofs.find((p) => p.receipt.kind === "live");
      assert.ok(proof);
      const receipt = proof.receipt,
        originalDigest = proof.artifact.artifactDigest,
        originalPacket = packets.get(proof.artifact.artifactId);
      assert.ok(originalPacket);
      const claimPath = resolve(proof.directory, "public-clients.json"),
        gatePath = resolve(proof.directory, "gate.json"),
        originalClaim = await readFile(claimPath),
        originalGate = await readFile(gatePath);
      const mutations: [string, RegExp][] = [
        ["closeCode", /Malformed RSV1 Ping was not rejected/],
        ["candidateSha256", /WebSocket proof candidate identity differs/],
        ["runtimeConfigSha256", /WebSocket proof runtime configuration differs/],
        ["providerDeploymentId", /WebSocket proof provider deployment differs/],
        ["logicalApplicationId", /WebSocket proof logical application identity differs/],
      ];
      for (const [field, message] of mutations) {
        const claim = JSON.parse(originalClaim.toString()) as {
          observation: { clients: { id: string; observation: Record<string, unknown> }[] };
        };
        const security = claim.observation.clients.find(
          (client) => client.id === "websocket-security",
        );
        assert.ok(security);
        security.observation[field] = field === "closeCode" ? 1000 : "f".repeat(64);
        await writeFile(claimPath, `${canonicalJson(claim)}\n`);
        const updatedFiles: GateReceipt["files"] = (await inventory(proof.directory)).filter(
          (file) => file.path !== "gate.json",
        );
        const updatedResult = updatedFiles.find((file) => file.path === "public-clients.json");
        assert.ok(updatedResult);
        proof.receipt = {
          ...receipt,
          files: updatedFiles,
          claims: receipt.claims.map((entry) =>
            entry.id === "public-clients" ? { ...entry, result: updatedResult } : entry,
          ),
        };
        await saveJson(gatePath, proof.receipt, false);
        const altered = await directoryArchive(proof.directory);
        packets.set(proof.artifact.artifactId, altered);
        proof.artifact.artifactDigest = `sha256:${sha256(altered.bytes)}`;
        try {
          await assert.rejects(
            verifyReleaseGates(
              c,
              hash,
              candidateRef,
              proofs,
              githubRequest(undefined, server.transport),
              now,
            ),
            message,
          );
        } finally {
          proof.receipt = receipt;
          proof.artifact.artifactDigest = originalDigest;
          packets.set(proof.artifact.artifactId, originalPacket);
          await writeFile(claimPath, originalClaim);
          await writeFile(gatePath, originalGate);
          await altered.close();
        }
      }
    }

    // A valid ZIP digest/producer does not authorize a changed retained member.
    const changedReview = JSON.parse(advisoryReview.toString());
    changedReview.advisory.checkedAt = new Date(
      Date.parse(changedReview.advisory.checkedAt) + 1000,
    ).toISOString();
    const altered = await metadataArchive(c, {
      "compatibility.json": compatibilityBytes,
      "image/image-metadata.json": imageMetadata,
      "supply-chain/advisory-review.json": Buffer.from(`${canonicalJson(changedReview)}\n`),
    });
    const originalDigest = candidateRef.artifactDigest;
    packets.set(70, altered);
    candidateRef.artifactDigest = `sha256:${sha256(altered.bytes)}`;
    try {
      await assert.rejects(
        verifyReleaseGates(
          c,
          hash,
          candidateRef,
          proofs,
          githubRequest(undefined, server.transport),
          now,
        ),
        /Authenticated candidate advisory review differs/,
      );
    } finally {
      packets.set(70, candidateZip);
      candidateRef.artifactDigest = originalDigest;
      await altered.close();
    }

    const account = freeDecision.accountBindingSha256;
    await verifyDeploymentGates(
      c,
      hash,
      candidateRef,
      proofs,
      githubRequest(undefined, server.transport),
      account,
      now,
    );
    const full = [...proofs];
    await add("cloudflare-access");
    const cf = proofs.at(-1);
    assert.ok(cf && cf.receipt.kind === "cloudflare-access");
    const cfOnly = [...full.filter((p) => p.receipt.kind !== "access"), cf];
    await verifyDeploymentGates(
      c,
      hash,
      candidateRef,
      cfOnly,
      githubRequest(undefined, server.transport),
      account,
      now,
    );
    await assert.rejects(
      verifyReleaseGates(
        c,
        hash,
        candidateRef,
        cfOnly,
        githubRequest(undefined, server.transport),
        now,
      ),
      /Missing\/duplicate access/,
    );
    await assert.rejects(
      verifyDeploymentGates(
        c,
        hash,
        candidateRef,
        [...full, cf],
        githubRequest(undefined, server.transport),
        account,
        now,
      ),
      /Exactly one Cloudflare/,
    );
    await assert.rejects(
      verifyDeploymentGates(
        c,
        hash,
        candidateRef,
        cfOnly,
        githubRequest(undefined, server.transport),
        sha256("foreign account"),
        now,
      ),
      /account differs from target/,
    );
    for (const fault of ["run", "attempt", "job"] as const) {
      accessFault = fault;
      await assert.rejects(
        verifyDeploymentGates(
          c,
          hash,
          candidateRef,
          cfOnly,
          githubRequest(undefined, server.transport),
          account,
          now,
        ),
      );
    }
    accessFault = null;
    const claimed = structuredClone(cf);
    claimed.receipt.checkedAt = new Date(now - 1000).toISOString();
    await assert.rejects(
      verifyDeploymentGates(
        c,
        hash,
        candidateRef,
        [...cfOnly.filter((p) => p !== cf), claimed],
        githubRequest(undefined, server.transport),
        account,
        now,
      ),
      /object differs from saved bytes/,
    );
    const resultPath = resolve(cf.directory, "cloudflare.json");
    const originalResult = await readFile(resultPath);
    await writeFile(resultPath, Buffer.from(originalResult).fill(32, 0, 1));
    try {
      await assert.rejects(
        verifyDeploymentGates(
          c,
          hash,
          candidateRef,
          cfOnly,
          githubRequest(undefined, server.transport),
          account,
          now,
        ),
        /payload differs/,
      );
    } finally {
      await writeFile(resultPath, originalResult);
    }
    await assert.rejects(
      verifyReleaseGates(
        c,
        hash,
        candidateRef,
        proofs.filter(
          (p) => !(p.receipt.kind === "live" && p.receipt.deployments[0]?.backend === "linux"),
        ),
        githubRequest(undefined, server.transport),
        now,
      ),
      /required Free or paid target/,
    );
    const originalJobs = rules.live.jobs;
    rules.live.jobs = originalJobs.filter((name) => name !== "live-device-cleanup");
    try {
      await assert.rejects(
        verifyReleaseGates(
          c,
          hash,
          candidateRef,
          proofs,
          githubRequest(undefined, server.transport),
          now,
        ),
        /Missing\/duplicate required job/,
      );
    } finally {
      rules.live.jobs = originalJobs;
    }
  } finally {
    await server.close();
    for (const packet of packets.values()) await packet.close();
    await rm(root, { recursive: true, force: true });
  }
});

test("receipt hashes and fixed freshness reject changed results, unavailable claims and split rollout", async () => {
  const span = { startedAt: "2026-11-30T01:50:22Z", completedAt: "2026-11-30T01:55:47Z" };
  const privateValue = "PRIVATE_SENTINEL";
  const child = { code: 1, timedOut: true, firstLimit: "deadline", stdout: privateValue };
  assert.deepEqual(JSON.parse(deploymentFailureLine("cli", child) ?? "null"), {
    diagnostic: "deployment-operation-failure",
    phase: "cli",
    code: 1,
    timedOut: true,
    firstLimit: "deadline",
    cliErrorCode: null,
    wrangler: null,
  });
  const cliCodes = [
    "command_failed",
    "cancelled",
    "existing_bootstrap_required",
    "invalid_secret_name",
    "wrangler_secret_prompt_requires_terminal",
    "verified_node_26_15_required",
    "pinned_wrangler_required",
    "invalid_wrangler_bin",
    "explicit_wrangler_paths_required",
    "invalid_secret_input_mode",
    "wrangler_spawn_failed",
    "wrangler_cancelled_or_timed_out",
    "wrangler_failed_or_uncertain",
    "deployment_output_too_large",
    "invalid_deployment_record",
    "ambiguous_deployment_record",
    "deployment_target_mismatch",
    "deployment_health_uncertain",
  ];
  for (const code of cliCodes) {
    for (const ending of ["\n", "\r\n"]) {
      const collector = collectDeploymentCliErrorCode();
      for (const byte of Buffer.from(`${code}${ending}`)) collector.observe(Buffer.from([byte]));
      assert.equal(collector.finish(), code);
      assert.equal(collector.finish(), null);
      collector.observe(Buffer.from("command_failed\n"));
      assert.equal(collector.finish(), null, "Finish permanently closes the collector");
      assert.equal(
        JSON.parse(deploymentFailureLine("cli", child, code) ?? "null").cliErrorCode,
        code,
      );
    }
  }
  const ownedCopy = collectDeploymentCliErrorCode();
  const copiedBytes = Buffer.from("command_failed\n");
  ownedCopy.observe(copiedBytes);
  copiedBytes.fill(0);
  assert.equal(ownedCopy.finish(), "command_failed", "Caller buffers are never retained");
  for (const bytes of [
    Buffer.alloc(0),
    Buffer.alloc(256, 0x61),
    Buffer.alloc(257, 0x61),
    Buffer.from("command_failed"),
    Buffer.from("command_failed\r"),
    Buffer.from(" command_failed\n"),
    Buffer.from("command_failed \n"),
    Buffer.from("command_failed\ncommand_failed\n"),
    Buffer.from("command_failed\n\n"),
    Buffer.from("private\ncommand_failed\n"),
    Buffer.from("command_failed\nprivate"),
    Buffer.from('"command_failed"\n'),
    Buffer.from("new_unknown_cli_code\n"),
    Buffer.from("command_failed\0\n"),
    Buffer.from("\uFEFFcommand_failed\n"),
    Buffer.from([0xff, 0x0a]),
  ]) {
    const collector = collectDeploymentCliErrorCode();
    collector.observe(bytes);
    assert.equal(collector.finish(), null);
    collector.observe(Buffer.from("command_failed\n"));
    assert.equal(collector.finish(), null, "Malformed framing cannot recover a later suffix");
  }
  const overflow = collectDeploymentCliErrorCode();
  overflow.observe(Buffer.alloc(256));
  overflow.observe(Buffer.from([0]));
  overflow.observe(Buffer.from("command_failed\n"));
  assert.equal(overflow.finish(), null);
  const stderr = collectDeploymentCliErrorCode();
  const stderrResult = await execute(
    process.execPath,
    [
      "--input-type=module",
      "-e",
      "process.stderr.write('wrangler_failed_or_uncertain\\n'); process.exitCode = 1;",
    ],
    repository,
    {},
    10000,
    false,
    undefined,
    stderr.observe,
  );
  assert.equal(stderrResult.code, 1);
  assert.equal(stderrResult.timedOut, false);
  assert.equal(stderrResult.firstLimit, null);
  assert.equal(stderrResult.stdout, "");
  const observedCliCode = stderr.finish();
  assert.equal(
    observedCliCode,
    "wrangler_failed_or_uncertain",
    "The same existing child stderr callback delivers the literal",
  );
  assert.equal(
    JSON.parse(deploymentFailureLine("cli", stderrResult, observedCliCode) ?? "null").cliErrorCode,
    observedCliCode,
  );
  const wranglerMetadata = {
    operation: "secret-put",
    boundary: "close",
    exitCode: 7,
    signal: null,
    aborted: false,
    outputLimit: false,
    inputFailed: false,
    commandFailed: null,
    commandCode: null,
    startupHelper: null,
  } as const;
  const structuredCode = "wrangler_failed_or_uncertain";
  const sourceError = new SourceCliError(structuredCode);
  attachWranglerFailure(sourceError, wranglerMetadata);
  const wire = errorDiagnostic(sourceError, true);
  for (const [code, fields] of [
    [
      "wrangler_failed_or_uncertain",
      {
        operation: "deploy",
        boundary: "close",
        exitCode: 255,
        signal: null,
        aborted: false,
        outputLimit: false,
        inputFailed: false,
        commandFailed: true,
        commandCode: 100413,
        startupHelper: null,
      },
    ],
    [
      "wrangler_cancelled_or_timed_out",
      { ...wranglerMetadata, exitCode: 255, signal: "SIGTERM", aborted: true },
    ],
    ["wrangler_spawn_failed", { ...wranglerMetadata, boundary: "spawn", exitCode: null }],
    [
      "wrangler_failed_or_uncertain",
      {
        ...wranglerMetadata,
        operation: "deploy",
        commandFailed: true,
        commandCode: 10021,
        startupHelper: true,
      },
    ],
  ] as const) {
    const error = new SourceCliError(code);
    attachWranglerFailure(error, {
      ...fields,
      commandFailed: null,
      commandCode: null,
      startupHelper: null,
    });
    if (fields.startupHelper === true) attachWranglerStartupCandidate(error, true);
    if (code === "wrangler_failed_or_uncertain")
      attachWranglerCommandFailure(error, {
        commandFailed: true,
        commandCode: fields.startupHelper === true ? 10021 : 100413,
      });
    const output = errorDiagnostic(error, true);
    for (const ending of ["\n", "\r\n"]) {
      assert.ok(Buffer.byteLength(output + ending) <= 288);
      const collector = collectDeploymentCliErrorCode();
      collector.observe(Buffer.from(output + ending));
      const observed = collector.finishObservation();
      assert.equal(observed?.code, code);
      assert.ok(observed?.wrangler);
      assert.equal(
        observed.wrangler.commandCode,
        code === "wrangler_failed_or_uncertain"
          ? fields.startupHelper === true
            ? 10021
            : 100413
          : null,
      );
      assert.equal(observed.wrangler.startupHelper, fields.startupHelper);
      const root = deploymentFailureLine(
        "cli",
        { code: 255, timedOut: false, firstLimit: "deadline" },
        code,
        observed.wrangler,
      );
      assert.ok(root && Buffer.byteLength(root) <= 512);
      assert.deepEqual(JSON.parse(root).wrangler, observed.wrangler);
    }
  }
  for (const ending of ["\n", "\r\n"]) {
    const collector = collectDeploymentCliErrorCode();
    const encoded = Buffer.from(wire + ending);
    assert.ok(encoded.length <= 288);
    for (const byte of encoded) collector.observe(Buffer.from([byte]));
    assert.deepEqual(collector.finishObservation(), {
      code: structuredCode,
      wrangler: wranglerMetadata,
    });
    assert.equal(collector.finish(), null);
    assert.equal(collector.finishObservation(), null);
    const legacyConsumer = collectDeploymentCliErrorCode();
    legacyConsumer.observe(encoded);
    assert.equal(legacyConsumer.finish(), structuredCode);
    assert.equal(legacyConsumer.finishObservation(), null, "One shared decoder consumes only once");
  }
  const legacyObservation = collectDeploymentCliErrorCode();
  legacyObservation.observe(Buffer.from("command_failed\n"));
  assert.deepEqual(legacyObservation.finishObservation(), {
    code: "command_failed",
    wrangler: null,
  });
  const structuredCopy = collectDeploymentCliErrorCode();
  const structuredBytes = Buffer.from(wire + "\n");
  structuredCopy.observe(structuredBytes);
  structuredBytes.fill(0);
  assert.deepEqual(structuredCopy.finishObservation(), {
    code: structuredCode,
    wrangler: wranglerMetadata,
  });
  for (const invalid of [
    wire,
    "prefix" + wire + "\n",
    wire + "suffix\n",
    wire + "\n" + wire + "\n",
    wire + "\n\n",
    JSON.stringify({
      error: { code: structuredCode, wrangler: { ...wranglerMetadata, private: privateValue } },
    }) + "\n",
    JSON.stringify({
      error: { code: structuredCode, wrangler: wranglerMetadata, private: privateValue },
    }) + "\n",
    JSON.stringify({ error: { wrangler: wranglerMetadata, code: structuredCode } }) + "\n",
    JSON.stringify({ error: { code: "command_failed", wrangler: wranglerMetadata } }) + "\n",
    JSON.stringify({ error: { code: structuredCode, pressure: {} } }) + "\n",
    JSON.stringify({
      error: { code: structuredCode, wrangler: { ...wranglerMetadata, operation: privateValue } },
    }) + "\n",
    " ".repeat(257),
  ]) {
    const collector = collectDeploymentCliErrorCode();
    collector.observe(Buffer.from(invalid));
    assert.equal(collector.finishObservation(), null);
    collector.observe(Buffer.from(wire + "\n"));
    assert.equal(collector.finishObservation(), null);
  }
  for (const phase of ["load", "gate", "cli-receipt", "provider-observation", "identity-save"]) {
    assert.equal(
      JSON.parse(deploymentFailureLine(phase, child, structuredCode, wranglerMetadata) ?? "null")
        .wrangler,
      null,
    );
  }
  assert.equal(
    JSON.parse(deploymentFailureLine("cli", child, "command_failed", wranglerMetadata) ?? "null")
      .wrangler,
    null,
  );
  const structuredStderr = collectDeploymentCliErrorCode();
  const structuredResult = await execute(
    process.execPath,
    [
      "--input-type=module",
      "-e",
      `import { CliError, attachWranglerFailure, errorDiagnostic } from ${JSON.stringify(new URL("../../../packages/fortipi-cli/src/errors.ts", import.meta.url).href)};
       const error = new CliError("wrangler_failed_or_uncertain");
       attachWranglerFailure(error, ${JSON.stringify(wranglerMetadata)});
       process.stderr.write(errorDiagnostic(error, true) + "\\n");
       process.exitCode = 1;`,
    ],
    repository,
    {},
    10000,
    false,
    undefined,
    structuredStderr.observe,
  );
  assert.equal(structuredResult.code, 1);
  assert.equal(structuredResult.timedOut, false);
  assert.equal(structuredResult.firstLimit, null);
  assert.equal(structuredResult.stdout, "");
  const structuredObservation = structuredStderr.finishObservation();
  assert.deepEqual(
    structuredObservation?.wrangler,
    wranglerMetadata,
    "The same existing stderr callback delivers owned child metadata",
  );
  assert.equal(structuredObservation?.code, structuredCode);
  assert.deepEqual(
    JSON.parse(
      deploymentFailureLine(
        "cli",
        structuredResult,
        structuredObservation?.code,
        structuredObservation?.wrangler,
      ) ?? "null",
    ).wrangler,
    wranglerMetadata,
  );
  assert.equal(deploymentFailureLine("unknown", child), null);
  assert.equal(
    JSON.parse(
      deploymentFailureLine("provider-observation", child, undefined, undefined, "configuration") ??
        "null",
    ).checkpoint,
    "configuration",
  );
  for (const checkpoint of [privateValue, "unknown", {}, null])
    assert.equal(
      JSON.parse(
        deploymentFailureLine("provider-observation", child, undefined, undefined, checkpoint) ??
          "null",
      ).checkpoint,
      undefined,
    );
  for (const phase of ["load", "cli-receipt", "provider-observation", "identity-save"]) {
    const record = JSON.parse(deploymentFailureLine(phase, child) ?? "null");
    assert.equal(record.code, null);
    assert.equal(record.timedOut, null);
    assert.equal(record.firstLimit, null);
    assert.equal(
      JSON.parse(deploymentFailureLine(phase, child, "command_failed") ?? "null").cliErrorCode,
      null,
    );
  }
  assert.equal(
    JSON.parse(deploymentFailureLine("gate", child, "command_failed") ?? "null").cliErrorCode,
    null,
  );
  let accessed = 0;
  const accessor = Object.defineProperty({}, "code", {
    get() {
      accessed++;
      throw new Error(privateValue);
    },
  });
  const proxy = new Proxy(
    {},
    {
      ownKeys() {
        accessed++;
        throw new Error(privateValue);
      },
      getPrototypeOf() {
        accessed++;
        throw new Error(privateValue);
      },
    },
  );
  const revoked = Proxy.revocable({}, {});
  revoked.revoke();
  const hostileBuffer = Buffer.alloc(0);
  Object.defineProperty(hostileBuffer, "length", {
    get() {
      accessed++;
      throw new Error(privateValue);
    },
  });
  for (const input of [
    accessor,
    proxy,
    revoked.proxy,
    hostileBuffer,
    "command_failed\n",
    new Uint8Array([10]),
    null,
  ]) {
    const collector = collectDeploymentCliErrorCode();
    collector.observe(input);
    collector.observe(Buffer.from("command_failed\n"));
    assert.equal(collector.finish(), null, "Non-Buffer and hostile inputs poison permanently");
    assert.equal(
      JSON.parse(deploymentFailureLine("cli", child, input) ?? "null").cliErrorCode,
      null,
    );
  }
  for (const input of [
    accessor,
    proxy,
    revoked.proxy,
    null,
    new Error(privateValue),
    { code: "1", timedOut: privateValue, firstLimit: privateValue },
    { code: Infinity },
    { code: -1 },
    { code: 256 },
    Object.fromEntries(Array.from({ length: 129 }, (_, i) => [String(i), privateValue])),
  ]) {
    const line = deploymentFailureLine("gate", input);
    assert.ok(line && !line.includes(privateValue));
    assert.equal(JSON.parse(line).code, null);
    const observed = deploymentEndpointObservation("version", 200, input, accessor);
    assert.ok(!JSON.stringify(observed).includes(privateValue));
    assert.equal(observed.createdDuringReferenceWindow, null);
  }
  assert.equal(accessed, 0, "Diagnostic projection must not invoke user code");
  const versionId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
  const envelope = (result: unknown) => ({ success: true, errors: [], result });
  const subdomain = envelope({ enabled: true, private: privateValue });
  const deployments = envelope({
    deployments: [
      { strategy: "percentage", versions: [{ version_id: versionId, percentage: 100 }] },
    ],
  });
  const version = envelope({
    id: versionId,
    metadata: { created_on: "2026-11-30T01:53:56Z" },
    resources: {
      script: {
        named_handlers: [
          { name: "ControlPlane" },
          { name: "AgentSession" },
          { name: "WorkspaceObject" },
          { name: "WorkspaceProxy" },
        ],
      },
      script_runtime: {
        compatibility_date: "2026-10-30",
        compatibility_flags: ["nodejs_compat"],
        migration_tag: "v1",
        exports: Object.fromEntries(
          ["ControlPlane", "AgentSession", "WorkspaceObject"].map((name) => [
            name,
            { type: "durable-object", storage: "sqlite", private: privateValue },
          ]),
        ),
      },
      bindings: [
        { name: "AI", type: "ai", value: privateValue },
        { name: "FORTIPI_CONFIG", type: "json", json: privateValue },
      ],
    },
  });
  const observedVersion = deploymentEndpointObservation("version", 200, version, span);
  assert.ok(observedVersion.bindings);
  assert.equal(observedVersion.bindings.AI?.present, true);
  assert.equal(observedVersion.bindings.AI?.shapeKnown, true);
  assert.deepEqual(observedVersion.handlers, {
    ControlPlane: true,
    AgentSession: true,
    WorkspaceObject: true,
    WorkspaceProxy: true,
  });
  assert.deepEqual(observedVersion.runtime, {
    compatibilityDateKnown: true,
    compatibilityFlagsKnown: true,
    migrationTagKnown: true,
    exports: Object.fromEntries(
      ["ControlPlane", "AgentSession", "WorkspaceObject"].map((name) => [
        name,
        { durableObject: true, sqlite: true },
      ]),
    ),
  });
  assert.equal(observedVersion.createdDuringReferenceWindow, true);
  assert.ok(!JSON.stringify(observedVersion).includes(privateValue));
  assert.deepEqual(
    deploymentEndpointObservation(
      "subdomain",
      403,
      { success: false, errors: [{ code: 10000, message: privateValue }] },
      span,
    ).errorCodes,
    [10000],
  );
  assert.equal(deploymentEndpointObservation("subdomain", 600, proxy, span).status, null);
  assert.equal(
    deploymentEndpointObservation(
      "deployments",
      200,
      envelope({ deployments: Array(1001).fill(null) }),
      span,
    ).returnedCount,
    null,
  );
  const account = "a".repeat(32),
    cfRoot = `https://api.cloudflare.com/client/v4/accounts/${account}/workers/scripts/fortipi`;
  const urls: string[] = [];
  const recording =
    (bodies: unknown[], status = 200): typeof fetch =>
    async (url, options) => {
      assert.equal(options?.method, "GET");
      assert.equal(options.redirect, "error");
      assert.ok(options.signal instanceof AbortSignal);
      const text = String(url);
      urls.push(text);
      assert.ok(text.startsWith(`${cfRoot}/`), "No public health or other API endpoint");
      assert.ok(urls.length <= 3, "No retries or extra provider calls");
      return new Response(JSON.stringify(bodies.shift()), { status });
    };
  const observed = await deploymentProviderObservations(
    account,
    "synthetic-token",
    span,
    recording([subdomain, deployments, version]),
  );
  assert.deepEqual(urls, [
    `${cfRoot}/subdomain`,
    `${cfRoot}/deployments`,
    `${cfRoot}/versions/${versionId}`,
  ]);
  assert.equal(observed.length, 3);
  assert.ok(!JSON.stringify(observed).includes(versionId));
  for (const status of [401, 403]) {
    urls.length = 0;
    await deploymentProviderObservations(
      account,
      "synthetic-token",
      span,
      recording([{ success: false }], status),
    );
    assert.equal(urls.length, 1, "Authorization refusal cannot trigger fallback or retry");
  }
  for (const versions of [
    [],
    [
      { version_id: versionId, percentage: 50 },
      { version_id: versionId, percentage: 50 },
    ],
    [{ version_id: "../private", percentage: 100 }],
  ]) {
    urls.length = 0;
    const unknownRollout = await deploymentProviderObservations(
      account,
      "synthetic-token",
      span,
      recording([subdomain, envelope({ deployments: [{ strategy: "percentage", versions }] })]),
    );
    assert.equal(urls.length, 2, "Ambiguous rollout cannot select a version");
    assert.equal(unknownRollout[1]?.single100Percent, versions.length === 2 ? false : null);
  }
  urls.length = 0;
  const oversized: typeof fetch = async (url, options) => {
    assert.equal(options?.method, "GET");
    assert.equal(options.redirect, "error");
    urls.push(String(url));
    return new Response(
      JSON.stringify({ success: true, result: { enabled: true }, padding: " ".repeat(1048576) }),
    );
  };
  const capped = await deploymentProviderObservations(account, "synthetic-token", span, oversized);
  assert.equal(urls.length, 1);
  assert.equal(capped[0]?.envelopeKnown, false);
  let requests = 0;
  await assert.rejects(
    inspectDeployment({ GITHUB_TOKEN: "synthetic" }, "22", "1", async () => {
      requests++;
      throw new Error("Unexpected request");
    }),
  );
  assert.equal(requests, 0, "No request before evaluator context validation");
  const evaluatorSource = "a".repeat(40),
    repo = { id: 1453249080, full_name: "scottdraper8/fortipi" };
  const context = {
    GITHUB_TOKEN: "synthetic",
    CLOUDFLARE_API_TOKEN: "synthetic",
    CLOUDFLARE_ACCOUNT_ID: account,
    GITHUB_ACTIONS: "true",
    GITHUB_REPOSITORY: repo.full_name,
    GITHUB_REPOSITORY_ID: String(repo.id),
    GITHUB_REF: "refs/heads/main",
    GITHUB_SHA: evaluatorSource,
    GITHUB_WORKFLOW_SHA: evaluatorSource,
    GITHUB_WORKFLOW_REF: `${repo.full_name}/.github/workflows/deployment-diagnostic.yml@refs/heads/main`,
    GITHUB_EVENT_NAME: "workflow_dispatch",
    GITHUB_JOB: "diagnostic",
    GITHUB_RUN_ID: "11",
    GITHUB_RUN_ATTEMPT: "1",
  };
  const metadata: typeof fetch = async (url, options) => {
    assert.equal(options?.method, "GET");
    assert.equal(options.redirect, "error");
    const parsed = new URL(String(url));
    assert.equal(parsed.hostname, "api.github.com", "Account validation must precede Cloudflare");
    const path = parsed.pathname;
    let body: unknown;
    if (path.endsWith("/git/ref/heads/main")) body = { object: { sha: evaluatorSource } };
    else if (path.includes("/actions/workflows/"))
      body = {
        id: path.endsWith("/deploy.yml") ? 2 : 1,
        path: `.github/workflows/${path.split("/").at(-1)}`,
        state: "active",
      };
    else if (path.includes("/actions/runs/")) {
      const ref = path.includes("/runs/22");
      body = {
        id: ref ? 22 : 11,
        run_attempt: 1,
        workflow_id: ref ? 2 : 1,
        path: `.github/workflows/${ref ? "deploy.yml" : "deployment-diagnostic.yml"}`,
        repository: repo,
        head_repository: repo,
        event: "workflow_dispatch",
        head_branch: "main",
        head_sha: evaluatorSource,
        status: ref ? "completed" : "in_progress",
        conclusion: ref ? "failure" : null,
        run_started_at: span.startedAt,
        updated_at: span.completedAt,
      };
    } else if (path.includes("/compare/"))
      body = {
        status: "identical",
        base_commit: { sha: evaluatorSource },
        merge_base_commit: { sha: evaluatorSource },
      };
    else body = repo;
    return new Response(JSON.stringify(body));
  };
  await assert.rejects(inspectDeployment(context, "22", "1", metadata), /trusted operator account/);
  const root = await temporary("fortipi-gates-");
  try {
    await writeFile(resolve(root, "result.json"), "{}", { mode: 0o600 });
    const files = await inventory(root);
    await chmod(resolve(root, "result.json"), 0o644);
    await verifyPayload(root, files);
    const c = candidate();
    const receipt: GateReceipt = {
      schemaVersion: 1,
      kind: "integrated",
      candidateSha256: sha256("candidate"),
      sourceCommit: source,
      scope: c.scope,
      producer: c.producer,
      checkedAt: new Date().toISOString(),
      claims: [{ id: "admission-durability", outcome: "pass", result: files[0] ?? fact() }],
      platforms: [],
      deployments: [],
      files,
    };
    assertGate(receipt);
    await verifyPayload(root, receipt.files);
    // Keep the length unchanged so this remains a hash-binding control.
    await writeFile(resolve(root, "result.json"), "[]");
    await assert.rejects(verifyPayload(root, receipt.files), /payload differs/);
    assert.throws(
      () => assertGate({ ...receipt, claims: [{ ...receipt.claims[0], outcome: "unavailable" }] }),
      /claim did not pass/,
    );
    assert.throws(() => freshness(new Date(Date.now() - 16 * 60000).toISOString(), 0.25), /Stale/);
    assert.throws(() => freshness(new Date(Date.now() + 61000).toISOString(), 24), /future/);
    const d: DeploymentIdentity = {
      schemaVersion: 1,
      candidateSha256: receipt.candidateSha256,
      sourceCommit: source,
      accountBindingSha256: sha256("a".repeat(32)),
      slot: "production",
      workerName: "fortipi-fixture",
      origin: "https://fortipi-fixture.example.workers.dev",
      workerVersionId: `${"a".repeat(8)}-aaaa-aaaa-aaaa-${"a".repeat(12)}`,
      deploymentId: `${"b".repeat(8)}-bbbb-bbbb-bbbb-${"b".repeat(12)}`,
      versions: [],
      configSha256: sha256("config"),
      runtimeConfigSha256: sha256("runtime"),
      assetManifestSha256: c.assetManifestSha256,
      publicConfigurationVersion: 0,
      capabilities: { plan: "free", loaders: false, containers: false },
      backend: "free",
      imageDigest: null,
      checkedAt: new Date().toISOString(),
    };
    d.versions = [{ versionId: d.workerVersionId, percentage: 100 }];
    assertDeployment(d);
    assert.throws(() => assertActualFreeDeployment(d), /Free plan/);
    const decision = operatorFreeDecision();
    assert.ok(decision, "Intended-account Free decision must be bound before this fixture");
    assert.equal(decision.statementAt, null, "Original assertion time must stay unknown");
    assert.equal(decision.statementSha256, sha256(operatorFreeStatement));
    const confirmed = {
      ...d,
      accountBindingSha256: decision.accountBindingSha256,
      planProvenance: decision,
    };
    assertActualFreeDeployment(confirmed);
    const foreign = sha256("foreign synthetic operator account");
    assert.notEqual(foreign, decision.accountBindingSha256);
    assert.equal(operatorConfirmedFreePlan(foreign), undefined);
    for (const fault of [
      "missing",
      "foreign",
      "superseded",
      "statement",
      "unknown",
      "paid",
    ] as const) {
      const changed = structuredClone(confirmed);
      if (fault === "missing") Reflect.deleteProperty(changed, "planProvenance");
      else if (fault === "foreign") changed.accountBindingSha256 = foreign;
      else if (fault === "superseded") changed.planProvenance.recordedAt = "2000-01-01T00:00:00Z";
      else if (fault === "statement")
        changed.planProvenance.statementSha256 = sha256("other statement");
      else if (fault === "unknown") changed.capabilities.plan = "unknown";
      else {
        changed.backend = "cloud-js";
        changed.capabilities = { plan: "paid", loaders: true, containers: false };
      }
      assert.throws(() => assertActualFreeDeployment(changed), Error, fault);
    }
    const returned = operatorConfirmedFreePlan(decision.accountBindingSha256);
    assert.ok(returned);
    returned.recordedAt = "2099-01-01T00:00:00Z";
    assert.deepEqual(
      operatorFreeDecision(),
      decision,
      "Returned data cannot change source authority",
    );
    assertActualFreeDeployment({ ...confirmed, checkedAt: new Date(Date.now() + 1).toISOString() });
    assert.equal(confirmed.planProvenance.recordedAt, decision.recordedAt);
    assert.throws(
      () =>
        assertDeployment({ ...d, versions: [{ versionId: d.workerVersionId, percentage: 99 }] }),
      /Nonexclusive/,
    );
    assert.throws(() =>
      assertDeployment({ ...d, capabilities: { ...d.capabilities, loaders: true } }),
    );
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test("native aggregation preserves transported bytes/modes and the original observation age", {
  // Real five-package preparation precedes four separately bounded 30s children.
  // Allow 120s for preparation/validation plus their 120s combined ceiling.
  // This is one fixture aggregate, not a change to any child/product deadline.
  timeout: 240000,
}, async (t) => {
  const root = await temporary("fortipi-native-enforcement-");
  const path = await actualCapsule(resolve(root, "candidate"));
  const loaded = await loadCandidate(path);
  const input = resolve(root, "input");
  await mkdir(input);
  const times = [1, 2, 3].map((hours) => new Date(Date.now() - hours * 3600000).toISOString());
  const original = new Map<string, Buffer>();
  for (const [index, platform] of ["darwin", "linux", "win32"].entries()) {
    const directory = resolve(input, platform);
    await mkdir(directory);
    await saveJson(resolve(directory, "result.json"), { platform, syntheticObservation: true });
    const files = await inventory(directory);
    const result = files[0];
    assert.ok(result);
    const gate: GateReceipt = {
      schemaVersion: 1,
      kind: "native",
      candidateSha256: loaded.hash,
      sourceCommit: loaded.candidate.sourceCommit,
      scope: loaded.candidate.scope,
      producer: { ...loaded.candidate.producer, workflowId: 1, runId: 10, runAttempt: 1 },
      checkedAt: String(times[index]),
      claims: [{ id: "portable-daemon", outcome: "pass", result }],
      platforms: [platform as "darwin" | "linux" | "win32"],
      deployments: [],
      files,
    };
    assertGate(gate);
    await saveJson(resolve(directory, "gate.json"), gate);
    original.set(platform, await readFile(resolve(directory, "gate.json")));
  }
  const server = await httpFixture((request, response) => {
    assert.equal(request.url, "/repos/scottdraper8/fortipi/actions/workflows/release.yml");
    response.setHeader("content-type", "application/json");
    response.end('{"id":1}');
  });
  const aggregate = async (name: string) =>
    execute(
      process.execPath,
      [
        "--input-type=module",
        "-e",
        `
    const original=globalThis.fetch;
    globalThis.fetch=(url,options)=>original(${JSON.stringify(server.origin)}+new URL(url).pathname,options);
    const {aggregateNative}=await import(${JSON.stringify(pathToFileURL(resolve(repository, "scripts/prepare-release.ts")).href)});
    try { await aggregateNative(${JSON.stringify(path)},${JSON.stringify(input)},${JSON.stringify(resolve(root, name))}); }
    catch(error) { console.log(error.message); process.exitCode=1; }
  `,
      ],
      repository,
      {
        PATH: process.env.PATH,
        LANG: "C",
        GITHUB_REPOSITORY: REPOSITORY,
        GITHUB_REF: "refs/heads/main",
        GITHUB_EVENT_NAME: "workflow_dispatch",
        GITHUB_RUN_ID: "20",
        GITHUB_RUN_ATTEMPT: "1",
      },
      30000,
    );
  try {
    await t.test(
      "0644 ZIP transport changes no receipt/result bytes or tar bin modes",
      async () => {
        const control = await aggregate("mode600");
        assert.equal(control.code, 0, control.stdout);
        for (const platform of original.keys()) {
          const directory = resolve(input, platform);
          await chmod(resolve(directory, "result.json"), 0o644);
          await chmod(resolve(directory, "gate.json"), 0o644);
          const gate = await readJson(resolve(directory, "gate.json"));
          assertGate(gate);
          await verifyPayload(directory, gate.files, ["gate.json"]);
        }
        const transported = await aggregate("mode644");
        assert.equal(transported.code, 0, transported.stdout);
        const gate = await readJson(resolve(root, "mode644/gate.json"));
        assertGate(gate);
        for (const claim of gate.claims) {
          assert.equal(claim.result.mode, 0o644);
          assert.ok(gate.files.some((f) => canonicalJson(f) === canonicalJson(claim.result)));
        }
        for (const [platform, bytes] of original)
          assert.deepEqual(await readFile(resolve(root, "mode644", platform, "gate.json")), bytes);
        assert.deepEqual((await loadCandidate(path)).candidate.packages, loaded.candidate.packages);
      },
    );
    await t.test(
      "25-hour input is refused and fresh aggregation retains the oldest observation",
      async () => {
        for (const platform of original.keys()) {
          const target = resolve(input, platform, "gate.json");
          await chmod(resolve(input, platform, "result.json"), 0o600);
          await chmod(target, 0o600);
          const gate = await readJson(target);
          assertGate(gate);
          gate.checkedAt = new Date(Date.now() - 25 * 3600000).toISOString();
          assert.throws(() => freshness(gate.checkedAt, 24), /Stale\/future/);
          await saveJson(target, gate, false);
        }
        const stale = await aggregate("stale");
        assert.notEqual(stale.code, 0, "Expired native evidence was renewed without execution");
        assert.match(stale.stdout, /Stale\/future proof/);
        for (const [platform, bytes] of original)
          await writeFile(resolve(input, platform, "gate.json"), bytes);
        const fresh = await aggregate("oldest");
        assert.equal(fresh.code, 0, fresh.stdout);
        const gate = await readJson(resolve(root, "oldest/gate.json"));
        assertGate(gate);
        assert.equal(gate.checkedAt, times[2]);
      },
    );
  } finally {
    await server.close();
    await rm(root, { recursive: true, force: true });
  }
});
