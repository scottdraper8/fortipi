import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { chmod, mkdir, readFile, rm, stat, writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import test, { type TestContext } from "node:test";
import type { Configuration } from "../../../packages/fortipi-contract/dist/index.js";
import { RoleContext } from "../../../tests/clients/roles.ts";
import { readArtifactZip } from "../../artifact-zip.ts";
import { repository } from "../../build-workspaces.ts";
import type { TargetDescriptor } from "../../deploy-smoke.ts";
import {
  authenticateHistoricalOperateArtifact,
  authorizeCurrentDeviceJob,
  authorizeSelectionRecoveryJob,
  type CurrentDeviceJobContext,
  type DeviceJobObservation,
  type DeviceOwnershipJournal,
  type DevicePhase,
  type DevicePhaseMetadata,
  type DevicePhaseReadInput,
  type DevicePhaseRequest,
  deviceTargetIdentitySha256,
  readDeviceCustodyArtifact,
  readDeviceOwnershipArtifact,
  readDevicePhaseArtifact,
  readHistoricalSelectionOwnershipArtifacts,
  readSelectionCleanupArtifact,
  readSelectionOwnershipArtifacts,
} from "../../device-phase-artifacts.ts";
import { findReference } from "../../live-device-evidence.ts";
import { cutoverReceiptFromCustody } from "../../live-infrastructure-identity.ts";
import {
  assertSelectionEvidence,
  assertSelectionOwnership,
  authenticateCurrentSelectionAttempt,
  authenticateVerifySelectionAttempt,
  cleanupVerifySelection,
  createSelectionOwnership,
  runSelectionVerification,
  type SelectionCaseProof,
  type SelectionCleanup,
  type SelectionEvidence,
  SelectionJournal,
  selectionEvidenceCases,
  selectionSetupFailure,
  selectionTarget,
  verifyExistingSelectionReadOnly,
} from "../../live-selection-evidence.ts";
import { authenticateOriginalLiveArchive } from "../../original-live-rollout.ts";
import {
  type ArtifactReference,
  canonicalJson,
  type DeploymentIdentity,
  type FileRecord,
  type GateReceipt,
  git,
  githubRequest,
  inventory,
  object,
  REPOSITORY,
  REPOSITORY_ID,
  readJson,
  remoteHash,
  saveJson,
  sha256,
  verifyProducer,
} from "../../verify-release-gates.ts";
import { candidate, directoryArchive, httpFixture, temporary } from "./fixtures.ts";
import { fixtureIntent, fixtureTerminalReceipt } from "./recovery-receipt-fixture.ts";
import {
  performedCanaryRetentionFixture,
  performedSelectionFixture,
} from "./selection-observation-fixture.ts";

// Real HTTP, ZIP and Git-source guards; all Actions/provider identities and
// public records are synthetic. This is not actual GHA/device/provider proof.
const jobNames = {
  initial: "initial-installed-deployment",
  a: "live-device-a",
  b: "live-device-b",
  cleanup: "live-device-cleanup",
  operate: "operate",
  "selection-recovery": "selection-cleanup-recovery",
} as const;
const rerunJobIds = { cleanup: 291, operate: 299 } as const;
const names = {
  initial: [
    "deployment.json",
    "deployment.cli.json",
    "seed.json",
    "ownership.json",
    "selection.json",
  ],
  a: ["device-a.json"],
  b: ["device-b.json"],
  cleanup: ["device-cleanup.json"],
} as const;
test("selection ownership and custody authenticate the failed initial job window before any decryption", async (t) => {
  const f = await fixture(t, "initial", true, true);
  f.fault("failed-job");
  const actual = await readSelectionOwnershipArtifacts(f.selectionInput, f.request);
  assert.equal(actual.conclusion, "failure");
  assert.deepEqual(actual.ownership.value, f.ownershipJournal);
  assert.equal(actual.custody.value.jobId, f.ownershipJournal.jobId);
  for (const fault of [
    "wrong-window",
    "attempt-after-zip",
    "foreign-repo",
    "skipped-job",
    "workflow-bytes",
  ]) {
    f.fault(fault);
    await assert.rejects(readSelectionOwnershipArtifacts(f.selectionInput, f.request));
  }
});

function selectionCaseReads(index: number) {
  return [
    "describeTask",
    "getConversation",
    "getWorkspaceManifest",
    "readWorkspaceFile",
    "getWorkspaceManifest",
    "readWorkspaceFile",
    ...(index < 3 ? ["describeJob", "getCommitReceipt"] : []),
    "replayEvents",
    ...(index === 3 ? ["replayEvents"] : []),
  ];
}

const selectionReadLedger = [
  "getConfiguration",
  ...selectionEvidenceCases.flatMap((_name, index) => selectionCaseReads(index)),
  ...Array.from({ length: 6 }, (_, index) => [
    "getWorkspaceManifest",
    ...(index ? ["getCommitReceipt"] : []),
  ]).flat(),
  "describeWorkspace",
];

function syncFixtureDispatch(proof: SelectionCaseProof) {
  const context = proof.calls.context;
  const result = object(JSON.parse(context.result.content.map(({ text }) => text).join("\n")));
  const workspace = (result.workspaces as unknown[])[0];
  object(workspace).baseRevision = proof.expected.baseRevision;
  result.routing = { kind: "prefer-local", targetIds: proof.expected.ranked };
  if (proof.expected.mode === "omitted" && proof.name === "preferred-a")
    result.targets = (result.targets as unknown[]).toReversed();
  context.result.content = [{ type: "text", text: canonicalJson(result) }];
  context.resultSha256 = sha256(canonicalJson(context.result));
  const { target: _target, ...args } = proof.calls.arguments;
  const dispatch = {
    ...args,
    baseRevision: proof.expected.baseRevision,
    ...(proof.expected.mode === "explicit" ? { target: proof.selected } : {}),
  };
  proof.calls.arguments = proof.calls.dispatch.arguments = dispatch;
}

function historicalSelectionRouting(current: SelectionEvidence) {
  const history = structuredClone(current);
  delete history.providerCheckpoints;
  const preferredA = history.cases[0];
  assert.ok(preferredA?.name === "preferred-a");
  preferredA.expected = { ...preferredA.expected, mode: "omitted", ranked: history.executorIds };
  syncFixtureDispatch(preferredA);
  return history;
}

async function verifySelectionFixture(
  t: TestContext,
  fault?:
    | "intent"
    | "observation"
    | "observation-and-intent"
    | "stale-observation"
    | "deployment-mismatch"
    | "cli-mismatch"
    | "missing-cli"
    | "selection-path"
    | "complete-write",
) {
  const f = await fixture(t, "cleanup");
  f.context.operation = "verify";
  const initial = f.currentInitial;
  assert.ok(initial?.id);
  const initialJob: DeviceJobObservation = {
    producer: f.producer,
    checkedAt: new Date(f.currentTime("initial")).toISOString(),
    job: {
      id: initial.id,
      name: initial.name,
      runnerId: initial.runner_id,
      runnerName: initial.runner_name,
      labels: initial.labels,
      startedAt: initial.started_at,
      completedAt: initial.completed_at,
    },
  };
  const operator = object(
    await readJson(
      resolve(repository, "packages/fortipi-cli/templates/operator-config.example.json"),
    ),
  );
  const configuration = object(operator.runtime) as unknown as Configuration;
  const current: DeploymentIdentity = {
    ...f.input.deployment,
    checkedAt:
      fault === "stale-observation"
        ? new Date(Date.parse(initial.started_at) - 1).toISOString()
        : initialJob.checkedAt,
    runtimeConfigSha256: sha256(canonicalJson(configuration)),
    publicConfigurationVersion: configuration.version,
  };
  operator.deployment = {
    ...object(operator.deployment),
    name: current.workerName,
    origin: current.origin,
  };
  const target: TargetDescriptor = {
    schemaVersion: 1,
    backend: "free",
    accountBindingSha256: current.accountBindingSha256,
    operator,
  };
  const state = { loaded: f.input.loaded, target, job: initialJob };
  const performed = createSelectionOwnership(state, ["peer-a", "peer-b"]);
  const cutover = phaseCutoverReceipt(
    state.loaded.candidate,
    state.loaded.hash,
    current.workerName,
  );
  const phase = (workerVersionId: string, deploymentId: string) => ({
    ...current,
    deploymentId,
    workerVersionId,
    versions: [{ versionId: workerVersionId, percentage: 100 }],
  });
  const selected = await performedSelectionFixture({
    loaded: state.loaded,
    initialJob,
    control: { cutover },
    configuration,
    phases: [
      {
        phase: "a",
        target: selectionTarget(target, ["peer-a", "peer-b"]),
        deployment: phase(cutover.after.workerVersionId, cutover.after.deploymentId),
      },
      {
        phase: "b",
        target: selectionTarget(target, ["peer-b", "peer-a"]),
        deployment: phase(
          "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee",
          "ffffffff-ffff-4fff-8fff-ffffffffffff",
        ),
      },
      {
        phase: "f",
        target,
        deployment: phase(
          "11111111-1111-4111-8111-111111111111",
          "22222222-2222-4222-8222-222222222222",
        ),
      },
    ],
  });
  const history = historicalSelectionRouting(selected.history);
  assertSelectionEvidence(history, current);
  const directory = await temporary("fortipi-verify-selection-");
  const ownerDir = resolve(directory, "ownership"),
    custodyDir = resolve(directory, "custody");
  const ownerPath = resolve(ownerDir, "selection-ownership.json"),
    custodyPath = resolve(custodyDir, "selection-custody.json"),
    out = resolve(directory, "deployment.json"),
    cliPath = `${out}.cli.json`,
    selectionPath = resolve(directory, "selection.json");
  const blockIntent = fault === "intent" || fault === "observation-and-intent";
  t.after(async () => {
    if (blockIntent || fault === "complete-write") await chmod(ownerDir, 0o700);
    await rm(directory, { recursive: true, force: true });
  });
  const cli = { version: current.workerVersionId, synthetic: true };
  await saveJson(
    out,
    fault === "deployment-mismatch"
      ? { ...current, checkedAt: new Date(f.currentTime("initial") + 1).toISOString() }
      : current,
  );
  if (fault !== "missing-cli")
    await writeFile(cliPath, JSON.stringify({ ...cli, synthetic: fault !== "cli-mismatch" }), {
      mode: 0o400,
    });
  const providerOutputs = await Promise.all(
    [out, ...(fault === "missing-cli" ? [] : [cliPath])].map(async (path) => ({
      path,
      inode: (await stat(path)).ino,
      bytes: await readFile(path),
    })),
  );
  if (fault === "selection-path") await mkdir(selectionPath);
  const key = "synthetic-selection-fixture-value",
    roles = new RoleContext(current.origin, key);
  const refusedRead = new Error("controlled selection read refusal");
  const snapshots: { owner: unknown; custody: unknown }[] = [];
  const save = SelectionJournal.prototype.save;
  const tracedSave = t.mock.method(
    SelectionJournal.prototype,
    "save",
    async function (this: SelectionJournal) {
      if (this.ownership.body.setupStage === "complete") {
        assert.deepEqual(object(await readJson(selectionPath)).history, history);
        assert.deepEqual(await readJson(out), current);
        assert.deepEqual(await readJson(cliPath), cli);
        if (fault === "complete-write") await chmod(ownerDir, 0o500);
      }
      await save.call(this);
      snapshots.push({ owner: await readJson(ownerPath), custody: await readJson(custodyPath) });
      if (fault === "observation-and-intent" && this.ownership.body.setupFailure)
        await chmod(ownerDir, 0o500);
    },
  );
  roles.readWorkspaceFile = selected.port.readWorkspaceFile;
  roles.call = async (input) => {
    const result = await selected.port.call(input);
    if (input.operationId === "describeWorkspace") {
      if (fault === "intent") await chmod(ownerDir, 0o500);
      if (fault === "observation" || fault === "observation-and-intent") throw refusedRead;
    }
    return result;
  };
  t.mock.timers.enable({ apis: ["Date"], now: f.currentTime("initial") });
  try {
    const run = runSelectionVerification(state, {
      directory,
      out,
      current,
      cli,
      history,
      roles,
      key,
    });
    if (fault === "intent" || fault === "complete-write")
      await assert.rejects(run, /Selection journal operation unavailable/);
    else if (fault === "observation" || fault === "observation-and-intent")
      await assert.rejects(run, (error) => error === refusedRead);
    else if (fault === "stale-observation")
      await assert.rejects(
        run,
        /Verify selection journal times out of order or outside initial job window/,
      );
    else if (fault === "deployment-mismatch" || fault === "cli-mismatch")
      await assert.rejects(run, /output differs from provider checkpoint/);
    else if (fault === "missing-cli") await assert.rejects(run, { code: "ENOENT" });
    else if (fault === "selection-path") await assert.rejects(run, { code: "EEXIST" });
    else await run;
  } finally {
    tracedSave.mock.restore();
    t.mock.timers.reset();
  }
  assert.deepEqual(selected.ledger, selectionReadLedger);
  const first = snapshots[0];
  assert.ok(first);
  assertSelectionOwnership(first.owner);
  assert.equal(first.owner.body.setupStage, "verify-selection");
  assert.equal(first.owner.body.cleanupIntentAt, undefined);
  assert.equal(first.owner.body.cleanup, undefined);
  for (const { owner, custody } of snapshots) {
    assertSelectionOwnership(owner);
    assert.equal(owner.body.mode, "verify-existing");
    assert.equal(owner.jobId, initialJob.job.id);
    assert.deepEqual(owner.producer, initialJob.producer);
    assert.deepEqual(owner.body.issuanceDeployment, current);
    assert.deepEqual(owner.body.executorIds, history.executorIds);
    assert.notEqual(owner.body.agentRequestId, history.resources?.agentRequestId);
    assert.notEqual(owner.body.workspaceRequestId, history.resources?.workspaceRequestId);
    for (const key of [
      "phases",
      "stages",
      "jobs",
      "admissions",
      "exports",
      "executorRevocations",
    ] as const)
      assert.deepEqual(owner.body[key], []);
    assert.deepEqual(object(custody).body, { roles: {} });
  }
  const owned = await readJson(ownerPath);
  assertSelectionOwnership(owned);
  if (fault)
    assert.ok(snapshots.every(({ owner }) => object(object(owner).body).setupStage !== "complete"));
  for (const { path, inode, bytes } of providerOutputs) {
    assert.equal((await stat(path)).ino, inode);
    assert.deepEqual(await readFile(path), bytes);
  }
  for (const path of [ownerPath, custodyPath]) assert.equal((await stat(path)).mode & 0o777, 0o600);
  return {
    f,
    directory,
    ownerDir,
    custodyDir,
    ownerPath,
    custodyPath,
    owned,
    performed,
    current,
    initialJob,
    history,
    target,
  };
}

test("failed verify cleanup intent cannot publish a projection or selection success", async (t) => {
  const { directory, owned } = await verifySelectionFixture(t, "intent");
  assert.equal(owned.body.cleanupIntentAt, undefined);
  assert.equal(owned.body.cleanup, undefined);
  await assert.rejects(stat(resolve(directory, "selection.json")), { code: "ENOENT" });
  const diagnostic = object(
    await readJson(resolve(directory, "diagnostic/selection-journal-failure.json")),
  );
  assert.equal(object(diagnostic.body).journalStep, "persist-ownership");
});

test("a failed verify observation retains its diagnostic and persists no-effect cleanup without success", async (t) => {
  const { directory, owned, current } = await verifySelectionFixture(t, "observation");
  assert.equal(owned.body.setupFailure?.stage, "verify-selection");
  assert.equal(owned.body.setupFailure?.step, "verify-final-workspace");
  assert.ok(owned.body.cleanupIntentAt);
  assert.equal(owned.body.cleanup?.state, "complete");
  assert.deepEqual(owned.body.cleanup?.finalDeployment, current);
  await assert.rejects(stat(resolve(directory, "selection.json")), { code: "ENOENT" });
});

test("verify keeps a primary observation refusal when intent persistence also fails", async (t) => {
  const { directory, owned } = await verifySelectionFixture(t, "observation-and-intent");
  assert.equal(owned.body.cleanupIntentAt, undefined);
  assert.equal(owned.body.setupFailure?.stage, "verify-selection");
  assert.equal(owned.body.setupFailure?.step, "verify-final-workspace");
  const diagnostic = object(
    await readJson(resolve(directory, "diagnostic/selection-journal-failure.json")),
  );
  assert.equal(object(diagnostic.body).journalStep, "persist-ownership");
  await assert.rejects(stat(resolve(directory, "selection.json")), { code: "ENOENT" });
});

test("local verify refuses an observation before the authenticated initial job", async (t) => {
  const { directory, owned } = await verifySelectionFixture(t, "stale-observation");
  assert.equal(owned.body.setupFailure?.stage, "cleanup");
  assert.equal(owned.body.cleanupIntentAt, undefined);
  await assert.rejects(stat(resolve(directory, "selection.json")), { code: "ENOENT" });
});

test("verify reuses exact provider outputs and persists selection before saving complete", async (t) => {
  const { directory, owned } = await verifySelectionFixture(t);
  assert.equal(owned.body.setupStage, "complete");
  assert.ok((await stat(resolve(directory, "selection.json"))).isFile());
});

for (const fault of [
  "deployment-mismatch",
  "cli-mismatch",
  "missing-cli",
  "selection-path",
  "complete-write",
] as const) {
  test(`verify finalization refuses ${fault} without publishing completion`, async (t) => {
    const { directory, owned } = await verifySelectionFixture(t, fault);
    assert.equal(owned.body.setupStage, "finalize");
    if (fault === "complete-write") {
      const diagnostic = object(
        await readJson(resolve(directory, "diagnostic/selection-journal-failure.json")),
      );
      assert.equal(object(diagnostic.body).stage, "finalize");
      assert.equal(object(diagnostic.body).journalStep, "persist-ownership");
    } else {
      assert.equal(owned.body.setupFailure?.stage, "finalize");
      assert.equal(owned.body.setupFailure?.step, "enter-stage");
    }
    const selectionPath = resolve(directory, "selection.json");
    if (fault === "selection-path") assert.ok((await stat(selectionPath)).isDirectory());
    else await assert.rejects(stat(selectionPath), { code: "ENOENT" });
  });
}

test("file-backed verify journal, independent cleanup and operate require exact current no-effect lineage", async (t) => {
  const {
    f,
    directory,
    ownerDir,
    custodyDir,
    ownerPath,
    custodyPath,
    owned,
    performed,
    current,
    initialJob,
    history,
    target,
  } = await verifySelectionFixture(t);
  assert.equal(owned.body.setupStage, "complete");
  assert.ok(owned.body.cleanupIntentAt);
  const expected = {
    schemaVersion: 1,
    state: "complete",
    roles: [
      "writer",
      "peer-a",
      "peer-b",
      ...[
        "preferred-a",
        "preferred-b",
        "override-a",
        "stale-revision",
        "stale-executor",
        "expired-grant",
      ].flatMap((name) => [`${name}-client`, `${name}-export`]),
    ].map((name) => ({ name, state: "not-issued" })),
    stages: [],
    jobs: [],
    admissions: [],
    executors: [],
    finalDeployment: current,
  };
  assert.deepEqual(owned.body.cleanup, expected);
  const selection = object(await readJson(resolve(directory, "selection.json")));
  assert.deepEqual(selection.history, history);
  assert.equal(object(selection.observation).schemaVersion, 1);
  assert.equal(object(selection.observation).providerDeploymentId, current.deploymentId);
  assert.equal(object(selection.observation).casesSha256, sha256(canonicalJson(history.cases)));
  const ownership = await f.addCurrent("selection-ownership", "initial", ownerDir);
  const custody = await f.addCurrent("selection-custody", "initial", custodyDir);
  const savedCustody = object(await readJson(custodyPath));
  f.context.job = "cleanup";
  f.activeJob("live-device-cleanup");
  const cleanupInput = { loaded: f.input.loaded, context: f.context, target, ownership, custody };
  const output = resolve(directory, "cleanup");
  const cleanupPath = resolve(output, "selection-cleanup.json");
  const cleanup = (update: Partial<typeof cleanupInput> = {}) =>
    cleanupVerifySelection({ ...cleanupInput, ...update, out: output }, f.productionRequest());
  const initialDirectory = resolve(directory, "public-initial");
  const publicInitial = async ({
    deployment = current,
    payload = deployment,
    jobId = initialJob.job.id,
    runAttempt = initialJob.producer.runAttempt,
  }: {
    deployment?: DeploymentIdentity;
    payload?: DeploymentIdentity;
    jobId?: number;
    runAttempt?: number;
  } = {}) => {
    const records = {
      "deployment.json": payload,
      "deployment.cli.json": await readJson(resolve(directory, "deployment.json.cli.json")),
      "ownership.json": { state: "ready" },
      "seed.json": { schemaVersion: 1, seed: {} },
      "selection.json": selection,
    };
    for (const [path, contents] of Object.entries(records))
      await saveJson(resolve(initialDirectory, path), contents, false);
    await saveJson(
      resolve(initialDirectory, "device-initial.json"),
      {
        schemaVersion: 1,
        phase: "initial",
        mode: "verify-existing",
        sourceCommit: current.sourceCommit,
        candidateSha256: current.candidateSha256,
        scope: owned.scope,
        producer: { ...initialJob.producer, runAttempt },
        jobId,
        deployment,
        checkedAt: initialJob.checkedAt,
        files: (await inventory(initialDirectory)).filter(
          (file) => file.path !== "device-initial.json",
        ),
        cutover: phaseCutoverReceipt(
          f.input.loaded.candidate,
          current.candidateSha256,
          current.workerName,
        ),
      },
      false,
    );
    return f.addCurrent("deployment-initial", "initial", initialDirectory, runAttempt);
  };
  t.mock.timers.enable({ apis: ["Date"], now: f.currentTime("cleanup") });
  try {
    await assert.rejects(cleanup(), /One exact phase artifact required/);
    await assert.rejects(stat(output), { code: "ENOENT" });
    const otherAttempt = await publicInitial({ runAttempt: 2 });
    await assert.rejects(cleanup(), /One exact phase artifact required/);
    await assert.rejects(stat(output), { code: "ENOENT" });
    f.forgetArtifact(otherAttempt);
    const mismatch = {
      ...current,
      checkedAt: new Date(Date.parse(current.checkedAt) + 1).toISOString(),
    };
    for (const change of [{ deployment: mismatch, payload: current }, { payload: mismatch }]) {
      const mismatched = await publicInitial(change);
      const readsBefore = f.counts().originalReads;
      await assert.rejects(cleanup(), /deployment differs from authenticated initial artifact/);
      assert.equal(
        f.counts().originalReads,
        readsBefore + 6,
        "Exact comparison after ZIP authentication",
      );
      await assert.rejects(stat(output), { code: "ENOENT" });
      f.forgetArtifact(mismatched);
    }
    const wrongJob = await publicInitial({ jobId: initialJob.job.id + 1 });
    await assert.rejects(cleanup(), /Device phase evidence unavailable/);
    await assert.rejects(stat(output), { code: "ENOENT" });
    f.forgetArtifact(wrongJob);
    const exactInitial = await publicInitial();
    const { loaded, context } = cleanupInput;
    const request = f.productionRequest();
    const anchor = await authorizeCurrentDeviceJob({ loaded, context }, request);
    await assertLateVerifyJobRefusal(f, "reference-lookup", "replace", async () => {
      const ownership = await findReference(
        "selection-ownership",
        loaded,
        context,
        undefined,
        false,
        request,
      );
      const custody = await findReference(
        "selection-custody",
        loaded,
        context,
        undefined,
        false,
        request,
      );
      await cleanupVerifySelection(
        { ...cleanupInput, ownership, custody, out: output },
        request,
        anchor,
      );
    });
    await assert.rejects(stat(output), { code: "ENOENT" });
    for (const after of [custody, exactInitial]) {
      await assertLateVerifyJobRefusal(f, after, "replace", cleanup);
      await assert.rejects(stat(output), { code: "ENOENT" });
    }
    const readsBefore = f.counts().originalReads;
    await cleanup();
    assert.equal(f.counts().originalReads, readsBefore + 6, "Two production ZIP reads per archive");
  } finally {
    t.mock.timers.reset();
  }
  const result = object(await readJson(cleanupPath));
  assert.equal((await stat(cleanupPath)).mode & 0o777, 0o600);
  assert.equal(result.jobId, 91);
  assert.deepEqual(result.ownership, ownership);
  assert.deepEqual(result.custody, custody);
  assert.deepEqual(result.body, expected);

  const faultArchive = async (prefix: string, value: unknown) => {
    const scratch = await temporary("fortipi-verify-selection-fault-");
    t.after(() => rm(scratch, { recursive: true, force: true }));
    await saveJson(resolve(scratch, `${prefix}.json`), value);
    return f.addCurrent(prefix, prefix === "selection-cleanup" ? "cleanup" : "initial", scratch);
  };
  assertSelectionOwnership(performed);
  assert.deepEqual(
    performed.body.executorRevocations.map((row) => row.target.executorId),
    history.executorIds,
  );
  for (const executorRevocations of [[], [...performed.body.executorRevocations].reverse()])
    assert.throws(() =>
      assertSelectionOwnership({ ...performed, body: { ...performed.body, executorRevocations } }),
    );
  for (const shape of [
    { setupAttempts: [] },
    { setupStage: "create-conversations", setupStep: "enter-stage" },
    { nativeClosure: "closed" },
    ...(["phases", "stages", "jobs", "admissions", "exports"] as const).map((field) => ({
      [field]: [{}],
    })),
    { roles: [...owned.body.roles].reverse() },
  ])
    assert.throws(() => assertSelectionOwnership({ ...owned, body: { ...owned.body, ...shape } }));
  const noIntent = structuredClone(owned);
  noIntent.body.setupStage = "verify-selection";
  noIntent.body.setupStep = "enter-stage";
  delete noIntent.body.cleanup;
  delete noIntent.body.cleanupIntentAt;
  assertSelectionOwnership(noIntent);
  const badOwners = [
    await faultArchive("selection-ownership", { ...performed, checkedAt: owned.checkedAt }),
    await faultArchive("selection-ownership", { ...owned, jobId: 888 }),
    await faultArchive("selection-ownership", {
      ...owned,
      body: { ...owned.body, executorRevocations: performed.body.executorRevocations },
    }),
    await faultArchive("selection-ownership", {
      ...owned,
      body: {
        ...owned.body,
        roles: [
          { ...owned.body.roles[0], custodySha256: sha256("unowned") },
          ...owned.body.roles.slice(1),
        ],
      },
    }),
    await faultArchive("selection-ownership", noIntent),
  ];
  const badCustodies = [
    await faultArchive("selection-custody", {
      ...savedCustody,
      body: { roles: { writer: { unexpected: true } } },
    }),
    await faultArchive("selection-custody", {
      ...savedCustody,
      checkedAt: new Date(f.currentTime("initial") + 1).toISOString(),
    }),
  ];
  const deniedOutput = resolve(directory, "denied");
  const failedFinalization = structuredClone(owned);
  failedFinalization.body.setupStage = "finalize";
  failedFinalization.body.setupStep = "enter-stage";
  failedFinalization.body.setupFailure = selectionSetupFailure("finalize", new Error());
  assertSelectionOwnership(failedFinalization);
  const finalizeOwnership = await faultArchive("selection-ownership", failedFinalization);
  await assert.rejects(
    cleanupVerifySelection(
      { ...cleanupInput, ownership: finalizeOwnership, out: deniedOutput },
      f.productionRequest(),
    ),
    /Successful verify initial journal incomplete/,
  );
  await assert.rejects(stat(deniedOutput), { code: "ENOENT" });
  const at = (ms: number) => new Date(ms).toISOString();
  assert.ok(initialJob.job.completedAt);
  const alterObservation = (ms: number) => {
    const issuanceDeployment = { ...current, checkedAt: at(ms) };
    return { issuanceDeployment, cleanup: { ...expected, finalDeployment: issuanceDeployment } };
  };
  for (const change of [
    alterObservation(Date.parse(initialJob.job.startedAt) - 1),
    alterObservation(owned.body.createdAt + 1),
    { createdAt: Date.parse(initialJob.job.startedAt) - 1 },
    { cleanupIntentAt: at(owned.body.createdAt - 1) },
    { cleanupIntentAt: at(Date.parse(owned.checkedAt) + 1) },
    { cleanupIntentAt: at(Date.parse(initialJob.job.completedAt) + 1) },
  ]) {
    const badTime = { ...owned, body: { ...owned.body, ...change } };
    const ownership = await faultArchive("selection-ownership", badTime);
    await assert.rejects(
      cleanupVerifySelection(
        { ...cleanupInput, ownership, out: deniedOutput },
        f.productionRequest(),
      ),
      /Verify selection journal times out of order or outside initial job window/,
    );
    await assert.rejects(stat(deniedOutput), { code: "ENOENT" });
  }
  for (const update of [
    ...badOwners.map((ownership) => ({ ownership })),
    ...badCustodies.map((custody) => ({ custody })),
  ]) {
    await assert.rejects(
      cleanupVerifySelection(
        { ...cleanupInput, ...update, out: deniedOutput },
        f.productionRequest(),
      ),
    );
    await assert.rejects(stat(deniedOutput), { code: "ENOENT" });
  }
  f.activeJob("operate");
  f.context.job = "operate";
  const reference = await f.addCurrent("selection-cleanup", "cleanup", output);
  const operate = {
    loaded: f.input.loaded,
    context: f.context,
    reference,
    initialJob,
    initialDeployment: current,
    history,
  };
  const consume = (override: Partial<typeof operate> = {}) =>
    authenticateVerifySelectionAttempt({ ...operate, ...override }, f.productionRequest());
  await consume();
  for (const after of [reference, custody])
    for (const change of ["stop", "replace"] as const) {
      const reads = f.counts().originalReads;
      await assertLateVerifyJobRefusal(f, after, change, consume);
      if (after === reference && change === "stop")
        assert.equal(f.counts().originalReads, reads + 2, "Only the cleanup ZIP was read");
    }
  for (const [key, refs] of [
    ["ownership", badOwners],
    ["custody", badCustodies],
  ] as const)
    for (const ref of refs)
      await assert.rejects(
        consume({
          reference: await faultArchive("selection-cleanup", { ...result, [key]: ref }),
        }),
      );
  await assert.rejects(consume({ history: { ...history, executorIds: ["foreign-a", "peer-b"] } }));
  await assert.rejects(
    consume({ initialJob: { ...initialJob, job: { ...initialJob.job, id: 888 } } }),
  );
  await assert.rejects(
    consume({
      initialDeployment: {
        ...current,
        checkedAt: new Date(f.currentTime("initial") + 1).toISOString(),
      },
    }),
  );
  const unexpectedRole = { ...expected.roles[0], receipt: { state: "complete" } };
  await assert.rejects(
    consume({
      reference: await faultArchive("selection-cleanup", {
        ...result,
        body: { ...expected, roles: [unexpectedRole, ...expected.roles.slice(1)] },
      }),
    }),
  );
  for (const job of ["cleanup", "operate"] as const) {
    const context = f.rerun(job);
    const request = f.productionRequest();
    const active = await authorizeCurrentDeviceJob({ loaded: f.input.loaded, context }, request);
    assert.deepEqual(active.producer, { ...f.producer, runAttempt: 2 });
    assert.equal(active.job.name, jobNames[job]);
    assert.equal(active.job.id, rerunJobIds[job]);
    assert.equal(active.job.completedAt, null);
    const before = f.artifactAccess();
    await assert.rejects(
      job === "cleanup"
        ? cleanupVerifySelection({ ...cleanupInput, context, out: deniedOutput }, request)
        : authenticateVerifySelectionAttempt({ ...operate, context }, request),
      /Device phase evidence unavailable/,
    );
    assert.deepEqual(f.artifactAccess(), before, `${job} must refuse before any artifact read`);
    await assert.rejects(stat(deniedOutput), { code: "ENOENT" });
  }
  assert.deepEqual(await readJson(ownerPath), owned);
  assert.deepEqual(await readJson(custodyPath), savedCustody);
  assert.deepEqual(await readJson(cleanupPath), result);
});

test("rerun transport retains the completed prior attempt and its original ZIP", async (t) => {
  const { f, ownerDir, ownerPath, owned } = await verifySelectionFixture(t);
  const reference = await f.addCurrent("selection-ownership", "initial", ownerDir);
  const request = f.productionRequest();
  const run = `/repos/${REPOSITORY}/actions/runs/${reference.runId}`;
  for (const job of ["cleanup", "operate"] as const) {
    f.rerun(job);
    const latest = object(await request(run));
    assert.equal(latest.run_attempt, 2);
    assert.equal(latest.status, "in_progress");
    assert.deepEqual(await request(`${run}/attempts/2`), latest);
    const active = object(await request(`${run}/attempts/2/jobs?per_page=100&page=1`));
    assert.ok(Array.isArray(active.jobs));
    const row = object(active.jobs.find((entry) => object(entry).name === jobNames[job]));
    assert.equal(row.id, rerunJobIds[job]);
    assert.equal(row.status, "in_progress");
    assert.equal(row.conclusion, null);
  }
  const prior = object(await request(`${run}/attempts/1`));
  assert.equal(prior.run_attempt, 1);
  assert.equal(prior.status, "completed");
  assert.equal(prior.conclusion, "success");
  const completed = object(await request(`${run}/attempts/1/jobs?per_page=100&page=1`));
  assert.ok(Array.isArray(completed.jobs));
  for (const [name, id] of [
    [jobNames.initial, owned.jobId],
    [jobNames.cleanup, 91],
  ] as const) {
    const row = object(completed.jobs.find((entry) => object(entry).name === name));
    assert.equal(row.id, id);
    assert.equal(row.status, "completed");
    assert.equal(row.conclusion, "success");
  }
  const metadata = object(
    await request(`/repos/${REPOSITORY}/actions/artifacts/${reference.artifactId}`),
  );
  assert.equal(metadata.name, reference.artifactName);
  assert.equal(metadata.digest, reference.artifactDigest);
  assert.deepEqual(
    await request.verifyArtifact(reference, "selection-ownership.json"),
    await readFile(ownerPath),
  );
});

test("failed and cancelled verify initial jobs project matching no-effect cleanup without a public artifact", async (t) => {
  const { f, directory, ownerDir, custodyDir, owned, target } = await verifySelectionFixture(
    t,
    "observation",
  );
  const ownership = await f.addCurrent("selection-ownership", "initial", ownerDir);
  const custody = await f.addCurrent("selection-custody", "initial", custodyDir);
  f.context.job = "cleanup";
  f.activeJob("live-device-cleanup");
  const publish = (out: string) =>
    cleanupVerifySelection(
      { loaded: f.input.loaded, context: f.context, target, ownership, custody, out },
      f.productionRequest(),
    );
  for (const conclusion of ["failure", "cancelled"] as const) {
    f.initialConclusion(conclusion);
    const listed = f.counts().activeArtifactListings;
    if (conclusion === "failure") {
      const denied = resolve(directory, "stopped-cleanup");
      await assertLateVerifyJobRefusal(f, custody, "stop", () => publish(denied));
      await assert.rejects(stat(denied), { code: "ENOENT" });
    }
    const out = resolve(directory, conclusion);
    await publish(out);
    assert.equal(
      f.counts().activeArtifactListings,
      listed,
      "No public initial lookup for a failed or cancelled job",
    );
    const artifact = object(await readJson(resolve(out, "selection-cleanup.json")));
    assert.deepEqual(artifact.body, owned.body.cleanup);
    assert.deepEqual(artifact.ownership, ownership);
    assert.deepEqual(artifact.custody, custody);
  }
});

for (const operation of ["deploy", "recover"] as const) {
  test(`performed ${operation} observation joins only authenticated current role and cleanup lineage`, async (t) => {
    const f = await fixture(t, "cleanup");
    f.context.operation = operation;
    const rawJob = f.currentInitial;
    assert.ok(rawJob);
    const checkedAt = new Date(f.currentTime("initial")).toISOString();
    const initialJob: DeviceJobObservation = {
      producer: f.producer,
      checkedAt,
      job: {
        id: rawJob.id,
        name: rawJob.name,
        runnerId: rawJob.runner_id,
        runnerName: rawJob.runner_name,
        labels: rawJob.labels,
        startedAt: rawJob.started_at,
        completedAt: rawJob.completed_at,
      },
    };
    const operator = object(
      await readJson(
        resolve(repository, "packages/fortipi-cli/templates/operator-config.example.json"),
      ),
    );
    const configuration = object(operator.runtime) as unknown as Configuration;
    const { loaded } = f.input;
    const workerVersionId = "11111111-1111-4111-8111-111111111111";
    const deployment = {
      ...f.input.deployment,
      checkedAt,
      workerVersionId,
      deploymentId: "55555555-5555-4555-8555-555555555555",
      versions: [{ versionId: workerVersionId, percentage: 100 }],
      runtimeConfigSha256: sha256(canonicalJson(configuration)),
      publicConfigurationVersion: configuration.version,
    };
    operator.deployment = {
      ...object(operator.deployment),
      name: deployment.workerName,
      origin: deployment.origin,
    };
    const target: TargetDescriptor = {
      schemaVersion: 1,
      backend: "free",
      accountBindingSha256: deployment.accountBindingSha256,
      operator,
    };
    const cutover = phaseCutoverReceipt(loaded.candidate, loaded.hash, deployment.workerName);
    const phaseDeployment = (workerVersionId: string, deploymentId: string) => ({
      ...deployment,
      workerVersionId,
      deploymentId,
      versions: [{ versionId: workerVersionId, percentage: 100 }],
    });
    const recovered = async () => {
      const authority = await fixtureIntent(loaded.candidate, target, loaded.hash, f.producer);
      const { intent } = authority;
      intent.producerJobId = initialJob.job.id;
      const ownership = createSelectionOwnership({ loaded, target, job: initialJob }, [
        "peer-a",
        "peer-b",
      ]);
      const body = ownership.body;
      const [executorA, executorB] = body.executorRevocations;
      assert.ok(executorA && executorB);
      intent.requests.selection = {
        executorIds: body.executorIds,
        conversationRequestIds: body.conversationRequestIds,
        roles: body.roles.map(({ name, mintRequestId, revokeRequestId }) => ({
          name,
          mintRequestId,
          revokeRequestId,
        })),
        executorRevocations: [executorA.requestId, executorB.requestId],
      };
      const phaseATarget = selectionTarget(target, body.executorIds);
      intent.selection = {
        executorIds: body.executorIds,
        phaseATarget,
        phaseATargetSha256: sha256(canonicalJson(phaseATarget)),
      };
      return fixtureTerminalReceipt(authority, deployment, {
        binding: sha256("binding"),
        ordinaryWranglerSha256: deployment.configSha256,
        providerConfigSha256: sha256("provider config"),
        providerVersionSha256: sha256("provider version"),
      });
    };
    const recovery = operation === "recover" ? await recovered() : undefined;
    const control = recovery ? { recovery } : { cutover };
    const selected = await performedSelectionFixture({
      loaded,
      initialJob,
      control,
      configuration,
      phases: [
        {
          phase: "a",
          target: selectionTarget(target, ["peer-a", "peer-b"]),
          deployment:
            recovery?.phases.a ??
            phaseDeployment(cutover.after.workerVersionId, cutover.after.deploymentId),
        },
        {
          phase: "b",
          target: selectionTarget(target, ["peer-b", "peer-a"]),
          deployment:
            recovery?.phases.b ??
            phaseDeployment(
              "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee",
              "ffffffff-ffff-4fff-8fff-ffffffffffff",
            ),
        },
        { phase: "f", target, deployment },
      ],
    });
    const root = await temporary("fortipi-selection-observation-");
    t.after(() => rm(root, { recursive: true, force: true }));
    const observe = () =>
      verifyExistingSelectionReadOnly(selected.port, deployment, selected.history);
    t.mock.timers.enable({ apis: ["Date"], now: f.currentTime("initial") });
    const observation = await observe();
    assert.deepEqual(selected.ledger, selectionReadLedger);
    const first = selected.history.cases[0];
    assert.ok(
      first?.job?.state === "completed" && first.job.evidence.kind === "committed" && first.receipt,
    );
    assert.equal(first.expected.mode, "explicit");
    assert.deepEqual(first.expected.ranked, [...selected.history.executorIds].reverse());
    assert.deepEqual(first.calls.arguments.target, first.selected);
    assert.deepEqual(observation.cases[0], {
      name: "preferred-a",
      conversationId: first.conversationId,
      taskId: first.task.taskId,
      before: first.before.files,
      after: first.after.files,
      jobId: first.job.jobId,
      receiptSha256: sha256(canonicalJson(first.job.evidence.receipt)),
    });
    assert.equal(object(observation.cases[3]).refusal, "Workspace base changed");
    assert.deepEqual(
      selected.replayCursors.map(({ after }) => after),
      [0, 0, 0, 0, 100, 0, 0],
    );
    for (const [fault, last] of [
      ["receipt", "replayEvents"],
      ["file", "readWorkspaceFile"],
    ] as const) {
      selected.readFault[fault] = true;
      const offset = selected.ledger.length;
      await assert.rejects(observe());
      const reads = selected.ledger.slice(offset);
      assert.equal(reads.at(-1), last);
      assert.deepEqual(reads, selectionReadLedger.slice(0, reads.length));
      selected.readFault[fault] = false;
    }
    for (const fault of ["admission", "approval", "job", "terminal", "limit"] as const) {
      selected.readFault.replay = fault;
      const offset = selected.ledger.length;
      const replayOffset = selected.replayCursors.length;
      const result = observe();
      if (fault === "limit")
        await assert.rejects(result, /Selection replay limit exceeded before closure/);
      else if (fault === "approval" || fault === "job")
        await assert.rejects(result, /Refusal acquired work/);
      else await assert.rejects(result);
      assert.deepEqual(selected.ledger.slice(offset), [
        "getConfiguration",
        ...[0, 1, 2, 3].flatMap(selectionCaseReads),
        ...Array.from({ length: fault === "limit" ? 8 : 0 }, () => "replayEvents"),
      ]);
      assert.deepEqual(
        selected.replayCursors.slice(replayOffset + 3).map(({ after }) => after),
        fault === "limit" ? Array.from({ length: 10 }, (_, index) => index * 100) : [0, 100],
      );
      delete selected.readFault.replay;
    }
    t.mock.timers.reset();
    const archiveInitial = async (
      history: SelectionEvidence,
      claim: unknown = observation,
      mode: "perform" | "verify-existing" = "perform",
      identity = deployment,
    ) => {
      const directory = resolve(root, "initial", mode);
      for (const [path, value] of Object.entries({
        "deployment.json": identity,
        "deployment.cli.json": {},
        "seed.json": {},
        "ownership.json": {},
        "selection.json": { history, observation: claim },
      }))
        await saveJson(resolve(directory, path), value, false);
      await saveJson(
        resolve(directory, "device-initial.json"),
        {
          schemaVersion: 1,
          phase: "initial",
          mode,
          sourceCommit: identity.sourceCommit,
          candidateSha256: identity.candidateSha256,
          scope: loaded.candidate.scope,
          producer: initialJob.producer,
          jobId: initialJob.job.id,
          checkedAt: identity.checkedAt,
          deployment: identity,
          files: (await inventory(directory)).filter((file) => file.path !== "device-initial.json"),
          ...(mode === "perform"
            ? {
                custody: {
                  reference: f.selectionInput.custody,
                  record: {
                    path: "custody.json",
                    size: f.cipherBytes.length,
                    sha256: sha256(f.cipherBytes),
                    mode: 0o600,
                  },
                },
              }
            : {}),
          ...control,
        },
        false,
      );
      const reference = await f.addCurrent("deployment-initial", "initial", directory);
      return readDevicePhaseArtifact(
        {
          loaded,
          phase: "initial",
          mode,
          reference,
          context: { mode: "current", current: f.context },
          deployment: identity,
          expectedLinks: {},
        },
        f.productionRequest(),
      );
    };
    const archive = async (kind: "ownership" | "custody" | "cleanup", value: unknown) => {
      const directory = resolve(root, kind);
      await saveJson(resolve(directory, `selection-${kind}.json`), value, false);
      return f.addCurrent(
        `selection-${kind}`,
        kind === "cleanup" ? "cleanup" : "initial",
        directory,
      );
    };
    const ownership = await archive("ownership", selected.owned);
    const custody = await archive("custody", selected.custody);
    const cleanup = (body: SelectionCleanup, refs = { ownership, custody }) =>
      archive("cleanup", {
        schemaVersion: 1,
        sourceCommit: loaded.candidate.sourceCommit,
        candidateSha256: loaded.hash,
        scope: loaded.candidate.scope,
        producer: f.producer,
        jobId: 91,
        checkedAt: new Date(f.currentTime("cleanup")).toISOString(),
        ...refs,
        body,
      });
    const initial = await archiveInitial(selected.history);
    const reference = await cleanup(selected.cleanup);
    const consume = (archive = initial, cleaned = reference, expected = deployment) =>
      authenticateCurrentSelectionAttempt(
        {
          loaded,
          context: f.context,
          initial: archive,
          deployment: expected,
          reference: cleaned,
        },
        f.productionRequest(),
      );
    const postCanary = phaseDeployment(
      "66666666-6666-4666-8666-666666666666",
      "77777777-7777-4777-8777-777777777777",
    );
    const beforeRetention = [...selected.ledger];
    const retained = await performedCanaryRetentionFixture(
      resolve(root, "canary"),
      loaded,
      f.producer,
      deployment,
      postCanary,
    );
    assert.deepEqual(retained.performedPredecessor, deployment);
    assert.equal(retained.evidence, undefined);
    const predecessor = retained.performedPredecessor;
    assert.ok(predecessor);
    assert.deepEqual((await consume(initial, reference, predecessor)).observation, observation);
    assert.deepEqual((await consume()).history, selected.history);
    await assert.rejects(consume(initial, reference, postCanary));
    assert.deepEqual(selected.ledger, beforeRetention, "Operate does not use the application port");
    if (operation === "deploy") {
      f.context.operation = "verify";
      try {
        const directory = resolve(root, "independent"),
          out = resolve(directory, "deployment.json");
        const cli = { workerVersionId: postCanary.workerVersionId };
        await saveJson(out, postCanary);
        await saveJson(`${out}.cli.json`, cli);
        const key = "synthetic-independent-selection-fixture";
        const roles = new RoleContext(postCanary.origin, key);
        roles.call = selected.port.call;
        roles.readWorkspaceFile = selected.port.readWorkspaceFile;
        t.mock.timers.enable({ apis: ["Date"], now: f.currentTime("initial") });
        try {
          await runSelectionVerification(
            { loaded, target, job: initialJob },
            {
              directory,
              out,
              current: postCanary,
              cli,
              history: selected.history,
              roles,
              key,
            },
          );
        } finally {
          t.mock.timers.reset();
        }
        assert.deepEqual(selected.ledger.slice(beforeRetention.length), selectionReadLedger);
        const statement = object(await readJson(resolve(directory, "selection.json")));
        assert.deepEqual(statement.history, selected.history);
        assert.equal(object(statement.observation).providerDeploymentId, postCanary.deploymentId);
        const verified = await archiveInitial(
          selected.history,
          statement.observation,
          "verify-existing",
          postCanary,
        );
        const privateOwner = await readJson(
          resolve(directory, "ownership/selection-ownership.json"),
        );
        assertSelectionOwnership(privateOwner);
        const privateCustody = object(
          await readJson(resolve(directory, "custody/selection-custody.json")),
        );
        assert.deepEqual(privateCustody.body, { roles: {} });
        const result = privateOwner.body.cleanup;
        assert.ok(result && result.roles.every((role) => role.state === "not-issued"));
        const reference = await cleanup(result, {
          ownership: await archive("ownership", privateOwner),
          custody: await archive("custody", privateCustody),
        });
        const beforeOperate = [...selected.ledger];
        assert.deepEqual(
          (await consume(verified, reference, postCanary)).observation,
          statement.observation,
        );
        await assert.rejects(consume(verified, reference, predecessor));
        assert.deepEqual(selected.ledger, beforeOperate, "Independent operate is artifact-only");
      } finally {
        f.context.operation = operation;
      }
    }
    const readsBefore = [...selected.ledger];
    const matchingClaim = (history: SelectionEvidence) => ({
      ...observation,
      casesSha256: sha256(canonicalJson(history.cases)),
      cases: observation.cases.map((row, index) => {
        const proof = history.cases[index];
        assert.ok(proof);
        return { ...row, before: proof.before.files, after: proof.after.files };
      }),
    });
    if (operation === "deploy")
      await t.test(
        "current deploy refuses valid omitted phase-A routing without the marker",
        async () => {
          const historical = historicalSelectionRouting(selected.history);
          assertSelectionEvidence(historical, deployment);
          const unmarkedStaged = { ...selected.history };
          delete unmarkedStaged.providerCheckpoints;
          for (const history of [historical, unmarkedStaged])
            await assert.rejects(
              consume(await archiveInitial(history, matchingClaim(history))),
              /Current staged selection requires provider checkpoints/,
            );
          assert.deepEqual(selected.ledger, readsBefore);
        },
      );
    const rejectWorkspace = async (
      history: SelectionEvidence,
      message: RegExp,
      historicalAlsoRefuses = false,
    ) => {
      if (!historicalAlsoRefuses) assertSelectionEvidence(history, deployment);
      await assert.rejects(
        verifyExistingSelectionReadOnly(selected.port, deployment, history),
        message,
      );
      const accepted = consume(await archiveInitial(history, matchingClaim(history)));
      if (historicalAlsoRefuses) await assert.rejects(accepted);
      else await assert.rejects(accepted, message);
      assert.deepEqual(
        selected.ledger,
        readsBefore,
        "Workspace refusal performs no application calls",
      );
    };
    await t.test("first workspace must match the retained seed", async () => {
      const history = structuredClone(selected.history);
      const first = history.cases[0];
      assert.ok(first);
      first.before.binding.bindingVersion++;
      await rejectWorkspace(history, /First selection case must start from the retained seed/);
    });
    await t.test("a completed case requires the exact preceding workspace record", async () => {
      const history = structuredClone(selected.history);
      const [, second] = history.cases;
      assert.ok(second);
      second.before = {
        ...second.before,
        binding: { ...second.before.binding, availability: "unknown" },
      };
      await rejectWorkspace(history, /preferred-b workspace before is disconnected/);
    });
    await t.test(
      "a valid retained revision cannot replace the preceding case's after",
      async () => {
        const history = structuredClone(selected.history);
        const [, , previous, stale] = history.cases;
        assert.ok(previous && stale);
        stale.before = structuredClone(previous.before);
        stale.expected.baseRevision = stale.before.binding.revision;
        syncFixtureDispatch(stale);
        await rejectWorkspace(history, /stale-revision workspace before is disconnected/);
      },
    );
    await t.test("stale writer receipt must extend the exact base", async () => {
      const history = structuredClone(selected.history);
      const [, , previous, stale] = history.cases;
      assert.ok(previous && stale?.intervention?.kind === "revision");
      stale.intervention.receipt.baseRevision = previous.before.binding.revision;
      await rejectWorkspace(
        history,
        /stale-revision receipt does not extend its workspace base/,
        true,
      );
    });
    for (const index of [4, 5]) {
      const history = structuredClone(selected.history);
      const proof = history.cases[index];
      assert.ok(proof);
      await t.test(`${proof.name} must retain the exact before workspace`, async () => {
        proof.after = {
          ...proof.before,
          binding: { ...proof.before.binding, availability: "unknown" },
        };
        await rejectWorkspace(history, new RegExp(`${proof.name} must not advance the workspace`));
      });
    }
    const legacy = { ...object(observation) };
    delete legacy.schemaVersion;
    await assert.rejects(consume(await archiveInitial(selected.history, legacy)));
    await assert.rejects(
      consume(initial, reference, { ...deployment, deploymentId: cutover.after.deploymentId }),
    );
    const change = async (edit: (owned: typeof selected.owned) => void) => {
      const wrong = structuredClone(selected.owned);
      edit(wrong);
      const changed = await archive("ownership", wrong);
      await assert.rejects(
        consume(initial, await cleanup(selected.cleanup, { custody, ownership: changed })),
      );
    };
    await change(({ body }) => {
      const [, completed, other] = body.exports;
      assert.ok(completed && other);
      completed.conversationId = other.conversationId;
    });
    await change(({ body }) => {
      const [, completed] = body.exports;
      assert.ok(completed);
      completed.operationId = "different-operation";
    });
    for (const name of ["preferred-a-client", "preferred-a-export"]) {
      await change(({ body }) => {
        const owned = body.roles.find((role) => role.name === name);
        const grant = owned?.mint?.grants[0];
        const other = body.conversations["preferred-b"];
        assert.ok(owned && grant && other);
        grant.resources.conversationIds = [other];
        owned.mintSha256 = sha256(canonicalJson(owned.mint));
      });
    }
    await change(({ body }) => {
      const [job, other] = body.jobs;
      assert.ok(job && other);
      job.taskId = other.taskId;
    });
    await change(({ body }) => {
      body.setupStage = "finalize";
      body.setupStep = "enter-stage";
    });
    await change(({ body }) => {
      const phaseA = selected.history.phases[0];
      assert.ok(phaseA);
      body.issuanceDeployment = phaseA.deployment;
    });
    for (const otherRole of ["preferred-b-export", "preferred-a-client"]) {
      await change(({ body }) => {
        const row = body.exports[1];
        const other = body.roles.find(({ name }) => name === otherRole);
        assert.ok(row && other?.credential);
        row.exportCredential = other.credential;
      });
    }
    await change(({ body }) => {
      const row = body.exports[1];
      assert.ok(row);
      delete row.exportCredential;
    });
    for (const index of [0, 1]) {
      await change(({ body }) => {
        const stage = body.stages[index];
        assert.ok(stage?.receipt);
        stage.receipt.sourceFactId = "wrong-source-fact";
      });
    }
    await change(({ body }) => {
      body.stages.reverse();
    });
    if (recovery) {
      await change(({ body }) => {
        body.conversationRequestIds["preferred-a"] = "another-conversation-request";
      });
      await change(({ body }) => {
        const [role] = body.roles;
        assert.ok(role?.mint);
        role.mintRequestId = role.mint.requestId = "another-mint-request";
        role.mintSha256 = sha256(canonicalJson(role.mint));
      });
      await change(({ body }) => {
        const [role] = body.roles;
        assert.ok(role);
        role.revokeRequestId = "another-role-revoke-request";
      });
      await change(({ body }) => {
        const [executor] = body.executorRevocations;
        assert.ok(executor);
        executor.requestId = "another-executor-revoke-request";
      });
    }
    await change((owned) => {
      owned.jobId++;
    });
    const result = structuredClone(selected.cleanup);
    result.roles.reverse();
    await assert.rejects(consume(initial, await cleanup(result)));
    const duplicated = structuredClone(selected.cleanup);
    const [writer, peer] = duplicated.roles;
    assert.ok(writer && peer);
    writer.receipt = peer.receipt;
    const duplicateHistory = await archiveInitial({ ...selected.history, cleanup: duplicated });
    const duplicateOwnership = await archive("ownership", {
      ...selected.owned,
      body: { ...selected.owned.body, cleanup: duplicated },
    });
    await assert.rejects(
      consume(
        duplicateHistory,
        await cleanup(duplicated, { ownership: duplicateOwnership, custody }),
      ),
      /Selection revocation receipts must not be reused/,
    );
    await assert.rejects(
      consume(initial, await cleanup({ ...selected.cleanup, state: "blocked" })),
    );
    const wrongCustody = structuredClone(selected.custody);
    wrongCustody.body.roles.writer = wrongCustody.body.roles["peer-a"];
    await assert.rejects(
      consume(
        initial,
        await cleanup(selected.cleanup, {
          ownership,
          custody: await archive("custody", wrongCustody),
        }),
      ),
    );
    for (const [field, invalid] of [
      ["nonce", "A"],
      ["tag", `${Buffer.alloc(16).toString("base64url")}=`],
      ["tag", `${"A".repeat(21)}B`],
      ["ciphertext", ""],
      ["ciphertext", Buffer.alloc(65537).toString("base64url")],
    ] as const) {
      const document = structuredClone(selected.custody);
      const envelope = object(document.body.roles.writer);
      envelope[field] = invalid;
      const owned = structuredClone(selected.owned);
      const [writer] = owned.body.roles;
      assert.ok(writer);
      writer.custodySha256 = sha256(canonicalJson(envelope));
      await assert.rejects(
        consume(
          initial,
          await cleanup(selected.cleanup, {
            ownership: await archive("ownership", owned),
            custody: await archive("custody", document),
          }),
        ),
        /Invalid opaque selection custody/,
      );
    }
    for (const drift of ["target", "lease-generation", "lease-credential"] as const) {
      const history = structuredClone(selected.history);
      const execution = history.cases[0]?.job?.execution;
      assert.ok(execution && execution.target.kind === "executor");
      if (drift === "target") execution.target = { ...execution.target, generation: 2 };
      else if (drift === "lease-generation") execution.lease.executorGeneration++;
      else execution.lease.credential = { ...execution.lease.credential, grantVersion: 2 };
      assertSelectionEvidence(history, deployment);
      await assert.rejects(
        consume(
          await archiveInitial(history, {
            ...observation,
            casesSha256: sha256(canonicalJson(history.cases)),
          }),
        ),
      );
    }
    const wrongCase = structuredClone(selected.history);
    const expired = wrongCase.cases[4]?.intervention;
    assert.ok(expired?.kind === "expiry");
    expired.credential.generation++;
    const updatedClaim = { ...observation, casesSha256: sha256(canonicalJson(wrongCase.cases)) };
    await assert.rejects(consume(await archiveInitial(wrongCase, updatedClaim)));
    f.fault("original-zip-drift");
    await assert.rejects(consume(), /Device phase evidence unavailable/);
    assert.deepEqual(
      selected.ledger,
      readsBefore,
      "Refused evidence does not use the application port",
    );
  });
}

async function assertLateVerifyJobRefusal(
  f: Awaited<ReturnType<typeof fixture>>,
  after: ArtifactReference | "reference-lookup",
  change: "stop" | "replace",
  consume: () => Promise<void>,
) {
  const before = f.counts().changedJobReads;
  const reset = f.changeActiveJobAfter(after, change);
  try {
    await assert.rejects(
      consume,
      change === "stop"
        ? /Device phase evidence unavailable/
        : /Current verify selection job changed/,
    );
    assert.ok(
      f.counts().changedJobReads > before,
      "Exact job reread after the selected evidence read",
    );
  } finally {
    reset();
  }
}

test("current immutable-main recovery job is independently authenticated before protected cleanup", async (t) => {
  const f = await fixture(t);
  f.recovery();
  const actual = await authorizeSelectionRecoveryJob(f.context, f.request);
  assert.equal(actual.producer.workflowPath, ".github/workflows/selection-cleanup-recovery.yml");
  assert.equal(actual.producer.workflowId, 72);
  assert.equal(actual.job.name, "selection-cleanup-recovery");
  for (const fault of ["main", "workflow-bytes", "attempt", "self-hosted"]) {
    f.fault(fault);
    await assert.rejects(authorizeSelectionRecoveryJob(f.context, f.request));
  }
});

test("historical selection recovery binds a failed ancestor run to exact separate ownership and custody artifacts", async (t) => {
  const f = await fixture(t, "initial", true, true);
  f.historical();
  f.fault("failed-job");
  const historical = {
    loaded: f.selectionInput.loaded,
    currentSourceCommit: "e".repeat(40),
    ownership: f.selectionInput.ownership,
    custody: f.selectionInput.custody,
  };
  const actual = await readHistoricalSelectionOwnershipArtifacts(historical, f.request);
  assert.equal(actual.conclusion, "failure");
  assert.deepEqual(actual.ownership.value, f.ownershipJournal);
  assert.equal(actual.custody.value.jobId, f.ownershipJournal.jobId);
  f.fault("cancelled-job");
  assert.equal(
    (await readHistoricalSelectionOwnershipArtifacts(historical, f.request)).conclusion,
    "cancelled",
  );
  for (const fault of [
    "wrong-window",
    "attempt-after-zip",
    "foreign-repo",
    "skipped-job",
    "workflow-bytes",
  ]) {
    f.fault(fault);
    await assert.rejects(readHistoricalSelectionOwnershipArtifacts(historical, f.request));
  }
  f.fault("");
  await assert.rejects(readHistoricalSelectionOwnershipArtifacts(historical, f.request));
  await assert.rejects(
    readHistoricalSelectionOwnershipArtifacts(
      { ...historical, currentSourceCommit: f.selectionInput.loaded.candidate.sourceCommit },
      f.request,
    ),
  );
});
function phaseCutoverReceipt(c: ReturnType<typeof candidate>, hash: string, workerName: string) {
  const activeBefore = "1".repeat(32);
  const retired = "2".repeat(32);
  const activeAfter = "3".repeat(32);
  const row = (id: string, className: string) => ({
    id,
    script: workerName,
    className,
    useSqlite: true,
    qualifying: true,
  });
  const beforeInventory = [row(activeBefore, "ControlPlane"), row(retired, "RetiredControlPlane")];
  const afterInventory = [
    row(activeAfter, "ControlPlane"),
    row(retired, "RetiredControlPlane"),
    row(activeBefore, "RetiredControlPlanePreview"),
  ];
  const recordedAt = "2026-12-21T00:00:00.000Z";
  return cutoverReceiptFromCustody(
    {
      sourceCommit: c.sourceCommit,
      candidateSha256: hash,
      scope: c.scope,
      runId: 81,
      runAttempt: 1,
      confirmation: `deploy ${c.tag} ${c.sourceCommit} ${c.scope} final-v0.1-control-cutover`,
      backend: "free",
      workerName,
    },
    {
      workerVersionId: "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
      deploymentId: "dddddddd-dddd-4ddd-8ddd-dddddddddddd",
      migrationTag: "v3-v0.1-control",
      activeControlPlaneId: activeBefore,
      retiredControlPlaneId: retired,
      inventory: beforeInventory,
      inventorySha256: sha256(canonicalJson(beforeInventory)),
    },
    {
      workerVersionId: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
      deploymentId: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
      migrationTag: "v5-v0.1-release-control",
      activeControlPlaneId: activeAfter,
      retiredControlPlaneId: retired,
      retiredPreviewId: activeBefore,
      inventory: afterInventory,
      inventorySha256: sha256(canonicalJson(afterInventory)),
    },
    recordedAt,
  );
}
async function fixture(
  t: TestContext,
  phase: DevicePhase = "a",
  ownershipOnly = false,
  selectionOwnership = false,
) {
  const root = await temporary("fortipi-device-artifacts-");
  t.after(() => rm(root, { recursive: true, force: true }));
  const c = candidate();
  c.sourceCommit = await git("rev-parse", "HEAD");
  const hash = sha256(`${canonicalJson(c)}\n`);
  const workflow = await readFile(resolve(repository, ".github/workflows/deploy.yml")),
    recoveryWorkflow = await readFile(
      resolve(repository, ".github/workflows/selection-cleanup-recovery.yml"),
    );
  const now = Date.now();
  // Actual GitHub API examples/records use whole UTC seconds, independently
  // of the repository-generated records' millisecond precision.
  const wireTime = (at: number) => new Date(at).toISOString().replace(/\.\d{3}Z$/, "Z");
  const producer = {
    workflowPath: ".github/workflows/deploy.yml",
    workflowSha256: sha256(workflow),
    workflowId: 71,
    runId: 81,
    runAttempt: 1,
  };
  const originalProducer = { ...producer, runId: 72, runAttempt: 2 };
  const originalStart = {
    initial: 120_000,
    a: 110_000,
    b: 100_000,
    cleanup: 90_000,
    operate: 80_000,
  };
  const originalJob = (name: keyof typeof originalStart) => ({
    id: 11 + Object.keys(originalStart).indexOf(name),
    name: jobNames[name],
    run_id: originalProducer.runId,
    head_sha: c.sourceCommit,
    status: "completed",
    conclusion: "success",
    started_at: wireTime(now - originalStart[name]),
    completed_at: wireTime(now - originalStart[name] + 5_000),
    runner_id: 71,
    runner_name: "GitHub-hosted-original",
    labels: ["ubuntu-24.04"],
  });
  const originalTime = (name: keyof typeof originalStart) =>
    wireTime(now - originalStart[name] + 3_000);
  const originals = new Map<
    number,
    {
      reference: ArtifactReference;
      bytes: Buffer;
      phase: keyof typeof originalStart;
      currentTime?: string;
    }
  >();
  const deployment: DeploymentIdentity = {
    schemaVersion: 1,
    candidateSha256: hash,
    sourceCommit: c.sourceCommit,
    accountBindingSha256: sha256("synthetic-account"),
    slot: "production",
    workerName: "device-test",
    origin: "https://device-test.example.workers.dev",
    workerVersionId: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
    deploymentId: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
    versions: [{ versionId: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", percentage: 100 }],
    configSha256: sha256("config"),
    runtimeConfigSha256: sha256("runtime"),
    assetManifestSha256: c.assetManifestSha256,
    publicConfigurationVersion: 1,
    capabilities: { plan: "free", loaders: false, containers: false },
    backend: "free",
    imageDigest: null,
    checkedAt: new Date(now - 3500).toISOString(),
  };
  const ref = (id: number, prefix: string): ArtifactReference => ({
    runId: 81,
    runAttempt: 1,
    artifactId: id,
    artifactName: `${prefix}-${c.sourceCommit}-${c.scope}-81-1`,
    artifactDigest: `sha256:${"f".repeat(64)}`,
    candidateSha256: hash,
  });
  const initialReference = ref(40, "deployment-initial"),
    aReference = ref(41, "device-a"),
    bReference = ref(42, "device-b");
  const primary = ownershipOnly
    ? ref(44, selectionOwnership ? "selection-ownership" : "device-ownership")
    : phase === "initial"
      ? initialReference
      : phase === "a"
        ? aReference
        : phase === "b"
          ? bReference
          : ref(43, "device-cleanup");
  const custodyRef = ref(39, selectionOwnership ? "selection-custody" : "device-custody");
  const directory = resolve(root, "phase");
  await mkdir(directory);
  const cipherDirectory = resolve(root, "cipher");
  await mkdir(cipherDirectory);
  const wireRecord = (path: string, bytes: Buffer): FileRecord => ({
    path,
    size: bytes.length,
    mode: 0o600,
    sha256: sha256(bytes),
  });
  const cipherBytes = Buffer.from(
    `${canonicalJson(selectionOwnership ? { schemaVersion: 1, sourceCommit: c.sourceCommit, candidateSha256: hash, scope: c.scope, producer, jobId: 91, checkedAt: new Date(now - 2500).toISOString(), body: { roles: {} } } : { schemaVersion: 1, nonce: "synthetic-encrypted-envelope", ciphertext: "opaque-authenticated-ciphertext" })}\n`,
  );
  await writeFile(
    resolve(cipherDirectory, selectionOwnership ? "selection-custody.json" : "custody.json"),
    cipherBytes,
  );
  const cipherZip = await directoryArchive(cipherDirectory);
  t.after(cipherZip.close);
  custodyRef.artifactDigest = `sha256:${sha256(cipherZip.bytes)}`;
  const files: FileRecord[] = [];
  const expectedPayloads: Record<string, Buffer> = {};
  for (const path of ownershipOnly ? [] : names[phase]) {
    const bytes = Buffer.from(`${canonicalJson({ publicRecord: path, seed: 1010 })}\n`);
    await writeFile(resolve(directory, path), bytes);
    files.push(wireRecord(path, bytes));
    expectedPayloads[path] = bytes;
  }
  const expectedLinks: DevicePhaseReadInput["expectedLinks"] = {};
  if (phase !== "initial") expectedLinks.initial = initialReference;
  if (phase === "b" || phase === "cleanup") expectedLinks.a = aReference;
  if (phase === "cleanup") expectedLinks.b = bReference;
  const metadata: DevicePhaseMetadata = {
    schemaVersion: 1,
    phase,
    mode: "perform",
    sourceCommit: c.sourceCommit,
    candidateSha256: hash,
    scope: c.scope,
    producer,
    jobId: 91,
    deployment,
    checkedAt: new Date(now - 2500).toISOString(),
    files,
    ...(expectedLinks.initial ? { initialReference } : {}),
    ...(expectedLinks.a ? { aReference } : {}),
    ...(expectedLinks.b ? { bReference } : {}),
    ...(phase === "initial"
      ? {
          custody: { reference: custodyRef, record: wireRecord("custody.json", cipherBytes) },
          cutover: phaseCutoverReceipt(c, hash, deployment.workerName),
        }
      : {}),
  };
  const ownershipJournal: DeviceOwnershipJournal = {
    schemaVersion: 1,
    sourceCommit: c.sourceCommit,
    candidateSha256: hash,
    scope: c.scope,
    producer,
    jobId: 91,
    checkedAt: new Date(now - 2500).toISOString(),
    body: {
      allocations: [{ requestId: "fixed-allocation-request", disposition: "unknown" }],
      cleanup: "pending",
    },
  };
  const metaName = ownershipOnly
    ? selectionOwnership
      ? "selection-ownership.json"
      : "ownership.json"
    : phase === "initial"
      ? "device-initial.json"
      : "device-phase.json";
  await writeFile(
    resolve(directory, metaName),
    `${canonicalJson(ownershipOnly ? ownershipJournal : metadata)}\n`,
  );
  let archive = await directoryArchive(directory);
  t.after(() => archive.close());
  primary.artifactDigest = `sha256:${sha256(archive.bytes)}`;
  let fault = "",
    reads = 0,
    selected = 0,
    apiCalls = 0,
    artifactLookups = 0,
    activeArtifactListings = 0,
    zipRequests = 0,
    priorInitialConclusion = "success",
    nextArtifactId = 1000,
    originalReads = 0,
    originalReadsAtFault = 0;
  const afterOriginalRead = () => originalReads > originalReadsAtFault;
  let historical = false;
  let activeJob = ownershipOnly ? "live-device-cleanup" : "operate";
  let rerunJob: keyof typeof rerunJobIds | undefined;
  let jobChange:
    | { after: number | "reference-lookup"; triggered: boolean; change: "stop" | "replace" }
    | undefined;
  let changedJobReads = 0;
  const context: CurrentDeviceJobContext = {
    job: ownershipOnly ? "cleanup" : "operate",
    runId: 81,
    runAttempt: 1,
    repository: REPOSITORY,
    repositoryId: REPOSITORY_ID,
    sourceCommit: c.sourceCommit,
    ref: "refs/heads/main",
    event: "workflow_dispatch",
    workflowRef: `${REPOSITORY}/.github/workflows/deploy.yml@refs/heads/main`,
    runnerName: "GitHub-hosted-current",
    runnerEnvironment: "github-hosted",
    runnerOs: "Linux",
    operation: "deploy",
  };
  const phases = ["initial", "a", "b", "cleanup"] as const;
  const prior = phases.slice(0, phases.indexOf(phase));
  const priorJobs = () =>
    prior.map((name, index) => ({
      id: 80 + index,
      name: jobNames[name],
      run_id: 81,
      head_sha: c.sourceCommit,
      status: "completed",
      conclusion: name === "initial" ? priorInitialConclusion : "success",
      started_at: wireTime(now - (prior.length - index) * 10000 - 10000),
      completed_at: wireTime(
        now - (fault === "wrong-order" ? 4000 : (prior.length - index) * 10000 + 2000),
      ),
      runner_id: 180 + index,
      runner_name: `GitHub-hosted-prior-${name}`,
      labels: ["ubuntu-24.04"],
    }));
  const labels = () =>
    fault === "self-hosted" ? ["ubuntu-24.04", "self-hosted"] : ["ubuntu-24.04"];
  const phaseJob = () => ({
    id: fault === "current-job-after-original" && afterOriginalRead() ? 92 : 91,
    name: fault === "job-name" ? "foreign-job" : jobNames[phase],
    run_id: producer.runId,
    head_sha: c.sourceCommit,
    status: fault === "unfinished" ? "in_progress" : "completed",
    conclusion:
      fault === "unfinished"
        ? null
        : fault === "failed-job"
          ? "failure"
          : fault === "cancelled-job"
            ? "cancelled"
            : fault === "skipped-job"
              ? "skipped"
              : "success",
    started_at: wireTime(now - 5000),
    completed_at: wireTime(now - 1000),
    runner_id: 191,
    runner_name: "GitHub-hosted-phase",
    labels: labels(),
  });
  const currentJob = (name: string, id: number, startedAt: number) => ({
    id,
    name,
    run_id: producer.runId,
    head_sha: c.sourceCommit,
    status: "in_progress",
    conclusion: null,
    started_at: wireTime(startedAt),
    completed_at: null,
    runner_id: 199,
    runner_name: "GitHub-hosted-current",
    labels: labels(),
  });
  const server = await httpFixture((req, res) => {
    assert.equal(req.method, "GET");
    assert.equal(req.headers.authorization, undefined);
    apiCalls++;
    const path = req.url ?? "";
    if (path.endsWith("/zip")) zipRequests++;
    const send = (value: unknown) => {
      res.setHeader("content-type", "application/json");
      res.end(JSON.stringify(value));
    };
    const originalId = /\/actions\/artifacts\/(\d+)(?:\/zip)?$|^\/original-(\d+)\.zip$/.exec(path);
    const original = originals.get(Number(originalId?.[1] ?? originalId?.[2]));
    if (original && path.endsWith("/zip")) {
      res.writeHead(302, {
        location: `https://fixture.blob.core.windows.net/original-${original.reference.artifactId}.zip`,
      });
      res.end();
      return;
    }
    if (original && path.startsWith("/original-")) {
      originalReads++;
      res.end(fault === "original-zip-drift" ? archive.bytes : original.bytes);
      if (jobChange?.after === original.reference.artifactId) jobChange.triggered = true;
      return;
    }
    if (path.endsWith("/zip")) {
      const cipher = path.includes("/39/");
      res.writeHead(302, {
        location: `https://fixture.blob.core.windows.net/${cipher ? "cipher" : "phase"}.zip`,
      });
      res.end();
      return;
    }
    if (path === "/phase.zip" || path === "/cipher.zip") {
      reads++;
      res.end(path === "/cipher.zip" ? cipherZip.bytes : archive.bytes);
      return;
    }
    const base = `/repos/${REPOSITORY}`;
    if (path === base) return send({ id: REPOSITORY_ID, full_name: REPOSITORY });
    if (path.endsWith("/git/ref/heads/main"))
      return send({
        object: {
          sha:
            fault === "main" || (fault === "main-after-zip" && reads > 0)
              ? "c".repeat(40)
              : c.sourceCommit,
        },
      });
    if (path.includes("/git/matching-refs/")) return send([]);
    if (path.includes(`/compare/${c.sourceCommit}%2E%2E%2E`))
      return send({
        status: "ahead",
        ahead_by: 1,
        behind_by: 0,
        total_commits: 1,
        merge_base_commit: { sha: c.sourceCommit },
      });
    if (path.includes("/contents/"))
      return send({
        encoding: "base64",
        content: (fault === "workflow-bytes"
          ? Buffer.from("wrong source\n")
          : context.job === "selection-recovery"
            ? recoveryWorkflow
            : workflow
        ).toString("base64"),
      });
    if (path.includes("/actions/workflows/"))
      return send({
        id: context.job === "selection-recovery" ? 72 : 71,
        path:
          context.job === "selection-recovery"
            ? ".github/workflows/selection-cleanup-recovery.yml"
            : producer.workflowPath,
        state: "active",
      });
    if (path.includes(`/actions/runs/${originalProducer.runId}`)) {
      if (path.includes("/jobs?")) {
        assert.ok(path.includes(`/attempts/${originalProducer.runAttempt}/jobs?`));
        const jobs = ["initial", "a", "b", "cleanup", "operate"].map((name) => {
          const observed = originalJob(name as keyof typeof originalStart);
          return fault === `original-${name}-job`
            ? { ...observed, conclusion: "skipped" }
            : observed;
        });
        return send({ total_count: jobs.length, jobs });
      }
      return send({
        id: originalProducer.runId,
        run_attempt: originalProducer.runAttempt + Number(fault === "original-attempt"),
        workflow_id: originalProducer.workflowId,
        head_sha: c.sourceCommit,
        head_branch: "main",
        event: "workflow_dispatch",
        path: originalProducer.workflowPath,
        status: "completed",
        conclusion: "success",
        repository: { id: REPOSITORY_ID },
        head_repository: { id: REPOSITORY_ID },
        run_started_at: wireTime(now - 121_000),
        updated_at: wireTime(now - 70_000),
      });
    }
    const runPath = `${base}/actions/runs/${producer.runId}`;
    const attempt1 = `${runPath}/attempts/1`;
    const attempt2 = `${runPath}/attempts/2`;
    const jobPage = "/jobs?per_page=100&page=1";
    if (rerunJob && path === `${attempt2}${jobPage}`) {
      const active = currentJob(jobNames[rerunJob], rerunJobIds[rerunJob], now);
      return send({ total_count: 1, jobs: [active] });
    }
    if (path === `${attempt1}${jobPage}`) {
      if (rerunJob) {
        const jobs = [
          ...priorJobs(),
          phaseJob(),
          {
            ...currentJob(jobNames.operate, 99, now - 1000),
            status: "completed",
            conclusion: "success",
            completed_at: wireTime(now),
          },
        ];
        return send({ total_count: jobs.length, jobs });
      }
      // Only the exact active job changes; both aggregate run records stay in progress.
      const change = jobChange?.triggered ? jobChange.change : undefined;
      if (change) changedJobReads++;
      const samePhase = activeJob === jobNames[phase];
      const active = currentJob(
        activeJob,
        change === "replace" ? 100 : samePhase ? 91 : 99,
        now - (samePhase ? 5000 : 500),
      );
      const jobs = [
        ...priorJobs(),
        ...(samePhase ? [] : [phaseJob()]),
        change === "stop"
          ? { ...active, status: "completed", conclusion: "cancelled", completed_at: wireTime(now) }
          : active,
      ];
      return send({ total_count: jobs.length, jobs });
    }
    if (path.includes("/actions/artifacts/")) {
      artifactLookups++;
      if (original) {
        const { reference, phase, bytes, currentTime } = original;
        const wrongWindow = phase === "cleanup" ? "operate" : "cleanup";
        return send({
          id: reference.artifactId,
          name: reference.artifactName,
          digest: reference.artifactDigest,
          expired: false,
          size_in_bytes: bytes.length,
          created_at:
            currentTime ?? originalTime(fault === "original-window" ? wrongWindow : phase),
          expires_at: wireTime(
            fault === "original-expired" ||
              (fault === "original-expired-after-zip" && afterOriginalRead())
              ? now - 1
              : now + 60_000,
          ),
          workflow_run: {
            id: reference.runId,
            repository_id: REPOSITORY_ID,
            head_repository_id: REPOSITORY_ID,
            head_sha: c.sourceCommit,
            head_branch: "main",
          },
        });
      }
      if (fault === "missing-artifact") {
        res.statusCode = 404;
        res.end();
        return;
      }
      const cipher = path.endsWith("/39"),
        selectedId = Number(path.split("/").at(-1)),
        chosen = cipher
          ? custodyRef
          : [initialReference, aReference, bReference, primary].find(
              (ref) => ref.artifactId === selectedId,
            );
      if (!chosen) {
        res.statusCode = 404;
        res.end();
        return;
      }
      const previousIndex = [40, 41, 42].indexOf(selectedId);
      const previous = !cipher && selectedId !== primary.artifactId;
      return send({
        id: chosen.artifactId,
        name: chosen.artifactName,
        digest: chosen.artifactDigest,
        expired: fault === "expired",
        size_in_bytes: cipher ? cipherZip.bytes.length : previous ? 200 : archive.bytes.length,
        created_at: wireTime(
          now -
            (previous
              ? (prior.length - previousIndex) * 10000 + 3000
              : fault === "wrong-window"
                ? 20000
                : cipher
                  ? fault === "cipher-after-initial"
                    ? 1000
                    : 3500
                  : 2000),
        ),
        expires_at: wireTime(
          (fault === "expires-after-zip" && reads > 0) ||
            (fault === "current-expired-after-original" && afterOriginalRead())
            ? now - 1
            : now + 60000,
        ),
        workflow_run: {
          id: 81,
          repository_id: REPOSITORY_ID,
          head_repository_id: fault === "foreign-repo" ? 1 : REPOSITORY_ID,
          head_sha: c.sourceCommit,
          head_branch: "main",
        },
      });
    }
    if (path.startsWith(`${base}/actions/runs/81/artifacts?`)) {
      activeArtifactListings++;
      if (jobChange?.after === "reference-lookup") jobChange.triggered = true;
      const artifacts = [...originals.values()]
        .filter(({ reference }) => reference.runId === 81)
        .map(({ reference }) => ({
          id: reference.artifactId,
          name: reference.artifactName,
          digest: reference.artifactDigest,
          expired: false,
        }));
      return send({ total_count: artifacts.length, artifacts });
    }
    if (path === runPath || path === attempt1 || (rerunJob && path === attempt2)) {
      const superseded =
        !!rerunJob || fault === "attempt" || (fault === "attempt-after-zip" && reads > 0);
      const runAttempt = path === attempt2 || (path === runPath && superseded) ? 2 : 1;
      const completed = historical || (!!rerunJob && runAttempt === 1);
      return send({
        id: producer.runId,
        run_attempt: runAttempt,
        workflow_id: context.job === "selection-recovery" ? 72 : 71,
        head_sha: fault === "source" ? "d".repeat(40) : c.sourceCommit,
        head_branch: "main",
        event: "workflow_dispatch",
        path:
          context.job === "selection-recovery"
            ? ".github/workflows/selection-cleanup-recovery.yml"
            : producer.workflowPath,
        status: completed ? "completed" : "in_progress",
        conclusion: completed
          ? fault === "failed-job"
            ? "failure"
            : fault === "cancelled-job"
              ? "cancelled"
              : "success"
          : null,
        repository: { id: REPOSITORY_ID },
        head_repository: { id: REPOSITORY_ID },
        updated_at: wireTime(rerunJob ? now : now - 1000),
      });
    }
    res.statusCode = 404;
    res.end();
  });
  t.after(server.close);
  const plain = githubRequest(undefined, server.transport);
  // Test-side strict transport uses the existing real HTTP digest verifier and
  // native ZIP helper. Production requires the corresponding trusted adapter;
  // no mock names, archive-parser implementation or credentials are supplied.
  const request: DevicePhaseRequest = Object.assign(plain, {
    async verifyArtifactMembers(
      reference: ArtifactReference,
      bounds: Readonly<Record<string, number>>,
    ) {
      selected++;
      const path = resolve(root, `download-${selected}.zip`);
      const hash = await remoteHash(
        `https://api.github.com/repos/${REPOSITORY}/actions/artifacts/${reference.artifactId}/zip`,
        {},
        server.transport,
        path,
      );
      assert.equal(`sha256:${hash}`, reference.artifactDigest);
      assert.ok(
        (await stat(path)).size <= Object.values(bounds).reduce((a, b) => a + b, 0) + 65536,
      );
      const members: Record<string, Buffer> = {};
      let listed: string[] = [];
      for (const [name, limit] of Object.entries(bounds)) {
        const read = await readArtifactZip(path, name);
        listed = read.names;
        assert.ok(read.bytes.length <= limit);
        members[name] = read.bytes;
      }
      return { names: listed, members };
    },
  });
  const input: DevicePhaseReadInput = {
    loaded: { candidate: c, hash },
    phase,
    mode: "perform",
    reference: primary,
    context: { mode: "current", current: context },
    deployment,
    expectedLinks,
  };
  return {
    input,
    request,
    context,
    producer,
    originalProducer,
    originalJob,
    originalTime,
    productionRequest: () => githubRequest(undefined, server.transport),
    currentTime: (name: "initial" | "cleanup") => now - (name === "initial" ? 37_000 : 2_000),
    currentInitial: priorJobs()[0],
    async addCurrent(
      prefix: string,
      phase: "initial" | "cleanup",
      directory: string,
      runAttempt = context.runAttempt,
    ) {
      const zip = await directoryArchive(directory);
      t.after(zip.close);
      const reference = {
        ...ref(nextArtifactId++, prefix),
        runAttempt,
        artifactName: `${prefix}-${c.sourceCommit}-${c.scope}-${context.runId}-${runAttempt}`,
        artifactDigest: `sha256:${sha256(zip.bytes)}`,
      };
      const currentTime = wireTime(now - (phase === "initial" ? 36_000 : 2_000));
      originals.set(reference.artifactId, { reference, bytes: zip.bytes, phase, currentTime });
      return reference;
    },
    async addOriginal(prefix: string, phase: keyof typeof originalStart, directory: string) {
      const zip = await directoryArchive(directory);
      t.after(zip.close);
      const id = nextArtifactId++;
      const { runId, runAttempt } = originalProducer;
      const reference = {
        ...ref(id, prefix),
        runId,
        runAttempt,
        artifactName: `${prefix}-${c.sourceCommit}-${c.scope}-${runId}-${runAttempt}`,
        artifactDigest: `sha256:${sha256(zip.bytes)}`,
      };
      originals.set(id, { reference, bytes: zip.bytes, phase });
      return reference;
    },
    metadata,
    ownershipJournal,
    ownershipInput: { loaded: input.loaded, reference: primary, context },
    selectionInput: { loaded: input.loaded, ownership: primary, custody: custodyRef, context },
    expectedPayloads,
    cipherBytes,
    counts: () => ({
      reads,
      selected,
      apiCalls,
      artifactLookups,
      originalReads,
      activeArtifactListings,
      changedJobReads,
    }),
    changeActiveJobAfter: (
      after: ArtifactReference | "reference-lookup",
      change: "stop" | "replace",
    ) => {
      jobChange = {
        after: typeof after === "string" ? after : after.artifactId,
        triggered: false,
        change,
      };
      return () => {
        jobChange = undefined;
      };
    },
    artifactAccess: () => ({
      artifactLookups,
      activeArtifactListings,
      zipRequests,
      reads,
      originalReads,
    }),
    rerun: (job: keyof typeof rerunJobIds): CurrentDeviceJobContext => {
      assert.equal(phase, "cleanup");
      rerunJob = job;
      return { ...context, job, runAttempt: 2 };
    },
    forgetArtifact: (reference: ArtifactReference) => originals.delete(reference.artifactId),
    initialConclusion: (conclusion: "failure" | "cancelled") => {
      priorInitialConclusion = conclusion;
    },
    fault: (value: string) => {
      fault = value;
      originalReadsAtFault = originalReads;
    },
    activeJob: (name: string) => {
      activeJob = name;
    },
    historical: () => {
      historical = true;
      input.context = { mode: "historical" };
    },
    recovery: () => {
      context.job = "selection-recovery";
      context.operation = "recover";
      context.workflowRef = `${REPOSITORY}/.github/workflows/selection-cleanup-recovery.yml@refs/heads/main`;
      activeJob = "selection-cleanup-recovery";
    },
    async rewrite(change: (metadata: DevicePhaseMetadata) => void, extra = false) {
      change(metadata);
      await writeFile(resolve(directory, metaName), `${canonicalJson(metadata)}\n`);
      if (extra) await writeFile(resolve(directory, "unexpected.json"), "{}\n");
      await archive.close();
      archive = await directoryArchive(directory);
      primary.artifactDigest = `sha256:${sha256(archive.bytes)}`;
    },
    async replacePayload(bytes: Buffer, path = metadata.files[0]?.path) {
      const file = metadata.files.find((entry) => entry.path === path);
      assert.ok(file);
      await writeFile(resolve(directory, file.path), bytes);
      Object.assign(file, wireRecord(file.path, bytes));
      expectedPayloads[file.path] = bytes;
      await writeFile(resolve(directory, metaName), `${canonicalJson(metadata)}\n`);
      await archive.close();
      archive = await directoryArchive(directory);
      primary.artifactDigest = `sha256:${sha256(archive.bytes)}`;
    },
  };
}

const encoded = (value: unknown) => Buffer.from(`${canonicalJson(value)}\n`);

test("recovered verify admits initial metadata for A only after reading the exact performed initial ZIP", async (t) => {
  const f = await fixture(t, "initial");
  f.context.job = "a";
  f.context.operation = "verify";
  f.activeJob("live-device-a");
  f.input.mode = "verify-existing";
  const { loaded, deployment } = f.input;
  const operator = JSON.parse(
    await readFile(
      resolve(repository, "packages/fortipi-cli/templates/operator-config.example.json"),
      "utf8",
    ),
  );
  Object.assign(operator.deployment, { name: deployment.workerName, origin: deployment.origin });
  const target = {
    schemaVersion: 1 as const,
    backend: "free" as const,
    accountBindingSha256: deployment.accountBindingSha256,
    operator,
  };
  const intent = await fixtureIntent(loaded.candidate, target, loaded.hash, f.originalProducer);
  const workerVersionId = "44444444-4444-4444-8444-444444444444";
  const before = {
    ...deployment,
    workerVersionId,
    deploymentId: "55555555-5555-4555-8555-555555555555",
    versions: [{ versionId: workerVersionId, percentage: 100 }],
    checkedAt: f.originalTime("initial"),
  };
  const recovery = fixtureTerminalReceipt(intent, before, {
    binding: sha256("binding"),
    ordinaryWranglerSha256: before.configSha256,
    providerConfigSha256: sha256("provider config"),
    providerVersionSha256: sha256("provider version"),
  });
  const originalDirectory = await temporary("fortipi-performed-initial-");
  t.after(() => rm(originalDirectory, { recursive: true, force: true }));
  const historicalInitial = async (
    metadata: DevicePhaseMetadata,
    deployment: DeploymentIdentity,
  ) => {
    const files = await Promise.all(
      names.initial.map(async (path) => {
        const bytes = encoded(path === "deployment.json" ? deployment : { record: path });
        await writeFile(resolve(originalDirectory, path), bytes, { mode: 0o644 });
        return { path, size: bytes.length, sha256: sha256(bytes), mode: 0o600 };
      }),
    );
    await writeFile(
      resolve(originalDirectory, "device-initial.json"),
      encoded({ ...metadata, files }),
    );
    return f.addOriginal("deployment-initial", "initial", originalDirectory);
  };
  const originalMetadata = {
    ...f.metadata,
    producer: f.originalProducer,
    jobId: f.originalJob("initial").id,
    deployment: before,
    checkedAt: before.checkedAt,
    recovery,
  };
  delete originalMetadata.cutover;
  const reference = await historicalInitial(originalMetadata, before);
  const seed = (initial: ArtifactReference, deployment: DeploymentIdentity) =>
    encoded({ schemaVersion: 1, history: { initial: { deployment }, references: { initial } } });
  await f.rewrite((metadata) => {
    metadata.mode = "verify-existing";
    metadata.recovery = recovery;
    delete metadata.cutover;
  });
  await f.replacePayload(seed(reference, before), "seed.json");
  await f.replacePayload(encoded({ history: { recovery } }), "selection.json");
  const read = () => readDevicePhaseArtifact(f.input, f.productionRequest());
  const actual = await read();
  assert.deepEqual(actual.metadata.producer, f.producer);
  assert.deepEqual(actual.metadata.recovery, recovery);
  assert.equal(actual.metadata.deployment.workerVersionId, deployment.workerVersionId);
  assert.equal(f.counts().originalReads, 2, "Both production ZIP checks read the original archive");
  for (const [name, changed] of [
    ["non-attested", seed({ ...reference, artifactId: 12345 }, before)],
    ["attempt", seed({ ...reference, runAttempt: 1 }, before)],
    ["verify run", seed(f.input.reference, before)],
    [
      "verify artifact ID",
      seed({ ...reference, artifactId: f.input.reference.artifactId }, before),
    ],
    [
      "other verify ZIP digest",
      seed({ ...reference, artifactDigest: f.input.reference.artifactDigest }, before),
    ],
    [
      "other hash",
      seed({ ...reference, artifactDigest: `sha256:${sha256("another ZIP")}` }, before),
    ],
    ["different config", seed(reference, { ...before, configSha256: sha256("decorated") })],
    [
      "different observation",
      seed(reference, { ...before, checkedAt: f.originalJob("initial").started_at }),
    ],
  ] as const) {
    await f.replacePayload(changed, "seed.json");
    await assert.rejects(read(), /Device phase evidence unavailable/, name);
  }
  const differentReceipt = { ...recovery, producerJobId: recovery.producerJobId + 1 };
  for (const [metadata, payload] of [
    [{ ...originalMetadata, recovery: differentReceipt }, before],
    [{ ...originalMetadata, mode: "verify-existing" as const }, before],
    [originalMetadata, deployment],
  ] as const) {
    const substitute = await historicalInitial(metadata, payload);
    await f.replacePayload(seed(substitute, before), "seed.json");
    const count = f.counts().originalReads;
    await assert.rejects(read(), /Device phase evidence unavailable/);
    assert.equal(f.counts().originalReads, count + 2);
  }
  // Even agreeing receipts cannot name a job other than the attested producer job.
  const wrongJob = await historicalInitial(
    { ...originalMetadata, recovery: differentReceipt },
    before,
  );
  await f.rewrite((meta) => {
    meta.recovery = differentReceipt;
  });
  await f.replacePayload(encoded({ history: { recovery: differentReceipt } }), "selection.json");
  await f.replacePayload(seed(wrongJob, before), "seed.json");
  const readsBeforeWrongJob = f.counts().originalReads;
  await assert.rejects(read(), /Device phase evidence unavailable/);
  assert.equal(f.counts().originalReads, readsBeforeWrongJob + 2);
  await f.rewrite((meta) => {
    meta.recovery = recovery;
  });
  await f.replacePayload(encoded({ history: { recovery } }), "selection.json");
  await f.replacePayload(seed(reference, before), "seed.json");
  for (const fault of [
    "original-zip-drift",
    "current-job-after-original",
    "current-expired-after-original",
  ]) {
    f.fault(fault);
    const count = f.counts().originalReads;
    await assert.rejects(read(), /Device phase evidence unavailable/, fault);
    assert.ok(f.counts().originalReads > count, `${fault} must reach the original ZIP`);
  }
});

test("historical operate requires the actual live ZIP and exact operate job, not another successful job", async (t) => {
  const f = await fixture(t);
  const directory = await temporary("fortipi-historical-operate-");
  t.after(() => rm(directory, { recursive: true, force: true }));
  await writeFile(resolve(directory, "result.json"), encoded({ outcome: "pass" }), { mode: 0o644 });
  const files = await inventory(directory);
  const [result] = files;
  assert.ok(result);
  const { loaded, deployment } = f.input;
  const gate: GateReceipt = {
    schemaVersion: 1,
    kind: "live",
    sourceCommit: loaded.candidate.sourceCommit,
    candidateSha256: loaded.hash,
    scope: loaded.candidate.scope,
    producer: f.originalProducer,
    checkedAt: f.originalTime("operate"),
    claims: [{ id: "historical-result", outcome: "pass", result }],
    platforms: [],
    deployments: [deployment],
    files,
  };
  await writeFile(resolve(directory, "gate.json"), encoded(gate), { mode: 0o644 });
  const reference = await f.addOriginal("live", "operate", directory);
  const originalFiles = await inventory(directory);
  const proof = { artifact: reference, directory, receipt: gate };
  const request = f.productionRequest();
  const readArchive = () =>
    authenticateOriginalLiveArchive({
      candidate: loaded.candidate,
      candidateSha256: loaded.hash,
      proof,
      request,
    });
  const readJob = () =>
    authenticateHistoricalOperateArtifact({ loaded, producer: gate.producer, reference }, request);
  await readArchive();
  assert.equal(f.counts().originalReads, 1);
  const actual = await readJob();
  assert.deepEqual(actual.producer, f.originalProducer);
  assert.equal(actual.job.id, f.originalJob("operate").id);
  f.fault("original-window");
  await readArchive(); // The ZIP is inside the attempt and cleanup job, but not operate.
  await assert.rejects(readJob(), /outside exact device job window/);
  for (const [fault, error] of [
    ["original-attempt", /Superseded device attempt/],
    ["original-operate-job", /'skipped'/],
    ["original-expired", /Device artifact expired/],
  ] as const) {
    f.fault(fault);
    await assert.rejects(readJob(), error, fault);
  }
  f.fault("original-zip-drift");
  await assert.rejects(readArchive(), /archive digest mismatch/);
  assert.deepEqual(await inventory(directory), originalFiles);
});

test("historical selection cleanup admits the exact cleanup ZIP and rejects attempt, job, window and expiry drift", async (t) => {
  const f = await fixture(t);
  const directory = await temporary("fortipi-historical-selection-cleanup-");
  t.after(() => rm(directory, { recursive: true, force: true }));
  const { loaded } = f.input;
  const value = {
    schemaVersion: 1,
    sourceCommit: loaded.candidate.sourceCommit,
    candidateSha256: loaded.hash,
    scope: loaded.candidate.scope,
    producer: f.originalProducer,
    jobId: f.originalJob("cleanup").id,
    checkedAt: f.originalTime("cleanup"),
    ownership: f.selectionInput.ownership,
    custody: f.selectionInput.custody,
    body: { state: "complete" },
  };
  const member = resolve(directory, "selection-cleanup.json");
  await writeFile(member, encoded(value));
  const reference = await f.addOriginal("selection-cleanup", "cleanup", directory);
  const read = (ref = reference) =>
    readSelectionCleanupArtifact(
      { loaded, context: { historical: f.originalProducer }, reference: ref },
      f.productionRequest(),
    );
  assert.deepEqual(await read(), value);
  assert.equal(f.counts().originalReads, 2);
  for (const fault of [
    "original-attempt",
    "original-cleanup-job",
    "original-window",
    "original-expired",
  ]) {
    f.fault(fault);
    const before = f.counts().originalReads;
    await assert.rejects(read(), /unavailable/, fault);
    assert.equal(f.counts().originalReads, before, `${fault} must reject before archive download`);
  }
  for (const fault of ["original-zip-drift", "original-expired-after-zip"]) {
    f.fault(fault);
    const before = f.counts().originalReads;
    await assert.rejects(read(), /unavailable/, fault);
    assert.ok(f.counts().originalReads > before, `${fault} must reject after archive download`);
  }
  f.fault("");
  await writeFile(member, encoded({ ...value, jobId: f.originalJob("operate").id }));
  await assert.rejects(
    read(await f.addOriginal("selection-cleanup", "cleanup", directory)),
    /unavailable/,
  );
});

test("completed initial/A/B/cleanup records authenticate current jobs and immutable exact member bytes; historical run must complete", async (t) => {
  for (const phase of ["initial", "a", "b", "cleanup"] as const) {
    const f = await fixture(t, phase);
    const observation = await authorizeCurrentDeviceJob(
      { loaded: f.input.loaded, context: f.context },
      f.request,
    );
    assert.equal(observation.job.name, "operate");
    assert.ok(Object.isFrozen(observation.job));
    if (phase === "initial") {
      f.context.job = "a";
      f.activeJob("live-device-a");
      assert.equal(
        (await authorizeCurrentDeviceJob({ loaded: f.input.loaded, context: f.context }, f.request))
          .job.name,
        "live-device-a",
      );
      f.context.job = "operate";
      f.activeJob("operate");
    }
    const read = await readDevicePhaseArtifact(f.input, f.request);
    assert.equal(read.metadata.phase, phase);
    assert.ok(Object.isFrozen(read.metadata.files));
    for (const [path, payload] of Object.entries(read.payloads)) {
      assert.deepEqual(Buffer.from(payload.base64, "base64"), f.expectedPayloads[path]);
      assert.equal(
        createHash("sha256").update(Buffer.from(payload.base64, "base64")).digest("hex"),
        payload.record.sha256,
      );
      assert.ok(Object.isFrozen(payload));
    }
    const originalTime = read.metadata.deployment.checkedAt;
    assert.equal(
      deviceTargetIdentitySha256({ ...f.input.deployment, checkedAt: new Date().toISOString() }),
      deviceTargetIdentitySha256(f.input.deployment),
    );
    assert.equal(read.metadata.deployment.checkedAt, originalTime);
    const prior = f.counts().selected;
    f.historical();
    assert.equal((await readDevicePhaseArtifact(f.input, f.request)).metadata.phase, phase);
    assert.equal(f.counts().selected, prior + 1);
  }
});

test("cleanup retains the exact initial provider observation while its own timestamp belongs to the cleanup job", async (t) => {
  const f = await fixture(t, "cleanup");
  const initialTime = new Date(Date.parse(f.input.deployment.checkedAt) - 31000).toISOString();
  f.input.deployment = { ...f.input.deployment, checkedAt: initialTime };
  await f.rewrite((meta) => {
    meta.deployment = { ...meta.deployment, checkedAt: initialTime };
  });
  const original = await readDevicePhaseArtifact(f.input, f.request);
  assert.equal(original.metadata.deployment.checkedAt, initialTime);
  assert.ok(Date.parse(original.metadata.checkedAt) > Date.parse(initialTime));
  await f.rewrite((meta) => {
    meta.deployment.checkedAt = meta.checkedAt;
  });
  await assert.rejects(readDevicePhaseArtifact(f.input, f.request), /unavailable/);
  await f.rewrite((meta) => {
    meta.deployment.checkedAt = initialTime;
    meta.checkedAt = initialTime;
  });
  await assert.rejects(readDevicePhaseArtifact(f.input, f.request), /unavailable/);
  const a = await fixture(t, "a");
  a.input.deployment = { ...a.input.deployment, checkedAt: initialTime };
  await a.rewrite((meta) => {
    meta.deployment = { ...meta.deployment, checkedAt: initialTime };
  });
  await assert.rejects(readDevicePhaseArtifact(a.input, a.request), /unavailable/);
});

test("reference/source/latest attempt/job/runner/window guards reject before artifact payload; generic live producer still requires completed run", async (t) => {
  const f = await fixture(t);
  for (const fault of [
    "main",
    "workflow-bytes",
    "source",
    "attempt",
    "job-name",
    "unfinished",
    "failed-job",
    "self-hosted",
    "foreign-repo",
    "wrong-window",
    "wrong-order",
    "expired",
  ]) {
    f.fault(fault);
    const before = f.counts();
    await assert.rejects(readDevicePhaseArtifact(f.input, f.request), /unavailable/);
    assert.equal(f.counts().selected, before.selected, `${fault} reached payload`);
  }
  f.fault("");
  const originalRunner = f.context.runnerName;
  f.context.runnerName = "foreign-runner";
  await assert.rejects(
    authorizeCurrentDeviceJob({ loaded: f.input.loaded, context: f.context }, f.request),
    /unavailable/,
  );
  f.context.runnerName = originalRunner;
  f.context.job = "a";
  await assert.rejects(
    authorizeCurrentDeviceJob({ loaded: f.input.loaded, context: f.context }, f.request),
    /unavailable/,
  );
  f.context.job = "operate";
  const ref = f.input.reference;
  f.input.reference = { ...ref, candidateSha256: sha256("wrong candidate") };
  await assert.rejects(readDevicePhaseArtifact(f.input, f.request), /unavailable/);
  assert.equal(f.counts().selected, 0);
  f.input.reference = ref;
  await assert.rejects(
    verifyProducer(
      f.input.loaded.candidate,
      "live",
      f.producer,
      {
        ...ref,
        artifactName: `live-${f.input.loaded.candidate.sourceCommit}-${f.input.loaded.candidate.scope}-81-1`,
      },
      f.request,
    ),
    (error: unknown) =>
      error instanceof assert.AssertionError &&
      error.actual === "in_progress" &&
      error.expected === "completed",
  );
  assert.equal((await readDevicePhaseArtifact(f.input, f.request)).metadata.phase, "a");
});

test("actual ZIP digest/namespace/member hashes and post-await main/attempt/expiry refuse inconsistent phase bytes; custody is initial-bound and separate", async (t) => {
  for (const fault of ["main-after-zip", "attempt-after-zip", "expires-after-zip"]) {
    const f = await fixture(t);
    f.fault(fault);
    await assert.rejects(readDevicePhaseArtifact(f.input, f.request), /unavailable/);
    assert.equal(f.counts().selected, 1, `${fault} must occur after actual archive await`);
  }
  // Fresh fixture restores a positive transport and isolates digest/closure failures.
  const g = await fixture(t);
  const digest = g.input.reference.artifactDigest;
  g.input.reference.artifactDigest = `sha256:${sha256("wrong ZIP")}`;
  await assert.rejects(readDevicePhaseArtifact(g.input, g.request), /unavailable/);
  assert.equal(g.counts().selected, 1);
  g.input.reference.artifactDigest = digest;
  await g.rewrite((meta) => {
    const file = meta.files[0];
    assert.ok(file);
    file.sha256 = sha256("changed member");
  });
  await assert.rejects(readDevicePhaseArtifact(g.input, g.request), /unavailable/);
  await g.rewrite((meta) => {
    const file = meta.files[0];
    assert.ok(file);
    const bytes = g.expectedPayloads[file.path];
    assert.ok(bytes);
    file.sha256 = sha256(bytes);
  }, true);
  await assert.rejects(readDevicePhaseArtifact(g.input, g.request), /unavailable/);
  const initial = await fixture(t, "initial");
  const cipher = await readDeviceCustodyArtifact(initial.input, initial.request);
  assert.deepEqual(Buffer.from(cipher.base64, "base64"), initial.cipherBytes);
  assert.ok(Object.isFrozen(cipher.record));
  const lateCipher = await fixture(t, "initial");
  lateCipher.fault("cipher-after-initial");
  await assert.rejects(
    readDeviceCustodyArtifact(lateCipher.input, lateCipher.request),
    /unavailable/,
  );
  assert.equal(lateCipher.counts().selected, 1, "Reject cipher ordering before its payload");
  const verify = await fixture(t, "initial");
  verify.input.mode = "verify-existing";
  verify.context.operation = "verify";
  await verify.rewrite((meta) => {
    meta.mode = "verify-existing";
  });
  assert.deepEqual(
    Buffer.from((await readDeviceCustodyArtifact(verify.input, verify.request)).base64, "base64"),
    verify.cipherBytes,
  );
  const beforeOldCustody = verify.counts().selected;
  await verify.rewrite((meta) => {
    assert.ok(meta.custody);
    meta.custody.reference.runId = 80;
  });
  await assert.rejects(readDeviceCustodyArtifact(verify.input, verify.request), /unavailable/);
  assert.equal(verify.counts().selected, beforeOldCustody + 1, "Prior-run cipher is never read");
  initial.historical();
  await assert.rejects(readDeviceCustodyArtifact(initial.input, initial.request), /unavailable/);
});

test("public record byte boundary and closed metadata reject authenticated oversize/extra authority fields", async (t) => {
  const f = await fixture(t);
  const empty = Buffer.byteLength(`${canonicalJson({ pad: "" })}\n`);
  const bytes = Buffer.from(`${canonicalJson({ pad: "x".repeat(1_048_576 - empty) })}\n`);
  assert.equal(bytes.length, 1_048_576);
  await f.replacePayload(bytes);
  const read = await readDevicePhaseArtifact(f.input, f.request);
  assert.equal(Object.values(read.payloads)[0]?.record.size, 1_048_576);
  await f.replacePayload(Buffer.from(`${canonicalJson({ pad: "x".repeat(1_048_577 - empty) })}\n`));
  await assert.rejects(readDevicePhaseArtifact(f.input, f.request), /unavailable/);
  const g = await fixture(t);
  await g.rewrite((meta) => Object.assign(meta, { verified: true }));
  await assert.rejects(readDevicePhaseArtifact(g.input, g.request), /unavailable/);
  const initial = await fixture(t, "initial");
  await initial.rewrite((meta) => {
    assert.ok(meta.custody);
    meta.custody.record.size = 65_537;
  });
  await assert.rejects(readDeviceCustodyArtifact(initial.input, initial.request), /unavailable/);
});

test("initial metadata rejects a missing or mutated cutover receipt before payload use", async (t) => {
  const missing = await fixture(t, "initial");
  await missing.rewrite((meta) => {
    delete meta.cutover;
  });
  await assert.rejects(readDevicePhaseArtifact(missing.input, missing.request), /unavailable/);
  const mutated = await fixture(t, "initial");
  await mutated.rewrite((meta) => {
    assert.ok(meta.cutover);
    assert.equal(meta.cutover.kind, "final-v0.1-control-cutover-receipt");
    if (meta.cutover.kind === "final-v0.1-control-cutover-receipt")
      meta.cutover.after.activeControlPlaneId = "4".repeat(32);
  });
  await assert.rejects(readDevicePhaseArtifact(mutated.input, mutated.request), /unavailable/);
});

test("cleanup-only ownership accepts completed failed/cancelled initial jobs without granting phase/custody proof; missing and unfinished ownership remain unavailable", async (t) => {
  for (const [fault, expected] of [
    ["", "success"],
    ["failed-job", "failure"],
    ["cancelled-job", "cancelled"],
  ]) {
    const f = await fixture(t, "initial", true);
    f.fault(fault ?? "");
    const read = await readDeviceOwnershipArtifact(f.ownershipInput, f.request);
    assert.equal(read.conclusion, expected);
    assert.deepEqual(read.journal, f.ownershipJournal);
    assert.equal(
      createHash("sha256").update(Buffer.from(read.base64, "base64")).digest("hex"),
      read.sha256,
    );
    assert.equal(read.journal.body.cleanup, "pending");
    assert.ok(Object.isFrozen(read.journal.body));
    assert.equal(Object.hasOwn(read, "payloads"), false);
    if (fault) {
      const before = f.counts();
      await assert.rejects(readDevicePhaseArtifact(f.input, f.request), /unavailable/);
      await assert.rejects(readDeviceCustodyArtifact(f.input, f.request), /unavailable/);
      assert.equal(f.counts().selected, before.selected);
      assert.equal(f.counts().artifactLookups, before.artifactLookups);
    }
  }
  for (const fault of [
    "unfinished",
    "skipped-job",
    "missing-artifact",
    "attempt",
    "main-after-zip",
  ]) {
    const f = await fixture(t, "initial", true);
    f.fault(fault);
    await assert.rejects(readDeviceOwnershipArtifact(f.ownershipInput, f.request), /unavailable/);
    assert.equal(f.counts().selected, fault === "main-after-zip" ? 1 : 0);
  }
  const f = await fixture(t, "initial", true);
  f.ownershipInput.context.job = "a";
  await assert.rejects(readDeviceOwnershipArtifact(f.ownershipInput, f.request), /unavailable/);
  assert.equal(f.counts().apiCalls, 0);
  f.ownershipInput.context.job = "cleanup";
  f.ownershipInput.reference.candidateSha256 = sha256("wrong candidate");
  await assert.rejects(readDeviceOwnershipArtifact(f.ownershipInput, f.request), /unavailable/);
  assert.equal(f.counts().apiCalls, 0);
});
