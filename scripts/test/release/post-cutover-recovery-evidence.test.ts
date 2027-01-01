import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { chmod, copyFile, mkdir, readFile, writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import test, { mock, type TestContext } from "node:test";
import { promisify } from "node:util";
import { validateRecoveryRetention } from "../../application-recovery-retention.ts";
import { repository } from "../../build-workspaces.ts";
import {
  type CutoverBeforeState,
  type CutoverBinding,
  cutoverReceiptFromCustody,
  preCutoverMigrationTag,
} from "../../live-infrastructure-identity.ts";
import {
  assertPostCutoverRecoveryControl,
  authenticateRecoveryProviderVersion,
  configureRecoveryProviderVersion,
  postCutoverRecoveryId,
  recoveryCheckpointEvidenceSha256,
  verifyPhaseFWrangler,
} from "../../post-cutover-recovery-evidence.ts";
import * as prepare from "../../prepare-release.ts";
import { postCutoverRecoveryConfirmation } from "../../release-operation-confirmation.ts";
import {
  releaseCapacityBytes,
  releaseWorkspaceCreateBody,
  stableReleaseAgentRequestId,
} from "../../release-resource-identities.ts";
import type { DeploymentIdentity, GateReceipt } from "../../verify-release-gates.ts";
import * as gates from "../../verify-release-gates.ts";
import {
  candidate,
  completedLiveArchive,
  continuedCanary,
  directoryArchive,
  discard,
  fixtureEnvironment,
  httpFixture,
  recoveryCanary,
  temporary,
} from "./fixtures.ts";
import { guardReadonlyVerifierImports } from "./readonly-verifier-imports.ts";

const { canonicalJson, object, sha256, readJson, regularBytes, inventory, saveJson } = gates;

const sourceCommit = "a".repeat(40);
const candidateSha256 = "b".repeat(64);
const failedCandidateSha256 = "d".repeat(64);
const workerName = "fortipi-recovery-fixture";
const scope = "fortipi";
const account = "a".repeat(32);
const accountBindingSha256 = sha256(account);
const origin = `https://${workerName}.example.workers.dev`;
const namespaces = [
  {
    id: "1".repeat(32),
    script: workerName,
    className: "ControlPlane",
    useSqlite: true,
    qualifying: true,
  },
  {
    id: "2".repeat(32),
    script: workerName,
    className: "RetiredControlPlane",
    useSqlite: true,
    qualifying: true,
  },
  {
    id: "4".repeat(32),
    script: workerName,
    className: "RetiredControlPlanePreview",
    useSqlite: true,
    qualifying: true,
  },
];
const binding: CutoverBinding = {
  sourceCommit: "c".repeat(40),
  candidateSha256: failedCandidateSha256,
  scope,
  runId: 1,
  runAttempt: 1,
  confirmation: `deploy v0.1.0 ${"c".repeat(40)} ${scope} final-v0.1-control-cutover`,
  workerName,
  backend: "free",
};
const retired = namespaces[1];
assert.ok(retired);
const beforeInventory = [
  {
    id: "4".repeat(32),
    script: workerName,
    className: "ControlPlane",
    useSqlite: true,
    qualifying: true,
  },
  retired,
];
const before: CutoverBeforeState = {
  workerVersionId: "11111111-1111-4111-8111-111111111111",
  deploymentId: "22222222-2222-4222-8222-222222222222",
  migrationTag: "v3-v0.1-control",
  activeControlPlaneId: "4".repeat(32),
  retiredControlPlaneId: "2".repeat(32),
  inventory: beforeInventory,
  inventorySha256: sha256(canonicalJson(beforeInventory)),
};
const after = {
  workerVersionId: "33333333-3333-4333-8333-333333333333",
  deploymentId: "44444444-4444-4444-8444-444444444444",
  migrationTag: "v5-v0.1-release-control" as const,
  activeControlPlaneId: "1".repeat(32),
  retiredControlPlaneId: "2".repeat(32),
  retiredPreviewId: "4".repeat(32),
  inventory: namespaces,
  inventorySha256: sha256(canonicalJson(namespaces)),
};
const historicalCutover = cutoverReceiptFromCustody(
  binding,
  before,
  after,
  "2026-12-23T00:00:00.000Z",
);
const deployment = (digit: string): DeploymentIdentity => ({
  schemaVersion: 1,
  candidateSha256,
  sourceCommit,
  accountBindingSha256,
  slot: "production",
  workerName,
  origin,
  workerVersionId: `${digit.repeat(8)}-${digit.repeat(4)}-4${digit.repeat(3)}-8${digit.repeat(3)}-${digit.repeat(12)}`,
  deploymentId: `${digit.repeat(8)}-${digit.repeat(4)}-4${digit.repeat(3)}-9${digit.repeat(3)}-${digit.repeat(12)}`,
  versions: [
    {
      versionId: `${digit.repeat(8)}-${digit.repeat(4)}-4${digit.repeat(3)}-8${digit.repeat(3)}-${digit.repeat(12)}`,
      percentage: 100,
    },
  ],
  configSha256: "f".repeat(64),
  runtimeConfigSha256: "0".repeat(64),
  assetManifestSha256: "1".repeat(64),
  publicConfigurationVersion: 1,
  capabilities: { plan: "free", loaders: false, containers: false },
  backend: "free",
  imageDigest: null,
  checkedAt: "2026-12-23T00:01:00.000Z",
});
const operator = JSON.parse(
  await readFile(
    resolve(repository, "packages/fortipi-cli/templates/operator-config.example.json"),
    "utf8",
  ),
);
operator.deployment.name = workerName;
operator.deployment.origin = origin;
const target = {
  schemaVersion: 1,
  backend: "free",
  accountBindingSha256,
  operator,
};
const historical = {
  schemaVersion: 1,
  failedRunId: 1,
  failedRunAttempt: 1,
  failedDeploymentJobId: 2,
  cleanupJobId: 3,
  candidate: {
    runId: 1,
    runAttempt: 1,
    artifactId: 1,
    artifactName: "candidate",
    artifactDigest: `sha256:${"1".repeat(64)}`,
    candidateSha256: failedCandidateSha256,
  },
  cutover: {
    runId: 1,
    runAttempt: 1,
    artifactId: 2,
    artifactName: "cutover",
    artifactDigest: `sha256:${"2".repeat(64)}`,
    candidateSha256: failedCandidateSha256,
  },
  ownership: {
    runId: 1,
    runAttempt: 1,
    artifactId: 3,
    artifactName: "ownership",
    artifactDigest: `sha256:${"3".repeat(64)}`,
    candidateSha256: failedCandidateSha256,
  },
  custody: {
    runId: 1,
    runAttempt: 1,
    artifactId: 4,
    artifactName: "custody",
    artifactDigest: `sha256:${"4".repeat(64)}`,
    candidateSha256: failedCandidateSha256,
  },
  cleanup: {
    runId: 1,
    runAttempt: 1,
    artifactId: 5,
    artifactName: "cleanup",
    artifactDigest: `sha256:${"5".repeat(64)}`,
    candidateSha256: failedCandidateSha256,
  },
  sourceCommit: binding.sourceCommit,
  cutoverReceiptSha256: sha256(canonicalJson(historicalCutover)),
  ownershipSha256: "6".repeat(64),
  custodySha256: "7".repeat(64),
  cleanupSha256: "8".repeat(64),
};
const historicalAuthority = {
  descriptor: {
    schemaVersion: historical.schemaVersion,
    failedRunId: historical.failedRunId,
    failedRunAttempt: historical.failedRunAttempt,
    failedDeploymentJobId: historical.failedDeploymentJobId,
    cleanupJobId: historical.cleanupJobId,
    candidate: historical.candidate,
    cutover: historical.cutover,
    ownership: historical.ownership,
    custody: historical.custody,
    cleanup: historical.cleanup,
    sourceCommit: binding.sourceCommit,
  },
  failure: { stage: "agent", code: "quota_exceeded" },
  cleanup: { schemaVersion: 1, state: "complete" },
  oldAgentRequest: { requestId: stableReleaseAgentRequestId },
  oldWorkspaceRequest: releaseWorkspaceCreateBody(failedCandidateSha256, "workspace"),
  currentV5: historicalCutover.after,
  failedCandidateSha256,
  stableAgentRequestId: stableReleaseAgentRequestId,
  newSourceCommit: sourceCommit,
  newCandidateSha256: candidateSha256,
  cutoverReceiptSha256: historical.cutoverReceiptSha256,
  ownershipSha256: historical.ownershipSha256,
  custodySha256: historical.custodySha256,
  cleanupSha256: historical.cleanupSha256,
};
const historicalAuthorityDigest = sha256(canonicalJson(historicalAuthority));
const targetSha256 = sha256(canonicalJson(target));
const recoveryId = postCutoverRecoveryId({
  historicalAuthorityDigest,
  sourceCommit,
  candidateSha256,
  scope,
  targetSha256,
});
const id = (label: string) => createHash("sha256").update(label).digest("hex").slice(0, 32);
const requestId = (label: string) =>
  `${id(label).slice(0, 8)}-${id(label).slice(8, 12)}-8${id(label).slice(13, 16)}-8${id(label).slice(17, 20)}-${id(label).slice(20, 32)}`;
const selectionCases = [
  "preferred-a",
  "preferred-b",
  "override-a",
  "stale-revision",
  "stale-executor",
  "expired-grant",
];
const selectionRoleNames = [
  "writer",
  "peer-a",
  "peer-b",
  ...selectionCases.flatMap((name) => [`${name}-client`, `${name}-export`]),
];
const deviceRoleNames = [
  "bootstrap-client",
  "workspace-writer",
  "workspace-reader",
  "client",
  "a",
  "b",
];
const requests = {
  selection: {
    executorIds: ["executor_a", "executor_b"],
    conversationRequestIds: Object.fromEntries(
      selectionCases.map((name) => [name, requestId(`conversation-${name}`)]),
    ),
    roles: selectionRoleNames.map((name) => ({
      name,
      mintRequestId: requestId(`selection-${name}-mint`),
      revokeRequestId: requestId(`selection-${name}-revoke`),
    })),
    executorRevocations: [requestId("executor-a-revoke"), requestId("executor-b-revoke")],
  },
  device: {
    allocationId: requestId("allocation"),
    executorIds: { a: "device_a", b: "device_b" },
    roles: deviceRoleNames.map((name) => ({
      name,
      mintRequestId: requestId(`device-${name}-mint`),
      revokeRequestId: requestId(`device-${name}-revoke`),
      grantId: requestId(`device-${name}-grant`),
    })),
  },
};
const createRequest = releaseWorkspaceCreateBody(failedCandidateSha256, "workspace");
const reclaimInput = {
  reclaimRequestId: requestId("reclaim"),
  historicalAuthorityDigest,
  failedRunId: historical.failedRunId,
  failedRunAttempt: historical.failedRunAttempt,
  failedCandidateSha256,
  recoveryCandidateSha256: candidateSha256,
  recoverySourceSha: sha256(sourceCommit),
  controlPlaneDeploymentId: "9".repeat(64),
  createRequest,
};
const createRequestDigest = sha256(canonicalJson(createRequest));
const reclaimDigest = createHash("sha256")
  .update(
    `fortipi:failed-workspace-reclaim:v1\n${canonicalJson({ ...reclaimInput, createRequestDigest })}`,
  )
  .digest("hex");
const producer = {
  workflowPath: ".github/workflows/deploy.yml",
  workflowSha256: "9".repeat(64),
  workflowId: 1,
  runId: 10,
  runAttempt: 2,
};
const intent = {
  schemaVersion: 2,
  kind: "post-cutover-deploy-recovery-intent",
  recoveryId,
  sourceCommit,
  candidateSha256,
  scope,
  tag: "v0.1.0",
  runId: 10,
  runAttempt: 2,
  confirmation: postCutoverRecoveryConfirmation("v0.1.0", sourceCommit, scope, {
    runId: 1,
    runAttempt: 1,
    failedCandidateSha256,
  }),
  target,
  targetSha256,
  workerName,
  producer,
  producerJobId: 11,
  historicalAuthority,
  historicalAuthorityDigest,
  historical,
  preDeployCustodyExpectation: historicalCutover.after,
  preDeployCustodySha256: sha256(canonicalJson(historicalCutover.after)),
  selection: {
    executorIds: requests.selection.executorIds,
    phaseATarget: target,
    phaseATargetSha256: targetSha256,
  },
  requests,
  reclaim: { input: reclaimInput, deployedDigest: reclaimDigest },
  recordedAt: "2026-12-23T00:00:30.000Z",
};
const bootstrapPrincipal = `bootstrap_${"a".repeat(32)}`;
const reclaim = {
  reclaimRequestId: reclaimInput.reclaimRequestId,
  authorityDigest: reclaimDigest,
  createRequestDigest,
  historicalPrincipalId: bootstrapPrincipal,
  requestKey: `create:${bootstrapPrincipal}:${createRequest.requestId}`,
  observation: "absent",
  state: "absent",
  releasedBytes: 0,
  persisted: true,
};
const phases = { a: deployment("5"), b: deployment("6"), f: deployment("7") };

test("only recovery phase A deploys the failed-Workspace reclaim authority", () => {
  for (const phase of ["a", "b", "f"] as const) {
    const wrangler = { vars: { RETAINED: "value" } as Record<string, unknown> };
    configureRecoveryProviderVersion(wrangler, intent, phase);
    assert.equal(
      Object.hasOwn(wrangler.vars, "FORTIPI_FAILED_WORKSPACE_RECLAIM_DIGEST"),
      phase === "a",
    );
    if (phase === "a")
      assert.equal(
        wrangler.vars.FORTIPI_FAILED_WORKSPACE_RECLAIM_DIGEST,
        intent.reclaim.deployedDigest,
      );
  }
});

const capacity = {
  afterReclaim: releaseCapacityBytes.control,
  stableAgent: releaseCapacityBytes.control + releaseCapacityBytes.agent,
  selection:
    releaseCapacityBytes.control +
    releaseCapacityBytes.agent +
    releaseCapacityBytes.selectionWorkspace,
};
const checkpoint = (
  state: Parameters<typeof recoveryCheckpointEvidenceSha256>[0],
  deploymentValue?: DeploymentIdentity,
  provider = deploymentValue
    ? { configSha256: "2".repeat(64), versionSha256: "3".repeat(64) }
    : undefined,
  phaseDeployments = phases,
) => {
  return {
    state,
    recordedAt: "2026-12-23T00:02:00.000Z",
    evidenceSha256: recoveryCheckpointEvidenceSha256(state, {
      intent,
      phases: phaseDeployments,
      reclaim,
      capacity,
      ...(provider ? { provider } : {}),
    }),
    ...(deploymentValue
      ? {
          deployment: deploymentValue,
          providerConfigSha256: provider?.configSha256,
          providerVersionSha256: provider?.versionSha256,
        }
      : {}),
  };
};
const draft = {
  schemaVersion: 2,
  kind: "post-cutover-deploy-recovery-draft",
  producer,
  producerJobId: 11,
  intent,
  historicalCutover,
  preDeployCustody: historicalCutover.after,
  phases,
  reclaim,
  capacity,
  checkpoints: [
    checkpoint("intent-uploaded"),
    checkpoint("phase-a-observed", phases.a),
    checkpoint("reclaim-intent-persisted"),
    checkpoint("control-released"),
    checkpoint("phase-b-observed", phases.b),
    checkpoint("phase-f-observed", phases.f),
  ],
};
const expected = {
  sourceCommit,
  candidateSha256,
  scope,
  workerName,
  backend: "free" as const,
  runId: 10,
  maximumRunAttempt: 2,
};

function terminalReceipt(input = draft) {
  const device = { agentId: "agent_fixture", workspaceId: "workspace_fixture" };
  const terminalCapacity = { ...capacity, device: releaseCapacityBytes.admission };
  const artifact = (state: string, index: number) => {
    const prefix =
      state === "intent-uploaded"
        ? "post-cutover-recovery-intent"
        : state === "phase-a-observed"
          ? "post-cutover-recovery-phase-a"
          : state === "phase-b-observed"
            ? "post-cutover-recovery-phase-b"
            : state === "phase-f-observed"
              ? "post-cutover-recovery-phase-f"
              : "post-cutover-recovery-reclaim";
    const identity = prefix === "post-cutover-recovery-reclaim" ? 3 : index + 1;
    return {
      runId: producer.runId,
      runAttempt: producer.runAttempt,
      artifactId: 100 + identity,
      artifactName: `${prefix}-${sourceCommit}-${scope}-${producer.runId}-${producer.runAttempt}`,
      artifactDigest: `sha256:${String(identity).repeat(64).slice(0, 64)}`,
      candidateSha256,
    };
  };
  return {
    ...input,
    kind: "post-cutover-deploy-recovery-receipt",
    capacity: terminalCapacity,
    device,
    stateArtifact: {
      runId: producer.runId,
      runAttempt: producer.runAttempt,
      artifactId: 200,
      artifactName: `post-cutover-recovery-selection-state-${sourceCommit}-${scope}-${producer.runId}-${producer.runAttempt}`,
      artifactDigest: `sha256:${"a".repeat(64)}`,
      candidateSha256,
    },
    checkpoints: [
      ...input.checkpoints.map((row, index) => ({
        ...row,
        artifact: artifact(row.state, index),
      })),
      {
        state: "terminal",
        recordedAt: "2026-12-23T00:03:00.000Z",
        evidenceSha256: recoveryCheckpointEvidenceSha256("terminal", {
          intent,
          phases: input.phases,
          reclaim,
          capacity: terminalCapacity,
          device,
        }),
        deployment: input.phases.f,
      },
    ],
  };
}

test("strict post-cutover validator cross-binds draft, terminal receipt, and hashes", () => {
  assert.doesNotThrow(() => assertPostCutoverRecoveryControl(draft, expected));
  const receipt = terminalReceipt();
  assert.doesNotThrow(() =>
    assertPostCutoverRecoveryControl(receipt, { ...expected, terminal: true }),
  );
  for (const mutated of [
    { ...receipt, intent: { ...intent, runAttempt: 3 } },
    { ...receipt, intent: { ...intent, targetSha256: "0".repeat(64) } },
    {
      ...receipt,
      intent: {
        ...intent,
        reclaim: {
          ...intent.reclaim,
          input: { ...intent.reclaim.input, historicalPrincipalId: bootstrapPrincipal },
        },
      },
    },
    { ...receipt, reclaim: { ...reclaim, authorityDigest: "0".repeat(64) } },
    { ...receipt, reclaim: { ...reclaim, historicalPrincipalId: `bootstrap_${"b".repeat(32)}` } },
    { ...receipt, reclaim: { ...reclaim, requestKey: "create:wrong:create_request" } },
    { ...receipt, reclaim: { ...reclaim, workspaceId: "unauthenticated-workspace" } },
    {
      ...receipt,
      stateArtifact: { ...receipt.stateArtifact, runAttempt: producer.runAttempt + 1 },
    },
    {
      ...receipt,
      checkpoints: receipt.checkpoints.map((row, index) =>
        index === 1 ? { ...row, evidenceSha256: "0".repeat(64) } : row,
      ),
    },
  ])
    assert.throws(() => assertPostCutoverRecoveryControl(mutated, { ...expected, terminal: true }));
});

async function verifySelectionFinalizer(t: TestContext) {
  fixtureEnvironment(t, {});
  const { finalizeRecoverySelectionDraft } = await import("../../live-selection-evidence.ts");
  const recovery: typeof import("../../post-cutover-deploy-recovery.ts") = await import(
    "../../post-cutover-deploy-recovery.ts"
  );
  const root = await temporary("fortipi-finalized-phase-f-");
  t.after(() => discard(root));
  const members = resolve(root, "phase-f");
  const wrangler = { vars: { RETAINED: "ordinary" } };
  const ordinary = Buffer.from(`${canonicalJson(wrangler)}\n`);
  const decorated = structuredClone(wrangler);
  const { binding: expectedBinding, configSha256: providerConfigSha256 } =
    configureRecoveryProviderVersion(decorated, intent, "f");
  const ordinaryWranglerSha256 = sha256(ordinary);
  const effectiveWranglerSha256 = sha256(`${canonicalJson(decorated)}\n`);
  const phaseDeployments = { ...phases, f: { ...phases.f, configSha256: ordinaryWranglerSha256 } };
  const observation = (phase: keyof typeof phases) => {
    const d = phaseDeployments[phase];
    return {
      recoveryId,
      target: { ...target, schemaVersion: 1 as const, backend: "free" as const },
      preparedDirectory: resolve(root, `prepared-${phase}`),
      workerName,
      workerVersionId: d.workerVersionId,
      deploymentId: d.deploymentId,
      providerConfigSha256: sha256(`fixture config ${phase}`),
      providerVersionSha256: sha256(`fixture version ${phase}`),
      recordedAt: checkpoint("phase-f-observed").recordedAt,
    };
  };
  const cli = (d: DeploymentIdentity) => ({
    workerName,
    origin,
    targets: [origin],
    workerVersionId: d.workerVersionId,
    sourceCommit,
    packageVersion: "0.1.0",
    assetManifestSha256: d.assetManifestSha256,
    configSha256: d.runtimeConfigSha256,
  });
  await saveJson(resolve(root, "phase-b-checkpoint.json"), {
    ...observation("b"),
    schemaVersion: 1,
    phase: "b",
    state: "phase-b-provider-observed",
    cli: cli(phaseDeployments.b),
  });
  const phaseF = {
    ...observation("f"),
    schemaVersion: 2,
    phase: "f",
    state: "phase-f-provider-observed",
    ordinaryWranglerSha256,
    effectiveWranglerSha256,
    providerConfigSha256,
    cli: cli(phaseDeployments.f),
  };
  const phaseFPath = resolve(root, "phase-f-checkpoint.json");
  await saveJson(phaseFPath, phaseF);
  await mkdir(members);
  await copyFile(phaseFPath, resolve(members, "phase-f-checkpoint.json"));
  const { draft: finalized } = await finalizeRecoverySelectionDraft(
    {
      ...draft,
      intent: intent as unknown as Parameters<typeof finalizeRecoverySelectionDraft>[0]["intent"],
      directory: root,
      phaseA: {
        ...observation("a"),
        schemaVersion: 1,
        state: "phase-a-observed",
        migrationTag: after.migrationTag,
        activeControlPlaneId: after.activeControlPlaneId,
        retiredControlPlaneId: after.retiredControlPlaneId,
        retiredPreviewId: after.retiredPreviewId,
        configSha256: phases.a.configSha256,
      },
      reclaim: { ...reclaim, observation: "absent", state: "absent", persisted: true },
      afterReclaim: capacity.afterReclaim,
      reclaimCheckpoints: (["reclaim-intent-persisted", "control-released"] as const).map(
        (state) => {
          const { recordedAt, evidenceSha256 } = checkpoint(state);
          return { state, recordedAt, evidenceSha256 };
        },
      ),
    },
    phaseDeployments,
    { producer, jobId: draft.producerJobId },
  );
  assertPostCutoverRecoveryControl(finalized, expected);
  const zip = await directoryArchive(members);
  t.after(zip.close);
  const terminal = terminalReceipt({ ...draft, phases: phaseDeployments });
  const receipt = {
    ...finalized,
    kind: terminal.kind,
    capacity: terminal.capacity,
    device: terminal.device,
    stateArtifact: terminal.stateArtifact,
    checkpoints: terminal.checkpoints.map((pin) => {
      if (pin.state === "terminal") return pin;
      const row = finalized.checkpoints.find(({ state }) => state === pin.state);
      assert.ok(row && "artifact" in pin);
      return {
        ...row,
        artifact: {
          ...pin.artifact,
          ...(pin.state === "phase-f-observed"
            ? { artifactDigest: `sha256:${sha256(zip.bytes)}` }
            : {}),
        },
      };
    }),
  };
  const f = receipt.checkpoints.find(({ state }) => state === "phase-f-observed");
  assert.ok(f && "artifact" in f);
  assert.equal(receipt.schemaVersion, 2);
  assert.deepEqual(Object.keys(f).sort(), [
    "artifact",
    "deployment",
    "evidenceSha256",
    "providerConfigSha256",
    "providerVersionSha256",
    "recordedAt",
    "state",
  ]);
  let downloads = 0;
  const server = await httpFixture((req, res) => {
    assert.equal(req.method, "GET");
    assert.equal(req.headers.authorization, undefined);
    assert.equal(
      req.url,
      `/repos/scottdraper8/fortipi/actions/artifacts/${f.artifact.artifactId}/zip`,
    );
    downloads++;
    res.end(zip.bytes);
  });
  t.after(server.close);
  recovery.assertPostCutoverRecoveryReceipt(receipt);
  const proof = await recovery.readAuthenticatedPhaseFCheckpoint(
    receipt,
    gates.githubRequest(undefined, server.transport),
  );
  assert.deepEqual(proof, phaseF);
  assert.notEqual(ordinaryWranglerSha256, effectiveWranglerSha256);
  assert.equal(verifyPhaseFWrangler(ordinary, intent, proof).binding, expectedBinding);
  assert.equal(downloads, 1);
}

const controlled = "--controlled-verify-lineage";
if (!process.argv.includes(controlled))
  test(
    "selection finalizer output retains the closed receipt and authenticates the separate F ZIP",
    verifySelectionFinalizer,
  );

const faults = [
  "linked",
  "stale F",
  "unrelated version",
  "different deployment, same version",
  "rollout changed during verify",
  "rollout changed during final custody",
  "split rollout during final custody",
  "namespace replaced",
  "active namespace rotated after observation",
  "retired namespace rotated after observation",
  "receipt expired after observation",
  "migration tag changed",
  "phase B binding changed",
  "phase F deployment mismatch",
  "phase F assets differ",
  "phase F runtime differs",
  "phase F capability differs",
  "phase F ordinary digest differs",
  "phase F Wrangler digest differs",
  "legacy phase F checkpoint",
  "extra phase F field",
  "wrong F version digest",
  "wrong F artifact digest",
  "missing V1 recovery marker",
  "wrong journal target",
  "wrong live slot",
  "wrong mode",
  "outer checkpoint mode differs",
  "checkpoint inventories contradict proof",
  "wrong retained receipt",
  "stale receipt path",
  "duplicate original proof",
  "duplicate original artifact in another directory",
  "changed downloaded member",
  "wrong ZIP digest",
] as const;
type LineageCase = (typeof faults)[number];
type OrdinaryBackend = "free" | "cloud-js" | "linux";

async function liveRolloutFixture(
  t: TestContext,
  fault: LineageCase,
  ordinary?: OrdinaryBackend,
  sidecar = !ordinary,
) {
  const root = await temporary("fortipi-operate-verify-");
  t.after(() => discard(root));
  const directory = resolve(root, "original-live");
  const claims = resolve(directory, "claims");
  const prepared = resolve(root, "prepared");
  const c = candidate();
  c.scope = scope;
  const backend = ordinary ?? "free";
  const cloud = backend === "cloud-js";
  const linux = backend === "linux";
  const paid = cloud || linux;
  const container = { id: "c".repeat(32), name: "fortipi-computerd", namespace: "e".repeat(32) };
  const op = structuredClone(operator);
  if (paid) {
    const deploymentId = "d".repeat(64);
    op.deployment.deploymentId = deploymentId;
    Object.assign(op.runtime.infrastructure, {
      profile: "verified",
      accountPlan: "paid",
      capabilities: [
        {
          capability: cloud ? "loader" : "containers",
          state: "available",
          accountPlan: "paid",
          deploymentId,
          observedAt: 1,
        },
      ],
    });
    op.runtime.execution = cloud
      ? {
          kind: "cloud-js",
          backendId: backend,
          modules: [],
          egress: [],
          onInterrupt: "fail",
        }
      : {
          kind: "linux",
          backendId: backend,
          host: "container",
          imageDigest: c.image.builtManifestDigest,
          runtime: { cpuMs: 1, memoryBytes: 1, timeoutMs: 1 },
        };
  }
  const installedTarget = paid
    ? {
        ...target,
        backend,
        operator: op,
        paidAuthorized: true,
        slot: "paid-validation" as const,
        ...(linux
          ? { containerApplicationId: container.id, containerApplicationName: container.name }
          : {}),
      }
    : target;
  const bindings = [
    { name: "CONTROL_PLANE", class_name: "ControlPlane", namespace_id: after.activeControlPlaneId },
    { name: "AGENT_SESSIONS", class_name: "AgentSession", namespace_id: "5".repeat(32) },
    { name: "WORKSPACES", class_name: "WorkspaceObject", namespace_id: "6".repeat(32) },
    ...(linux
      ? [
          {
            name: "LINUX_CONTAINERS",
            class_name: "LinuxContainerHost",
            namespace_id: container.namespace,
          },
        ]
      : []),
  ];
  const wrangler = {
    compatibility_date: "2026-12-23",
    compatibility_flags: ["nodejs_compat"],
    durable_objects: { bindings },
    migrations: [
      { tag: preCutoverMigrationTag[backend] },
      {
        tag: "v4-retain-v0.1-preview-control",
        renamed_classes: [{ from: "ControlPlane", to: "RetiredControlPlanePreview" }],
      },
      { tag: after.migrationTag, new_sqlite_classes: ["ControlPlane"] },
    ],
    vars: { FORTIPI_CONFIG: op.runtime },
    ...(cloud ? { worker_loaders: [{ binding: "LOADER" }] } : {}),
    ...(linux ? { containers: [{ class_name: "LinuxContainerHost" }] } : {}),
  };
  assert.equal(c.sourceCommit, sourceCommit);
  const configSha256 = await saveJson(resolve(prepared, "wrangler.json"), wrangler);
  await saveJson(resolve(prepared, "prepare-receipt.json"), {
    operator: op,
    sourceCommit,
    assetManifestSha256: c.assetManifestSha256,
  });
  const cli = {
    workerName,
    origin,
    targets: [origin],
    workerVersionId: phases.f.workerVersionId,
    sourceCommit,
    packageVersion: c.version,
    assetManifestSha256: c.assetManifestSha256,
    configSha256: sha256(canonicalJson(op.runtime)),
  };
  const original: DeploymentIdentity = {
    ...phases.f,
    ...(fault === "phase F deployment mismatch"
      ? { deploymentId: deployment("9").deploymentId }
      : {}),
    checkedAt: new Date(Date.now() - 60_000).toISOString(),
    assetManifestSha256: c.assetManifestSha256,
    configSha256,
    runtimeConfigSha256: cli.configSha256,
    publicConfigurationVersion: op.runtime.version,
    backend,
    slot: paid ? "paid-validation" : "production",
    // The synthetic account has no protected operator Free-plan provenance.
    capabilities: { plan: paid ? "paid" : "unknown", loaders: cloud, containers: linux },
    imageDigest: linux ? c.image.builtManifestDigest : null,
  };
  const canary = deployment("8");
  const current: DeploymentIdentity = {
    ...original,
    ...(fault === "wrong live slot" ? { slot: "paid-validation" as const } : {}),
    ...(sidecar
      ? {
          workerVersionId: canary.workerVersionId,
          deploymentId: canary.deploymentId,
          versions: canary.versions,
        }
      : {}),
  };
  const checkedAt = current.checkedAt;
  const sourceProducer = {
    ...producer,
    workflowSha256: sha256(await regularBytes(resolve(repository, producer.workflowPath))),
  };
  const currentReceiptPath = resolve(directory, "deployment.provider-version.json");
  const factsPath = resolve(directory, "recovery-link.json");
  await saveJson(resolve(directory, "deployment.json"), current);
  const child = await (async (): Promise<GateReceipt> => {
    if (!sidecar) {
      await saveJson(resolve(directory, "deployment.cli.json"), cli);
      const deploymentRecord = (await inventory(directory)).find(
        ({ path }) => path === "deployment.json",
      );
      assert.ok(deploymentRecord);
      return {
        schemaVersion: 1,
        kind: "live",
        candidateSha256,
        sourceCommit,
        scope,
        checkedAt,
        producer: sourceProducer,
        claims: [{ id: "deployment", outcome: "pass", result: deploymentRecord }],
        platforms: [],
        deployments: [current],
        files: [],
      };
    }
    const applicationBefore = recoveryCanary(original);
    const beforePath = "application-recovery/application-before.json";
    const afterPath = "application-recovery/application-after.json";
    const saveClaim = (path: string, value: unknown) => saveJson(resolve(claims, path), value);
    const beforeCheckpointSha256 = await saveClaim(beforePath, applicationBefore);
    await saveClaim(
      afterPath,
      continuedCanary(
        applicationBefore,
        beforeCheckpointSha256,
        current.workerVersionId,
        checkedAt,
      ),
    );
    const operationId = "1".repeat(32);
    const intentSha256 = await saveClaim("provider-recovery/intent.json", {
      schemaVersion: 1,
      candidateSha256,
      sourceCommit,
      assetManifestSha256: c.assetManifestSha256,
      operationId,
      beforeCheckpointSha256,
      before: original,
      preparedConfigSha256: configSha256,
      targetSha256: sha256(
        fault === "wrong journal target" ? "another target" : canonicalJson(installedTarget),
      ),
      annotation: `fortipi-recovery-${operationId}`,
      requestedStrategy: "immediate",
      strategyReadBack: false,
    });
    await saveClaim("provider-recovery/upload-attempt.json", { intentSha256 });
    await saveClaim("provider-recovery/deployment-attempt.json", {
      intentSha256,
      versionId: current.workerVersionId,
      requestedStrategy: "immediate",
    });
    const transitionSha256 = await saveClaim("provider-recovery/transition.json", {
      schemaVersion: 1,
      phase: "provider-confirmed",
      operationId,
      intentSha256,
      candidateSha256,
      beforeCheckpointSha256,
      before: original,
      after: current,
      requestedStrategy: "immediate",
      strategyReadBack: false,
      reset: "inferred-from-provider-contract",
      incarnation: "not-observed",
      eviction: "not-observed",
      physicalHostLoss: "not-observed",
      requiresApplicationVerification: true,
    });
    if (fault === "checkpoint inventories contradict proof")
      await chmod(resolve(claims, afterPath), 0o644);
    const checkpointFiles = await inventory(
      resolve(claims, "application-recovery"),
      "application-recovery",
    );
    const proof = {
      schemaVersion: 1,
      sourceCommit,
      candidateSha256,
      operationId,
      transitionSha256,
      before: checkpointFiles.find((file) => file.path === beforePath),
      after: checkpointFiles.find((file) => file.path === afterPath),
    };
    assert.ok(proof.before && proof.after);
    proof.after.mode = 0o600;
    const proofSha256 = await saveClaim("provider-recovery/application-recovery.json", proof);
    const originalDeploymentSha256 = await saveClaim(
      "provider-recovery/original-deployment.json",
      original,
    );
    const originalCliSha256 = await saveClaim(
      "provider-recovery/original-deployment.cli.json",
      cli,
    );
    await saveJson(resolve(directory, "deployment.cli.json"), cli);
    const currentReceiptSha256 = await saveJson(currentReceiptPath, {
      ...cli,
      workerVersionId:
        fault === "wrong retained receipt" ? original.workerVersionId : current.workerVersionId,
    });
    const mode = fault === "wrong mode" ? "verify-existing" : "perform";
    await saveClaim("platform-recovery.json", {
      id: "platform-recovery",
      outcome: "pass",
      identity: { deployments: [original] },
      observation: {
        mode,
        operation: {
          status: "operation-confirmed",
          operationEvidenceSha256: transitionSha256,
          before: original,
          after: current,
        },
      },
    });
    const childFiles = await inventory(claims);
    const result = childFiles.find((file) => file.path === "platform-recovery.json");
    assert.ok(result);
    const child: GateReceipt = {
      schemaVersion: 1,
      kind: "live",
      candidateSha256,
      sourceCommit,
      scope,
      checkedAt,
      producer: sourceProducer,
      claims: [{ id: "platform-recovery", outcome: "pass", result }],
      platforms: [],
      deployments: [original],
      files: childFiles,
    };
    const childGateSha256 = await saveClaim("gate.json", child);
    if (fault === "outer checkpoint mode differs") await chmod(resolve(claims, beforePath), 0o644);
    await saveJson(factsPath, {
      schemaVersion: 1,
      sourceCommit,
      candidateSha256,
      original,
      childStartupObservation: original,
      current,
      childGateSha256,
      originalDeploymentSha256,
      originalCliSha256,
      currentReceiptSha256,
      receiptProvenance: "provider-confirmed-version; not a second CLI invocation",
      mode,
      operationId,
      transitionSha256,
      proofSha256,
      before: proof.before,
      after: proof.after,
      transitionBefore: original,
      transitionAfter: current,
    });
    return child;
  })();

  const versions = new Map<string, object>();
  const providerVersion = (id: string, variables: Record<string, unknown>) => ({
    id,
    resources: {
      script: {
        etag: "same-modules",
        named_handlers: [...bindings.map((row) => row.class_name), "WorkspaceProxy"].map(
          (name) => ({ name }),
        ),
      },
      script_runtime: {
        compatibility_date: wrangler.compatibility_date,
        compatibility_flags: wrangler.compatibility_flags,
        migration_tag: String(after.migrationTag),
        ...(linux
          ? {
              containers: [
                {
                  class_name: "LinuxContainerHost",
                  name: container.name,
                  images: { computerd: `image@${c.image.builtManifestDigest}` },
                },
              ],
            }
          : {}),
      },
      bindings: [
        ...bindings.map((row) => ({ ...row, type: "durable_object_namespace" })),
        { name: "AI", type: "ai" },
        ...(cloud ? [{ name: "LOADER", type: "worker_loader" }] : []),
        ...Object.entries(variables).map(([name, value]) =>
          typeof value === "string"
            ? { name, type: "plain_text", text: value }
            : { name, type: "json", json: value },
        ),
      ],
    },
  });
  let phaseFRequest: ReturnType<typeof gates.githubRequest> | undefined;
  let phaseFVariables: Record<string, unknown> = wrangler.vars;
  const terminal = async () => {
    const checkpoints = [...draft.checkpoints];
    let phaseFProof: Record<string, unknown> | undefined;
    const phaseDeployments = { ...phases };
    for (const phase of ["a", "b", "f"] as const) {
      const phaseWrangler = structuredClone(wrangler);
      const provider = configureRecoveryProviderVersion(phaseWrangler, intent, phase);
      const d: DeploymentIdentity = {
        ...original,
        workerVersionId: phases[phase].workerVersionId,
        deploymentId: phases[phase].deploymentId,
        versions: phases[phase].versions,
        checkedAt: phases[phase].checkedAt,
        configSha256:
          phase === "f" ? original.configSha256 : sha256(`${canonicalJson(phaseWrangler)}\n`),
      };
      if (phase === "f") {
        phaseFVariables = { ...phaseWrangler.vars };
        if (fault === "phase F assets differ") d.assetManifestSha256 = sha256("other assets");
        if (fault === "phase F runtime differs") d.runtimeConfigSha256 = sha256("other runtime");
        if (fault === "phase F capability differs")
          d.capabilities = { ...d.capabilities, plan: "free" };
        if (fault === "phase F ordinary digest differs")
          d.configSha256 = sha256("arbitrary ordinary config");
      }
      phaseDeployments[phase] = d;
      const version = providerVersion(d.workerVersionId, phaseWrangler.vars);
      const versionSha256 = await authenticateRecoveryProviderVersion(
        workerName,
        d.workerVersionId,
        provider.binding,
        async () => version,
        provider.configSha256,
      );
      const state = `phase-${phase}-observed` as const;
      checkpoints[checkpoints.findIndex((row) => row.state === state)] = checkpoint(
        state,
        d,
        { configSha256: provider.configSha256, versionSha256 },
        phaseDeployments,
      );
      if (phase === "f") {
        const effectiveWranglerSha256 = sha256(`${canonicalJson(phaseWrangler)}\n`);
        assert.notEqual(effectiveWranglerSha256, original.configSha256);
        phaseFProof = {
          schemaVersion: fault === "legacy phase F checkpoint" ? 1 : 2,
          phase: "f",
          state: "phase-f-provider-observed",
          recoveryId: intent.recoveryId,
          preparedDirectory: prepared,
          target,
          workerName,
          workerVersionId: d.workerVersionId,
          deploymentId: d.deploymentId,
          providerConfigSha256: provider.configSha256,
          providerVersionSha256:
            fault === "wrong F version digest" ? sha256("different version") : versionSha256,
          ...(fault === "extra phase F field" ? { extra: true } : {}),
          cli: {
            ...cli,
            configSha256: d.runtimeConfigSha256,
            assetManifestSha256: d.assetManifestSha256,
          },
          recordedAt: checkpoints.find((row) => row.state === state)?.recordedAt,
          ...(fault === "legacy phase F checkpoint"
            ? {}
            : {
                ordinaryWranglerSha256: d.configSha256,
                effectiveWranglerSha256:
                  fault === "phase F Wrangler digest differs"
                    ? sha256("altered effective file")
                    : effectiveWranglerSha256,
              }),
        };
      }
      if (phase === "b" && fault === "phase B binding changed") version.resources.bindings.pop();
      versions.set(d.workerVersionId, version);
    }
    const receipt = terminalReceipt({
      ...draft,
      producer: sourceProducer,
      phases: phaseDeployments,
      checkpoints,
    });
    const pin = receipt.checkpoints.find(({ state }) => state === "phase-f-observed");
    assert.ok(pin && "artifact" in pin && phaseFProof);
    const members = resolve(root, "phase-f");
    await saveJson(resolve(members, "phase-f-checkpoint.json"), phaseFProof);
    const zip = await directoryArchive(members);
    t.after(zip.close);
    pin.artifact.artifactDigest = `sha256:${sha256(fault === "wrong F artifact digest" ? "wrong F ZIP" : zip.bytes)}`;
    const server = await httpFixture((req, res) => {
      assert.equal(req.method, "GET");
      assert.equal(
        req.url,
        `/repos/scottdraper8/fortipi/actions/artifacts/${pin.artifact.artifactId}/zip`,
      );
      res.end(zip.bytes);
    });
    t.after(server.close);
    phaseFRequest = gates.githubRequest(undefined, server.transport);
    return receipt;
  };
  const receipt = ordinary
    ? cutoverReceiptFromCustody(
        {
          ...binding,
          runId: sourceProducer.runId,
          runAttempt: sourceProducer.runAttempt,
          backend,
          sourceCommit,
          candidateSha256,
          confirmation: `deploy v0.1.0 ${sourceCommit} ${scope} final-v0.1-control-cutover`,
        },
        { ...before, migrationTag: preCutoverMigrationTag[backend] },
        {
          ...after,
          workerVersionId: original.workerVersionId,
          deploymentId: original.deploymentId,
        },
        "2026-12-23T00:00:00.000Z",
      )
    : await terminal();
  const controlFile = ordinary ? "cutover-receipt.json" : "post-cutover-recovery-receipt.json";
  await saveJson(resolve(directory, controlFile), receipt);
  if (fault === "missing V1 recovery marker")
    delete phaseFVariables.FORTIPI_POST_CUTOVER_RECOVERY_BINDING;
  const currentVersion = providerVersion(current.workerVersionId, phaseFVariables);
  if (fault === "namespace replaced") {
    const control = bindings[0];
    assert.ok(control);
    control.namespace_id = "9".repeat(32);
    currentVersion.resources.bindings[0] = { ...control, type: "durable_object_namespace" };
  }
  if (fault === "migration tag changed")
    currentVersion.resources.script_runtime.migration_tag = before.migrationTag;
  versions.set(current.workerVersionId, currentVersion);
  const gate: GateReceipt = {
    ...child,
    deployments: [current],
    claims: sidecar
      ? child.claims.map((claim) => ({
          ...claim,
          result: { ...claim.result, path: `claims/${claim.result.path}` },
        }))
      : child.claims,
    files: await inventory(directory),
  };
  await saveJson(resolve(directory, "gate.json"), gate);
  for (const { path } of [...gate.files, { path: "gate.json" }])
    await chmod(resolve(directory, path), 0o644);
  const archive = await completedLiveArchive(directory, gate, fault === "wrong ZIP digest");
  t.after(() => archive.close());
  if (fault === "changed downloaded member") await writeFile(factsPath, "{}\n");
  const proofsPath = resolve(root, "proofs.json");
  const entry = { artifact: archive.reference, directory };
  const proofs = [entry];
  if (fault === "duplicate original proof") proofs.push(entry);
  if (fault === "duplicate original artifact in another directory") {
    const copy = resolve(root, "duplicate");
    await saveJson(resolve(copy, "gate.json"), gate);
    proofs.push({ ...entry, directory: copy });
  }
  await saveJson(proofsPath, { schemaVersion: 1, candidateArtifact: {}, proofs });
  const candidatePath = resolve(root, "candidate.json");
  const installation = resolve(root, "installed.json");
  const out = resolve(root, "observed", "deployment.json");
  await saveJson(installation, {
    candidatePath,
    candidateSha256,
    target: installedTarget,
    prepared,
    consumer: root,
  });
  return {
    root,
    c,
    candidatePath,
    checkedAt,
    directory,
    claims,
    child,
    installation,
    out,
    proofsPath,
    archive,
    receipt,
    phaseFRequest,
    controlFile,
    container,
    versions,
    bindings,
    original,
    current,
    currentReceiptPath,
    factsPath,
    previous:
      fault === "stale receipt path" || !sidecar
        ? resolve(directory, "deployment.cli.json")
        : currentReceiptPath,
  };
}

async function runVerifyLineage(t: TestContext) {
  const hooks = guardReadonlyVerifierImports();
  t.after(() => hooks.deregister());
  fixtureEnvironment(t, {
    CLOUDFLARE_ACCOUNT_ID: account,
    CLOUDFLARE_API_TOKEN: "synthetic-provider-only",
    GITHUB_RUN_ID: "1001",
    GITHUB_RUN_ATTEMPT: "1",
  });
  let f: Awaited<ReturnType<typeof liveRolloutFixture>>;
  let historicalChecks = 0;
  mock.module(new URL("../../prepare-release.ts", import.meta.url), {
    exports: {
      ...prepare,
      async loadWorkflowCandidate(path: string) {
        assert.equal(path, f.candidatePath);
        return { candidate: f.c, hash: candidateSha256 };
      },
      async execute(_binary: string, args: string[]) {
        assert.deepEqual(args, [
          "scripts/verify-release-gates.ts",
          "deployment",
          "--candidate",
          f.candidatePath,
          "--proofs",
          f.proofsPath,
          "--account-binding-sha256",
          accountBindingSha256,
        ]);
        return { code: 0 };
      },
    },
  });
  mock.module(new URL("../../verify-release-gates.ts", import.meta.url), {
    cache: true,
    exports: {
      ...gates,
      async privilegedCheckout(value: unknown) {
        assert.equal(value, f.c);
      },
    },
  });
  // Resolve the real historical reader under the same read-only import boundary.
  // The incident ZIP digests are fixed in source, so stub only archive authentication.
  const historical: typeof import("../../post-cutover-deploy-recovery.ts") = await import(
    "../../post-cutover-deploy-recovery.ts"
  );
  mock.module(new URL("../../post-cutover-deploy-recovery.ts", import.meta.url), {
    exports: {
      ...historical,
      async authenticatePostCutoverRecoveryArtifacts({ receipt }: { receipt: unknown }) {
        assert.deepEqual(receipt, f.receipt);
        historicalChecks++;
        historical.assertPostCutoverRecoveryReceipt(receipt);
        assert.ok(f.phaseFRequest);
        return historical.readAuthenticatedPhaseFCheckpoint(receipt, f.phaseFRequest);
      },
    },
  });
  const { operateDeployment } = await import("../../deploy-smoke.ts");
  const cases = [
    ...faults.map((fault) => ({ fault, backend: undefined, sidecar: true })),
    ...(["free", "cloud-js", "linux"] as const).flatMap((backend) => [
      { fault: "linked" as const, backend, sidecar: false },
      { fault: "linked" as const, backend, sidecar: true },
      {
        fault: "different deployment, same version" as const,
        backend,
        sidecar: backend !== "free",
      },
    ]),
    ...(["wrong mode", "wrong retained receipt"] as const).map((fault) => ({
      fault,
      backend: "free" as const,
      sidecar: true,
    })),
  ];
  for (const { fault, backend, sidecar } of cases)
    await t.test(
      backend ? `ordinary ${backend} (${sidecar ? "provider" : "CLI"}): ${fault}` : fault,
      async (caseTest) => {
        f = await liveRolloutFixture(caseTest, fault, backend, sidecar);
        const originalBytes = await inventory(f.directory);
        let expired = false;
        const now = Date.now.bind(Date);
        caseTest.mock.method(Date, "now", () =>
          expired ? Date.parse(f.checkedAt) + 6 * 3600_000 + 1 : now(),
        );
        const providerReads: string[] = [];
        const versionReads: string[] = [];
        let rolloutReads = 0;
        let finalCustodyInventoryRead = false;
        let applicationReads = 0;
        const effects: string[] = [];
        const get = (input: string, init?: RequestInit) => {
          if ((init?.method ?? "GET") !== "GET" || init?.body) effects.push(input);
          assert.deepEqual(effects, [], "Verification must not send mutations");
          const url = new URL(input);
          if (url.hostname === "api.github.com" || url.hostname === "fixture.blob.core.windows.net")
            return f.archive.transport(input, init);
          if (url.origin === origin) {
            applicationReads++;
            assert.equal(url.pathname, "/health");
            assert.equal(init?.headers, undefined);
            return Response.json({ status: "ok", protocolVersion: "1.0" });
          }
          assert.equal(url.origin, "https://api.cloudflare.com");
          const accountPrefix = `/client/v4/accounts/${account}`;
          assert.ok(url.pathname.startsWith(`${accountPrefix}/`));
          assert.deepEqual(init?.headers, { Authorization: "Bearer synthetic-provider-only" });
          const endpoint = url.pathname.slice(accountPrefix.length);
          providerReads.push(endpoint);
          const worker = `/workers/scripts/${workerName}`;
          let result: unknown;
          if (endpoint === "/workers/subdomain") result = { subdomain: "example" };
          else if (endpoint === `${worker}/subdomain`) result = { enabled: true };
          else if (endpoint === `${worker}/deployments`) {
            rolloutReads++;
            if (fault === "receipt expired after observation" && rolloutReads === 4) expired = true;
            const active =
              fault === "stale F"
                ? f.original
                : fault === "unrelated version"
                  ? phases.b
                  : f.current;
            const changeId =
              fault === "different deployment, same version" ||
              (fault === "rollout changed during verify" && rolloutReads > 1) ||
              (fault === "rollout changed during final custody" && finalCustodyInventoryRead);
            result = {
              deployments: [
                {
                  id: changeId ? deployment("9").deploymentId : active.deploymentId,
                  strategy: "percentage",
                  versions:
                    fault === "split rollout during final custody" && finalCustodyInventoryRead
                      ? [
                          { version_id: active.workerVersionId, percentage: 90 },
                          { version_id: phases.f.workerVersionId, percentage: 10 },
                        ]
                      : [{ version_id: active.workerVersionId, percentage: 100 }],
                },
              ],
            };
          } else if (endpoint.startsWith(`${worker}/versions/`)) {
            const versionId = endpoint.slice(`${worker}/versions/`.length);
            versionReads.push(versionId);
            const version = f.versions.get(versionId);
            assert.ok(version);
            if (fault === "active namespace rotated after observation" && rolloutReads === 3) {
              const rotated = structuredClone(version);
              const binding = (object(object(rotated).resources).bindings as unknown[])
                .map(object)
                .find(({ name }) => name === "CONTROL_PLANE");
              assert.ok(binding);
              binding.namespace_id = "9".repeat(32);
              result = rotated;
            } else result = version;
          } else if (
            endpoint === `/containers/applications/${f.container.id}` &&
            backend === "linux"
          ) {
            result = {
              id: f.container.id,
              account_id: account,
              name: f.container.name,
              scheduling_policy: "durable_object",
              durable_objects: { namespace_id: f.container.namespace },
              configuration: { image: `image@${f.c.image.builtManifestDigest}` },
            };
          } else {
            assert.equal(endpoint, "/workers/durable_objects/namespaces");
            assert.equal(url.search, "?page=1&per_page=1000");
            result = [
              ...namespaces.map((row) => ({
                script: row.script,
                class: row.className,
                use_sqlite: true,
                id:
                  row.className === "ControlPlane"
                    ? fault === "active namespace rotated after observation" && rolloutReads === 3
                      ? "9".repeat(32)
                      : f.bindings[0]?.namespace_id
                    : row.className === "RetiredControlPlanePreview" &&
                        fault === "retired namespace rotated after observation" &&
                        rolloutReads === 3
                      ? "9".repeat(32)
                      : row.id,
              })),
              ...f.bindings.slice(1).map((row) => ({
                script: workerName,
                class: row.class_name,
                use_sqlite: true,
                id: row.namespace_id,
              })),
            ];
            if (rolloutReads === 3) finalCustodyInventoryRead = true;
          }
          return Response.json({ success: true, result });
        };
        caseTest.mock.method(globalThis, "fetch", async (input: string, init?: RequestInit) =>
          get(String(input), init),
        );
        const run = () =>
          operateDeployment(
            "verify",
            f.installation,
            f.out,
            `verify v0.1.0 ${sourceCommit} ${scope}`,
            f.proofsPath,
            f.previous,
          );
        const previousChecks = historicalChecks;
        if (fault === "linked" && !backend) {
          // The originalHistory caller's direct use of the downloaded claims fails
          // before provider reads on GitHub-style 0644 checkpoints.
          await assert.rejects(
            validateRecoveryRetention({
              candidate: f.c,
              candidateSha256,
              kind: "live",
              child: f.child,
              claimsDirectory: f.claims,
              deployment: f.current,
              originalCliPath: resolve(f.directory, "deployment.cli.json"),
              currentReceiptPath: f.currentReceiptPath,
              factsPath: f.factsPath,
              proofsPath: f.proofsPath,
              request: f.archive.request,
            }),
            { code: "ERR_ASSERTION", actual: 0o644, expected: 0o600 },
          );
        }
        if (fault === "linked") {
          await run();
          assert.equal(historicalChecks, previousChecks + (backend ? 0 : 1));
          assert.deepEqual(versionReads, [
            ...(backend
              ? []
              : [phases.a.workerVersionId, phases.b.workerVersionId, phases.f.workerVersionId]),
            ...(backend ? [] : [f.current.workerVersionId]),
            f.current.workerVersionId,
            f.current.workerVersionId,
            f.current.workerVersionId,
          ]);
          assert.deepEqual(
            await regularBytes(resolve(f.root, "observed", f.controlFile)),
            await regularBytes(resolve(f.directory, f.controlFile)),
          );
          const fresh = object(await readJson(f.out));
          assert.deepEqual({ ...fresh, checkedAt: f.checkedAt }, f.current);
          assert.ok(Date.parse(String(fresh.checkedAt)) > Date.parse(f.checkedAt));
          assert.equal(applicationReads, 1);
        } else {
          const failures: Record<Exclude<LineageCase, "linked">, RegExp> = {
            "stale F": /Current custody is not the linked canary rollout/,
            "unrelated version": /Current custody is not the linked canary rollout/,
            "different deployment, same version": backend
              ? /Evidence target changed without authenticated recovery/
              : /Current custody is not the linked canary rollout/,
            "rollout changed during verify":
              /Evidence target changed without authenticated recovery/,
            "rollout changed during final custody": /Rollout changed during verify/,
            "split rollout during final custody": /Rollout changed during verify/,
            "namespace replaced": /Expected values to be strictly equal/,
            "active namespace rotated after observation": /Expected values to be strictly equal/,
            "retired namespace rotated after observation": /Expected values to be strictly equal/,
            "receipt expired after observation": /Stale\/future proof/,
            "migration tag changed": /v5-v0.1-release-control/,
            "phase B binding changed": /Expected values to be strictly equal/,
            "phase F deployment mismatch": /Recovery did not start at phase F/,
            "phase F assets differ": /Recovery did not start at phase F/,
            "phase F runtime differs": /Recovery did not start at phase F/,
            "phase F capability differs": /Recovery did not start at phase F/,
            "phase F ordinary digest differs": /Recovery did not start at phase F/,
            "phase F Wrangler digest differs": /Phase F effective Wrangler digest differs/,
            "legacy phase F checkpoint": /Versioned phase F Wrangler proof required/,
            "extra phase F field": /Expected values to be strictly deep-equal/,
            "wrong F version digest": /Expected values to be strictly equal/,
            "wrong F artifact digest": /GitHub archive digest mismatch/,
            "missing V1 recovery marker": /Expected values to be strictly equal/,
            "wrong journal target": /Expected values to be strictly equal/,
            "wrong live slot": /Original live slot differs/,
            "wrong mode": /perform/,
            "outer checkpoint mode differs": /Recovery inventories disagree/,
            "checkpoint inventories contradict proof": /Checkpoint inventory differs from proof/,
            "wrong retained receipt": /Expected values to be strictly deep-equal/,
            "stale receipt path": /One exact original live version receipt required/,
            "duplicate original proof": /One exact original live version receipt required/,
            "duplicate original artifact in another directory": /Duplicate original live artifact/,
            "changed downloaded member": /Artifact payload differs from retained inventory/,
            "wrong ZIP digest": /GitHub archive digest mismatch/,
          };
          await assert.rejects(run, failures[fault]);
          if (fault.includes("namespace rotated after observation")) {
            assert.equal(applicationReads, 1);
            assert.equal(rolloutReads, 3);
          }
          if (
            fault.includes("checkpoint mode") ||
            fault.includes("contradict proof") ||
            fault === "wrong retained receipt" ||
            fault === "wrong mode"
          )
            assert.equal(rolloutReads, 0);
          await assert.rejects(regularBytes(f.out), { code: "ENOENT" });
          await assert.rejects(regularBytes(resolve(f.root, "observed", f.controlFile)), {
            code: "ENOENT",
          });
        }
        if (
          fault === "linked" ||
          fault.endsWith("during final custody") ||
          fault === "receipt expired after observation"
        ) {
          const worker = `/workers/scripts/${workerName}`;
          assert.deepEqual(providerReads.slice(-4), [
            `${worker}/deployments`,
            `${worker}/versions/${f.current.workerVersionId}`,
            "/workers/durable_objects/namespaces",
            `${worker}/deployments`,
          ]);
          assert.equal(rolloutReads, 4);
          assert.equal(applicationReads, 1);
        }
        assert.equal(
          f.archive.downloads(),
          fault === "stale receipt path" || fault.startsWith("duplicate original") ? 0 : 1,
        );
        assert.deepEqual(effects, []);
        assert.deepEqual(await inventory(f.directory), originalBytes);
      },
    );
}

if (process.argv.includes(controlled))
  test("controlled operateDeployment verify", runVerifyLineage);
else
  test("actual verify binds the original terminal live ZIP to the current canary without mutations", {
    timeout: 35000,
  }, async () => {
    await promisify(execFile)(
      process.execPath,
      [resolve(import.meta.dirname, "readonly-verifier-imports.ts")],
      { env: prepare.childEnvironment(), timeout: 5000, maxBuffer: 32_000 },
    );
    await promisify(execFile)(
      process.execPath,
      ["--experimental-test-module-mocks", import.meta.filename, controlled],
      {
        env: prepare.childEnvironment(),
        timeout: 30000,
        maxBuffer: 200_000,
      },
    );
  });
