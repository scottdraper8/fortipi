import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import test from "node:test";
import { repository } from "../../build-workspaces.ts";
import {
  type CutoverBeforeState,
  type CutoverBinding,
  cutoverReceiptFromCustody,
} from "../../live-infrastructure-identity.ts";
import {
  assertPostCutoverRecoveryControl,
  configureRecoveryProviderVersion,
  postCutoverRecoveryId,
  recoveryCheckpointEvidenceSha256,
} from "../../post-cutover-recovery-evidence.ts";
import { postCutoverRecoveryConfirmation } from "../../release-operation-confirmation.ts";
import {
  releaseCapacityBytes,
  releaseWorkspaceCreateBody,
  stableReleaseAgentRequestId,
} from "../../release-resource-identities.ts";
import { canonicalJson, type DeploymentIdentity, sha256 } from "../../verify-release-gates.ts";

const sourceCommit = "a".repeat(40);
const candidateSha256 = "b".repeat(64);
const failedCandidateSha256 = "d".repeat(64);
const workerName = "fortipi-recovery-fixture";
const scope = "fortipi";
const inventory = [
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
const retired = inventory[1];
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
  inventory,
  inventorySha256: sha256(canonicalJson(inventory)),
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
  accountBindingSha256: "e".repeat(64),
  slot: "production",
  workerName,
  origin: "https://fixture.example.workers.dev",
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
operator.deployment.origin = "https://fixture.example.workers.dev";
const target = {
  schemaVersion: 1,
  backend: "free",
  accountBindingSha256: "e".repeat(64),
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
) => {
  const provider = deploymentValue
    ? { configSha256: "2".repeat(64), versionSha256: "3".repeat(64) }
    : undefined;
  return {
    state,
    recordedAt: "2026-12-23T00:02:00.000Z",
    evidenceSha256: recoveryCheckpointEvidenceSha256(state, {
      intent,
      phases,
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

test("strict post-cutover validator cross-binds draft, terminal receipt, and hashes", () => {
  assert.doesNotThrow(() => assertPostCutoverRecoveryControl(draft, expected));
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
  const receipt = {
    ...draft,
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
      ...draft.checkpoints.map((row, index) => ({
        ...row,
        artifact: artifact(row.state, index),
      })),
      {
        state: "terminal",
        recordedAt: "2026-12-23T00:03:00.000Z",
        evidenceSha256: recoveryCheckpointEvidenceSha256("terminal", {
          intent,
          phases,
          reclaim,
          capacity: terminalCapacity,
          device,
        }),
        deployment: phases.f,
      },
    ],
  };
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
