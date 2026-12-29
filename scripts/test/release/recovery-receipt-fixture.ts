import { resolve } from "node:path";
import { failedWorkspaceReclaimDigest } from "../../../packages/fortipi-contract/dist/index.js";
import { repository } from "../../build-workspaces.ts";
import type { TargetDescriptor } from "../../deploy-smoke.ts";
import {
  type CutoverInventoryEntry,
  cutoverReceiptFromCustody,
  cutoverReleaseTag,
  preCutoverMigrationTag,
} from "../../live-infrastructure-identity.ts";
import type * as recovery from "../../post-cutover-deploy-recovery.ts";
import {
  type PhaseFProviderEvidence,
  postCutoverRecoveryId,
  recoveryCheckpointEvidenceSha256,
} from "../../post-cutover-recovery-evidence.ts";
import { postCutoverRecoveryConfirmation } from "../../release-operation-confirmation.ts";
import {
  releaseCapacityBytes,
  releaseWorkspaceCreateBody,
  stableReleaseAgentRequestId,
} from "../../release-resource-identities.ts";
import * as gates from "../../verify-release-gates.ts";

const { canonicalJson, object, regularBytes, sha256 } = gates;
const fixtureUuid = (digit: string) =>
  `${digit.repeat(8)}-${digit.repeat(4)}-4${digit.repeat(3)}-8${digit.repeat(3)}-${digit.repeat(12)}`;

// Synthetic authority facts with the real closed receipt shape. The historical
// artifact authentication port is substituted; the original live ZIP is not.
export async function fixtureIntent(
  { sourceCommit, tag, scope }: gates.CandidateManifest,
  target: TargetDescriptor,
  candidateSha256: string,
  fixtureProducer?: gates.Producer,
) {
  const workerName = gates.string(object(object(target.operator).deployment).name);
  const recordedAt = new Date().toISOString();
  const failedCandidateSha256 = sha256("historical candidate");
  const historicalSource = "c".repeat(40);
  const ns = (digit: string, className: string): CutoverInventoryEntry => ({
    id: digit.repeat(32),
    script: workerName,
    className,
    useSqlite: true,
    qualifying: true,
  });
  const retired = ns("8", "RetiredControlPlane");
  const earlier = [ns("9", "ControlPlane"), retired];
  const later = [ns("1", "ControlPlane"), retired, ns("9", "RetiredControlPlanePreview")];
  const cutover = cutoverReceiptFromCustody(
    {
      sourceCommit: historicalSource,
      candidateSha256: failedCandidateSha256,
      scope,
      runId: 4,
      runAttempt: 1,
      confirmation: `deploy ${tag} ${historicalSource} ${scope} final-v0.1-control-cutover`,
      workerName,
      backend: "free",
    },
    {
      workerVersionId: fixtureUuid("5"),
      deploymentId: fixtureUuid("6"),
      migrationTag: preCutoverMigrationTag.free,
      activeControlPlaneId: "9".repeat(32),
      retiredControlPlaneId: retired.id,
      inventory: earlier,
      inventorySha256: sha256(canonicalJson(earlier)),
    },
    {
      workerVersionId: fixtureUuid("7"),
      deploymentId: fixtureUuid("8"),
      migrationTag: cutoverReleaseTag,
      activeControlPlaneId: "1".repeat(32),
      retiredControlPlaneId: retired.id,
      retiredPreviewId: "9".repeat(32),
      inventory: later,
      inventorySha256: sha256(canonicalJson(later)),
    },
    recordedAt,
  );
  const artifact = (name: string, artifactId: number) => ({
    runId: 4,
    runAttempt: 1,
    artifactId,
    artifactName: name,
    artifactDigest: `sha256:${sha256(name)}`,
    candidateSha256: failedCandidateSha256,
  });
  const descriptor = {
    schemaVersion: 1 as const,
    failedRunId: 4,
    failedRunAttempt: 1,
    failedDeploymentJobId: 1,
    cleanupJobId: 2,
    sourceCommit: historicalSource,
    candidate: artifact("candidate", 1),
    cutover: artifact("cutover", 2),
    ownership: artifact("ownership", 3),
    custody: artifact("custody", 4),
    cleanup: artifact("cleanup", 5),
  };
  const hashes = {
    cutoverReceiptSha256: sha256(canonicalJson(cutover)),
    ownershipSha256: sha256("ownership"),
    custodySha256: sha256("custody"),
    cleanupSha256: sha256("cleanup"),
  };
  const createRequest = releaseWorkspaceCreateBody(failedCandidateSha256, "workspace");
  const historicalAuthority = {
    descriptor,
    ...hashes,
    failure: { stage: "agent", code: "quota_exceeded" },
    cleanup: { state: "complete" },
    oldAgentRequest: { requestId: stableReleaseAgentRequestId },
    oldWorkspaceRequest: createRequest,
    currentV5: cutover.after,
    failedCandidateSha256,
    stableAgentRequestId: stableReleaseAgentRequestId,
    newSourceCommit: sourceCommit,
    newCandidateSha256: candidateSha256,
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
  const workflowPath = ".github/workflows/deploy.yml";
  const producer = fixtureProducer ?? {
    workflowPath,
    workflowSha256: sha256(await regularBytes(resolve(repository, workflowPath))),
    workflowId: 1,
    runId: 10,
    runAttempt: 1,
  };
  const roles = (phase: string, count: number) =>
    Array.from({ length: count }, (_, i) => ({
      name: `${phase}-${i}`,
      mintRequestId: `${phase}-mint-${i}`,
      revokeRequestId: `${phase}-revoke-${i}`,
    }));
  const requests: recovery.PostCutoverRecoveryRequestIdentities = {
    selection: {
      executorIds: ["selection-a", "selection-b"],
      conversationRequestIds: Object.fromEntries(
        Array.from({ length: 6 }, (_, i) => [`case-${i}`, `conversation-${i}`]),
      ),
      roles: roles("selection", 15),
      executorRevocations: ["revoke-a", "revoke-b"],
    },
    device: {
      allocationId: "allocation",
      executorIds: { a: "device-a", b: "device-b" },
      roles: roles("device", 6).map((role) => ({ ...role, grantId: `${role.name}-grant` })),
    },
  };
  const input = {
    reclaimRequestId: "reclaim",
    historicalAuthorityDigest,
    failedRunId: descriptor.failedRunId,
    failedRunAttempt: descriptor.failedRunAttempt,
    failedCandidateSha256,
    recoveryCandidateSha256: candidateSha256,
    recoverySourceSha: sha256(sourceCommit),
    controlPlaneDeploymentId: sha256("historical deployment"),
    createRequest,
  };
  const intent: recovery.PostCutoverRecoveryIntent = {
    schemaVersion: 2,
    kind: "post-cutover-deploy-recovery-intent",
    producer,
    runId: producer.runId,
    runAttempt: producer.runAttempt,
    producerJobId: 11,
    scope,
    tag,
    sourceCommit,
    candidateSha256,
    recoveryId,
    workerName,
    confirmation: postCutoverRecoveryConfirmation(tag, sourceCommit, scope, {
      runId: descriptor.failedRunId,
      runAttempt: descriptor.failedRunAttempt,
      failedCandidateSha256,
    }),
    target,
    targetSha256,
    historicalAuthority,
    historicalAuthorityDigest,
    historical: { ...descriptor, ...hashes },
    preDeployCustodyExpectation: cutover.after,
    preDeployCustodySha256: sha256(canonicalJson(cutover.after)),
    selection: {
      executorIds: requests.selection.executorIds,
      phaseATarget: target,
      phaseATargetSha256: targetSha256,
    },
    requests,
    reclaim: { input, deployedDigest: await failedWorkspaceReclaimDigest(input) },
    recordedAt,
  };
  return { intent, cutover };
}

export function fixtureTerminalReceipt(
  { intent, cutover }: Awaited<ReturnType<typeof fixtureIntent>>,
  before: gates.DeploymentIdentity,
  phaseF: PhaseFProviderEvidence,
): recovery.PostCutoverRecoveryReceipt {
  const { producer, sourceCommit, scope, candidateSha256, recordedAt } = intent;
  const phase = (version: string, deployment: string) => ({
    ...before,
    workerVersionId: fixtureUuid(version),
    deploymentId: fixtureUuid(deployment),
    versions: [{ versionId: fixtureUuid(version), percentage: 100 }],
  });
  const phases = { a: phase("e", "2"), b: phase("3", "9"), f: before };
  const { input, deployedDigest } = intent.reclaim;
  const principal = `bootstrap_${"a".repeat(32)}`;
  const reclaim = {
    reclaimRequestId: input.reclaimRequestId,
    authorityDigest: deployedDigest,
    createRequestDigest: sha256(canonicalJson(input.createRequest)),
    historicalPrincipalId: principal,
    requestKey: `create:${principal}:${input.createRequest.requestId}`,
    observation: "absent" as const,
    state: "absent" as const,
    releasedBytes: 0,
    persisted: true as const,
  };
  const { control, agent, selectionWorkspace, admission } = releaseCapacityBytes;
  const capacity = {
    afterReclaim: control,
    stableAgent: control + agent,
    selection: control + agent + selectionWorkspace,
    device: admission,
  };
  const device = { agentId: "agent", workspaceId: "workspace" };
  const artifact = (phase: string, artifactId: number) => ({
    runId: producer.runId,
    runAttempt: producer.runAttempt,
    artifactId,
    artifactName: `post-cutover-recovery-${phase}-${sourceCommit}-${scope}-${producer.runId}-${producer.runAttempt}`,
    artifactDigest: `sha256:${sha256(phase)}`,
    candidateSha256,
  });
  const checkpoint = (
    state: recovery.RecoveryCheckpointState,
    artifact?: gates.ArtifactReference,
    deployment?: gates.DeploymentIdentity,
    provider?: { configSha256: string; versionSha256: string },
  ) => ({
    state,
    recordedAt,
    evidenceSha256: recoveryCheckpointEvidenceSha256(state, {
      intent: object(intent),
      phases,
      reclaim,
      capacity,
      device,
      ...(provider ? { provider } : {}),
    }),
    ...(deployment ? { deployment } : {}),
    ...(artifact ? { artifact } : {}),
    ...(provider
      ? {
          providerConfigSha256: provider.configSha256,
          providerVersionSha256: provider.versionSha256,
        }
      : {}),
  });
  const digest = { configSha256: sha256("config"), versionSha256: sha256("version") };
  const reclaimArtifact = artifact("reclaim", 3);
  return {
    schemaVersion: 2,
    kind: "post-cutover-deploy-recovery-receipt",
    producer,
    producerJobId: intent.producerJobId,
    intent,
    historicalCutover: cutover,
    preDeployCustody: cutover.after,
    phases,
    reclaim,
    capacity,
    device,
    stateArtifact: artifact("selection-state", 6),
    checkpoints: [
      checkpoint("intent-uploaded", artifact("intent", 1)),
      checkpoint("phase-a-observed", artifact("phase-a", 2), phases.a, digest),
      checkpoint("reclaim-intent-persisted", reclaimArtifact),
      checkpoint("control-released", reclaimArtifact),
      checkpoint("phase-b-observed", artifact("phase-b", 4), phases.b, digest),
      checkpoint("phase-f-observed", artifact("phase-f", 5), phases.f, {
        configSha256: phaseF.providerConfigSha256,
        versionSha256: phaseF.providerVersionSha256,
      }),
      checkpoint("terminal", undefined, phases.f),
    ],
  };
}
