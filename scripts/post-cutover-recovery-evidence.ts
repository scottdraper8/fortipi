import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import {
  assertCutoverReceipt,
  assertReceiptMatchesCustody,
} from "./live-infrastructure-identity.ts";
import { postCutoverRecoveryConfirmation } from "./release-operation-confirmation.ts";
import {
  releaseCapacityBytes,
  releaseWorkspaceRequestId,
  stableReleaseAgentRequestId,
} from "./release-resource-identities.ts";
import { assertTarget } from "./target-descriptor.ts";
import {
  assertDeployment,
  assertProducer,
  canonicalJson,
  integer,
  object,
  sha256,
  string,
} from "./verify-release-gates.ts";

export interface RecoveryControlExpectation {
  sourceCommit: string;
  candidateSha256: string;
  scope: string;
  workerName: string;
  backend: "free" | "cloud-js" | "linux";
  runId?: number;
  maximumRunAttempt?: number;
  terminal?: boolean;
}

const checkpointStates = [
  "intent-uploaded",
  "phase-a-observed",
  "reclaim-intent-persisted",
  "workspace-tombstoned",
  "control-released",
  "phase-b-observed",
  "phase-f-observed",
  "terminal",
] as const;
type CheckpointState = (typeof checkpointStates)[number];

function exactKeys(
  value: Record<string, unknown>,
  required: readonly string[],
  optional: readonly string[] = [],
) {
  const allowed = new Set([...required, ...optional]);
  assert.deepEqual(
    Object.keys(value)
      .filter((key) => !optional.includes(key))
      .sort(),
    [...required].sort(),
  );
  assert.ok(Object.keys(value).every((key) => allowed.has(key)));
}

const descriptorKeys = [
  "schemaVersion",
  "failedRunId",
  "failedRunAttempt",
  "failedDeploymentJobId",
  "cleanupJobId",
  "candidate",
  "cutover",
  "ownership",
  "custody",
  "cleanup",
] as const;

function validateArtifactReference(value: unknown) {
  const reference = object(value);
  exactKeys(reference, [
    "runId",
    "runAttempt",
    "artifactId",
    "artifactName",
    "artifactDigest",
    "candidateSha256",
  ]);
  integer(reference.runId);
  integer(reference.runAttempt);
  integer(reference.artifactId);
  string(reference.artifactName, 512);
  assert.match(string(reference.artifactDigest), /^sha256:[a-f0-9]{64}$/);
  assert.match(string(reference.candidateSha256), /^[a-f0-9]{64}$/);
}

function validateHistoricalLineage(
  historical: Record<string, unknown>,
  authority: Record<string, unknown>,
) {
  exactKeys(historical, [
    ...descriptorKeys,
    "sourceCommit",
    "cutoverReceiptSha256",
    "ownershipSha256",
    "custodySha256",
    "cleanupSha256",
  ]);
  const descriptor = object(authority.descriptor);
  exactKeys(descriptor, [...descriptorKeys, "sourceCommit"]);
  assert.equal(historical.schemaVersion, 1);
  for (const key of ["failedRunId", "failedRunAttempt", "failedDeploymentJobId", "cleanupJobId"])
    integer(historical[key]);
  assert.match(string(historical.sourceCommit), /^[a-f0-9]{40}$/);
  for (const key of ["candidate", "cutover", "ownership", "custody", "cleanup"]) {
    validateArtifactReference(historical[key]);
    assert.deepEqual(historical[key], descriptor[key]);
  }
  for (const key of descriptorKeys.filter(
    (key) => !["candidate", "cutover", "ownership", "custody", "cleanup"].includes(key),
  ))
    assert.deepEqual(historical[key], descriptor[key]);
  assert.equal(historical.sourceCommit, descriptor.sourceCommit);
  for (const key of ["cutoverReceiptSha256", "ownershipSha256", "custodySha256", "cleanupSha256"])
    assert.match(string(historical[key]), /^[a-f0-9]{64}$/);
}

function digestJson(domain: string, value: unknown): string {
  return createHash("sha256")
    .update(`fortipi:${domain}:v1\n${canonicalJson(value)}`)
    .digest("hex");
}

function failedWorkspaceReclaimDigest(input: Record<string, unknown>): string {
  const createRequest = object(input.createRequest);
  return digestJson("failed-workspace-reclaim", {
    ...input,
    createRequestDigest: sha256(canonicalJson(createRequest)),
  });
}

export function recoveryProviderBinding(
  intent: {
    recoveryId: string;
    sourceCommit: string;
    candidateSha256: string;
    targetSha256: string;
    historicalAuthorityDigest: string;
    reclaim: { deployedDigest: string };
  },
  phase: "a" | "b" | "f",
): string {
  return sha256(
    canonicalJson({
      kind: "post-cutover-deploy-recovery-provider-binding",
      phase,
      recoveryId: intent.recoveryId,
      sourceCommit: intent.sourceCommit,
      candidateSha256: intent.candidateSha256,
      targetSha256: intent.targetSha256,
      historicalAuthorityDigest: intent.historicalAuthorityDigest,
      reclaimDigest: intent.reclaim.deployedDigest,
    }),
  );
}

export const recoveryBindingVar = "FORTIPI_POST_CUTOVER_RECOVERY_BINDING";
export const recoveryConfigVar = "FORTIPI_POST_CUTOVER_RECOVERY_CONFIG_SHA256";

export interface PhaseFProviderEvidence {
  ordinaryWranglerSha256: string;
  binding: string;
  providerConfigSha256: string;
  providerVersionSha256: string;
}

export async function authenticateRecoveryProviderVersion(
  workerName: string,
  versionId: string,
  expectedBinding: string,
  read: (path: string) => Promise<unknown>,
  expectedConfigSha256?: string,
): Promise<string> {
  return recoveryProviderVersionSha256(
    object(
      await read(
        `/workers/scripts/${encodeURIComponent(workerName)}/versions/${encodeURIComponent(versionId)}`,
      ),
    ),
    versionId,
    expectedBinding,
    expectedConfigSha256,
  );
}

export function recoveryProviderVersionSha256(
  version: Record<string, unknown>,
  versionId: string,
  expectedBinding: string,
  expectedConfigSha256?: string,
): string {
  assert.equal(version.id, versionId);
  const resources = object(version.resources);
  assert.ok(Array.isArray(resources.bindings));
  const bindings = resources.bindings.map(object);
  const matches = bindings.filter((binding) => binding.name === recoveryBindingVar);
  assert.equal(matches.length, 1);
  const binding = matches[0];
  assert.ok(binding);
  assert.equal(binding.type, "plain_text");
  assert.equal(binding.text, expectedBinding);
  const configMatches = bindings.filter((candidate) => candidate.name === recoveryConfigVar);
  if (expectedConfigSha256 !== undefined) {
    assert.match(expectedConfigSha256, /^[a-f0-9]{64}$/);
    assert.equal(configMatches.length, 1);
    assert.equal(configMatches[0]?.type, "plain_text");
    assert.equal(configMatches[0]?.text, expectedConfigSha256);
  } else assert.ok(configMatches.length <= 1);
  return sha256(
    canonicalJson({
      id: version.id,
      binding: { name: binding.name, type: binding.type, text: binding.text },
      config:
        expectedConfigSha256 === undefined
          ? null
          : {
              name: configMatches[0]?.name,
              type: configMatches[0]?.type,
              text: configMatches[0]?.text,
            },
      resources: {
        bindings: bindings
          .filter((row) => row.type !== "secret_text")
          .sort((a, b) => String(a.name).localeCompare(String(b.name), "en")),
        scriptRuntime: resources.script_runtime,
      },
    }),
  );
}

export function configureRecoveryProviderVersion(
  wrangler: Record<string, unknown>,
  intent: Parameters<typeof recoveryProviderBinding>[0],
  phase: "a" | "b" | "f",
): { binding: string; configSha256: string } {
  const variables = object(wrangler.vars);
  if (phase === "a")
    variables.FORTIPI_FAILED_WORKSPACE_RECLAIM_DIGEST = intent.reclaim.deployedDigest;
  else delete variables.FORTIPI_FAILED_WORKSPACE_RECLAIM_DIGEST;
  const binding = recoveryProviderBinding(intent, phase);
  variables[recoveryBindingVar] = binding;
  delete variables[recoveryConfigVar];
  const configSha256 = sha256(canonicalJson(wrangler));
  variables[recoveryConfigVar] = configSha256;
  return { binding, configSha256 };
}

export function verifyPhaseFWrangler(
  ordinaryBytes: Buffer,
  intent: Parameters<typeof recoveryProviderBinding>[0],
  proof: Omit<PhaseFProviderEvidence, "binding"> & { effectiveWranglerSha256: string },
): PhaseFProviderEvidence {
  assert.equal(sha256(ordinaryBytes), proof.ordinaryWranglerSha256);
  const wrangler = object(JSON.parse(ordinaryBytes.toString("utf8")));
  const { binding, configSha256 } = configureRecoveryProviderVersion(wrangler, intent, "f");
  assert.equal(
    sha256(`${canonicalJson(wrangler)}\n`),
    proof.effectiveWranglerSha256,
    "Phase F effective Wrangler digest differs",
  );
  assert.equal(configSha256, proof.providerConfigSha256);
  return {
    binding,
    ordinaryWranglerSha256: proof.ordinaryWranglerSha256,
    providerConfigSha256: configSha256,
    providerVersionSha256: proof.providerVersionSha256,
  };
}

export function postCutoverRecoveryId(input: {
  historicalAuthorityDigest: string;
  sourceCommit: string;
  candidateSha256: string;
  scope: string;
  targetSha256: string;
}): string {
  const hash = createHash("sha256")
    .update(`fortipi.post-cutover-recovery.v2\0${canonicalJson(input)}`)
    .digest("hex");
  const variant = ((Number.parseInt(hash[16] ?? "0", 16) & 0x3) | 0x8).toString(16);
  return `${hash.slice(0, 8)}-${hash.slice(8, 12)}-8${hash.slice(13, 16)}-${variant}${hash.slice(17, 20)}-${hash.slice(20, 32)}`;
}

export function recoveryCheckpointEvidenceSha256(
  state: CheckpointState,
  value: {
    intent: Record<string, unknown>;
    phases?: Record<string, unknown>;
    reclaim?: Record<string, unknown>;
    capacity?: Record<string, unknown>;
    device?: Record<string, unknown>;
    provider?: { configSha256: string; versionSha256: string };
  },
): string {
  const phases = value.phases ?? {};
  const reclaim = value.reclaim ?? {};
  const capacity = value.capacity ?? {};
  const payload =
    state === "intent-uploaded"
      ? value.intent
      : state === "phase-a-observed"
        ? value.provider
          ? { deployment: object(phases.a), provider: value.provider }
          : object(phases.a)
        : state === "reclaim-intent-persisted"
          ? object(object(value.intent.reclaim).input)
          : state === "workspace-tombstoned"
            ? { workspaceTombstoneId: reclaim.workspaceTombstoneId }
            : state === "control-released"
              ? { reclaim, afterReclaim: capacity.afterReclaim }
              : state === "phase-b-observed"
                ? value.provider
                  ? { deployment: object(phases.b), provider: value.provider }
                  : object(phases.b)
                : state === "phase-f-observed"
                  ? value.provider
                    ? { deployment: object(phases.f), provider: value.provider }
                    : object(phases.f)
                  : {
                      deployment: object(phases.f),
                      device: value.device,
                      reservedBytes: capacity.device,
                    };
  return sha256(canonicalJson(payload));
}

function validateRequestIdentities(intent: Record<string, unknown>) {
  const requests = object(intent.requests);
  exactKeys(requests, ["selection", "device"]);
  const selection = object(requests.selection);
  exactKeys(selection, ["executorIds", "conversationRequestIds", "roles", "executorRevocations"]);
  assert.ok(Array.isArray(selection.executorIds) && selection.executorIds.length === 2);
  assert.equal(new Set(selection.executorIds.map((value) => string(value, 128))).size, 2);
  const conversations = object(selection.conversationRequestIds);
  assert.equal(Object.keys(conversations).length, 6);
  const ids: string[] = [...selection.executorIds.map((value) => string(value, 128))];
  for (const value of Object.values(conversations)) ids.push(string(value, 128));
  assert.ok(Array.isArray(selection.roles) && selection.roles.length === 15);
  for (const roleValue of selection.roles) {
    const role = object(roleValue);
    exactKeys(role, ["name", "mintRequestId", "revokeRequestId"]);
    string(role.name, 64);
    ids.push(string(role.mintRequestId, 128), string(role.revokeRequestId, 128));
  }
  assert.ok(
    Array.isArray(selection.executorRevocations) && selection.executorRevocations.length === 2,
  );
  for (const value of selection.executorRevocations) ids.push(string(value, 128));

  const device = object(requests.device);
  exactKeys(device, ["allocationId", "executorIds", "roles"]);
  ids.push(string(device.allocationId, 128));
  const deviceExecutors = object(device.executorIds);
  exactKeys(deviceExecutors, ["a", "b"]);
  ids.push(string(deviceExecutors.a, 128), string(deviceExecutors.b, 128));
  assert.ok(Array.isArray(device.roles) && device.roles.length === 6);
  for (const roleValue of device.roles) {
    const role = object(roleValue);
    exactKeys(role, ["name", "mintRequestId", "revokeRequestId", "grantId"]);
    string(role.name, 64);
    ids.push(
      string(role.mintRequestId, 128),
      string(role.revokeRequestId, 128),
      string(role.grantId, 128),
    );
  }
  assert.equal(new Set(ids).size, ids.length, "Recovery request identities must be unique");
}

function validateIntent(intentValue: unknown, expected: RecoveryControlExpectation) {
  const intent = object(intentValue);
  exactKeys(intent, [
    "schemaVersion",
    "kind",
    "recoveryId",
    "sourceCommit",
    "candidateSha256",
    "scope",
    "tag",
    "runId",
    "runAttempt",
    "confirmation",
    "target",
    "targetSha256",
    "workerName",
    "producer",
    "producerJobId",
    "historicalAuthority",
    "historicalAuthorityDigest",
    "historical",
    "preDeployCustodyExpectation",
    "preDeployCustodySha256",
    "selection",
    "requests",
    "reclaim",
    "recordedAt",
  ]);
  assert.equal(intent.schemaVersion, 2);
  assert.equal(intent.kind, "post-cutover-deploy-recovery-intent");
  assert.equal(intent.sourceCommit, expected.sourceCommit);
  assert.equal(intent.candidateSha256, expected.candidateSha256);
  assert.equal(intent.scope, expected.scope);
  assert.equal(intent.workerName, expected.workerName);
  assertProducer(intent.producer);
  assert.equal(object(intent.producer).runId, intent.runId);
  assert.equal(object(intent.producer).runAttempt, intent.runAttempt);
  assert.ok(integer(intent.producerJobId) > 0);
  assert.match(string(intent.sourceCommit), /^[a-f0-9]{40}$/);
  assert.match(string(intent.candidateSha256), /^[a-f0-9]{64}$/);
  const runId = integer(intent.runId);
  const runAttempt = integer(intent.runAttempt);
  assert.ok(runId > 0 && runAttempt > 0);
  if (expected.runId !== undefined) assert.equal(runId, expected.runId);
  if (expected.maximumRunAttempt !== undefined) assert.ok(runAttempt <= expected.maximumRunAttempt);
  const target = object(intent.target);
  assertTarget(target);
  assert.equal(target.backend, expected.backend);
  assert.equal(string(object(object(target.operator).deployment).name), expected.workerName);
  assert.equal(intent.targetSha256, sha256(canonicalJson(target)));
  const historicalAuthority = object(intent.historicalAuthority);
  exactKeys(historicalAuthority, [
    "descriptor",
    "failure",
    "cleanup",
    "oldAgentRequest",
    "oldWorkspaceRequest",
    "currentV5",
    "cutoverReceiptSha256",
    "ownershipSha256",
    "custodySha256",
    "cleanupSha256",
    "failedCandidateSha256",
    "stableAgentRequestId",
    "newSourceCommit",
    "newCandidateSha256",
  ]);
  assert.equal(intent.historicalAuthorityDigest, sha256(canonicalJson(historicalAuthority)));
  assert.equal(
    intent.recoveryId,
    postCutoverRecoveryId({
      historicalAuthorityDigest: string(intent.historicalAuthorityDigest, 64),
      sourceCommit: string(intent.sourceCommit, 40),
      candidateSha256: string(intent.candidateSha256, 64),
      scope: string(intent.scope, 128),
      targetSha256: string(intent.targetSha256, 64),
    }),
  );
  const historical = object(intent.historical);
  validateHistoricalLineage(historical, historicalAuthority);
  assert.equal(historicalAuthority.newSourceCommit, intent.sourceCommit);
  assert.equal(historicalAuthority.newCandidateSha256, intent.candidateSha256);
  assert.equal(
    intent.confirmation,
    postCutoverRecoveryConfirmation(
      string(intent.tag, 128),
      string(intent.sourceCommit, 40),
      string(intent.scope, 128),
      {
        runId: integer(historical.failedRunId),
        runAttempt: integer(historical.failedRunAttempt),
        failedCandidateSha256: string(object(historical.candidate).candidateSha256, 64),
      },
    ),
  );
  assert.equal(
    intent.preDeployCustodySha256,
    sha256(canonicalJson(intent.preDeployCustodyExpectation)),
  );
  assert.deepEqual(intent.preDeployCustodyExpectation, object(historicalAuthority).currentV5);
  const reclaim = object(intent.reclaim);
  exactKeys(reclaim, ["input", "deployedDigest"]);
  const reclaimInput = object(reclaim.input);
  exactKeys(reclaimInput, [
    "reclaimRequestId",
    "historicalAuthorityDigest",
    "failedRunId",
    "failedRunAttempt",
    "failedCandidateSha256",
    "recoveryCandidateSha256",
    "recoverySourceSha",
    "controlPlaneDeploymentId",
    "createRequest",
  ]);
  const createRequest = object(reclaimInput.createRequest);
  exactKeys(createRequest, ["requestId", "config"]);
  exactKeys(object(createRequest.config), ["kind"]);
  assert.equal(object(createRequest.config).kind, "computer");
  assert.match(string(reclaimInput.controlPlaneDeploymentId), /^[a-f0-9]{64}$/);
  integer(reclaimInput.failedRunId);
  integer(reclaimInput.failedRunAttempt);
  assert.equal(reclaimInput.historicalAuthorityDigest, intent.historicalAuthorityDigest);
  assert.equal(reclaimInput.failedRunId, historical.failedRunId);
  assert.equal(reclaimInput.failedRunAttempt, historical.failedRunAttempt);
  assert.equal(reclaimInput.failedCandidateSha256, historicalAuthority.failedCandidateSha256);
  assert.equal(reclaimInput.recoveryCandidateSha256, intent.candidateSha256);
  assert.equal(reclaimInput.recoverySourceSha, sha256(string(intent.sourceCommit)));
  assert.equal(reclaim.deployedDigest, failedWorkspaceReclaimDigest(reclaimInput));
  const selection = object(intent.selection);
  exactKeys(selection, ["executorIds", "phaseATarget", "phaseATargetSha256"]);
  assertTarget(selection.phaseATarget);
  assert.deepEqual(selection.executorIds, object(object(intent.requests).selection).executorIds);
  assert.equal(
    object(object(reclaim.input).createRequest).requestId,
    releaseWorkspaceRequestId(
      string(object(historical.candidate).candidateSha256, 64),
      "workspace",
    ),
  );
  validateRequestIdentities(intent);
  assert.equal(canonicalJson(intent).includes("Bearer "), false);
  return intent;
}

/** Strict shared validator used by production composition and independent verification. */
export function assertPostCutoverRecoveryControl(
  value: unknown,
  expected: RecoveryControlExpectation,
): void {
  const receipt = object(value);
  assert.ok(
    receipt.kind === "post-cutover-deploy-recovery-draft" ||
      receipt.kind === "post-cutover-deploy-recovery-receipt",
  );
  if (expected.terminal === true)
    assert.equal(receipt.kind, "post-cutover-deploy-recovery-receipt");
  exactKeys(
    receipt,
    [
      "schemaVersion",
      "kind",
      "producer",
      "producerJobId",
      "intent",
      "historicalCutover",
      "preDeployCustody",
      "phases",
      "reclaim",
      "capacity",
      "checkpoints",
    ],
    receipt.kind === "post-cutover-deploy-recovery-receipt"
      ? ["device", "stateArtifact"]
      : ["stateArtifact"],
  );
  assert.equal(receipt.schemaVersion, 2);
  assertProducer(receipt.producer);
  assert.ok(integer(receipt.producerJobId) > 0);
  const intent = validateIntent(receipt.intent, expected);
  assert.equal(integer(object(receipt.producer).runId), integer(intent.runId));
  assert.ok(
    integer(object(receipt.producer).runAttempt) >= integer(object(intent.producer).runAttempt),
  );
  if (expected.maximumRunAttempt !== undefined)
    assert.ok(integer(object(receipt.producer).runAttempt) <= expected.maximumRunAttempt);
  assertCutoverReceipt(receipt.historicalCutover, {
    workerName: expected.workerName,
    backend: expected.backend,
  });
  assert.equal(
    object(intent.historical).cutoverReceiptSha256,
    sha256(canonicalJson(receipt.historicalCutover)),
  );
  assertReceiptMatchesCustody(receipt.historicalCutover, receipt.preDeployCustody as never);
  assert.deepEqual(receipt.preDeployCustody, intent.preDeployCustodyExpectation);

  const phases = object(receipt.phases);
  exactKeys(phases, ["a", "b", "f"]);
  for (const phaseName of ["a", "b", "f"] as const) {
    assertDeployment(phases[phaseName]);
    const phase = object(phases[phaseName]);
    assert.equal(phase.sourceCommit, expected.sourceCommit);
    assert.equal(phase.candidateSha256, expected.candidateSha256);
    assert.equal(phase.workerName, expected.workerName);
    assert.equal(phase.backend, expected.backend);
  }
  assert.equal(
    new Set(["a", "b", "f"].map((name) => object(phases[name]).workerVersionId)).size,
    3,
  );
  assert.equal(new Set(["a", "b", "f"].map((name) => object(phases[name]).deploymentId)).size, 3);

  const reclaim = object(receipt.reclaim);
  exactKeys(
    reclaim,
    [
      "reclaimRequestId",
      "authorityDigest",
      "createRequestDigest",
      "historicalPrincipalId",
      "requestKey",
      "observation",
      "state",
      "releasedBytes",
      "persisted",
    ],
    ["workspaceId", "workspaceTombstoneId"],
  );
  const reclaimInput = object(object(intent.reclaim).input);
  const createRequest = object(reclaimInput.createRequest);
  assert.equal(reclaim.reclaimRequestId, reclaimInput.reclaimRequestId);
  assert.equal(reclaim.authorityDigest, object(intent.reclaim).deployedDigest);
  assert.equal(reclaim.createRequestDigest, sha256(canonicalJson(createRequest)));
  assert.match(string(reclaim.historicalPrincipalId), /^bootstrap_[a-f0-9]{32}$/);
  assert.equal(
    reclaim.requestKey,
    `create:${reclaim.historicalPrincipalId}:${string(createRequest.requestId, 128)}`,
  );
  assert.equal(reclaim.persisted, true);
  assert.ok(reclaim.state === "absent" || reclaim.state === "reclaimed");
  assert.ok(Number.isSafeInteger(reclaim.releasedBytes) && Number(reclaim.releasedBytes) >= 0);
  if (reclaim.state === "absent") {
    assert.equal(reclaim.observation, "absent");
    assert.equal(reclaim.workspaceId, undefined);
    assert.equal(reclaim.workspaceTombstoneId, undefined);
    assert.equal(reclaim.releasedBytes, 0);
  } else {
    assert.ok(
      reclaim.observation === "pending-absent" ||
        reclaim.observation === "pending-applied" ||
        reclaim.observation === "published-empty",
    );
    assert.match(string(reclaim.workspaceId, 128), /^[A-Za-z0-9_-]+$/);
    assert.match(string(reclaim.workspaceTombstoneId, 128), /^[A-Za-z0-9_-]+$/);
    assert.equal(reclaim.releasedBytes, releaseCapacityBytes.selectionWorkspace);
  }

  const capacity = object(receipt.capacity);
  assert.equal(capacity.stableAgent, releaseCapacityBytes.control + releaseCapacityBytes.agent);
  assert.equal(
    capacity.selection,
    releaseCapacityBytes.control +
      releaseCapacityBytes.agent +
      releaseCapacityBytes.selectionWorkspace,
  );
  assert.ok(
    capacity.afterReclaim === releaseCapacityBytes.control ||
      capacity.afterReclaim === releaseCapacityBytes.control + releaseCapacityBytes.agent,
  );
  let device: Record<string, unknown> | undefined;
  if (receipt.kind === "post-cutover-deploy-recovery-receipt") {
    validateArtifactReference(receipt.stateArtifact);
    const stateArtifact = object(receipt.stateArtifact);
    assert.equal(
      stateArtifact.artifactName,
      `post-cutover-recovery-selection-state-${intent.sourceCommit}-${intent.scope}-${stateArtifact.runId}-${stateArtifact.runAttempt}`,
    );
    assert.equal(stateArtifact.runId, object(receipt.producer).runId);
    assert.equal(stateArtifact.runAttempt, object(receipt.producer).runAttempt);
    exactKeys(capacity, ["afterReclaim", "stableAgent", "selection", "device"]);
    assert.equal(capacity.device, releaseCapacityBytes.admission);
    device = object(receipt.device);
    exactKeys(device, ["agentId", "workspaceId"]);
    assert.match(string(device.agentId, 128), /^[A-Za-z0-9_-]+$/);
    assert.match(string(device.workspaceId, 128), /^[A-Za-z0-9_-]+$/);
  } else {
    if (receipt.stateArtifact !== undefined) validateArtifactReference(receipt.stateArtifact);
    exactKeys(capacity, ["afterReclaim", "stableAgent", "selection"]);
  }

  assert.ok(Array.isArray(receipt.checkpoints));
  const expectedStates: CheckpointState[] = [
    "intent-uploaded",
    "phase-a-observed",
    "reclaim-intent-persisted",
    ...(reclaim.workspaceTombstoneId ? (["workspace-tombstoned"] as const) : []),
    "control-released",
    "phase-b-observed",
    "phase-f-observed",
    ...(receipt.kind === "post-cutover-deploy-recovery-receipt" ? (["terminal"] as const) : []),
  ];
  assert.deepEqual(
    receipt.checkpoints.map((checkpoint) => object(checkpoint).state),
    expectedStates,
  );
  for (const checkpointValue of receipt.checkpoints) {
    const checkpoint = object(checkpointValue);
    exactKeys(
      checkpoint,
      ["state", "recordedAt", "evidenceSha256"],
      ["deployment", "providerVersionSha256", "providerConfigSha256", "artifact"],
    );
    const state = string(checkpoint.state) as CheckpointState;
    assert.ok(checkpointStates.includes(state));
    assert.equal(
      checkpoint.evidenceSha256,
      recoveryCheckpointEvidenceSha256(state, {
        intent,
        phases,
        reclaim,
        capacity,
        ...(device ? { device } : {}),
        ...(["phase-a-observed", "phase-b-observed", "phase-f-observed"].includes(state)
          ? {
              provider: {
                configSha256: string(checkpoint.providerConfigSha256),
                versionSha256: string(checkpoint.providerVersionSha256),
              },
            }
          : {}),
      }),
    );
    if (["phase-a-observed", "phase-b-observed", "phase-f-observed", "terminal"].includes(state)) {
      assertDeployment(checkpoint.deployment);
      const phase =
        state === "phase-a-observed"
          ? phases.a
          : state === "phase-b-observed"
            ? phases.b
            : phases.f;
      assert.deepEqual(checkpoint.deployment, phase);
      if (state !== "terminal") {
        assert.match(string(checkpoint.providerVersionSha256), /^[a-f0-9]{64}$/);
        assert.match(string(checkpoint.providerConfigSha256), /^[a-f0-9]{64}$/);
      }
    } else {
      assert.equal(checkpoint.deployment, undefined);
      assert.equal(checkpoint.providerVersionSha256, undefined);
      assert.equal(checkpoint.providerConfigSha256, undefined);
    }
    if (state === "terminal") assert.equal(checkpoint.artifact, undefined);
    else if (checkpoint.artifact !== undefined) {
      validateArtifactReference(checkpoint.artifact);
      const artifact = object(checkpoint.artifact);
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
      assert.equal(
        artifact.artifactName,
        `${prefix}-${intent.sourceCommit}-${intent.scope}-${artifact.runId}-${artifact.runAttempt}`,
      );
      assert.equal(artifact.runId, object(receipt.producer).runId);
      assert.equal(artifact.runAttempt, object(receipt.producer).runAttempt);
    } else assert.notEqual(receipt.kind, "post-cutover-deploy-recovery-receipt");
  }
  const reclaimArtifact = object(
    receipt.checkpoints.find(
      (checkpoint) => object(checkpoint).state === "reclaim-intent-persisted",
    ),
  ).artifact;
  for (const state of ["workspace-tombstoned", "control-released"])
    if (receipt.checkpoints.some((checkpoint) => object(checkpoint).state === state))
      assert.deepEqual(
        object(receipt.checkpoints.find((checkpoint) => object(checkpoint).state === state))
          .artifact,
        reclaimArtifact,
      );
  const selection = object(intent.selection);
  assert.equal(selection.phaseATargetSha256, sha256(canonicalJson(object(selection.phaseATarget))));
  assert.equal(
    object(intent.historical).ownershipSha256,
    object(intent.historicalAuthority).ownershipSha256,
  );
  assert.equal(
    object(intent.historical).custodySha256,
    object(intent.historicalAuthority).custodySha256,
  );
  assert.equal(
    object(intent.historical).cleanupSha256,
    object(intent.historicalAuthority).cleanupSha256,
  );
  assert.equal(
    object(intent.historical).cutoverReceiptSha256,
    object(intent.historicalAuthority).cutoverReceiptSha256,
  );
  assert.equal(
    object(object(intent.historical).candidate).candidateSha256,
    object(intent.historicalAuthority).failedCandidateSha256,
  );
  assert.equal(object(intent.requests).selection !== undefined, true);
  assert.equal(intent.workerName, expected.workerName);
  assert.equal(canonicalJson(receipt).includes("Bearer "), false);
  assert.equal(Object.hasOwn(receipt, "token"), false);
  assert.equal(
    object(intent.historicalAuthority).stableAgentRequestId,
    stableReleaseAgentRequestId,
  );
}
