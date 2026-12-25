import assert from "node:assert/strict";
import { createHash } from "node:crypto";

/** Exact stable Agent request. Selection, device, and live replay this body. */
export const stableReleaseAgentRequestId = "ec36514c-d539-41a2-aeeb-3e2c12ea9c6d";
export const releaseAgentName = "selection-acceptance";
export const releaseResourceDomains = {
  workspace: "fortipi.release.workspace.v1",
  deviceWorkspace: "fortipi.release.device.workspace.v1",
} as const;
export const releaseCapacityBytes = {
  control: 128 * 1048576,
  agent: 128 * 1048576,
  selectionWorkspace: 64 * 1048576,
  deviceWorkspace: 64 * 1048576,
  admission: 384 * 1048576,
} as const;
export const selectionRetainedVersions = 6;
export const freeRetainedVersions = 8;
export const selectionLedgerLabels = [
  "create",
  "seed",
  "preferred-a",
  "preferred-b",
  "override-a",
  "stale-revision",
] as const;
export const deviceLedgerLabels = [
  "create",
  "seed",
  "phase-a",
  "phase-b",
  "workspace-atomicity",
  "ordinary-tools",
] as const;
const freshEffects = [
  "conversation",
  "credential",
  "executor",
  "job",
  "admission",
  "commit",
] as const;
const sha256 = (value: string) => createHash("sha256").update(value).digest("hex");

export class ReleaseResourceError extends Error {
  readonly code:
    | "body-mismatch"
    | "id-mismatch"
    | "cross-candidate"
    | "unavailable-replay"
    | "quota"
    | "stale-authority"
    | "ordering";
  constructor(
    code: ReleaseResourceError["code"],
    message = "Release resource identity refused before fresh effects",
  ) {
    super(message);
    this.name = "ReleaseResourceError";
    this.code = code;
  }
}
export interface ReviewedModel {
  providerId: string;
  modelId: string;
}
export interface ReleaseCaller {
  call(input: {
    operationId: string;
    path: Record<string, string>;
    query: Record<string, unknown>;
    body?: unknown;
  }): Promise<unknown>;
}
export interface ReleaseAgentIdentity {
  candidateSha256: string;
  requestId: string;
  name: string;
  model: ReviewedModel;
  agentId: string;
}
export interface ReleaseSelectionIdentity extends ReleaseAgentIdentity {
  workspaceRequestId: string;
  workspaceId: string;
}
export interface ReleaseWorkspaceIdentity {
  candidateSha256: string;
  requestId: string;
  workspaceId: string;
}
export interface DeviceLedgerRevision {
  version: 1 | 2 | 3 | 4 | 5 | 6;
  label: (typeof deviceLedgerLabels)[number];
  revision: string;
  manifestHash: string;
  bindingVersion: number;
  fence: string | null;
  files: { path: string; sha256: string; size: number }[];
  commitId?: string;
  commitDigest?: string;
  receiptSha256?: string;
  jobId?: string;
  executionId?: string;
  taskId?: string;
  conversationId?: string;
  eventThrough?: number;
  eventPrefixSha256?: string;
}
export interface DeviceWorkspaceLedger {
  agentId: string;
  workspaceId: string;
  bindingVersion: number;
  revisions: DeviceLedgerRevision[];
  currentRevision: string;
  currentFence: string;
}
export interface AuthenticatedLiveClaim {
  id: string;
  outcome: "pass";
  result: { path: string; size: number; sha256: string; mode: 420 };
}
export interface SelectionWorkspaceRevision {
  version: 1 | 2 | 3 | 4 | 5 | 6;
  label: (typeof selectionLedgerLabels)[number];
  revision: string;
  manifestHash: string;
  bindingVersion: number;
  baseRevision: string | null;
  commitId: string | null;
  commitDigest: string | null;
  receiptSha256: string | null;
}
export interface SelectionWorkspaceLedger {
  workspaceId: string;
  retainedLimit: typeof freeRetainedVersions;
  revisions: SelectionWorkspaceRevision[];
  currentRevision: string;
}

function digestId(domain: string, candidateSha256: string) {
  assert.match(candidateSha256, /^[a-f0-9]{64}$/);
  const digest = sha256(`${domain}\0${candidateSha256}`),
    variant = ((Number.parseInt(digest.charAt(16), 16) & 0x3) | 0x8).toString(16);
  return `${digest.slice(0, 8)}-${digest.slice(8, 12)}-8${digest.slice(13, 16)}-${variant}${digest.slice(17, 20)}-${digest.slice(20, 32)}`;
}
function modelOf(value: ReviewedModel): ReviewedModel {
  assert.equal(typeof value.providerId, "string");
  assert.equal(typeof value.modelId, "string");
  assert.ok(value.providerId.length > 0 && value.modelId.length > 0);
  return value;
}
function idOf(value: unknown, key: "agentId" | "workspaceId"): string {
  assert.ok(value && typeof value === "object" && !Array.isArray(value));
  const id = (value as Record<string, unknown>)[key];
  if (typeof id !== "string" || !/^[A-Za-z0-9_-]{1,128}$/.test(id) || id === "*")
    throw new ReleaseResourceError("id-mismatch");
  return id;
}
export function releaseWorkspaceRequestId(
  candidateSha256: string,
  kind: keyof typeof releaseResourceDomains,
) {
  return digestId(releaseResourceDomains[kind], candidateSha256);
}
export function releaseAgentCreateBody(model: ReviewedModel) {
  return {
    requestId: stableReleaseAgentRequestId,
    name: releaseAgentName,
    model: modelOf(model),
  };
}
export function releaseWorkspaceCreateBody(
  candidateSha256: string,
  kind: keyof typeof releaseResourceDomains,
) {
  return {
    requestId: releaseWorkspaceRequestId(candidateSha256, kind),
    config: { kind: "computer" as const },
  };
}
export function assertExactAgentBody(body: unknown, model: ReviewedModel) {
  const expected = releaseAgentCreateBody(model);
  if (JSON.stringify(body) !== JSON.stringify(expected))
    throw new ReleaseResourceError("body-mismatch");
}
export function assertSameCandidate(expected: string, actual: string) {
  assert.match(expected, /^[a-f0-9]{64}$/);
  if (expected !== actual) throw new ReleaseResourceError("cross-candidate");
}
export function selectionRetainsMargin(
  published = selectionRetainedVersions,
  limit = freeRetainedVersions,
) {
  return published === selectionRetainedVersions && published < limit;
}
export function ninthVersionRefused(existing: number, limit = freeRetainedVersions) {
  return existing >= limit;
}
export function assertSelectionWorkspaceLedger(ledger: SelectionWorkspaceLedger) {
  assert.match(ledger.workspaceId, /^[A-Za-z0-9_-]{1,128}$/);
  assert.equal(ledger.retainedLimit, freeRetainedVersions);
  assert.equal(ledger.revisions.length, selectionRetainedVersions);
  assert.ok(ledger.revisions.length < ledger.retainedLimit);
  const revisionIds = new Set<string>();
  const commitIds = new Set<string>();
  const bindingVersion = ledger.revisions[0]?.bindingVersion;
  assert.ok(Number.isSafeInteger(bindingVersion) && (bindingVersion ?? 0) > 0);
  for (const [index, row] of ledger.revisions.entries()) {
    assert.equal(row.version, index + 1);
    assert.equal(row.label, selectionLedgerLabels[index]);
    assert.match(row.revision, /^[A-Za-z0-9_-]{1,128}$/);
    assert.ok(!revisionIds.has(row.revision), "Retained selection revisions must be unique");
    revisionIds.add(row.revision);
    assert.match(row.manifestHash, /^[a-f0-9]{64}$/);
    assert.equal(row.bindingVersion, bindingVersion);
    if (index === 0) {
      assert.equal(row.baseRevision, null);
      assert.equal(row.commitId, null);
      assert.equal(row.commitDigest, null);
      assert.equal(row.receiptSha256, null);
      continue;
    }
    const previous = ledger.revisions[index - 1];
    assert.ok(previous);
    assert.equal(row.baseRevision, previous.revision);
    assert.match(row.commitId ?? "", /^[A-Za-z0-9_-]{1,128}$/);
    assert.ok(!commitIds.has(row.commitId ?? ""), "Retained selection commit IDs must be unique");
    commitIds.add(row.commitId ?? "");
    assert.match(row.commitDigest ?? "", /^[a-f0-9]{64}$/);
    assert.match(row.receiptSha256 ?? "", /^[a-f0-9]{64}$/);
  }
  assert.equal(ledger.currentRevision, ledger.revisions.at(-1)?.revision);
}
export function assertDeviceWorkspaceLedger(ledger: DeviceWorkspaceLedger) {
  assert.match(ledger.agentId, /^[A-Za-z0-9_-]{1,128}$/);
  assert.match(ledger.workspaceId, /^[A-Za-z0-9_-]{1,128}$/);
  assert.equal(ledger.revisions.length, deviceLedgerLabels.length);
  assert.equal(ledger.bindingVersion, ledger.revisions[0]?.bindingVersion);
  const revisionIds = new Set<string>();
  const commitIds = new Set<string>();
  for (const [index, row] of ledger.revisions.entries()) {
    assert.equal(row.version, index + 1);
    assert.equal(row.label, deviceLedgerLabels[index]);
    assert.equal(row.bindingVersion, ledger.bindingVersion);
    assert.match(row.revision, /^[A-Za-z0-9_-]{1,128}$/);
    assert.ok(!revisionIds.has(row.revision), "Retained release revisions must be unique");
    revisionIds.add(row.revision);
    assert.match(row.manifestHash, /^[a-f0-9]{64}$/);
    if (index === 0) assert.equal(row.fence, null);
    else assert.match(row.fence ?? "", /^[A-Za-z0-9_-]{1,128}$/);
    assert.ok(Array.isArray(row.files));
    const paths = new Set<string>();
    for (const file of row.files) {
      assert.ok(file.path.length > 0 && file.path.length <= 1024 && !paths.has(file.path));
      assert.match(file.sha256, /^[a-f0-9]{64}$/);
      assert.ok(Number.isSafeInteger(file.size) && file.size >= 0);
      paths.add(file.path);
    }
    if (index > 0) {
      assert.notEqual(row.revision, ledger.revisions[index - 1]?.revision);
      assert.match(row.commitId ?? "", /^[A-Za-z0-9_-]{1,128}$/);
      assert.ok(!commitIds.has(row.commitId ?? ""), "Retained commit IDs must be unique");
      commitIds.add(row.commitId ?? "");
      assert.match(row.commitDigest ?? "", /^[a-f0-9]{64}$/);
      assert.match(row.receiptSha256 ?? "", /^[a-f0-9]{64}$/);
    }
    const jobBound = index === 2 || index === 3 || index === 5;
    if (jobBound) {
      assert.match(row.jobId ?? "", /^[A-Za-z0-9_-]{1,128}$/);
      assert.match(row.executionId ?? "", /^[A-Za-z0-9_-]{1,128}$/);
      assert.match(row.taskId ?? "", /^[A-Za-z0-9_-]{1,128}$/);
      assert.match(row.conversationId ?? "", /^[A-Za-z0-9_-]{1,128}$/);
    }
    if (jobBound) {
      assert.ok(Number.isSafeInteger(row.eventThrough) && (row.eventThrough ?? 0) > 0);
      assert.match(row.eventPrefixSha256 ?? "", /^[a-f0-9]{64}$/);
    }
  }
  const current = ledger.revisions[5];
  assert.ok(current);
  assert.equal(ledger.currentRevision, current.revision);
  assert.equal(ledger.currentFence, current.fence);
}
export function assertLedgerUnchanged(before: DeviceWorkspaceLedger, after: DeviceWorkspaceLedger) {
  assertDeviceWorkspaceLedger(before);
  assert.deepEqual(after, before);
}
export function assertReleaseResourceCrossBinding(input: {
  selection: { agentId: string; workspaceId: string };
  device: { agentId: string; workspaceId: string };
  ownership?: { agentId?: string; deviceWorkspaceId?: string };
}) {
  for (const value of [
    input.selection.agentId,
    input.selection.workspaceId,
    input.device.agentId,
    input.device.workspaceId,
  ])
    assert.match(value, /^[A-Za-z0-9_-]{1,128}$/);
  assert.equal(input.selection.agentId, input.device.agentId);
  assert.notEqual(input.selection.workspaceId, input.device.workspaceId);
  if (input.ownership) {
    assert.equal(input.ownership.agentId, input.device.agentId);
    assert.equal(input.ownership.deviceWorkspaceId, input.device.workspaceId);
  }
}

export function assertNoRevision(
  before: { revision: string; fence: string },
  after: { revision: string; fence: string },
) {
  assert.equal(after.revision, before.revision);
  assert.equal(after.fence, before.fence);
}

async function replay(
  roles: ReleaseCaller,
  operationId: "createAgent" | "createWorkspace",
  body: unknown,
  key: "agentId" | "workspaceId",
  persisted?: string,
) {
  const call = () => roles.call({ operationId, path: {}, query: {}, body });
  const created = await call();
  const createdId = idOf(created, key);
  if (persisted && persisted !== createdId) throw new ReleaseResourceError("id-mismatch");
  const replayed = await call();
  const replayedId = idOf(replayed, key);
  if (replayedId !== createdId) throw new ReleaseResourceError("id-mismatch");
  return { id: createdId, created, replayed };
}
async function authenticateAgent(
  roles: ReleaseCaller,
  agentId: string,
  model: ReviewedModel,
): Promise<void> {
  const described = await roles.call({
    operationId: "describeAgent",
    path: { agentId },
    query: {},
  });
  if (!described || typeof described !== "object" || Array.isArray(described))
    throw new ReleaseResourceError("unavailable-replay");
  const row = described as Record<string, unknown>;
  const actualModel = row.model;
  if (!actualModel || typeof actualModel !== "object" || Array.isArray(actualModel))
    throw new ReleaseResourceError("body-mismatch");
  const reviewed = modelOf(model);
  const actual = actualModel as Record<string, unknown>;
  if (
    idOf(row, "agentId") !== agentId ||
    row.name !== releaseAgentName ||
    JSON.stringify(Object.keys(actual).sort()) !== JSON.stringify(["modelId", "providerId"]) ||
    actual.providerId !== reviewed.providerId ||
    actual.modelId !== reviewed.modelId
  )
    throw new ReleaseResourceError("body-mismatch");
}

export async function runSelectionResourceSetup(input: {
  candidateSha256: string;
  model: ReviewedModel;
  roles: ReleaseCaller;
  persisted?: { agentId?: string | undefined; workspaceId?: string | undefined };
  onStage?: (stage: "create-agent" | "create-workspace") => Promise<void>;
  onAgentAuthenticated?: (snapshot: { agentId: string; model: ReviewedModel }) => Promise<void>;
  persist: (snapshot: {
    agentId: string;
    workspaceId: string;
    model: ReviewedModel;
  }) => Promise<void>;
}) {
  const effects: string[] = [];
  const body = releaseAgentCreateBody(input.model);
  assertExactAgentBody(body, input.model);
  await input.onStage?.("create-agent");
  effects.push("create-agent", "replay-agent");
  const agent = await replay(input.roles, "createAgent", body, "agentId", input.persisted?.agentId);
  await authenticateAgent(input.roles, agent.id, input.model);
  effects.push("authenticate-agent");
  await input.onAgentAuthenticated?.({ agentId: agent.id, model: modelOf(input.model) });
  await input.onStage?.("create-workspace");
  const workspaceBody = releaseWorkspaceCreateBody(input.candidateSha256, "workspace");
  effects.push("create-selection-workspace", "replay-selection-workspace");
  const workspace = await replay(
    input.roles,
    "createWorkspace",
    workspaceBody,
    "workspaceId",
    input.persisted?.workspaceId,
  );
  if (agent.id === workspace.id) throw new ReleaseResourceError("id-mismatch");
  if (JSON.stringify(workspace.created) !== JSON.stringify(workspace.replayed))
    throw new ReleaseResourceError("body-mismatch");
  const snapshot = { agentId: agent.id, workspaceId: workspace.id, model: modelOf(input.model) };
  await input.persist(snapshot);
  effects.push("compare-selection");
  assert.equal(
    effects.some((effect) => (freshEffects as readonly string[]).includes(effect)),
    false,
  );
  return {
    ...snapshot,
    effects,
    agentBody: body,
    workspaceBody,
    created: workspace.created,
  };
}

export async function runDeviceResourceSetup(input: {
  candidateSha256: string;
  selection: ReleaseSelectionIdentity;
  roles: ReleaseCaller;
  persistedWorkspaceId?: string | undefined;
  persist: (snapshot: { agentId: string; workspaceId: string }) => Promise<void>;
}) {
  const effects: string[] = [];
  assertSameCandidate(input.selection.candidateSha256, input.candidateSha256);
  if (
    input.selection.requestId !== stableReleaseAgentRequestId ||
    input.selection.name !== releaseAgentName ||
    input.selection.workspaceRequestId !==
      releaseWorkspaceRequestId(input.candidateSha256, "workspace")
  )
    throw new ReleaseResourceError("body-mismatch");
  const body = releaseAgentCreateBody(input.selection.model);
  assertExactAgentBody(body, input.selection.model);
  effects.push("replay-agent");
  const agent = await replay(input.roles, "createAgent", body, "agentId", input.selection.agentId);
  if (agent.id !== input.selection.agentId) throw new ReleaseResourceError("id-mismatch");
  await authenticateAgent(input.roles, agent.id, input.selection.model);
  effects.push("authenticate-agent");
  const workspaceBody = releaseWorkspaceCreateBody(input.candidateSha256, "deviceWorkspace");
  assert.notEqual(
    workspaceBody.requestId,
    releaseWorkspaceRequestId(input.candidateSha256, "workspace"),
  );
  effects.push("create-device-workspace", "replay-device-workspace");
  const workspace = await replay(
    input.roles,
    "createWorkspace",
    workspaceBody,
    "workspaceId",
    input.persistedWorkspaceId,
  );
  if (workspace.id === input.selection.workspaceId)
    throw new ReleaseResourceError("id-mismatch", "Selection and device Workspaces must differ");
  if (JSON.stringify(workspace.created) !== JSON.stringify(workspace.replayed))
    throw new ReleaseResourceError("body-mismatch");
  await input.persist({ agentId: agent.id, workspaceId: workspace.id });
  effects.push("compare-device");
  return {
    agentId: agent.id,
    workspaceId: workspace.id,
    workspaceRequestId: workspaceBody.requestId,
    effects,
    created: workspace.created,
  };
}

export function assertFreshEffectsAfter(effects: readonly string[], required: readonly string[]) {
  const firstFresh = effects.findIndex((effect) =>
    (freshEffects as readonly string[]).includes(effect),
  );
  if (firstFresh === -1) return;
  for (const step of required)
    if (!effects.slice(0, firstFresh).includes(step)) throw new ReleaseResourceError("ordering");
}

const readOnlyOperations = new Set([
  "getConfiguration",
  "listModels",
  "describeAgent",
  "describeWorkspace",
  "getConfiguration",
  "getWorkspaceManifest",
  "listWorkspaceFiles",
  "getCommitReceipt",
  "getConversation",
  "replayEvents",
  "describeTask",
  "describeJob",
  "describeApproval",
]);
export function readOnlyReleaseCaller(roles: ReleaseCaller): ReleaseCaller {
  return {
    async call(input) {
      if (!readOnlyOperations.has(input.operationId))
        throw new ReleaseResourceError(
          "ordering",
          `mutating operation refused: ${input.operationId}`,
        );
      return roles.call(input);
    },
  };
}
export function assertAuthenticatedLiveClaims(
  claims: readonly AuthenticatedLiveClaim[],
  required: readonly string[],
) {
  assert.equal(new Set(claims.map((claim) => claim.id)).size, claims.length);
  for (const claim of claims) {
    assert.match(claim.id, /^[a-z0-9-]+$/);
    assert.equal(claim.outcome, "pass");
    assert.ok(claim.result.path.length > 0 && claim.result.path.length <= 1024);
    assert.ok(Number.isSafeInteger(claim.result.size) && claim.result.size > 0);
    assert.match(claim.result.sha256, /^[a-f0-9]{64}$/);
    assert.equal(claim.result.mode, 420);
  }
  for (const id of required) {
    if (!claims.some((claim) => claim.id === id))
      throw new ReleaseResourceError("stale-authority", `original live claim missing: ${id}`);
  }
}
