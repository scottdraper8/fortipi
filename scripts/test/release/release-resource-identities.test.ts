import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import {
  assertAuthenticatedLiveClaims,
  assertDeviceWorkspaceLedger,
  assertExactAgentBody,
  assertFreshEffectsAfter,
  assertLedgerUnchanged,
  assertNoRevision,
  assertReleaseResourceCrossBinding,
  assertSelectionWorkspaceLedger,
  deviceLedgerLabels,
  ninthVersionRefused,
  type ReleaseCaller,
  ReleaseResourceError,
  readOnlyReleaseCaller,
  releaseAgentCreateBody,
  releaseAgentName,
  releaseCapacityBytes,
  releaseWorkspaceRequestId,
  runDeviceResourceSetup,
  runSelectionResourceSetup,
  selectionLedgerLabels,
  selectionRetainedVersions,
  selectionRetainsMargin,
  stableReleaseAgentRequestId,
} from "../../release-resource-identities.ts";

const model = { providerId: "cloudflare", modelId: "reviewed-model" };
const candidate = "a".repeat(64);
const other = "b".repeat(64);

function caller(
  script: { operationId: string; body?: unknown; result?: unknown; error?: unknown }[],
) {
  const seen: { operationId: string; body?: unknown }[] = [];
  const roles: ReleaseCaller = {
    async call(input) {
      seen.push({ operationId: input.operationId, body: input.body });
      const step = script[seen.length - 1];
      assert.ok(step, "unexpected release call");
      assert.equal(input.operationId, step.operationId);
      if (step.body) assert.deepEqual(input.body, step.body);
      if (step.error) throw step.error;
      return step.result;
    },
  };
  return { roles, seen };
}

test("stable agent identity is shared and workspace identities stay candidate-derived", () => {
  assert.equal(releaseAgentCreateBody(model).requestId, stableReleaseAgentRequestId);
  assert.equal(releaseAgentCreateBody(model).name, releaseAgentName);
  assert.deepEqual(releaseAgentCreateBody(model).model, model);
  assert.equal(
    releaseWorkspaceRequestId(candidate, "workspace"),
    releaseWorkspaceRequestId(candidate, "workspace"),
  );
  assert.notEqual(
    releaseWorkspaceRequestId(candidate, "workspace"),
    releaseWorkspaceRequestId(other, "workspace"),
  );
  assert.notEqual(
    releaseWorkspaceRequestId(candidate, "workspace"),
    releaseWorkspaceRequestId(candidate, "deviceWorkspace"),
  );
  assert.notEqual(stableReleaseAgentRequestId, releaseWorkspaceRequestId(candidate, "workspace"));
  assert.throws(
    () => assertExactAgentBody({ ...releaseAgentCreateBody(model), name: "other" }, model),
    {
      code: "body-mismatch",
    },
  );
  assert.equal(
    releaseCapacityBytes.control +
      releaseCapacityBytes.agent +
      releaseCapacityBytes.selectionWorkspace +
      releaseCapacityBytes.deviceWorkspace,
    releaseCapacityBytes.admission,
  );
  assert.equal(selectionRetainsMargin(), true);
  assert.equal(ninthVersionRefused(8), true);
  const policy = readFileSync(
    new URL("../../../packages/fortipi-contract/src/compatibility.ts", import.meta.url),
    "utf8",
  );
  assert.match(policy, /retainedVersions: 8/);
  assert.match(policy, /installBytes: 536870912/);
  assert.match(policy, /objectBytes: 134217728/);
  assert.match(policy, /workspaceBytes: 67108864/);
  assert.equal(selectionRetainedVersions, 6);
});

test("selection retention requires one ordered unique six-revision chain", () => {
  const revisions = selectionLedgerLabels.map((label, index) => ({
    version: (index + 1) as 1 | 2 | 3 | 4 | 5 | 6,
    label,
    revision: `r${index + 1}`,
    manifestHash: `${index + 1}`.padStart(64, "0"),
    bindingVersion: 1,
    baseRevision: index === 0 ? null : `r${index}`,
    commitId: index === 0 ? null : `commit-${index + 1}`,
    commitDigest: index === 0 ? null : `${index + 10}`.padStart(64, "0"),
    receiptSha256: index === 0 ? null : `${index + 20}`.padStart(64, "0"),
  }));
  const ledger = {
    workspaceId: "selection-workspace",
    retainedLimit: 8 as const,
    revisions,
    currentRevision: "r6",
  };
  assertSelectionWorkspaceLedger(ledger);
  const duplicate = structuredClone(ledger);
  const last = duplicate.revisions[5];
  assert.ok(last);
  last.revision = "r5";
  assert.throws(() => assertSelectionWorkspaceLedger(duplicate));
  const outOfOrder = structuredClone(ledger);
  const fourth = outOfOrder.revisions[3];
  assert.ok(fourth);
  fourth.baseRevision = "r2";
  assert.throws(() => assertSelectionWorkspaceLedger(outOfOrder));
  const short = structuredClone(ledger);
  short.revisions.pop();
  assert.throws(() => assertSelectionWorkspaceLedger(short));
});

test("selection replays agent then workspace and persists before any fresh effect", async () => {
  const agent = { agentId: "agent-1" };
  const workspace = { workspaceId: "workspace-1" };
  const agentBody = releaseAgentCreateBody(model);
  const workspaceBody = {
    requestId: releaseWorkspaceRequestId(candidate, "workspace"),
    config: { kind: "computer" as const },
  };
  const { roles, seen } = caller([
    { operationId: "createAgent", body: agentBody, result: agent },
    { operationId: "createAgent", body: agentBody, result: agent },
    {
      operationId: "describeAgent",
      result: { ...agent, name: releaseAgentName, model },
    },
    { operationId: "createWorkspace", body: workspaceBody, result: workspace },
    { operationId: "createWorkspace", body: workspaceBody, result: workspace },
  ]);
  const stages: string[] = [];
  let persisted = false;
  const result = await runSelectionResourceSetup({
    candidateSha256: candidate,
    model,
    roles,
    onStage: async (stage) => {
      stages.push(stage);
    },
    persist: async () => {
      persisted = true;
    },
  });
  assert.deepEqual(stages, ["create-agent", "create-workspace"]);
  assert.equal(persisted, true);
  assert.deepEqual(result.effects, [
    "create-agent",
    "replay-agent",
    "authenticate-agent",
    "create-selection-workspace",
    "replay-selection-workspace",
    "compare-selection",
  ]);
  assert.equal(seen.filter((row) => row.operationId === "createConversation").length, 0);
  assertFreshEffectsAfter(result.effects, ["compare-selection"]);
});

test("agent id mismatch, quota, and cross-candidate evidence stop before later effects", async () => {
  const agentBody = releaseAgentCreateBody(model);
  const mismatch = caller([
    { operationId: "createAgent", body: agentBody, result: { agentId: "agent-1" } },
    { operationId: "createAgent", body: agentBody, result: { agentId: "agent-2" } },
  ]);
  await assert.rejects(
    runSelectionResourceSetup({
      candidateSha256: candidate,
      model,
      roles: mismatch.roles,
      persist: async () => {
        throw new Error("persist must not run");
      },
    }),
    (error: unknown) => error instanceof ReleaseResourceError && error.code === "id-mismatch",
  );
  assert.equal(
    mismatch.seen.some((row) => row.operationId === "createWorkspace"),
    false,
  );

  const changed = caller([
    { operationId: "createAgent", body: agentBody, result: { agentId: "agent-1" } },
    { operationId: "createAgent", body: agentBody, result: { agentId: "agent-1" } },
    {
      operationId: "describeAgent",
      result: { agentId: "agent-1", name: releaseAgentName, model: { ...model, modelId: "other" } },
    },
  ]);
  await assert.rejects(
    runSelectionResourceSetup({
      candidateSha256: candidate,
      model,
      roles: changed.roles,
      persist: async () => {
        throw new Error("persist must not run");
      },
    }),
    (error: unknown) => error instanceof ReleaseResourceError && error.code === "body-mismatch",
  );
  assert.equal(
    changed.seen.some((row) => row.operationId === "createWorkspace"),
    false,
  );

  const workspaceDrift = caller([
    { operationId: "createAgent", body: agentBody, result: { agentId: "agent-1" } },
    { operationId: "createAgent", body: agentBody, result: { agentId: "agent-1" } },
    {
      operationId: "describeAgent",
      result: { agentId: "agent-1", name: releaseAgentName, model },
    },
    {
      operationId: "createWorkspace",
      result: { workspaceId: "workspace-1", revision: "r1" },
    },
    {
      operationId: "createWorkspace",
      result: { workspaceId: "workspace-1", revision: "r2" },
    },
  ]);
  await assert.rejects(
    runSelectionResourceSetup({
      candidateSha256: candidate,
      model,
      roles: workspaceDrift.roles,
      persist: async () => {
        throw new Error("drifting replay must not persist");
      },
    }),
    (error: unknown) => error instanceof ReleaseResourceError && error.code === "body-mismatch",
  );

  const quota = caller([
    {
      operationId: "createAgent",
      body: agentBody,
      error: Object.assign(new Error("quota"), { status: 429, code: "quota_exceeded" }),
    },
  ]);
  await assert.rejects(
    runSelectionResourceSetup({
      candidateSha256: candidate,
      model,
      roles: quota.roles,
      persist: async () => {
        throw new Error("persist must not run");
      },
    }),
  );
  assert.equal(quota.seen.length, 1);

  const crossed = caller([]);
  await assert.rejects(
    runDeviceResourceSetup({
      candidateSha256: other,
      selection: {
        candidateSha256: candidate,
        requestId: stableReleaseAgentRequestId,
        name: releaseAgentName,
        model,
        agentId: "agent-1",
        workspaceRequestId: releaseWorkspaceRequestId(candidate, "workspace"),
        workspaceId: "selection-workspace",
      },
      roles: crossed.roles,
      persist: async () => {
        throw new Error("persist must not run");
      },
    }),
    (error: unknown) => error instanceof ReleaseResourceError && error.code === "cross-candidate",
  );
  assert.equal(crossed.seen.length, 0);
});

test("device setup replays the selection agent before its distinct workspace", async () => {
  const agent = { agentId: "agent-1" };
  const workspace = { workspaceId: "device-workspace" };
  const { roles, seen } = caller([
    { operationId: "createAgent", result: agent },
    { operationId: "createAgent", result: agent },
    {
      operationId: "describeAgent",
      result: { ...agent, name: releaseAgentName, model },
    },
    { operationId: "createWorkspace", result: workspace },
    { operationId: "createWorkspace", result: workspace },
  ]);
  const result = await runDeviceResourceSetup({
    candidateSha256: candidate,
    selection: {
      candidateSha256: candidate,
      requestId: stableReleaseAgentRequestId,
      name: releaseAgentName,
      model,
      agentId: "agent-1",
      workspaceRequestId: releaseWorkspaceRequestId(candidate, "workspace"),
      workspaceId: "selection-workspace",
    },
    roles,
    persist: async () => {},
  });
  assert.equal(result.workspaceRequestId, releaseWorkspaceRequestId(candidate, "deviceWorkspace"));
  assert.deepEqual(
    seen.map((row) => row.operationId),
    ["createAgent", "createAgent", "describeAgent", "createWorkspace", "createWorkspace"],
  );
  assert.deepEqual(seen[3]?.body, {
    requestId: result.workspaceRequestId,
    config: { kind: "computer" },
  });
  assertFreshEffectsAfter([...result.effects, "conversation"], ["compare-device"]);

  const sharedWorkspace = caller([
    { operationId: "createAgent", result: agent },
    { operationId: "createAgent", result: agent },
    {
      operationId: "describeAgent",
      result: { ...agent, name: releaseAgentName, model },
    },
    { operationId: "createWorkspace", result: { workspaceId: "selection-workspace" } },
    { operationId: "createWorkspace", result: { workspaceId: "selection-workspace" } },
  ]);
  await assert.rejects(
    runDeviceResourceSetup({
      candidateSha256: candidate,
      selection: {
        candidateSha256: candidate,
        requestId: stableReleaseAgentRequestId,
        name: releaseAgentName,
        model,
        agentId: "agent-1",
        workspaceRequestId: releaseWorkspaceRequestId(candidate, "workspace"),
        workspaceId: "selection-workspace",
      },
      roles: sharedWorkspace.roles,
      persist: async () => {
        throw new Error("colliding Workspace must not persist");
      },
    }),
    (error: unknown) => error instanceof ReleaseResourceError && error.code === "id-mismatch",
  );
});

test("selection and device resources require one Agent and distinct Workspaces", () => {
  const valid = {
    selection: { agentId: "agent-1", workspaceId: "selection-workspace" },
    device: { agentId: "agent-1", workspaceId: "device-workspace" },
    ownership: { agentId: "agent-1", deviceWorkspaceId: "device-workspace" },
  };
  assertReleaseResourceCrossBinding(valid);
  assert.throws(() =>
    assertReleaseResourceCrossBinding({
      ...valid,
      selection: { ...valid.selection, agentId: "foreign-agent" },
    }),
  );
  assert.throws(() =>
    assertReleaseResourceCrossBinding({
      ...valid,
      selection: { ...valid.selection, workspaceId: valid.device.workspaceId },
    }),
  );
  assert.throws(() =>
    assertReleaseResourceCrossBinding({
      ...valid,
      ownership: { ...valid.ownership, deviceWorkspaceId: "foreign-workspace" },
    }),
  );
});

test("device ledger, unchanged dispatch, and read-only callers refuse mutation", async () => {
  const revisions = deviceLedgerLabels.map((label, index) => ({
    version: (index + 1) as 1 | 2 | 3 | 4 | 5 | 6,
    label,
    revision: `r${index + 1}`,
    manifestHash: `${index + 1}`.padStart(64, "0"),
    bindingVersion: 1,
    fence: index === 0 ? null : `f${index + 1}`,
    files:
      index === 0
        ? []
        : [{ path: "notes.txt", size: index + 1, sha256: `${index + 11}`.padStart(64, "0") }],
    ...(index > 0
      ? {
          commitId: `commit-${index + 1}`,
          commitDigest: `${index + 20}`.padStart(64, "0"),
          receiptSha256: `${index + 21}`.padStart(64, "0"),
        }
      : {}),
    ...([2, 3, 5].includes(index)
      ? {
          jobId: `job-${index + 1}`,
          executionId: `execution-${index + 1}`,
          taskId: `task-${index + 1}`,
          conversationId: "conversation-1",
          eventThrough: index + 1,
          eventPrefixSha256: `${index + 31}`.padStart(64, "0"),
        }
      : {}),
  }));
  const ledger = {
    agentId: "agent-1",
    workspaceId: "device-workspace",
    bindingVersion: 1,
    revisions,
    currentRevision: "r6",
    currentFence: "f6",
  };
  assertDeviceWorkspaceLedger(ledger);
  const duplicateRevision = structuredClone(ledger);
  const duplicateRevisionV5 = duplicateRevision.revisions[4];
  const duplicateRevisionV6 = duplicateRevision.revisions[5];
  assert.ok(duplicateRevisionV5 && duplicateRevisionV6);
  duplicateRevisionV6.revision = duplicateRevisionV5.revision;
  assert.throws(() => assertDeviceWorkspaceLedger(duplicateRevision));
  const duplicateCommit = structuredClone(ledger);
  const duplicateCommitV5 = duplicateCommit.revisions[4];
  const duplicateCommitV6 = duplicateCommit.revisions[5];
  assert.ok(duplicateCommitV5?.commitId && duplicateCommitV6);
  duplicateCommitV6.commitId = duplicateCommitV5.commitId;
  assert.throws(() => assertDeviceWorkspaceLedger(duplicateCommit));
  assertLedgerUnchanged(ledger, structuredClone(ledger));
  assert.throws(() => assertLedgerUnchanged(ledger, { ...ledger, currentRevision: "r7" }));
  assertNoRevision({ revision: "r6", fence: "f6" }, { revision: "r6", fence: "f6" });
  assert.throws(() =>
    assertNoRevision({ revision: "r6", fence: "f6" }, { revision: "r7", fence: "f6" }),
  );
  const calls: string[] = [];
  const guarded = readOnlyReleaseCaller({
    async call(input) {
      calls.push(input.operationId);
      return { ok: true };
    },
  });
  assert.deepEqual(await guarded.call({ operationId: "describeWorkspace", path: {}, query: {} }), {
    ok: true,
  });
  for (const operationId of [
    "createAgent",
    "configureAgent",
    "createWorkspace",
    "rebindWorkspace",
    "acquireWorkspaceLease",
    "beginUpload",
    "putUploadChunk",
    "validateUpload",
    "commitUpload",
    "transactWorkspace",
    "mintCredential",
    "revokeCredential",
    "rotateCredential",
    "mintConnectionTicket",
    "createConversation",
    "steerConversation",
    "forkConversation",
    "cancelTask",
    "resumeTask",
    "reconcileJob",
    "revokeExecutor",
    "createExport",
  ])
    await assert.rejects(
      guarded.call({ operationId, path: {}, query: {}, body: {} }),
      ReleaseResourceError,
    );
  assert.deepEqual(calls, ["describeWorkspace"]);
  assertAuthenticatedLiveClaims(
    [
      {
        id: "workspace-atomicity",
        outcome: "pass",
        result: { path: "claims/workspace.json", size: 1, sha256: "c".repeat(64), mode: 420 },
      },
    ],
    ["workspace-atomicity"],
  );
  assert.throws(() => assertAuthenticatedLiveClaims([], ["models-security"]), ReleaseResourceError);
});
