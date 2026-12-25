import assert from "node:assert/strict";
import test from "node:test";
import type { ControlPlaneRpc } from "../../src/boundary/control-plane.js";
import type * as D from "../../src/boundary/dto.js";
import { connected } from "./connection.ts";
import { bootstrap, harness, request, uuid, value } from "./harness.ts";

const local = (requestId = uuid()): D.WorkspaceBindingCreate => ({
  requestId,
  config: { kind: "local", executorId: "executor", rootBindingId: "root" },
});
const refused = (result: D.Outcome<unknown>, code: string, message: string): void => {
  assert.equal(result.ok, false);
  if (result.ok) return;
  assert.equal(result.code, code);
  assert.equal(result.message, message);
};
const apiOf = (h: { cp: unknown }): Pick<ControlPlaneRpc, "handleApi"> =>
  h.cp as Pick<ControlPlaneRpc, "handleApi">;

test("binding entry classifies an elapsed deadline without weakening other authentication", async () => {
  const h = await harness();
  try {
    const admin = await h.auth();
    const api = apiOf(h);
    const expired = { ...admin, deadline: Date.now() - 1 };
    refused(
      await h.cp.authenticate({
        bearer: bootstrap,
        deploymentId: h.deploymentId,
        requestId: uuid(),
        deadline: Date.now() - 1,
      }),
      "unauthenticated",
      "RPC deadline expired or invalid",
    );
    refused(
      await api.handleApi(expired, request("listWorkspaces", undefined)),
      "unauthenticated",
      "RPC deadline expired or invalid",
    );
    const requests = await h.cp.rowCount("binding_request");
    const allocations = await h.cp.rowCount("storage_allocation");
    refused(
      await api.handleApi(expired, request("createWorkspace", local())),
      "unavailable",
      "Binding deadline elapsed before persistence",
    );
    assert.equal(await h.cp.rowCount("binding_request"), requests);
    assert.equal(await h.cp.rowCount("storage_allocation"), allocations);
    assert.deepEqual(await h.cp.pendingWorkspaceIds(), []);
  } finally {
    await h.close();
  }
});

test("a persisted request without an exact acknowledgement cannot be completed after its deadline", async () => {
  const h = await harness();
  const channel = await connected(h);
  try {
    const api = apiOf(h);
    const body = local();
    await h.cp.setBindingFault("reject-before-effect");
    const created = await api.handleApi(await h.auth(), request("createWorkspace", body));
    assert.equal(created.ok, false, JSON.stringify(created));
    const pending = await h.cp.pendingWorkspaceIds();
    assert.equal(
      pending.length,
      1,
      JSON.stringify({ created, pending, rows: await h.cp.rowCount("binding_request") }),
    );
    const [workspaceId] = pending;
    assert.equal(typeof workspaceId, "string");
    if (!workspaceId) return;
    const authority = h.env.WORKSPACES.getByName(workspaceId);
    assert.equal(await h.cp.expireBindingDeadlines(), 1);
    const applies = await authority.bindingApplyCount();
    const deadlines = await h.cp.bindingDeadlines();
    const allocations = await h.cp.rowCount("storage_allocation");
    await h.cp.setBindingFault("none");
    refused(
      await api.handleApi(await h.auth(), request("createWorkspace", body)),
      "unavailable",
      "Binding deadline elapsed without an exact acknowledgement",
    );
    await h.cp.drainTest();
    assert.equal(await authority.bindingApplyCount(), applies);
    assert.deepEqual(await h.cp.bindingDeadlines(), deadlines);
    assert.equal(await h.cp.rowCount("binding"), 0);
    assert.equal(await h.cp.rowCount("storage_allocation"), allocations);
    assert.deepEqual(await h.cp.pendingWorkspaceIds(), [workspaceId]);
  } finally {
    channel.socket.close();
    await h.close();
  }
});

test("fresh authentication publishes one existing exact acknowledgement and does not apply again", async () => {
  const h = await harness();
  const channel = await connected(h);
  try {
    const api = apiOf(h);
    const body = local();
    await h.cp.setBindingFault("drop-ack");
    assert.equal((await api.handleApi(await h.auth(), request("createWorkspace", body))).ok, false);
    const [workspaceId] = await h.cp.pendingWorkspaceIds();
    assert.equal(typeof workspaceId, "string");
    if (!workspaceId) return;
    const authority = h.env.WORKSPACES.getByName(workspaceId);
    assert.equal(await h.cp.expireBindingDeadlines(), 1);
    const applies = await authority.bindingApplyCount();
    const allocations = await h.cp.rowCount("storage_allocation");
    const published = value(await api.handleApi(await h.auth(), request("createWorkspace", body)));
    if (published.status !== 201) assert.fail("Missing reconciled acknowledgement");
    assert.equal(published.body.workspaceId, workspaceId);
    const replayed = value(await api.handleApi(await h.auth(), request("createWorkspace", body)));
    if (replayed.status !== 201) assert.fail("Missing exact replay");
    assert.equal(replayed.body.workspaceId, workspaceId);
    assert.deepEqual(replayed.body, published.body);
    assert.equal(await authority.bindingApplyCount(), applies);
    assert.equal(await h.cp.rowCount("binding"), 1);
    assert.equal(await h.cp.rowCount("storage_allocation"), allocations);
    assert.deepEqual(await h.cp.pendingWorkspaceIds(), []);
  } finally {
    channel.socket.close();
    await h.close();
  }
});

test("credential, grant, deployment, and body mismatches cannot publish an existing acknowledgement", async () => {
  const h = await harness();
  const channel = await connected(h);
  try {
    const api = apiOf(h);
    const admin = await h.auth();
    const body = local();
    await h.cp.setBindingFault("drop-ack");
    assert.equal((await api.handleApi(admin, request("createWorkspace", body))).ok, false);
    const [workspaceId] = await h.cp.pendingWorkspaceIds();
    assert.equal(typeof workspaceId, "string");
    if (!workspaceId) return;
    const authority = h.env.WORKSPACES.getByName(workspaceId);
    assert.equal(await h.cp.expireBindingDeadlines(), 1);
    const applies = await authority.bindingApplyCount();
    const allocations = await h.cp.rowCount("storage_allocation");
    const unchanged = async (): Promise<void> => {
      assert.equal(await authority.bindingApplyCount(), applies);
      assert.equal(await h.cp.rowCount("binding"), 0);
      assert.equal(await h.cp.rowCount("storage_allocation"), allocations);
      assert.deepEqual(await h.cp.pendingWorkspaceIds(), [workspaceId]);
    };
    const changed: D.WorkspaceBindingCreate = {
      requestId: body.requestId,
      config: { kind: "local", executorId: "executor", rootBindingId: "other" },
    };
    refused(
      await api.handleApi(await h.auth(), request("createWorkspace", changed)),
      "conflict",
      "Binding request changed",
    );
    await unchanged();
    await h.cp.rewriteBindingDeployment("other-deployment");
    refused(
      await api.handleApi(await h.auth(), request("createWorkspace", body)),
      "unauthenticated",
      "Credential is no longer current",
    );
    await h.cp.rewriteBindingDeployment(h.deploymentId);
    await unchanged();
    await h.cp.expireCredential(admin.credentialId);
    refused(
      await api.handleApi(admin, request("createWorkspace", body)),
      "unauthenticated",
      "Credential is no longer current",
    );
    await h.cp.restoreCredentialExpiry(admin.credentialId);
    await unchanged();
    await h.cp.bumpGrantVersion(admin.credentialId);
    refused(
      await api.handleApi(admin, request("createWorkspace", body)),
      "unauthenticated",
      "Credential is no longer current",
    );
    const fresh = await h.auth();
    refused(
      await api.handleApi(fresh, request("createWorkspace", body)),
      "unauthenticated",
      "Credential is no longer current",
    );
    await unchanged();
    const revoked = value(
      await h.cp.revokeCredential(
        fresh,
        request(
          "revokeCredential",
          { requestId: uuid(), expectedGeneration: fresh.generation },
          { id: fresh.credentialId },
        ),
      ),
    );
    assert.ok(revoked.status === 200 || revoked.status === 202);
    refused(
      await api.handleApi(fresh, request("createWorkspace", body)),
      "unauthenticated",
      "Credential is no longer current",
    );
    await unchanged();
  } finally {
    channel.socket.close();
    await h.close();
  }
});
