import assert from "node:assert/strict";
import test from "node:test";
import { setTimeout } from "node:timers/promises";
import type { ControlPlaneRpc } from "../../src/boundary/control-plane.js";
import type * as D from "../../src/boundary/dto.js";
import { connected } from "./connection.ts";
import type { BindingControl } from "./fixtures/bindings.js";
import { harness, request, uuid, value } from "./harness.ts";

function refused(result: D.Outcome<unknown>, code: D.ErrorCode, message: string): void {
  assert.equal(result.ok ? "ok" : result.code, code, message);
}

test("CP publishes actual binding ack only; pending import scope is exact and lost ack retry never changes version again", async () => {
  const h = await harness<BindingControl>({
    fixturePath: "apps/worker/test/control/fixtures/bindings.ts",
    workspaceClass: "TestWorkspace",
  });
  const api = h.cp as unknown as Pick<ControlPlaneRpc, "handleApi">;
  const inFlight: Promise<unknown>[] = [];
  const begin = <K extends "createWorkspace" | "rebindWorkspace">(
    admin: D.AuthContext,
    input: D.OperationRequest<K>,
  ) => {
    const pending = api.handleApi<K>(admin, input);
    inFlight.push(pending);
    return pending;
  };
  const waitForReturn = async (requestId: string, count: number) => {
    for (let attempt = 0; attempt < 500; attempt++) {
      if ((await h.cp.bindingReturnsEntered(requestId)) === count) return;
      await setTimeout(10);
    }
    assert.fail("Workspace did not produce the next gated acknowledgement");
  };
  let socket: WebSocket | undefined;
  try {
    const channel = await connected(h);
    socket = channel.socket;
    const admin = await h.auth();
    const createId = uuid();
    const creating = request("createWorkspace", {
      requestId: createId,
      config: { kind: "local", executorId: "executor", rootBindingId: "root" },
    });
    await h.cp.armBindingReturns(createId);
    const first = begin(admin, creating);
    await waitForReturn(createId, 1);
    const exact = begin(await h.auth(), creating);
    await waitForReturn(createId, 2);
    const changed = begin(admin, creating);
    await waitForReturn(createId, 3);
    const overtaken = begin(admin, creating);
    await waitForReturn(createId, 4);
    assert.equal(await h.cp.bindingPublications(), 0);
    await h.cp.releaseBindingReturn(createId, 0, "exact");
    const created = value(await first);
    await h.cp.releaseBindingReturn(createId, 1, "exact");
    assert.deepEqual(
      value(await exact),
      created,
      "concurrent binding retries recover one actual authority ack",
    );
    await h.cp.releaseBindingReturn(createId, 2, "changed");
    refused(await changed, "conflict", "A different Workspace acknowledgement cannot settle");
    assert.equal(await h.cp.bindingPublications(), 1, "Creation published exactly once");
    assert.deepEqual(await h.cp.pendingWorkspaceIds(), []);
    if (created.status !== 201) assert.fail("No binding ack");
    const binding = created.body;
    assert.equal(binding.availability, "unknown", "no fabricated empty host proof");
    const generation = value(
      await h.cp.resolveExecutorGeneration(admin, {
        workspaceId: binding.workspaceId,
        bindingVersion: 1,
        executorId: "executor",
      }),
    );
    assert.equal(generation.executorGeneration, 1);
    const manifest: D.Manifest = {
      version: 1,
      entries: [{ type: "directory", path: "imported", mode: 493 }],
    };
    const body: D.WorkspaceBindingPatch = {
      requestId: uuid(),
      expectedVersion: 1,
      newBindingVersion: 2,
      config: { kind: "local", executorId: "executor", rootBindingId: "root" },
      import: { revision: "operator_import_revision", manifest, acknowledgeExternalEffects: true },
    };
    const rebinding = request("rebindWorkspace", body, { workspaceId: binding.workspaceId });
    await h.cp.armBindingReturns(body.requestId);
    const rebind = begin(admin, rebinding);
    const pending = await channel.wait("workspace.request");
    if (pending.type !== "workspace.request") assert.fail("Missing owner request");
    const local = pending.payload.request;
    assert.equal(local.kind, "snapshot");
    assert.equal(local.bindingVersion, 2);
    assert.equal(local.operationId, body.requestId);
    assert.equal(
      local.credential.credentialId,
      admin.credentialId,
      "caller ref must not be replaced by executor credential",
    );
    assert.equal(
      (
        await h.cp.resolveExecutorGeneration(admin, {
          workspaceId: binding.workspaceId,
          bindingVersion: 2,
          executorId: "executor",
        })
      ).ok,
      false,
      "future binding needs matching pending registration",
    );
    const { manifestDigest } = await import("fortipi-contract");
    const manifestHash = await manifestDigest(manifest);
    channel.send({
      type: "workspace.response",
      requestId: pending.requestId,
      payload: {
        requestId: pending.payload.requestId,
        correlationId: pending.payload.correlationId,
        response: {
          kind: "snapshot",
          result: {
            workspaceId: binding.workspaceId,
            revision: body.import.revision,
            manifestHash,
            manifest,
          },
        },
      },
    });
    await waitForReturn(body.requestId, 1);
    await h.cp.releaseBindingReturn(body.requestId, 0, "drop");
    assert.equal((await rebind).ok, false, "lost authority ack cannot publish a binding");
    assert.equal(await h.cp.bindingPublications(), 1);
    const before = value(await api.handleApi(admin, request("listWorkspaces", undefined)));
    if (before.status !== 200) assert.fail("Missing list");
    assert.equal(before.body.items[0]?.bindingVersion, 1);
    const repair = begin(await h.auth(), rebinding);
    await waitForReturn(body.requestId, 2);
    const exactRebind = begin(await h.auth(), rebinding);
    await waitForReturn(body.requestId, 3);
    const staleGrant = begin(await h.auth(), rebinding);
    await waitForReturn(body.requestId, 4);
    await h.cp.releaseBindingReturn(body.requestId, 1, "exact");
    const repaired = value(await repair);
    if (repaired.status !== 200) assert.fail("Missing repaired binding");
    assert.equal(repaired.body.bindingVersion, 2);
    assert.equal(repaired.body.revision, body.import.revision);
    assert.equal(repaired.body.manifestHash, manifestHash);
    await h.cp.releaseBindingReturn(body.requestId, 2, "exact");
    assert.deepEqual(value(await exactRebind), repaired, "Concurrent rebinds return the same ack");
    await h.cp.releaseBindingReturn(createId, 3, "exact");
    refused(await overtaken, "conflict", "A newer binding fences the old callback");
    const retried = value(await api.handleApi(await h.auth(), rebinding));
    assert.equal(retried.status, 200);
    assert.deepEqual(retried, repaired);
    assert.equal(
      channel.frames.filter((frame) => frame.type === "workspace.request").length,
      1,
      "durable authority receipt prevents another owner snapshot request",
    );
    assert.equal(
      (
        await h.cp.resolveExecutorGeneration(admin, {
          workspaceId: binding.workspaceId,
          bindingVersion: 3,
          executorId: "executor",
        })
      ).ok,
      false,
    );
    await h.cp.bumpGrantVersion(admin.credentialId);
    await h.cp.releaseBindingReturn(body.requestId, 3, "exact");
    refused(await staleGrant, "unauthenticated", "Changed grants fence an already checked ack");
    assert.equal(await h.cp.bindingPublications(), 2, "Rebind published exactly once");
    assert.deepEqual(await h.cp.pendingWorkspaceIds(), []);
  } finally {
    await h.cp.releaseAllBindingReturns().catch(() => {});
    await Promise.allSettled(inFlight);
    socket?.close();
    await h.close();
  }
});
