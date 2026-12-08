import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { pathToFileURL } from "node:url";
import type {
  BackendRef,
  Protocol,
  WorkspaceBinding,
} from "../../packages/fortipi-contract/dist/index.js";
import { fixture } from "../../packages/fortipi-executor/test/fixtures/daemon.ts";
import type { Installed } from "../distribution/install.ts";
import type { RoleContext } from "./roles.ts";

async function until(read: () => boolean, timeout = 30000): Promise<void> {
  const end = Date.now() + timeout;
  while (Date.now() < end) {
    if (read()) return;
    await new Promise<void>((accept) => setTimeout(accept, 50));
  }
  throw new Error("Local public executor did not become reachable");
}

/** A real installed executor connection makes the configured local target
 * reachable. The public canary rejects before assignment, so no command starts. */
export async function openLocalPublicExecutor(input: {
  installed: Installed;
  roles: RoleContext;
  protocol: Protocol;
  agentId: string;
  workspace: WorkspaceBinding;
  executorId: string;
  conversationIds: string[];
}): Promise<{ target: BackendRef; close(): Promise<void> }> {
  const { installed, roles, protocol, agentId, workspace, executorId, conversationIds } = input;
  assert.equal(new URL(roles.endpoint).protocol, "http:");
  assert.equal(workspace.config.kind, "computer");
  assert.ok(
    conversationIds.length > 0 &&
      conversationIds.length <= 4 &&
      new Set(conversationIds).size === conversationIds.length,
  );
  const resources = {
    agentIds: [agentId],
    conversationIds,
    workspaceIds: [workspace.workspaceId],
    executorIds: [executorId],
    backendIds: [],
    tools: ["shell"],
    actions: [
      "tickets.mint",
      "executors.register",
      "transfers.input",
      "transfers.output",
      "transfers.status",
      "workspace.read",
      "workspace.write",
      "artifacts.read",
    ],
  };
  const issued = await roles.issue({
    requestId: randomUUID(),
    role: "executor",
    executorId,
    expiresAt: Date.now() + 900000,
    grants: [{ grantId: randomUUID(), version: 1, resources }],
  });
  const module = (await import(
    pathToFileURL(installed.resolveExport(`@${installed.candidate.scope}/fortipi-executor`)).href
  )) as typeof import("../../packages/fortipi-executor/dist/index.js");
  const f = await fixture();
  const stop = new AbortController();
  let runtime: InstanceType<typeof module.ExecutorRuntime> | undefined;
  let connection: Promise<void> | undefined;
  let connectionError: unknown;
  try {
    Object.assign(f.profile, {
      origin: roles.endpoint,
      deploymentId: protocol.deploymentId,
      executorId,
      executorGeneration: 1,
      credential: issued.credential,
      token: issued.token,
      resources,
    });
    f.profile.bindings = [
      {
        rootBindingId: "root",
        workspaceId: workspace.workspaceId,
        bindingVersion: workspace.bindingVersion,
        path: f.rootPath,
        revision: workspace.revision,
        manifestHash: workspace.manifestHash,
        providerKind: "computer",
      },
    ];
    runtime = new module.ExecutorRuntime({
      profile: f.profile,
      ledger: f.ledger,
      directory: f.directory,
      roots: new Map([["root", f.root]]),
      http: new module.HttpTransport(f.profile, fetch, true),
    });
    await runtime.initialize();
    const session = new module.SessionTransport(runtime.http, runtime);
    runtime.session = session;
    connection = session
      .connect(stop.signal, {
        type: "executor.register",
        requestId: randomUUID(),
        payload: {
          executorId,
          generation: 1,
          ...runtime.http.ledgerIdentity(),
          protocolVersion: "1.0",
          schemaVersion: "1.0.0",
          platform: process.platform as "darwin" | "linux" | "win32",
          caseBehavior: f.root.identity.caseBehavior,
          confinement: "host",
          capabilities: ["shell", "local-workspace", "snapshots"],
          rootBindingIds: ["root"],
          transferLimits: runtime.http.transferLimits(),
        },
      })
      .catch((error) => {
        if (!stop.signal.aborted) connectionError = error;
      });
    const activeRuntime = runtime;
    await until(() => {
      if (connectionError) throw connectionError;
      return activeRuntime.connected;
    });
    return {
      target: { kind: "executor", executorId, generation: 1 },
      async close() {
        stop.abort();
        await connection?.catch(() => {});
        await runtime?.shutdown();
        await f.cleanup();
      },
    };
  } catch (error) {
    stop.abort();
    await connection?.catch(() => {});
    await runtime?.shutdown().catch(() => {});
    await f.cleanup();
    throw error;
  }
}
