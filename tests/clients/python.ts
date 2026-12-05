import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { resolve } from "node:path";
import type { FortiPiClient } from "../../packages/fortipi-client/dist/node.js";
import type {
  TreeNode,
  TreePendingRequest,
  TreeReceipt,
} from "../../packages/fortipi-contract/dist/index.js";
import type { childRecoveryCanary } from "./platform-recovery.ts";
import { verifyCompletedRecoveryCanary } from "./platform-recovery.ts";

export interface PublicRole {
  endpoint: string;
  token: string;
  agentId: string;
  conversationId: string;
}
export interface PublicTreeRole extends PublicRole {
  roots: [string, string];
}
export const publicTreeActions = [
  "events.read",
  "conversations.read",
  "trees.read",
  "trees.launch",
  "conversations.create",
  "trees.input",
  "messages.submit",
  "conversations.steer",
  "trees.control",
  "tasks.cancel",
  "trees.reply",
  "tasks.resume",
  "approvals.decide",
] as const;
export interface PublicTreeCanaryPort {
  mode: "local" | "live";
  role: PublicTreeRole;
  client: FortiPiClient;
  canary(
    child: TreeNode,
    diagnostic?: (stage: string) => void,
  ): ReturnType<typeof childRecoveryCanary>;
  prepareDispatch(
    dispatch: ReturnType<typeof childRecoveryCanary>["dispatch"],
    content: string,
    conversationIds: string[],
  ): Promise<void>;
  prepareQualification?(): Promise<void>;
  dispatchState?(): Promise<{
    calls: number;
    invoked: boolean;
    matched: boolean;
    lastUserContains: boolean;
    contextContains: boolean;
  }>;
  releaseLocalCompletion?(): Promise<void>;
}

/** Independent Python processes and actual public DTOs only. The caller supplies
 * the installed PTY's user decision, never an SDK transport/model replacement. */
export async function pythonTrees(
  port: PublicTreeCanaryPort,
  decide: (
    request: TreePendingRequest,
    node: TreeNode,
    pythonReply: () => Promise<Record<string, unknown>>,
  ) => Promise<Record<string, unknown>>,
  prepareQualification?: () => Promise<void>,
) {
  const progress = (stage: string) =>
    process.stderr.write(`${JSON.stringify({ diagnostic: "python-tree-progress", stage })}\n`);
  progress("clients");
  const { role, client } = port,
    [rootA, rootB] = role.roots;
  let a = pythonClient(role);
  const b = pythonClient(role);
  const connect = {
    op: "tree-connect",
    agentId: role.agentId,
    roots: role.roots,
    actions: publicTreeActions,
  };
  const stateNode = (state: Record<string, unknown>, id: string): TreeNode => {
    assert.ok(Array.isArray(state.nodes));
    const node = (state.nodes as TreeNode[]).find((n) => n.nodeId === id);
    assert.ok(node);
    return node;
  };
  const command = async (
    p: ReturnType<typeof pythonClient>,
    node: TreeNode,
    kind: string,
    body: object,
    requestId: string = crypto.randomUUID(),
  ) => {
    const value = await p.command({ op: "tree-command", node, kind, body, requestId });
    assert.equal(value.denied, undefined, "Required public tree operation was refused");
    const receipt = value.receipt as TreeReceipt;
    assert.equal(receipt.requestId, requestId);
    assert.equal(receipt.node.rootId, node.rootId);
    return receipt;
  };
  async function waitNode(
    p: ReturnType<typeof pythonClient>,
    id: string,
    state: TreeNode["state"],
  ) {
    const end = Date.now() + 20000;
    let observed: TreeNode["state"] | "unobserved" = "unobserved";
    while (Date.now() < end) {
      const node = stateNode(await p.command({ op: "tree-state", refresh: true }), id);
      observed = node.state;
      if (node.state === state) return node;
      await new Promise((r) => setTimeout(r, 1000));
    }
    progress(`node-timeout-wanted-${state}-observed-${observed}`);
    throw new Error("Public tree state deadline");
  }
  async function waitTask(id: string, state: string) {
    const end = Date.now() + 120000;
    let observed = "unobserved";
    while (Date.now() < end) {
      const next = (await client.tasks.get(id)).status.state;
      if (next !== observed) progress(`task-state-${next}`);
      observed = next;
      if (observed === state) return;
      await new Promise((r) => setTimeout(r, 1000));
    }
    progress(`task-timeout-wanted-${state}-observed-${observed}`);
    throw new Error("Public child task outcome deadline");
  }
  try {
    const [sa, sb] = await Promise.all([a.command(connect), b.command(connect)]);
    progress("connected");
    assert.equal(sa.principalId, sb.principalId);
    assert.equal(sa.deploymentId, sb.deploymentId);
    const [la, lb] = await Promise.all([
      command(a, stateNode(sa, rootA), "launch", { title: "seed1010-python-A" }),
      command(b, stateNode(sb, rootB), "launch", { title: "seed1010-python-B" }),
    ]);
    progress("children-launched");
    let childA = await waitNode(a, la.node.nodeId, "open"),
      childB = await waitNode(b, lb.node.nodeId, "open");
    progress("children-open");
    assert.equal(childA.parentId, rootA);
    assert.equal(childB.parentId, rootB);
    const [ga, gb] = await Promise.all([
      command(a, childA, "launch", { title: "seed1010-python-grand-A" }),
      command(b, childB, "launch", { title: "seed1010-python-grand-B" }),
    ]);
    progress("grandchildren-launched");
    await waitNode(a, ga.node.nodeId, "open");
    await waitNode(b, gb.node.nodeId, "open");
    progress("grandchildren-open");
    assert.equal(ga.node.parentId, childA.nodeId);
    assert.equal(gb.node.parentId, childB.nodeId);
    let acceptedSteerTaskId: string | null = null;
    if (port.mode === "local") {
      assert.ok(port.releaseLocalCompletion, "LOCAL requires its existing provider release port");
      const held = await command(b, childB, "input", { mode: "queue", content: "hold-completion" });
      progress("hold-submitted");
      assert.ok(held.admission);
      await waitTask(held.admission.taskId, "running");
      progress("hold-running");
      childB = stateNode(await b.command({ op: "tree-state", refresh: true }), childB.nodeId);
      const text = "seed1010-public-accepted-steer";
      let steered: TreeReceipt;
      try {
        steered = await command(b, childB, "input", { mode: "steer", content: text });
        progress("steer-submitted");
        assert.ok(steered.admission, "A refusal is not accepted public steer evidence");
        acceptedSteerTaskId = steered.admission.taskId;
      } finally {
        await port.releaseLocalCompletion();
        progress("completion-released");
      }
      await waitTask(acceptedSteerTaskId, "completed");
      progress("steer-completed");
      const applied = await client.conversations.get(childB.nodeId);
      assert.equal(
        applied.messages.filter(
          (m) =>
            m.messageId === steered.admission!.messageId && m.role === "user" && m.content === text,
        ).length,
        1,
        "The actual accepted public steer input must be adopted exactly once after provider release",
      );
      childB = stateNode(await b.command({ op: "tree-state", refresh: true }), childB.nodeId);
    }
    await prepareQualification?.();
    const canary = port.canary(childA, (stage) => progress(`canary-${stage}`));
    const inputEventFloor = (await client.conversations.get(childA.nodeId)).lastEventSeq;
    await port.prepareDispatch(canary.dispatch, canary.body.content, [
      childA.nodeId,
      childB.nodeId,
    ]);
    progress("canary-armed");
    const originalNode = structuredClone(childA),
      originalId = canary.body.clientRequestId;
    let inputReceipt: TreeReceipt | undefined;
    let before: Awaited<ReturnType<typeof canary.seed>>;
    try {
      before = await canary.seed(async () => {
        inputReceipt = await command(
          a,
          originalNode,
          "input",
          { mode: "queue", content: canary.body.content },
          originalId,
        );
        assert.ok(inputReceipt.admission);
        return inputReceipt.admission;
      });
    } catch (error) {
      if (port.dispatchState) {
        const state = await port.dispatchState();
        progress(
          `canary-target-calls-${state.calls}-invoked-${state.invoked}-matched-${state.matched}-user-${state.lastUserContains}-context-${state.contextContains}`,
        );
      }
      throw error;
    }
    assert.ok(inputReceipt);
    progress("canary-seeded");
    const requested = await a.command({
      op: "tree-next",
      rootId: rootA,
      nodeId: childA.nodeId,
      eventType: "tree.request",
    });
    assert.ok(Array.isArray(requested.pending));
    const pending = (requested.pending as TreePendingRequest[]).find(
      (q) => q.objectId === before.approval.approvalId,
    );
    assert.ok(pending);
    assert.equal(pending.nodeId, childA.nodeId);
    assert.equal(pending.kind, "approval");
    assert.deepEqual([...pending.allowed].sort(), ["approve", "reject"]);
    assert.equal(pending.expectedVersion, before.approval.version);
    assert.equal(pending.operationDigest, before.approval.operation.operationDigest);
    progress("request-observed");
    childA = stateNode(requested, childA.nodeId);
    await b.command({ op: "tree-state", refresh: true });
    const decisionSubscription = client.conversations.subscribe(childA.nodeId, {
      agentId: role.agentId,
      maxReconnects: 0,
      onSnapshot() {},
      onEvent() {},
    });
    let winner: Record<string, unknown>;
    let settled: Awaited<ReturnType<typeof verifyCompletedRecoveryCanary>>;
    try {
      await decisionSubscription.ready;
      progress("decision-subscription-ready");
      winner = await decide(pending, childA, () =>
        b.command({
          op: "tree-command",
          node: childA,
          kind: "reply",
          requestId: crypto.randomUUID(),
          body: {
            pendingRequestId: pending.requestId,
            expectedVersion: pending.expectedVersion,
            reply: "reject",
            content: "",
          },
        }),
      );
      progress("decision-complete");
      const decidedApproval = await client.approvals.get(before.approval.approvalId);
      progress(`decision-approval-${decidedApproval.state}-v${decidedApproval.version}`);
      await waitTask(before.admission.taskId, "completed");
      progress("decision-task-completed");
      settled = await verifyCompletedRecoveryCanary(client, before);
      progress("decision-settled");
    } finally {
      decisionSubscription.close();
      await decisionSubscription.done.catch(() => {});
    }
    const feedback = await a.command({
      op: "tree-next",
      rootId: rootA,
      nodeId: childA.nodeId,
      eventType: "tree.feedback",
      sourceAfter: inputEventFloor,
    });
    assert.equal((feedback.event as { nodeId: string }).nodeId, childA.nodeId);
    progress("decision-feedback");
    const rootHistory = await client.conversations.events(rootA, { after: 0, limit: 100 });
    const resolutionCount = rootHistory.events.filter(
      (e) =>
        e.type === "tree.request.resolved" &&
        (e.payload as { requestId: string }).requestId === pending.requestId,
    ).length;
    progress(`decision-resolution-count-${resolutionCount}`);
    assert.equal(resolutionCount, 1);
    progress("decision-resolution-history");
    await a.close();
    progress("disconnected-client-closed");
    await port.prepareQualification?.();
    progress("reconnect-window-ready");
    a = pythonClient(role);
    const reopened = await a.command(connect);
    assert.equal(reopened.principalId, sa.principalId);
    assert.equal(stateNode(reopened, childA.nodeId).nodeId, childA.nodeId);
    assert.equal(stateNode(reopened, ga.node.nodeId).parentId, childA.nodeId);
    progress("reopened");
    const repeated = await command(
      a,
      originalNode,
      "input",
      { mode: "queue", content: canary.body.content },
      originalId,
    );
    assert.deepEqual(
      repeated,
      inputReceipt,
      "Fresh process retries only the original explicit operation and receipt",
    );
    progress("retry-receipt");
    const interruptedCanary = port.canary(childB, (stage) => progress(`interrupted-${stage}`));
    await port.prepareDispatch(interruptedCanary.dispatch, interruptedCanary.body.content, [
      childA.nodeId,
      childB.nodeId,
    ]);
    const held = await interruptedCanary.seed(async () => {
      const r = await command(
        b,
        childB,
        "input",
        { mode: "queue", content: interruptedCanary.body.content },
        interruptedCanary.body.clientRequestId,
      );
      assert.ok(r.admission);
      return r.admission;
    });
    progress("interrupted-seeded");
    childB = stateNode(await b.command({ op: "tree-state", refresh: true }), childB.nodeId);
    if (port.mode === "live") {
      assert.ok(childB.activeGeneration > 0);
      const stale = await b.command({
        op: "tree-command",
        node: { ...childB, activeGeneration: childB.activeGeneration - 1 },
        kind: "input",
        body: { mode: "steer", content: "This stale public turn must not receive input." },
        requestId: crypto.randomUUID(),
      });
      assert.equal(stale.denied, "conflict");
      assert.equal((await client.tasks.get(held.admission.taskId)).status.state, "waiting");
    }
    childB = stateNode(await b.command({ op: "tree-state", refresh: true }), childB.nodeId);
    const interrupted = await command(b, childB, "control", { action: "interrupt" });
    progress("interrupted-command");
    assert.ok(interrupted.node.activeGeneration > childB.activeGeneration);
    assert.ok(childB.taskId);
    await waitTask(childB.taskId, "cancelled");
    progress("interrupted-task-cancelled");
    const cancelled = await client.jobs.get(held.jobId);
    progress(`interrupted-job-${cancelled.state}`);
    assert.equal(cancelled.state, "cancelled");
    assert.equal(cancelled.execution, undefined);
    assert.equal((await waitNode(b, gb.node.nodeId, "open")).parentId, childB.nodeId);
    progress("interrupted-grandchild-open");
    await port.prepareQualification?.();
    progress("close-window-ready");
    childA = stateNode(await a.command({ op: "tree-state", refresh: true }), childA.nodeId);
    await command(a, childA, "control", { action: "close" });
    progress("owned-branch-close-command");
    await waitNode(b, childA.nodeId, "closed");
    await waitNode(b, ga.node.nodeId, "closed");
    progress("owned-branch-closed");
    await a.close();
    a = pythonClient(role);
    const finalState = await a.command(connect);
    assert.equal(stateNode(finalState, childB.nodeId).rootId, rootB);
    assert.equal(stateNode(finalState, childB.nodeId).state, "open");
    assert.equal(stateNode(finalState, gb.node.nodeId).state, "open");
    progress("unowned-branch-open");
    return {
      independentStdlibDuplex: true,
      samePrincipal: sa.principalId,
      roots: [rootA, rootB],
      children: [childA.nodeId, childB.nodeId],
      grandchildren: [ga.node.nodeId, gb.node.nodeId],
      typedRequestId: pending.requestId,
      typedReply: winner,
      actualChildTaskId: before.admission.taskId,
      acceptedSteerTaskId,
      acceptedSteerEnvironment: acceptedSteerTaskId ? "local" : "unobserved-live",
      liveStaleSteerRefusal: port.mode === "live",
      interruptedTaskId: childB.taskId,
      childRejection: settled,
      feedbackObserved: true,
      processRestartSameIds: true,
      explicitOriginalReceiptRetry: true,
      closeOnlyOwnedABranch: true,
      BAndGrandchildRemainOpen: true,
    };
  } finally {
    const closed = await Promise.allSettled([
      a.close(),
      b.close(),
      ...(port.mode === "local" && port.releaseLocalCompletion
        ? [port.releaseLocalCompletion()]
        : []),
    ]);
    assert.ok(
      closed.every((r) => r.status === "fulfilled"),
      "Independent duplex Python cleanup failed",
    );
  }
}
export function pythonClient(role: PublicRole) {
  const endpoint = new URL(role.endpoint);
  const local =
    endpoint.protocol === "http:" &&
    ["127.0.0.1", "localhost", "[::1]"].includes(endpoint.hostname);
  assert.ok(local || endpoint.protocol === "https:");
  const child = spawn(
    "python3",
    [
      "-I",
      "-B",
      resolve(import.meta.dirname, "../../examples/python-client/client.py"),
      "--endpoint",
      role.endpoint,
      ...(local ? ["--allow-loopback-http"] : []),
      "--timeout",
      "30",
    ],
    {
      env: {
        PATH: process.env.PATH,
        LANG: "C.UTF-8",
        FORTIPI_CLIENT_TOKEN: role.token,
        ...(process.platform === "win32" ? { SystemRoot: process.env.SystemRoot } : {}),
      },
      stdio: ["pipe", "pipe", "pipe"],
    },
  );
  const lines: Record<string, unknown>[] = [];
  const waiting: { accept(value: Record<string, unknown>): void; reject(error: Error): void }[] =
    [];
  let buffer = "",
    bytes = 0,
    diagnostics = false;
  const fail = () => {
    for (const waiter of waiting.splice(0))
      waiter.reject(new Error("Independent Python failed or omitted required response"));
    child.kill("SIGKILL");
  };
  child.stdout.setEncoding("utf8");
  child.stdout.on("data", (data: string) => {
    bytes += Buffer.byteLength(data);
    if (bytes > 65536) {
      fail();
      return;
    }
    buffer += data;
    while (buffer.includes("\n")) {
      const at = buffer.indexOf("\n"),
        line = buffer.slice(0, at);
      buffer = buffer.slice(at + 1);
      try {
        const value: unknown = JSON.parse(line);
        assert.ok(value && typeof value === "object" && !Array.isArray(value));
        const result = value as Record<string, unknown>;
        assert.ok(!JSON.stringify(result).includes(role.token));
        const waiter = waiting.shift();
        if (waiter) waiter.accept(result);
        else lines.push(result);
      } catch {
        fail();
      }
    }
  });
  child.stderr.on("data", () => {
    diagnostics = true;
  });
  child.on("error", fail);
  child.stdin.on("error", fail);
  const exited = new Promise<number | null>((accept) =>
    child.once("close", (code) => {
      for (const waiter of waiting.splice(0))
        waiter.reject(new Error("Python closed before its public response"));
      accept(code);
    }),
  );
  return {
    async command(input: object) {
      const response = lines.length
        ? Promise.resolve(lines.shift()!)
        : new Promise<Record<string, unknown>>((accept, reject) =>
            waiting.push({ accept, reject }),
          );
      const timer = setTimeout(fail, 35000);
      child.stdin.write(`${JSON.stringify(input)}\n`);
      try {
        const value = await response;
        assert.equal(value.ok, true, "Independent Python public operation failed");
        return value;
      } finally {
        clearTimeout(timer);
      }
    },
    async close() {
      child.stdin.end();
      const timer = setTimeout(() => child.kill("SIGKILL"), 5000);
      try {
        assert.equal(await exited, 0);
        assert.equal(diagnostics, false);
        assert.equal(buffer, "");
      } finally {
        clearTimeout(timer);
      }
    },
  };
}
export async function python(role: PublicRole) {
  const a = pythonClient(role),
    b = pythonClient(role);
  try {
    const discovery = await a.command({ op: "discover" });
    assert.equal(discovery.protocolVersion, "1.0");
    assert.equal(discovery.schemas, 16);
    await a.command({ op: "agents" });
    await a.command({ op: "conversations", agentId: role.agentId });
    const before = await a.command({ op: "snapshot", conversationId: role.conversationId });
    await a.command({
      op: "subscribe",
      agentId: role.agentId,
      conversationId: role.conversationId,
    });
    const intent = {
      op: "send",
      conversationId: role.conversationId,
      clientRequestId: crypto.randomUUID(),
      content: "seed1010-python",
    };
    const receipt = await a.command(intent);
    assert.deepEqual(await a.command(intent), receipt);
    await a.command({ op: "completion", taskId: receipt.taskId });
    const disconnected = await a.command({ op: "disconnect" });
    await b.command({ op: "discover" });
    await b.command({
      op: "subscribe",
      agentId: role.agentId,
      conversationId: role.conversationId,
    });
    const other = await b.command({
      ...intent,
      clientRequestId: crypto.randomUUID(),
      content: "seed1010-python-offline",
    });
    await b.command({ op: "completion", taskId: other.taskId });
    const replay = await a.command({ op: "replay" });
    assert.equal(replay.applied, false);
    assert.equal(replay.cursor, disconnected.cursor);
    const resumed = await a.command({
      op: "subscribe",
      agentId: role.agentId,
      conversationId: role.conversationId,
      resume: true,
    });
    assert.ok(Number(resumed.cursor) > Number(disconnected.cursor));
    const after = await a.command({ op: "snapshot", conversationId: role.conversationId });
    assert.ok(Number(after.messages) > Number(before.messages));
    return {
      independentStdlibPython: true,
      discovery: true,
      actualTaskIds: [receipt.taskId, other.taskId],
      explicitRetrySameReceipt: true,
      committedMessagesIncreased: true,
      resumedOfflineEvents: replay.events,
      cursorAdvanced: true,
      noSdkOrTransportInjection: true,
    };
  } finally {
    await Promise.allSettled([a.close(), b.close()]).then((closed) => {
      assert.ok(
        closed.every((r) => r.status === "fulfilled"),
        "Independent Python cleanup failed",
      );
    });
  }
}

/** The independent client creates the ID. The coordinator then authorizes that
 * exact new conversation before independent fresh clients reopen and use it. */
export async function pythonCreation(
  role: PublicRole,
  authorize: (id: string) => Promise<PublicRole>,
) {
  const creator = pythonClient(role);
  let id: string;
  try {
    await creator.command({ op: "discover" });
    const created = await creator.command({
      op: "create",
      agentId: role.agentId,
      requestId: crypto.randomUUID(),
      title: "seed1010-python-created",
    });
    assert.equal(created.agentId, role.agentId);
    assert.equal(typeof created.conversationId, "string");
    id = created.conversationId as string;
    assert.notEqual(id, role.conversationId);
  } finally {
    await creator.close();
  }
  const next = await authorize(id);
  assert.equal(next.agentId, role.agentId);
  assert.equal(next.endpoint, role.endpoint);
  assert.equal(next.conversationId, id);
  return {
    ...(await python(next)),
    independentCreatedConversationId: id,
    exactNewConversationRoleIssuedBeforeReopen: true,
  };
}
