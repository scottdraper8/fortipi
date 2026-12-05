import assert from "node:assert/strict";
import test from "node:test";
import { scope } from "../../src/api/common.ts";
import type * as D from "../../src/boundary/dto.js";
import { routingPeer } from "../execution/routing-peer.ts";
import { eventually, harness, setup } from "./harness.ts";
import type { TestAgentSession } from "./runtime-worker.js";

function assertLifecycleStorage(
  report: Awaited<ReturnType<TestAgentSession["lifecycleStorageReport"]>>,
): void {
  const cap = 8 * 1024 * 1024;
  assert.equal(report.enabled, true);
  assert.equal(report.cap, cap);
  assert.equal(report.reservationBase, cap);
  assert.ok(report.peak !== null && report.peak >= report.current && report.peak <= cap);
  assert.ok(Number.isSafeInteger(report.current) && report.current <= cap);
}

test("cancelling a completed actual Pi task retains an already-terminal receipt and uncertain external effects", {
  timeout: 25000,
}, async () => {
  const h = await harness();
  try {
    const { agent, conversation } = await setup(h);
    const sent = await h.api<D.AdmissionReceipt>(
      `/v1/conversations/${conversation.conversationId}/messages`,
      {
        clientRequestId: crypto.randomUUID(),
        content: "completed-before-cancel",
        busyBehavior: "followUp",
      },
    );
    assert.equal(sent.status, 202);
    const path = `/v1/tasks/${sent.body.taskId}`;
    const completed = await eventually(
      () => h.api<D.Task>(path),
      (value) => value.status === 200 && value.body.status?.state === "completed",
    );
    const probe = h.env.AGENT_SESSIONS.getByName(agent.agentId);
    const ordinaryNative = await eventually(
      () => probe.afterRunState(conversation.conversationId),
      (state) => state.taskId === null || state.hookTasks.some((task) => task.state !== "terminal"),
    );
    assert.equal(
      ordinaryNative.hookTasks.filter((task) => task.state !== "terminal").length,
      0,
      "The afterRun fixture hold must remain inactive until explicitly armed",
    );
    const before = JSON.parse(await probe.inspectionJson(conversation.conversationId)) as Awaited<
      ReturnType<TestAgentSession["inspectConversation"]>
    >;
    assert.equal(before.entries.filter((entry) => entry.kind === "pi.user").length, 1);
    assert.ok(before.entries.some((entry) => entry.text === "answer:completed-before-cancel"));
    const input: D.TaskControl = { requestId: crypto.randomUUID(), reason: "already finished" };
    const cancelled = await h.api<D.ControlReceipt>(`${path}/cancel`, input);
    assert.equal(cancelled.status, 202);
    assert.equal(
      cancelled.body.disposition.state,
      "already-terminal",
      "The public receipt must report the task's committed terminal disposition",
    );
    assert.equal(cancelled.body.durableIntent, true);
    assert.equal(
      cancelled.body.disposition.possibleExternalEffects,
      true,
      "Task completion alone cannot prove that external effects are absent",
    );
    await probe.disposePi();
    assert.deepEqual(await h.api(`${path}/cancel`, input), cancelled);
    assert.equal(
      (await h.api(`${path}/cancel`, { ...input, reason: "changed identity" })).status,
      409,
    );
    assert.deepEqual(await h.api(path), completed, "Cancellation must preserve the completed task");
    const after = JSON.parse(await probe.inspectionJson(conversation.conversationId)) as Awaited<
      ReturnType<TestAgentSession["inspectConversation"]>
    >;
    assert.deepEqual(after.entries, before.entries, "Cancellation must preserve the Pi transcript");
  } finally {
    await h.close();
  }
});

test("kept input resumes its actual Pi transcript and public task without another user message", {
  timeout: 25000,
}, async () => {
  const h = await harness();
  try {
    const { agent, conversation } = await setup(h);
    const probe = h.env.AGENT_SESSIONS.getByName(agent.agentId);
    await probe.failNextModel();
    const sent = await h.api<D.AdmissionReceipt>(
      `/v1/conversations/${conversation.conversationId}/messages`,
      { clientRequestId: crypto.randomUUID(), content: "kept", busyBehavior: "followUp" },
    );
    assert.equal(sent.status, 202);
    await eventually(
      () => h.api<D.ConversationProjection>(`/v1/conversations/${conversation.conversationId}`),
      (value) => value.body.conversation?.taskState.state === "waiting",
    );
    const input: D.TaskResume = { requestId: crypto.randomUUID(), continuation: "resume" };
    const resumed = await h.api<D.ControlReceipt>(`/v1/tasks/${sent.body.taskId}/resume`, input);
    assert.equal(resumed.status, 202, JSON.stringify(resumed.body));
    const completed = await eventually(
      () => h.api<D.ConversationProjection>(`/v1/conversations/${conversation.conversationId}`),
      (value) =>
        value.body.messages?.some((message) => message.content === "resumed-without-input"),
    );
    assert.equal(completed.body.messages.filter((message) => message.role === "user").length, 1);
    const inspection = JSON.parse(
      await probe.inspectionJson(conversation.conversationId),
    ) as Awaited<ReturnType<TestAgentSession["inspectConversation"]>>;
    assert.equal(inspection.entries.filter((entry) => entry.kind === "pi.user").length, 1);
    const retry = await h.api<D.ControlReceipt>(`/v1/tasks/${sent.body.taskId}/resume`, input);
    assert.deepEqual(retry, resumed);
    const task = await eventually(
      () => h.api<D.Task>(`/v1/tasks/${sent.body.taskId}`),
      (value) => value.body.status?.state === "completed",
    );
    assert.equal(task.body.taskId, sent.body.taskId);
  } finally {
    await h.close();
  }
});

test("cancellation durably stops an unapproved actual Pi child and retains one control receipt", {
  timeout: 25000,
}, async () => {
  const h = await harness();
  let native: Awaited<ReturnType<typeof routingPeer>> | undefined;
  try {
    const { agent, conversation } = await setup(h);
    const probe = h.env.AGENT_SESSIONS.getByName(agent.agentId);
    const binding = await h.api<D.WorkspaceBinding>("/v1/workspaces", {
      requestId: crypto.randomUUID(),
      config: { kind: "computer" },
    });
    assert.equal(binding.status, 201);
    native = await routingPeer(h, binding.body, agent.agentId, conversation.conversationId);
    await probe.queueTool(
      JSON.stringify({
        tool: "shell",
        arguments: { command: "echo awaiting-approval" },
        workspaceId: binding.body.workspaceId,
        baseRevision: binding.body.revision,
        target: { kind: "executor", executorId: native.executorId, generation: 1 },
        capabilities: ["shell"],
      }),
    );
    const sent = await h.api<D.AdmissionReceipt>(
      `/v1/conversations/${conversation.conversationId}/messages`,
      {
        clientRequestId: crypto.randomUUID(),
        content: "cancel-before-approval",
        busyBehavior: "followUp",
      },
    );
    assert.equal(sent.status, 202);
    const state = async () =>
      JSON.parse(await probe.toolStateJson(conversation.conversationId)) as Awaited<
        ReturnType<TestAgentSession["toolState"]>
      >;
    await eventually(state, (s) => s.jobs[0]?.state === "awaiting_approval");
    const input: D.TaskControl = { requestId: crypto.randomUUID(), reason: "stop" };
    const cancelled = await h.api<D.ControlReceipt>(`/v1/tasks/${sent.body.taskId}/cancel`, input);
    assert.equal(cancelled.status, 202);
    assert.deepEqual(cancelled.body.disposition, {
      state: "unknown",
      possibleExternalEffects: true,
    });
    assert.deepEqual(await h.api(`/v1/tasks/${sent.body.taskId}/cancel`, input), cancelled);
    const settled = await eventually(state, (s) => s.jobs[0]?.state === "cancelled");
    assert.equal(settled.jobs[0]?.hasExecution, false);
    const children = settled.tasks.filter((task) => task.kind === "fortipi.dispatch");
    assert.equal(children.length, 1);
    assert.equal(children[0]?.status, "terminal");
    assert.deepEqual(
      await h.api(`/v1/tasks/${sent.body.taskId}/cancel`, input),
      cancelled,
      "A later terminal observation cannot rewrite the original uncertain receipt",
    );
  } finally {
    await native?.close();
    await h.close();
  }
});
test("durable trees use real native delegation and concurrent duplex clients; interrupt and detach preserve descendants", {
  timeout: 45000,
}, async (t) => {
  const h = await harness({ lifecycleAdmissions: 8 });
  const sockets: WebSocket[] = [];
  let releaseHeld: (() => unknown) | undefined;
  try {
    t.diagnostic("subagent-core:setup");
    const { agent, conversation: a } = await setup(h);
    const b = await h.api<D.Conversation>(`/v1/agents/${agent.agentId}/conversations`, {
      requestId: crypto.randomUUID(),
      title: "independent B, same principal",
    });
    assert.equal(b.status, 201);
    const probe = h.env.AGENT_SESSIONS.getByName(agent.agentId);
    releaseHeld = () => probe.releaseCompletion();
    assertLifecycleStorage(await probe.lifecycleStorageReport());
    const tree = async (id: string) => {
      const result = await h.api<D.TreeSnapshot>(`/v1/conversations/${id}/tree`);
      assert.equal(result.status, 200);
      return result.body;
    };
    await Promise.all([tree(a.conversationId), tree(b.body.conversationId)]);
    const connect = async (token?: string, roots = [a.conversationId]) => {
      const minted = await h.api<D.TicketReceipt>(
        "/v1/connections/tickets",
        {
          requestId: crypto.randomUUID(),
          audience: "client-stream",
          originMode: { kind: "native" },
          resources: scope({
            agentIds: [agent.agentId],
            conversationIds: roots,
            actions: token
              ? [
                  "events.read",
                  "conversations.read",
                  "trees.read",
                  "trees.input",
                  "messages.submit",
                ]
              : [
                  "events.read",
                  "conversations.read",
                  "messages.submit",
                  "conversations.steer",
                  "tasks.cancel",
                  "tasks.resume",
                  "approvals.decide",
                  "trees.read",
                  "trees.launch",
                  "trees.input",
                  "trees.control",
                  "trees.reply",
                  "conversations.create",
                ],
          }),
        },
        "POST",
        token,
      );
      assert.equal(minted.status, 201);
      const url = new URL("/v1/stream", (await h.server.listen()).url);
      url.protocol = "ws:";
      url.searchParams.set("ticket", minted.body.ticket);
      const socket = new WebSocket(url.href);
      sockets.push(socket);
      const frames: Record<string, unknown>[] = [];
      socket.addEventListener("message", (event) =>
        frames.push(JSON.parse(String(event.data)) as Record<string, unknown>),
      );
      await new Promise<void>((resolve, reject) => {
        socket.addEventListener("open", () => resolve(), { once: true });
        socket.addEventListener(
          "error",
          () => reject(new Error("Controlled public stream did not open")),
          { once: true },
        );
        t.signal.addEventListener("abort", () => reject(t.signal.reason), { once: true });
      });
      return {
        socket,
        frames,
        exchange: async (command: D.ClientCommand) => {
          socket.send(JSON.stringify(command));
          return eventually(
            async () =>
              frames.find(
                (f) =>
                  (f.type === "ack" || f.type === "error") && f.requestId === command.requestId,
              ),
            (f) => f !== undefined,
          );
        },
      };
    };
    const [clientA, clientB] = await Promise.all([
      connect(),
      connect(undefined, [b.body.conversationId]),
    ]);
    t.diagnostic("subagent-core:duplex-connected");
    const subscribe = (id: string): D.ClientCommand => ({
      type: "conversation.subscribe",
      requestId: crypto.randomUUID(),
      input: { operationId: "replayEvents", path: { id }, query: { after: 0 } },
    });
    assert.equal((await clientA.exchange(subscribe(a.conversationId)))!.type, "ack");
    assert.equal((await clientB.exchange(subscribe(b.body.conversationId)))!.type, "ack");
    await probe.queueTool(
      JSON.stringify({ action: "launch", title: "native durable child" }),
      "fortipi_subagent",
    );
    const parentRun = await h.api<D.AdmissionReceipt>(
      `/v1/conversations/${a.conversationId}/messages`,
      {
        clientRequestId: crypto.randomUUID(),
        content: "delegate using the real registered Pi tool",
        busyBehavior: "followUp",
      },
    );
    assert.equal(parentRun.status, 202);
    const launched = await eventually(
      () => tree(a.conversationId),
      (s) => s.nodes.some((n) => n.parentId === a.conversationId && n.state === "open"),
    );
    const childA = launched.nodes.find((n) => n.parentId === a.conversationId)!;
    await eventually(
      () => h.api<D.Task>(`/v1/tasks/${parentRun.body.taskId}`),
      (r) => r.body.status.state === "completed",
    );
    const launch = (id: string, title: string): D.ClientCommand => ({
      type: "tree.launch",
      requestId: crypto.randomUUID(),
      input: {
        operationId: "launchSubagent",
        path: { id },
        query: {},
        body: { requestId: crypto.randomUUID(), expectedGeneration: 0, title },
      },
    });
    const [other, nested] = await Promise.all([
      clientB.exchange(launch(b.body.conversationId, "B child")),
      clientA.exchange(launch(childA.nodeId, "A grandchild")),
    ]);
    assert.equal(other!.type, "ack");
    assert.equal(nested!.type, "ack");
    const childB = (other!.receipt as D.TreeReceipt).node;
    const grandchild = (nested!.receipt as D.TreeReceipt).node;
    assert.equal(childB.rootId, b.body.conversationId);
    assert.equal(grandchild.rootId, a.conversationId);
    assert.equal(grandchild.parentId, childA.nodeId);
    const queue = (id: string, content: string): D.ClientCommand => ({
      type: "tree.input",
      requestId: crypto.randomUUID(),
      input: {
        operationId: "inputSubagent",
        path: { id },
        query: {},
        body: {
          requestId: crypto.randomUUID(),
          expectedGeneration: 0,
          expectedActiveGeneration: 0,
          mode: "queue",
          content,
        },
      },
    });
    const [inputA, inputB] = await Promise.all([
      clientA.exchange(queue(childA.nodeId, "live A feedback")),
      clientB.exchange(queue(childB.nodeId, "live B feedback")),
    ]);
    assert.equal(inputA!.type, "ack");
    assert.equal(inputB!.type, "ack");
    await eventually(
      async () =>
        clientA.frames.some(
          (f) =>
            f.type === "tree.feedback" && (f.payload as D.TreeFeedback).nodeId === childA.nodeId,
        ),
      Boolean,
    );
    await eventually(
      async () =>
        clientB.frames.some(
          (f) =>
            f.type === "tree.feedback" && (f.payload as D.TreeFeedback).nodeId === childB.nodeId,
        ),
      Boolean,
    );
    assert.equal(
      clientB.frames.some(
        (f) => f.type === "tree.feedback" && (f.payload as D.TreeFeedback).nodeId === childA.nodeId,
      ),
      false,
    );
    const identities = await Promise.all(
      [a.conversationId, childA.nodeId, grandchild.nodeId, childB.nodeId].map(
        async (id) => [id, JSON.parse(await probe.inspectionJson(id)).piId] as const,
      ),
    );
    t.diagnostic("subagent-core:delegated-feedback");
    clientA.socket.close();
    await probe.disposePi();
    assert.equal(
      (await tree(a.conversationId)).nodes.find((n) => n.nodeId === childA.nodeId)!.nodeId,
      childA.nodeId,
    );
    const reattached = await connect();
    assert.equal((await reattached.exchange(subscribe(a.conversationId)))!.type, "ack");
    for (const [id, piId] of identities)
      assert.equal(
        JSON.parse(await probe.inspectionJson(id)).piId,
        piId,
        "Detach and real Pi restart retain private conversation identity",
      );

    await probe.armCompletionModels();
    const [heldParent, heldChild, heldGrandchild] = await Promise.all([
      reattached.exchange(queue(a.conversationId, "hold-completion")),
      reattached.exchange(queue(childA.nodeId, "hold-completion")),
      reattached.exchange(queue(grandchild.nodeId, "hold-completion")),
    ]);
    t.diagnostic("subagent-core:three-generation-admissions");
    for (const [index, result] of [heldParent, heldChild, heldGrandchild].entries())
      assert.equal(result!.type, "ack", JSON.stringify({ index, response: result }));
    const parentAdmission = (heldParent!.receipt as D.TreeReceipt).admission!;
    const childAdmission = (heldChild!.receipt as D.TreeReceipt).admission!;
    const grandAdmission = (heldGrandchild!.receipt as D.TreeReceipt).admission!;
    const heldModels = await eventually(
      async () =>
        JSON.parse(await probe.completionModelStateJson()) as {
          entered: number;
          waiting: number;
          released: boolean;
        },
      (state) => state.entered === 3 && state.waiting === 3,
    );
    assert.deepEqual(heldModels, { entered: 3, waiting: 3, released: false });
    const active = await eventually(
      () => tree(a.conversationId),
      (s) => s.root.taskId === parentAdmission.taskId,
    );
    await eventually(
      () => h.api<D.Task>(`/v1/tasks/${childAdmission.taskId}`),
      (r) => r.body.status.state === "running",
    );
    await eventually(
      () => h.api<D.Task>(`/v1/tasks/${grandAdmission.taskId}`),
      (r) => r.body.status.state === "running",
    );
    const interrupt: D.TreeControl = {
      requestId: crypto.randomUUID(),
      expectedGeneration: active.root.generation,
      expectedActiveGeneration: active.root.activeGeneration,
      action: "interrupt",
    };
    const stopped = await h.api<D.TreeReceipt>(
      `/v1/conversations/${a.conversationId}/tree/control`,
      interrupt,
    );
    assert.equal(stopped.status, 202);
    t.diagnostic("subagent-core:parent-interrupted");
    const stale = await h.api(`/v1/conversations/${a.conversationId}/tree/control`, {
      ...interrupt,
      requestId: crypto.randomUUID(),
    });
    assert.equal(stale.status, 409, "An old generation cannot retarget a later/current turn");
    for (const taskId of [childAdmission.taskId, grandAdmission.taskId]) {
      const actual = await h.api<D.Task>(`/v1/tasks/${taskId}`);
      assert.equal(
        actual.body.status.state,
        "running",
        "Parent turn interruption preserves actual live child generations",
      );
    }
    for (const [id, piId] of identities)
      assert.equal(JSON.parse(await probe.inspectionJson(id)).piId, piId);
    await probe.releaseCompletion();
    await eventually(
      async () => {
        await probe.runRepair();
        return (
          JSON.parse(await probe.inspectionJson(a.conversationId)) as {
            entries: { kind: string; text: string }[];
          }
        ).entries;
      },
      (entries) =>
        entries.some(
          (e) =>
            e.kind === "pi.user" &&
            e.text.includes(`[Subagent ${childA.nodeId}]`) &&
            e.text.includes("hold-completion"),
        ),
    );
    await eventually(
      () => probe.controlDeliveryPending(parentAdmission.taskId),
      (pending) => pending === 0,
    );
    assert.deepEqual(
      await h.api(`/v1/conversations/${a.conversationId}/tree/control`, interrupt),
      stopped,
      "Delivered interrupt retry retains its receipt without requiring resume authority",
    );
    const stillOpen = await tree(a.conversationId);
    assert.equal(stillOpen.nodes.find((n) => n.nodeId === grandchild.nodeId)!.state, "open");
    const close: D.TreeControl = {
      requestId: crypto.randomUUID(),
      expectedGeneration: stillOpen.root.generation,
      expectedActiveGeneration: stillOpen.root.activeGeneration,
      action: "close",
    };
    t.diagnostic("subagent-core:feedback-recovered");
    await probe.holdCloseReceipt(a.conversationId, close.requestId);
    let closeResponseReturned = false;
    const originalClose = h
      .api<D.TreeReceipt>(`/v1/conversations/${a.conversationId}/tree/control`, close)
      .then(
        (value) => {
          closeResponseReturned = true;
          return { value };
        },
        (error) => ({ error }),
      );
    let storedClose: D.TreeReceipt | undefined;
    let closed: D.TreeSnapshot | undefined;
    try {
      const beforeResponse = await eventually(
        () => probe.closeReceiptState(),
        (state) => state.entered,
      );
      assert.equal(closeResponseReturned, false);
      assert.ok(
        beforeResponse.receipt,
        "The canonical close receipt commits before the foreground response",
      );
      assert.equal(beforeResponse.terminal, null);
      assert.ok(beforeResponse.state === "closing" || beforeResponse.state === "closed");
      storedClose = beforeResponse.receipt;
      closed = await eventually(
        async () => {
          await probe.runRepair();
          return tree(a.conversationId);
        },
        (state) => state.nodes.every((node) => node.state === "closed"),
      );
      assert.equal(
        closeResponseReturned,
        false,
        "Actual subtree close can finish before the original response",
      );
      assert.deepEqual(
        await h.api(`/v1/conversations/${a.conversationId}/tree/control`, close),
        { status: 202, body: storedClose },
        "A retry after completed close recovers the already committed receipt",
      );
      assert.equal((await probe.closeReceiptState()).terminal, null);
    } finally {
      await probe.releaseCloseReceipt();
    }
    const originalCloseResult = await originalClose;
    if ("error" in originalCloseResult) throw originalCloseResult.error;
    assert.deepEqual(originalCloseResult.value, { status: 202, body: storedClose });
    assert.ok(closed);
    assert.equal(closed.nodes.length, 3);
    t.diagnostic("subagent-core:subtree-closed");
    assert.equal((await probe.treeIntentSchedule(a.conversationId)).scheduled, 0);
    assert.equal(
      (await tree(b.body.conversationId)).nodes.find((n) => n.nodeId === childB.nodeId)!.state,
      "open",
    );
    const survivor = await clientB.exchange(
      queue(childB.nodeId, "B remains independent after A close"),
    );
    assert.equal(survivor!.type, "ack");
    const denied = await h.api(`/v1/conversations/${childA.nodeId}/tree/input`, {
      requestId: crypto.randomUUID(),
      expectedGeneration: 0,
      expectedActiveGeneration: 0,
      mode: "queue",
      content: "closed must stay closed",
    });
    assert.equal(denied.status, 409);
    const rootB = b.body.conversationId;
    const actions = [
      "conversations.read",
      "conversations.create",
      "messages.submit",
      "conversations.steer",
      "tasks.read",
      "tasks.cancel",
      "tasks.resume",
      "events.read",
      "tickets.mint",
      "trees.read",
      "trees.launch",
      "trees.input",
      "trees.control",
      "trees.reply",
      "approvals.read",
      "approvals.decide",
      "jobs.read",
    ];
    const minted = await h.api<D.CredentialReceipt>("/v1/admin/credentials", {
      requestId: crypto.randomUUID(),
      role: "client",
      grants: [
        {
          grantId: "only-B",
          version: 1,
          resources: scope({ agentIds: [agent.agentId], conversationIds: [rootB], actions }),
        },
      ],
    });
    assert.equal(minted.status, 201);
    if (minted.body.state !== "issued")
      assert.fail("Expected first restricted credential issuance");
    const token = minted.body.token;
    const own = await h.api<D.TreeSnapshot>(
      `/v1/conversations/${rootB}/tree`,
      undefined,
      "GET",
      token,
    );
    assert.equal(own.status, 200);
    const restrictedLaunch = await h.api<D.TreeReceipt>(
      `/v1/conversations/${rootB}/children`,
      {
        requestId: crypto.randomUUID(),
        expectedGeneration: own.body.root.generation,
        title: "root-scoped authorized child",
      },
      "POST",
      token,
    );
    assert.equal(restrictedLaunch.status, 202);
    const derivedChild = restrictedLaunch.body.node.nodeId;
    assert.equal(
      (await h.api(`/v1/conversations/${childA.nodeId}/tree`, undefined, "GET", token)).status,
      403,
    );
    const cp = h.env.CONTROL_PLANE.getByName("control");
    const authenticated = await cp.authenticate({
      bearer: token,
      deploymentId: h.env.CONTROL_PLANE.idFromName("control").toString(),
      requestId: crypto.randomUUID(),
      deadline: Date.now() + 30000,
    });
    assert.equal(authenticated.ok, true);
    if (!authenticated.ok) assert.fail("Restricted authentication failed");
    const fake = {
      ...authenticated.value,
      treeProofId: "invented-proof",
      grants: authenticated.value.grants.map((g) => ({
        ...g,
        resources: { ...g.resources, conversationIds: [derivedChild] },
      })),
    };
    assert.equal(
      (
        await cp.authorize({
          principal: fake,
          action: "messages.submit",
          resources: scope({
            agentIds: [agent.agentId],
            conversationIds: [derivedChild],
            actions: ["messages.submit"],
          }),
        })
      ).ok,
      false,
      "A fabricated child grant/proof cannot bypass credential equality",
    );
    const scopedSocket = await connect(token, [rootB]);
    assert.equal(
      (await scopedSocket.exchange(queue(derivedChild, "root-scoped duplex child input")))!.type,
      "ack",
    );
    assert.equal(
      (await h.api(`/v1/conversations/${derivedChild}/tree`, undefined, "GET", token)).status,
      200,
      "Own-tree read still works after forged and cross-root refusals",
    );
    const revoked = await h.api(
      `/v1/admin/credentials/${minted.body.credential.credentialId}/revoke`,
      { requestId: crypto.randomUUID(), expectedGeneration: minted.body.credential.generation },
    );
    assert.ok(revoked.status === 200 || revoked.status === 202);
    assert.equal(
      (await h.api(`/v1/conversations/${derivedChild}/tree`, undefined, "GET", token)).status,
      401,
    );
    const retained = await tree(rootB);
    assert.equal(
      retained.nodes.find((n) => n.nodeId === derivedChild)!.state,
      "open",
      "Revocation pauses automation and preserves the durable lifetime",
    );
    assert.equal(
      (await clientB.exchange(queue(derivedChild, "fresh existing root authority resumes child")))!
        .type,
      "ack",
    );
    assertLifecycleStorage(await probe.lifecycleStorageReport());
  } finally {
    try {
      await releaseHeld?.();
    } finally {
      for (const socket of sockets) socket.close();
      await h.close();
    }
  }
});
test("two authorized same-tree clients race typed kept-input replies with one durable Pi effect", {
  timeout: 60000,
}, async (t) => {
  const h = await harness({ lifecycleAdmissions: 8 });
  try {
    const { agent, conversation } = await setup(h);
    const cid = conversation.conversationId;
    const probe = h.env.AGENT_SESSIONS.getByName(agent.agentId);
    assertLifecycleStorage(await probe.lifecycleStorageReport());
    const snapshot = async () =>
      (await h.api<D.TreeSnapshot>(`/v1/conversations/${cid}/tree`)).body;
    await snapshot();
    await probe.failNextModel();
    const sent = await h.api<D.TreeReceipt>(`/v1/conversations/${cid}/tree/input`, {
      requestId: crypto.randomUUID(),
      expectedGeneration: 0,
      expectedActiveGeneration: 0,
      mode: "queue",
      content: "real-kept-input-reply-race",
    });
    assert.equal(sent.status, 202);
    const waiting = await eventually(snapshot, (value) =>
      value.pending.some((p) => p.kind === "continuation"),
    );
    const pending = waiting.pending.find((p) => p.kind === "continuation")!;
    assert.deepEqual(pending.allowed, ["resume", "next-submit"]);
    assert.equal(pending.objectId, sent.body.admission!.taskId);
    const before = JSON.parse(await probe.inspectionJson(cid)) as {
      entries: { kind: string; text: string }[];
    };
    const request = (reply: "resume" | "next-submit"): D.TreeReply => ({
      requestId: crypto.randomUUID(),
      pendingRequestId: pending.requestId,
      expectedGeneration: waiting.root.generation,
      expectedActiveGeneration: pending.activeGeneration,
      expectedVersion: pending.expectedVersion,
      reply,
      content: reply === "next-submit" ? "one-winning-reply-input" : "",
    });
    const a = request("resume"),
      b = request("next-submit");
    // Independent public requests, same principal and same tree; no direct handler/test-store calls.
    const replies = await Promise.all([
      h.api<D.TreeReceipt>(`/v1/conversations/${cid}/tree/replies`, a),
      h.api<D.TreeReceipt>(`/v1/conversations/${cid}/tree/replies`, b),
    ]);
    assert.deepEqual(replies.map((r) => r.status).sort(), [202, 409]);
    t.diagnostic("subagent-core:reply-single-winner");
    const index = replies.findIndex((r) => r.status === 202);
    const body = index === 0 ? a : b;
    assert.deepEqual(
      await h.api(`/v1/conversations/${cid}/tree/replies`, body),
      replies[index],
      "Winner's exact reply retry returns original receipt",
    );
    const winnerTask = replies[index]!.body.admission?.taskId ?? pending.objectId;
    await eventually(
      () => h.api<D.Task>(`/v1/tasks/${winnerTask}`),
      (r) => r.body.status.state === "completed",
    );
    const after = JSON.parse(await probe.inspectionJson(cid)) as {
      entries: { kind: string; text: string }[];
    };
    assert.equal(
      after.entries.filter((e) => e.kind === "pi.user" && e.text === "one-winning-reply-input")
        .length,
      index === 1 ? 1 : 0,
    );
    assert.equal(
      after.entries.filter((e) => e.kind === "pi.user" && e.text === "real-kept-input-reply-race")
        .length,
      before.entries.filter((e) => e.kind === "pi.user" && e.text === "real-kept-input-reply-race")
        .length,
    );
    const replay = await h.api<D.ReplayPage>(`/v1/conversations/${cid}/events?after=0`);
    assert.equal(
      replay.body.events.filter(
        (e) =>
          e.type === "tree.request.resolved" &&
          (e.payload as D.TreeRequestResolution).requestId === pending.requestId,
      ).length,
      1,
    );
    const replyGrant = [
      {
        grantId: "owned-reply",
        version: 1,
        resources: scope({
          agentIds: [agent.agentId],
          conversationIds: [cid],
          actions: [
            "trees.read",
            "conversations.read",
            "trees.input",
            "messages.submit",
            "trees.reply",
            "tasks.resume",
          ],
        }),
      },
    ];
    const owner = await h.api<D.CredentialReceipt>("/v1/admin/credentials", {
      requestId: crypto.randomUUID(),
      role: "client",
      grants: replyGrant,
    });
    if (owner.body.state !== "issued") assert.fail("Expected original reply owner");
    await probe.failNextModel();
    const currentReplyRoot = await snapshot();
    const failed = await h.api<D.TreeReceipt>(
      `/v1/conversations/${cid}/tree/input`,
      {
        requestId: crypto.randomUUID(),
        expectedGeneration: currentReplyRoot.root.generation,
        expectedActiveGeneration: currentReplyRoot.root.activeGeneration,
        mode: "queue",
        content: "fresh-owner-kept-input",
      },
      "POST",
      owner.body.token,
    );
    assert.equal(failed.status, 202);
    const freshPending = (
      await eventually(snapshot, (s) =>
        s.pending.some((p) => p.objectId === failed.body.admission!.taskId),
      )
    ).pending.find((p) => p.objectId === failed.body.admission!.taskId)!;
    await probe.holdOwnedControl(cid);
    try {
      const reply: D.TreeReply = {
        requestId: crypto.randomUUID(),
        pendingRequestId: freshPending.requestId,
        expectedGeneration: currentReplyRoot.root.generation,
        expectedActiveGeneration: freshPending.activeGeneration,
        expectedVersion: freshPending.expectedVersion,
        reply: "resume",
        content: "",
      };
      let rejectedReply: unknown;
      const oldRequest = h
        .api(`/v1/conversations/${cid}/tree/replies`, reply, "POST", owner.body.token)
        .then(
          (value) => {
            if (value.status !== 202) rejectedReply = value;
            return { value };
          },
          (error) => {
            rejectedReply = { status: 0, code: "local_failure" };
            return { error };
          },
        );
      const controlAdmissionObservation = await eventually(
        async () => ({ state: await probe.ownedControlState(), rejected: rejectedReply }),
        (s) => s.state.entered || s.rejected !== undefined,
      );
      assert.equal(
        controlAdmissionObservation.state.entered,
        true,
        JSON.stringify(controlAdmissionObservation.rejected),
      );
      const admitted = controlAdmissionObservation.state;
      assert.equal(admitted.actorCredentialId, owner.body.credential.credentialId);
      const revoked = await h.api(
        `/v1/admin/credentials/${owner.body.credential.credentialId}/revoke`,
        { requestId: crypto.randomUUID(), expectedGeneration: owner.body.credential.generation },
      );
      assert.ok(revoked.status === 200 || revoked.status === 202);
      const replacement = await h.api<D.CredentialReceipt>("/v1/admin/credentials", {
        requestId: crypto.randomUUID(),
        role: "client",
        grants: replyGrant,
      });
      if (replacement.body.state !== "issued") assert.fail("Expected fresh reply owner");
      assert.notEqual(replacement.body.credential.credentialId, owner.body.credential.credentialId);
      const recovered = await h.api<D.TreeReceipt>(
        `/v1/conversations/${cid}/tree/replies`,
        reply,
        "POST",
        replacement.body.token,
      );
      assert.equal(recovered.status, 202);
      const refreshed = await probe.ownedControlState();
      assert.equal(
        refreshed.operationId,
        admitted.operationId,
        "Fresh reply recovery keeps the actual native operation identity",
      );
      assert.equal(refreshed.actorCredentialId, replacement.body.credential.credentialId);
      assert.equal(
        refreshed.originCredentialId,
        owner.body.credential.credentialId,
        "Original provenance is retained separately from current authority",
      );
      assert.deepEqual(
        await h.api(`/v1/conversations/${cid}/tree/replies`, reply, "POST", replacement.body.token),
        recovered,
      );
      await probe.releaseOwnedControl();
      const originalResponse = await oldRequest;
      if ("value" in originalResponse && originalResponse.value.status === 202)
        assert.deepEqual(
          originalResponse.value,
          recovered,
          "Concurrent completion returns the one committed tree receipt",
        );
      await eventually(
        () => h.api<D.Task>(`/v1/tasks/${failed.body.admission!.taskId}`),
        (r) => r.body.status.state === "completed",
      );
      const observed = JSON.parse(await probe.inspectionJson(cid)) as {
        entries: { kind: string; text: string }[];
      };
      assert.equal(
        observed.entries.filter((e) => e.kind === "pi.user" && e.text === "fresh-owner-kept-input")
          .length,
        1,
        "Adopting a claimed resume does not submit a second input",
      );
    } finally {
      await probe.releaseOwnedControl();
    }
    // A native afterRun hook, not the provider-answer gate, establishes the
    // answered-but-still-busy state in which ordinary steer can queue next run.
    await eventually(
      () => probe.afterRunState(cid),
      (s) => s.taskId === null,
    );
    t.diagnostic("subagent-core:before-afterRun-idle");
    await probe.holdAfterRun(cid);
    try {
      const initial = await snapshot();
      const input: D.TreeInput = {
        requestId: crypto.randomUUID(),
        expectedGeneration: initial.root.generation,
        expectedActiveGeneration: initial.root.activeGeneration,
        mode: "queue",
        content: "after-run-native-fence",
      };
      const accepted = await h.api<D.TreeReceipt>(`/v1/conversations/${cid}/tree/input`, input);
      assert.equal(accepted.status, 202);
      const running = await eventually(
        () => probe.afterRunState(cid),
        (s) => s.taskId !== null && s.inputs.length > 0,
      );
      const epoch = await snapshot();
      assert.equal(epoch.root.taskId, accepted.body.admission!.taskId);
      await probe.releaseAfterRunAnswer();
      const held = await eventually(
        () => probe.afterRunState(cid),
        (s) =>
          s.taskId === running.taskId &&
          s.inputs.length === 0 &&
          s.afterRun !== null &&
          s.hookTasks.some(
            (t) => t.state !== "terminal" && s.afterRun?.tasks?.includes(t.id) === true,
          ),
      );
      assert.equal(
        held.taskId,
        running.taskId,
        "The answered run retains its actual native task identity",
      );
      assert.deepEqual(held.inputs, []);
      t.diagnostic("subagent-core:afterRun-hook-held");
      const beforeSteer = JSON.parse(await probe.inspectionJson(cid)) as {
        inputSubmissions: number;
        modelCalls: number;
      };
      const staleInput: D.TreeInput = {
        requestId: crypto.randomUUID(),
        expectedGeneration: epoch.root.generation,
        expectedActiveGeneration: epoch.root.activeGeneration,
        mode: "steer",
        content: "must-not-be-queued-to-next-run",
      };
      const stale = await h.api<D.ErrorBody>(`/v1/conversations/${cid}/tree/input`, staleInput);
      assert.equal(stale.status, 409, "Same-task afterRun is ineligible inside the native commit");
      assert.equal(typeof stale.body.error.code, "string");
      const staleRetry = await h.api<D.ErrorBody>(
        `/v1/conversations/${cid}/tree/input`,
        staleInput,
      );
      assert.deepEqual(
        [staleRetry.status, staleRetry.body.error.code],
        [stale.status, stale.body.error.code],
      );
      assert.deepEqual(
        JSON.parse(await probe.treeIntentScheduleJson(cid, staleInput.requestId)),
        { count: 1, scheduled: 0, terminal: ["rejected"] },
        "A final rejected input retains its identity without scheduling another attempt",
      );
      assert.deepEqual(
        await h.api(`/v1/conversations/${cid}/tree/input`, input),
        accepted,
        "Prior accepted request is recovered before native eligibility",
      );
      const afterSteer = JSON.parse(await probe.inspectionJson(cid)) as {
        inputSubmissions: number;
        modelCalls: number;
      };
      assert.equal(afterSteer.inputSubmissions, beforeSteer.inputSubmissions);
      assert.equal(afterSteer.modelCalls, beforeSteer.modelCalls);
      assert.equal((await probe.afterRunState(cid)).taskId, running.taskId);
      await probe.releaseAfterRun(cid);
      await eventually(
        () => probe.afterRunState(cid),
        (s) => s.taskId === null,
      );
      const next = await snapshot();
      const queued = await h.api<D.TreeReceipt>(`/v1/conversations/${cid}/tree/input`, {
        requestId: crypto.randomUUID(),
        expectedGeneration: next.root.generation,
        expectedActiveGeneration: next.root.activeGeneration,
        mode: "queue",
        content: "next-real-generation",
      });
      assert.equal(queued.status, 202);
      await eventually(
        () => h.api<D.Task>(`/v1/tasks/${queued.body.admission!.taskId}`),
        (r) => r.body.status.state === "completed",
      );
      assert.equal(
        (
          await h.api(`/v1/conversations/${cid}/tree/input`, {
            requestId: crypto.randomUUID(),
            expectedGeneration: epoch.root.generation,
            expectedActiveGeneration: epoch.root.activeGeneration,
            mode: "steer",
            content: "old-generation-cannot-steer-new-run",
          })
        ).status,
        409,
      );
    } finally {
      await probe.releaseAfterRun(cid);
    }
    // The following input was accepted through the public path before the
    // steer is stalled. Native Pi can start that next run without acquiring
    // the app admission lane held by the older steer request.
    await eventually(
      () => probe.afterRunState(cid),
      (s) => s.taskId === null,
    );
    await probe.armSteerRace(cid);
    try {
      const current = await snapshot();
      const old = await h.api<D.TreeReceipt>(`/v1/conversations/${cid}/tree/input`, {
        requestId: crypto.randomUUID(),
        expectedGeneration: current.root.generation,
        expectedActiveGeneration: current.root.activeGeneration,
        mode: "queue",
        content: "race-old-input",
      });
      assert.equal(old.status, 202);
      const nativeOld = await eventually(
        () => probe.steerRaceState(cid),
        (s) => s.taskId !== null && s.inputs.length > 0,
      );
      const selected = await snapshot();
      const next = await h.api<D.TreeReceipt>(`/v1/conversations/${cid}/tree/input`, {
        requestId: crypto.randomUUID(),
        expectedGeneration: selected.root.generation,
        expectedActiveGeneration: selected.root.activeGeneration,
        mode: "queue",
        content: "race-already-queued-next-input",
      });
      assert.equal(next.status, 202);
      const input: D.TreeInput = {
        requestId: crypto.randomUUID(),
        expectedGeneration: selected.root.generation,
        expectedActiveGeneration: selected.root.activeGeneration,
        mode: "steer",
        content: "must-not-retarget-race-new-run",
      };
      const attempt = h.api<D.ErrorBody>(`/v1/conversations/${cid}/tree/input`, input).then(
        (value) => ({ value }),
        (error) => ({ error }),
      );
      const stalled = await eventually(
        () => probe.steerRaceState(cid),
        (s) => s.entered,
      );
      assert.equal(
        stalled.expectedTaskId,
        nativeOld.taskId,
        "The app intent captured the old actual generation before the native commit",
      );
      await probe.releaseSteerRace("old");
      const nativeNew = await eventually(
        () => probe.steerRaceState(cid),
        (s) =>
          s.taskId !== null &&
          s.taskId !== nativeOld.taskId &&
          s.inputs.length > 0 &&
          s.afterRun === null,
      );
      t.diagnostic("subagent-core:distinct-native-run-held");
      const before = JSON.parse(await probe.inspectionJson(cid)) as {
        modelCalls: number;
        inputSubmissions: number;
      };
      await probe.releaseSteerRace("commit");
      const response = await attempt;
      if ("error" in response) throw response.error;
      assert.equal(
        response.value.status,
        409,
        "The conditional native transaction refuses to steer the different run",
      );
      assert.equal(typeof response.value.body.error.code, "string");
      assert.equal((await probe.steerRaceState(cid)).taskId, nativeNew.taskId);
      const after = JSON.parse(await probe.inspectionJson(cid)) as {
        modelCalls: number;
        inputSubmissions: number;
        entries: { kind: string; text: string }[];
      };
      assert.equal(after.modelCalls, before.modelCalls);
      assert.equal(after.inputSubmissions, before.inputSubmissions);
      assert.equal(
        after.entries.filter((e) => e.kind === "pi.user" && e.text === input.content).length,
        0,
      );
      const rejectedRetry = await h.api<D.ErrorBody>(`/v1/conversations/${cid}/tree/input`, input);
      assert.deepEqual(
        [rejectedRetry.status, rejectedRetry.body.error.code],
        [response.value.status, response.value.body.error.code],
      );
      assert.deepEqual(JSON.parse(await probe.treeIntentScheduleJson(cid, input.requestId)), {
        count: 1,
        scheduled: 0,
        terminal: ["rejected"],
      });
      await probe.releaseSteerRace("new");
      await eventually(
        () => h.api<D.Task>(`/v1/tasks/${next.body.admission!.taskId}`),
        (r) => r.body.status.state === "completed",
      );
    } finally {
      await probe.releaseSteerRace("all");
    }
    assertLifecycleStorage(await probe.lifecycleStorageReport());
  } finally {
    await h.close();
  }
});
