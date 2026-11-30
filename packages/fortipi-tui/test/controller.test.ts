import assert from "node:assert/strict";
import { test } from "node:test";
import type { Approval, TreePendingRequest } from "fortipi-contract";
import { Controller, type TreeRecoveryState, type TreeStateStore } from "fortipi-tui";
import { FixtureService } from "./fixtures/service.ts";

export const approval: Approval = {
  approvalId: "approval_1",
  jobId: "job_1",
  agentId: "agent_1",
  conversationId: "conv_1",
  requestingPrincipalId: "requester_1",
  version: 1,
  state: "pending",
  operation: {
    operationId: "op_1",
    operationDigest: "a".repeat(64),
    tool: "shell.exec",
    arguments: { command: "touch example" },
    workspaceId: "ws_1",
    baseRevision: "r_1",
    target: { kind: "executor", executorId: "exec_1", generation: 2 },
    trust: "host",
    capabilities: ["shell"],
    policyVersion: 3,
    grantVersion: 4,
    expiresAt: Date.now() + 60000,
  },
};
void test("busy preserves composer and never steers; uncertain send reuses the original identity", async () => {
  const service = new FixtureService();
  await service.start();
  const controller = new Controller(service.client());
  try {
    await controller.open("conv_1", "agent_1");
    controller.composer = "keep this";
    service.busy = true;
    await assert.rejects(controller.send(), { code: "conflict" });
    assert.equal(controller.composer, "keep this");
    assert(!service.requests.some((request) => request.endsWith("/steer")));
    service.busy = false;
    const realSend = controller.client.conversations.send;
    let first = true;
    controller.client.conversations.send = async (...args) => {
      const value = await realSend(...args);
      if (first) {
        first = false;
        throw new Error("lost response");
      }
      return value;
    };
    await assert.rejects(controller.send());
    assert.equal(controller.composer, "keep this");
    const receipt = await controller.send();
    assert.equal(receipt.taskId, "task_1");
    assert.equal(service.admissions.size, 1);
    assert.equal(controller.composer, "");
    await controller.disconnect();
    assert.equal(controller.connection, "offline");
    assert.equal(controller.projection.snapshot?.conversation.taskState.state, "completed");
    await treeControllerOracle(service);
  } finally {
    controller.close();
    await service.close();
  }
});

/** Real public SDK/native HTTP/WebSocket; fixture omits backend authorization, Pi execution and durability. */
async function treeControllerOracle(service: FixtureService) {
  let saved: TreeRecoveryState[] = [],
    hold:
      | {
          kind: string;
          entered: ReturnType<typeof Promise.withResolvers<void>>;
          release: ReturnType<typeof Promise.withResolvers<void>>;
        }
      | undefined;
  const store: TreeStateStore = {
    read: async () => structuredClone(saved),
    write: async (state) => {
      saved = [structuredClone(state)];
      if (hold && state.pending.some((p) => p.kind === hold!.kind && p.status === "pending")) {
        const gate = hold;
        hold = undefined;
        gate.entered.resolve();
        await gate.release.promise;
      }
    },
  };
  const permissions = [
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
  const first = new Controller(service.client(), { treeState: store });
  first.agentId = "agent_1";
  let current = first;
  const other = service.client().trees.connect({
    agentId: "agent_1",
    roots: [{ rootId: "conv_1" }, { rootId: "conv_B" }],
    actions: permissions,
    onSnapshot: () => {},
    onEvent: () => {},
  });
  try {
    service.treePageSize = 1;
    await first.watchTrees(["conv_1", "conv_B"], permissions);
    await other.ready;
    await first.focusTree("conv_1");
    const launchGate = {
      kind: "launch",
      entered: Promise.withResolvers<void>(),
      release: Promise.withResolvers<void>(),
    };
    hold = launchGate;
    const launch = first.launchTree("captured parent title");
    await launchGate.entered.promise;
    const moving = first.focusTree("conv_B");
    assert.equal(first.tree.focused, "conv_B");
    launchGate.release.resolve();
    const [child] = await Promise.all([launch, moving]);
    assert.equal(
      child.node.parentId,
      "conv_1",
      "A later focus change cannot retarget the captured launch parent",
    );
    assert.equal(
      service.treeCommands.find((c) => c.type === "tree.launch")!.input.path.id,
      "conv_1",
    );
    await first.focusTree(child.node.nodeId);
    const grandchild = await first.launchTree("nested child");
    assert.equal(grandchild.node.parentId, child.node.nodeId);
    assert.equal(first.tree.rows().find((r) => r.node.nodeId === grandchild.node.nodeId)?.depth, 2);
    await first.focusTree("conv_B");
    service.treeEvent("conv_1", "tree.feedback", {
      nodeId: child.node.nodeId,
      parentId: "conv_1",
      sourceSeq: 7,
      content: "live owned child feedback",
    });
    await treeWait(() => first.tree.unread.get(child.node.nodeId) === 1);
    assert.equal(first.tree.unread.get("conv_B") ?? 0, 0);
    await first.focusTree(child.node.nodeId);
    assert.equal(first.tree.unread.get(child.node.nodeId), 0);
    await first.inputTree("queued for child", "queue");
    await first.inputTree("steer captured child", "steer");
    await first.controlTree("interrupt");
    assert.equal(service.treeNodes.get(grandchild.node.nodeId)!.state, "open");
    assert.equal(service.treeNodes.get("conv_B")!.state, "open");
    const request: TreePendingRequest = {
      requestId: "typed_wait_1",
      nodeId: grandchild.node.nodeId,
      activeGeneration: 0,
      objectId: "continuation_task",
      expectedVersion: 1,
      kind: "continuation",
      allowed: ["resume"],
      operationDigest: null,
    };
    service.treePending.set(request.requestId, request);
    service.treeEvent("conv_1", "tree.request", request);
    await treeWait(() => first.tree.pending.has(request.requestId));
    await assert.rejects(first.replyTree(request.requestId, "next-submit"), {
      code: "invalid_request",
    });
    assert.equal(service.treeReplyEffects.length, 0);
    await first.replyTree(request.requestId, "resume");
    assert.deepEqual(service.treeReplyEffects, [request.requestId]);
    const racing = { ...request, requestId: "typed_wait_race" };
    service.treePending.set(racing.requestId, racing);
    service.treeEvent("conv_1", "tree.request", racing);
    await treeWait(() => first.tree.pending.has(racing.requestId));
    const replyGate = {
      kind: "reply",
      entered: Promise.withResolvers<void>(),
      release: Promise.withResolvers<void>(),
    };
    hold = replyGate;
    const lost = first.replyTree(racing.requestId, "resume");
    await replyGate.entered.promise;
    await other.reply(grandchild.node, racing, "resume").send();
    replyGate.release.resolve();
    await assert.rejects(lost, { code: "conflict" });
    assert.equal(service.treeReplyEffects.filter((id) => id === racing.requestId).length, 1);
    assert.equal(first.tree.pending.has(racing.requestId), false);
    assert(
      [...first.treeIntents.values()].some(
        (p) => p.pendingRequestId === racing.requestId && p.status === "stale",
      ),
    );
    service.denyTreeAction = "tree.control";
    await assert.rejects(first.controlTree("interrupt"), { code: "unauthorized" });
    assert(first.notice.includes("unauthorized"));
    service.denyTreeAction = undefined;
    service.dropTreeAckOnce = true;
    const privateText = "private text must stay out of recovery metadata";
    await assert.rejects(first.inputTree(privateText));
    const uncertain = [...first.treeIntents.values()].find(
      (p) => p.kind === "queue" && p.status === "uncertain",
    )!;
    assert(uncertain);
    const effects = service.treeReceipts.size;
    assert(!JSON.stringify(saved).includes(privateText));
    assert(!JSON.stringify(saved).includes("captured parent title"));
    assert(!JSON.stringify(saved).includes("fixture-application"));
    assert(!JSON.stringify(saved).includes("credential_test"));
    const publicIds = [...first.tree.nodes.keys()].sort();
    first.close();
    await first.flushTreeState();
    const restored = new Controller(service.client(), { treeState: store });
    current = restored;
    restored.agentId = "agent_1";
    assert.equal(await restored.restoreTrees(), true);
    assert.deepEqual([...restored.tree.nodes.keys()].sort(), publicIds);
    assert.equal(
      service.treeReceipts.size,
      effects,
      "Restart rediscovers state without replaying a mutation",
    );
    await assert.rejects(restored.retryTree(uncertain.requestId, "wrong text"), {
      code: "tree_intent_text_mismatch",
    });
    const replayed = await restored.retryTree(uncertain.requestId, privateText);
    assert.equal(replayed.requestId, uncertain.requestId);
    assert.equal(
      service.treeReceipts.size,
      effects,
      "Explicit recovery preserves the same server effect identity",
    );
    await restored.focusTree("conv_1");
    const closeCount = () =>
      service.treeCommands.filter(
        (c) => c.type === "tree.control" && c.input.body.action === "close",
      ).length;
    const beforeConfirm = closeCount();
    await assert.rejects(restored.controlTree("close"), {
      code: "tree_close_confirmation_required",
    });
    const oldPreview = restored.previewTreeClose();
    assert(restored.detail.includes("Close subtree conv_1"));
    assert(restored.detail.includes("ALL its descendants"));
    assert.equal(closeCount(), beforeConfirm, "A named preview cannot send a remote effect");
    await assert.rejects(restored.confirmTreeClose("conv_B", oldPreview.requestId), {
      code: "tree_close_confirmation_mismatch",
    });
    const cancelled = restored.previewTreeClose();
    await assert.rejects(restored.confirmTreeClose(oldPreview.nodeId, oldPreview.requestId), {
      code: "tree_close_confirmation_mismatch",
    });
    restored.cancelTreeClose();
    await assert.rejects(restored.confirmTreeClose(cancelled.nodeId, cancelled.requestId), {
      code: "tree_close_confirmation_required",
    });
    const stale = restored.previewTreeClose();
    const changed = service.treeNodes.get("conv_1")!;
    changed.activeGeneration++;
    changed.version++;
    service.treeEvent("conv_1", "tree.node.changed", changed);
    await treeWait(() => restored.tree.nodes.get("conv_1")?.version === changed.version);
    await assert.rejects(restored.confirmTreeClose(stale.nodeId, stale.requestId), {
      code: "tree_close_confirmation_stale",
    });
    const priorAuthority = restored.previewTreeClose();
    service.identity.credential.grantVersion++;
    await restored.watchTrees(["conv_1", "conv_B"], permissions);
    await assert.rejects(
      restored.confirmTreeClose(priorAuthority.nodeId, priorAuthority.requestId),
      { code: "tree_close_confirmation_required" },
    );
    await restored.focusTree("conv_1");
    const detached = restored.previewTreeClose();
    await restored.detachTrees();
    await assert.rejects(restored.confirmTreeClose(detached.nodeId, detached.requestId), {
      code: "tree_close_confirmation_required",
    });
    assert.equal(
      closeCount(),
      beforeConfirm,
      "Wrong target, cancelled, stale, authority-changed and detached previews send no close",
    );
    await restored.watchTrees(["conv_1", "conv_B"], permissions);
    await restored.focusTree("conv_1");
    const persistGate = {
      kind: "close",
      entered: Promise.withResolvers<void>(),
      release: Promise.withResolvers<void>(),
    };
    hold = persistGate;
    const persistedPreview = restored.previewTreeClose();
    const rejectedClose = assert.rejects(
      restored.confirmTreeClose(persistedPreview.nodeId, persistedPreview.requestId),
      { code: "tree_close_confirmation_stale" },
    );
    await persistGate.entered.promise;
    const versionOnly = service.treeNodes.get("conv_1")!,
      lifetime = versionOnly.generation,
      turn = versionOnly.activeGeneration;
    try {
      versionOnly.version++;
      service.treeEvent("conv_1", "tree.node.changed", versionOnly);
      await treeWait(() => restored.tree.nodes.get("conv_1")?.version === versionOnly.version);
    } finally {
      persistGate.release.resolve();
    }
    await rejectedClose;
    assert.equal(versionOnly.generation, lifetime);
    assert.equal(versionOnly.activeGeneration, turn);
    assert.equal(restored.treeIntents.get(persistedPreview.requestId)?.status, "stale");
    assert.equal(
      closeCount(),
      beforeConfirm,
      "A version change after persistence still refuses before the wire",
    );
    await assert.rejects(restored.retryTree(persistedPreview.requestId), {
      code: "tree_close_confirmation_required",
    });
    assert.equal(
      closeCount(),
      beforeConfirm,
      "Generic retry cannot bypass a stale named confirmation with unchanged lifetime/turn fences",
    );
    const confirmed = restored.previewTreeClose();
    await restored.focusTree("conv_B");
    service.dropTreeAckOnce = true;
    await assert.rejects(restored.confirmTreeClose(confirmed.nodeId, confirmed.requestId));
    assert.equal(restored.treeIntents.get(confirmed.requestId)?.status, "uncertain");
    assert.equal(
      service.treeCommands
        .filter((c) => c.type === "tree.control" && c.input.body.action === "close")
        .at(-1)!.input.path.id,
      "conv_1",
      "Confirm uses the preview target even after focus moves to B",
    );
    const confirmedEffects = service.treeReceipts.size;
    await treeWait(() => restored.treeConnection === "online");
    const closeReceipt = await restored.retryTree(confirmed.requestId);
    assert.equal(closeReceipt.requestId, confirmed.requestId);
    assert.deepEqual(
      await restored.retryTree(confirmed.requestId),
      closeReceipt,
      "An accepted close retry retains the same original confirmed receipt",
    );
    assert.equal(
      service.treeReceipts.size,
      confirmedEffects,
      "Lost ACK retry preserves the original confirmed intent and single effect",
    );
    assert.equal(restored.tree.nodes.get("conv_1")!.state, "closing");
    assert.equal(service.treeNodes.get(grandchild.node.nodeId)!.state, "closing");
    assert.equal(service.treeNodes.get("conv_B")!.state, "open");
    service.finishTreeClose("conv_1");
    await treeWait(() => restored.tree.nodes.get("conv_1")?.state === "closed");
    const closes = service.treeCommands.filter(
      (c) => c.type === "tree.control" && c.input.body.action === "close",
    ).length;
    await restored.focusTree("conv_B");
    const exitPreview = restored.previewTreeClose();
    await restored.detachTrees();
    restored.close();
    await assert.rejects(restored.confirmTreeClose(exitPreview.nodeId, exitPreview.requestId), {
      code: "tree_close_confirmation_required",
    });
    assert.equal(
      service.treeCommands.filter(
        (c) => c.type === "tree.control" && c.input.body.action === "close",
      ).length,
      closes,
      "Detach and exit never issue subtree Close",
    );
    assert.equal(service.treeNodes.get("conv_B")!.state, "open");
  } finally {
    hold?.release.resolve();
    current.close();
    first.close();
    other.detach();
    await other.done.catch(() => {});
    await current.flushTreeState();
  }
}
async function treeWait(test: () => boolean): Promise<void> {
  const deadline = Date.now() + 5000;
  while (!test()) {
    if (Date.now() > deadline) throw new Error("tree controller oracle deadline");
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
}
void test("approval displays exact context, re-fetches it before action, and refuses stale or late profile results", async () => {
  const service = new FixtureService();
  await service.start();
  service.approvals.set(approval.approvalId, approval);
  const controller = new Controller(service.client());
  try {
    await controller.approval(approval.approvalId);
    for (const field of [
      "requester_1",
      "touch example",
      "host",
      "exec_1",
      "baseRevision",
      "policyVersion",
      "grantVersion",
      "expiresAt",
    ])
      assert(controller.detail.includes(field));
    service.approvals.set(approval.approvalId, { ...approval, version: 2 });
    await assert.rejects(controller.decide("approve"), { code: "stale_approval_context" });
    assert.equal(service.decisions.length, 0);
    await controller.decide("reject");
    assert.deepEqual(service.decisions[0], {
      requestId: (service.decisions[0] as { requestId: string }).requestId,
      expectedVersion: 2,
      operationDigest: approval.operation.operationDigest,
      decision: "reject",
    });
    service.approvals.set(approval.approvalId, approval);
    service.approvals.set("approval_2", { ...approval, approvalId: "approval_2" });
    await controller.approval(approval.approvalId);
    const get = controller.client.approvals.get;
    const entered = Promise.withResolvers<void>();
    const delayed = Promise.withResolvers<void>();
    let first = true;
    controller.client.approvals.get = async (...args) => {
      const hold = first;
      first = false;
      const value = await get(...args);
      if (hold) {
        entered.resolve();
        await delayed.promise;
      }
      return value;
    };
    const decision = controller.decide("approve");
    await entered.promise;
    await controller.approval("approval_2");
    delayed.resolve();
    await assert.rejects(decision, { code: "stale_approval_context" });
    assert.equal(service.decisions.length, 1);
    assert.equal(controller.selectedApproval?.approvalId, "approval_2");
    let release: () => void = () => {};
    service.delayApproval = new Promise<void>((resolve) => {
      release = resolve;
    });
    const pending = controller.approval(approval.approvalId);
    controller.changeClient(service.client());
    release();
    await pending.catch(() => {});
    assert.equal(controller.selectedApproval, undefined);
    assert.equal(controller.detail, "");
    controller.agentId = "agent_1";
    const waiting: TreePendingRequest = {
      requestId: "tree_approval_wait",
      nodeId: "conv_1",
      activeGeneration: 1,
      objectId: approval.approvalId,
      expectedVersion: 1,
      kind: "approval",
      allowed: ["approve", "reject"],
      operationDigest: approval.operation.operationDigest,
    };
    service.treePending.set(waiting.requestId, waiting);
    await controller.watchTrees(
      ["conv_1"],
      ["events.read", "conversations.read", "trees.read", "trees.reply", "approvals.decide"],
    );
    await assert.rejects(controller.replyTree(waiting.requestId, "approve"), {
      code: "review_tree_approval",
    });
    for (const field of [
      "requester_1",
      "touch example",
      "baseRevision",
      "policyVersion",
      "grantVersion",
      "expiresAt",
    ])
      assert(controller.detail.includes(field));
    service.approvals.set(approval.approvalId, { ...approval, version: 2 });
    await assert.rejects(controller.replyTree(waiting.requestId, "approve"), {
      code: "tree_request_stale",
    });
    assert.equal(service.treeReplyEffects.length, 0);
    const currentWait = { ...waiting, expectedVersion: 2 };
    service.treePending.set(waiting.requestId, currentWait);
    service.treeEvent("conv_1", "tree.request", currentWait);
    await treeWait(() => controller.tree.pending.get(waiting.requestId)?.expectedVersion === 2);
    await controller.treePrompt(waiting.requestId);
    await controller.replyTree(waiting.requestId, "reject");
    assert.deepEqual(service.treeReplyEffects, [waiting.requestId]);
  } finally {
    controller.close();
    await service.close();
  }
});

void test("reconciliation requires current evidence/version and explicit separately authorized new job; never retries uncertain work", async () => {
  const service = new FixtureService();
  await service.start();
  const job = {
    jobId: "job_1",
    agentId: "agent_1",
    conversationId: "conv_1",
    taskId: "task_1",
    operationDigest: "a".repeat(64),
    workspaceId: "ws_1",
    baseRevision: "r_1",
    state: "requires_reconciliation" as const,
    version: 1,
  };
  service.jobs.set(job.jobId, job);
  const controller = new Controller(service.client());
  try {
    await controller.job(job.jobId);
    assert(controller.detail.includes("requires_reconciliation"));
    assert.equal(service.reconciliations.length, 0);
    service.jobs.set(job.jobId, { ...job, version: 2 });
    await assert.rejects(
      controller.reconcile({ kind: "acknowledge-unknown" }, "unverifiable external effects"),
      { code: "stale_job_context" },
    );
    assert.equal(service.reconciliations.length, 0);
    await controller.reconcile({ kind: "acknowledge-unknown" }, "unverifiable external effects");
    assert.equal(service.reconciliations[0]?.expectedVersion, 2);
    assert.deepEqual(service.reconciliations[0]?.action, { kind: "acknowledge-unknown" });
    await controller.reconcile(
      { kind: "new-job", newJobId: "fresh_job", authorizationId: "explicit_authority" },
      "separately authorized retry",
    );
    assert.deepEqual(service.reconciliations[1]?.action, {
      kind: "new-job",
      newJobId: "fresh_job",
      authorizationId: "explicit_authority",
    });
    assert.equal(service.admissions.size, 0);
    service.jobs.set("job_2", { ...job, jobId: "job_2" });
    const get = controller.client.jobs.get;
    const entered = Promise.withResolvers<void>();
    const delayed = Promise.withResolvers<void>();
    let first = true;
    controller.client.jobs.get = async (...args) => {
      const hold = first;
      first = false;
      const value = await get(...args);
      if (hold) {
        entered.resolve();
        await delayed.promise;
      }
      return value;
    };
    const reconcile = controller.reconcile({ kind: "acknowledge-unknown" }, "old context");
    await entered.promise;
    await controller.job("job_2");
    delayed.resolve();
    await assert.rejects(reconcile, { code: "stale_job_context" });
    assert.equal(service.reconciliations.length, 2);
    assert.equal(controller.selectedJob?.jobId, "job_2");
  } finally {
    controller.close();
    await service.close();
  }
});

void test("reopen restores actionable metadata through the snapshot cursor without replaying historical UI events", async () => {
  const service = new FixtureService();
  await service.start();
  const base = {
    protocolVersion: "1.0" as const,
    schemaVersion: "1.0.0" as const,
    deploymentId: "deploy_test",
    conversationId: "conv_1",
    timestamp: 1,
    durability: "durable" as const,
  };
  const job = {
    jobId: "job_1",
    agentId: "agent_1",
    conversationId: "conv_1",
    taskId: "task_1",
    operationDigest: "a".repeat(64),
    workspaceId: "ws_1",
    baseRevision: "r_1",
    state: "requires_reconciliation" as const,
    version: 1,
  };
  const task = {
    taskId: "task_1",
    conversationId: "conv_1",
    version: 1,
    status: {
      state: "waiting" as const,
      reason: "human-approval" as const,
      supportedContinuations: [],
    },
  };
  service.events.push(
    { ...base, eventId: "event_1", eventSeq: 1, type: "approval.requested", payload: approval },
    { ...base, eventId: "event_2", eventSeq: 2, type: "job.state.changed", payload: job },
    { ...base, eventId: "event_3", eventSeq: 3, type: "task.waiting", payload: task },
  );
  service.snapshot.lastEventSeq = 3;
  service.snapshot.conversation.taskState = task.status;
  service.jobs.set(job.jobId, job);
  service.tasks.set(task.taskId, task);
  const controller = new Controller(service.client());
  try {
    await controller.open("conv_1", "agent_1");
    assert.equal(controller.projection.approvals.get("approval_1")?.operation.trust, "host");
    assert.equal(controller.projection.jobs.get("job_1")?.state, "requires_reconciliation");
    assert.equal(controller.projection.tasks.get("task_1")?.status.state, "waiting");
    assert.equal(controller.projection.cursor, 3);
    assert.deepEqual(controller.projection.appliedIds, []);
    assert.deepEqual(controller.projection.snapshot?.messages, []);
    controller.listApprovals();
    assert.equal(controller.choices[0]?.id, "approval_1");
    await controller.job();
    assert.equal(controller.selectedJob?.jobId, "job_1");
  } finally {
    controller.close();
    await service.close();
  }
});

void test("TUI displays authenticated redacted client identity and rejects operator/executor credentials before snapshot access", async () => {
  for (const role of ["client", "admin", "executor"] as const) {
    const service = new FixtureService();
    await service.start();
    service.identity = { ...service.identity, role };
    const controller = new Controller(service.client());
    try {
      await assert.rejects(controller.open("conv_1"), { code: "select_agent" });
      assert.equal(service.requests.length, 0);
      if (role === "client") {
        await controller.open("conv_1", "agent_1");
        assert.equal(controller.ticketIdentity?.principalId, "principal_test");
        assert(controller.ids().includes("principal_test"));
        assert(controller.ticketIdentity && !("ticket" in controller.ticketIdentity));
      } else {
        await assert.rejects(controller.open("conv_1", "agent_1"), {
          code: "application_credential_required",
        });
        assert(!service.requests.includes("GET /v1/conversations/conv_1"));
        assert.equal(controller.ticketIdentity, undefined);
      }
    } finally {
      controller.close();
      await service.close();
    }
  }
});
