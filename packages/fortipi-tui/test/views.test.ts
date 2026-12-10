import assert from "node:assert/strict";
import { test } from "node:test";
import { Controller, runTerminal } from "fortipi-tui";
import { content, header, sanitize } from "../dist/views.js";
import { FixtureService } from "./fixtures/service.ts";
import { FixtureTerminal } from "./fixtures/terminal.ts";

void test("remote terminal controls and links are stripped; offline state remains distinct from task wait", async () => {
  assert.equal(
    sanitize(
      "safe\u001b]52;c;evil\u0007\u001b[2J\u001b]8;;https://evil\u001b\\link\u001b]8;;\u001b\\\u202e text",
    ),
    "safelink text",
  );
  const service = new FixtureService();
  await service.start();
  const controller = new Controller(service.client());
  try {
    await controller.open("conv_1", "agent_1");
    const snapshot = controller.projection.snapshot;
    assert(snapshot);
    snapshot.conversation.taskState = {
      state: "waiting",
      reason: "reconciliation",
      supportedContinuations: [],
    };
    controller.connection = "offline";
    const value = header(controller, "local", "composer");
    assert(value.includes("offline"));
    assert(value.includes("waiting: reconciliation"));
    controller.detail = "evil\u001b[31m detail";
    controller.view = "workspace";
    assert.equal(content(controller), "evil detail");
  } finally {
    controller.close();
    await service.close();
  }
});
void test("actual Pi renderer handles keyboard navigation, composer send, focus, disconnect and cleanup through shared controller", async (t) => {
  const service = new FixtureService();
  await service.start();
  const controller = new Controller(service.client());
  const terminal = new FixtureTerminal();
  try {
    const running = runTerminal(controller, {
      terminal,
      profileName: "fixture",
      noAnimation: true,
    });
    terminal.key("/agents\r");
    await wait("agents-list", () => controller.choices.length === 1);
    terminal.key("\u001b[Z");
    terminal.key("\t");
    terminal.key("\r");
    await wait(
      "conversations-list",
      () => controller.view === "conversations" && controller.choices[0]?.id === "conv_1",
    );
    terminal.key("\r");
    await wait("conversation-online", () => controller.connection === "online");
    terminal.key("\u001b");
    terminal.key("typed from keyboard\r");
    await wait(
      "task-completed",
      () =>
        service.admissions.size === 1 &&
        controller.projection.tasks.get("task_1")?.status.state === "completed",
    );
    terminal.key("/disconnect\r");
    await wait("disconnected", () => controller.connection === "offline");
    terminal.key("/reconnect\r");
    await wait("reconnected", () => controller.connection === "online");
    terminal.key("/tree conv_1 conv_B\r");
    await wait(
      "tree-online",
      () => controller.treeConnection === "online" && controller.tree.nodes.size === 2,
    );
    terminal.key("\u001b[Z");
    terminal.key(
      "/tree-actions events.read,conversations.read,trees.read,trees.launch,conversations.create,trees.input,messages.submit,conversations.steer,trees.control,tasks.cancel,trees.reply,tasks.resume,approvals.decide\r",
    );
    await wait(
      "tree-actions",
      () =>
        controller.treeConnection === "online" &&
        controller.treeActions.includes("trees.launch") &&
        controller.tree.nodes.has("conv_B"),
    );
    terminal.key("/focus conv_B\r");
    await wait(
      "focus-parent",
      () => controller.tree.focused === "conv_B" && controller.view === "tree",
    );
    terminal.key("/launch keyboard child\r");
    await wait("launch-command", () => service.treeCommands.some((c) => c.type === "tree.launch"));
    const child = [...service.treeNodes.values()].find((n) => n.parentId === "conv_B")!;
    try {
      await wait("launched-child-projection", () => controller.tree.nodes.has(child.nodeId));
    } catch (error) {
      t.diagnostic(
        JSON.stringify({
          stage: "launched-child-projection",
          serverHasChild: service.treeNodes.has(child.nodeId),
          projectedHasChild: controller.tree.nodes.has(child.nodeId),
          treeConnection: controller.treeConnection,
          projectedNodes: controller.tree.nodes.size,
          intents: [...controller.treeIntents.values()].slice(-8).map((intent) => ({
            kind: intent.kind,
            status: intent.status,
            hasReceipt: !!intent.receipt,
          })),
        }),
      );
      throw error;
    }
    service.treeEvent("conv_B", "tree.feedback", {
      nodeId: child.nodeId,
      parentId: "conv_B",
      sourceSeq: 1,
      content: "safe\u001b]52;c;hidden\u0007 feedback",
    });
    await wait("child-unread", () => controller.tree.unread.get(child.nodeId) === 1);
    terminal.key(`/focus ${child.nodeId}\r`);
    await wait(
      "focus-child",
      () => controller.tree.focused === child.nodeId && controller.view === "tree",
    );
    assert(content(controller).includes("safe feedback"));
    assert(!content(controller).includes("hidden"));
    const beforeClose = service.treeCommands.filter(
      (c) => c.type === "tree.control" && c.input.body.action === "close",
    ).length;
    terminal.key("/close-tree\r");
    await wait("close-preview", () => controller.detail.includes(`Close subtree ${child.nodeId}`));
    assert(content(controller).includes(`Close subtree ${child.nodeId}`));
    assert.equal(
      service.treeCommands.filter(
        (c) => c.type === "tree.control" && c.input.body.action === "close",
      ).length,
      beforeClose,
    );
    terminal.key("/close-tree cancel\r");
    await wait("close-cancelled", () => controller.notice.includes("preview cancelled"));
    terminal.key("/close-tree\r");
    await wait("close-confirmation-required", () =>
      controller.notice.includes("explicit named confirmation required"),
    );
    const confirm = controller.detail
      .split("\n")
      .find((line) => line.startsWith("/close-tree confirm "))!;
    assert(confirm.includes(child.nodeId));
    terminal.key("/focus conv_1\r");
    await wait(
      "focus-root",
      () => controller.tree.focused === "conv_1" && controller.view === "tree",
    );
    terminal.key(`${confirm}\r`);
    await wait("child-closing", () => controller.tree.nodes.get(child.nodeId)?.state === "closing");
    assert(content(controller).includes("closing"));
    assert.equal(service.treeNodes.get("conv_1")!.state, "open");
    const closeCount = service.treeCommands.filter(
      (c) => c.type === "tree.control" && c.input.body.action === "close",
    ).length;
    terminal.key("/detach\r");
    await wait("tree-detached", () => controller.treeConnection === "offline");
    assert.equal(
      service.treeCommands.filter(
        (c) => c.type === "tree.control" && c.input.body.action === "close",
      ).length,
      closeCount,
    );
    const entered = Promise.withResolvers<void>();
    const artifact = Promise.withResolvers<Uint8Array>();
    let artifactSignal: AbortSignal | undefined;
    controller.projection.artifacts.set("artifact_1", {
      workspaceId: "ws_1",
      revision: "r_1",
      sha256: "a".repeat(64),
      size: 18,
      endpoint: `/v1/workspaces/ws_1/blobs/${"a".repeat(64)}?revision=r_1`,
      owner: { kind: "cloud" },
    });
    controller.client.artifacts.read = async (_reference, options) => {
      artifactSignal = options?.signal;
      entered.resolve();
      return artifact.promise;
    };
    terminal.key("/artifact artifact_1\r");
    await entered.promise;
    controller.changeClient(service.client());
    artifact.resolve(new TextEncoder().encode("stale origin content"));
    await new Promise<void>((resolve) => setImmediate(resolve));
    assert.equal(controller.detail, "");
    assert.equal(artifactSignal?.aborted, true);
    terminal.key("/ids\r");
    await wait("ids-view", () => controller.view === "ids");
    assert(terminal.output.includes("FortiPi"));
    assert(terminal.output.includes("fixture"));
    terminal.key("\u0003");
    await running;
    assert(terminal.stopped);
  } finally {
    terminal.key("\u0003");
    controller.close();
    await service.close();
  }
});
async function wait(stage: string, predicate: () => boolean): Promise<void> {
  const end = Date.now() + 5000;
  while (!predicate()) {
    if (Date.now() > end) {
      process.stderr.write(`${JSON.stringify({ diagnostic: "renderer-state-deadline", stage })}\n`);
      throw new Error("component state deadline");
    }
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
}
