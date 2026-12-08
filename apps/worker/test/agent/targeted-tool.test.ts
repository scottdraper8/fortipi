import assert from "node:assert/strict";
import test from "node:test";
import type * as D from "../../src/boundary/dto.js";
import { eventually, pause } from "./harness.ts";
import { processHarness } from "./process-harness.ts";

interface ConversationView {
  modelCalls: number;
  entries: { kind: string; text: string; toolArgumentBytes: number }[];
}
interface TargetedState {
  calls: number;
  invoked: boolean;
  matched: boolean;
  lastUserContains: boolean;
  contextContains: boolean;
}

async function eventuallyModelled(read: () => Promise<ConversationView>) {
  for (let attempt = 0; attempt < 1500; attempt++) {
    const value = await read();
    if (
      value.entries.some((entry) => entry.toolArgumentBytes > 0 || entry.text.startsWith("answer:"))
    )
      return value;
    await pause(20);
  }
  assert.fail("Targeted model turn did not settle");
}

test("targeted faux dispatch survives an unrelated model turn", { timeout: 60000 }, async () => {
  const harness = await processHarness(undefined, { lifecycleAdmissions: 8 });
  try {
    const agent = await harness.api<D.Agent>("/v1/agents", {
      requestId: crypto.randomUUID(),
      name: "targeted-tool",
      model: { providerId: "cloudflare", modelId: "@cf/zai-org/glm-5.3-flash" },
    });
    assert.equal(agent.status, 201);
    const createConversation = () =>
      harness.api<D.Conversation>(`/v1/agents/${agent.body.agentId}/conversations`, {
        requestId: crypto.randomUUID(),
      });
    const noise = await createConversation();
    const target = await createConversation();
    assert.equal(noise.status, 201);
    assert.equal(target.status, 201);
    const workspace = await harness.api<D.WorkspaceBinding>("/v1/workspaces", {
      requestId: crypto.randomUUID(),
      config: { kind: "computer" },
    });
    assert.equal(workspace.status, 201);
    const dispatch = {
      tool: "javascript",
      arguments: { code: "return 42" },
      workspaceId: workspace.body.workspaceId,
      baseRevision: workspace.body.revision,
      target: { kind: "backend" as const, backendId: "cloud", generation: 1 },
      capabilities: ["javascript"],
    };
    const content = "targeted-dispatch";
    const wrappedContent = `Current public input:\n${content}\nProcess it exactly once.`;
    const probe = `/__test/agents/${agent.body.agentId}`;
    assert.equal((await harness.api(`${probe}/targeted-tool`, { dispatch, content })).status, 200);
    const send = (conversationId: string, message: string, clientRequestId: string) =>
      harness.api<D.AdmissionReceipt>(`/v1/conversations/${conversationId}/messages`, {
        clientRequestId,
        content: message,
        busyBehavior: "followUp",
      });
    assert.equal(
      (await send(noise.body.conversationId, "noise-before-target", crypto.randomUUID())).status,
      202,
    );
    const noiseInspection = await eventually(
      async () =>
        (await harness.api<ConversationView>(`${probe}/inspect?cid=${noise.body.conversationId}`))
          .body,
      (conversation) => conversation.modelCalls >= 1,
    );
    assert.ok(noiseInspection.modelCalls < 100, JSON.stringify(noiseInspection));
    await harness.crash();
    await harness.start();
    const admission = await send(target.body.conversationId, wrappedContent, crypto.randomUUID());
    assert.equal(admission.status, 202, JSON.stringify(admission.body));
    const inspection = await eventuallyModelled(
      async () =>
        (await harness.api<ConversationView>(`${probe}/inspect?cid=${target.body.conversationId}`))
          .body,
    );
    const tool = inspection.entries.find((entry) => entry.toolArgumentBytes > 0);
    assert.equal(
      tool?.toolArgumentBytes,
      new TextEncoder().encode(JSON.stringify(dispatch)).byteLength,
      JSON.stringify({ noiseInspection, inspection }),
    );
    assert.ok(
      inspection.entries.some(
        (entry) =>
          entry.kind === "pi.tool-result" &&
          entry.text.includes("No currently eligible configured target"),
      ),
      JSON.stringify(inspection.entries),
    );
    const targeted = (await harness.api<TargetedState>(`${probe}/targeted-state`)).body;
    assert.deepEqual(targeted, {
      calls: 3,
      invoked: true,
      matched: true,
      lastUserContains: true,
      contextContains: true,
    });
  } finally {
    await harness.close();
  }
});
