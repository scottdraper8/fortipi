import type { FortiPiClient as BrowserClient } from "fortipi-client/browser";
import type { FortiPiClient as NodeClient } from "fortipi-client/node";
import type { OperationRequest } from "fortipi-contract/client";
export function consumers(browser: BrowserClient, native: NodeClient) {
  const send: OperationRequest<"submitMessage"> = {
    operationId: "submitMessage",
    path: { id: "conv" },
    query: {},
    body: { clientRequestId: "intent", content: "hello", busyBehavior: "reject" },
  };
  void browser.request(send);
  void native.operations.submitMessage({ path: { id: "conv" }, query: {}, body: send.body });
  void browser.conversations.subscribe("conv", {
    agentId: "agent",
    onSnapshot: () => {},
    onEvent: () => {},
  });
  void native.tickets.mint("agent", "conv");
  // @ts-expect-error subscriptions require the known concrete agent
  void native.conversations.subscribe("conv", { onSnapshot: () => {}, onEvent: () => {} });
  void browser.operations.submitMessage({
    path: { id: "conv" },
    query: {},
    // @ts-expect-error operation body must retain canonical busy behavior
    body: { content: "hello" },
  });
  // @ts-expect-error public commit has opaque stage, never a private allocation
  void native.uploads.commit("ws", "up", { childId: "private" });
  const tree = browser.trees.connect({
    agentId: "agent",
    roots: [{ rootId: "root" }],
    actions: ["events.read", "trees.read", "conversations.read", "trees.input", "messages.submit"],
    onSnapshot: (_rootId, snapshot) => {
      void snapshot.lastEventSeq;
    },
    onEvent: () => {},
    onRequest: (_rootId, request) => {
      void request.allowed;
    },
  });
  void tree.snapshot("root");
  tree.detach();
  void native.trees.control("root", {
    requestId: "close",
    expectedGeneration: 1,
    expectedActiveGeneration: 2,
    action: "close",
  });
  // @ts-expect-error the duplex ticket ceiling requires explicit actions
  void native.trees.connect({
    agentId: "agent",
    roots: [{ rootId: "root" }],
    onSnapshot: () => {},
    onEvent: () => {},
  });
  // @ts-expect-error tree input retains both lifetime and active generation fences
  void native.trees.input("root", { requestId: "input", mode: "steer", content: "hello" });
}
