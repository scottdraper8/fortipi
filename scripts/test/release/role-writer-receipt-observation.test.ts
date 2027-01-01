import assert from "node:assert/strict";
import { once } from "node:events";
import { createServer, type ServerResponse } from "node:http";
import { type TestContext, test } from "node:test";
import {
  type CommitReceipt,
  type OperationRequest,
  wireLimits,
} from "../../../packages/fortipi-contract/dist/index.js";
import { RoleContext } from "../../../tests/clients/roles.ts";

const admin = "synthetic_writer_readback_not_a_credential";
const request = {
  operationId: "getCommitReceipt",
  path: { workspaceId: "writer-workspace", commitId: "writer-commit" },
  query: { commitDigest: "b".repeat(64) },
  body: undefined,
} satisfies OperationRequest<"getCommitReceipt">;
const receipt = {
  providerKind: "computer",
  workspaceId: request.path.workspaceId,
  commitId: request.path.commitId,
  commitDigest: request.query.commitDigest,
  operationId: "original-write",
  baseRevision: "previous-revision",
  revision: "writer-revision",
  manifestHash: "c".repeat(64),
  sourceFactId: "owned-publication",
  committedAt: 1000,
  storeRef: { stageId: "writer-stage" },
} satisfies CommitReceipt;
const refused = { message: "Trusted coordinator commit receipt observation refused" };

type Reply = (response: ServerResponse) => void;

function json(value: unknown, status = 200): Reply {
  return (response) =>
    response.writeHead(status, { "Content-Type": "application/json" }).end(JSON.stringify(value));
}

async function loopback(t: TestContext, replies: Reply[]) {
  const observed: {
    method: string | undefined;
    path: string | undefined;
    bodyBytes: number;
    declaredBody: string | undefined;
    authMatches: boolean;
  }[] = [];
  const server = createServer(async (message, response) => {
    const reply = replies[observed.length];
    const fact = {
      method: message.method,
      path: message.url,
      bodyBytes: 0,
      declaredBody: message.headers["content-length"],
      authMatches: message.headers.authorization === `Bearer ${admin}`,
    };
    observed.push(fact);
    try {
      for await (const chunk of message) fact.bodyBytes += (chunk as Buffer).byteLength;
      if (!fact.authMatches || !reply) response.writeHead(401).end();
      else reply(response);
    } catch {
      response.destroy();
    }
  });
  server.listen(0, "127.0.0.1");
  t.after(async () => {
    const closed = once(server, "close");
    server.close();
    server.closeAllConnections();
    await closed;
  });
  await once(server, "listening");
  const address = server.address();
  assert.ok(address && typeof address === "object");
  const endpoint = `http://127.0.0.1:${address.port}`;
  return { observed, endpoint, roles: new RoleContext(endpoint, admin) };
}

test("the fixed writer receipt GET captures once and only its owning context can read it", async (t) => {
  const { observed, endpoint, roles } = await loopback(t, [json(receipt)]);
  const input = structuredClone(request);
  const pending = roles.callObservedCommitReceipt(input);
  input.path.commitId = "replacement";
  const handle = await pending;
  assert.deepEqual(observed, [
    {
      method: "GET",
      path: `/v1/workspaces/writer-workspace/commits/writer-commit?commitDigest=${receipt.commitDigest}`,
      bodyBytes: 0,
      declaredBody: undefined,
      authMatches: true,
    },
  ]);
  const trusted = roles.readCommitReceiptObservation(handle);
  assert.deepEqual(trusted.request, request);
  assert.deepEqual(trusted.response, receipt);
  assert.ok(
    Number.isFinite(Date.parse(trusted.startedAt)) &&
      trusted.startedAt <= trusted.checkedAt &&
      trusted.startedTick < trusted.checkedTick,
  );
  assert.throws(
    () => new RoleContext(endpoint, admin).readCommitReceiptObservation(handle),
    refused,
  );
  assert.throws(() => roles.readCommitReceiptObservation(Object.create(null)), refused);
  trusted.response.sourceFactId = "replacement-fact";
  trusted.request.path.workspaceId = "replacement-workspace";
  const detached = roles.readCommitReceiptObservation(handle);
  assert.deepEqual(detached.request, request);
  assert.deepEqual(detached.response, receipt);
  assert.equal(observed.length, 1);
});

test("invalid or expired writer receipt requests fail before transport", async (t) => {
  const { observed, roles } = await loopback(t, []);
  const accessor = structuredClone(request);
  let evaluated = false;
  Object.defineProperty(accessor.query, "commitDigest", {
    enumerable: true,
    get() {
      evaluated = true;
      return receipt.commitDigest;
    },
  });
  for (const input of [
    accessor,
    { ...request, query: { ...request.query, unrelated: true } },
    { ...request, path: { ...request.path, commitId: "../other" } },
    { ...request, query: { commitDigest: "not-a-digest" } },
  ]) {
    await assert.rejects(roles.callObservedCommitReceipt(input), refused);
  }
  await assert.rejects(roles.callObservedCommitReceipt(request, Date.now() - 1), refused);
  assert.equal(evaluated, false);
  assert.deepEqual(observed, []);
});

test("writer receipt observation rejects crossed coordinates, oversized frames and retries no refusal", async (t) => {
  const replies = [
    json({ ...receipt, workspaceId: "unrelated-workspace" }),
    json({ ...receipt, commitId: "unrelated-commit" }),
    json({ ...receipt, commitDigest: "d".repeat(64) }),
    json({ ...receipt, sourceFactId: admin }),
    json({ ...receipt, extra: true }),
    json(receipt, 421),
    (response: ServerResponse) => response.writeHead(302, { Location: "/never-follow" }).end(),
    (response: ServerResponse) =>
      response.writeHead(200, { "Content-Type": "text/plain" }).end(JSON.stringify(receipt)),
    (response: ServerResponse) =>
      response
        .writeHead(200, {
          "Content-Type": "application/json",
          "Content-Length": wireLimits.jsonBytes + 1,
        })
        .end(),
    (response: ServerResponse) =>
      response
        .writeHead(200, { "Content-Type": "application/json" })
        .end(Buffer.from([0xc0, 0xaf])),
  ];
  const { observed, roles } = await loopback(t, replies);
  for (const index of replies.keys()) {
    await assert.rejects(roles.callObservedCommitReceipt(request), refused);
    assert.equal(observed.length, index + 1);
  }
});

test("writer receipt observation keeps the deadline through the response body", async (t) => {
  const { observed, roles } = await loopback(t, [
    (response) => response.writeHead(200, { "Content-Type": "application/json" }).write("{"),
  ]);
  await assert.rejects(roles.callObservedCommitReceipt(request, Date.now() + 1000), refused);
  assert.equal(observed.length, 1);
});
