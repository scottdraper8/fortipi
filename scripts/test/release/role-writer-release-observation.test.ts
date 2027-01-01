import assert from "node:assert/strict";
import { once } from "node:events";
import { createServer } from "node:http";
import { type TestContext, test } from "node:test";
import { FortiPiClient } from "../../../packages/fortipi-client/dist/node.js";
import { protocol } from "../../../packages/fortipi-client/test/fixtures/wire.ts";
import type { OperationRequest } from "../../../packages/fortipi-contract/dist/index.js";
import { observeOriginalWriterLeaseRelease } from "../../../tests/clients/live-device.ts";

const bearer = "synthetic_workspace_writer_not_a_credential";
const coordinate = {
  operationId: "releaseWorkspaceLease",
  path: { workspaceId: "original-workspace", leaseId: "original-lease" },
  query: {},
  body: {
    reason: "completed",
    requestId: "original-release",
    lease: {
      ownerKind: "workspace-operation",
      leaseId: "original-lease",
      registrationId: "workspace-registration",
      operationId: "original-operation",
      workspaceId: "original-workspace",
      executorId: "original-workspace",
      executorGeneration: 1,
      leaseVersion: 1,
      fence: "2",
      baseRevision: "previous-revision",
      expiresAt: 1000,
      credential: { credentialId: "original-writer", generation: 1, grantVersion: 1 },
    },
  },
} satisfies OperationRequest<"releaseWorkspaceLease">;
const receipt = { leaseId: coordinate.path.leaseId, released: true };

async function loopback(t: TestContext, mode: "complete" | "refusal" | "lost-response") {
  const seen: {
    path: string | undefined;
    method: string | undefined;
    authMatches: boolean;
    body: unknown;
  }[] = [];
  const server = createServer(async (request, response) => {
    if (request.url === "/v1/protocol") {
      response.writeHead(200, { "Content-Type": "application/json" }).end(JSON.stringify(protocol));
      return;
    }
    try {
      const chunks: Buffer[] = [];
      for await (const chunk of request) chunks.push(chunk as Buffer);
      const body: unknown = JSON.parse(Buffer.concat(chunks).toString("utf8"));
      seen.push({
        body,
        path: request.url,
        method: request.method,
        authMatches: request.headers.authorization === `Bearer ${bearer}`,
      });
      if (mode === "lost-response") {
        response.destroy();
      } else if (mode === "refusal" && seen.length === 1) {
        response.writeHead(429, { "Content-Type": "application/json" }).end(
          JSON.stringify({
            error: {
              code: "rate_limited",
              requestId: "known-http-refusal",
              retryable: true,
              message: "Rate limit",
              details: { retryAfterMs: 1 },
            },
          }),
        );
      } else {
        response
          .writeHead(200, { "Content-Type": "application/json" })
          .end(JSON.stringify(receipt));
      }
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
  return {
    seen,
    client: new FortiPiClient({
      endpoint: `http://127.0.0.1:${address.port}`,
      allowLoopbackHttp: true,
      credentials: async () => bearer,
    }),
  };
}

const expected = {
  body: coordinate.body,
  path: "/v1/workspaces/original-workspace/leases/original-lease/release",
  method: "POST",
  authMatches: true,
};

test("the original writer reply is retained without an extra release request", async (t) => {
  const { client, seen } = await loopback(t, "complete");
  const input = structuredClone(coordinate);
  const pending = observeOriginalWriterLeaseRelease(client, input);
  input.body.requestId = "replacement-release";
  const result = await pending;
  assert.deepEqual(seen, [expected]);
  assert.deepEqual(result.request, coordinate);
  assert.deepEqual(result.response, receipt);
  assert.ok(Number.isFinite(Date.parse(result.checkedAt)) && Number.isFinite(result.checkedTick));
  assert.ok(!JSON.stringify(result).includes(bearer));
});

test("an explicit rate-limit refusal repeats only the original release tuple", async (t) => {
  const { client, seen } = await loopback(t, "refusal");
  const result = await observeOriginalWriterLeaseRelease(client, coordinate);
  assert.deepEqual(seen, [expected, expected]);
  assert.deepEqual(result.response, receipt);
});

test("an ambiguous release reply is not resent or turned into evidence", async (t) => {
  const { client, seen } = await loopback(t, "lost-response");
  await assert.rejects(observeOriginalWriterLeaseRelease(client, coordinate));
  assert.deepEqual(seen, [expected]);
});
