import assert from "node:assert/strict";
import test from "node:test";
import {
  agentSessionForwardedHeaders,
  agentSessionStreamHeaders,
} from "../../src/control/stream-boundary.ts";

function request(headers: Record<string, string> = {}): Request {
  return new Request("https://worker.example/v1/stream?ticket=synthetic", {
    headers: {
      Upgrade: "websocket",
      Connection: "Upgrade",
      "Sec-WebSocket-Key": "synthetic-key",
      "Sec-WebSocket-Version": "13",
      Origin: "https://client.example",
      "Sec-WebSocket-Extensions": "permessage-deflate",
      "X-Untrusted": "not-forwarded",
      ...headers,
    },
  });
}

test("Agent Session stream forwarding is an exact closed header allowlist", () => {
  assert.deepEqual(agentSessionForwardedHeaders, [
    "Upgrade",
    "Connection",
    "Sec-WebSocket-Key",
    "Sec-WebSocket-Version",
    "Origin",
  ]);
  const boundary = agentSessionStreamHeaders(request(), "socket-authority", "auth-authority");
  assert.equal(boundary.validUpgrade, true);
  assert.equal(boundary.authorityWithinBound, true);
  assert.deepEqual([...boundary.headers.keys()].sort(), [
    "connection",
    "origin",
    "sec-websocket-key",
    "sec-websocket-version",
    "upgrade",
    "x-fortipi-context",
    "x-fortipi-socket",
  ]);
  assert.equal(boundary.headers.has("Sec-WebSocket-Extensions"), false);
  assert.equal(boundary.headers.has("X-Untrusted"), false);
});

test("Agent Session stream forwarding rejects protocol and authority ambiguity", () => {
  assert.equal(
    agentSessionStreamHeaders(request({ "Sec-WebSocket-Protocol": "foreign" }), "s", "a")
      .validUpgrade,
    false,
  );
  assert.equal(
    agentSessionStreamHeaders(request({ Upgrade: "h2c" }), "s", "a").validUpgrade,
    false,
  );
  assert.equal(
    agentSessionStreamHeaders(request(), "s".repeat(65_536), "a").authorityWithinBound,
    false,
  );
});
