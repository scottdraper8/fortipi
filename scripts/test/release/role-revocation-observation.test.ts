import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { once } from "node:events";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { createServer, type ServerResponse } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { type TestContext, test } from "node:test";
import { setImmediate as nextTurn } from "node:timers/promises";
import { promisify } from "node:util";
import {
  CleanupFailure,
  CoordinatorHttpFailure,
  cleanupRetryDirective,
  RoleContext,
  type RoleRevocationObservation,
} from "../../../tests/clients/roles.ts";

const admin = "synthetic_loopback_admin_not_a_credential";
const issuedToken = "synthetic_loopback_role_not_a_credential";
const operations = ["revokeCredential", "revokeExecutor"] as const;
const complete = {
  operationId: "server-operation",
  revocationId: "server-revocation",
  state: "complete",
  pendingRecipients: [],
};
const pending = {
  ...complete,
  state: "pending",
  pendingRecipients: [{ kind: "agent", id: "synthetic-agent" }],
};

function revocationRequest(operationId: (typeof operations)[number]) {
  return {
    operationId,
    path: { id: "synthetic-subject" },
    query: {},
    body: { requestId: "original-request", expectedGeneration: 7 },
  };
}

type Reply = (response: ServerResponse) => void;
function json(status: number, value: unknown, headers: Record<string, string> = {}): Reply {
  return (response) => {
    response.writeHead(status, { "Content-Type": "application/json", ...headers });
    response.end(JSON.stringify(value));
  };
}

async function loopback(t: TestContext, replies: Reply[]) {
  const requests: { method: string | undefined; url: string | undefined; body: unknown }[] = [];
  const server = createServer(async (request, response) => {
    const reply = replies[requests.length];
    const observed = { method: request.method, url: request.url, body: undefined as unknown };
    requests.push(observed);
    if (request.headers.authorization !== `Bearer ${admin}`) {
      response.writeHead(401).end();
      return;
    }
    try {
      const chunks: Buffer[] = [];
      for await (const chunk of request) chunks.push(chunk);
      observed.body = JSON.parse(Buffer.concat(chunks).toString());
      if (reply) reply(response);
      else response.writeHead(500).end();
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
  return { requests, endpoint, roles: new RoleContext(endpoint, admin) };
}

const notOwned = { message: "Revocation observation is not owned by this context" };
const invalidRequest = { message: "Invalid observed revocation request" };

function cleanupFailure(category: CleanupFailure["category"], status: number) {
  return (error: unknown) =>
    error instanceof CleanupFailure && error.category === category && error.status === status;
}

test("observed revocations bind each permitted HTTP status to the authenticated request", async (t) => {
  const success = [
    [200, complete],
    [202, pending],
  ] as const;
  const { roles, requests } = await loopback(t, [
    ...success.map(([status, body]) => json(status, body)),
    ...success.map(([status, body]) => json(status, body)),
  ]);
  roles.call = async () => {
    throw new Error("Public call replacement must not supply an observation");
  };
  for (const [operation, collection] of [
    ["revokeCredential", "credentials"],
    ["revokeExecutor", "executors"],
  ] as const) {
    for (const [status, body] of success) {
      const request = revocationRequest(operation);
      const previous = requests.length;
      const token = await roles.callObservedRevocation(request);
      assert.deepEqual(roles.readRevocationObservation(token), {
        request,
        response: { status, body },
      });
      assert.equal(requests.length, previous + 1);
      assert.deepEqual(requests.at(-1), {
        method: "POST",
        url: `/v1/admin/${collection}/synthetic-subject/revoke`,
        body: request.body,
      });
    }
  }
});

test("only the owning instance can read a token; the request and each readout are isolated", async (t) => {
  const input = revocationRequest("revokeExecutor");
  const original = structuredClone(input);
  const { roles, endpoint, requests } = await loopback(t, [
    (response) => {
      input.operationId = "revokeCredential";
      input.path.id = "changed-subject";
      input.body.requestId = "changed-request";
      input.body.expectedGeneration = 99;
      Object.assign(input.query, { extra: true });
      json(202, pending)(response);
    },
  ]);
  const token = await roles.callObservedRevocation(input);
  assert.equal(requests.length, 1);
  assert.deepEqual(requests[0]?.body, original.body);
  const readout = roles.readRevocationObservation(token);
  assert.deepEqual(readout, { request: original, response: { status: 202, body: pending } });
  readout.request.path.id = "altered-readout";
  assert.equal(readout.response.status, 202);
  const recipient = readout.response.body.pendingRecipients[0];
  assert.ok(recipient);
  recipient.id = "altered-recipient";
  assert.deepEqual(roles.readRevocationObservation(token), {
    request: original,
    response: { status: 202, body: pending },
  });
  const peer = new RoleContext(endpoint, admin);
  const otherPrincipal = new RoleContext(endpoint, "synthetic_loopback_distinct_admin_only");
  for (const context of [peer, otherPrincipal])
    assert.throws(() => context.readRevocationObservation(token), notOwned);
  assert.deepEqual(Reflect.ownKeys(token), []);
  for (const substitute of [
    {},
    { ...token },
    structuredClone(token),
    JSON.parse(JSON.stringify(token)),
    readout,
    undefined,
  ])
    assert.throws(() => roles.readRevocationObservation(substitute), notOwned);
  assert.throws(
    () => Reflect.apply(roles.readRevocationObservation, roles, [token, readout]),
    notOwned,
  );
});

const invalidSequence = { message: "Invalid observed revocation sequence" };

test("completed readout clones the original for both revocation routes without sending", async (t) => {
  for (const operation of operations) {
    const nextPending = { ...pending, pendingRecipients: [{ kind: "agent", id: "next-peer" }] };
    const { roles, requests } = await loopback(t, [
      json(202, pending),
      json(202, nextPending),
      json(200, complete),
    ]);
    const request = revocationRequest(operation);
    const observations = [];
    for (let index = 0; index < 3; index++)
      observations.push(await roles.callObservedRevocation(structuredClone(request)));
    const last = observations.at(-1);
    assert.ok(last);
    const original = roles.readRevocationObservation(last);
    assert.deepEqual(original, { request, response: { status: 200, body: complete } });
    const unexpected = () => assert.fail("Readout must not call a public seam");
    roles.readRevocationObservation = unexpected;
    roles.callObservedRevocation = unexpected;
    roles.call = unexpected;
    roles.revoke = unexpected;

    const readout = roles.readCompletedRevocation(request, Object.freeze(observations));
    assert.deepEqual(readout, original);
    readout.request.path.id = "changed-subject";
    readout.request.body.expectedGeneration++;
    readout.response.body.operationId = "changed-operation";
    const fresh = roles.readCompletedRevocation(request, observations);
    assert.deepEqual(fresh, original);
    assert.notStrictEqual(
      fresh.response.body.pendingRecipients,
      readout.response.body.pendingRecipients,
    );
    assert.deepEqual(roles.readCompletedRevocation(request, [last]), original);
    await nextTurn();
    assert.deepEqual(
      requests,
      Array.from({ length: 3 }, () => ({
        method: "POST",
        url: `/v1/admin/${operation === "revokeExecutor" ? "executors" : "credentials"}/synthetic-subject/revoke`,
        body: request.body,
      })),
    );
  }
});

test("completed readout refuses a different operation, subject, request ID, generation or query", async (t) => {
  const request = revocationRequest("revokeCredential");
  const differences = [
    ["operation", revocationRequest("revokeExecutor")],
    ["subject", { ...request, path: { id: "other-subject" } }],
    ["request ID", { ...request, body: { ...request.body, requestId: "other-request" } }],
    ["generation", { ...request, body: { ...request.body, expectedGeneration: 8 } }],
  ] as const;
  const { roles, requests } = await loopback(t, [
    json(202, pending),
    ...differences.map(() => json(200, complete)),
  ]);
  const first = await roles.callObservedRevocation(request);
  for (const [field, other] of differences) {
    const last = await roles.callObservedRevocation(other);
    assert.throws(() => roles.readCompletedRevocation(request, [last]), invalidSequence, field);
    for (const original of [request, other])
      assert.throws(
        () => roles.readCompletedRevocation(original, [first, last]),
        invalidSequence,
        field,
      );
    assert.deepEqual(roles.readCompletedRevocation(other, [last]), {
      request: other,
      response: { status: 200, body: complete },
    });
  }
  assert.throws(
    () =>
      Reflect.apply(roles.readCompletedRevocation, roles, [
        { ...request, query: { extra: true } },
        [first],
      ]),
    invalidRequest,
  );
  assert.equal(requests.length, 1 + differences.length);
});

test("completed readout requires both opaque receipt IDs on every pending and complete reply", async (t) => {
  const ids = ["operationId", "revocationId"] as const;
  const { roles, requests } = await loopback(t, [
    json(202, pending),
    ...ids.map((key) => json(202, { ...pending, [key]: "other-opaque-id" })),
    json(200, complete),
    ...ids.map((key) => json(200, { ...complete, [key]: "other-opaque-id" })),
  ]);
  const request = revocationRequest("revokeExecutor");
  const capture = () => roles.callObservedRevocation(request);
  const first = await capture();
  const changedPending = [await capture(), await capture()];
  const last = await capture();
  for (const id of changedPending)
    assert.throws(() => roles.readCompletedRevocation(request, [first, id, last]), invalidSequence);
  for (const key of ids) {
    const changed = await capture();
    assert.throws(
      () => roles.readCompletedRevocation(request, [first, changed]),
      invalidSequence,
      key,
    );
  }
  assert.deepEqual(roles.readCompletedRevocation(request, [first, last]).response.body, complete);
  assert.equal(requests.length, 6);
});

test("completed readout refuses duplicates, reversed pending replies, and missing or extra completion", async (t) => {
  const { roles, requests } = await loopback(t, [
    json(202, pending),
    json(202, pending),
    json(200, complete),
    json(200, complete),
  ]);
  const request = revocationRequest("revokeCredential");
  const capture = () => roles.callObservedRevocation(request);
  const first = await capture();
  const next = await capture();
  const last = await capture();
  const extra = await capture();
  for (const [name, sequence] of [
    ["empty", []],
    ["duplicate observation", [first, first, last]],
    ["reversed pending captures", [next, first, last]],
    ["pending only", [first, next]],
    ["complete followed by pending", [last, next]],
    ["distinct extra completion", [first, last, extra]],
  ] as const)
    assert.throws(() => roles.readCompletedRevocation(request, sequence), invalidSequence, name);
  assert.equal(requests.length, 4);
});

test("completed readout requires real same-context tokens and does not evaluate caller accessors", async (t) => {
  const { roles, endpoint, requests } = await loopback(t, [
    json(202, pending),
    json(200, complete),
    json(200, complete),
  ]);
  const request = revocationRequest("revokeExecutor");
  const peer = new RoleContext(endpoint, admin);
  const first = await roles.callObservedRevocation(request);
  const other = await peer.callObservedRevocation(request);
  const last = await roles.callObservedRevocation(request);
  const original = roles.readRevocationObservation(last);
  let evaluated = 0;
  const unexpected = () => {
    evaluated++;
    return last;
  };
  const accessor = Object.defineProperty([first, last], "1", { get: unexpected });
  const inherited = [first];
  inherited.length = 2;
  Object.setPrototypeOf(inherited, { 1: last });
  const proxy = Proxy.revocable([first, last], {});
  proxy.revoke();
  roles.readRevocationObservation = () => {
    evaluated++;
    return original;
  };
  for (const sequence of [
    [first, other],
    [first, {}],
    [first, structuredClone(last)],
    [first, original],
    [first, new Proxy(last, {})],
    accessor,
    inherited,
    new Proxy([first, last], { get: unexpected }),
    proxy.proxy,
    { 0: last, length: 1 },
    null,
  ])
    assert.throws(
      () => Reflect.apply(roles.readCompletedRevocation, roles, [request, sequence]),
      invalidSequence,
    );
  assert.throws(
    () => Reflect.apply(roles.readCompletedRevocation, roles, [request, [last], unexpected]),
    invalidSequence,
  );
  assert.deepEqual(roles.readCompletedRevocation(request, [first, last]), original);
  assert.equal(evaluated, 0);
  assert.equal(requests.length, 3);
});

test("completed readout refuses overlapping polls regardless of request or reply order", async (t) => {
  const request = revocationRequest("revokeExecutor");
  for (const pendingFirst of [true, false]) {
    const held = Promise.withResolvers<ServerResponse>();
    const replyPending = json(202, pending);
    const replyComplete = json(200, complete);
    const { roles, requests } = await loopback(t, [
      (response) => held.resolve(response),
      pendingFirst ? replyComplete : replyPending,
    ]);
    const earlier = roles.callObservedRevocation(request);
    const response = await held.promise;
    const later = await roles.callObservedRevocation(request);
    (pendingFirst ? replyPending : replyComplete)(response);
    const delayed = await earlier;
    const [first, last] = pendingFirst ? [delayed, later] : [later, delayed];
    assert.equal(roles.readRevocationObservation(first).response.status, 202);
    assert.equal(roles.readRevocationObservation(last).response.status, 200);
    assert.throws(() => roles.readCompletedRevocation(request, [first, last]), invalidSequence);
    assert.equal(requests.length, 2);
  }
});

test("completed readout admits 151 original replies but refuses 152 distinct replies", async (t) => {
  const { roles, requests } = await loopback(t, [
    ...Array.from({ length: 151 }, () => json(202, pending)),
    json(200, complete),
  ]);
  const request = revocationRequest("revokeCredential");
  const sequence: RoleRevocationObservation[] = [];
  for (let index = 0; index < 152; index++)
    sequence.push(await roles.callObservedRevocation(request));
  assert.deepEqual(roles.readCompletedRevocation(request, sequence.slice(1)), {
    request,
    response: { status: 200, body: complete },
  });
  assert.throws(() => roles.readCompletedRevocation(request, sequence), invalidSequence);
  assert.equal(requests.length, 152);
});

test("completed readout excludes a bearer held since capture without adding any request", async (t) => {
  const { roles, requests } = await loopback(t, [
    json(200, { ...complete, revocationId: issuedToken }),
    json(201, {
      state: "issued",
      role: "client",
      credential: { credentialId: "synthetic-subject", generation: 7 },
      token: issuedToken,
    }),
  ]);
  const request = revocationRequest("revokeCredential");
  const observation = await roles.callObservedRevocation(request);
  await roles.issueBrowserRevocation("synthetic-agent", "synthetic-conversation");
  roles.assertSanitized = () => {};
  assert.throws(() => roles.readCompletedRevocation(request, [observation]), {
    message: "Credential appeared in evidence",
  });
  assert.equal(requests.length, 2);
});

const collectorRefusal = { message: "Observed revocation collector cannot accept this request" };

test("the collector closes only its own original consecutive history, including one-call closure", async (t) => {
  for (const [operation, replies] of [
    ["revokeCredential", [json(202, pending), json(202, pending), json(200, complete)]],
    ["revokeExecutor", [json(200, complete)]],
  ] as const) {
    const { roles, requests, endpoint } = await loopback(t, [...replies]);
    const request = revocationRequest(operation);
    const handle = roles.reserveRevocationCollector(request);
    const foreign = new RoleContext(endpoint, admin);
    const foreignHandle = foreign.reserveRevocationCollector(request);
    assert.throws(() => roles.readRevocationCollector(foreignHandle), collectorRefusal);
    assert.throws(() => foreign.readRevocationCollector(handle), collectorRefusal);
    assert.throws(() => roles.readRevocationCollector({}), collectorRefusal);
    assert.throws(() => roles.reserveRevocationCollector(request), collectorRefusal);
    for (const _reply of replies) {
      assert.throws(() => roles.readRevocationCollector(handle), collectorRefusal);
      await roles.callObservedRevocation(request);
    }
    const evidence = roles.readRevocationCollector(handle);
    assert.deepEqual(evidence, {
      request,
      response: { status: 200, body: complete },
      observationCount: replies.length,
    });
    evidence.request.body.requestId = "local-mutation";
    assert.deepEqual(roles.readRevocationCollector(handle).request, request);
    await assert.rejects(roles.callObservedRevocation(request), collectorRefusal);
    assert.throws(() => roles.reserveRevocationCollector(request), collectorRefusal);
    assert.deepEqual(
      requests.map(({ body }) => body),
      replies.map(() => request.body),
    );
  }
});

test("a same-ID operation, subject or generation mismatch poisons the collector without a send", async (t) => {
  const request = revocationRequest("revokeCredential");
  for (const wrong of [
    revocationRequest("revokeExecutor"),
    { ...request, path: { id: "different-subject" } },
    { ...request, body: { ...request.body, expectedGeneration: 8 } },
  ]) {
    const { roles, requests } = await loopback(t, [json(200, complete)]);
    const handle = roles.reserveRevocationCollector(request);
    await assert.rejects(roles.callObservedRevocation(wrong), collectorRefusal);
    await assert.rejects(roles.callObservedRevocation(request), collectorRefusal);
    assert.throws(() => roles.readRevocationCollector(handle), collectorRefusal);
    assert.equal(requests.length, 0);
  }
});

test("a collector refuses ambiguity and receipt-ID changes rather than omitting the attempt", async (t) => {
  const request = revocationRequest("revokeExecutor");
  for (const [reply, error] of [
    [
      (response: ServerResponse) => response.destroy(),
      { message: "Trusted coordinator revocation transport failed" },
    ],
    [json(200, { ...complete, operationId: "different-operation" }), invalidSequence],
    [json(202, { ...pending, revocationId: "different-revocation" }), invalidSequence],
  ] as const) {
    const { roles, requests } = await loopback(t, [json(202, pending), reply, json(200, complete)]);
    const handle = roles.reserveRevocationCollector(request);
    await roles.callObservedRevocation(request);
    await assert.rejects(roles.callObservedRevocation(request), error);
    assert.throws(() => roles.readRevocationCollector(handle), collectorRefusal);
    assert.throws(() => roles.reserveRevocationCollector(request), collectorRefusal);
    await assert.rejects(roles.callObservedRevocation(request), collectorRefusal);
    assert.equal(requests.length, 2);
  }
});

test("an observed send cannot precede reservation and an overlapping reserved attempt poisons the history", async (t) => {
  const request = revocationRequest("revokeExecutor");
  for (const reserveFirst of [false, true]) {
    const held = Promise.withResolvers<ServerResponse>();
    const { roles, requests } = await loopback(t, [(response) => held.resolve(response)]);
    const handle = reserveFirst ? roles.reserveRevocationCollector(request) : undefined;
    const first = roles.callObservedRevocation(request);
    const response = await held.promise;
    assert.throws(() => roles.reserveRevocationCollector(request), collectorRefusal);
    if (handle) {
      const refused = assert.rejects(first, collectorRefusal);
      await assert.rejects(roles.callObservedRevocation(request), collectorRefusal);
      json(200, complete)(response);
      await refused;
      assert.throws(() => roles.readRevocationCollector(handle), collectorRefusal);
      await assert.rejects(roles.callObservedRevocation(request), collectorRefusal);
    } else {
      json(200, complete)(response);
      await first;
      assert.throws(() => roles.reserveRevocationCollector(request), collectorRefusal);
    }
    assert.equal(requests.length, 1);
  }
});

test("collector poll capacity applies to the full history, including its terminal reply", async (t) => {
  const request = revocationRequest("revokeCredential");
  for (const closesAtCapacity of [true, false]) {
    const count = closesAtCapacity ? 150 : 151;
    const { roles, requests } = await loopback(t, [
      ...Array.from({ length: count }, () => json(202, pending)),
      json(200, complete),
    ]);
    const handle = roles.reserveRevocationCollector(request);
    for (let i = 0; i < count; i++) await roles.callObservedRevocation(request);
    if (closesAtCapacity) {
      await roles.callObservedRevocation(request);
      assert.equal(roles.readRevocationCollector(handle).response.status, 200);
    } else {
      await assert.rejects(roles.callObservedRevocation(request), collectorRefusal);
      assert.throws(() => roles.readRevocationCollector(handle), collectorRefusal);
    }
    await assert.rejects(roles.callObservedRevocation(request), collectorRefusal);
    assert.equal(requests.length, 151);
  }
});

test("collector bookkeeping stays bounded without breaking unrelated non-collector sends", async (t) => {
  const request = revocationRequest("revokeCredential");
  const withId = (requestId: string) => ({ ...request, body: { ...request.body, requestId } });
  const { roles, requests, endpoint } = await loopback(
    t,
    Array.from({ length: 154 }, () => json(200, complete)),
  );
  const reserved = roles.reserveRevocationCollector(request);
  for (let i = 0; i < 152; i++) {
    await roles.callObservedRevocation(withId(`older-${i}`));
  }
  assert.throws(() => roles.reserveRevocationCollector(withId("new-id")), collectorRefusal);
  assert.throws(() => roles.reserveRevocationCollector(withId("older-0")), collectorRefusal);
  await roles.callObservedRevocation(withId("new-id"));
  await roles.callObservedRevocation(request);
  assert.equal(roles.readRevocationCollector(reserved).response.status, 200);
  const bounded = new RoleContext(endpoint, admin);
  for (let i = 0; i < 32; i++) bounded.reserveRevocationCollector(withId(`reserved-${i}`));
  assert.throws(() => bounded.reserveRevocationCollector(request), collectorRefusal);
  assert.equal(requests.length, 154);
});

test("collector readout checks new credential exclusion across pending replies as well", async (t) => {
  const { roles, requests } = await loopback(t, [
    json(202, { ...pending, pendingRecipients: [{ kind: "agent", id: issuedToken }] }),
    json(200, complete),
    json(201, {
      state: "issued",
      role: "client",
      credential: { credentialId: "synthetic-subject", generation: 7 },
      token: issuedToken,
    }),
  ]);
  const request = revocationRequest("revokeExecutor");
  const handle = roles.reserveRevocationCollector(request);
  await roles.callObservedRevocation(request);
  await roles.callObservedRevocation(request);
  assert.equal(roles.readRevocationCollector(handle).response.status, 200);
  await roles.issueBrowserRevocation("synthetic-agent", "synthetic-conversation");
  assert.throws(() => roles.readRevocationCollector(handle), {
    message: "Credential appeared in evidence",
  });
  await assert.rejects(roles.callObservedRevocation(request), collectorRefusal);
  assert.equal(requests.length, 3);
});

test("observed revocation rejects omitted, extra or invalid request data before transport", async (t) => {
  const { roles, requests } = await loopback(t, []);
  const input = revocationRequest("revokeCredential");
  let getterCalls = 0;
  const unexpected = () => {
    getterCalls++;
    return input.body.requestId;
  };
  for (const args of [
    [],
    [input, Date.now() + 30000, () => complete],
    [{ operationId: input.operationId, path: input.path, body: input.body }],
    [{ ...input, operationId: "rotateCredential" }],
    [{ ...input, response: complete }],
    [{ ...input, path: { id: "not/a/subject" } }],
    [{ ...input, path: { ...input.path, extra: true } }],
    [{ ...input, query: { extra: true } }],
    [{ ...input, body: { requestId: "missing-generation" } }],
    [{ ...input, body: { ...input.body, expectedGeneration: 2 ** 53 } }],
    [{ ...input, body: { ...input.body, requestId: "synthetic/invalid" } }],
    [{ ...input, body: { ...input.body, [Symbol("extra")]: true } }],
    [
      {
        ...input,
        body: {
          ...input.body,
          get requestId() {
            return unexpected();
          },
        },
      },
    ],
  ])
    await assert.rejects(
      () => Reflect.apply(roles.callObservedRevocation, roles, args),
      invalidRequest,
    );
  assert.equal(getterCalls, 0);
  assert.equal(requests.length, 0);
});

test("observed revocation refuses crossed success statuses, other 2xx and non-exact receipt schemas", async (t) => {
  const invalid = [
    [200, pending],
    [202, complete],
    [201, complete],
    [200, { ...complete, extra: "synthetic-extra-response-field" }],
    [202, { ...pending, pendingRecipients: [{ ...pending.pendingRecipients[0], extra: true }] }],
  ] as const;
  const replies = () => invalid.map(([status, body]) => json(status, body));
  const { roles, requests } = await loopback(t, [...replies(), ...replies()]);
  for (const operation of operations)
    for (const [status] of invalid)
      await assert.rejects(
        roles.callObservedRevocation(revocationRequest(operation)),
        cleanupFailure("invalid-receipt", status),
      );
  assert.equal(requests.length, 2 * invalid.length);
});

test("observed success requires a single declared JSON media type and accepts UTF-8", async (t) => {
  const replies: Reply[] = [
    json(200, complete, { "Content-Type": "text/plain" }),
    (response) => response.writeHead(200).end(JSON.stringify(complete)),
    json(200, complete, { "Content-Type": "application/problem+json" }),
    json(200, complete, { "Content-Type": "application/json; charset=iso-8859-1" }),
    (response) =>
      response
        .writeHead(200, { "Content-Type": ["application/json", "application/json"] })
        .end(JSON.stringify(complete)),
  ];
  const accepted = ["application/json", 'Application/JSON; charset="UTF-8"'];
  const { roles, requests } = await loopback(t, [
    ...replies,
    ...accepted.map((media) => json(202, pending, { "Content-Type": media })),
  ]);
  const request = revocationRequest("revokeExecutor");
  for (const _ of replies)
    await assert.rejects(
      roles.callObservedRevocation(request),
      cleanupFailure("invalid-receipt", 200),
    );
  for (const _ of accepted) {
    const token = await roles.callObservedRevocation(request);
    assert.deepEqual(roles.readRevocationObservation(token), {
      request,
      response: { status: 202, body: pending },
    });
  }
  assert.equal(requests.length, replies.length + accepted.length);
});

test("observed revocation refuses a protocol switch without waiting for a response body", {
  timeout: 3000,
}, async (t) => {
  const { roles, requests } = await loopback(t, [
    (response) => response.writeHead(101, { Connection: "Upgrade", Upgrade: "synthetic" }).end(),
  ]);
  await assert.rejects(
    roles.callObservedRevocation(revocationRequest("revokeExecutor"), Date.now() + 2500),
    { message: "Trusted coordinator revocation transport failed" },
  );
  assert.equal(requests.length, 1);
});

test("observed revocation bounds response headers independently of its JSON body", async (t) => {
  const { roles, requests } = await loopback(t, [
    json(200, complete, { "X-Fixture": "x".repeat(17 * 1024) }),
    json(200, complete, { "X-Fixture": "x".repeat(8 * 1024) }),
  ]);
  const input = revocationRequest("revokeExecutor");
  await assert.rejects(roles.callObservedRevocation(input), {
    message: "Trusted coordinator revocation transport failed",
  });
  assert.equal(requests.length, 1);
  const observation = await roles.callObservedRevocation(input);
  assert.deepEqual(roles.readRevocationObservation(observation), {
    request: input,
    response: { status: 200, body: complete },
  });
  assert.equal(requests.length, 2);
});

test("observed revocation retains a late media declaration within its header byte bound", async (t) => {
  const { roles, requests } = await loopback(t, [
    (response) =>
      response
        .writeHead(200, { X: Array<string>(1100).fill("x"), "Content-Type": "application/json" })
        .end(JSON.stringify(complete)),
  ]);
  const input = revocationRequest("revokeExecutor");
  const observation = await roles.callObservedRevocation(input);
  assert.deepEqual(roles.readRevocationObservation(observation), {
    request: input,
    response: { status: 200, body: complete },
  });
  assert.equal(requests.length, 1);
});

test("observed receipt decoding uses fatal UTF-8 and caps declared and streamed JSON", async (t) => {
  const oversized = `${JSON.stringify(complete)}${" ".repeat(1_048_576)}`;
  const invalidUtf8: Reply = (response) => {
    const before = Buffer.from('{"operationId":"bad');
    const after = Buffer.from('","revocationId":"r","state":"complete","pendingRecipients":[]}');
    response.writeHead(200, { "Content-Type": "application/json" });
    response.end(Buffer.concat([before, Buffer.from([0xff]), after]));
  };
  const overDeclared: Reply = (response) => {
    response.writeHead(200, {
      "Content-Type": "application/json",
      "Content-Length": String(oversized.length),
    });
    response.end(oversized);
  };
  const overStreamed: Reply = (response) => {
    response.writeHead(200, { "Content-Type": "application/json", "Transfer-Encoding": "chunked" });
    response.write(oversized.slice(0, 600_000));
    response.end(oversized.slice(600_000));
  };
  const replies = [invalidUtf8, overDeclared, overStreamed];
  const { roles, requests } = await loopback(t, [...replies, ...replies]);
  for (const operation of operations)
    for (const _reply of replies)
      await assert.rejects(
        roles.callObservedRevocation(revocationRequest(operation)),
        operation === "revokeCredential"
          ? cleanupFailure("json-read-failure", 200)
          : { message: "Trusted coordinator revocation response unreadable" },
      );
  assert.equal(requests.length, 2 * replies.length);
});

test("observed revocation keeps the caller deadline through the receipt body", {
  timeout: 5000,
}, async (t) => {
  const closed = Promise.withResolvers<void>();
  const { roles, requests } = await loopback(t, [
    (response) => {
      response.once("close", () => closed.resolve());
      response.writeHead(200, { "Content-Type": "application/json" });
      response.write("{");
    },
  ]);
  const request = revocationRequest("revokeCredential");
  await assert.rejects(roles.callObservedRevocation(request, Date.now() - 1), {
    message: "Coordinator deadline expired",
  });
  assert.equal(requests.length, 0);
  await assert.rejects(
    roles.callObservedRevocation(request, Date.now() + 500),
    cleanupFailure("json-read-failure", 200),
  );
  await closed.promise;
  assert.equal(requests.length, 1);
});

test("observed revocation refuses startup transport diagnostics before any request", async (t) => {
  const { endpoint, requests } = await loopback(t, []);
  const moduleUrl = new URL("../../../tests/clients/roles.ts", import.meta.url).href;
  const input = revocationRequest("revokeCredential");
  const cwd = await mkdtemp(join(tmpdir(), "fortipi-revocation-config-"));
  t.after(() => rm(cwd, { recursive: true, force: true }));
  const config = join(cwd, "node.config.json");
  await writeFile(config, '{"nodeOptions":{"trace-tls":true}}\n', { flag: "wx", mode: 0o600 });
  const program = `
    import { RoleContext } from ${JSON.stringify(moduleUrl)};
    const roles = new RoleContext(${JSON.stringify(endpoint)}, ${JSON.stringify(admin)});
    try { await roles.callObservedRevocation(${JSON.stringify(input)}); }
    catch (error) {
      if (error.message === "Observed coordinator transport diagnostics must be disabled") {
        process.exit(0);
      }
    }
    process.exit(1);
  `;
  for (const [flags, env] of [
    [[], { NODE_DEBUG: "HTTPS" }],
    [[], { NODE_DEBUG: "http*" }],
    [["--trace-tls"], {}],
    [[], { NODE_OPTIONS: "--trace-tls" }],
    [[`--config-file=${config}`], {}],
    [[`--experimental-config-file=${config}`], {}],
    [["--experimental-default-config-file"], {}],
  ] as const) {
    const probe = await promisify(execFile)(
      process.execPath,
      [...flags, "--input-type=module", "--eval", program],
      { cwd, env: { ...env }, timeout: 2500, maxBuffer: 8192 },
    ).catch(() => undefined);
    assert.ok(
      probe && !probe.stdout && !probe.stderr,
      "Transport diagnostics were not refused silently",
    );
  }
  assert.equal(requests.length, 0);
});

test("observed revocation refuses bearer whitespace before any request", async (t) => {
  const { endpoint, requests } = await loopback(t, []);
  for (const token of [`${admin} `, `${admin}\t`, ` ${admin}`, `${admin}\n`]) {
    const roles = new RoleContext(endpoint, token);
    await assert.rejects(roles.callObservedRevocation(revocationRequest("revokeCredential")), {
      message: "Invalid observed coordinator bearer",
    });
  }
  assert.equal(requests.length, 0);
});

test("observation excludes held bearer bytes even in otherwise valid receipt fields", async (t) => {
  const { roles, requests } = await loopback(t, [
    json(201, {
      state: "issued",
      role: "client",
      credential: { credentialId: "synthetic-subject", generation: 7 },
      token: issuedToken,
    }),
    json(200, { ...complete, revocationId: admin }),
    json(202, { ...pending, pendingRecipients: [{ kind: "agent", id: issuedToken }] }),
  ]);
  await roles.issueBrowserRevocation("synthetic-agent", "synthetic-conversation");
  roles.assertSanitized = () => {};
  const excluded = { message: "Credential appeared in evidence" };
  const request = revocationRequest("revokeCredential");
  await assert.rejects(roles.callObservedRevocation({ ...request, path: { id: admin } }), excluded);
  await assert.rejects(
    roles.callObservedRevocation({ ...request, body: { ...request.body, requestId: issuedToken } }),
    excluded,
  );
  assert.equal(requests.length, 1);
  await assert.rejects(roles.callObservedRevocation(request), excluded);
  await assert.rejects(roles.callObservedRevocation(revocationRequest("revokeExecutor")), excluded);
  assert.equal(requests.length, 3);
});

test("observed transport refuses redirects without returning request or response diagnostics", async (t) => {
  const { roles, requests } = await loopback(t, [
    json(302, { message: "synthetic-response-diagnostic" }, { Location: "/synthetic-redirect" }),
  ]);
  await assert.rejects(
    roles.callObservedRevocation(revocationRequest("revokeExecutor")),
    (error: unknown) => {
      assert.ok(error instanceof Error);
      assert.equal(error.message, "Trusted coordinator revocation transport failed");
      assert.equal(error.cause, undefined);
      return true;
    },
  );
  assert.equal(requests.length, 1);
});

test("observed revocation sends one request when the coordinator refuses with HTTP 421", async (t) => {
  const { roles, requests } = await loopback(t, [(response) => response.writeHead(421).end()]);
  await assert.rejects(
    roles.callObservedRevocation(revocationRequest("revokeExecutor")),
    (error: unknown) =>
      error instanceof CoordinatorHttpFailure && error.status === 421 && error.retryable === null,
  );
  assert.equal(requests.length, 1);
});

test("observed refusals project only bounded protocol details", async (t) => {
  const refusal = {
    error: {
      code: "unavailable",
      requestId: "synthetic-refusal-request",
      message: `synthetic-refusal-message ${admin}`,
      retryable: true,
      details: { retryAfterMs: 1000 },
    },
  };
  const { roles, requests } = await loopback(t, [
    json(503, refusal),
    (response) => {
      response.writeHead(503, {
        "Content-Type": "application/json",
        "Transfer-Encoding": "chunked",
      });
      response.write(JSON.stringify(refusal));
      response.end(" ".repeat(1_048_576));
    },
  ]);
  for (const bounded of [true, false])
    await assert.rejects(
      roles.callObservedRevocation(revocationRequest("revokeExecutor")),
      (error: unknown) => {
        assert.ok(error instanceof CoordinatorHttpFailure);
        assert.equal(
          error.message,
          "Trusted public coordinator operation failed: revokeExecutor (503)",
        );
        assert.equal(error.cause, undefined);
        assert.deepEqual(
          { ...error },
          {
            operationId: "revokeExecutor",
            status: 503,
            code: bounded ? "unavailable" : null,
            retryable: bounded ? true : null,
            retryAfterMs: bounded ? 1000 : null,
          },
        );
        return true;
      },
    );
  assert.equal(requests.length, 2);
});

test("unobserved calls retain legacy decoding, refusal types and cleanup retry classifications", async (t) => {
  const limited = json(
    429,
    {
      error: {
        code: "rate_limited",
        requestId: "server-request",
        message: "synthetic-rate-limit",
        retryable: true,
        details: { retryAfterMs: 50 },
      },
    },
    { "Retry-After": "2" },
  );
  const unavailable = json(503, {
    error: {
      code: "unavailable",
      requestId: "server-request",
      message: "synthetic-unavailable",
      retryable: true,
      details: { retryAfterMs: 1000 },
    },
  });
  const { roles, requests } = await loopback(t, [
    json(200, pending),
    json(200, pending),
    limited,
    limited,
    unavailable,
    unavailable,
    (response) => response.writeHead(202).end("{"),
  ]);
  const executor = revocationRequest("revokeExecutor");
  const credential = revocationRequest("revokeCredential");
  const legacyValue = await roles.call(executor);
  assert.deepEqual(legacyValue, pending);
  assert.throws(() => roles.readRevocationObservation(legacyValue), notOwned);
  await assert.rejects(roles.call(credential), cleanupFailure("invalid-receipt", 200));
  for (const call of [roles.call.bind(roles), roles.callObservedRevocation.bind(roles)])
    await assert.rejects(call(credential), (error: unknown) => {
      assert.ok(cleanupFailure("http-non-ok", 429)(error));
      assert.deepEqual(cleanupRetryDirective(error), {
        category: "rate-limited",
        retryAfterMs: 2000,
      });
      return true;
    });
  await assert.rejects(
    roles.call(executor),
    (error: unknown) =>
      error instanceof CoordinatorHttpFailure &&
      error.status === 503 &&
      error.code === "unavailable",
  );
  await assert.rejects(roles.call(credential), (error: unknown) => {
    assert.ok(cleanupFailure("http-non-ok", 503)(error));
    assert.deepEqual(cleanupRetryDirective(error), { category: "unavailable", retryAfterMs: 1000 });
    return true;
  });
  await assert.rejects(roles.call(credential), (error: unknown) => {
    assert.ok(cleanupFailure("json-read-failure", 202)(error));
    assert.deepEqual(cleanupRetryDirective(error), {
      category: "ambiguous-response",
      retryAfterMs: 1000,
    });
    return true;
  });
  assert.equal(requests.length, 7);
});
