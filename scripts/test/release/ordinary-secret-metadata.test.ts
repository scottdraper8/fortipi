import assert from "node:assert/strict";
import test from "node:test";
import {
  compareOrdinarySecretMetadata,
  projectOrdinarySecretMetadata,
} from "../../deployment-observation.ts";

const beforeId = "a0000000-0000-4000-8000-000000000001";
const afterId = "a0000000-0000-4000-8000-000000000002";
const unrelatedId = "a0000000-0000-4000-8000-000000000003";
const admin = { name: "FORTIPI_ADMIN_TOKEN", type: "secret_text" };
const model = { name: "FORTIPI_MODEL_AUTH_KEY", type: "secret_text" };
const extra = { name: "FIXTURE_EXTRA", type: "secret_text" };
const ordinary = { name: "FIXTURE_VAR", type: "plain_text" };

function version(id: unknown, bindings: unknown) {
  return { id, resources: { bindings } };
}

function compare(before: unknown[], after: unknown[], requireModelOAuthKey = false) {
  return compareOrdinarySecretMetadata(
    version(beforeId, before),
    version(afterId, after),
    beforeId,
    afterId,
    requireModelOAuthKey,
  );
}

test("projects only sorted name/type metadata and compares the complete set independently of order", () => {
  const before = [ordinary, model, admin, extra];
  const after = [extra, admin, { name: "FUTURE_BINDING", type: "future_kind" }, model];
  assert.deepEqual(projectOrdinarySecretMetadata(version(beforeId, before), beforeId, true), [
    { name: "FIXTURE_EXTRA", type: "secret_text" },
    { name: "FORTIPI_ADMIN_TOKEN", type: "secret_text" },
    { name: "FORTIPI_MODEL_AUTH_KEY", type: "secret_text" },
  ]);
  assert.deepEqual(compare(before, after, true), { matches: true });
});

test("requires the admin binding and requires the model OAuth key only on caller instruction", () => {
  const adminAsVariable = { name: admin.name, type: "plain_text" };
  const modelAsVariable = { name: model.name, type: "plain_text" };
  assert.deepEqual(compare([admin], [admin]), { matches: true });
  assert.deepEqual(compare([admin, modelAsVariable], [admin]), { matches: true });
  for (const rows of [[extra], [adminAsVariable, extra]]) {
    assert.deepEqual(compare(rows, [admin]), { matches: false, code: "invalid_before_metadata" });
    assert.deepEqual(compare([admin], rows), { matches: false, code: "invalid_after_metadata" });
  }
  for (const rows of [[admin], [admin, modelAsVariable]]) {
    assert.deepEqual(compare(rows, [admin, model], true), {
      matches: false,
      code: "invalid_before_metadata",
    });
    assert.deepEqual(compare([admin, model], rows, true), {
      matches: false,
      code: "invalid_after_metadata",
    });
  }
  assert.equal(projectOrdinarySecretMetadata(version(beforeId, [admin]), beforeId, 0), undefined);
});

test("requires the unwrapped exact version result independently on both sides and distinct expected UUIDs", () => {
  const before = version(beforeId, [admin]);
  const after = version(afterId, [admin]);
  const invalidBefore = { matches: false, code: "invalid_before_metadata" };
  const invalidAfter = { matches: false, code: "invalid_after_metadata" };
  const invalidPair = { matches: false, code: "invalid_version_pair" };
  for (const body of [
    after,
    { version_id: beforeId, resources: before.resources },
    { id: beforeId, bindings: [admin] },
    { success: true, result: before },
    { id: unrelatedId, resources: before.resources, success: true, result: before },
  ]) {
    assert.deepEqual(
      compareOrdinarySecretMetadata(body, after, beforeId, afterId, false),
      invalidBefore,
    );
  }
  assert.deepEqual(
    compareOrdinarySecretMetadata(before, before, beforeId, afterId, false),
    invalidAfter,
  );
  assert.deepEqual(
    compareOrdinarySecretMetadata(before, after, beforeId, unrelatedId, false),
    invalidAfter,
  );
  assert.deepEqual(
    compareOrdinarySecretMetadata(before, before, beforeId, beforeId, false),
    invalidPair,
  );
  for (const malformed of ["fixture-not-a-uuid", `${beforeId}\n`, beforeId.toUpperCase()]) {
    const invalid = version(malformed, [admin]);
    assert.equal(projectOrdinarySecretMetadata(invalid, malformed, false), undefined);
    assert.deepEqual(
      compareOrdinarySecretMetadata(invalid, after, malformed, afterId, false),
      invalidPair,
    );
  }
});

test("refuses renamed, removed, added and retyped secrets, including an optional model key", () => {
  for (const rows of [
    [admin, { name: "FIXTURE_REPLACEMENT", type: "secret_text" }],
    [admin],
    [admin, extra, { name: "FIXTURE_ADDED", type: "secret_text" }],
    [admin, { name: extra.name, type: "plain_text" }],
  ]) {
    const mismatch = { matches: false, code: "binding_set_changed" };
    assert.deepEqual(compare([admin, extra], rows), mismatch);
    assert.deepEqual(compare(rows, [admin, extra]), mismatch);
  }
  assert.deepEqual(compare([admin, model], [admin]), {
    matches: false,
    code: "binding_set_changed",
  });
});

test("validates every binding name/type and refuses duplicate names across all kinds", () => {
  for (const rows of [
    [admin, admin],
    [admin, { name: admin.name, type: "plain_text" }],
    [admin, ordinary, { name: ordinary.name, type: "json" }],
    [admin, { name: "", type: "json" }],
    [admin, { name: "FIXTURE\u0000", type: "json" }],
    [admin, { name: " ", type: "json" }],
    [admin, { name: "A".repeat(129), type: "json" }],
    [admin, { name: "FIXTURE_VAR", type: "" }],
    [admin, { name: "FIXTURE_VAR", type: "a".repeat(129) }],
    [admin, { name: "FIXTURE_VAR", type: "\tjson" }],
    [admin, { name: 1, type: "json" }],
    [admin, { name: "FIXTURE_VAR", type: 1 }],
    [admin, { type: "json" }],
    [admin, { name: "FIXTURE_VAR" }],
    [admin, null],
  ]) {
    assert.deepEqual(compare([admin], rows), { matches: false, code: "invalid_after_metadata" });
  }
});

test("refuses unsupported secret-like types and all extra secret-row keys without reading payloads", () => {
  let touched = 0;
  const tripwire = () => {
    touched++;
    throw new Error("fake payload was accessed");
  };
  const carrier = { [Symbol.toPrimitive]: tripwire, toJSON: tripwire };
  const getter = Object.defineProperty({ ...extra }, "value", { get: tripwire });
  for (const row of [
    { name: extra.name, type: "secret_key" },
    { name: extra.name, type: "secrets_store_secret" },
    { name: extra.name, type: "future_secret_kind" },
    { name: extra.name, type: "SECRET_TEXT" },
    { ...extra, text: undefined },
    { ...extra, carrier },
    { ...extra, [Symbol("fixture")]: undefined },
    getter,
  ]) {
    assert.deepEqual(compare([admin, extra], [admin, row]), {
      matches: false,
      code: "invalid_after_metadata",
    });
  }
  assert.equal(touched, 0);
});

test("ignores other binding payloads and unrelated version metadata entirely", () => {
  let touched = 0;
  const tripwire = () => {
    touched++;
    throw new Error("fake payload was accessed");
  };
  const payload = new Proxy({}, { get: tripwire, ownKeys: tripwire, getPrototypeOf: tripwire });
  const other = Object.defineProperty({ ...ordinary, payload }, "getPayload", { get: tripwire });
  const after = version(afterId, [other, admin]);
  Object.defineProperty(after, "metadata", { get: tripwire });
  Object.defineProperty(after.resources, "script", { get: tripwire });
  assert.deepEqual(
    compareOrdinarySecretMetadata(version(beforeId, [admin]), after, beforeId, afterId, false),
    {
      matches: true,
    },
  );
  assert.deepEqual(
    compare([admin], [other, { name: ordinary.name, type: "json", payload }, admin]),
    {
      matches: false,
      code: "invalid_after_metadata",
    },
  );
  assert.equal(touched, 0);
});

test("refuses getters, proxies, inherited properties and nonprimitive name/type and expectation inputs", () => {
  let touched = 0;
  const tripwire = () => {
    touched++;
    throw new Error("invalid fixture was inspected");
  };
  const traps: ProxyHandler<object> = {
    get: tripwire,
    ownKeys: tripwire,
    getPrototypeOf: tripwire,
    getOwnPropertyDescriptor: tripwire,
  };
  const carrier = { [Symbol.toPrimitive]: tripwire, toString: tripwire };
  const getter = (object: object, key: string) =>
    Object.defineProperty(object, key, { get: tripwire });
  const valid = version(beforeId, [admin]);
  const revocable = Proxy.revocable(valid, traps);
  revocable.revoke();
  for (const body of [
    getter(version(beforeId, [admin]), "id"),
    getter(version(beforeId, [admin]), "resources"),
    { id: beforeId, resources: getter({}, "bindings") },
    version(beforeId, getter([admin], "0")),
    version(beforeId, [getter({ ...admin }, "name")]),
    version(beforeId, [admin, getter({ ...ordinary }, "type")]),
    new Proxy(valid, traps),
    revocable.proxy,
    { id: beforeId, resources: new Proxy(valid.resources, traps) },
    version(beforeId, new Proxy([admin], traps)),
    version(beforeId, [admin, new Proxy(ordinary, traps)]),
    version(beforeId, [Object.create(admin)]),
    version(beforeId, [admin, { ...ordinary, name: carrier }]),
    version(beforeId, [admin, { ...ordinary, type: carrier }]),
    version(carrier, [admin]),
  ]) {
    assert.equal(projectOrdinarySecretMetadata(body, beforeId, false), undefined);
  }
  assert.equal(projectOrdinarySecretMetadata(valid, carrier, false), undefined);
  assert.equal(projectOrdinarySecretMetadata(valid, beforeId, carrier), undefined);
  assert.equal(touched, 0);
});

test("requires a bounded dense own bindings array", () => {
  const maximum = [
    admin,
    ...Array.from({ length: 998 }, (_, n) => ({ ...ordinary, name: `FIXTURE_${n}` })),
  ];
  const sparse = [admin];
  sparse.length = 2;
  const maskedHole = Object.assign(sparse.slice(), { fixture: ordinary });
  const oversizedSparse = [admin];
  oversizedSparse.length = 2 ** 32 - 1;
  assert.deepEqual(projectOrdinarySecretMetadata(version(beforeId, maximum), beforeId, false), [
    admin,
  ]);
  for (const bindings of [
    {},
    { 0: admin, length: 1 },
    sparse,
    maskedHole,
    Object.assign([admin], { fixture: ordinary }),
    [...maximum, ordinary],
    oversizedSparse,
  ]) {
    assert.equal(
      projectOrdinarySecretMetadata(version(beforeId, bindings), beforeId, false),
      undefined,
    );
  }
});
