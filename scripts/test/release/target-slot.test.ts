import assert from "node:assert/strict";
import test from "node:test";
import { targetSlotMatrix, targetSlotRoute } from "../../target-slot.ts";

const freeAccount = "a".repeat(64);
const paidAccount = "b".repeat(64);
const free = Object.freeze({
  schemaVersion: 1,
  backend: "free",
  accountBindingSha256: freeAccount,
});
const cloud = Object.freeze({
  schemaVersion: 1,
  backend: "cloud-js",
  slot: "paid-validation",
  accountBindingSha256: paidAccount,
  paidAuthorized: true,
});
const linux = Object.freeze({ ...cloud, backend: "linux" });

test("target slot admission preserves the legacy Free omission and exact paid routes", () => {
  const productionRoute = {
    backend: "free",
    slot: "production",
    accountBindingSha256: freeAccount,
  };
  assert.deepEqual(targetSlotRoute(free), productionRoute);
  assert.deepEqual(targetSlotRoute({ ...free, slot: "production" }), productionRoute);
  assert.ok(!Object.hasOwn(free, "slot"));
  for (const target of [cloud, linux]) {
    const route = targetSlotRoute({ ...target, operator: { fixture: "not route data" } });
    assert.deepEqual(route, {
      backend: target.backend,
      slot: target.slot,
      accountBindingSha256: paidAccount,
    });
    assert.ok(Object.isFrozen(route));
  }
});

test("target slot admission rejects ambiguous or wrong backend and authority inputs", () => {
  for (const [target, reason] of [
    [{ ...free, slot: "paid-validation" }, /Free target must use the production slot/],
    [{ ...free, paidAuthorized: true }, /Free target cannot carry paid authority/],
    [{ ...cloud, slot: undefined }, /Paid target requires the paid-validation slot/],
    [{ ...linux, slot: "production" }, /Paid target requires the paid-validation slot/],
    [{ ...cloud, slot: "PAID-VALIDATION" }, /Paid target requires the paid-validation slot/],
    [{ ...linux, paidAuthorized: "true" }, /Explicit paid target authority/],
    [{ ...cloud, backend: "CLOUD-JS" }, /Unknown target backend/],
    [{ ...cloud, schemaVersion: 2 }, /Unsupported target descriptor schema/],
    [
      { ...free, accountBindingSha256: freeAccount.toUpperCase() },
      /Invalid target account binding/,
    ],
    [{ ...free, accountBindingSha256: `${freeAccount}\n` }, /Invalid target account binding/],
    [[free], /Expected a plain target object/],
  ] as const) {
    assert.throws(() => targetSlotRoute(target), reason);
  }
});

test("release slot admission permits paid backend reuse only outside the Free account", () => {
  const matrix = [{ target: linux }, { target: free }, { target: cloud }];
  const routes = targetSlotMatrix(matrix);
  assert.deepEqual(routes, [targetSlotRoute(linux), targetSlotRoute(free), targetSlotRoute(cloud)]);
  assert.ok(Object.isFrozen(routes));
  const otherLinux = { ...linux, accountBindingSha256: "c".repeat(64) };
  assert.equal(
    targetSlotMatrix([{ target: free }, { target: cloud }, { target: otherLinux }]).length,
    3,
  );

  for (const backend of [cloud, linux]) {
    const wrongAccount = { ...backend, accountBindingSha256: freeAccount };
    const other = backend === cloud ? linux : cloud;
    assert.throws(
      () => targetSlotMatrix([{ target: free }, { target: wrongAccount }, { target: other }]),
      /Paid validation must use an account separate from Free production/,
    );
  }
  assert.throws(
    () => targetSlotMatrix([{ target: free }, { target: cloud }, { target: cloud }]),
    /Duplicate release backend/,
  );
  assert.throws(() => targetSlotMatrix(matrix.slice(1)), /Expected three release targets/);
  assert.throws(() => targetSlotMatrix([{ target: free }, {}, { target: linux }]), /target object/);
  const sparse = matrix.slice(0, 2);
  sparse.length = 3;
  assert.throws(() => targetSlotMatrix(sparse), /own target row/);
  Object.setPrototypeOf(
    sparse,
    Object.create(Array.prototype, { 2: { value: { target: linux } } }),
  );
  assert.throws(() => targetSlotMatrix(sparse), /own target row/);
});
