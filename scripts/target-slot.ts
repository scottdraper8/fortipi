import assert from "node:assert/strict";

export type TargetBackend = "free" | "cloud-js" | "linux";
export type TargetSlot = "production" | "paid-validation";

export interface TargetSlotRoute {
  readonly backend: TargetBackend;
  readonly slot: TargetSlot;
  readonly accountBindingSha256: string;
}

function record(value: unknown): Record<string, unknown> {
  assert.ok(value && typeof value === "object", "Expected a target object");
  const prototype = Object.getPrototypeOf(value);
  assert.ok(prototype === Object.prototype || prototype === null, "Expected a plain target object");
  return value as Record<string, unknown>;
}

/** Validates slot routing data, not the target's provenance or deployment authority. */
export function targetSlotRoute(value: unknown): TargetSlotRoute {
  const { schemaVersion, backend, slot, accountBindingSha256, paidAuthorized } = record(value);
  assert.equal(schemaVersion, 1, "Unsupported target descriptor schema");
  assert.ok(
    typeof accountBindingSha256 === "string" &&
      accountBindingSha256.length === 64 &&
      /^[a-f0-9]{64}$/.test(accountBindingSha256),
    "Invalid target account binding",
  );
  if (backend === "free") {
    assert.ok(
      slot === undefined || slot === "production",
      "Free target must use the production slot",
    );
    assert.equal(paidAuthorized, undefined, "Free target cannot carry paid authority");
    return Object.freeze({ backend, slot: "production", accountBindingSha256 });
  }
  assert.ok(backend === "cloud-js" || backend === "linux", "Unknown target backend");
  assert.equal(slot, "paid-validation", "Paid target requires the paid-validation slot");
  assert.equal(paidAuthorized, true, "Explicit paid target authority required; never upgrade");
  return Object.freeze({ backend, slot, accountBindingSha256 });
}

/** Checks a release matrix before its rows select protected environments. */
export function targetSlotMatrix(value: unknown): readonly TargetSlotRoute[] {
  assert.ok(Array.isArray(value) && value.length === 3, "Expected three release targets");
  const routes = Array.from({ length: value.length }, (_, index) => {
    assert.ok(Object.hasOwn(value, index), "Expected an own target row at each index");
    return targetSlotRoute(record(value[index]).target);
  });
  assert.equal(new Set(routes.map((route) => route.backend)).size, 3, "Duplicate release backend");
  const production = routes.find((route) => route.backend === "free");
  assert.ok(production);
  assert.ok(
    routes.every(
      (route) =>
        route.backend === "free" || route.accountBindingSha256 !== production.accountBindingSha256,
    ),
    "Paid validation must use an account separate from Free production",
  );
  return Object.freeze(routes);
}
