import assert from "node:assert/strict";
import { operatorConfig } from "../packages/fortipi-cli/dist/config.js";
import { type TargetBackend, type TargetSlot, targetSlotRoute } from "./target-slot.ts";
import { object, string } from "./verify-release-gates.ts";

export interface TargetDescriptor {
  schemaVersion: 1;
  accountBindingSha256: string;
  slot?: TargetSlot;
  backend: TargetBackend;
  operator: unknown;
  containerApplicationId?: string;
  containerApplicationName?: string;
  paidAuthorized?: true;
}
export function assertTarget(value: unknown): asserts value is TargetDescriptor {
  const t = object(value);
  const { backend } = targetSlotRoute(t);
  assert.ok(
    Object.keys(t).every((k) =>
      [
        "schemaVersion",
        "accountBindingSha256",
        "slot",
        "backend",
        "operator",
        "containerApplicationId",
        "containerApplicationName",
        "paidAuthorized",
      ].includes(k),
    ),
    "Unexpected target descriptor field",
  );
  operatorConfig(t.operator);
  const operator = object(t.operator);
  const deployment = object(operator.deployment);
  const origin = new URL(string(deployment.origin));
  assert.equal(origin.protocol, "https:");
  assert.ok(
    origin.hostname.endsWith(".workers.dev") &&
      !origin.username &&
      !origin.password &&
      origin.pathname === "/" &&
      !origin.port &&
      !origin.search &&
      !origin.hash,
    "Only bounded workers.dev targets are supported",
  );
  assert.ok(
    !Object.hasOwn(deployment, "accountId"),
    "Deployment config must omit the secret account ID",
  );
  const runtime = object(operator.runtime);
  const infrastructure = object(runtime.infrastructure);
  const execution = object(runtime.execution);
  if (backend === "free") {
    assert.ok(infrastructure.accountPlan === "free" || infrastructure.accountPlan === "unknown");
    assert.equal(infrastructure.profile, "free");
    assert.equal(execution.kind, "native");
    assert.equal(t.containerApplicationId, undefined);
    assert.equal(t.containerApplicationName, undefined);
  } else {
    assert.equal(infrastructure.accountPlan, "paid");
    assert.equal(execution.kind, backend);
    if (backend === "linux") {
      assert.match(
        string(t.containerApplicationId),
        /^(?:[a-f0-9]{32}|[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12})$/i,
      );
      assert.match(string(t.containerApplicationName), /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$/);
    } else {
      assert.equal(t.containerApplicationId, undefined);
      assert.equal(t.containerApplicationName, undefined);
    }
  }
}
