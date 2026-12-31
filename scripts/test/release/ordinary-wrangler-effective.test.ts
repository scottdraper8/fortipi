import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";
import { canonicalJson } from "../../../packages/fortipi-contract/dist/index.js";
import { ordinaryWranglerEffectiveConfig } from "../../ordinary-wrangler-effective.ts";

const versionId = "11111111-2222-3333-4444-555555555555";
const admin = { name: "FORTIPI_ADMIN_TOKEN", type: "secret_text" };
const model = { name: "FORTIPI_MODEL_AUTH_KEY", type: "secret_text" };
const additional = { name: "EXISTING_EXTRA", type: "secret_text" };
const refusal = { message: "Ordinary Worker effective config refused" };
const sha256 = (text: string) => createHash("sha256").update(text).digest("hex");

const original = {
  name: "fixture-worker",
  main: "./assets/worker/index.js",
  compatibility_date: "2026-11-10",
  compatibility_flags: ["nodejs_compat", "no_web_socket_compression"],
  migrations: [{ tag: "v1", new_sqlite_classes: ["ControlPlane"] }],
  workers_dev: true,
  vars: { FORTIPI_CONFIG: { version: 1 } },
  durable_objects: { bindings: [{ name: "CONTROL_PLANE", class_name: "ControlPlane" }] },
  ai: { binding: "AI" },
};

function input(
  config: unknown = original,
  bindings: readonly unknown[] = [model, admin, additional],
) {
  const preparedJson = `${canonicalJson(config)}\n`;
  return {
    workerName: original.name,
    preparedJson,
    preparedSha256: sha256(preparedJson),
    priorVersionId: versionId,
    priorVersion: { id: versionId, resources: { bindings } },
    requireModelOAuthKey: true,
  };
}

test("effective Wrangler bytes add only sorted required existing secret names", () => {
  const source = input();
  const before = structuredClone(source);
  const result = ordinaryWranglerEffectiveConfig(source);
  const effective: unknown = JSON.parse(result.effectiveJson);
  assert.deepEqual(effective, {
    ...original,
    secrets: { required: ["EXISTING_EXTRA", "FORTIPI_ADMIN_TOKEN", "FORTIPI_MODEL_AUTH_KEY"] },
  });
  assert.deepEqual(source, before);
  assert.equal(result.preparedSha256, source.preparedSha256);
  assert.equal(result.effectiveSha256, sha256(result.effectiveJson));
  assert.notEqual(result.effectiveSha256, result.preparedSha256);
  assert.ok(Object.isFrozen(result));
});

test("ordinary effect config refuses pre-existing values, unsafe fields and mismatched pins", () => {
  for (const change of [
    { secrets: { required: [admin.name] } },
    { vars: { ...original.vars, FORTIPI_ADMIN_TOKEN: "synthetic-conflict" } },
    { keep_vars: true },
    { account_id: "synthetic-account" },
    { env: { production: {} } },
    { main: "../index.js" },
    { name: "unrelated-worker" },
    { workers_dev: false },
    { migrations: [] },
  ])
    assert.throws(
      () => ordinaryWranglerEffectiveConfig(input({ ...original, ...change })),
      refusal,
    );
  const known = input();
  const noncanonical = ` ${known.preparedJson}`;
  assert.throws(
    () =>
      ordinaryWranglerEffectiveConfig({
        ...known,
        preparedJson: noncanonical,
        preparedSha256: sha256(noncanonical),
      }),
    refusal,
  );
  assert.throws(
    () => ordinaryWranglerEffectiveConfig({ ...known, preparedSha256: "f".repeat(64) }),
    refusal,
  );
  assert.throws(
    () =>
      ordinaryWranglerEffectiveConfig({
        ...known,
        priorVersionId: "22222222-2222-3333-4444-555555555555",
      }),
    refusal,
  );
});

test("previously present required names may not collide across ordinary binding mechanisms", () => {
  const metadata = (name: string) => [admin, model, { name, type: "secret_text" }];
  for (const [config, name] of [
    [original, "FORTIPI_CONFIG"],
    [original, "CONTROL_PLANE"],
    [original, "AI"],
    [{ ...original, worker_loaders: [{ binding: "LOADER" }] }, "LOADER"],
  ] as const) {
    assert.throws(() => ordinaryWranglerEffectiveConfig(input(config, metadata(name))), refusal);
  }
  const innerConflict = { ...original, ai: { binding: "CONTROL_PLANE" } };
  assert.throws(() => ordinaryWranglerEffectiveConfig(input(innerConflict)), refusal);
});

test("metadata refusal neither reads extra fields nor allows omission of required bindings", () => {
  let inspected = 0;
  const unsafe = {
    ...additional,
    get value() {
      inspected++;
      return "synthetic-extra-field";
    },
  };
  for (const bindings of [
    [admin, model, unsafe],
    [admin, { ...model, type: "plain_text" }],
    [admin, model, { name: "UNSUPPORTED-EXTRA", type: "secret_text" }],
    [admin, model, { ...additional, type: "secret_key" }],
    [model, additional],
  ])
    assert.throws(() => ordinaryWranglerEffectiveConfig(input(original, bindings)), refusal);
  assert.equal(inspected, 0);
  const result = ordinaryWranglerEffectiveConfig({
    ...input(original, [admin, additional]),
    requireModelOAuthKey: false,
  });
  assert.deepEqual(JSON.parse(result.effectiveJson).secrets, {
    required: ["EXISTING_EXTRA", "FORTIPI_ADMIN_TOKEN"],
  });
});
