import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { canonicalJson } from "../packages/fortipi-contract/dist/index.js";
import { projectOrdinarySecretMetadata } from "./deployment-observation.ts";

const maximumConfigBytes = 1_048_576;
const namePattern = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/;
const preparedKeys = new Set([
  "name",
  "main",
  "compatibility_date",
  "compatibility_flags",
  "workers_dev",
  "durable_objects",
  "migrations",
  "ai",
  "rules",
  "find_additional_modules",
  "observability",
  "limits",
  "no_bundle",
  "vars",
  "worker_loaders",
  "containers",
]);
const digest = (bytes: string) => createHash("sha256").update(bytes).digest("hex");

function jsonObject(value: unknown): Record<string, unknown> {
  assert.ok(value && typeof value === "object" && !Array.isArray(value));
  return value as Record<string, unknown>;
}

function configuredBindingNames(config: Record<string, unknown>): Set<string> {
  const names = new Set<string>();
  function add(name: unknown) {
    assert.ok(typeof name === "string" && namePattern.test(name) && !names.has(name));
    names.add(name);
  }
  const vars = jsonObject(config.vars);
  jsonObject(vars.FORTIPI_CONFIG);
  for (const name of Object.keys(vars)) {
    assert.ok(name === "FORTIPI_CONFIG" || name === "FORTIPI_ALLOWED_ORIGINS");
    add(name);
  }
  const bindings = jsonObject(config.durable_objects).bindings;
  assert.ok(Array.isArray(bindings) && bindings.length > 0 && bindings.length <= 4);
  for (const binding of bindings) add(jsonObject(binding).name);
  if (config.ai !== undefined) add(jsonObject(config.ai).binding);
  if (config.worker_loaders !== undefined) {
    assert.ok(Array.isArray(config.worker_loaders) && config.worker_loaders.length === 1);
    add(jsonObject(config.worker_loaders[0]).binding);
  }
  return names;
}

/** Project an already authenticated prepared config without changing its original bytes. */
export function ordinaryWranglerEffectiveConfig(input: {
  preparedJson: string;
  preparedSha256: string;
  workerName: string;
  priorVersionId: string;
  priorVersion: unknown;
  requireModelOAuthKey: boolean;
}): Readonly<{ effectiveJson: string; effectiveSha256: string; preparedSha256: string }> {
  try {
    const { preparedJson, preparedSha256, workerName } = input;
    assert.ok(
      typeof preparedJson === "string" &&
        Buffer.byteLength(preparedJson) <= maximumConfigBytes &&
        digest(preparedJson) === preparedSha256,
    );
    const config = jsonObject(JSON.parse(preparedJson));
    assert.equal(preparedJson, `${canonicalJson(config)}\n`);
    assert.ok(Object.keys(config).every((key) => preparedKeys.has(key)));
    assert.ok(typeof workerName === "string" && /^[a-z0-9][a-z0-9-]{0,62}$/.test(workerName));
    assert.equal(config.name, workerName);
    assert.equal(config.main, "./assets/worker/index.js");
    assert.equal(config.workers_dev, true);
    assert.ok(Array.isArray(config.migrations) && config.migrations.length > 0);
    const existing = projectOrdinarySecretMetadata(
      input.priorVersion,
      input.priorVersionId,
      input.requireModelOAuthKey,
    );
    assert.ok(existing);
    const configured = configuredBindingNames(config);
    const required = existing.map(({ name }) => {
      assert.ok(namePattern.test(name) && !configured.has(name));
      return name;
    });
    const effectiveJson = `${canonicalJson({ ...config, secrets: { required } })}\n`;
    assert.ok(Buffer.byteLength(effectiveJson) <= maximumConfigBytes);
    return Object.freeze({ effectiveJson, effectiveSha256: digest(effectiveJson), preparedSha256 });
  } catch {
    throw new Error("Ordinary Worker effective config refused");
  }
}
