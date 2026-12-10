import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { resolve } from "node:path";
import test from "node:test";
import {
  assertWorkerdCompatibilityFlags,
  assertWorkerdSecurityPolicy,
  verifyWorkerdSecurity,
} from "./workerd-security.ts";

const root = resolve(import.meta.dirname, "..");

interface MutablePolicy {
  installed: { nativePackageIntegrities: Record<string, string> };
  exposure: { productStartsLocalRuntime: boolean };
  advisories: Record<
    string,
    {
      providerDeploymentStatement: boolean;
      publicProof: string;
      requiredV2FixCommits: string[];
    }
  >;
}

async function policy(): Promise<MutablePolicy> {
  return JSON.parse(
    await readFile(resolve(root, "apps/worker/workerd-security.json"), "utf8"),
  ) as MutablePolicy;
}

function advisory(value: MutablePolicy, id: string) {
  const record = value.advisories[id];
  assert.ok(record);
  return record;
}

test("workerd policy binds exact identities, dispositions and public proofs", async () => {
  const original = await policy();
  assertWorkerdSecurityPolicy(original);
  await verifyWorkerdSecurity(root);
  const mutations: ((value: MutablePolicy) => void)[] = [
    (value) => {
      value.installed.nativePackageIntegrities["@cloudflare/workerd-linux-64"] = "sha512-wrong";
    },
    (value) => {
      advisory(value, "GHSA-4595-5542-72c5").providerDeploymentStatement = true;
    },
    (value) => {
      advisory(value, "GHSA-6gc6-qj5v-2x7h").publicProof = "unspecified";
    },
    (value) => {
      advisory(value, "GHSA-6gc6-qj5v-2x7h").requiredV2FixCommits.pop();
    },
    (value) => {
      value.exposure.productStartsLocalRuntime = true;
    },
  ];
  for (const mutate of mutations) {
    const changed = structuredClone(original);
    mutate(changed);
    assert.throws(() => assertWorkerdSecurityPolicy(changed));
  }
});

test("workerd compatibility flags fail closed", () => {
  assertWorkerdCompatibilityFlags([
    "nodejs_compat",
    "enable_request_signal",
    "request_signal_passthrough",
    "no_web_socket_compression",
  ]);
  for (const flags of [
    ["nodejs_compat"],
    ["nodejs_compat", "web_socket_compression", "no_web_socket_compression"],
    ["nodejs_compat", "no_web_socket_compression", "no_web_socket_compression"],
  ])
    assert.throws(() => assertWorkerdCompatibilityFlags(flags));
});
