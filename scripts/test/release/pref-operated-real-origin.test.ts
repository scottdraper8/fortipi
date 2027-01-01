import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import test from "node:test";
import { fileURLToPath } from "node:url";

const entry = new URL("./pref-operated-real-origin-linux.ts", import.meta.url);
const repository = fileURLToPath(new URL("../../../", import.meta.url));
function inertNode(args: readonly string[]) {
  return spawnSync(process.execPath, ["--permission", `--allow-fs-read=${repository}`, ...args], {
    env: {},
    timeout: 5_000,
    maxBuffer: 4_096,
    encoding: "utf8",
  });
}

test("operated origin module import is inert without network, writes or child permission", () => {
  const result = inertNode([
    "--input-type=module",
    "--eval",
    `await import(${JSON.stringify(entry.href)})`,
  ]);
  assert.equal(result.error, undefined);
  assert.equal(result.status, 0);
  assert.equal(result.stdout, "");
  assert.equal(result.stderr, "");
});

function assertAdmissionRefusal(args: string[]) {
  const result = inertNode([fileURLToPath(entry), ...args]);
  assert.equal(result.error, undefined);
  assert.equal(result.status, 1);
  assert.equal(result.stdout, "");
  assert.equal(result.stderr, "Operated Workers HTTPS fixture refused: admission\n");
}

test("operated origin command without launcher arguments emits no receipt", () => {
  assertAdmissionRefusal([]);
});

test("operated origin admission refuses an otherwise well-formed command on Darwin", {
  skip: process.platform !== "darwin",
}, () => {
  assertAdmissionRefusal(["namespace", String(process.pid)]);
});
