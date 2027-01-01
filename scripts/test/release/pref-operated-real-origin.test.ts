import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { lstat, mkdtemp, readFile, realpath, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  assertAdminBudget,
  probeArguments,
  procParent,
  revokeOnce,
  verifyProbeChain,
} from "./pref-operated-real-origin-linux.ts";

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

test("operated hosts fixture is created exclusively at 0644 under umask 077", async () => {
  const directory = await mkdtemp(join(await realpath(tmpdir()), "fortipi-inert-hosts-"));
  try {
    const hosts = join(directory, "hosts-fixture");
    const result = inertNode([
      `--allow-fs-write=${directory}`,
      "--input-type=module",
      "--eval",
      `const { writeOperatedHosts } = await import(${JSON.stringify(entry.href)});
      process.umask(0o077);
      await writeOperatedHosts(${JSON.stringify(hosts)});
      try {
        await writeOperatedHosts(${JSON.stringify(hosts)});
        process.exitCode = 1;
      } catch (error) {
        if (error.code !== "EEXIST") throw error;
      }`,
    ]);
    assert.equal(result.error, undefined);
    assert.equal(result.status, 0);
    assert.equal(result.stdout, "");
    assert.equal(result.stderr, "");
    assert.equal((await lstat(hosts)).mode & 0o7777, 0o644);
    assert.equal(
      await readFile(hosts, "utf8"),
      "127.0.0.1 localhost fortipi-selection-proof.example.workers.dev\n",
    );
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test("proc status ancestry rejects mismatched or missing namespace coordinates", () => {
  const outer = "Pid:\t501\nPPid:\t500\nNSpid:\t501\t2\n";
  const inner = "Pid:\t2\nPPid:\t1\nNSpid:\t2\n";
  assert.equal(procParent(outer, 501, [501, 2]), 500);
  assert.equal(procParent(inner, 2), 1);
  assert.throws(() => procParent(outer, 501));
  assert.throws(() => procParent(outer, 501, [501, 1]));
  assert.throws(() => procParent(inner, 501, [501, 2]));
  assert.throws(() => procParent("Pid:\t501\nPPid:\t500\n", 501));
});

test("probe ancestry requires the same Tini and watchdog chain in both proc views", async () => {
  const status = (name: string, pid: number, parent: number, nestedPid?: number) =>
    `Name:\t${name}\nPid:\t${pid}\nPPid:\t${parent}\nNSpid:\t${pid}${nestedPid === undefined ? "" : `\t${nestedPid}`}\n`;
  const snapshot = {
    "inner/3": status("node", 3, 2),
    "inner/2": status("timeout", 2, 1),
    "inner/1": status("tini", 1, 0),
    "outer/505": status("node", 505, 504, 3),
    "outer/504": status("timeout", 504, 503, 2),
    "outer/503": status("tini", 503, 502, 1),
    "outer/502": status("unshare", 502, 501),
    "outer/501": status("node", 501, 500),
  };
  const coords = { probe: 3, watchdog: 2, outerProbe: 505, namespaceParent: 501 };
  const check = (rows: Record<string, string>, ids = coords) =>
    verifyProbeChain(ids, async (view, pid) => {
      const row = rows[`${view}/${pid}`];
      assert.ok(row);
      return row;
    });
  assert.equal(await check(snapshot), 500);
  await assert.rejects(check(snapshot, { ...coords, watchdog: 1 }), { code: "ERR_ASSERTION" });
  for (const [key, wrongRow] of [
    ["inner/1", status("timeout", 1, 0)],
    ["inner/2", status("timeout", 2, 0)],
    ["outer/505", status("node", 505, 503, 3)],
    ["outer/504", status("timeout", 504, 503, 4)],
    ["outer/503", status("tini", 503, 502, 2)],
    ["outer/502", status("unshare", 502, 500)],
  ] as const) {
    await assert.rejects(check({ ...snapshot, [key]: wrongRow }), { code: "ERR_ASSERTION" }, key);
  }
});

test("Linux launcher keeps Tini at PID 1 above the hard watchdog and privilege drop", () => {
  // Static wiring check only; no privilege, Linux command, or process teardown is exercised.
  assert.deepEqual(probeArguments(["inert"]), [
    "--pid",
    "--fork",
    "--kill-child",
    "--mount-proc",
    "/usr/bin/tini",
    "--",
    "/usr/bin/timeout",
    "--foreground",
    "--signal=KILL",
    "180s",
    "/usr/bin/setpriv",
    "inert",
  ]);
});

test("the fixed admin schedule reserves both revocations and the client readback", () => {
  assert.doesNotThrow(() => assertAdminBudget(30));
  assert.throws(() => assertAdminBudget(29));
});

test("cleanup does not repeat a revoke with an ambiguous outcome", async () => {
  const calls: string[] = [];
  const failure = new Error("Inert transport lost the response");
  const credential = { credentialId: "fixture-only", generation: 1, grantVersion: 1 };
  await assert.rejects(
    revokeOnce(
      {
        async callObservedRevocation(input) {
          calls.push(input.operationId);
          throw failure;
        },
        readRevocationObservation() {
          assert.fail("An ambiguous send has no receipt to read");
        },
        async call() {
          assert.fail("An ambiguous send has no operation to query");
        },
      },
      credential,
      true,
    ),
    (error) => error === failure,
  );
  assert.deepEqual(calls, ["revokeCredential"]);
});
