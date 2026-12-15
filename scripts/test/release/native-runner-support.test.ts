import assert from "node:assert/strict";
import test from "node:test";
import {
  isLatestNativeRunner,
  latestNativeRunners,
  nativeRunnerLabel,
  nativeRunnerRange,
} from "../../native-runner-support.ts";

test("native support range is conservative, complete and explicitly latest", () => {
  assert.deepEqual(nativeRunnerRange, [
    "ubuntu-24.04",
    "ubuntu-26.04",
    "macos-15",
    "macos-26",
    "windows-2022",
    "windows-2025",
  ]);
  assert.deepEqual(latestNativeRunners, ["ubuntu-26.04", "macos-26", "windows-2025"]);
  assert.deepEqual(nativeRunnerRange.filter(isLatestNativeRunner), [...latestNativeRunners]);
});

test("native runner labels must match the actual platform", () => {
  assert.equal(nativeRunnerLabel("ubuntu-24.04", "linux"), "ubuntu-24.04");
  assert.equal(nativeRunnerLabel("ubuntu-26.04", "linux"), "ubuntu-26.04");
  assert.equal(nativeRunnerLabel("macos-15", "darwin"), "macos-15");
  assert.equal(nativeRunnerLabel("macos-26", "darwin"), "macos-26");
  assert.equal(nativeRunnerLabel("windows-2022", "win32"), "windows-2022");
  assert.equal(nativeRunnerLabel("windows-2025", "win32"), "windows-2025");
  for (const [label, platform] of [
    ["macos-26", "linux"],
    ["windows-2025", "darwin"],
    ["ubuntu-latest", "linux"],
    [undefined, "win32"],
  ] as const)
    assert.throws(() => nativeRunnerLabel(label, platform));
});
