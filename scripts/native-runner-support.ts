import assert from "node:assert/strict";

export const nativeRunnerRange = [
  "ubuntu-24.04",
  "ubuntu-26.04",
  "macos-15",
  "macos-26",
  "windows-2022",
  "windows-2025",
] as const;

export const latestNativeRunners = ["ubuntu-26.04", "macos-26", "windows-2025"] as const;

export type NativeRunnerLabel = (typeof nativeRunnerRange)[number];

export interface NativeJobReference {
  schemaVersion: 1;
  runId: number;
  runAttempt: number;
  sourceCommit: string;
  candidateSha256: string;
  jobId: number;
  runnerId: number;
  runnerName: string;
  label: NativeRunnerLabel;
  startedAt: string;
}

const platformRunners: Partial<Record<NodeJS.Platform, readonly NativeRunnerLabel[]>> = {
  darwin: ["macos-15", "macos-26"],
  linux: ["ubuntu-24.04", "ubuntu-26.04"],
  win32: ["windows-2022", "windows-2025"],
};

export function nativeRunnerLabel(
  value = process.env.FORTIPI_NATIVE_RUNNER_LABEL,
  platform = process.platform,
): NativeRunnerLabel {
  assert.ok(typeof value === "string", "Native runner label is required");
  const allowed = platformRunners[platform];
  assert.ok(allowed?.includes(value as NativeRunnerLabel), "Native runner label does not match OS");
  return value as NativeRunnerLabel;
}

export function isLatestNativeRunner(label: NativeRunnerLabel): boolean {
  return latestNativeRunners.includes(label as (typeof latestNativeRunners)[number]);
}
