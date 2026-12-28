import assert from "node:assert/strict";
import { open, realpath } from "node:fs/promises";
import { resolve } from "node:path";
import type {
  CurrentDeviceJobContext,
  DeviceJobObservation,
  LoadedDeviceCandidate,
} from "./device-phase-artifacts.ts";
import {
  assertProducer,
  canonicalJson,
  freshness,
  integer,
  object,
  REPOSITORY,
  REPOSITORY_ID,
  string,
} from "./verify-release-gates.ts";

const jobNames = {
  initial: "initial-installed-deployment",
  a: "live-device-a",
  b: "live-device-b",
  cleanup: "live-device-cleanup",
  operate: "operate",
  "selection-recovery": "selection-cleanup-recovery",
} as const;

function exactKeys(value: Record<string, unknown>, keys: readonly string[]) {
  assert.deepEqual(Object.keys(value).sort(), [...keys].sort());
}

export async function readCurrentDeviceJobObservation(
  path: string,
  loaded: LoadedDeviceCandidate,
  context: CurrentDeviceJobContext,
): Promise<DeviceJobObservation> {
  assert.equal(resolve(path), path, "Current-job handoff path must be canonical");
  assert.equal(await realpath(path), path, "Current-job handoff must not traverse links");
  const handle = await open(path, "r");
  let bytes: Buffer;
  try {
    const stat = await handle.stat();
    assert.ok(stat.isFile() && stat.nlink === 1);
    assert.equal(stat.uid, process.getuid?.() ?? stat.uid, "Current-job handoff owner differs");
    assert.equal(stat.mode & 0o777, 0o600, "Current-job handoff mode differs");
    assert.ok(stat.size > 0 && stat.size <= 65_536, "Current-job handoff size differs");
    bytes = await handle.readFile();
  } finally {
    await handle.close();
  }
  const value = JSON.parse(bytes.toString("utf8"));
  assert.equal(
    bytes.toString("utf8"),
    `${canonicalJson(value)}\n`,
    "Noncanonical current-job handoff",
  );
  return assertCurrentDeviceJobObservation(value, loaded, context);
}

export function assertCurrentDeviceJobObservation(
  value: unknown,
  loaded: LoadedDeviceCandidate,
  context: CurrentDeviceJobContext,
): DeviceJobObservation {
  assert.equal(context.repository, REPOSITORY);
  assert.equal(context.repositoryId, REPOSITORY_ID);
  assert.equal(context.ref, "refs/heads/main");
  assert.equal(context.event, "workflow_dispatch");
  const workflowPath =
    context.job === "selection-recovery"
      ? ".github/workflows/selection-cleanup-recovery.yml"
      : ".github/workflows/deploy.yml";
  assert.equal(context.workflowRef, `${REPOSITORY}/${workflowPath}@refs/heads/main`);
  assert.equal(context.runnerEnvironment, "github-hosted");
  assert.equal(context.runnerOs, "Linux");
  assert.ok(
    context.operation === "deploy" ||
      context.operation === "verify" ||
      context.operation === "recover",
  );
  const observation = object(value);
  exactKeys(observation, ["producer", "job", "checkedAt"]);
  const producer = object(observation.producer);
  assertProducer(producer);
  assert.equal(producer.runId, context.runId);
  assert.equal(producer.runAttempt, context.runAttempt);
  assert.equal(producer.workflowPath, workflowPath);
  const job = object(observation.job);
  exactKeys(job, ["id", "name", "runnerId", "runnerName", "labels", "startedAt", "completedAt"]);
  integer(job.id);
  integer(job.runnerId);
  assert.equal(job.name, jobNames[context.job]);
  assert.equal(job.runnerName, context.runnerName);
  assert.ok(
    Array.isArray(job.labels) &&
      job.labels.includes("ubuntu-24.04") &&
      !job.labels.includes("self-hosted"),
  );
  assert.match(string(job.startedAt), /^\d{4}-\d{2}-\d{2}T/);
  assert.equal(job.completedAt, null);
  freshness(string(observation.checkedAt), 0.25);
  assert.equal(context.sourceCommit, loaded.candidate.sourceCommit);
  return structuredClone(observation) as unknown as DeviceJobObservation;
}
