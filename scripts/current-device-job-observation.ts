import assert from "node:assert/strict";
import type {
  CurrentDeviceJobContext,
  DeviceJobObservation,
  LoadedDeviceCandidate,
} from "./device-phase-artifacts.ts";
import {
  assertProducer,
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

export function assertCurrentDeviceJobObservation(
  value: unknown,
  loaded: LoadedDeviceCandidate,
  context: CurrentDeviceJobContext,
): DeviceJobObservation {
  const observation = object(value);
  exactKeys(observation, ["producer", "job", "checkedAt"]);
  const producer = object(observation.producer);
  assertProducer(producer);
  assert.equal(producer.runId, context.runId);
  assert.equal(producer.runAttempt, context.runAttempt);
  assert.equal(
    producer.workflowPath,
    context.job === "selection-recovery"
      ? ".github/workflows/selection-cleanup-recovery.yml"
      : ".github/workflows/deploy.yml",
  );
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
  assert.equal(context.repository, REPOSITORY);
  assert.equal(context.repositoryId, REPOSITORY_ID);
  assert.equal(context.sourceCommit, loaded.candidate.sourceCommit);
  return structuredClone(observation) as unknown as DeviceJobObservation;
}
