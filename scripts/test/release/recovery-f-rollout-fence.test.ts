import assert from "node:assert/strict";
import test from "node:test";
import {
  matchesRecoveryFRollout,
  type RecoveryFRolloutFenceInput,
} from "../../recovery-f-rollout-fence.ts";

const route = "/workers/scripts/test-worker/deployments";
const scope = {
  candidateSha256: "1".repeat(64),
  accountBindingSha256: "2".repeat(64),
  workerName: "test-worker",
};
const targets = { a: "a".repeat(64), b: "b".repeat(64), f: "f".repeat(64) };
const phases = ["a", "b", "f"] as const;
function id(n: number) {
  return `00000000-0000-0000-0000-${String(n).padStart(12, "0")}`;
}
function phase(targetSha256: string, version: number, deployment: number) {
  return { ...scope, targetSha256, workerVersionId: id(version), deploymentId: id(deployment) };
}
const a = phase(targets.a, 101, 201);
const b = phase(targets.b, 102, 202);
const f = phase(targets.f, 103, 203);
const prelaunch = {
  phase: "b",
  context: { ...scope, targets: { b: targets.b } },
  observed: { b },
} as const;
const publication = {
  phase: "f",
  context: { ...scope, targets },
  observed: { a, b, f },
} as const;
function rollout({ workerVersionId, deploymentId }: typeof b) {
  return {
    id: deploymentId,
    strategy: "percentage",
    versions: [{ version_id: workerVersionId, percentage: 100 }],
  };
}
async function check(
  input: RecoveryFRolloutFenceInput,
  result: unknown,
  expected: boolean,
  label: string,
  { reads = 1, accountBindingSha256 = scope.accountBindingSha256 } = {},
) {
  const requested: string[] = [];
  const matched = await matchesRecoveryFRollout(input, {
    accountBindingSha256,
    async read(path) {
      requested.push(path);
      return result;
    },
  });
  assert.equal(matched, expected, label);
  assert.deepEqual(requested, reads === 1 ? [route] : [], label);
}

test("B and F each observe exactly one fixed read with their own target and paired IDs", async () => {
  await check(prelaunch, { deployments: [rollout(b), rollout(a)] }, true, "B");
  // An unrelated historical deployment can share a version with the active one.
  await check(
    publication,
    { deployments: [rollout(f), rollout({ ...f, deploymentId: id(204) }), rollout(b), rollout(a)] },
    true,
    "F with distinct A/B/F target digests",
  );
  await check(publication, { deployments: [rollout(f)] }, true, "F reobservation");
});

test("active rollout must match both IDs independently, not an exact historical row", async () => {
  for (const [input, expected] of [
    [prelaunch, b],
    [publication, f],
  ] as const) {
    for (const key of ["workerVersionId", "deploymentId"] as const) {
      const drifted = rollout({ ...expected, [key]: id(900) });
      await check(input, { deployments: [drifted] }, false, `${input.phase} ${key}`);
    }
    const other = input.phase === "b" ? f : b;
    await check(
      input,
      { deployments: [rollout(other), rollout(expected)] },
      false,
      `${input.phase} matches only history`,
    );
  }
});

test("wrong candidate, account, worker or per-phase target refuses before reading", async () => {
  const other = {
    candidateSha256: "3".repeat(64),
    accountBindingSha256: "4".repeat(64),
    workerName: "other-worker",
    targetSha256: targets.a,
  };
  for (const [key, value] of Object.entries(other)) {
    // B must not inherit A's target binding.
    await check(
      { ...prelaunch, observed: { b: { ...b, [key]: value } } },
      { deployments: [rollout(b)] },
      false,
      `prelaunch ${key}`,
      { reads: 0 },
    );
    for (const phase of phases) {
      const observed = publication.observed[phase];
      await check(
        {
          ...publication,
          observed: {
            ...publication.observed,
            [phase]: {
              ...observed,
              [key]: key === "targetSha256" ? targets[phase === "a" ? "b" : "a"] : value,
            },
          },
        },
        { deployments: [rollout(f)] },
        false,
        `publication ${phase} ${key}`,
        { reads: 0 },
      );
    }
  }
  await check(prelaunch, { deployments: [rollout(b)] }, false, "foreign provider account", {
    reads: 0,
    accountBindingSha256: other.accountBindingSha256,
  });
  const workerName = "test-worker/versions";
  await check(
    {
      ...prelaunch,
      context: { ...prelaunch.context, workerName },
      observed: { b: { ...b, workerName } },
    },
    { deployments: [rollout(b)] },
    false,
    "invalid route even when phase and context agree",
    { reads: 0 },
  );
});

test("publication refuses each earlier version or deployment ID reuse independently", async () => {
  for (const [earlier, later] of [
    ["a", "b"],
    ["a", "f"],
    ["b", "f"],
  ] as const) {
    for (const key of ["workerVersionId", "deploymentId"] as const) {
      const observations = publication.observed;
      const observed = {
        ...observations,
        [later]: { ...observations[later], [key]: observations[earlier][key] },
      };
      await check(
        { ...publication, observed },
        { deployments: [rollout(observed.f)] },
        false,
        `${later} reuses ${earlier} ${key}`,
        { reads: 0 },
      );
    }
  }
});

test("incomplete, split, duplicate or over-bound provider observations do not qualify", async () => {
  const single = rollout(b);
  const cases = {
    missing: undefined,
    "missing deployments": {},
    "empty history": { deployments: [] },
    "missing deployment ID": { deployments: [{ ...single, id: undefined }] },
    "missing version ID": { deployments: [{ ...single, versions: [{ percentage: 100 }] }] },
    "empty versions": { deployments: [{ ...single, versions: [] }] },
    "wrong strategy": { deployments: [{ ...single, strategy: "unknown" }] },
    "not 100 percent": {
      deployments: [{ ...single, versions: [{ version_id: b.workerVersionId, percentage: 99 }] }],
    },
    split: {
      deployments: [
        {
          ...single,
          versions: [
            { version_id: b.workerVersionId, percentage: 90 },
            { version_id: a.workerVersionId, percentage: 10 },
          ],
        },
      ],
    },
    "duplicate version rows": {
      deployments: [{ ...single, versions: [...single.versions, ...single.versions] }],
    },
    "duplicate active deployment": { deployments: [single, single] },
    "over-bound history": {
      deployments: [
        single,
        ...Array.from({ length: 999 }, (_, index) =>
          rollout({ ...a, deploymentId: id(index + 1000) }),
        ),
      ],
    },
  };
  for (const [label, result] of Object.entries(cases)) await check(prelaunch, result, false, label);
});

test("the whole unwrapped rollout result is bounded without envelope fallback", async () => {
  const deployments = [rollout(b)];
  const original = {
    ...Object.fromEntries(Array.from({ length: 127 }, (_, index) => [`field${index}`, index])),
    deployments,
  };
  await check(prelaunch, original, true, "128 own fields");
  await check(prelaunch, { ...original, extra: true }, false, "129 own fields");
  await check(prelaunch, { success: true, result: { deployments } }, false, "wrapped result");
  await check(
    prelaunch,
    { deployments: [], success: true, result: { deployments } },
    false,
    "valid envelope cannot override invalid unwrapped result",
  );
});

test("the expected pair is pinned before awaiting the observation", async () => {
  const observed = { ...b };
  const newVersion = id(904);
  const paths: string[] = [];
  const success = await matchesRecoveryFRollout(
    { ...prelaunch, observed: { b: observed } },
    {
      accountBindingSha256: scope.accountBindingSha256,
      async read(path) {
        paths.push(path);
        observed.workerVersionId = newVersion;
        return { deployments: [rollout(observed)] };
      },
    },
  );
  assert.equal(success, false);
  assert.deepEqual(paths, [route]);
});

test("a failed provider read is not retried or treated as an observation", async () => {
  const paths: string[] = [];
  const error = new Error("synthetic read unavailable");
  await assert.rejects(
    matchesRecoveryFRollout(publication, {
      accountBindingSha256: scope.accountBindingSha256,
      async read(path) {
        paths.push(path);
        throw error;
      },
    }),
    error,
  );
  assert.deepEqual(paths, [route]);
});
