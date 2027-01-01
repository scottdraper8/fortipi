import assert from "node:assert/strict";
import test from "node:test";
import {
  matchesOrdinaryProviderBeforeLaunch,
  ordinarySecretMetadataSha256,
} from "../../ordinary-last-provider-read.ts";

const scope = {
  workerName: "fixture-worker",
  candidateSha256: "c".repeat(64),
  accountBindingSha256: "a".repeat(64),
};
const b = {
  ...scope,
  targetSha256: "b".repeat(64),
  workerVersionId: "11111111-2222-3333-4444-555555555555",
  deploymentId: "22222222-3333-4444-5555-666666666666",
};
const versionPath = `/workers/scripts/${scope.workerName}/versions/${b.workerVersionId}`;
const rolloutPath = `/workers/scripts/${scope.workerName}/deployments`;
const admin = { name: "FORTIPI_ADMIN_TOKEN", type: "secret_text" };
const model = { name: "FORTIPI_MODEL_AUTH_KEY", type: "secret_text" };
const extra = { name: "EXISTING", type: "secret_text" };
const prior = { id: b.workerVersionId, resources: { bindings: [admin, model, extra] } };
const secretMetadataSha256 = ordinarySecretMetadataSha256(prior, b.workerVersionId, true);
assert.ok(secretMetadataSha256);
const fixture = {
  fence: { phase: "b", context: { ...scope, targets: { b: b.targetSha256 } }, observed: { b } },
  slot: "production",
  requireModelOAuthKey: true,
  secretMetadataSha256,
} as const;
const active = {
  id: b.deploymentId,
  strategy: "percentage",
  versions: [{ version_id: b.workerVersionId, percentage: 100 }],
};

test("read exact prior bindings before the exact final unsplit B observation", async () => {
  const paths: string[] = [];
  const ok = await matchesOrdinaryProviderBeforeLaunch(fixture, {
    accountBindingSha256: scope.accountBindingSha256,
    slot: "production",
    async read(path) {
      paths.push(path);
      if (path === versionPath)
        return { id: prior.id, resources: { bindings: [extra, admin, model] } };
      return { deployments: [active] };
    },
  });
  assert.equal(ok, true);
  assert.deepEqual(paths, [versionPath, rolloutPath]);
});

test("wrong slot, scope or phase target makes no provider request", async () => {
  const changed = [
    { ...fixture, slot: "paid-validation" as const },
    { ...fixture, secretMetadataSha256: "not-a-digest" },
    {
      ...fixture,
      fence: {
        ...fixture.fence,
        context: { ...fixture.fence.context, workerName: "other-worker" },
      },
    },
    {
      ...fixture,
      fence: {
        ...fixture.fence,
        context: { ...fixture.fence.context, accountBindingSha256: "d".repeat(64) },
      },
    },
    {
      ...fixture,
      fence: {
        ...fixture.fence,
        context: { ...fixture.fence.context, candidateSha256: "d".repeat(64) },
      },
    },
    {
      ...fixture,
      fence: {
        ...fixture.fence,
        context: { ...fixture.fence.context, targets: { b: "d".repeat(64) } },
      },
    },
  ];
  let reads = 0;
  for (const input of changed) {
    assert.equal(
      await matchesOrdinaryProviderBeforeLaunch(input, {
        slot: "production",
        accountBindingSha256: scope.accountBindingSha256,
        async read() {
          reads++;
          return undefined;
        },
      }),
      false,
    );
  }
  assert.equal(reads, 0);
});

test("missing, changed or malformed current binding metadata never reaches the last rollout read", async () => {
  for (const current of [
    { ...prior, id: b.deploymentId },
    { ...prior, resources: { bindings: [admin, model] } },
    { ...prior, resources: { bindings: [admin, model, { name: "RENAMED", type: "secret_text" }] } },
    { ...prior, resources: { bindings: [admin, { ...model, type: "plain_text" }, extra] } },
    {
      ...prior,
      resources: { bindings: [admin, { ...model, value: "synthetic-disallowed" }, extra] },
    },
  ]) {
    const paths: string[] = [];
    assert.equal(
      await matchesOrdinaryProviderBeforeLaunch(fixture, {
        slot: "production",
        accountBindingSha256: scope.accountBindingSha256,
        async read(path) {
          paths.push(path);
          return current;
        },
      }),
      false,
    );
    assert.deepEqual(paths, [versionPath]);
  }
});

test("split, duplicate, moved or unavailable active B never succeeds after valid metadata", async () => {
  for (const rollout of [
    { deployments: [active, active] },
    { deployments: [{ ...active, id: b.workerVersionId }, active] },
    { deployments: [{ ...active, versions: [{ version_id: b.deploymentId, percentage: 100 }] }] },
    { deployments: [{ ...active, versions: [{ version_id: b.workerVersionId, percentage: 90 }] }] },
    undefined,
  ]) {
    const paths: string[] = [];
    assert.equal(
      await matchesOrdinaryProviderBeforeLaunch(fixture, {
        slot: "production",
        accountBindingSha256: scope.accountBindingSha256,
        async read(path) {
          paths.push(path);
          if (path === versionPath) return prior;
          if (!rollout) throw new Error("Synthetic unavailable rollout");
          return rollout;
        },
      }),
      false,
    );
    assert.deepEqual(paths, [versionPath, rolloutPath]);
  }
});
