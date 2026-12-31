import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { once } from "node:events";
import {
  chmod,
  link,
  lstat,
  mkdir,
  mkdtemp,
  readdir,
  readFile,
  realpath,
  rename,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { createServer } from "node:https";
import { tmpdir } from "node:os";
import { dirname, resolve } from "node:path";
import { performance } from "node:perf_hooks";
import { type TestContext, test } from "node:test";
import type { TLSSocket } from "node:tls";
import { FortiPiClient } from "../../../packages/fortipi-client/dist/node.js";
import { protocol } from "../../../packages/fortipi-client/test/fixtures/wire.ts";
import {
  type CommitReceipt,
  manifestDigest,
  type WorkspaceBinding,
  type WorkspaceOperationLease,
} from "../../../packages/fortipi-contract/dist/index.js";
import { syntheticWorkersHostname } from "../../../tests/clients/fixture-tls.ts";
import { emptySelectionScope } from "../../../tests/clients/live-selection-tools.ts";
import { RoleContext } from "../../../tests/clients/roles.ts";
import {
  assertLocalSelectionCleanupIntentReadback,
  assertSelectionOwnership,
  captureFileSelectionCleanupRevocations,
  captureFileSelectionStaleExecutor,
  captureFileSelectionWriterReadbacks,
  captureFileSelectionWriterSettlement,
  createSelectionOwnership,
  fileSelectionJournal,
  persistFileSelectionCleanupIntent,
  persistFileSelectionStaleExecutorIntent,
  publishNotes,
  readFileSelectionNativeSettlement,
  readFileSelectionWriterReleases,
  readFileSelectionWriterSettlement,
  SelectionJournal,
  type SelectionOwnership,
  type SelectionStage,
  selectionTarget,
} from "../../live-selection-evidence.ts";
import {
  releaseWorkspaceRequestId,
  type SelectionWorkspaceLedger,
} from "../../release-resource-identities.ts";
import type { TargetDescriptor } from "../../target-descriptor.ts";
import {
  canonicalJson,
  type DeploymentIdentity,
  object,
  saveJson,
  sha256,
} from "../../verify-release-gates.ts";
import { candidate } from "./fixtures.ts";
import { assertIsolatedSyntheticOrigin } from "./synthetic-workers-origin-linux.ts";

const refusal = { name: "Error", message: "Local selection cleanup intent readback refused" };
const posix = { skip: process.getuid === undefined && "requires POSIX ownership and modes" };
const checkedAt = "2026-12-28T12:04:00.000Z";
const cleanupIntentAt = "2026-12-28T12:03:00.000Z";
const aIntentAt = "2026-12-28T12:00:00.000Z";
const aObservedAt = "2026-12-28T12:00:10.000Z";
const bIntentAt = "2026-12-28T12:00:20.000Z";
const bObservedAt = "2026-12-28T12:00:30.000Z";
const createdAt = "2026-12-28T12:01:00.000Z";

async function snapshot(origin?: string) {
  const operator = JSON.parse(
    await readFile(
      new URL(
        "../../../packages/fortipi-cli/templates/operator-config.example.json",
        import.meta.url,
      ),
      "utf8",
    ),
  );
  if (origin) operator.deployment.origin = origin;
  operator.runtime.routing = { kind: "prefer-local", targetIds: [] };
  const c = candidate();
  const owned = createSelectionOwnership(
    {
      loaded: { candidate: c, hash: sha256("candidate fixture") },
      target: {
        schemaVersion: 1,
        backend: "free",
        accountBindingSha256: sha256("account fixture"),
        operator,
      },
      job: {
        producer: {
          workflowPath: ".github/workflows/deploy.yml",
          workflowSha256: sha256("workflow fixture"),
          workflowId: 11,
          runId: 12,
          runAttempt: 2,
        },
        job: {
          id: 13,
          name: "initial-installed-deployment",
          runnerId: 14,
          runnerName: "fixture",
          labels: ["ubuntu-24.04"],
          startedAt: createdAt,
          completedAt: null,
        },
        checkedAt,
      },
    },
    ["selection-a", "selection-b"],
  );
  const { body } = owned;
  const deployment = (
    target: TargetDescriptor,
    phase: "a" | "b" | "f",
    observedAt: string,
  ): DeploymentIdentity => {
    const runtime = object(object(target.operator).runtime);
    const id = (variant: string) =>
      `${phase.repeat(8)}-${phase.repeat(4)}-4${phase.repeat(3)}-${variant}${phase.repeat(3)}-${phase.repeat(12)}`;
    return {
      schemaVersion: 1,
      sourceCommit: c.sourceCommit,
      candidateSha256: owned.candidateSha256,
      accountBindingSha256: body.reviewedTarget.accountBindingSha256,
      slot: "production",
      workerName: operator.deployment.name,
      origin: operator.deployment.origin,
      workerVersionId: id("8"),
      deploymentId: id("9"),
      versions: [{ versionId: id("8"), percentage: 100 }],
      configSha256: sha256(`config ${phase}`),
      runtimeConfigSha256: sha256(canonicalJson(runtime)),
      assetManifestSha256: c.assetManifestSha256,
      publicConfigurationVersion: Number(runtime.version),
      capabilities: { plan: "free", loaders: false, containers: false },
      backend: "free",
      imageDigest: null,
      checkedAt: observedAt,
    };
  };
  const targetA = selectionTarget(body.reviewedTarget, body.executorIds);
  const targetB = selectionTarget(body.reviewedTarget, body.executorIds.toReversed());
  const phaseB = deployment(targetB, "b", bObservedAt);
  owned.checkedAt = checkedAt;
  body.createdAt = Date.parse(createdAt);
  body.setupStage = "phase-f-rollout";
  body.setupCase = null;
  body.setupStep = "enter-stage";
  body.cleanupIntentAt = cleanupIntentAt;
  body.nativeClosure = "running";
  body.issuanceDeployment = structuredClone(phaseB);
  body.phases.push(
    {
      phase: "a",
      target: targetA,
      intentAt: aIntentAt,
      deployment: deployment(targetA, "a", aObservedAt),
    },
    {
      phase: "b",
      target: targetB,
      intentAt: bIntentAt,
      deployment: phaseB,
    },
  );
  const peer = body.roles.find((row) => row.name === "peer-b");
  assert.ok(peer);
  peer.issuance = "known";
  peer.credential = { credentialId: "fixture-peer-b", generation: 1, grantVersion: 1 };
  peer.mint = {
    requestId: peer.mintRequestId,
    role: "executor",
    executorId: body.executorIds[1],
    expiresAt: body.createdAt + 55 * 60_000,
    grants: [
      {
        grantId: "fixture-grant",
        version: 1,
        resources: { ...emptySelectionScope(), executorIds: [body.executorIds[1]] },
      },
    ],
  };
  peer.mintSha256 = sha256(canonicalJson(peer.mint));
  assertSelectionOwnership(owned);
  return { owned, deployment, peer };
}

function addCleanupCoordinates(
  owned: SelectionOwnership,
  name: "preferred-a" | "stale-executor" = "preferred-a",
) {
  const { body } = owned;
  const agentId = "fixture-agent";
  const workspaceId = "fixture-workspace";
  const conversationId = `fixture-${name}`;
  body.agentId = agentId;
  body.workspaceId = workspaceId;
  body.conversations[name] = conversationId;
  const issuedClient = (roleName: string) => {
    const row = body.roles.find((role) => role.name === roleName);
    assert.ok(row);
    row.issuance = "known";
    row.credential = { credentialId: `fixture-${roleName}`, generation: 1, grantVersion: 1 };
    row.mint = {
      requestId: row.mintRequestId,
      role: "client",
      expiresAt: body.createdAt + 55 * 60_000,
      grants: [
        {
          grantId: `fixture-grant-${roleName}`,
          version: 1,
          resources: {
            ...emptySelectionScope(),
            agentIds: [agentId],
            conversationIds: [conversationId],
            workspaceIds: [workspaceId],
          },
        },
      ],
    };
    row.mintSha256 = sha256(canonicalJson(row.mint));
    return row.credential;
  };
  const client = issuedClient(`${name}-client`);
  for (const turn of ["inspect", "dispatch"] as const) {
    const taskId = `task-${turn}`;
    body.admissions.push({
      name,
      turn,
      conversationId,
      input: { clientRequestId: randomUUID(), content: "fixture", busyBehavior: "followUp" },
      cancelRequestId: randomUUID(),
      clientCredential: client,
      state: "known",
      receipt: {
        taskId,
        operationId: `admit-${turn}`,
        messageId: `message-${turn}`,
        revision: `head-${turn}`,
        eventSeq: turn === "inspect" ? 1 : 3,
      },
      task: { taskId, conversationId, version: 1, status: { state: "completed" } },
    });
  }
  const dispatch = body.admissions[1];
  assert.ok(dispatch?.receipt);
  body.jobs.push({
    jobId: "fixture-job",
    conversationId,
    taskId: dispatch.receipt.taskId,
    cancelRequestId: dispatch.cancelRequestId,
  });
  const operationId = randomUUID();
  const baseRevision = "r1";
  body.stages.push({
    owner: "writer",
    workspaceId,
    acquire: {
      requestId: randomUUID(),
      operationId,
      bindingVersion: 1,
      baseRevision,
      deadline: Date.parse(createdAt) + 120_000,
    },
    releaseRequestId: randomUUID(),
    lease: {
      ownerKind: "workspace-operation",
      leaseId: "fixture-lease",
      operationId,
      credential: issuedClient("writer"),
      registrationId: "fixture-registration",
      leaseVersion: 1,
      workspaceId,
      executorId: "fixture-computer",
      executorGeneration: 1,
      fence: "1",
      baseRevision,
      expiresAt: Date.parse(createdAt) + 60_000,
    },
  });
}

async function fixture(t: TestContext, isolated?: { scratch: string; origin: string }) {
  const scratch =
    isolated?.scratch ??
    (await mkdtemp(resolve(await realpath(tmpdir()), "fortipi-selection-readback-")));
  if (isolated) await mkdir(scratch, { mode: 0o700 });
  t.after(() => rm(scratch, { recursive: true, force: true }));
  const directory = resolve(scratch, "journal");
  await mkdir(directory, { mode: 0o700 });
  const path = resolve(directory, "ownership/selection-ownership.json");
  const { owned, deployment, peer } = await snapshot(isolated?.origin);
  return { scratch, directory, path, owned, deployment, peer };
}

const writerRefusal = { message: "File-backed selection cleanup intent refused" };
const writerFixtureAdmin = "synthetic-readback-fixture-value-001";

async function fileWriterFixture(t: TestContext, isolated?: Parameters<typeof fixture>[1]) {
  const base = await fixture(t, isolated);
  const { directory, owned } = base;
  addCleanupCoordinates(owned);
  delete owned.body.cleanupIntentAt;
  assert.ok(owned.body.issuanceDeployment);
  const roles = new RoleContext(owned.body.issuanceDeployment.origin, writerFixtureAdmin);
  const journal = fileSelectionJournal(directory, owned, roles, "unused-fixture");
  await journal.save();
  const custody = resolve(directory, "custody/selection-custody.json");
  const reservation = resolve(directory, "selection-cleanup-intent-reservation.json");
  return { ...base, roles, journal, custody, reservation };
}

test(
  "only the real file writer can create an intent and read back the synced bytes",
  posix,
  async (t) => {
    const { directory, path, owned, journal, custody, reservation } = await fileWriterFixture(t);
    const previous = await readFile(path);
    const before = await lstat(path);
    const priorCustody = await lstat(custody);
    let substituted = 0;
    Object.defineProperty(journal, "persist", {
      value: async () => {
        substituted++;
      },
    });
    const actual = persistFileSelectionCleanupIntent(journal);
    await assert.rejects(persistFileSelectionCleanupIntent(journal), writerRefusal);
    await actual;
    const done = await lstat(path);
    assert.notEqual(done.ino, before.ino);
    assert.notEqual((await lstat(custody)).ino, priorCustody.ino);
    assert.equal(owned.body.cleanupIntentAt, owned.checkedAt);
    assert.equal(owned.body.setupStage, "phase-f-rollout");
    assert.equal(substituted, 0);
    assert.deepEqual(JSON.parse((await readFile(reservation)).toString()), {
      schemaVersion: 1,
      predecessorSha256: sha256(previous),
      intentSha256: sha256(await readFile(path)),
    });
    assert.equal((await lstat(reservation)).mode & 0o7777, 0o600);
    await assertLocalSelectionCleanupIntentReadback(directory, owned);
    await assert.rejects(persistFileSelectionCleanupIntent(journal), writerRefusal);
    assert.equal((await lstat(path)).ino, done.ino);
  },
);

test("an in-flight legacy file save cannot become a new durable intent", posix, async (t) => {
  const { directory, owned, journal } = await fileWriterFixture(t);
  const saving = journal.save();
  await assert.rejects(persistFileSelectionCleanupIntent(journal), writerRefusal);
  await saving;
  assert.equal(owned.body.cleanupIntentAt, undefined);
  await persistFileSelectionCleanupIntent(journal);
  await assertLocalSelectionCleanupIntentReadback(directory, owned);
});

test(
  "the intent writer refuses injected persistence, persisted predecessor drift, and wrong B facts",
  posix,
  async (t) => {
    for (const fault of ["injected", "predecessor", "wrong-b", "wrong-origin"] as const) {
      const { directory, path, owned, roles, journal, custody, reservation } =
        await fileWriterFixture(t);
      let injected = 0;
      let attempt = journal;
      if (fault === "injected") {
        attempt = new SelectionJournal(owned, roles, "unused-fixture", async () => {
          injected++;
        });
      } else if (fault === "predecessor") {
        await saveJson(path, { ...owned, checkedAt }, false);
      } else if (fault === "wrong-origin") {
        const other = new RoleContext(
          "http://127.0.0.1:1",
          "synthetic-unrelated-fixture-value-001",
        );
        attempt = fileSelectionJournal(directory, owned, other, "unused-fixture");
      } else {
        const issuance = owned.body.issuanceDeployment;
        assert.ok(issuance);
        owned.body.issuanceDeployment = { ...issuance, workerVersionId: "different-version" };
        await saveJson(path, owned, false);
      }
      const before = await lstat(path);
      const priorCustody = await lstat(custody);
      await assert.rejects(persistFileSelectionCleanupIntent(attempt), writerRefusal);
      assert.equal((await lstat(path)).ino, before.ino);
      assert.equal((await lstat(custody)).ino, priorCustody.ino);
      assert.equal(owned.body.cleanupIntentAt, undefined);
      assert.equal(injected, 0);
      await assert.rejects(lstat(reservation), { code: "ENOENT" });
    }
  },
);

test("a failed original ownership write after custody sync remains ambiguous and cannot be retried", {
  skip:
    (process.getuid === undefined || process.getuid() === 0) && "requires a non-root POSIX user",
}, async (t) => {
  const { directory, path, owned, roles, journal, custody, reservation } =
    await fileWriterFixture(t);
  const before = await lstat(path);
  const priorCustody = await lstat(custody);
  await chmod(dirname(path), 0o500);
  try {
    await assert.rejects(persistFileSelectionCleanupIntent(journal), writerRefusal);
  } finally {
    await chmod(dirname(path), 0o700);
  }
  const ambiguous = await lstat(custody);
  assert.notEqual(ambiguous.ino, priorCustody.ino);
  assert.equal((await lstat(path)).ino, before.ino);
  assert.equal(owned.body.cleanupIntentAt, undefined);
  await assert.rejects(persistFileSelectionCleanupIntent(journal), writerRefusal);
  const marker = await lstat(reservation);
  const reopened = fileSelectionJournal(directory, structuredClone(owned), roles, "unused-fixture");
  await assert.rejects(persistFileSelectionCleanupIntent(reopened), writerRefusal);
  assert.equal((await lstat(reservation)).ino, marker.ino);
  assert.equal((await lstat(path)).ino, before.ino);
  assert.equal((await lstat(custody)).ino, ambiguous.ino);
});

const staleIntentRefusal = { message: "File-backed stale executor intent refused" };
const staleFixtureAdmin = "synthetic-selection-stale-proof-value";

async function staleWriterFixture(t: TestContext, isolated?: { scratch: string; origin: string }) {
  const base = await fixture(t, isolated);
  const { directory, owned } = base;
  addCleanupCoordinates(owned, "stale-executor");
  const { body } = owned;
  body.admissions.pop();
  body.jobs = [];
  body.setupStage = "exercise-routing";
  body.setupCase = "stale-executor";
  body.setupStep = "executor-intervention";
  delete body.cleanupIntentAt;
  assert.ok(body.issuanceDeployment);
  const roles = new RoleContext(body.issuanceDeployment.origin, staleFixtureAdmin);
  const journal = fileSelectionJournal(directory, owned, roles, "unused-fixture");
  await journal.save();
  const revocation = body.executorRevocations[1];
  assert.ok(revocation);
  const marker = resolve(directory, "stale-executor-revocation-intent.json");
  return { ...base, journal, revocation, marker, roles };
}

test(
  "stale executor intent retains the exact real saved ownership and one original request",
  posix,
  async (t) => {
    const { directory, path, journal, owned, roles, revocation, marker } =
      await staleWriterFixture(t);
    const oldBytes = await readFile(path);
    const before = await lstat(path);
    const first = persistFileSelectionStaleExecutorIntent(journal, revocation.target);
    await assert.rejects(
      persistFileSelectionStaleExecutorIntent(journal, revocation.target),
      staleIntentRefusal,
    );
    const request = await first;
    assert.deepEqual(request, {
      operationId: "revokeExecutor",
      path: { id: revocation.target.executorId },
      query: {},
      body: { requestId: revocation.requestId, expectedGeneration: revocation.target.generation },
    });
    const markerBytes = await readFile(marker);
    const saved = await lstat(marker);
    assert.equal(saved.mode & 0o7777, 0o600);
    assert.equal(saved.nlink, 1);
    assert.equal(
      markerBytes.toString(),
      `${canonicalJson({ schemaVersion: 1, ownershipSha256: sha256(oldBytes), request })}\n`,
    );
    assert.deepEqual(await readFile(path), oldBytes);
    assert.equal((await lstat(path)).ino, before.ino);
    assert.equal(owned.body.cleanupIntentAt, undefined);
    const other = fileSelectionJournal(directory, structuredClone(owned), roles, "unused-fixture");
    await other.save();
    await assert.rejects(
      persistFileSelectionStaleExecutorIntent(other, revocation.target),
      staleIntentRefusal,
    );
    assert.deepEqual(await readFile(marker), markerBytes);
    assert.equal((await lstat(marker)).ino, saved.ino);
  },
);

test(
  "stale executor writer rejects request, case, inspection and B drift before creating a marker",
  posix,
  async (t) => {
    for (const fault of [
      "subject",
      "generation",
      "stage",
      "receipt",
      "inspect",
      "request",
      "b",
      "restore",
      "disk",
    ] as const) {
      const { directory, path, owned, journal, roles, revocation, marker } =
        await staleWriterFixture(t);
      let target = structuredClone(revocation.target);
      let chosen = journal;
      const { body } = owned;
      if (fault === "subject") target = { ...target, executorId: "different-target" };
      if (fault === "generation") target = { ...target, generation: 2 };
      if (fault === "stage") {
        body.setupStage = "phase-f-rollout";
        body.setupCase = null;
        body.setupStep = "enter-stage";
      }
      if (fault === "receipt") revocation.receipt = { state: "unrelated" };
      if (fault === "inspect") {
        const inspection = body.admissions[0];
        assert.ok(inspection);
        delete inspection.task;
      }
      if (fault === "request") revocation.requestId = body.agentRequestId;
      if (fault === "b") {
        assert.ok(body.issuanceDeployment);
        body.issuanceDeployment = {
          ...body.issuanceDeployment,
          workerVersionId: "different-phase-b",
        };
      }
      if (["stage", "receipt", "inspect", "request", "b"].includes(fault)) await journal.save();
      if (fault === "restore")
        chosen = fileSelectionJournal(directory, structuredClone(owned), roles, "unused-fixture");
      if (fault === "disk") await saveJson(path, { ...owned, checkedAt }, false);
      const before = await readFile(path);
      await assert.rejects(
        persistFileSelectionStaleExecutorIntent(chosen, target),
        staleIntentRefusal,
      );
      await assert.rejects(lstat(marker), { code: "ENOENT" });
      assert.deepEqual(await readFile(path), before);
    }
  },
);

test(
  "cleanup capture requires the genuine durable intent on the same file writer",
  posix,
  async (t) => {
    const { directory, owned, roles, journal, path } = await fileWriterFixture(t);
    const refused = { message: "File-backed cleanup revocation capture refused" };
    await assert.rejects(captureFileSelectionCleanupRevocations(journal), refused);
    await assert.rejects(lstat(resolve(directory, "cleanup-revocation-capture")), {
      code: "ENOENT",
    });
    await persistFileSelectionCleanupIntent(journal);
    const reopened = fileSelectionJournal(
      directory,
      structuredClone(owned),
      roles,
      "unused-fixture",
    );
    await assert.rejects(captureFileSelectionCleanupRevocations(reopened), refused);
    const before = await readFile(path);
    await writeFile(path, "{}\n");
    await assert.rejects(captureFileSelectionCleanupRevocations(journal), refused);
    await writeFile(path, before);
    await assert.rejects(captureFileSelectionCleanupRevocations(journal), refused);
    await assert.rejects(lstat(resolve(directory, "cleanup-revocation-capture")), {
      code: "ENOENT",
    });
  },
);

test(
  "cleanup rejects ambiguous credential and peer ownership before reserving sends",
  posix,
  async (t) => {
    for (const fault of ["duplicate-credential", "different-peer"] as const) {
      const { owned, journal, directory } = await fileWriterFixture(t);
      const peer = owned.body.roles.find(({ name }) => name === "peer-b");
      const writer = owned.body.roles.find(({ name }) => name === "writer");
      assert.ok(peer?.credential && peer.mint?.role === "executor" && writer?.credential);
      if (fault === "duplicate-credential")
        peer.credential.credentialId = writer.credential.credentialId;
      else {
        peer.mint.executorId = owned.body.executorIds[0];
        peer.mintSha256 = sha256(canonicalJson(peer.mint));
      }
      await journal.save();
      await persistFileSelectionCleanupIntent(journal);
      await assert.rejects(captureFileSelectionCleanupRevocations(journal), {
        message: "File-backed cleanup revocation capture refused",
      });
      await assert.rejects(lstat(resolve(directory, "cleanup-revocation-capture")), {
        code: "ENOENT",
      });
    }
  },
);

async function nativeSettlementFixture(
  t: TestContext,
  { alignedTimeline = false, aliasClient = false } = {},
) {
  const original = await fixture(t);
  const { owned, path, directory } = original;
  const { body } = owned;
  const deployment = body.issuanceDeployment;
  assert.ok(deployment);
  if (alignedTimeline) {
    const phase = body.phases[1];
    assert.ok(phase);
    phase.intentAt = deployment.checkedAt;
  }
  const roles = new RoleContext(deployment.origin, staleFixtureAdmin);
  const journal = fileSelectionJournal(directory, owned, roles, "unused-fixture");
  const workspaceId = "native-settlement-workspace";
  const agentId = "native-settlement-agent";
  body.workspaceId = workspaceId;
  body.agentId = agentId;
  const role = (name: string) => {
    const row = body.roles.find((item) => item.name === name);
    assert.ok(row);
    row.issuance = "known";
    const alias = aliasClient && name === "preferred-a-client";
    row.credential = {
      credentialId: alias ? "native-peer-a" : `native-${name}`,
      generation: alias ? 2 : 1,
      grantVersion: 1,
    };
    return { row, credential: row.credential };
  };
  const grant = (name: string, resources: ReturnType<typeof emptySelectionScope>) => ({
    grantId: `grant-${name}`,
    version: 1,
    resources,
  });
  const expiresAt = body.createdAt + 55 * 60000;
  (["peer-a", "peer-b"] as const).forEach((name, index) => {
    const { row, credential } = role(name);
    const executorId = body.executorIds[index];
    assert.ok(executorId);
    row.mint = {
      requestId: row.mintRequestId,
      role: "executor",
      executorId,
      expiresAt,
      grants: [grant(name, { ...emptySelectionScope(), executorIds: [executorId] })],
    };
    row.mintSha256 = sha256(canonicalJson(row.mint));
  });
  const executions = (["preferred-a", "preferred-b", "override-a"] as const).map((name) => {
    const { row: client, credential } = role(`${name}-client`);
    const conversationId = `conversation-${name}`,
      jobId = `job-${name}`,
      taskId = `task-${name}`;
    const cancelRequestId = randomUUID();
    const index = name === "preferred-b" ? 1 : 0;
    const target = body.executorRevocations[index]?.target;
    assert.ok(target);
    body.conversations[name] = conversationId;
    client.mint = {
      requestId: client.mintRequestId,
      role: "client",
      expiresAt,
      grants: [
        grant(client.name, {
          ...emptySelectionScope(),
          agentIds: [agentId],
          workspaceIds: [workspaceId],
          conversationIds: [conversationId],
        }),
      ],
    };
    client.mintSha256 = sha256(canonicalJson(client.mint));
    body.admissions.push({
      name,
      turn: "dispatch",
      conversationId,
      input: { clientRequestId: randomUUID(), content: "fixture", busyBehavior: "followUp" },
      cancelRequestId,
      clientCredential: credential,
      state: "known",
      receipt: {
        taskId,
        operationId: `admission-${name}`,
        messageId: `message-${name}`,
        revision: `head-${name}`,
        eventSeq: 1,
      },
      task: { taskId, conversationId, version: 1, status: { state: "completed" } },
    });
    body.jobs.push({ jobId, taskId, conversationId, cancelRequestId });
    const baseRevision = `before-${name}`,
      deadline = body.createdAt + 60_000;
    const identity = {
      jobId,
      executionId: `execution-${name}`,
      operationDigest: sha256(`op-${name}`),
      assignmentDigest: sha256(`assignment-${name}`),
      target,
      baseRevision,
      deadline,
      lease: {
        leaseId: `lease-${name}`,
        operationId: `operation-${name}`,
        credential,
        registrationId: `registration-${index}`,
        leaseVersion: 1,
        workspaceId,
        executorId: target.executorId,
        executorGeneration: target.generation,
        fence: "1",
        baseRevision,
        expiresAt: deadline - 1000,
        ownerKind: "job",
        jobId,
      },
    } as const;
    const receipt = {
      commitId: `commit-${name}`,
      jobId,
      operationId: identity.lease.operationId,
      workspaceId,
      commitDigest: sha256(`commit-${name}`),
      baseRevision,
      revision: `after-${name}`,
      manifestHash: sha256(`manifest-${name}`),
      sourceFactId: `fact-${name}`,
      committedAt: body.createdAt + 50_000,
      providerKind: "computer" as const,
      storeRef: { stageId: `stage-${name}` },
    };
    return { name, identity, receipt };
  });
  const drainedTick = performance.now();
  delete body.cleanupIntentAt;
  await journal.save();
  const beforeDurableTick = performance.now();
  await persistFileSelectionCleanupIntent(journal);
  const startedTick = performance.now();
  const recordedIntentAt = owned.body.cleanupIntentAt;
  assert.ok(recordedIntentAt);
  const when = new Date(Date.now()).toISOString();
  const peers = body.executorRevocations.map(({ target }, index) => {
    const ledgerId = `ledger-${index}`,
      ledgerInstanceId = `ledger-instance-${index}`;
    return {
      original: { target, ledgerId, ledgerInstanceId },
      drainedAt: when,
      drainedTick,
      drain: {
        ledgerId,
        ledgerInstanceId,
        pending: 0,
        outbox: 0,
        rootAvailable: true,
        executions: executions
          .filter((row) => row.identity.target.executorId === target.executorId)
          .map(({ identity, receipt }) => ({
            identity: {
              ...structuredClone(identity),
              lease: {
                ...structuredClone(identity.lease),
                leaseVersion: 2,
                expiresAt: identity.lease.expiresAt + 500,
              },
            },
            state: "closed" as const,
            scratchAbsent: true,
            scratchReleased: true,
            cleanup: { manifestHash: receipt.manifestHash },
            committed: {
              identity: structuredClone(identity),
              evidence: { kind: "committed" as const, receipt: structuredClone(receipt) },
              terminalVersion: 2,
              eventSeq: 3,
            },
          })),
      },
      close: {
        target,
        ledgerId,
        ledgerInstanceId,
        startedAt: when,
        startedTick,
        checkedAt: when,
        exitCode: 0,
        directoryRemoved: true,
      },
    };
  });
  const lineage = {
    deployment,
    sourceCommit: owned.sourceCommit,
    candidateSha256: owned.candidateSha256,
    scope: owned.scope,
    producer: owned.producer,
    jobId: owned.jobId,
  };
  return {
    journal,
    owned,
    directory,
    path,
    intent: resolve(directory, "selection-cleanup-intent-reservation.json"),
    observations: { lineage, peers, executions },
    beforeDurableTick,
    recordedIntentAt,
    when,
    roles,
  };
}

test(
  "native pre-F settlement joins original peers and exact private ownership without writes",
  posix,
  async (t) => {
    for (const aligned of [false, true]) {
      const f = await nativeSettlementFixture(t, { alignedTimeline: aligned });
      const [saved, intent] = await Promise.all([readFile(f.path), readFile(f.intent)]);
      const inventory = (await readdir(f.directory, { recursive: true })).sort();
      const expected = {
        ownershipSha256: sha256(saved),
        closedAt: f.when,
        jobIds: ["job-preferred-a", "job-preferred-b", "job-override-a"],
      };
      assert.deepEqual(
        await Promise.all([
          readFileSelectionNativeSettlement(f.journal, f.observations),
          readFileSelectionNativeSettlement(f.journal, f.observations),
        ]),
        [expected, expected],
      );
      assert.deepEqual(await readFile(f.path), saved);
      assert.deepEqual(await readFile(f.intent), intent);
      assert.deepEqual((await readdir(f.directory, { recursive: true })).sort(), inventory);
      assert.equal(f.owned.body.nativeClosure, "running");
    }
  },
);

test(
  "native settlement rejects foreign lineage, missing peers and inconsistent close or drain",
  posix,
  async (t) => {
    const logicalNow = Date.now() + 60_000;
    t.mock.method(Date, "now", () => logicalNow);
    const f = await nativeSettlementFixture(t);
    assert.ok(Date.parse(f.recordedIntentAt) < logicalNow);
    const refused = { message: "File-backed native selection settlement refused" };
    for (const fault of [
      "job",
      "different B",
      "missing",
      "instance",
      "pending",
      "dirty",
      "exit",
      "directory",
      "before-intent",
      "same millisecond before durable intent",
      "receipt",
      "future-commit",
      "peer-credential",
      "invalid-renewal",
      "expiry regression",
      "expiry after deadline",
      "renewed terminal identity",
      "changed-identity",
      "extra",
    ] as const) {
      const input = structuredClone(f.observations);
      const [first] = input.peers;
      assert.ok(first);
      const [row] = first.drain.executions;
      assert.ok(row);
      switch (fault) {
        case "job":
          input.lineage.jobId++;
          break;
        case "different B":
          input.lineage.deployment.workerVersionId = "deadbeef-dead-4eef-8ead-deadbeefdead";
          break;
        case "missing":
          input.peers.pop();
          break;
        case "instance":
          first.drain.ledgerInstanceId = "different-instance";
          break;
        case "pending":
          first.drain.pending = 1;
          break;
        case "dirty":
          row.scratchReleased = false;
          break;
        case "exit":
          first.close.exitCode = 1;
          break;
        case "directory":
          first.close.directoryRemoved = false;
          break;
        case "before-intent":
          first.drainedAt = f.recordedIntentAt;
          first.close.startedAt = f.recordedIntentAt;
          break;
        case "same millisecond before durable intent":
          first.close.startedTick = f.beforeDurableTick;
          break;
        case "receipt":
          row.committed = {
            ...row.committed,
            evidence: {
              ...row.committed.evidence,
              receipt: { ...row.committed.evidence.receipt, commitId: "unrelated" },
            },
          };
          break;
        case "future-commit": {
          const [expected] = input.executions;
          assert.ok(expected);
          const later = Date.parse(f.when) + 1;
          expected.receipt.committedAt = later;
          row.committed.evidence.receipt.committedAt = later;
          break;
        }
        case "peer-credential": {
          const [expected] = input.executions;
          const peer = f.owned.body.roles.find(({ name }) => name === "peer-a");
          assert.ok(expected && peer?.credential);
          Object.assign(expected.identity.lease, { credential: peer.credential });
          row.identity.lease.credential = peer.credential;
          Object.assign(row.committed.identity.lease, { credential: peer.credential });
          break;
        }
        case "invalid-renewal":
          row.identity.lease.leaseVersion = 1;
          break;
        case "expiry regression":
          row.identity.lease.expiresAt = row.committed.identity.lease.expiresAt - 1;
          break;
        case "expiry after deadline":
          row.identity.lease.expiresAt = row.identity.deadline + 1;
          break;
        case "renewed terminal identity":
          Object.assign(row.committed.identity, row.identity);
          break;
        case "changed-identity":
          Object.assign(row.identity.lease, { fence: "200" });
          break;
        case "extra":
          first.drain.executions.push(row);
          break;
      }
      await assert.rejects(readFileSelectionNativeSettlement(f.journal, input), refused);
    }
    const aliased = await nativeSettlementFixture(t, { aliasClient: true });
    await assert.rejects(
      readFileSelectionNativeSettlement(aliased.journal, aliased.observations),
      refused,
    );
    const saved = await readFile(f.path);
    const marker = await readFile(f.intent);
    const reopened = fileSelectionJournal(
      f.directory,
      structuredClone(f.owned),
      f.roles,
      "unused-fixture",
    );
    await assert.rejects(readFileSelectionNativeSettlement(reopened, f.observations), refused);
    await writeFile(f.intent, "{}\n");
    await assert.rejects(readFileSelectionNativeSettlement(f.journal, f.observations), refused);
    assert.equal((await readFile(f.intent)).toString(), "{}\n");
    assert.deepEqual(await readFile(f.path), saved);
    await writeFile(f.intent, marker);
    assert.deepEqual(await readFile(f.intent), marker);
  },
);

const writerOwnershipFaults = [
  "fence",
  "upload",
  "target",
  "lease-version",
  "deadline",
  "receipt-workspace",
  "receipt-before-selection",
  "lease-reuse",
  "fence-reuse",
  "fence-regression",
] as const;

async function writerSettlementFixture(
  t: TestContext,
  fault?: (typeof writerOwnershipFaults)[number],
  isolated?: Parameters<typeof fixture>[1],
) {
  const f = await fileWriterFixture(t, isolated);
  const { body } = f.owned;
  const workspaceId = body.workspaceId;
  const deployment = body.issuanceDeployment;
  const credential = body.roles.find(({ name }) => name === "writer")?.credential;
  assert.ok(deployment && workspaceId && credential);
  const authority = { workspaceId, credential };
  async function committedStage(version: 2 | 6, label: "seed" | "stale-revision") {
    const { workspaceId, credential } = authority;
    const checksum = sha256(`notes-${version}`),
      operationId = `writer-operation-${version}`,
      baseRevision = `revision-${version - 1}`;
    const entry = {
      type: "file" as const,
      path: "notes.txt",
      mode: 420 as const,
      size: 7,
      sha256: checksum,
    };
    const manifest = { version: 1 as const, entries: [entry] };
    const manifestHash = await manifestDigest(manifest);
    const began = body.createdAt + (version === 2 ? 0 : 75_000);
    const conflict = version === 2 ? fault : undefined;
    const commitId = `writer-commit-${version}`,
      beginId = `begin-${version}`,
      uploadId = conflict === "upload" ? "other-upload" : beginId,
      stageId = `writer-stage-${version}`;
    const acquired = {
      ownerKind: "workspace-operation" as const,
      operationId,
      baseRevision,
      credential,
      workspaceId,
      registrationId: "writer-registration",
      executorId: conflict === "target" ? "writer-computer" : workspaceId,
      executorGeneration: 1,
      leaseId: `writer-lease-${fault === "lease-reuse" ? 2 : version}`,
      leaseVersion: conflict === "lease-version" ? 2 : 1,
      fence:
        version === 2 || fault === "fence-reuse" ? "9" : fault === "fence-regression" ? "8" : "10",
      expiresAt: began + 30_000,
    };
    const intermediate = {
      ...acquired,
      leaseVersion: acquired.leaseVersion + 1,
      expiresAt: began + 45_000,
    };
    const lease = {
      ...intermediate,
      leaseVersion: intermediate.leaseVersion + 1,
      expiresAt: began + 60_000,
    };
    const receipt = {
      workspaceId: conflict === "receipt-workspace" ? "different-workspace" : workspaceId,
      operationId,
      baseRevision,
      commitId,
      commitDigest: sha256(`commit-${version}`),
      revision: `revision-${version}`,
      manifestHash,
      sourceFactId: `writer-fact-${version}`,
      committedAt: conflict === "receipt-before-selection" ? body.createdAt - 1 : began + 50_000,
      providerKind: "computer" as const,
      storeRef: { stageId },
    };
    const stage = {
      owner: "writer",
      workspaceId,
      acquire: {
        requestId: `acquire-${version}`,
        operationId,
        bindingVersion: 1,
        baseRevision,
        deadline: began + (conflict === "deadline" ? 59_000 : 120_000),
      },
      releaseRequestId: `release-${version}`,
      lease,
      begin: {
        requestId: beginId,
        baseRevision,
        lease: acquired,
        operationId,
        commitId,
        manifestHash,
        manifest,
        mutations: [
          {
            kind: "put" as const,
            path: entry.path,
            mode: entry.mode,
            size: entry.size,
            sha256: checksum,
          },
        ],
      },
      uploadId,
      commit: {
        requestId: `commit-${version}`,
        stageId,
        commitId,
        uploadId,
        operationId,
        workspaceId,
        lease,
        manifestHash,
        baseRevision,
      },
      receipt,
      released: true as const,
      terminal: "committed" as const,
      renewals: [
        { requestId: `renew-${version}-first`, lease: acquired, result: intermediate },
        { requestId: `renew-${version}-final`, lease: intermediate, result: lease },
      ],
    } satisfies SelectionStage;
    const workspace = {
      binding: {
        workspaceId: receipt.workspaceId,
        bindingVersion: 1,
        config: { kind: "computer" as const },
        revision: receipt.revision,
        manifestHash,
        availability: "available" as const,
      },
      files: [{ path: entry.path, size: entry.size, sha256: checksum }],
    };
    const retained = {
      version,
      label,
      bindingVersion: 1,
      revision: receipt.revision,
      manifestHash,
      baseRevision,
      commitId,
      commitDigest: receipt.commitDigest,
      receiptSha256: sha256(canonicalJson(receipt)),
    };
    return { stage, receipt, workspace, retained };
  }
  const seed = await committedStage(2, "seed");
  const revised = await committedStage(6, "stale-revision");
  body.stages = [seed.stage, revised.stage];
  if (fault === "fence") {
    const renewal = body.stages[0]?.renewals?.[0];
    assert.ok(renewal?.result);
    renewal.result = { ...renewal.result, fence: "900" };
  }
  await f.journal.save();
  await persistFileSelectionCleanupIntent(f.journal);
  const intentAt = body.cleanupIntentAt;
  assert.ok(intentAt);
  const readbackAt = new Date(Date.now()).toISOString();
  const labels = [
    "create",
    "seed",
    "preferred-a",
    "preferred-b",
    "override-a",
    "stale-revision",
  ] as const;
  const retention: SelectionWorkspaceLedger = {
    workspaceId,
    retainedLimit: 8,
    currentRevision: revised.receipt.revision,
    revisions: ([1, 2, 3, 4, 5, 6] as const).map((version, index) => {
      if (version === 2) return seed.retained;
      if (version === 6) return revised.retained;
      const label = labels[index];
      assert.ok(label);
      return {
        version,
        label,
        revision: `revision-${version}`,
        manifestHash: sha256(`manifest-${version}`),
        bindingVersion: 1,
        baseRevision: index ? `revision-${index}` : null,
        commitId: index ? `retained-commit-${version}` : null,
        commitDigest: index ? sha256(`retained-digest-${version}`) : null,
        receiptSha256: index ? sha256(`retained-receipt-${version}`) : null,
      };
    }),
  };
  const stages = [seed, revised].map(({ stage, receipt }) => ({
    release: {
      checkedAt: new Date(receipt.committedAt + 1_000).toISOString(),
      request: {
        operationId: "releaseWorkspaceLease" as const,
        path: { workspaceId, leaseId: stage.lease.leaseId },
        query: {},
        body: {
          requestId: stage.releaseRequestId,
          lease: stage.lease,
          reason: "completed" as const,
        },
      },
      response: { leaseId: stage.lease.leaseId, released: true },
    },
    readback: {
      checkedAt: readbackAt,
      request: {
        operationId: "getCommitReceipt" as const,
        path: { workspaceId, commitId: receipt.commitId },
        query: { commitDigest: receipt.commitDigest },
        body: undefined,
      },
      response: receipt,
    },
  }));
  const lineage = {
    sourceCommit: f.owned.sourceCommit,
    candidateSha256: f.owned.candidateSha256,
    scope: f.owned.scope,
    producer: f.owned.producer,
    jobId: f.owned.jobId,
    deployment,
  };
  return {
    ...f,
    observations: {
      lineage,
      seed: seed.workspace,
      revised: revised.workspace,
      intervention: revised.receipt,
      retention,
      stages,
    },
  };
}

test(
  "writer settlement joins original release and independent receipt without effects",
  posix,
  async (t) => {
    const f = await writerSettlementFixture(t);
    const [ownership, reservation] = await Promise.all([readFile(f.path), readFile(f.reservation)]);
    const inventory = (await readdir(f.directory, { recursive: true })).sort();
    const expected = {
      ownershipSha256: sha256(ownership),
      stages: f.observations.stages.map(({ readback }) => ({
        commitId: readback.response.commitId,
        commitDigest: readback.response.commitDigest,
        checkedAt: readback.checkedAt,
      })),
    };
    assert.deepEqual(await readFileSelectionWriterSettlement(f.journal, f.observations), expected);
    assert.deepEqual(await readFileSelectionWriterSettlement(f.journal, f.observations), expected);
    assert.deepEqual(await readFile(f.path), ownership);
    assert.deepEqual(await readFile(f.reservation), reservation);
    assert.deepEqual((await readdir(f.directory, { recursive: true })).sort(), inventory);
  },
);

test(
  "writer settlement rejects unmatched transport, order, retention and journal",
  posix,
  async (t) => {
    const logicalNow = Date.now() + 60_000;
    t.mock.method(Date, "now", () => logicalNow);
    const f = await writerSettlementFixture(t);
    const intentAt = f.owned.body.cleanupIntentAt;
    assert.ok(intentAt && Date.parse(intentAt) < logicalNow);
    const refusal = { message: "File-backed selection writer settlement refused" };
    for (const fault of [
      "release request",
      "release lease",
      "unreleased",
      "swapped",
      "late seed release",
      "before durable readback",
      "expired readback window",
      "receipt",
      "retention",
      "lineage",
      "manifest",
    ] as const) {
      const input = structuredClone(f.observations);
      const [stage] = input.stages;
      assert.ok(stage);
      switch (fault) {
        case "release request":
          stage.release.request.body.requestId = "unknown-release";
          break;
        case "release lease":
          stage.release.request.body.lease.leaseVersion--;
          break;
        case "unreleased":
          stage.release.response.released = false;
          break;
        case "swapped":
          input.stages.reverse();
          break;
        case "late seed release":
          stage.release.checkedAt = new Date(input.intervention.committedAt + 1).toISOString();
          break;
        case "before durable readback":
          stage.readback.checkedAt = intentAt;
          break;
        case "expired readback window":
          stage.readback.checkedAt = stage.release.checkedAt;
          break;
        case "receipt":
          stage.readback.response.sourceFactId = "misbound-receipt";
          break;
        case "retention": {
          const retainedSeed = input.retention.revisions[1];
          assert.ok(retainedSeed);
          retainedSeed.receiptSha256 = sha256("different-receipt");
          break;
        }
        case "lineage":
          input.lineage.jobId++;
          break;
        case "manifest":
          input.revised.binding.manifestHash = sha256("unrelated-manifest");
          break;
      }
      await assert.rejects(readFileSelectionWriterSettlement(f.journal, input), refusal);
    }
    const reopened = fileSelectionJournal(
      f.directory,
      structuredClone(f.owned),
      f.roles,
      "unused-fixture",
    );
    await assert.rejects(readFileSelectionWriterSettlement(reopened, f.observations), refusal);
    const intact = await readFile(f.reservation);
    await writeFile(f.reservation, "{}\n");
    await assert.rejects(readFileSelectionWriterSettlement(f.journal, f.observations), refusal);
    assert.equal(await readFile(f.reservation, "utf8"), "{}\n");
    await writeFile(f.reservation, intact);
    for (const fault of writerOwnershipFaults) {
      const broken = await writerSettlementFixture(t, fault);
      await assert.rejects(
        readFileSelectionWriterSettlement(broken.journal, broken.observations),
        refusal,
        fault,
      );
    }
  },
);

test(
  "writer release evidence cannot be recovered from saved released flags or a reopened journal",
  posix,
  async (t) => {
    const refusal = { message: "File-backed selection writer release observations refused" };
    const f = await writerSettlementFixture(t);
    const { stages: _stages, ...basis } = f.observations;
    assert.ok(
      f.owned.body.stages.every(({ released, terminal }) => released && terminal === "committed"),
    );
    const before = await readFile(f.path);
    const inventory = (await readdir(f.directory, { recursive: true })).sort();
    const reopened = fileSelectionJournal(
      f.directory,
      structuredClone(f.owned),
      f.roles,
      "unused-fixture",
    );
    await assert.rejects(readFileSelectionWriterReleases(f.journal, basis), refusal);
    await assert.rejects(readFileSelectionWriterReleases(reopened, basis), refusal);
    await assert.rejects(captureFileSelectionWriterSettlement(f.journal, basis), {
      message: "File-backed selection writer settlement capture refused",
    });
    assert.deepEqual(await readFile(f.path), before);
    assert.deepEqual((await readdir(f.directory, { recursive: true })).sort(), inventory);
  },
);

test(
  "writer receipt capture refuses absent same-writer intent, foreign lineage and drift",
  posix,
  async (t) => {
    const refusal = { message: "File-backed selection writer receipt readbacks refused" };
    const f = await writerSettlementFixture(t);
    const { stages: _stages, ...basis } = f.observations;
    const reopened = fileSelectionJournal(
      f.directory,
      structuredClone(f.owned),
      f.roles,
      "unused-fixture",
    );
    await assert.rejects(captureFileSelectionWriterReadbacks(reopened, basis), refusal);
    await assert.rejects(
      captureFileSelectionWriterReadbacks(f.journal, {
        ...basis,
        lineage: { ...basis.lineage, jobId: basis.lineage.jobId + 1 },
      }),
      refusal,
    );
    const privateBefore = await readFile(f.path);
    await writeFile(f.reservation, "{}\n");
    await assert.rejects(captureFileSelectionWriterReadbacks(f.journal, basis), refusal);
    assert.deepEqual(await readFile(f.path), privateBefore);
    assert.equal(await readFile(f.reservation, "utf8"), "{}\n");
  },
);

test("writer receipt capture uses the two original GETs only after synced intent", {
  skip:
    !process.env.FORTIPI_SYNTHETIC_STALE_NAMESPACE_ROOT &&
    "requires the dedicated synthetic Linux namespace",
}, async (t) => {
  const root = process.env.FORTIPI_SYNTHETIC_STALE_NAMESPACE_ROOT;
  assert.ok(root);
  await assertIsolatedSyntheticOrigin(root);
  const origin = `https://${syntheticWorkersHostname}`;
  for (const mode of ["complete", "refused", "drift", "no-original-release"] as const) {
    const f = await writerSettlementFixture(t, undefined, {
      scratch: resolve(root, `writer-get-${mode}`),
      origin,
    });
    const { stages, ...basis } = f.observations;
    const [ownership, intent] = await Promise.all([readFile(f.path), readFile(f.reservation)]);
    let arrived = 0;
    let invalid = false;
    const server = createServer(
      {
        key: await readFile(resolve(root, "leaf.key")),
        cert: await readFile(resolve(root, "leaf.pem")),
      },
      async (req, response) => {
        const stage = stages[arrived++];
        try {
          assert.ok(stage);
          assert.equal(req.method, "GET");
          assert.equal((req.socket as TLSSocket).servername, syntheticWorkersHostname);
          assert.equal(req.headers.authorization, `Bearer ${writerFixtureAdmin}`);
          const { path, query } = stage.readback.request;
          assert.equal(
            req.url,
            `/v1/workspaces/${path.workspaceId}/commits/${path.commitId}?commitDigest=${query.commitDigest}`,
          );
          assert.deepEqual(await readFile(f.path), ownership);
          assert.deepEqual(await readFile(f.reservation), intent);
          if (mode === "drift") await writeFile(f.reservation, "{}\n");
          response.writeHead(mode === "refused" ? 421 : 200, {
            "Content-Type": "application/json",
          });
          response.end(JSON.stringify(stage.readback.response));
        } catch {
          invalid = true;
          response.destroy();
        }
      },
    );
    server.listen(443, "127.0.0.1");
    await once(server, "listening");
    try {
      if (mode === "no-original-release") {
        await assert.rejects(captureFileSelectionWriterSettlement(f.journal, basis), {
          message: "File-backed selection writer settlement capture refused",
        });
      } else if (mode === "complete") {
        const result = await captureFileSelectionWriterReadbacks(f.journal, basis);
        assert.equal(result.ownershipSha256, sha256(ownership));
        assert.deepEqual(
          result.readbacks.map(({ request, response }) => ({ request, response })),
          stages.map(({ readback: { request, response } }) => ({ request, response })),
        );
        assert.deepEqual(await readFile(f.reservation), intent);
      } else {
        await assert.rejects(captureFileSelectionWriterReadbacks(f.journal, basis), {
          message: "File-backed selection writer receipt readbacks refused",
        });
      }
      assert.equal(invalid, false);
      assert.equal(arrived, mode === "complete" ? 2 : mode === "no-original-release" ? 0 : 1);
      assert.deepEqual(await readFile(f.path), ownership);
    } finally {
      const closed = once(server, "close");
      server.close();
      server.closeAllConnections();
      await closed;
    }
  }
});

test("original writer release pair survives genuine file and HTTPS capture", {
  timeout: 195_000,
  skip:
    !process.env.FORTIPI_SYNTHETIC_STALE_NAMESPACE_ROOT &&
    "requires the dedicated synthetic Linux namespace",
}, async (t) => {
  const root = process.env.FORTIPI_SYNTHETIC_STALE_NAMESPACE_ROOT;
  assert.ok(root);
  await assertIsolatedSyntheticOrigin(root);
  const origin = `https://${syntheticWorkersHostname}`;
  const writerBearer = "synthetic_scoped_writer_pair_not_a_credential";
  for (const mode of ["complete", "post-release-save-failure"] as const) {
    const f = await fileWriterFixture(t, { scratch: resolve(root, `writer-pair-${mode}`), origin });
    const { body } = f.owned;
    body.stages.length = 0;
    const move = Date.now() - Date.parse(checkedAt) - 120_000;
    const moveTimestamp = (value: string) => new Date(Date.parse(value) + move).toISOString();
    body.createdAt += move;
    for (const phase of body.phases) {
      phase.intentAt = moveTimestamp(phase.intentAt);
      assert.ok(phase.deployment);
      phase.deployment.checkedAt = moveTimestamp(phase.deployment.checkedAt);
    }
    assert.ok(body.issuanceDeployment && body.workspaceId);
    body.issuanceDeployment.checkedAt = moveTimestamp(body.issuanceDeployment.checkedAt);
    for (const role of body.roles) {
      if (!role.mint) continue;
      role.mint.expiresAt = body.createdAt + 55 * 60_000;
      role.mintSha256 = sha256(canonicalJson(role.mint));
    }
    const scoped = body.roles.find(({ name }) => name === "writer");
    assert.ok(scoped?.mint?.role === "client" && scoped.credential);
    scoped.mint.grants[0]?.resources.actions.push(
      "workspace.write",
      "workspace.read",
      "workspaces.read",
    );
    scoped.mintSha256 = sha256(canonicalJson(scoped.mint));
    const credential = scoped.credential;
    f.journal.tokens.push(writerBearer);
    f.journal.issued.set("writer", {
      state: "issued",
      role: "client",
      credential,
      token: writerBearer,
      expiresAt: body.createdAt + 55 * 60_000,
    });
    await f.journal.save();

    const workspace = `/v1/workspaces/${body.workspaceId}`;
    const initial: WorkspaceBinding = {
      workspaceId: body.workspaceId,
      bindingVersion: 1,
      config: { kind: "computer" },
      revision: "r1",
      availability: "available",
      manifestHash: await manifestDigest({ version: 1, entries: [] }),
    };
    let current = initial;
    let lease: WorkspaceOperationLease | undefined;
    let deadline: number;
    let uploaded: { id: string; hash: string; commitId: string; contents?: Buffer } | undefined;
    let sealed: Buffer | undefined;
    const receipts: CommitReceipt[] = [];
    const releases: string[] = [];
    const gets: string[] = [];
    let invalid = false;
    let wireStage = "startup";
    const server = createServer(
      {
        key: await readFile(resolve(root, "leaf.key")),
        cert: await readFile(resolve(root, "leaf.pem")),
      },
      async (req, res) => {
        const send = (status: number, value: unknown) =>
          res.writeHead(status, { "Content-Type": "application/json" }).end(JSON.stringify(value));
        try {
          assert.equal((req.socket as TLSSocket).servername, syntheticWorkersHostname);
          const url = new URL(req.url ?? "", origin);
          const path = url.pathname;
          if (path === "/v1/protocol") {
            wireStage = "protocol";
            assert.equal(req.method, "GET");
            assert.equal(req.headers.authorization, undefined);
            send(200, protocol);
            return;
          }
          if (req.method === "GET" && path.startsWith(`${workspace}/commits/`)) {
            wireStage = "receipt";
            assert.equal(req.headers.authorization, `Bearer ${writerFixtureAdmin}`);
            assert.ok(sealed);
            assert.deepEqual(await readFile(f.path), sealed);
            const found = receipts[gets.length];
            assert.ok(found);
            assert.equal(path, `${workspace}/commits/${found.commitId}`);
            assert.equal(url.search, `?commitDigest=${found.commitDigest}`);
            gets.push(found.commitId);
            send(200, found);
            return;
          }
          assert.equal(req.headers.authorization, `Bearer ${writerBearer}`);
          if (req.method === "GET") {
            wireStage = "read";
            if (path === workspace) {
              send(200, current);
            } else {
              assert.equal(path, `${workspace}/read`);
              assert.equal(url.searchParams.get("path"), "notes.txt");
              assert.equal(url.searchParams.get("revision"), current.revision);
              const bytes = uploaded?.contents;
              assert.ok(bytes);
              res
                .writeHead(200, {
                  "Content-Type": "application/octet-stream",
                  "Content-Length": bytes.length,
                  "X-Content-Sha256": sha256(bytes),
                })
                .end(bytes);
            }
            return;
          }
          const chunks: Buffer[] = [];
          for await (const part of req) chunks.push(part as Buffer);
          const bytes = Buffer.concat(chunks);
          if (req.method === "PUT") {
            wireStage = "chunk";
            assert.ok(uploaded && lease);
            const hash = sha256(bytes);
            assert.equal(path, `${workspace}/uploads/${uploaded.id}/blobs/${hash}/chunks/0`);
            assert.equal(url.searchParams.get("sha256"), hash);
            assert.equal(url.searchParams.get("length"), String(bytes.length));
            uploaded.contents = bytes;
            res.writeHead(204).end();
            return;
          }
          assert.equal(req.method, "POST");
          if (path === `${workspace}/leases`) {
            wireStage = "acquire";
            const acquire = object(JSON.parse(bytes.toString("utf8")));
            deadline = Number(acquire.deadline);
            assert.equal(acquire.baseRevision, current.revision);
            assert.equal(acquire.bindingVersion, current.bindingVersion);
            lease = {
              ownerKind: "workspace-operation",
              operationId: String(acquire.operationId),
              credential,
              registrationId: "fixture-registration",
              leaseId: `writer-lease-${receipts.length}`,
              workspaceId: initial.workspaceId,
              executorId: initial.workspaceId,
              executorGeneration: initial.bindingVersion,
              baseRevision: current.revision,
              leaseVersion: 1,
              fence: String(receipts.length === 0 ? 2 : 6),
              expiresAt: Math.min(Date.now() + 30000, deadline),
            };
            send(201, lease);
            return;
          }
          assert.ok(lease);
          const oldPath = `${workspace}/leases/${lease.leaseId}`;
          if (path === `${oldPath}/renew`) {
            wireStage = "renew";
            assert.deepEqual(object(JSON.parse(bytes.toString("utf8"))).lease, lease);
            lease = {
              ...lease,
              leaseVersion: lease.leaseVersion + 1,
              expiresAt: Math.min(Date.now() + 30000, deadline),
            };
            send(200, lease);
          } else if (path === `${workspace}/uploads`) {
            wireStage = "begin";
            const upload = object(JSON.parse(bytes.toString("utf8")));
            assert.deepEqual(upload.lease, lease);
            uploaded = {
              id: String(upload.requestId),
              hash: String(upload.manifestHash),
              commitId: String(upload.commitId),
            };
            send(201, {
              uploadId: uploaded.id,
              manifestHash: uploaded.hash,
              baseRevision: lease.baseRevision,
              state: "open",
              receivedChunks: [],
              expiresAt: Date.now() + 900000,
            });
          } else if (path === `${workspace}/uploads/${uploaded?.id}/validate`) {
            wireStage = "validate";
            assert.ok(uploaded?.contents && bytes.length === 0);
            send(200, {
              uploadId: uploaded.id,
              manifestHash: uploaded.hash,
              stageId: `stage-${receipts.length}`,
              validated: true,
            });
          } else if (path === `${workspace}/uploads/${uploaded?.id}/commit`) {
            wireStage = "commit";
            assert.ok(uploaded?.contents);
            const commit = object(JSON.parse(bytes.toString("utf8")));
            assert.deepEqual(commit.lease, lease);
            assert.equal(commit.uploadId, uploaded.id);
            assert.equal(commit.commitId, uploaded.commitId);
            assert.equal(commit.manifestHash, uploaded.hash);
            const receipt: CommitReceipt = {
              providerKind: "computer",
              workspaceId: current.workspaceId,
              operationId: lease.operationId,
              commitId: uploaded.commitId,
              commitDigest: sha256(canonicalJson(commit)),
              baseRevision: current.revision,
              revision: receipts.length === 0 ? "r2" : "r6",
              manifestHash: uploaded.hash,
              sourceFactId: `source-${receipts.length}`,
              committedAt: Date.now(),
              storeRef: { stageId: String(commit.stageId) },
            };
            receipts.push(receipt);
            current = {
              ...current,
              revision: receipt.revision,
              manifestHash: receipt.manifestHash,
            };
            send(200, receipt);
          } else {
            wireStage = "release";
            assert.equal(path, `${oldPath}/release`);
            const release = object(JSON.parse(bytes.toString("utf8")));
            assert.equal(release.reason, "completed");
            assert.deepEqual(release.lease, lease);
            const saved: unknown = JSON.parse(await readFile(f.path, "utf8"));
            assertSelectionOwnership(saved);
            const row = saved.body.stages[releases.length];
            assert.ok(row && !row.released);
            assert.equal(row.releaseRequestId, release.requestId);
            assert.deepEqual(row.receipt, receipts[releases.length]);
            releases.push(lease.leaseId);
            if (mode === "post-release-save-failure") {
              const custodyDirectory = dirname(f.custody);
              await rename(custodyDirectory, resolve(f.scratch, "displaced-custody"));
              await writeFile(custodyDirectory, "fault\n", { flag: "wx", mode: 0o600 });
            }
            send(200, { leaseId: lease.leaseId, released: true });
          }
        } catch {
          invalid = true;
          res.destroy();
        }
      },
    );

    server.listen(443, "127.0.0.1");
    await once(server, "listening");
    try {
      const client = new FortiPiClient({ endpoint: origin, credentials: async () => writerBearer });
      if (mode === "post-release-save-failure") {
        await assert.rejects(
          publishNotes(f.journal, client, initial, Buffer.from("original seed")),
        );
        const unfilled = await writerSettlementFixture(t);
        const { stages: _stages, ...basis } = unfilled.observations;
        await assert.rejects(captureFileSelectionWriterSettlement(f.journal, basis), {
          message: "File-backed selection writer settlement capture refused",
        });
        assert.equal(invalid, false, "failed-save wire transcript invalid");
        assert.equal(f.owned.body.stages[0]?.released, true);
        const disk: unknown = JSON.parse(await readFile(f.path, "utf8"));
        assertSelectionOwnership(disk);
        assert.equal(disk.body.stages[0]?.released, undefined);
        assert.deepEqual(releases, ["writer-lease-0"]);
        assert.deepEqual(gets, []);
        continue;
      }
      const seed = await publishNotes(f.journal, client, initial, Buffer.from("original seed"));
      current = { ...current, revision: "r5", manifestHash: sha256("revision 5") };
      const revised = await publishNotes(
        f.journal,
        client,
        current,
        Buffer.from("original revision"),
      );
      assert.deepEqual(releases, ["writer-lease-0", "writer-lease-1"]);
      await persistFileSelectionCleanupIntent(f.journal);
      sealed = await readFile(f.path);
      const labels = [
        "create",
        "seed",
        "preferred-a",
        "preferred-b",
        "override-a",
        "stale-revision",
      ] as const;
      const retention: SelectionWorkspaceLedger = {
        workspaceId: initial.workspaceId,
        retainedLimit: 8,
        currentRevision: revised.receipt.revision,
        revisions: ([1, 2, 3, 4, 5, 6] as const).map((version, index) => {
          const label = labels[index];
          assert.ok(label);
          const publication =
            label === "seed" ? seed : label === "stale-revision" ? revised : undefined;
          return {
            version,
            label,
            revision: `r${version}`,
            bindingVersion: 1,
            manifestHash:
              publication?.receipt.manifestHash ??
              (index === 0 ? initial.manifestHash : sha256(`revision ${index + 1}`)),
            baseRevision: index === 0 ? null : `r${index}`,
            commitId: publication?.receipt.commitId ?? (index === 0 ? null : `retained-${index}`),
            commitDigest:
              publication?.receipt.commitDigest ??
              (index === 0 ? null : sha256(`committed ${index}`)),
            receiptSha256: publication
              ? sha256(canonicalJson(publication.receipt))
              : index === 0
                ? null
                : sha256(`retained receipt ${index}`),
          };
        }),
      };
      const basis = {
        lineage: {
          sourceCommit: f.owned.sourceCommit,
          candidateSha256: f.owned.candidateSha256,
          scope: f.owned.scope,
          producer: f.owned.producer,
          jobId: f.owned.jobId,
          deployment: body.issuanceDeployment,
        },
        seed: seed.workspace,
        revised: revised.workspace,
        intervention: revised.receipt,
        retention,
      };
      const result = await captureFileSelectionWriterSettlement(f.journal, basis);
      assert.equal(result.verification.ownershipSha256, sha256(sealed));
      assert.deepEqual(
        result.observations.stages.map(({ release }) => release.response.leaseId),
        releases,
      );
      assert.deepEqual(
        gets,
        receipts.map(({ commitId }) => commitId),
      );
      assert.deepEqual(
        result.observations.stages.map(({ readback }) => readback.response),
        receipts,
      );
      await assert.rejects(captureFileSelectionWriterSettlement(f.journal, basis), {
        message: "File-backed selection writer settlement capture refused",
      });
      assert.equal(gets.length, 2);
      assert.equal(releases.length, 2);
      assert.equal(invalid, false, "complete wire transcript invalid");
    } catch {
      throw new Error(`Original writer pair ${mode}: ${wireStage}${invalid ? "-invalid" : ""}`);
    } finally {
      const closed = once(server, "close");
      server.close();
      server.closeAllConnections();
      await closed;
    }
  }
});

test(
  "stale executor intent refuses wrong grant or duplicate credential before reserving",
  posix,
  async (t) => {
    for (const fault of ["different-grant", "duplicate-credential"] as const) {
      const { journal, owned, revocation, marker } = await staleWriterFixture(t);
      const peer = owned.body.roles.find(({ name }) => name === "peer-b");
      const writer = owned.body.roles.find(({ name }) => name === "writer");
      assert.ok(peer?.credential && peer.mint?.role === "executor" && writer?.credential);
      const [grant] = peer.mint.grants;
      assert.ok(grant);
      if (fault === "different-grant") {
        grant.resources.executorIds = [owned.body.executorIds[0]];
        peer.mintSha256 = sha256(canonicalJson(peer.mint));
      } else peer.credential.credentialId = writer.credential.credentialId;
      await journal.save();
      await assert.rejects(
        persistFileSelectionStaleExecutorIntent(journal, revocation.target),
        staleIntentRefusal,
      );
      await assert.rejects(lstat(marker), { code: "ENOENT" });
    }
  },
);

test("stale executor intent binds the private transport origin", posix, async (t) => {
  const { directory, owned, roles, revocation, marker } = await staleWriterFixture(t);
  class MismatchedRoleContext extends RoleContext {
    override get endpoint() {
      return roles.endpoint;
    }
  }
  const wrong = new MismatchedRoleContext("http://127.0.0.1:1", staleFixtureAdmin);
  const journal = fileSelectionJournal(directory, owned, wrong, "unused-fixture");
  await journal.save();
  await assert.rejects(
    persistFileSelectionStaleExecutorIntent(journal, revocation.target),
    staleIntentRefusal,
  );
  await assert.rejects(lstat(marker), { code: "ENOENT" });
});

test("owned stale executor capture uses the isolated Workers HTTPS origin", {
  skip:
    !process.env.FORTIPI_SYNTHETIC_STALE_NAMESPACE_ROOT &&
    "requires the dedicated synthetic Linux namespace",
}, async (t) => {
  assert.equal(process.platform, "linux");
  const uid = process.getuid?.();
  assert.ok(uid !== undefined && uid > 0);
  const root = process.env.FORTIPI_SYNTHETIC_STALE_NAMESPACE_ROOT;
  assert.ok(root && root.startsWith(`${await realpath(tmpdir())}/fortipi-evidence-tls-`));
  assert.equal(root, await realpath(root));
  const stat = await lstat(root);
  assert.equal(stat.uid, uid);
  assert.equal(stat.mode & 0o7777, 0o700);
  await assertIsolatedSyntheticOrigin(root);
  const origin = `https://${syntheticWorkersHostname}`;
  for (const name of [
    "capture-success",
    "capture-ambiguous",
    "capture-occupied",
    "capture-wrong",
    "capture-unsaved",
  ] as const) {
    const { directory, journal, owned, path, marker, revocation } = await staleWriterFixture(t, {
      scratch: resolve(root, name),
      origin,
    });
    const capturePath = resolve(
      directory,
      "stale-executor-capture/revocation-observations/owned-revocations.json",
    );
    const before = await readFile(path);
    const receipt = {
      operationId: `server-operation-${name}`,
      revocationId: `server-revocation-${name}`,
    };
    const requestBody = {
      requestId: revocation.requestId,
      expectedGeneration: revocation.target.generation,
    };
    const requestProjection = {
      operationId: "revokeExecutor",
      path: { id: revocation.target.executorId },
      query: {},
      body: requestBody,
    };
    const reopen = () =>
      fileSelectionJournal(
        directory,
        structuredClone(owned),
        new RoleContext(origin, staleFixtureAdmin),
        "unused-fixture",
      );
    const requestPath = `/v1/admin/executors/${encodeURIComponent(revocation.target.executorId)}/revoke`;
    const expectedRequests = {
      "capture-success": 2,
      "capture-ambiguous": 1,
      "capture-occupied": 2,
      "capture-wrong": 0,
      "capture-unsaved": 0,
    }[name];
    let arrivals = 0;
    let invalid = false;
    const server = createServer(
      {
        key: await readFile(resolve(root, "leaf.key")),
        cert: await readFile(resolve(root, "leaf.pem")),
      },
      async (request, response) => {
        arrivals++;
        try {
          assert.ok(arrivals <= expectedRequests);
          assert.equal((request.socket as TLSSocket).servername, syntheticWorkersHostname);
          assert.equal(request.headers.host, syntheticWorkersHostname);
          assert.equal(request.headers.authorization, `Bearer ${staleFixtureAdmin}`);
          assert.equal(request.method, "POST");
          assert.equal(request.url, requestPath);
          const parts: Buffer[] = [];
          let size = 0;
          for await (const part of request) {
            const bytes = Buffer.from(part);
            size += bytes.length;
            assert.ok(size <= 1024);
            parts.push(bytes);
          }
          assert.deepEqual(JSON.parse(Buffer.concat(parts).toString()), requestBody);
          assert.deepEqual(await readFile(path), before);
          const markerStat = await lstat(marker);
          assert.ok(markerStat.isFile());
          assert.equal(markerStat.mode & 0o7777, 0o600);
          assert.deepEqual(JSON.parse(await readFile(marker, "utf8")), {
            schemaVersion: 1,
            ownershipSha256: sha256(before),
            request: requestProjection,
          });
          if (name === "capture-ambiguous") {
            response.destroy();
            return;
          }
          if (name === "capture-occupied" && arrivals === 2)
            await mkdir(dirname(capturePath), { mode: 0o700 });
          const state = arrivals === 1 ? "pending" : "complete";
          response.writeHead(state === "pending" ? 202 : 200, {
            "Content-Type": "application/json",
          });
          response.end(
            JSON.stringify({
              ...receipt,
              state,
              pendingRecipients:
                state === "pending" ? [{ kind: "agent", id: "synthetic-recipient" }] : [],
            }),
          );
        } catch {
          invalid = true;
          response.destroy();
        }
      },
    );
    server.listen(443, "127.0.0.1");
    await once(server, "listening");
    try {
      if (name === "capture-success") {
        const captured = await captureFileSelectionStaleExecutor(journal, revocation.target);
        const original: unknown = JSON.parse(before.toString("utf8"));
        assertSelectionOwnership(original);
        const expected = {
          schemaVersion: 1,
          sourceCommit: original.sourceCommit,
          candidateSha256: original.candidateSha256,
          scope: original.scope,
          producer: original.producer,
          jobId: original.jobId,
          ownershipSha256: sha256(before),
          intentSha256: sha256(await readFile(marker)),
          observationCount: 2,
          request: requestProjection,
          response: { status: 200, body: { ...receipt, state: "complete", pendingRecipients: [] } },
        };
        const capturedBytes = await readFile(capturePath);
        assert.deepEqual(captured.record, expected);
        assert.equal(capturedBytes.toString(), `${canonicalJson(expected)}\n`);
        assert.deepEqual(captured.stored, {
          sha256: sha256(capturedBytes),
          byteLength: capturedBytes.length,
        });
      } else {
        const target =
          name === "capture-wrong"
            ? { ...revocation.target, generation: revocation.target.generation + 1 }
            : revocation.target;
        const current = name === "capture-unsaved" ? reopen() : journal;
        await assert.rejects(
          captureFileSelectionStaleExecutor(current, target),
          staleIntentRefusal,
        );
        await assert.rejects(lstat(capturePath), { code: "ENOENT" });
      }
      assert.deepEqual(await readFile(path), before);
      if (expectedRequests === 0) {
        await assert.rejects(lstat(marker), { code: "ENOENT" });
      } else {
        const markerBytes = await readFile(marker);
        const priorMarker = await lstat(marker);
        const captureBytes = name === "capture-success" ? await readFile(capturePath) : undefined;
        await assert.rejects(
          captureFileSelectionStaleExecutor(journal, revocation.target),
          staleIntentRefusal,
        );
        const repeated = reopen();
        await repeated.save();
        const reopenedOwnership = await readFile(path);
        assert.equal(
          reopenedOwnership.toString(),
          `${canonicalJson({ ...JSON.parse(before.toString("utf8")), checkedAt: repeated.ownership.checkedAt })}\n`,
        );
        await assert.rejects(
          captureFileSelectionStaleExecutor(repeated, revocation.target),
          staleIntentRefusal,
        );
        assert.deepEqual(await readFile(path), reopenedOwnership);
        assert.equal((await lstat(marker)).ino, priorMarker.ino);
        assert.deepEqual(await readFile(marker), markerBytes);
        if (captureBytes) {
          assert.deepEqual(await readFile(capturePath), captureBytes);
        } else {
          await assert.rejects(lstat(capturePath), { code: "ENOENT" });
        }
      }
      assert.equal(revocation.receipt, undefined);
      assert.equal(arrivals, expectedRequests);
      assert.equal(invalid, false);
    } catch {
      throw new Error(
        `Synthetic capture case ${name}: ${invalid ? "invalid-request" : `requests-${Math.min(arrivals, 9)}`}`,
      );
    } finally {
      const closed = once(server, "close");
      server.close();
      server.closeAllConnections();
      await closed;
    }
  }
  await exerciseOwnedCleanupCapture(t, root, origin);
});

async function exerciseOwnedCleanupCapture(t: TestContext, root: string, origin: string) {
  for (const fault of [
    "none",
    "lost-response",
    "occupied-storage",
    "duplicate-operation",
    "duplicate-revocation",
    "missing-stale",
    "transient-context",
    "foreign-stale-context",
    "foreign-stale-lineage",
    "unobserved-stale",
    "mismatched-stale",
  ] as const) {
    const { directory, journal, owned, path, marker, revocation, roles } = await staleWriterFixture(
      t,
      {
        scratch: resolve(root, `cleanup-${fault}`),
        origin,
      },
    );
    const { body } = owned;
    const peer = body.roles.find((r) => r.name === "peer-b");
    const other = body.roles.find((r) => r.name === "peer-a");
    const [otherExecutor] = body.executorRevocations;
    assert.ok(peer?.mint && peer.credential && other && otherExecutor);
    other.issuance = "known";
    other.credential = { ...peer.credential, credentialId: "fixture-peer-a" };
    other.mint = {
      role: "executor",
      expiresAt: body.createdAt + 55 * 60_000,
      requestId: other.mintRequestId,
      executorId: otherExecutor.target.executorId,
      grants: [
        {
          grantId: "fixture-peer-a-grant",
          version: 1,
          resources: { ...emptySelectionScope(), executorIds: [otherExecutor.target.executorId] },
        },
      ],
    };
    other.mintSha256 = sha256(canonicalJson(other.mint));
    await journal.save();

    const cleanupRoot = resolve(directory, "cleanup-revocation-capture");
    const asReceipt = (id: string) => ({
      operationId: `fixture-operation-${id}`,
      revocationId: `fixture-revocation-${id}`,
    });
    const staleReceipt = asReceipt("stale");
    const credentials = body.roles.flatMap((r, roleIndex) =>
      r.credential
        ? [
            {
              index: body.executorRevocations.length + roleIndex,
              operationId: "revokeCredential",
              subject: r.credential.credentialId,
              body: { requestId: r.revokeRequestId, expectedGeneration: r.credential.generation },
            },
          ]
        : [],
    );
    assert.ok(credentials.length >= 3);
    const otherRequest = {
      index: 0,
      operationId: "revokeExecutor",
      subject: otherExecutor.target.executorId,
      body: {
        requestId: otherExecutor.requestId,
        expectedGeneration: otherExecutor.target.generation,
      },
    };
    const noExecutorEvidence = fault === "unobserved-stale" || fault === "mismatched-stale";
    const expected = noExecutorEvidence ? credentials : [otherRequest, ...credentials];
    const faultRow = credentials[0];
    assert.ok(faultRow);
    const pendingRow = credentials[1];
    assert.ok(pendingRow);
    const capturePath = (index: number) =>
      resolve(cleanupRoot, String(index), "revocation-observations/owned-revocations.json");
    const stalePath = resolve(
      directory,
      "stale-executor-capture/revocation-observations/owned-revocations.json",
    );
    let cleanupBytes: Buffer | undefined;
    let staleArrivals = 0;
    let invalid = false;
    const sent = new Map<number, number>();
    const server = createServer(
      {
        key: await readFile(resolve(root, "leaf.key")),
        cert: await readFile(resolve(root, "leaf.pem")),
      },
      async (request, response) => {
        try {
          assert.equal((request.socket as TLSSocket).servername, syntheticWorkersHostname);
          assert.equal(request.headers.host, syntheticWorkersHostname);
          assert.equal(request.headers.authorization, `Bearer ${staleFixtureAdmin}`);
          assert.equal(request.method, "POST");
          const chunks: Buffer[] = [];
          let size = 0;
          for await (const chunk of request) {
            const bytes = Buffer.from(chunk);
            size += bytes.length;
            assert.ok(size <= 1024);
            chunks.push(bytes);
          }
          const input = JSON.parse(Buffer.concat(chunks).toString("utf8"));
          let receipt: ReturnType<typeof asReceipt>;
          let pending: boolean;
          if (!cleanupBytes) {
            staleArrivals++;
            assert.ok(staleArrivals <= 2);
            assert.equal(request.url, `/v1/admin/executors/${revocation.target.executorId}/revoke`);
            const originalIntent = JSON.parse(await readFile(marker, "utf8"));
            assert.deepEqual(input, originalIntent.request.body);
            assert.equal(originalIntent.ownershipSha256, sha256(await readFile(path)));
            pending = staleArrivals === 1;
            receipt = staleReceipt;
          } else {
            const row = expected.find((r) => r.body.requestId === input.requestId);
            assert.ok(row);
            assert.equal(
              request.url,
              `/v1/admin/${row.operationId === "revokeCredential" ? "credentials" : "executors"}/${row.subject}/revoke`,
            );
            assert.deepEqual(input, row.body);
            assert.deepEqual(await readFile(path), cleanupBytes);
            const intent = JSON.parse(
              await readFile(
                resolve(directory, "selection-cleanup-intent-reservation.json"),
                "utf8",
              ),
            );
            assert.equal(intent.intentSha256, sha256(cleanupBytes));
            const count = (sent.get(row.index) ?? 0) + 1;
            sent.set(row.index, count);
            assert.ok(count <= (row === pendingRow ? 2 : 1));
            if (row === faultRow && fault === "lost-response") {
              response.destroy();
              return;
            }
            if (row === faultRow && fault === "occupied-storage")
              await mkdir(dirname(capturePath(row.index)), { mode: 0o700 });
            receipt = asReceipt(String(row.index));
            const collision = asReceipt("collision");
            if (fault === "duplicate-operation") {
              if (row === faultRow)
                receipt = {
                  operationId: staleReceipt.operationId,
                  revocationId: collision.revocationId,
                };
              if (row === pendingRow) receipt.revocationId = collision.revocationId;
            }
            if (fault === "mismatched-stale" && row === faultRow)
              receipt.revocationId = staleReceipt.revocationId;
            if (fault === "duplicate-revocation") {
              if (row === faultRow)
                receipt = {
                  operationId: collision.operationId,
                  revocationId: staleReceipt.revocationId,
                };
              if (row === pendingRow) receipt.operationId = collision.operationId;
            }
            if (fault === "transient-context" && row === expected[0]) {
              const alternative = new RoleContext(origin, staleFixtureAdmin);
              Object.defineProperty(journal, "roles", {
                configurable: true,
                get() {
                  Object.defineProperty(journal, "roles", { configurable: true, value: roles });
                  return alternative;
                },
              });
            }
            pending = row === pendingRow && count === 1;
          }
          response.writeHead(pending ? 202 : 200, { "Content-Type": "application/json" });
          response.end(
            JSON.stringify({
              ...receipt,
              state: pending ? "pending" : "complete",
              pendingRecipients: pending ? [{ kind: "agent", id: "synthetic-recipient" }] : [],
            }),
          );
        } catch {
          invalid = true;
          response.destroy();
        }
      },
    );
    server.listen(443, "127.0.0.1");
    await once(server, "listening");
    try {
      let staleBytes: Buffer | undefined;
      if (fault === "unobserved-stale")
        await persistFileSelectionStaleExecutorIntent(journal, revocation.target);
      else {
        const stale = await captureFileSelectionStaleExecutor(journal, revocation.target);
        staleBytes = await readFile(stalePath);
        revocation.receipt = stale.record.response.body;
      }
      const markerBytes = await readFile(marker);
      body.setupStage = "phase-f-rollout";
      body.setupCase = null;
      body.setupStep = "enter-stage";
      if (fault === "foreign-stale-lineage") owned.jobId++;
      if (fault === "mismatched-stale") revocation.requestId = randomUUID();
      await journal.save();
      if (fault === "foreign-stale-context")
        Object.defineProperty(journal, "roles", {
          configurable: true,
          value: new RoleContext(origin, staleFixtureAdmin),
        });
      await persistFileSelectionCleanupIntent(journal);
      cleanupBytes = await readFile(path);
      if (fault === "missing-stale") await rm(stalePath);
      if (
        fault === "transient-context" ||
        fault === "foreign-stale-context" ||
        fault === "foreign-stale-lineage"
      ) {
        await assert.rejects(captureFileSelectionCleanupRevocations(journal), {
          message: "File-backed cleanup revocation capture refused",
        });
        assert.equal(staleArrivals, 2);
        assert.equal(invalid, false);
        assert.deepEqual([...sent], fault === "transient-context" ? [[0, 1]] : []);
        assert.deepEqual(await readFile(path), cleanupBytes);
        await assert.rejects(lstat(capturePath(0)), { code: "ENOENT" });
        if (fault === "transient-context") assert.equal(journal.roles, roles);
        await assert.rejects(captureFileSelectionCleanupRevocations(journal));
        continue;
      }
      const result = await captureFileSelectionCleanupRevocations(journal);
      assert.equal(staleArrivals, fault === "unobserved-stale" ? 0 : 2);
      assert.equal(invalid, false);
      assert.equal(result.length, body.roles.length + body.executorRevocations.length);
      assert.deepEqual(
        [...sent],
        expected.map((row) => [row.index, row === pendingRow ? 2 : 1]),
      );
      assert.deepEqual(await readFile(path), cleanupBytes);
      assert.deepEqual(await readFile(marker), markerBytes);
      assert.ok(fault === "unobserved-stale" || staleBytes);
      assert.deepEqual(
        result[1],
        fault === "missing-stale" || noExecutorEvidence || !staleBytes
          ? { index: 1, state: "unknown" }
          : {
              index: 1,
              state: "complete",
              stored: { byteLength: staleBytes.length, sha256: sha256(staleBytes) },
            },
      );
      if (staleBytes && fault !== "missing-stale")
        assert.deepEqual(await readFile(stalePath), staleBytes);
      if (noExecutorEvidence) assert.deepEqual(result[0], { index: 0, state: "unknown" });
      if (!staleBytes) await assert.rejects(lstat(stalePath), { code: "ENOENT" });
      const noIssue = body.roles.findIndex((role) => role.issuance === "not-attempted") + 2;
      assert.ok(noIssue >= 2);
      assert.deepEqual(result[noIssue], { index: noIssue, state: "not-issued" });
      for (const row of expected) {
        const colliding =
          (fault === "duplicate-operation" || fault === "duplicate-revocation") &&
          (row === faultRow || row === pendingRow);
        if (
          colliding ||
          (row === faultRow &&
            (fault === "lost-response" ||
              fault === "occupied-storage" ||
              fault === "mismatched-stale"))
        ) {
          assert.deepEqual(result[row.index], { index: row.index, state: "unknown" });
          await assert.rejects(lstat(capturePath(row.index)), { code: "ENOENT" });
          continue;
        }
        const expectedRecord: Record<string, unknown> = {
          schemaVersion: 1,
          sourceCommit: owned.sourceCommit,
          candidateSha256: owned.candidateSha256,
          scope: owned.scope,
          producer: owned.producer,
          jobId: owned.jobId,
          deployment: body.issuanceDeployment,
          ownershipSha256: sha256(cleanupBytes),
          intentSha256: sha256(
            await readFile(resolve(directory, "selection-cleanup-intent-reservation.json")),
          ),
          index: row.index,
          observationCount: row === pendingRow ? 2 : 1,
          request: {
            operationId: row.operationId,
            path: { id: row.subject },
            query: {},
            body: row.body,
          },
          response: {
            status: 200,
            body: { ...asReceipt(String(row.index)), state: "complete", pendingRecipients: [] },
          },
        };
        const captured: Buffer = await readFile(capturePath(row.index));
        assert.equal(captured.toString(), `${canonicalJson(expectedRecord)}\n`);
        assert.deepEqual(result[row.index], {
          index: row.index,
          state: "complete",
          stored: { byteLength: captured.length, sha256: sha256(captured) },
        });
      }
      const closedCount = [...sent];
      await assert.rejects(captureFileSelectionCleanupRevocations(journal));
      const reopened = fileSelectionJournal(
        directory,
        structuredClone(owned),
        new RoleContext(origin, staleFixtureAdmin),
        "unused-fixture",
      );
      await assert.rejects(captureFileSelectionCleanupRevocations(reopened));
      assert.deepEqual([...sent], closedCount);
    } finally {
      const closed = once(server, "close");
      server.close();
      server.closeAllConnections();
      await closed;
    }
  }
}

test(
  "reads exact saveJson bytes without changing the input, ownership file or journal members",
  posix,
  async (t) => {
    const { directory, path, owned } = await fixture(t);
    addCleanupCoordinates(owned);
    assertSelectionOwnership(owned);
    const expected = structuredClone(owned);
    await saveJson(path, owned, false);
    const bytes = await readFile(path);
    const before = await lstat(path);
    assert.equal(before.mode & 0o7777, 0o600);
    assert.equal(before.nlink, 1);
    assert.equal(await assertLocalSelectionCleanupIntentReadback(directory, expected), undefined);
    assert.deepEqual(expected, owned);
    assert.deepEqual(await readFile(path), bytes);
    const after = await lstat(path);
    for (const key of ["ino", "mode", "mtimeMs", "ctimeMs"] as const)
      assert.equal(after[key], before[key]);
    assert.deepEqual(await readdir(directory), ["ownership"]);
    assert.deepEqual(await readdir(dirname(path)), ["selection-ownership.json"]);
  },
);

test(
  "generic persistence acknowledgement and exact bytes at another member do not establish readback",
  posix,
  async (t) => {
    const { directory, path, owned } = await fixture(t);
    const roles = new RoleContext("http://127.0.0.1:1", "synthetic-readback-fixture-value-001");
    let acknowledgement = 0;
    const journal = new SelectionJournal(owned, roles, "unused-fixture", async () => {
      acknowledgement++;
    });
    await journal.save();
    assert.equal(acknowledgement, 1);
    await saveJson(resolve(directory, "selection-ownership.json"), owned, false);
    await assert.rejects(assertLocalSelectionCleanupIntentReadback(directory, owned), refusal);
    assert.equal(acknowledgement, 1);
    await assert.rejects(lstat(path), { code: "ENOENT" });
    await saveJson(path, owned, false);
    await assertLocalSelectionCleanupIntentReadback(directory, owned);
  },
);

test(
  "refuses noncanonical, truncated and oversized ownership bytes after a real save",
  posix,
  async (t) => {
    const { directory, path, owned } = await fixture(t);
    await saveJson(path, owned, false);
    const original = await readFile(path);
    for (const bytes of [
      Buffer.concat([Buffer.from(" "), original.subarray(0, original.length - 1)]),
      original.subarray(0, original.length - 2),
      Buffer.concat([original, Buffer.alloc(1_048_576, 0x20)]),
    ]) {
      await writeFile(path, bytes);
      await assert.rejects(assertLocalSelectionCleanupIntentReadback(directory, owned), refusal);
      assert.deepEqual(await readFile(path), bytes);
    }
    await saveJson(path, owned, false);
    await assertLocalSelectionCleanupIntentReadback(directory, owned);
  },
);

test(
  "refuses separately saved substitutes for phase B, owner lineage or cleanup coordinates",
  posix,
  async (t) => {
    const { directory, path, owned, deployment } = await fixture(t);
    const variants = [
      (other: SelectionOwnership) => {
        const phaseB = other.body.phases[1];
        assert.ok(phaseB);
        phaseB.deployment = deployment(phaseB.target, "f", bObservedAt);
        other.body.issuanceDeployment = structuredClone(phaseB.deployment);
      },
      (other: SelectionOwnership) => {
        other.producer.runAttempt++;
      },
      (other: SelectionOwnership) => {
        other.jobId++;
      },
      (other: SelectionOwnership) => {
        const credential = other.body.roles.find((role) => role.name === "peer-b")?.credential;
        assert.ok(credential);
        credential.generation++;
      },
      (other: SelectionOwnership) => {
        other.body.cleanupIntentAt = "2026-12-28T12:03:01.000Z";
      },
      (other: SelectionOwnership) => {
        const peer = other.body.roles.find((role) => role.name === "peer-b");
        assert.ok(peer);
        peer.revokeRequestId = "different-stable-request";
      },
    ];
    await saveJson(path, owned, false);
    await assertLocalSelectionCleanupIntentReadback(directory, owned);
    for (const change of variants) {
      const other = structuredClone(owned);
      change(other);
      // Each substitute is independently admissible as its own exact snapshot.
      await saveJson(path, other, false);
      await assertLocalSelectionCleanupIntentReadback(directory, other);
      await assert.rejects(assertLocalSelectionCleanupIntentReadback(directory, owned), refusal);
    }
  },
);

test("holds the original expected snapshot across asynchronous readback", posix, async (t) => {
  const { directory, path, owned, peer } = await fixture(t);
  await saveJson(path, owned, false);
  const inFlight = assertLocalSelectionCleanupIntentReadback(directory, owned);
  peer.revokeRequestId = "later-request";
  await inFlight;
  await assert.rejects(assertLocalSelectionCleanupIntentReadback(directory, owned), refusal);
});

test(
  "matching bytes cannot admit invalid intent, wrong setup, unfinished A/B or terminal records",
  posix,
  async (t) => {
    const { directory, path, owned, deployment } = await fixture(t);
    const variants: ((body: SelectionOwnership["body"]) => void)[] = [
      (body) => {
        delete body.cleanupIntentAt;
      },
      (body) => {
        body.cleanupIntentAt = cleanupIntentAt.replace(".000Z", "Z");
      },
      (body) => {
        body.cleanupIntentAt = "2026-12-28T12:05:00.000Z";
      },
      (body) => {
        body.setupStage = "cleanup";
      },
      (body) => {
        body.setupStage = "phase-b-rollout";
      },
      (body) => {
        body.phases.pop();
      },
      (body) => {
        const phase = body.phases[1];
        assert.ok(phase);
        delete phase.deployment;
      },
      (body) => {
        body.phases.push({
          phase: "f",
          target: body.reviewedTarget,
          intentAt: cleanupIntentAt,
          deployment: deployment(body.reviewedTarget, "f", cleanupIntentAt),
        });
      },
      (body) => {
        body.cleanup = {
          schemaVersion: 1,
          state: "blocked",
          roles: [],
          stages: [],
          jobs: [],
          admissions: [],
          executors: [],
        };
      },
      (body) => {
        body.setupFailure = {
          stage: "phase-f-rollout",
          case: null,
          step: "enter-stage",
          category: "local",
          operationId: null,
          status: null,
          code: null,
          retryable: null,
          retryAfterMs: null,
        };
      },
      (body) => {
        const role = body.roles[0];
        assert.ok(role);
        role.revokeRequestId = role.mintRequestId;
      },
    ];
    for (const change of variants) {
      const rejected = structuredClone(owned);
      change(rejected.body);
      assertSelectionOwnership(rejected);
      await saveJson(path, rejected, false);
      await assert.rejects(assertLocalSelectionCleanupIntentReadback(directory, rejected), refusal);
    }
  },
);

function phasesOf(owned: SelectionOwnership) {
  const [a, b] = owned.body.phases;
  assert.ok(a?.deployment && b?.deployment);
  return { a, b, observedA: a.deployment, observedB: b.deployment };
}

async function assertSavedRefusal(directory: string, path: string, owned: SelectionOwnership) {
  assertSelectionOwnership(owned);
  await saveJson(path, owned, false);
  assert.ok((await readFile(path)).equals(Buffer.from(`${canonicalJson(owned)}\n`)));
  await assert.rejects(assertLocalSelectionCleanupIntentReadback(directory, owned), refusal);
}

test("matching bytes must bind phase runtime and shared assets", posix, async (t) => {
  const { directory, path, owned } = await fixture(t);
  const changes: Record<string, (phases: ReturnType<typeof phasesOf>) => void> = {
    "A uses the B runtime digest": ({ observedA, observedB }) => {
      observedA.runtimeConfigSha256 = observedB.runtimeConfigSha256;
    },
    "B uses the A runtime digest": ({ observedA, observedB }) => {
      observedB.runtimeConfigSha256 = observedA.runtimeConfigSha256;
    },
    "A reports a different configuration version": ({ observedA }) => {
      observedA.publicConfigurationVersion++;
    },
    "B reports a different configuration version": ({ observedB }) => {
      observedB.publicConfigurationVersion++;
    },
    "B claims a different asset manifest": ({ observedB }) => {
      observedB.assetManifestSha256 = sha256("other manifest");
    },
  };
  for (const [name, change] of Object.entries(changes))
    await t.test(name, async () => {
      const rejected = structuredClone(owned);
      const phases = phasesOf(rejected);
      change(phases);
      rejected.body.issuanceDeployment = structuredClone(phases.observedB);
      await assertSavedRefusal(directory, path, rejected);
    });
});

test("matching bytes must preserve inclusive phase and cleanup chronology", posix, async (t) => {
  const { directory, path, owned } = await fixture(t);
  await t.test("recovered original A/B timestamps can precede journal creation", async () => {
    await saveJson(path, owned, false);
    await assertLocalSelectionCleanupIntentReadback(directory, owned);
  });
  await t.test("staged intent can equal its original observation", async () => {
    const accepted = structuredClone(owned);
    const { a, b, observedA, observedB } = phasesOf(accepted);
    a.intentAt = observedA.checkedAt;
    b.intentAt = observedB.checkedAt;
    await saveJson(path, accepted, false);
    await assertLocalSelectionCleanupIntentReadback(directory, accepted);
  });
  await t.test("adjacent phase and cleanup boundaries can share a timestamp", async () => {
    const accepted = structuredClone(owned);
    const { b, observedA, observedB } = phasesOf(accepted);
    b.intentAt = observedA.checkedAt;
    observedB.checkedAt = cleanupIntentAt;
    accepted.body.issuanceDeployment = structuredClone(observedB);
    accepted.checkedAt = cleanupIntentAt;
    await saveJson(path, accepted, false);
    await assertLocalSelectionCleanupIntentReadback(directory, accepted);
  });
  const changes: Record<string, (phases: ReturnType<typeof phasesOf>) => void> = {
    "A is observed before its own intent": ({ a, observedA }) => {
      [a.intentAt, observedA.checkedAt] = [observedA.checkedAt, a.intentAt];
    },
    "B intent precedes A observation": ({ b, observedA }) => {
      [b.intentAt, observedA.checkedAt] = [observedA.checkedAt, b.intentAt];
    },
    "B is observed before its own intent": ({ b, observedB }) => {
      [b.intentAt, observedB.checkedAt] = [observedB.checkedAt, b.intentAt];
    },
    "B observation follows the saved cleanup intent": ({ observedB }) => {
      observedB.checkedAt = checkedAt;
    },
  };
  for (const [name, change] of Object.entries(changes))
    await t.test(name, async () => {
      const rejected = structuredClone(owned);
      const phases = phasesOf(rejected);
      change(phases);
      rejected.body.issuanceDeployment = structuredClone(phases.observedB);
      await assertSavedRefusal(directory, path, rejected);
    });
});

function cleanupCoordinates(owned: SelectionOwnership) {
  const { body } = owned;
  const [inspect, dispatch] = body.admissions;
  const [job] = body.jobs;
  const [stage] = body.stages;
  assert.ok(inspect?.receipt && dispatch?.receipt && job && stage);
  return { body, inspect, dispatch, inspectReceipt: inspect.receipt, job, stage };
}

test("matching bytes must bind owners and cleanup requests", posix, async (t) => {
  const { directory, path, owned } = await fixture(t);
  addCleanupCoordinates(owned);
  const changes: Record<string, (coordinates: ReturnType<typeof cleanupCoordinates>) => void> = {
    "agent uses another well-formed request": ({ body }) => {
      body.agentRequestId = randomUUID();
    },
    "workspace uses another candidate's selection request": ({ body }) => {
      body.workspaceRequestId = releaseWorkspaceRequestId(sha256("another candidate"), "workspace");
    },
    "job row carries an unexpected field": ({ job }) => {
      Object.assign(job, { attempt: 2 });
    },
    "job ID is malformed": ({ job }) => {
      job.jobId = "not a job coordinate";
    },
    "job conversation does not own the receipt": ({ job }) => {
      job.conversationId = "another-conversation";
    },
    "job has no admission for its task": ({ job }) => {
      job.taskId = "another-task";
    },
    "job uses an independent cancellation request": ({ job }) => {
      job.cancelRequestId = randomUUID();
    },
    "job points to an inspect receipt": ({ inspect, inspectReceipt, job }) => {
      job.taskId = inspectReceipt.taskId;
      job.cancelRequestId = inspect.cancelRequestId;
    },
    "job points to a dispatch without a known receipt": ({ dispatch }) => {
      dispatch.state = "unknown";
      delete dispatch.receipt;
      delete dispatch.task;
    },
    "job is recorded twice": ({ body, job }) => {
      body.jobs.push({ ...job });
    },
    "two job IDs claim the same dispatch": ({ body, job }) => {
      body.jobs.push({ ...job, jobId: "another-job" });
    },
    "inspect cancellation ID is over the bound": ({ inspect }) => {
      inspect.cancelRequestId = "x".repeat(129);
    },
    "unrelated operation reuses a shared cancel ID": ({ body, dispatch, job }) => {
      job.cancelRequestId = dispatch.cancelRequestId = body.conversationRequestIds[dispatch.name];
    },
    "lease release ID is malformed": ({ stage }) => {
      stage.releaseRequestId = "not a release coordinate";
    },
    "lease release reuses the acquire request": ({ stage }) => {
      stage.releaseRequestId = stage.acquire.requestId;
    },
    "lease release reuses the original task cancellation": ({ stage, job }) => {
      stage.releaseRequestId = job.cancelRequestId;
    },
  };
  for (const [name, change] of Object.entries(changes))
    await t.test(name, async () => {
      const rejected = structuredClone(owned);
      change(cleanupCoordinates(rejected));
      await assertSavedRefusal(directory, path, rejected);
    });
});

test("refuses an exact valid verify-existing journal", posix, async (t) => {
  const { directory, path, owned } = await fixture(t);
  const { body } = owned;
  body.mode = "verify-existing";
  body.setupStage = "verify-selection";
  body.nativeClosure = "not-started";
  body.phases = [];
  body.executorRevocations = [];
  delete body.setupAttempts;
  body.workspaceRequestId = randomUUID();
  body.agentId = "fixture-agent";
  body.workspaceId = "fixture-workspace";
  body.conversations = Object.fromEntries(
    Object.keys(body.conversationRequestIds).map((name) => [name, `fixture-${name}`]),
  );
  body.roles = body.roles.map(({ name, mintRequestId, revokeRequestId }) => ({
    name,
    mintRequestId,
    revokeRequestId,
    issuance: "not-attempted",
  }));
  assertSelectionOwnership(owned);
  await saveJson(path, owned, false);
  await assert.rejects(assertLocalSelectionCleanupIntentReadback(directory, owned), refusal);
});

test(
  "refuses a non-private file, hard link and symbolic member even with the exact bytes",
  posix,
  async (t) => {
    const { scratch, directory, path, owned } = await fixture(t);
    await saveJson(path, owned, false);
    await chmod(path, 0o640);
    await assert.rejects(assertLocalSelectionCleanupIntentReadback(directory, owned), refusal);
    await chmod(path, 0o600);
    const alias = resolve(scratch, "alias.json");
    await link(path, alias);
    assert.equal((await lstat(path)).nlink, 2);
    await assert.rejects(assertLocalSelectionCleanupIntentReadback(directory, owned), refusal);
    await rm(path);
    await symlink(alias, path);
    await assert.rejects(assertLocalSelectionCleanupIntentReadback(directory, owned), refusal);
    await saveJson(path, owned, false);
    await assertLocalSelectionCleanupIntentReadback(directory, owned);
  },
);

test(
  "refuses noncanonical paths, linked root or member directory, and writable ancestry",
  posix,
  async (t) => {
    const { scratch, directory, path, owned } = await fixture(t);
    await saveJson(path, owned, false);
    await assert.rejects(
      assertLocalSelectionCleanupIntentReadback(`${directory}/.`, owned),
      refusal,
    );
    const alias = resolve(scratch, "linked-journal");
    await symlink(directory, alias);
    await assert.rejects(assertLocalSelectionCleanupIntentReadback(alias, owned), refusal);
    const sibling = resolve(scratch, "sibling");
    await mkdir(sibling, { mode: 0o700 });
    await symlink(dirname(path), resolve(sibling, "ownership"));
    await assert.rejects(assertLocalSelectionCleanupIntentReadback(sibling, owned), refusal);
    for (const [parent, mode] of [
      [scratch, 0o770],
      [directory, 0o750],
      [dirname(path), 0o750],
    ] as const) {
      await chmod(parent, mode);
      await assert.rejects(assertLocalSelectionCleanupIntentReadback(directory, owned), refusal);
      await chmod(parent, 0o700);
    }
    await assertLocalSelectionCleanupIntentReadback(directory, owned);
  },
);
