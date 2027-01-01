import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { readFile } from "node:fs/promises";
import { test } from "node:test";
import { promisify } from "node:util";
import {
  emptySelectionScope,
  selectionExportScope,
} from "../../../tests/clients/live-selection-tools.ts";
import { deviceTargetIdentitySha256 } from "../../device-phase-artifacts.ts";
import type { SelectionCaseProof, SelectionJournal } from "../../live-selection-evidence.ts";
import * as selectionEvidence from "../../live-selection-evidence.ts";
import { childEnvironment } from "../../prepare-release.ts";
import type {
  SelectionSettlementEnvelope,
  SelectionSettlementIdentity,
  SelectionSettlementWriterMember,
} from "../../selection-settlement-envelope.ts";
import type { TargetDescriptor } from "../../target-descriptor.ts";
import {
  canonicalJson,
  type DeploymentIdentity,
  object,
  REPOSITORY_ID,
  sha256,
} from "../../verify-release-gates.ts";
import { candidate, fact } from "./fixtures.ts";

const { createSelectionOwnership, selectionTarget } = selectionEvidence;
const caseOrder = [
  "preferred-a",
  "preferred-b",
  "override-a",
  "stale-revision",
  "expired-grant",
  "stale-executor",
] as const;
const ownerPath = "ownership/selection-ownership.json";
const custodyPath = "custody/selection-custody.json";
const intentPath = "selection-cleanup-intent-reservation.json";
const nativePath = "components/native.json";
const writerPath = "components/writer.json";
const staleIntentPath = "revocations/stale-intent.json";
const staleResponsePath = "revocations/stale-response.json";
const witnessPath = (name: string) => `cases/${name}.witness.json`;
const proofPath = (name: string) => `cases/${name}.proof.json`;
const cleanupPath = (index: number) => `revocations/cleanup-${index}.json`;
const encode = (value: unknown, newline = "\n") => Buffer.from(canonicalJson(value) + newline);
function present<T>(value: T | undefined): T {
  assert.notEqual(value, undefined, "Missing index fixture data");
  return value as T;
}

// Synthetic index fixtures. No original capture, Writer receipt validation, native execution,
// ciphertext authentication, or authenticated producer is exercised by these tests.
async function settlementFixture({
  mode = "staged",
  staleIndex = 0,
  retainedReceiptIndices = [staleIndex],
  repeatedCredentialId = false,
}: {
  mode?: SelectionSettlementIdentity["mode"];
  staleIndex?: 0 | 1;
  retainedReceiptIndices?: readonly (0 | 1)[];
  repeatedCredentialId?: boolean;
} = {}) {
  const c = { ...candidate(), scope: "fortipi-ci-test", publishable: false };
  const operator = JSON.parse(
    await readFile(
      new URL(
        "../../../packages/fortipi-cli/templates/operator-config.example.json",
        import.meta.url,
      ),
      "utf8",
    ),
  );
  operator.runtime.routing = { kind: "prefer-local", targetIds: [] };
  const target: TargetDescriptor = {
    schemaVersion: 1,
    backend: "free",
    accountBindingSha256: sha256("fixture account"),
    operator,
  };
  const producer = {
    workflowPath: ".github/workflows/deploy.yml",
    workflowSha256: sha256("fixture workflow"),
    workflowId: 5,
    runId: 17,
    runAttempt: 2,
  };
  const checkedAt = "2026-12-28T12:03:00.000Z";
  const createdAt = "2026-12-28T12:01:00.000Z";
  const coords = {
    producer,
    jobId: 13,
    sourceCommit: c.sourceCommit,
    candidateSha256: sha256("fixture candidate"),
    scope: c.scope,
  };
  const owned = createSelectionOwnership(
    {
      loaded: { candidate: c, hash: coords.candidateSha256 },
      target,
      job: {
        producer,
        checkedAt,
        job: {
          id: coords.jobId,
          name: "initial-installed-deployment",
          runnerId: 14,
          runnerName: "fixture",
          labels: ["ubuntu-24.04"],
          startedAt: createdAt,
          completedAt: null,
        },
      },
    },
    ["executor-a", "executor-b"],
  );
  const { body } = owned;
  const makePhase = (phase: "a" | "b", ranked: string[]) => {
    const target = selectionTarget(body.reviewedTarget, ranked);
    const runtime = object(object(target.operator).runtime);
    const id = (variant: string) =>
      `${phase.repeat(8)}-${phase.repeat(4)}-4${phase.repeat(3)}-${variant}${phase.repeat(3)}-${phase.repeat(12)}`;
    const deployment: DeploymentIdentity = {
      schemaVersion: 1,
      sourceCommit: coords.sourceCommit,
      candidateSha256: coords.candidateSha256,
      accountBindingSha256: target.accountBindingSha256,
      workerName: operator.deployment.name,
      origin: operator.deployment.origin,
      slot: "production",
      backend: "free",
      capabilities: { plan: "free", loaders: false, containers: false },
      imageDigest: null,
      workerVersionId: id("8"),
      deploymentId: id("9"),
      versions: [{ versionId: id("8"), percentage: 100 }],
      configSha256: sha256(`config ${phase}`),
      runtimeConfigSha256: sha256(canonicalJson(runtime)),
      assetManifestSha256: c.assetManifestSha256,
      checkedAt: phase === "a" ? "2026-12-28T12:00:10.000Z" : "2026-12-28T12:00:30.000Z",
      publicConfigurationVersion: Number(runtime.version),
    };
    return {
      phase,
      target,
      intentAt: phase === "a" ? "2026-12-28T12:00:00.000Z" : "2026-12-28T12:00:20.000Z",
      deployment,
    };
  };
  const a = makePhase("a", body.executorIds);
  const b = makePhase("b", body.executorIds.toReversed());
  const receipt = (index: number) => ({
    state: "complete",
    pendingRecipients: [],
    operationId: `operation-${index}`,
    revocationId: `revocation-${index}`,
  });
  for (const index of retainedReceiptIndices)
    present(body.executorRevocations[index]).receipt = receipt(index);
  owned.checkedAt = checkedAt;
  const agentId = "selection-agent";
  Object.assign(body, {
    agentId,
    workspaceId: "selection-workspace",
    createdAt: Date.parse(createdAt),
    setupStage: "phase-f-rollout",
    setupCase: null,
    setupStep: "enter-stage",
    cleanupIntentAt: checkedAt,
    nativeClosure: "running",
    issuanceDeployment: b.deployment,
    phases: [a, b],
  });
  for (const name of caseOrder) body.conversations[name] = `conversation-${name}`;
  const envelopes = Object.fromEntries(
    body.roles.map((role) => {
      const repeated = repeatedCredentialId && role.name === "preferred-b-client";
      const credentialRef = {
        credentialId: repeated ? "fixture-preferred-a-client" : `fixture-${role.name}`,
        generation: repeated ? 2 : 1,
        grantVersion: 1,
      };
      const executor =
        role.name === "peer-a"
          ? body.executorIds[0]
          : role.name === "peer-b"
            ? body.executorIds[1]
            : undefined;
      const exportCase = caseOrder.find((name) => `${name}-export` === role.name);
      const resources = exportCase
        ? selectionExportScope(agentId, present(body.conversations[exportCase]))
        : { ...emptySelectionScope(), executorIds: executor ? [executor] : [] };
      const grant = { grantId: `grant-${role.name}`, version: 1, resources };
      const expiresAt = body.createdAt + 55 * 60_000;
      role.issuance = "known";
      role.credential = credentialRef;
      role.mint = {
        requestId: role.mintRequestId,
        expiresAt,
        ...(executor
          ? { role: "executor", executorId: executor }
          : { role: exportCase ? "admin" : "client" }),
        grants:
          role.name === "expired-grant-client"
            ? [grant, { ...grant, grantId: "second-grant" }]
            : [grant],
      };
      role.mintSha256 = sha256(canonicalJson(role.mint));
      const envelope = {
        schemaVersion: 1,
        frame: {
          sourceCommit: c.sourceCommit,
          candidateSha256: coords.candidateSha256,
          repositoryId: REPOSITORY_ID,
          runId: producer.runId,
          runAttempt: producer.runAttempt,
          targetIdentitySha256: deviceTargetIdentitySha256(b.deployment),
          credentialRef,
          createdAt: body.createdAt,
          expiresAt,
        },
        nonce: Buffer.alloc(12).toString("base64url"),
        tag: Buffer.alloc(16).toString("base64url"),
        ciphertext: "AA",
      };
      role.custodySha256 = sha256(canonicalJson(envelope));
      return [role.name, envelope];
    }),
  );
  const owner = encode(owned);
  const reservation = encode({
    schemaVersion: 1,
    predecessorSha256: sha256("predecessor"),
    intentSha256: sha256(owner),
  });
  const identity: SelectionSettlementIdentity = {
    ...coords,
    mode,
    phaseA: a.deployment,
    phaseB: b.deployment,
    ownershipSha256: sha256(owner),
    intentSha256: sha256(reservation),
  };
  const members = new Map<string, Buffer>([
    [ownerPath, owner],
    [custodyPath, encode({ schemaVersion: 1, ...coords, checkedAt, body: { roles: envelopes } })],
    [intentPath, reservation],
  ]);
  const interventionKinds: Partial<Record<(typeof caseOrder)[number], string>> = {
    "stale-revision": "revision",
    "expired-grant": "expiry",
    "stale-executor": "executor",
  };
  for (const name of caseOrder) {
    const coordinates = { name, agentId: body.agentId, conversationId: body.conversations[name] };
    const admittedAt = body.createdAt;
    const kind = interventionKinds[name];
    const proof = encode(
      {
        ...coordinates,
        admission: {},
        task: {},
        admittedAt,
        admittedEventSeq: 1,
        inspectAdmission: {},
        prompts: [`Full proof bytes for ${name}`],
        before: {},
        after: {},
        selected: {},
        expected: {},
        calls: {},
        exportOperationId: `export-${name}`,
        native: [],
        events: [],
        ...(kind ? { intervention: { kind } } : { job: {}, receipt: {}, nativeWrite: {} }),
      },
      "",
    );
    const rows = { admissions: [], exports: [] };
    const witness = {
      ...coordinates,
      proofSha256: sha256(proof),
      ownershipSha256: sha256(`saved ownership ${name}`),
      rowsSha256: sha256(canonicalJson(rows)),
      ...rows,
      artifacts: [],
      initial: {},
      snapshot: {},
      identity: {},
      window: {},
      workspace: {},
      admittedAt,
      outcome: {},
      ...(kind ? { refusalResult: {} } : { job: {}, receipt: {}, terminalEvent: {} }),
    };
    members.set(witnessPath(name), encode(witness, ""));
    members.set(proofPath(name), proof);
  }
  members.set(
    nativePath,
    encode({
      jobs: [{}, {}, {}],
      peers: body.executorRevocations.map(({ target }, i) => ({
        target,
        ledgerId: `ledger-${i}`,
        ledgerInstanceId: `instance-${i}`,
        drainedAt: checkedAt,
        closedAt: checkedAt,
      })),
    }),
  );
  const lineage = { ...coords, deployment: b.deployment };
  const stage = {
    release: { checkedAt, request: {}, response: {} },
    readback: {
      checkedAt,
      startedAt: checkedAt,
      request: { operationId: "getCommitReceipt", path: {}, query: {} },
      response: {},
    },
  };
  members.set(
    writerPath,
    encode({
      lineage,
      seed: {},
      revised: {},
      intervention: {},
      retention: {},
      stages: [stage, stage],
    }),
  );
  const requests = [
    ...body.executorRevocations.map(({ target, requestId }) => ({
      operationId: "revokeExecutor",
      path: { id: target.executorId },
      query: {},
      body: { requestId, expectedGeneration: target.generation },
    })),
    ...body.roles.map(({ credential, revokeRequestId }) => {
      assert.ok(credential);
      return {
        operationId: "revokeCredential",
        path: { id: credential.credentialId },
        query: {},
        body: { requestId: revokeRequestId, expectedGeneration: credential.generation },
      };
    }),
  ];
  const staleOwnership = sha256("original stale ownership");
  const staleIntent = encode({
    schemaVersion: 1,
    ownershipSha256: staleOwnership,
    request: requests[staleIndex],
  });
  const completed = (index: number) => ({
    request: requests[index],
    response: { status: 200, body: receipt(index) },
    observationCount: 1,
  });
  members.set(staleIntentPath, staleIntent);
  members.set(
    staleResponsePath,
    encode({
      schemaVersion: 1,
      ...coords,
      ownershipSha256: staleOwnership,
      intentSha256: sha256(staleIntent),
      ...completed(staleIndex),
    }),
  );
  requests.forEach((_, index) => {
    if (index !== staleIndex)
      members.set(
        cleanupPath(index),
        encode({
          schemaVersion: 1,
          ...lineage,
          index,
          ownershipSha256: identity.ownershipSha256,
          intentSha256: identity.intentSha256,
          ...completed(index),
        }),
      );
  });
  const envelope = (): SelectionSettlementEnvelope => ({
    schemaVersion: 1,
    identity: structuredClone(identity),
    files: [...members].map(([name, bytes]) => fact(name, bytes)),
  });
  return { members, identity, envelope, workspaceId: body.workspaceId };
}

async function fixture(options?: Parameters<typeof settlementFixture>[0]) {
  const { verifySelectionSettlementEnvelope } = await import(
    "../../selection-settlement-envelope.ts"
  );
  const { members, identity, envelope } = await settlementFixture(options);
  const verify = (bytes = encode(envelope()), expected = identity, digest = sha256(bytes)) =>
    verifySelectionSettlementEnvelope(
      bytes,
      { envelopeSha256: digest, identity: expected },
      members,
    );
  return { members, identity, envelope, verify };
}

for (const mode of ["staged", "recovery"] as const) {
  test(`matches a closed ${mode} index with retained row zero without modifying inputs`, async () => {
    const { members, envelope, verify } = await fixture({ mode });
    const before = structuredClone(members);
    const bytes = encode(envelope());
    verify(bytes);
    verify(bytes);
    assert.deepEqual(
      [...members].map(([path, bytes]) => [path, sha256(bytes)]),
      [...before].map(([path, bytes]) => [path, sha256(bytes)]),
    );
  });
}

test("encoding fixes synthetic member order and detaches the payload without granting authority", async () => {
  const { encodeSelectionSettlementEnvelope, verifySelectionSettlementEnvelope } = await import(
    "../../selection-settlement-envelope.ts"
  );
  const { members, identity, envelope } = await fixture();
  const reversed = new Map([...members].reverse());
  const encoded = encodeSelectionSettlementEnvelope(identity, reversed);
  const expected = encode(envelope());
  assert.deepEqual(Buffer.from(encoded.bytes), expected);
  assert.equal(encoded.envelopeSha256, sha256(expected));
  assert.deepEqual([...encoded.members.keys()], [...members.keys()]);
  const source = present(members.get(ownerPath));
  assert.notEqual(present(encoded.members.get(ownerPath)).buffer, source.buffer);
  source.fill(0);
  assert.equal(sha256(present(encoded.members.get(ownerPath))), identity.ownershipSha256);
  verifySelectionSettlementEnvelope(
    encoded.bytes,
    { identity, envelopeSha256: sha256(expected) },
    encoded.members,
  );
  assert.throws(
    () => encodeSelectionSettlementEnvelope(identity, reversed),
    /Member digest|Ownership|Invalid|Reservation/,
  );
});

type WriterStage = SelectionSettlementWriterMember["stages"][number];

function writerStage(workspaceId: string, index: number): WriterStage {
  const checkedAt = `2026-12-28T12:02:${index}0.000Z`;
  const lease = {
    ownerKind: "workspace-operation" as const,
    operationId: `writer-operation-${index}`,
    baseRevision: `base-${index}`,
    credential: { credentialId: "fixture-writer", generation: 1, grantVersion: 1 },
    workspaceId,
    registrationId: "writer-registration",
    executorId: workspaceId,
    executorGeneration: 1,
    leaseId: `writer-lease-${index}`,
    leaseVersion: 1,
    fence: String(index + 1),
    expiresAt: Date.parse(checkedAt) + 1_000,
  };
  const receipt = {
    workspaceId,
    operationId: lease.operationId,
    baseRevision: lease.baseRevision,
    commitId: `writer-commit-${index}`,
    commitDigest: sha256(`writer commit ${index}`),
    revision: `writer-revision-${index}`,
    manifestHash: sha256(`writer manifest ${index}`),
    sourceFactId: `writer-fact-${index}`,
    committedAt: Date.parse(checkedAt) - 1_000,
    providerKind: "computer" as const,
    storeRef: { stageId: `writer-stage-${index}` },
  };
  return {
    release: {
      checkedAt,
      request: {
        operationId: "releaseWorkspaceLease",
        path: { workspaceId, leaseId: lease.leaseId },
        query: {},
        body: { requestId: `writer-release-${index}`, lease, reason: "completed" },
      },
      response: { leaseId: lease.leaseId, released: true },
    },
    readback: {
      startedAt: `2026-12-28T12:04:${index}0.000Z`,
      checkedAt: `2026-12-28T12:04:${index}1.000Z`,
      request: {
        operationId: "getCommitReceipt",
        path: { workspaceId, commitId: receipt.commitId },
        query: { commitDigest: receipt.commitDigest },
      },
      response: receipt,
    },
  };
}

const controlledPayload = "--controlled-settlement-payload";
const payloadTest =
  "adapter projects synthetic original observations and binds ordered full proofs";

test(payloadTest, async (t) => {
  if (!process.argv.includes(controlledPayload)) {
    const { stdout } = await promisify(execFile)(
      process.execPath,
      [
        "--experimental-test-module-mocks",
        "--test-reporter=tap",
        `--test-name-pattern=^${payloadTest}$`,
        import.meta.filename,
        controlledPayload,
      ],
      { env: childEnvironment(), timeout: 20_000, maxBuffer: 32_768 },
    );
    assert.ok(stdout.split("\n").includes(`ok 1 - ${payloadTest}`), stdout);
    return;
  }

  type Original = Awaited<ReturnType<typeof selectionEvidence.readFileSelectionOriginalSettlement>>;
  const { members, identity, envelope, workspaceId } = await settlementFixture();
  const member = (path: string) => Uint8Array.from(present(members.get(path)));
  const parseMember = <T>(path: string): T => JSON.parse(present(members.get(path)).toString());
  const { mode, phaseA, phaseB, ownershipSha256, intentSha256, ...coordinates } = identity;
  const lineage = { ...coordinates, deployment: phaseB };
  const bindings = { lineage, ownershipSha256, intentSha256 };
  const stages = [0, 1].map((index) => writerStage(present(workspaceId), index));
  const portableWriter = { ...parseMember<Omit<Original["writer"], "stages">>(writerPath), stages };
  members.set(writerPath, encode(portableWriter));
  const revocations = [...members]
    .filter(([name]) => name.startsWith("revocations/"))
    .map(([name, bytes]) => ({ name, bytes: Uint8Array.from(bytes), sha256: sha256(bytes) }));
  const original = {
    phaseA,
    selection: {
      ...bindings,
      context: mode,
      logical: phaseB.deploymentId,
      cases: caseOrder.map((name) => {
        const path = witnessPath(name);
        const bytes = member(path);
        const { proofSha256 } = parseMember<{ proofSha256: string }>(path);
        return { name, bytes, proofSha256, sha256: sha256(bytes) };
      }),
    },
    documents: {
      ownership: member(ownerPath),
      custody: member(custodyPath),
      intent: member(intentPath),
    },
    ...parseMember<Pick<Original, "jobs" | "peers">>(nativePath),
    writer: {
      ...portableWriter,
      stages: stages.map(({ release, readback }, index) => ({
        release: { ...release, checkedTick: 10 + index },
        readback: {
          ...readback,
          startedTick: 20 + index * 2,
          checkedTick: 21 + index * 2,
          request: { ...readback.request, body: undefined },
        },
      })),
    },
    revocations: {
      ...bindings,
      rows: revocations
        .slice(1)
        .map(({ name }, index) => ({ index, state: "complete" as const, member: name })),
      members: revocations,
    },
  } satisfies Original;
  const proofs = caseOrder.map((name) => parseMember<SelectionCaseProof>(proofPath(name)));
  const before = structuredClone({ original, proofs });
  // The substituted reader uses only the journal's identity, not any live journal state.
  const journal = Object.freeze({}) as SelectionJournal;
  const readOriginal = t.mock.fn(async (input: SelectionJournal) => {
    assert.equal(input, journal);
    return original;
  });
  t.mock.module(new URL("../../live-selection-evidence.ts", import.meta.url), {
    exports: { ...selectionEvidence, readFileSelectionOriginalSettlement: readOriginal },
  });
  const { readFileSelectionSettlementPayload } = await import(
    "../../selection-settlement-envelope.ts"
  );

  const expectedEnvelope = encode(envelope());
  const payload = await readFileSelectionSettlementPayload(journal, proofs);
  assert.equal(readOriginal.mock.callCount(), 1);
  function assertPayload() {
    assert.deepEqual([...payload.members.keys()], [...members.keys()]);
    for (const [name, bytes] of members)
      assert.ok(bytes.equals(present(payload.members.get(name))), `Payload bytes differ: ${name}`);
    assert.ok(expectedEnvelope.equals(payload.bytes), "Envelope bytes differ");
    assert.equal(payload.envelopeSha256, sha256(expectedEnvelope));
  }
  assertPayload();

  const changed = structuredClone(proofs);
  const [first, second, ...remaining] = proofs;
  assert.ok(first && second);
  present(changed[0]).prompts[0] = "Altered full proof content";
  const refusal = { message: "File-backed selection settlement payload refused" };
  await assert.rejects(readFileSelectionSettlementPayload(journal, changed), refusal);
  await assert.rejects(
    readFileSelectionSettlementPayload(journal, [second, first, ...remaining]),
    refusal,
  );
  assert.deepEqual(
    { original, proofs },
    before,
    "The adapter must not change the supplied originals",
  );

  for (const bytes of Object.values(original.documents)) bytes.fill(0);
  for (const { bytes } of [...original.selection.cases, ...original.revocations.members])
    bytes.fill(0);
  present(original.writer.stages[0]).release.response.released = false;
  first.prompts[0] = "Changed after assembly";
  assertPayload();
});

test("requires the independent digest, origin, producer attempt, job and mode", async () => {
  const { verify, identity, envelope } = await fixture();
  const bytes = encode(envelope());
  assert.throws(
    () => verify(bytes, identity, sha256("unrelated envelope")),
    /Authenticated envelope digest differs/,
  );
  const elsewhere = structuredClone(identity);
  elsewhere.phaseA.origin = elsewhere.phaseB.origin = "https://other.example.workers.dev";
  assert.throws(() => verify(bytes, elsewhere), /Authenticated identity differs/);
  for (const expected of [
    { ...identity, producer: { ...identity.producer, runAttempt: 3 } },
    { ...identity, jobId: identity.jobId + 1 },
    { ...identity, mode: "recovery" as const },
  ])
    assert.throws(() => verify(bytes, expected), /Authenticated identity differs/);
});

test("refuses A/B aliasing even with matching expected identity and outer digest", async () => {
  const { envelope, verify } = await fixture();
  const sameVersion = envelope();
  sameVersion.identity.phaseB.workerVersionId = sameVersion.identity.phaseA.workerVersionId;
  sameVersion.identity.phaseB.versions = sameVersion.identity.phaseA.versions;
  assert.throws(
    () => verify(encode(sameVersion), sameVersion.identity),
    /Phase versions must differ/,
  );
  const sameDeployment = envelope();
  sameDeployment.identity.phaseB.deploymentId = sameDeployment.identity.phaseA.deploymentId;
  assert.throws(
    () => verify(encode(sameDeployment), sameDeployment.identity),
    /Phase deployments must differ/,
  );
});

test("refuses missing, reordered, duplicated, swapped and renamed members", async () => {
  const { members, envelope, verify } = await fixture();
  const original = envelope();
  assert.throws(
    () => verify(encode({ ...original, files: original.files.slice(1) })),
    /Member count differs/,
  );
  assert.throws(
    () => verify(encode({ ...original, files: original.files.toReversed() })),
    /Member order differs/,
  );
  const repeated = envelope();
  repeated.files[1] = present(repeated.files[0]);
  assert.throws(() => verify(encode(repeated)), /Duplicate artifact path/);
  for (const path of [
    "cases/../preferred-a.proof.json",
    "cases/Preferred-a.proof.json",
    "phase-f.json",
  ]) {
    const renamed = envelope();
    present(renamed.files[4]).path = path;
    assert.throws(() => verify(encode(renamed)), /path/i);
  }
  const first = proofPath("preferred-a");
  const second = proofPath("preferred-b");
  const a = present(members.get(first));
  members.set(first, present(members.get(second)));
  members.set(second, a);
  assert.throws(() => verify(encode(original)), /Member digest differs/);
  assert.throws(() => verify(), /Original case proof digest differs/);
  const witnessA = witnessPath("preferred-a");
  const witnessB = witnessPath("preferred-b");
  const saved = present(members.get(witnessA));
  members.set(witnessA, present(members.get(witnessB)));
  members.set(witnessB, saved);
  assert.throws(() => verify(), /Original case order differs/);
});

test("refuses a changed full proof with a recomputed member and envelope digest", async () => {
  const { members, verify } = await fixture();
  const path = proofPath("override-a");
  const proof = JSON.parse(present(members.get(path)).toString());
  proof.prompts[0] = "Altered full proof content";
  members.set(path, encode(proof, ""));
  assert.throws(() => verify(), /Original case proof digest differs/);
});

for (const { member, name, required, forbidden } of [
  {
    member: "witness",
    name: "preferred-a",
    required: ["proofSha256", "ownershipSha256", "job", "receipt", "terminalEvent"],
    forbidden: ["refusalResult"],
  },
  {
    member: "witness",
    name: "stale-executor",
    required: ["refusalResult"],
    forbidden: ["job", "receipt", "terminalEvent"],
  },
  {
    member: "proof",
    name: "preferred-a",
    required: ["inspectAdmission", "job", "receipt", "nativeWrite"],
    forbidden: ["intervention"],
  },
  {
    member: "proof",
    name: "stale-executor",
    required: ["intervention"],
    forbidden: ["job", "receipt", "nativeWrite"],
  },
]) {
  test(`requires the exact ${name} ${member} keys with matching digests`, async () => {
    const { members, verify } = await fixture();
    const witness = witnessPath(name);
    const proof = proofPath(name);
    const originalWitness = present(members.get(witness)).toString();
    const originalProof = present(members.get(proof)).toString();
    const verifyMutation = (key: string, omit: boolean) => {
      const witnessRow = object(JSON.parse(originalWitness));
      const proofRow = object(JSON.parse(originalProof));
      const row = member === "witness" ? witnessRow : proofRow;
      assert.equal(Object.hasOwn(row, key), omit);
      if (omit) delete row[key];
      else row[key] = {};
      const proofBytes = encode(proofRow, "");
      if (member === "proof") witnessRow.proofSha256 = sha256(proofBytes);
      members.set(proof, proofBytes);
      members.set(witness, encode(witnessRow, ""));
      assert.throws(() => verify(), /witness unavailable/, `${omit ? "Missing" : "Extra"} ${key}`);
    };
    for (const key of ["phaseF", "successReceipt", ...forbidden]) verifyMutation(key, false);
    for (const key of required) verifyMutation(key, true);
  });
}

test("refuses noncanonical bytes, unbounded sizes and inappropriate modes", async () => {
  const { members, verify, envelope } = await fixture();
  assert.throws(
    () => verify(Buffer.from(JSON.stringify(envelope(), null, 2))),
    /Noncanonical JSON bytes/,
  );
  assert.throws(() => verify(Buffer.alloc(32 * 1024 + 1)), /Envelope size limit/);
  const privateMode = envelope();
  present(privateMode.files[0]).mode = 0o644;
  assert.throws(() => verify(encode(privateMode)), /Member size or mode limit/);
  const path = witnessPath("preferred-a");
  const witness = present(members.get(path));
  members.set(path, Buffer.concat([witness, Buffer.from("\n")]));
  assert.throws(() => verify(), /Noncanonical JSON bytes/);
  members.set(path, Buffer.alloc(128 * 1024 + 1));
  assert.throws(() => verify(), /Member size or mode limit/);
  for (const name of caseOrder) {
    members.set(witnessPath(name), Buffer.alloc(128 * 1024));
    members.set(proofPath(name), Buffer.alloc(2 * 1024 * 1024));
  }
  for (const name of [ownerPath, custodyPath, nativePath, writerPath])
    members.set(name, Buffer.alloc(1024 * 1024));
  assert.throws(() => verify(), /Member size or mode limit/);
});

test("refuses F and runtime clock fields in the index or component wrappers", async () => {
  const { members, envelope, verify } = await fixture();
  const original = envelope();
  assert.throws(
    () => verify(encode({ ...original, phaseF: original.identity.phaseB })),
    /witness unavailable/,
  );
  assert.throws(
    () => verify(encode({ ...original, identity: { ...original.identity, successReceipt: {} } })),
    /witness unavailable/,
  );
  const ownership = JSON.parse(present(members.get(ownerPath)).toString());
  ownership.body.phases.push({
    ...ownership.body.phases[1],
    phase: "f",
    target: ownership.body.reviewedTarget,
  });
  assert.throws(() => verifyOwnership(ownership), /Expected only phases A and B/);
  ownership.body.phases.pop();
  ownership.body.issuanceDeployment = original.identity.phaseA;
  assert.throws(() => verifyOwnership(ownership), /Issuance must be phase B/);
  const native = JSON.parse(present(members.get(nativePath)).toString());
  native.peers[0].directory = "/synthetic/native/path";
  assert.throws(() => verifyWith(nativePath, native), /witness unavailable/);
  const writer = JSON.parse(present(members.get(writerPath)).toString());
  writer.stages[0].readback.checkedTick = 100;
  assert.throws(() => verifyWith(writerPath, writer), /witness unavailable/);

  function verifyOwnership(value: unknown) {
    const before = present(members.get(ownerPath));
    members.set(ownerPath, encode(value));
    try {
      const changed = envelope();
      changed.identity.ownershipSha256 = sha256(encode(value));
      verify(encode(changed), changed.identity);
    } finally {
      members.set(ownerPath, before);
    }
  }

  function verifyWith(path: string, value: unknown) {
    const before = present(members.get(path));
    members.set(path, encode(value));
    try {
      verify();
    } finally {
      members.set(path, before);
    }
  }
});

test("refuses row one as a retained stale slot even with recomputed digests", async () => {
  const moved = await fixture({ staleIndex: 1 });
  assert.throws(() => moved.verify(), /Unexpected member path/);
  for (const retainedReceiptIndices of [[1], [0, 1]] as const) {
    const { verify } = await fixture({ retainedReceiptIndices });
    assert.throws(() => verify(), /Retained stale revocation must be owned row zero/);
  }
});

test("binds the retained stale intent and response to the exact row-zero request and receipt", async () => {
  const { members, verify } = await fixture();
  const originalIntent = present(members.get(staleIntentPath));
  const originalResponse = present(members.get(staleResponsePath));
  const intent = JSON.parse(originalIntent.toString());
  const response = JSON.parse(originalResponse.toString());
  intent.request.body.expectedGeneration += 1;
  const changedIntent = encode(intent);
  members.set(staleIntentPath, changedIntent);
  members.set(staleResponsePath, encode({ ...response, intentSha256: sha256(changedIntent) }));
  assert.throws(() => verify(), /Stale intent request differs/);
  members.set(staleIntentPath, originalIntent);
  members.set(staleResponsePath, encode({ ...response, request: intent.request }));
  assert.throws(() => verify(), /Revocation request differs/);
  response.response.body.revocationId = "different-stale-revocation";
  members.set(staleResponsePath, encode(response));
  assert.throws(() => verify(), /Retained stale receipt differs/);
});

test("refuses two owned revocations of the same credential ID even at different generations", async () => {
  const { verify } = await fixture({ repeatedCredentialId: true });
  assert.throws(() => verify(), /Repeated owned credential ID/);
});

test("refuses a changed generation, duplicate receipt, or cleanup member in the retained slot", async () => {
  const { members, verify } = await fixture();
  const path = cleanupPath(1);
  const original = present(members.get(path));
  const row = JSON.parse(original.toString());
  row.request.body.expectedGeneration += 1;
  members.set(path, encode(row));
  assert.throws(() => verify(), /Revocation request differs/);
  const duplicate = JSON.parse(original.toString());
  duplicate.response.body.revocationId = "revocation-2";
  members.set(path, encode(duplicate));
  assert.throws(() => verify(), /Repeated revocation receipt identity/);
  members.delete(path);
  members.set(cleanupPath(0), original);
  assert.throws(() => verify(), /Unexpected member path/);
});
