import assert from "node:assert/strict";
import { isDeepStrictEqual } from "node:util";
import { Ajv2020 } from "ajv/dist/2020.js";
import {
  type OperationRequest,
  type RevocationComplete,
  schemaRefs,
  schemaRegistry,
} from "../packages/fortipi-contract/dist/index.js";
import { rawObject } from "../tests/clients/live-selection-tools.ts";
import type { RoleContext } from "../tests/clients/roles.ts";
import { deviceTargetIdentitySha256 } from "./device-phase-artifacts.ts";
import {
  assertSelectionCleanupIntent,
  assertSelectionOwnership,
  readFileSelectionOriginalSettlement,
  type SelectionCaseProof,
  type SelectionJournal,
  type SelectionOwnership,
  selectionEvidenceCases,
} from "./live-selection-evidence.ts";
import {
  assertDeployment,
  assertProducer,
  canonicalJson,
  commitPattern,
  type DeploymentIdentity,
  digest,
  type FileRecord,
  integer,
  object,
  REPOSITORY_ID,
  records,
  sha256,
  string,
} from "./verify-release-gates.ts";

export const selectionSettlementEnvelopeName = "selection-settlement.json";

type Original = Awaited<ReturnType<typeof readFileSelectionOriginalSettlement>>;
type ProducerCoordinates = Pick<
  SelectionOwnership,
  "sourceCommit" | "candidateSha256" | "scope" | "producer" | "jobId"
>;
export type SelectionSettlementIdentity = ProducerCoordinates & {
  mode: Original["selection"]["context"];
  phaseA: DeploymentIdentity;
  phaseB: DeploymentIdentity;
  ownershipSha256: string;
  intentSha256: string;
};
export interface SelectionSettlementEnvelope {
  schemaVersion: 1;
  identity: SelectionSettlementIdentity;
  files: FileRecord[];
}
export type SelectionSettlementNativeMember = Pick<Original, "jobs" | "peers">;
type OriginalStage = Original["writer"]["stages"][number];
type CommitReadback = ReturnType<RoleContext["readCommitReceiptObservation"]>;
export type SelectionSettlementWriterMember = Omit<Original["writer"], "stages"> & {
  stages: readonly {
    release: Pick<OriginalStage["release"], "checkedAt" | "request" | "response">;
    readback: Pick<CommitReadback, "startedAt" | "checkedAt" | "response"> & {
      request: Omit<CommitReadback["request"], "body">;
    };
  }[];
};

const KiB = 1024;
const MiB = 1024 * KiB;
const ownershipName = "ownership/selection-ownership.json";
const custodyName = "custody/selection-custody.json";
const intentName = "selection-cleanup-intent-reservation.json";
const nativeName = "components/native.json";
const writerName = "components/writer.json";
const staleIntentName = "revocations/stale-intent.json";
const staleResponseName = "revocations/stale-response.json";
const cases = selectionEvidenceCases.map((name) => ({
  name,
  witness: `cases/${name}.witness.json`,
  proof: `cases/${name}.proof.json`,
}));
// Original settlement requires both executor mints, the Writer and both roles for every case.
const revocationSlots = 2 + (1 + 2 + 2 * cases.length);
const cleanupName = (index: number) => `revocations/cleanup-${index}.json`;
const limits = new Map<string, number>([
  [ownershipName, MiB],
  [custodyName, MiB],
  [intentName, 4 * KiB],
  ...cases.flatMap(({ witness, proof }): [string, number][] => [
    [witness, 128 * KiB],
    [proof, 2 * MiB],
  ]),
  [nativeName, MiB],
  [writerName, MiB],
  [staleIntentName, 16 * KiB],
  [staleResponseName, 16 * KiB],
  // Owned row zero is represented by the original stale intent and response, not cleanup.
  ...Array.from({ length: revocationSlots - 1 }, (_, offset): [string, number] => [
    cleanupName(offset + 1),
    16 * KiB,
  ]),
]);

const memberBytes = (value: unknown, newline = "\n") =>
  new TextEncoder().encode(canonicalJson(value) + newline);

/** Encode a closed byte inventory; a matching result does not authenticate its inputs. */
export function encodeSelectionSettlementEnvelope(
  identity: SelectionSettlementIdentity,
  input: ReadonlyMap<string, Uint8Array>,
) {
  assert.equal(input.size, limits.size, "Payload count differs");
  const members = new Map<string, Uint8Array>();
  let total = 0;
  const files: FileRecord[] = Array.from(limits, ([path, limit]) => {
    const source = input.get(path);
    assert.ok(
      source && source.byteLength > 0 && source.byteLength <= limit,
      "Member missing or size limit",
    );
    total += source.byteLength;
    assert.ok(total <= 16 * MiB, "Aggregate member size limit");
    const bytes = Uint8Array.from(source);
    members.set(path, bytes);
    return { path, mode: 0o600, size: bytes.byteLength, sha256: sha256(bytes) };
  });
  const bytes = memberBytes({
    schemaVersion: 1,
    identity,
    files,
  } satisfies SelectionSettlementEnvelope);
  const envelopeSha256 = sha256(bytes);
  verifySelectionSettlementEnvelope(bytes, { identity, envelopeSha256 }, members);
  return { bytes, envelopeSha256, members };
}

function portableWriter(writer: Original["writer"]): SelectionSettlementWriterMember {
  return {
    ...writer,
    stages: writer.stages.map(({ release, readback }) => ({
      release: {
        checkedAt: release.checkedAt,
        request: release.request,
        response: release.response,
      },
      readback: {
        startedAt: string(readback.startedAt, 24),
        checkedAt: readback.checkedAt,
        request: {
          operationId: readback.request.operationId,
          path: readback.request.path,
          query: readback.request.query,
        },
        response: readback.response,
      },
    })),
  };
}

/** Assemble detached bytes from the original local producer, without archive or F admission. */
export async function readFileSelectionSettlementPayload(
  journal: SelectionJournal,
  proofs: readonly SelectionCaseProof[],
) {
  try {
    assert.ok(proofs.length <= cases.length);
    const supplied = proofs.map((proof) => {
      const bytes = memberBytes(proof, "");
      assert.ok(bytes.byteLength <= 2 * MiB);
      return { name: proof.name, sha256: sha256(bytes), bytes };
    });
    const original = await readFileSelectionOriginalSettlement(journal);
    const { selection, phaseA, documents, jobs, peers, writer, revocations } = original;
    const { deployment: phaseB, ...producer } = selection.lineage;
    const identity: SelectionSettlementIdentity = {
      ...producer,
      mode: selection.context,
      phaseA,
      phaseB,
      ownershipSha256: selection.ownershipSha256,
      intentSha256: selection.intentSha256,
    };
    const members = new Map<string, Uint8Array>([
      [ownershipName, documents.ownership],
      [custodyName, documents.custody],
      [intentName, documents.intent],
      [nativeName, memberBytes({ jobs, peers } satisfies SelectionSettlementNativeMember)],
      [writerName, memberBytes(portableWriter(writer))],
      ...revocations.members.map(({ name, bytes }): [string, Uint8Array] => [name, bytes]),
    ]);
    assert.equal(supplied.length, cases.length);
    for (const [index, { name, witness, proof }] of cases.entries()) {
      const captured = selection.cases[index];
      const suppliedProof = supplied[index];
      assert.ok(captured?.name === name && suppliedProof?.name === name);
      assert.equal(suppliedProof.sha256, captured.proofSha256);
      members.set(witness, captured.bytes);
      members.set(proof, suppliedProof.bytes);
    }
    return encodeSelectionSettlementEnvelope(identity, members);
  } catch {
    throw new Error("File-backed selection settlement payload refused");
  }
}

const ajv = new Ajv2020({ strict: true, validateFormats: false });
for (const schema of Object.values(schemaRegistry)) ajv.addSchema(schema);
const completeRevocation = ajv.compile<RevocationComplete>({ $ref: schemaRefs.RevocationComplete });

function json(bytes: Buffer, newline = ""): unknown {
  let value: unknown;
  try {
    value = JSON.parse(bytes.toString("utf8"));
  } catch {
    throw new Error("Invalid settlement JSON bytes");
  }
  assert.ok(bytes.equals(Buffer.from(canonicalJson(value) + newline)), "Noncanonical JSON bytes");
  return value;
}

function timestamp(value: unknown): number {
  const text = string(value, 24);
  const time = Date.parse(text);
  assert.ok(Number.isFinite(time) && new Date(time).toISOString() === text, "Invalid timestamp");
  return time;
}

function bindIdentity(value: unknown, expected: SelectionSettlementIdentity) {
  const identity = rawObject(value, [
    "sourceCommit",
    "candidateSha256",
    "scope",
    "producer",
    "jobId",
    "mode",
    "phaseA",
    "phaseB",
    "ownershipSha256",
    "intentSha256",
  ]);
  const { mode, phaseA, phaseB, ownershipSha256, intentSha256, ...producer } = identity;
  assert.ok(mode === "staged" || mode === "recovery", "Invalid performed selection mode");
  assert.match(string(producer.sourceCommit), commitPattern);
  digest(producer.candidateSha256);
  assert.match(string(producer.scope), /^[a-z0-9][a-z0-9._-]*$/);
  assertProducer(producer.producer);
  integer(producer.jobId);
  digest(ownershipSha256);
  digest(intentSha256);
  assertDeployment(phaseA);
  assertDeployment(phaseB);
  for (const deployment of [phaseA, phaseB]) {
    rawObject(deployment.capabilities, ["plan", "loaders", "containers"]);
    assert.equal(deployment.backend, "free");
    assert.equal(deployment.slot, "production");
    assert.equal(deployment.sourceCommit, producer.sourceCommit);
    assert.equal(deployment.candidateSha256, producer.candidateSha256);
  }
  for (const key of [
    "accountBindingSha256",
    "workerName",
    "origin",
    "assetManifestSha256",
  ] as const)
    assert.equal(phaseA[key], phaseB[key], "Phase target binding differs");
  assert.notEqual(phaseA.workerVersionId, phaseB.workerVersionId, "Phase versions must differ");
  assert.notEqual(phaseA.deploymentId, phaseB.deploymentId, "Phase deployments must differ");
  assert.ok(canonicalJson(identity) === canonicalJson(expected), "Authenticated identity differs");
  return { producer, phaseA, phaseB, ownershipSha256, intentSha256 };
}

function bindOwnership(value: unknown, binding: ReturnType<typeof bindIdentity>) {
  assertSelectionOwnership(value);
  assertSelectionCleanupIntent(value);
  const { body, schemaVersion: _version, checkedAt: _time, ...producer } = value;
  assert.deepEqual(producer, binding.producer);
  assert.equal(body.mode, "perform");
  assert.equal(body.setupStage, "phase-f-rollout");
  assert.equal(body.setupCase, null);
  assert.equal(body.setupStep, "enter-stage");
  assert.equal(body.setupFailure, undefined);
  assert.equal(body.cleanup, undefined, "Terminal cleanup is not a pre-F member");
  assert.equal(body.phases.length, 2, "Expected only phases A and B");
  assert.deepEqual(body.issuanceDeployment, binding.phaseB, "Issuance must be phase B");
  const intentAt = timestamp(body.cleanupIntentAt);
  assert.equal(intentAt, timestamp(value.checkedAt));
  assert.ok(body.createdAt <= intentAt);
  let previous = 0;
  for (const [index, deployment] of [binding.phaseA, binding.phaseB].entries()) {
    const phase = body.phases[index];
    assert.ok(phase);
    rawObject(phase, ["phase", "target", "intentAt", "deployment"]);
    assert.deepEqual(phase.deployment, deployment);
    const start = timestamp(phase.intentAt);
    const observed = timestamp(deployment.checkedAt);
    assert.ok(
      previous <= start && start <= observed && observed <= intentAt,
      "Phase timing differs",
    );
    previous = observed;
    const { deployment: declared, runtime } = object(phase.target.operator);
    assert.equal(deployment.origin, object(declared).origin);
    assert.equal(deployment.workerName, object(declared).name);
    assert.equal(deployment.accountBindingSha256, phase.target.accountBindingSha256);
    assert.equal(deployment.runtimeConfigSha256, sha256(canonicalJson(runtime)));
    assert.equal(deployment.publicConfigurationVersion, object(runtime).version);
  }
  return value;
}

function bindCustody(value: unknown, ownership: SelectionOwnership, phaseB: DeploymentIdentity) {
  const { body, ...header } = rawObject(value, [
    "schemaVersion",
    "sourceCommit",
    "candidateSha256",
    "scope",
    "producer",
    "jobId",
    "checkedAt",
    "body",
  ]);
  const { body: owned, ...expected } = ownership;
  assert.deepEqual(header, expected);
  const { roles } = rawObject(body, ["roles"]);
  const envelopes = rawObject(
    roles,
    owned.roles.map(({ name }) => name),
  );
  const targetIdentitySha256 = deviceTargetIdentitySha256(phaseB);
  for (const role of owned.roles) {
    assert.ok(role.issuance === "known" && role.credential && role.mint && role.custodySha256);
    const envelope = rawObject(envelopes[role.name], [
      "schemaVersion",
      "frame",
      "nonce",
      "ciphertext",
      "tag",
    ]);
    assert.equal(envelope.schemaVersion, 1);
    assert.ok(
      isDeepStrictEqual(envelope.frame, {
        sourceCommit: ownership.sourceCommit,
        candidateSha256: ownership.candidateSha256,
        repositoryId: REPOSITORY_ID,
        runId: ownership.producer.runId,
        runAttempt: ownership.producer.runAttempt,
        targetIdentitySha256,
        credentialRef: role.credential,
        createdAt: owned.createdAt,
        expiresAt: role.mint.expiresAt,
      }),
      "Encrypted custody frame differs",
    );
    for (const [field, minimum, maximum] of [
      ["nonce", 12, 12],
      ["ciphertext", 1, 65536],
      ["tag", 16, 16],
    ] as const) {
      const encoded = string(envelope[field], Math.ceil((maximum * 4) / 3));
      const bytes = Buffer.from(encoded, "base64url");
      assert.ok(
        bytes.length >= minimum &&
          bytes.length <= maximum &&
          bytes.toString("base64url") === encoded,
      );
    }
    assert.equal(sha256(canonicalJson(envelope)), role.custodySha256);
  }
}

type MemberReader = (path: string, newline?: string) => unknown;

function bindCase(
  { name, witness, proof }: (typeof cases)[number],
  ownership: SelectionOwnership,
  read: MemberReader,
  proofSha256: string,
) {
  const refusal =
    name === "stale-revision" || name === "expired-grant" || name === "stale-executor";
  const coordinates = ["name", "agentId", "conversationId"];
  // Top-level keys match the original runCase return and capture, not nested evidence schemas.
  // Original witness and full proof hashes omit the newline used by journal files.
  const caseWitness = rawObject(read(witness, ""), [
    ...coordinates,
    "proofSha256",
    "ownershipSha256",
    "rowsSha256",
    "admissions",
    "exports",
    "artifacts",
    "initial",
    "snapshot",
    "identity",
    "window",
    "workspace",
    "admittedAt",
    "outcome",
    ...(refusal ? ["refusalResult"] : ["job", "receipt", "terminalEvent"]),
  ]);
  digest(caseWitness.ownershipSha256);
  digest(caseWitness.rowsSha256);
  assert.equal(digest(caseWitness.proofSha256), proofSha256, "Original case proof digest differs");
  const caseProof = rawObject(read(proof, ""), [
    ...coordinates,
    "admission",
    "task",
    "admittedAt",
    "admittedEventSeq",
    "inspectAdmission", // The inspect turn succeeds before runCase can return any proof.
    "prompts",
    "before",
    "after",
    "selected",
    "expected",
    "calls",
    "exportOperationId",
    "native",
    "events",
    ...(refusal ? ["intervention"] : ["job", "receipt", "nativeWrite"]),
  ]);
  for (const row of [caseWitness, caseProof]) {
    assert.equal(row.name, name, "Original case order differs");
    assert.equal(row.agentId, string(ownership.body.agentId));
    assert.equal(row.conversationId, string(ownership.body.conversations[name]));
  }
}

function bindRevocations(
  read: MemberReader,
  ownership: SelectionOwnership,
  binding: ReturnType<typeof bindIdentity>,
  staleIntentSha256: string,
) {
  const { body } = ownership;
  const executors = body.executorRevocations.map(
    ({ target, requestId }) =>
      ({
        operationId: "revokeExecutor",
        path: { id: target.executorId },
        query: {},
        body: { requestId, expectedGeneration: target.generation },
      }) satisfies OperationRequest<"revokeExecutor">,
  );
  const [original, other] = body.executorRevocations;
  assert.ok(
    original?.receipt !== undefined && other?.receipt === undefined,
    "Retained stale revocation must be owned row zero",
  );
  const staleIntent = rawObject(read(staleIntentName), [
    "schemaVersion",
    "ownershipSha256",
    "request",
  ]);
  assert.equal(staleIntent.schemaVersion, 1);
  digest(staleIntent.ownershipSha256); // Earlier ownership at the stale intervention, not cleanup intent ownership.
  assert.deepEqual(staleIntent.request, executors[0], "Stale intent request differs");
  const credentialIds = new Set<string>();
  const requests = [
    ...executors,
    ...body.roles.map(({ credential, revokeRequestId }) => {
      assert.ok(credential);
      assert.ok(!credentialIds.has(credential.credentialId), "Repeated owned credential ID");
      credentialIds.add(credential.credentialId);
      return {
        operationId: "revokeCredential",
        path: { id: credential.credentialId },
        query: {},
        body: { requestId: revokeRequestId, expectedGeneration: credential.generation },
      } satisfies OperationRequest<"revokeCredential">;
    }),
  ];
  assert.equal(requests.length, revocationSlots);
  assert.equal(
    new Set(requests.map(({ body }) => body.requestId)).size,
    requests.length,
    "Repeated revocation request",
  );
  const operations = new Set<string>();
  const revocations = new Set<string>();
  for (const [index, request] of requests.entries()) {
    const stale = index === 0;
    const {
      request: observed,
      response,
      observationCount,
      ...header
    } = object(read(stale ? staleResponseName : cleanupName(index)));
    assert.deepEqual(header, {
      schemaVersion: 1,
      ...binding.producer,
      ...(stale
        ? { ownershipSha256: staleIntent.ownershipSha256, intentSha256: staleIntentSha256 }
        : {
            ownershipSha256: binding.ownershipSha256,
            intentSha256: binding.intentSha256,
            index,
            deployment: binding.phaseB,
          }),
    });
    assert.ok(integer(observationCount) <= 151);
    assert.deepEqual(observed, request, "Revocation request differs from its owned row");
    const receipt = rawObject(response, ["status", "body"]);
    assert.ok(
      receipt.status === 200 && completeRevocation(receipt.body),
      "Expected complete revocation",
    );
    const { operationId, revocationId } = receipt.body;
    assert.ok(
      !operations.has(operationId) && !revocations.has(revocationId),
      "Repeated revocation receipt identity",
    );
    operations.add(operationId);
    revocations.add(revocationId);
    if (stale) assert.deepEqual(receipt.body, original.receipt, "Retained stale receipt differs");
  }
}

/** Compare passive bytes, not capture provenance or a settlement decision. The caller must
 * independently authenticate the expected digest and identity. A future producer must start
 * with the actual same-intent source read plus the exact synced journal and full proof bytes.
 * That reader does not return the full proofs or a portable Writer record: the adapter must
 * project away the release/readback ticks and the absent GET body. Archive admission and
 * typed native/Writer payload verification remain separate checks. */
export function verifySelectionSettlementEnvelope(
  envelope: Uint8Array,
  expected: { envelopeSha256: string; identity: SelectionSettlementIdentity },
  members: ReadonlyMap<string, Uint8Array>,
): void {
  assert.ok(envelope.byteLength > 0 && envelope.byteLength <= 32 * KiB, "Envelope size limit");
  const bytes = Buffer.from(envelope);
  assert.equal(
    sha256(bytes),
    digest(expected.envelopeSha256),
    "Authenticated envelope digest differs",
  );
  const { schemaVersion, identity, files } = rawObject(json(bytes, "\n"), [
    "schemaVersion",
    "identity",
    "files",
  ]);
  assert.equal(schemaVersion, 1);
  const binding = bindIdentity(identity, expected.identity);
  assert.ok(Array.isArray(files), "Missing member records");
  assert.equal(files.length, limits.size, "Member count differs");
  assert.equal(members.size, files.length, "Payload count differs");
  records(files);
  let total = 0;
  const payloads = new Map<string, { record: FileRecord; bytes: Uint8Array }>();
  for (const record of files) {
    const { path, mode, size } = record;
    const limit = limits.get(path);
    assert.ok(limit !== undefined, "Unexpected member path");
    total += size;
    assert.ok(
      mode === 0o600 && size > 0 && size <= limit && total <= 16 * MiB,
      "Member size or mode limit",
    );
    const bytes = members.get(path);
    assert.ok(bytes?.byteLength === size, "Member missing or size differs");
    payloads.set(path, { record, bytes });
  }
  const payload = (path: string) => {
    const member = payloads.get(path);
    assert.ok(member, "Missing named member");
    return member;
  };
  const read: MemberReader = (path, newline = "\n") => {
    const { record, bytes } = payload(path);
    const copy = Buffer.from(bytes);
    assert.equal(sha256(copy), record.sha256, "Member digest differs");
    return json(copy, newline);
  };
  assert.equal(
    payload(ownershipName).record.sha256,
    binding.ownershipSha256,
    "Ownership digest differs",
  );
  assert.equal(payload(intentName).record.sha256, binding.intentSha256, "Intent digest differs");
  const ownership = bindOwnership(read(ownershipName), binding);
  bindCustody(read(custodyName), ownership, binding.phaseB);
  const reservation = rawObject(read(intentName), [
    "schemaVersion",
    "predecessorSha256",
    "intentSha256",
  ]);
  assert.equal(reservation.schemaVersion, 1);
  digest(reservation.predecessorSha256);
  assert.equal(
    reservation.intentSha256,
    binding.ownershipSha256,
    "Reservation does not name ownership",
  );
  for (const entry of cases) bindCase(entry, ownership, read, payload(entry.proof).record.sha256);
  // Verify the component wrappers only. No nested payload is returned as a typed observation.
  const native = rawObject(read(nativeName), ["jobs", "peers"]);
  assert.ok(
    Array.isArray(native.jobs) &&
      native.jobs.length === 3 &&
      Array.isArray(native.peers) &&
      native.peers.length === 2,
  );
  for (const [index, peer] of native.peers.entries()) {
    const row = rawObject(peer, [
      "target",
      "ledgerId",
      "ledgerInstanceId",
      "drainedAt",
      "closedAt",
    ]);
    assert.deepEqual(row.target, ownership.body.executorRevocations[index]?.target);
    for (const key of ["ledgerId", "ledgerInstanceId"] as const)
      assert.match(string(row[key], 128), /^[A-Za-z0-9_-]+$/);
    timestamp(row.drainedAt);
    timestamp(row.closedAt);
  }
  const writer = rawObject(read(writerName), [
    "lineage",
    "seed",
    "revised",
    "intervention",
    "retention",
    "stages",
  ]);
  assert.deepEqual(writer.lineage, { ...binding.producer, deployment: binding.phaseB });
  assert.ok(Array.isArray(writer.stages) && writer.stages.length === 2);
  for (const stage of writer.stages) {
    const { release, readback } = rawObject(stage, ["release", "readback"]);
    rawObject(release, ["checkedAt", "request", "response"]);
    const { request } = rawObject(readback, ["startedAt", "checkedAt", "request", "response"]);
    // Original GET carries an undefined body in memory and has no body on the wire.
    rawObject(request, ["operationId", "path", "query"]);
  }
  bindRevocations(read, ownership, binding, payload(staleIntentName).record.sha256);
  assert.deepEqual(
    files.map(({ path }) => path),
    [...limits.keys()],
    "Member order differs",
  );
}
