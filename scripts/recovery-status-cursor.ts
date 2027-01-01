import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { type BigIntStats, constants } from "node:fs";
import { lstat, open, realpath, rename, unlink } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { canonicalJson } from "../packages/fortipi-contract/src/canonical-json.ts";
import type { Producer } from "./verify-release-gates.ts";

// The v1 checkpoint order is distinct from stage precedence.
const checkpointNames = {
  phaseA: "phase-a-checkpoint.json",
  reclaim: "reclaim-checkpoint.json",
  phaseB: "phase-b-checkpoint.json",
  phaseF: "phase-f-checkpoint.json",
  selectionPartial: "selection-partial.json",
  draft: "post-cutover-recovery-draft.json",
  selectionComplete: "selection-complete.json",
  receipt: "post-cutover-recovery-receipt.json",
  terminalArtifact: "artifact-terminal.json",
} as const;
type Member = keyof typeof checkpointNames;
const frontiers = [
  ["intent-authenticated", []],
  ["phase-a-provider-observed", ["phaseA"]],
  ["reclaim-complete", ["reclaim"]],
  ["phase-b-provider-observed", ["phaseB"]],
  ["application-selection-complete", ["selectionPartial"]],
  ["phase-f-provider-observed", ["phaseF"]],
  ["selection-complete", ["selectionComplete"]],
  ["terminal", ["receipt", "terminalArtifact"]],
] as const satisfies readonly (readonly [string, readonly Member[]])[];
type Stage = (typeof frontiers)[number][0];
type MemberDigests = Readonly<Partial<Record<Member, string>>>;

export type RecoveryStatusAttempt = Readonly<
  Producer & {
    sourceCommit: string;
    candidateSha256: string;
    scope: string;
    recoveryId: string;
    producerJobId: number;
    intentSha256: string;
  }
>;

/** In-process validator output only. Digests identify exact v1 checkpoint bytes, not archive inventory. */
export interface ValidatedRecoveryStatusSnapshot {
  readonly identity: RecoveryStatusAttempt;
  readonly stage: Stage;
  readonly memberDigests: MemberDigests;
}

/**
 * Trusted in-process caller contract, not a serialized capability or environment setting.
 * Before approving the exact directory, independently qualify all of the following:
 * - The dedicated directory is outside archive inventory and in private filesystem custody for
 *   the operation. Effective permissions (including inherited ACLs) deny untrusted access to its
 *   contents and untrusted creation, replacement, or removal of entries there or along its ancestry.
 * - The directory entry in its parent and the required ancestry are already durably provisioned
 *   on storage that honors atomic same-directory rename and the required file/directory sync order.
 *
 * Return true only on positive qualification, without mutating the cursor directory. This helper
 * checks POSIX metadata and uses Node's FileHandle.sync surface; it does not verify effective ACLs,
 * storage behavior, or power-loss survival (including macOS drive-cache flushes).
 */
export type QualifyRecoveryStatusStorage = (
  canonicalDirectory: string,
) => boolean | Promise<boolean>;

const encode = (value: unknown) => Buffer.from(`${canonicalJson(value)}\n`);
const hash = (value: unknown) => createHash("sha256").update(canonicalJson(value)).digest("hex");
const sha256 = /^[0-9a-f]{64}$/;
const attemptPatterns = {
  sourceCommit: /^[0-9a-f]{40}$/,
  candidateSha256: sha256,
  scope: /^[a-z0-9][a-z0-9._-]{0,127}$/,
  recoveryId: /^[0-9a-f]{8}-[0-9a-f]{4}-8[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/,
  workflowPath: /^\.github\/workflows\/[a-z-]{1,128}\.yml$/,
  workflowSha256: sha256,
  intentSha256: sha256,
} as const;
const attemptNumbers = ["runId", "runAttempt", "workflowId", "producerJobId"] as const;

function object(value: unknown): asserts value is Record<string, unknown> {
  assert.ok(
    value !== null && typeof value === "object" && !Array.isArray(value),
    "Invalid cursor object",
  );
}

function attempt(value: unknown): asserts value is RecoveryStatusAttempt {
  object(value);
  assert.ok(
    Object.keys(value).length === Object.keys(attemptPatterns).length + attemptNumbers.length &&
      Object.entries(attemptPatterns).every(([key, pattern]) => {
        const field = value[key];
        return Object.hasOwn(value, key) && typeof field === "string" && pattern.test(field);
      }) &&
      attemptNumbers.every((key) => {
        const field = value[key];
        return (
          Object.hasOwn(value, key) &&
          typeof field === "number" &&
          Number.isSafeInteger(field) &&
          field > 0
        );
      }),
    "Invalid cursor attempt identity",
  );
}

function makeRecord(rawIdentity: unknown, rawDigests: unknown) {
  object(rawIdentity);
  object(rawDigests);
  const identity = { ...rawIdentity };
  const memberDigests = { ...rawDigests };
  attempt(identity);
  for (const [member, digest] of Object.entries(memberDigests)) {
    assert.ok(
      Object.hasOwn(checkpointNames, member) && typeof digest === "string" && sha256.test(digest),
      "Invalid cursor member digest",
    );
  }
  const rank = frontiers.findLastIndex(([, required]) =>
    required.every((member) => Object.hasOwn(memberDigests, member)),
  );
  const stage = frontiers[rank]?.[0];
  assert.ok(stage);
  const projection = {
    recoveryId: identity.recoveryId,
    terminal: stage === "terminal",
    checkpoints: Object.entries(checkpointNames)
      .filter(([member]) => Object.hasOwn(memberDigests, member))
      .map(([, name]) => name),
    stage,
  };
  const status = { schemaVersion: 1 as const, ...projection, statusSha256: hash(projection) };
  const payload = { schemaVersion: 1 as const, identity, memberDigests, status };
  const bytes = encode({ ...payload, cursorSha256: hash(payload) });
  return { ...payload, bytes, rank };
}

function decodeRecord(bytes: Buffer) {
  let value: unknown;
  try {
    value = JSON.parse(bytes.toString("utf8"));
  } catch {
    throw new Error("Malformed cursor record");
  }
  object(value);
  const record = makeRecord(value.identity, value.memberDigests);
  assert.ok(record.bytes.equals(bytes), "Noncanonical or inconsistent cursor record");
  return record;
}

function assertAdvance(prior: ReturnType<typeof makeRecord>, next: ReturnType<typeof makeRecord>) {
  assert.ok(
    encode(prior.identity).equals(encode(next.identity)),
    "Retained cursor is not from the current attempt",
  );
  assert.ok(!prior.status.terminal || next.status.terminal, "Cursor terminal demotion");
  assert.ok(next.rank >= prior.rank, "Cursor stage regression");
  for (const [member, digest] of Object.entries(prior.memberDigests)) {
    assert.ok(Object.hasOwn(next.memberDigests, member), "Cursor removed a prior member");
    assert.ok(next.memberDigests[member] === digest, "Cursor changed a prior member digest");
  }
}

const absent = (error: unknown) =>
  error instanceof Error && "code" in error && error.code === "ENOENT";
const sameInode = (a: BigIntStats, b: BigIntStats) => a.dev === b.dev && a.ino === b.ino;
const openDirectory = constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW;
const createPrivate =
  constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW;
const maxRecordBytes = 16_384;

async function entry(path: string) {
  try {
    return await lstat(path, { bigint: true });
  } catch (error) {
    if (!absent(error)) throw error;
    return undefined;
  }
}

async function checkParents(directory: string, uid: bigint) {
  const parents: string[] = [];
  for (let path = dirname(directory); ; path = dirname(path)) {
    parents.push(path);
    if (path === dirname(path)) break;
  }
  for (const path of parents.reverse()) {
    const stat = await lstat(path, { bigint: true });
    assert.ok(
      stat.isDirectory() &&
        (stat.uid === uid || stat.uid === 0n) &&
        ((stat.mode & 0o022n) === 0n || (stat.uid === 0n && (stat.mode & 0o1000n) !== 0n)),
      "Unprotected cursor ancestry",
    );
  }
  const stat = await lstat(directory, { bigint: true });
  assert.ok(
    stat.isDirectory() && stat.uid === uid && (stat.mode & 0o7777n) === 0o700n,
    "Cursor directory must be private",
  );
  assert.ok((await realpath(directory)) === directory, "Cursor directory is not canonical");
  return stat;
}

function privateFile(stat: BigIntStats, uid: bigint) {
  return stat.isFile() && stat.uid === uid && stat.nlink === 1n && (stat.mode & 0o7777n) === 0o600n;
}

function sameEntry(a: BigIntStats | undefined, b: BigIntStats | undefined) {
  if (!a || !b) return a === b;
  return (
    sameInode(a, b) &&
    a.mode === b.mode &&
    a.uid === b.uid &&
    a.nlink === b.nlink &&
    a.size === b.size &&
    a.mtimeNs === b.mtimeNs &&
    a.ctimeNs === b.ctimeNs
  );
}

async function readRecord(path: string, uid: bigint) {
  const stat = await entry(path);
  if (!stat) return undefined;
  assert.ok(
    privateFile(stat, uid) && stat.size > 0n && stat.size <= BigInt(maxRecordBytes),
    "Unsafe cursor record file",
  );
  const handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    assert.ok(
      sameEntry(stat, await handle.stat({ bigint: true })),
      "Cursor record changed while opening",
    );
    const buffer = Buffer.alloc(Number(stat.size) + 1);
    let offset = 0;
    while (offset < buffer.length) {
      const { bytesRead } = await handle.read(buffer, offset, buffer.length - offset, offset);
      if (bytesRead === 0) break;
      offset += bytesRead;
    }
    assert.ok(
      offset === Number(stat.size) &&
        sameEntry(stat, await handle.stat({ bigint: true })) &&
        sameEntry(stat, await entry(path)),
      "Cursor record changed while reading",
    );
    return { stat, bytes: buffer.subarray(0, offset) };
  } finally {
    await handle.close();
  }
}

/**
 * The caller supplies independently authenticated current-attempt identity and qualifies the
 * existing canonical 0700 directory even for a read-only no-op. A leftover lock or staging entry
 * requires external adjudication; there is no automatic replay or lock stealing. Serialization
 * covers cooperating writers, not concurrent mutation by the same user.
 */
export async function publishRecoveryStatusCursor(
  directory: string,
  currentAttempt: RecoveryStatusAttempt,
  snapshot: ValidatedRecoveryStatusSnapshot,
  qualifyStorage: QualifyRecoveryStatusStorage,
) {
  attempt(currentAttempt);
  const next = makeRecord(snapshot.identity, snapshot.memberDigests);
  const identityBytes = encode(currentAttempt);
  assert.ok(
    encode(next.identity).equals(identityBytes),
    "Snapshot is not from the current attempt",
  );
  assert.ok(
    next.status.stage === snapshot.stage,
    "Snapshot stage disagrees with the v1 projection",
  );
  const user = process.getuid?.();
  assert.ok(
    user !== undefined && constants.O_DIRECTORY && constants.O_NOFOLLOW && constants.O_NONBLOCK,
    "Cursor requires POSIX file protections",
  );
  assert.ok(
    directory === resolve(directory) &&
      directory !== dirname(directory) &&
      directory.length <= 4096,
    "Cursor requires a canonical absolute directory",
  );
  assert.ok(typeof qualifyStorage === "function", "Trusted cursor storage qualification required");
  const uid = BigInt(user);
  const initial = await checkParents(directory, uid);
  const dir = await open(directory, openDirectory);
  try {
    async function checkDirectory() {
      assert.ok(
        sameInode(initial, await dir.stat({ bigint: true })) &&
          sameInode(initial, await checkParents(directory, uid)),
        "Cursor directory changed",
      );
    }
    const recordPath = join(directory, "current-status-cursor.json");
    const lockPath = join(directory, ".current-status-cursor.lock");
    const pendingPath = join(directory, ".current-status-cursor.pending");
    async function checkIdle() {
      assert.ok(!(await entry(pendingPath)), "Cursor publication is fenced by a staging entry");
      assert.ok(!(await entry(lockPath)), "Cursor publication is fenced by a lock");
    }
    async function checkRecord(expected: BigIntStats | undefined) {
      assert.ok(
        sameEntry(expected, await entry(recordPath)),
        "Cursor record changed during publication",
      );
    }

    await checkDirectory();
    assert.ok((await qualifyStorage(directory)) === true, "Cursor storage qualification failed");
    await checkDirectory();
    await checkIdle();
    const retained = await readRecord(recordPath, uid);
    if (retained?.bytes.equals(next.bytes)) {
      // Exact no-ops do not create a lock. Confirm the observation before returning it.
      await checkDirectory();
      await checkRecord(retained.stat);
      await checkIdle();
      return { outcome: "unchanged" as const, status: next.status };
    }
    if (retained) assertAdvance(decodeRecord(retained.bytes), next);
    const lock = await open(lockPath, createPrivate, 0o600);
    try {
      const ownedLock = await lock.stat({ bigint: true });
      async function checkLock() {
        await checkDirectory();
        assert.ok(
          privateFile(ownedLock, uid) && sameEntry(ownedLock, await entry(lockPath)),
          "Cursor lock changed or is unsafe",
        );
      }
      let release = true;
      try {
        await checkLock();
        assert.ok(!(await entry(pendingPath)), "Unresolved cursor publication");
        await checkRecord(retained?.stat);

        // Persist the fence before staging. Failure from this point leaves the fence in place.
        release = false;
        await lock.sync();
        await dir.sync();
        const pending = await open(pendingPath, createPrivate, 0o600);
        let staged: BigIntStats;
        try {
          await pending.writeFile(next.bytes);
          await pending.sync();
          staged = await pending.stat({ bigint: true });
        } finally {
          await pending.close();
        }
        await checkLock();
        assert.ok(
          privateFile(staged, uid) && sameEntry(staged, await entry(pendingPath)),
          "Cursor staging entry changed or is unsafe",
        );
        await checkRecord(retained?.stat);
        await rename(pendingPath, recordPath);
        await dir.sync();
        await checkLock();
        const installed = await readRecord(recordPath, uid);
        assert.ok(
          installed && sameInode(staged, installed.stat) && installed.bytes.equals(next.bytes),
          "Cursor installation is uncertain",
        );
        release = true;
        return {
          outcome: retained ? ("advanced" as const) : ("initialized" as const),
          status: next.status,
        };
      } finally {
        if (release) {
          await checkLock();
          // A resurrected lock after crash is a safe refusal, even for a durable record.
          await unlink(lockPath);
        }
      }
    } finally {
      await lock.close();
    }
  } finally {
    await dir.close();
  }
}
