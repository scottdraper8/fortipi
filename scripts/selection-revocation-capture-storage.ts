import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { type BigIntStats, constants } from "node:fs";
import {
  type FileHandle,
  lstat,
  mkdir,
  open,
  readdir,
  realpath,
  rename,
  unlink,
} from "node:fs/promises";
import { dirname, join, resolve } from "node:path";
import { isArrayBuffer, isUint8Array } from "node:util/types";

const maximum = 16 * 1024;
const getViewBuffer = Object.getOwnPropertyDescriptor(
  Object.getPrototypeOf(Uint8Array.prototype),
  "buffer",
)?.get;
const directoryFlags = constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW;
const createFlags =
  constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW;
const stat = (path: string) => lstat(path, { bigint: true });
const handleStat = (handle: FileHandle) => handle.stat({ bigint: true });
const sameInode = (a: BigIntStats, b: BigIntStats) => a.dev === b.dev && a.ino === b.ino;

function privateDirectory(entry: BigIntStats, uid: bigint) {
  return entry.isDirectory() && entry.uid === uid && (entry.mode & 0o7777n) === 0o700n;
}

// Match the release tooling's protected ancestry policy, including root-owned sticky directories.
async function protectedRoot(root: string, uid: bigint) {
  const ancestors = [];
  for (let path = dirname(root); ; path = dirname(path)) {
    ancestors.push(path);
    if (path === dirname(path)) break;
  }
  for (const path of ancestors.reverse()) {
    const entry = await stat(path);
    assert.ok(entry.isDirectory() && (entry.uid === uid || entry.uid === 0n));
    assert.ok((entry.mode & 0o022n) === 0n || (entry.uid === 0n && (entry.mode & 0o1000n) !== 0n));
  }
  const entry = await stat(root);
  assert.ok(privateDirectory(entry, uid) && (await realpath(root)) === root);
  return entry;
}

function requireDirectory(entry: BigIntStats, original: BigIntStats, uid: bigint) {
  assert.ok(privateDirectory(entry, uid) && sameInode(original, entry));
}

function requireFile(entry: BigIntStats, uid: bigint, length: number) {
  assert.ok(
    entry.isFile() && entry.uid === uid && entry.nlink === 1n && (entry.mode & 0o7777n) === 0o600n,
  );
  assert.ok(entry.size === BigInt(length));
}

function requireSameFile(entry: BigIntStats, original: BigIntStats) {
  assert.ok(
    sameInode(entry, original) &&
      entry.uid === original.uid &&
      entry.mode === original.mode &&
      entry.nlink === original.nlink &&
      entry.size === original.size &&
      entry.mtimeNs === original.mtimeNs &&
      entry.ctimeNs === original.ctimeNs,
  );
}

async function requireAbsent(path: string) {
  try {
    await stat(path);
  } catch (error) {
    if (error instanceof Error && "code" in error && error.code === "ENOENT") return;
    throw error;
  }
  throw new Error("Capture member already exists");
}

// A fresh nonblocking, no-follow read pins the installed inode and bounds the read through EOF.
async function readBack(path: string, staged: BigIntStats, uid: bigint, length: number) {
  const entry = await stat(path);
  requireFile(entry, uid, length);
  assert.ok(sameInode(entry, staged));
  await using handle = await open(
    path,
    constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK,
  );
  requireSameFile(await handleStat(handle), entry);
  const bytes = Buffer.alloc(length + 1);
  let offset = 0;
  while (offset < bytes.length) {
    const { bytesRead } = await handle.read(bytes, offset, bytes.length - offset, offset);
    if (!bytesRead) break;
    offset += bytesRead;
  }
  assert.equal(offset, length);
  requireSameFile(await handleStat(handle), entry);
  requireSameFile(await stat(path), entry);
  return { entry, bytes: bytes.subarray(0, offset) };
}

async function capture(root: string, uid: bigint, bytes: Buffer, checkInput: () => void) {
  const original = await protectedRoot(root, uid);
  await using parent = await open(root, directoryFlags);
  async function checkRoot() {
    requireDirectory(await handleStat(parent), original, uid);
    requireDirectory(await protectedRoot(root, uid), original, uid);
  }
  await checkRoot();
  checkInput();
  const directory = join(root, "revocation-observations");
  await mkdir(directory, { mode: 0o700 });
  const owned = await stat(directory);
  await using child = await open(directory, directoryFlags);
  async function checkDirectory() {
    await checkRoot();
    requireDirectory(await handleStat(child), owned, uid);
    requireDirectory(await stat(directory), owned, uid);
  }
  await checkDirectory();
  await parent.sync();
  await checkDirectory();
  checkInput();
  assert.equal((await readdir(directory)).length, 0);

  const fence = join(directory, ".owned-revocations.in-flight");
  const staging = join(directory, ".owned-revocations.pending");
  const final = join(directory, "owned-revocations.json");
  let fenced: BigIntStats;
  {
    await using handle = await open(fence, createFlags, 0o600);
    fenced = await handleStat(handle);
    requireFile(fenced, uid, 0);
    requireSameFile(await stat(fence), fenced);
    await handle.sync();
  }
  await child.sync();
  async function checkFence() {
    await checkDirectory();
    requireSameFile(await stat(fence), fenced);
  }
  await checkFence();
  await requireAbsent(final);
  checkInput();

  let staged: BigIntStats;
  {
    await using handle = await open(staging, createFlags, 0o600);
    const empty = await handleStat(handle);
    requireFile(empty, uid, 0);
    requireSameFile(await stat(staging), empty);
    await handle.writeFile(bytes);
    await handle.sync();
    staged = await handleStat(handle);
    requireFile(staged, uid, bytes.length);
    assert.ok(sameInode(staged, empty));
  }
  await checkFence();
  requireSameFile(await stat(staging), staged);
  await requireAbsent(final);
  checkInput();
  // mkdir and the fence exclude competing cooperating publishers; POSIX rename itself can replace.
  await rename(staging, final);
  await child.sync();
  await checkFence();
  const installed = await readBack(final, staged, uid, bytes.length);
  assert.ok(installed.bytes.equals(bytes));
  await checkFence();
  await requireAbsent(staging);
  requireSameFile(await stat(final), installed.entry);
  checkInput();
  await unlink(fence);
  await child.sync();
  await checkDirectory();
  await requireAbsent(fence);
  await requireAbsent(staging);
  requireSameFile(await stat(final), installed.entry);
  return Object.freeze({
    byteLength: installed.bytes.length,
    sha256: createHash("sha256").update(installed.bytes).digest("hex"),
  });
}

/**
 * One-shot local storage for a trusted collector's already sanitized canonical bytes; no JSON
 * interpretation or authentication. The caller must supply an existing, owned physical 0700 root,
 * keep the input stable, and separately establish complete observation and original durable intent.
 * Before serialization, the caller must sanitize at the private RoleContext boundary. Any later
 * use must independently verify target, same protected producer job and archive; storage grants
 * no effect or phase-F authority.
 *
 * Only for local POSIX filesystems supporting file and directory fsync, with protected ancestry,
 * a trusted owner and cooperating writers. Mode checks do not vet ACLs or mounts. This does not
 * defend against privileged/same-UID races, guarantee power-loss behavior, or seal files against
 * the owner. The directory is never reclaimed or reused, even on error; uncertainty needs external
 * adjudication, not a retry or cleanup. Payload snapshots detect changed bytes at checks, not
 * mutations restored in between.
 */
export async function storeSelectionRevocationCapture(root: string, canonicalBytes: Uint8Array) {
  try {
    const uid = process.getuid?.();
    assert.ok(
      uid !== undefined && constants.O_DIRECTORY && constants.O_NOFOLLOW && constants.O_NONBLOCK,
    );
    assert.ok(
      typeof root === "string" &&
        root.length <= 4096 &&
        !root.includes("\0") &&
        root === resolve(root) &&
        root !== dirname(root),
    );
    assert.ok(getViewBuffer && isUint8Array(canonicalBytes));
    assert.ok(isArrayBuffer(Reflect.apply(getViewBuffer, canonicalBytes, [])));
    // Copy through the actual byte view and reserve one extra byte to detect overflow.
    const bytes = Buffer.copyBytesFrom(canonicalBytes, 0, maximum + 1);
    assert.ok(bytes.length > 0 && bytes.length <= maximum);
    function checkInput() {
      assert.ok(bytes.equals(canonicalBytes));
    }
    const evidence = await capture(root, BigInt(uid), bytes, checkInput);
    checkInput();
    return evidence;
  } catch {
    throw new Error("revocation_capture_storage_refused");
  }
}
