import assert from "node:assert/strict";
import { type BigIntStats, constants } from "node:fs";
import { lstat, open, readdir, realpath } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { TextDecoder } from "node:util";
import { ordinaryWranglerEffectiveConfig } from "./ordinary-wrangler-effective.ts";
import { isProtectedArtifactDirectory, regularBytes, sha256 } from "./verify-release-gates.ts";

const effectiveName = "wrangler.ordinary.json";
const originalNames = ["assets", "prepare-receipt.json", "wrangler.json"];
const stagedNames = [...originalNames, effectiveName].sort();
const configLimit = 1_048_576;
const entryLimit = 32 * 1_048_576;
const refused = "Ordinary Worker effective input staging refused";
const sameInode = (a: BigIntStats, b: BigIntStats) => a.ino === b.ino && a.dev === b.dev;
const stat = (path: string) => lstat(path, { bigint: true });

function sameFile(a: BigIntStats, b: BigIntStats) {
  return (
    sameInode(a, b) &&
    a.uid === b.uid &&
    a.mode === b.mode &&
    a.nlink === b.nlink &&
    a.ctimeNs === b.ctimeNs &&
    a.mtimeNs === b.mtimeNs &&
    a.size === b.size
  );
}

async function protectedPrepared(directory: string, uid: bigint) {
  for (let parent = directory; ; parent = dirname(parent)) {
    assert.ok(isProtectedArtifactDirectory(await lstat(parent)));
    if (parent === dirname(parent)) break;
  }
  assert.equal(await realpath(directory), directory);
  const root = await stat(directory);
  assert.ok(root.isDirectory() && root.uid === uid && (root.mode & 0o7777n) === 0o700n);
  return root;
}

async function pinnedFile(
  directory: string,
  path: string,
  maximum: number,
  hash: string,
  uid: bigint,
  privateMode: boolean,
) {
  for (let parent = dirname(path); parent !== directory; parent = dirname(parent)) {
    assert.notEqual(parent, dirname(parent));
    assert.ok(isProtectedArtifactDirectory(await lstat(parent)));
  }
  const before = await stat(path);
  assert.ok(
    before.isFile() &&
      before.uid === uid &&
      before.nlink === 1n &&
      (privateMode ? (before.mode & 0o7777n) === 0o600n : (before.mode & 0o7022n) === 0n),
  );
  const bytes = await regularBytes(path, maximum);
  assert.ok(bytes.length > 0 && sha256(bytes) === hash && sameFile(await stat(path), before));
  return { bytes, before };
}

type ConfigInput = Parameters<typeof ordinaryWranglerEffectiveConfig>[0];

/** Stage beside the pre-verified assets; neither staging nor readback authorizes a launch. */
export async function stageOrdinaryWranglerConfig(
  input: Omit<ConfigInput, "preparedJson"> & {
    preparedDirectory: string;
    prepareReceiptSha256: string;
    workerEntrySha256: string;
  },
) {
  try {
    const {
      preparedDirectory: directory,
      preparedSha256,
      prepareReceiptSha256,
      workerEntrySha256,
      ...projection
    } = input;
    const owner = process.getuid?.();
    assert.ok(owner !== undefined && constants.O_DIRECTORY && constants.O_NOFOLLOW);
    const uid = BigInt(owner);
    assert.ok(
      directory === resolve(directory) &&
        directory !== dirname(directory) &&
        directory.length <= 4096,
    );
    const root = await protectedPrepared(directory, uid);
    const configPath = resolve(directory, "wrangler.json");
    const receiptPath = resolve(directory, "prepare-receipt.json");
    const entryPath = resolve(directory, "assets/worker/index.js");
    const effectiveConfig = resolve(directory, effectiveName);
    assert.deepEqual((await readdir(directory)).sort(), originalNames);

    const ordinary = await pinnedFile(
      directory,
      configPath,
      configLimit,
      preparedSha256,
      uid,
      true,
    );
    const { before: receipt } = await pinnedFile(
      directory,
      receiptPath,
      configLimit,
      prepareReceiptSha256,
      uid,
      true,
    );
    const { before: entry } = await pinnedFile(
      directory,
      entryPath,
      entryLimit,
      workerEntrySha256,
      uid,
      false,
    );
    const scoped = ordinaryWranglerEffectiveConfig({
      ...projection,
      preparedSha256,
      preparedJson: new TextDecoder("utf-8", { fatal: true }).decode(ordinary.bytes),
    });
    const effectiveBytes = Buffer.from(scoped.effectiveJson);
    assert.ok(sameInode(await protectedPrepared(directory, uid), root));
    await using parent = await open(directory, constants.O_DIRECTORY | constants.O_NOFOLLOW);
    assert.ok(sameInode(await parent.stat({ bigint: true }), root));
    let installed: BigIntStats;
    {
      await using file = await open(
        effectiveConfig,
        constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW,
        0o600,
      );
      const initial = await file.stat({ bigint: true });
      await file.writeFile(effectiveBytes);
      await file.sync();
      installed = await file.stat({ bigint: true });
      assert.ok(sameInode(initial, installed) && installed.isFile() && installed.uid === uid);
    }
    await parent.sync();

    const verifyStaged = async (): Promise<void> => {
      try {
        assert.ok(sameInode(await protectedPrepared(directory, uid), root));
        assert.deepEqual((await readdir(directory)).sort(), stagedNames);
        for (const [path, maximum, hash, privateMode, original] of [
          [configPath, configLimit, preparedSha256, true, ordinary.before],
          [receiptPath, configLimit, prepareReceiptSha256, true, receipt],
          [entryPath, entryLimit, workerEntrySha256, false, entry],
          [effectiveConfig, configLimit, scoped.effectiveSha256, true, installed],
        ] as const) {
          const checked = await pinnedFile(directory, path, maximum, hash, uid, privateMode);
          assert.ok(sameFile(checked.before, original));
        }
        assert.deepEqual((await readdir(directory)).sort(), stagedNames);
        assert.ok(sameInode(await protectedPrepared(directory, uid), root));
      } catch {
        throw new Error(refused);
      }
    };
    await verifyStaged();
    return Object.freeze({
      effectiveConfig,
      effectiveSha256: scoped.effectiveSha256,
      preparedSha256,
      verifyStaged,
    });
  } catch {
    throw new Error(refused);
  }
}
