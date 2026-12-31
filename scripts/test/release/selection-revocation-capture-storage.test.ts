import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import {
  chmod,
  type FileHandle,
  link,
  lstat,
  mkdir,
  mkdtemp,
  open,
  readdir,
  readFile,
  realpath,
  rename,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { type TestContext, test } from "node:test";
import { promisify } from "node:util";
import { storeSelectionRevocationCapture as store } from "../../selection-revocation-capture-storage.ts";

const unsupported = process.getuid === undefined;
const finalName = "owned-revocations.json";
const fenceName = ".owned-revocations.in-flight";
const pendingName = ".owned-revocations.pending";
const canonical = Buffer.from('{"observation":"synthetic","version":1}\n');
const different = Buffer.from('{"observation":"different","version":1}\n');
const refusal = { name: "Error", message: "revocation_capture_storage_refused" };

async function fixture(t: TestContext) {
  const area = await mkdtemp(join(await realpath(tmpdir()), "selection-revocation-storage-"));
  t.after(() => rm(area, { recursive: true, force: true }));
  const root = join(area, "root");
  await mkdir(root, { mode: 0o700 });
  const child = join(root, "revocation-observations");
  return {
    area,
    root,
    child,
    fence: join(child, fenceName),
    pending: join(child, pendingName),
    final: join(child, finalName),
  };
}

type Fixture = Awaited<ReturnType<typeof fixture>>;
const boundaries = [
  ["parent directory", []],
  ["fence file", [fenceName]],
  ["fence directory", [fenceName]],
  ["staging file", [fenceName, pendingName]],
  ["publication directory", [fenceName, finalName]],
  ["fence removal directory", [finalName]],
] as const;
type Boundary = (typeof boundaries)[number][0];

// Interpose only on real fixture inodes. All syncs other than the selected fault run normally.
async function watchSyncs(
  t: TestContext,
  f: Fixture,
  beforeSync: (boundary: Boundary) => Promise<void> | void = () => {},
) {
  await using sample = await open(f.root, "r");
  const prototype: Pick<FileHandle, "sync"> = Object.getPrototypeOf(sample);
  const realSync = prototype.sync;
  const events: { boundary: Boundary; members: string[] }[] = [];
  t.mock.method(prototype, "sync", async function (this: FileHandle) {
    const actual = await this.stat({ bigint: true });
    for (const [path, kind] of [
      [f.root, "root"],
      [f.child, "child"],
      [f.fence, "fence"],
      [f.pending, "staging"],
    ] as const) {
      const entry = await lstat(path, { bigint: true, throwIfNoEntry: false });
      if (!entry || actual.dev !== entry.dev || actual.ino !== entry.ino) continue;
      const members = (await readdir(f.child)).sort();
      const boundary =
        kind === "root"
          ? "parent directory"
          : kind === "fence"
            ? "fence file"
            : kind === "staging"
              ? "staging file"
              : !members.includes(finalName)
                ? "fence directory"
                : members.includes(fenceName)
                  ? "publication directory"
                  : "fence removal directory";
      events.push({ boundary, members });
      await beforeSync(boundary);
      break;
    }
    return realSync.call(this);
  });
  return events;
}

async function childPublication(root: string) {
  const source = `
    import { storeSelectionRevocationCapture } from ${JSON.stringify(new URL("../../selection-revocation-capture-storage.ts", import.meta.url).href)};
    try {
      await storeSelectionRevocationCapture(process.argv[1], Buffer.from(process.argv[2]));
      process.stdout.write("published");
    } catch (error) {
      if (error.message !== ${JSON.stringify(refusal.message)}) throw error;
      process.stdout.write("refused");
    }
  `;
  return promisify(execFile)(
    process.execPath,
    ["--input-type=module", "--eval", source, root, different.toString()],
    {
      env: {},
      timeout: 5000,
    },
  );
}

test("exact 16 KiB private capture returns frozen byte evidence only after all six fsync boundaries", {
  skip: unsupported,
}, async (t) => {
  const f = await fixture(t);
  const payload = Buffer.from(`${JSON.stringify({ observation: "x".repeat(16_365) })}\n`);
  assert.equal(payload.length, 16_384);
  assert.equal(`${JSON.stringify(JSON.parse(payload.toString()))}\n`, payload.toString());
  let bytesAtStagingSync: Buffer | undefined;
  const events = await watchSyncs(t, f, async (boundary) => {
    if (boundary === "staging file") bytesAtStagingSync = await readFile(f.pending);
  });
  const evidence = await store(f.root, payload);
  assert.deepEqual(bytesAtStagingSync, payload);
  assert.deepEqual(
    events,
    boundaries.map(([boundary, members]) => ({ boundary, members })),
  );
  assert.deepEqual(evidence, {
    byteLength: payload.length,
    sha256: createHash("sha256").update(payload).digest("hex"),
  });
  assert.ok(Object.isFrozen(evidence));
  assert.deepEqual(await readFile(f.final), payload);
  const final = await lstat(f.final);
  assert.ok(final.isFile());
  assert.equal(final.mode & 0o7777, 0o600);
  assert.equal(final.uid, process.getuid?.());
  assert.equal(final.nlink, 1);
  const dir = await lstat(f.child);
  assert.ok(dir.isDirectory());
  assert.equal(dir.mode & 0o7777, 0o700);
  assert.equal(dir.uid, process.getuid?.());
  await assert.rejects(store(f.root, payload), refusal);
  assert.equal((await lstat(f.final)).ino, final.ino);
});

test("in-flight capture excludes an independent process and a concurrent call", {
  skip: unsupported,
}, async (t) => {
  const f = await fixture(t);
  let competitor: Awaited<ReturnType<typeof childPublication>> | undefined;
  let sameProcess: PromiseSettledResult<unknown>[] | undefined;
  await watchSyncs(t, f, async (boundary) => {
    if (boundary !== "fence directory") return;
    competitor = await childPublication(f.root);
    sameProcess = await Promise.allSettled([store(f.root, different)]);
  });
  await store(f.root, canonical);
  assert.deepEqual(competitor, { stdout: "refused", stderr: "" });
  assert.equal(sameProcess?.[0]?.status, "rejected");
  assert.deepEqual(await readdir(f.child), [finalName]);
  assert.deepEqual(await readFile(f.final), canonical);
});

test("missing, nonprivate, linked or writable-ancestor roots never reserve a child", {
  skip: unsupported,
}, async (t) => {
  const f = await fixture(t);
  const alias = join(f.area, "alias");
  await symlink(f.root, alias);
  const unprotected = join(f.area, "unprotected");
  await mkdir(unprotected);
  await chmod(unprotected, 0o777);
  const nested = join(unprotected, "root");
  await mkdir(nested, { mode: 0o700 });
  const physicalNested = join(f.root, "nested");
  await mkdir(physicalNested, { mode: 0o700 });
  for (const path of [".", join(f.area, "missing"), alias, nested, join(alias, "nested")]) {
    await assert.rejects(store(path, canonical), refusal);
  }
  await chmod(f.root, 0o750);
  await assert.rejects(store(f.root, canonical), refusal);
  assert.deepEqual(await readdir(f.root), ["nested"]);
  assert.deepEqual(await readdir(physicalNested), []);
  assert.deepEqual(await readdir(nested), []);
});

test("a preexisting empty directory, retained record or linked child is never adopted", {
  skip: unsupported,
}, async (t) => {
  const f = await fixture(t);
  await mkdir(f.child, { mode: 0o700 });
  await assert.rejects(store(f.root, canonical), refusal);
  assert.deepEqual(await readdir(f.child), []);
  await writeFile(f.final, different, { flag: "wx", mode: 0o600 });
  await assert.rejects(store(f.root, canonical), refusal);
  assert.deepEqual(await readdir(f.child), [finalName]);
  assert.deepEqual(await readFile(f.final), different);
  const other = join(f.area, "other");
  await rename(f.child, other);
  await symlink(other, f.child);
  await assert.rejects(store(f.root, canonical), refusal);
  assert.deepEqual(await readFile(join(other, finalName)), different);
});

test("parent substitution during sync leaves the original reservation unused and the new root untouched", {
  skip: unsupported,
}, async (t) => {
  const f = await fixture(t);
  const oldRoot = join(f.area, "old-root");
  const events = await watchSyncs(t, f, async (boundary) => {
    if (boundary !== "parent directory") return;
    await rename(f.root, oldRoot);
    await mkdir(f.root, { mode: 0o700 });
  });
  await assert.rejects(store(f.root, canonical), refusal);
  assert.deepEqual(events, [{ boundary: "parent directory", members: [] }]);
  assert.deepEqual(await readdir(join(oldRoot, "revocation-observations")), []);
  assert.deepEqual(await readdir(f.root), []);
});

test("capture uses only the supplied nonzero-offset view of a larger backing buffer", {
  skip: unsupported,
}, async (t) => {
  const f = await fixture(t);
  const backing = new Uint8Array(17_000).fill(0x20);
  const bytes = backing.subarray(19, 19 + canonical.length);
  bytes.set(canonical);
  const evidence = await store(f.root, bytes);
  assert.equal(evidence.byteLength, canonical.length);
  assert.deepEqual(await readFile(f.final), canonical);
});

test("empty, oversized and shared inputs reserve nothing; changed input never acknowledges", {
  skip: unsupported,
}, async (t) => {
  const f = await fixture(t);
  for (const bytes of [
    Buffer.alloc(0),
    new Uint8Array(16_400).subarray(15),
    new Uint8Array(new SharedArrayBuffer(32), 9, 5),
  ]) {
    await assert.rejects(store(f.root, bytes), refusal);
  }
  assert.deepEqual(await readdir(f.root), []);
  const bytes = Buffer.from(canonical);
  const events = await watchSyncs(t, f, (boundary) => {
    if (boundary === "publication directory") different.copy(bytes);
  });
  await assert.rejects(store(f.root, bytes), refusal);
  assert.equal(events.at(-1)?.boundary, "publication directory");
  assert.deepEqual((await readdir(f.child)).sort(), [fenceName, finalName]);
  assert.deepEqual(await readFile(f.final), canonical);
});

test("a final record planted before rename is not replaced and the in-flight state is retained", {
  skip: unsupported,
}, async (t) => {
  const f = await fixture(t);
  await watchSyncs(t, f, async (boundary) => {
    if (boundary === "staging file")
      await writeFile(f.final, different, { flag: "wx", mode: 0o600 });
  });
  await assert.rejects(store(f.root, canonical), refusal);
  assert.deepEqual((await readdir(f.child)).sort(), [fenceName, pendingName, finalName]);
  assert.deepEqual(await readFile(f.final), different);
  assert.deepEqual(await readFile(f.pending), canonical);
  await assert.rejects(store(f.root, different), refusal);
});

for (const [label, change] of [
  [
    "same-length wrong bytes on the same inode",
    async (f: Fixture) => {
      assert.equal(different.length, canonical.length);
      await writeFile(f.final, different, { flag: "r+" });
    },
  ],
  [
    "correct bytes on a replacement inode",
    async (f: Fixture) => {
      await rename(f.final, join(f.area, "original"));
      await writeFile(f.final, canonical, { flag: "wx", mode: 0o600 });
    },
  ],
  [
    "a second link to the installed inode",
    async (f: Fixture) => {
      await link(f.final, join(f.area, "second-link"));
    },
  ],
  [
    "an installed inode with nonprivate mode",
    async (f: Fixture) => {
      await chmod(f.final, 0o640);
    },
  ],
] as const) {
  test(`readback refuses ${label} without clearing the fence or retrying`, {
    skip: unsupported,
  }, async (t) => {
    const f = await fixture(t);
    let changed = false;
    const events = await watchSyncs(t, f, async (boundary) => {
      if (boundary !== "publication directory") return;
      await change(f);
      changed = true;
    });
    await assert.rejects(store(f.root, canonical), refusal);
    assert.ok(changed);
    assert.equal(events.at(-1)?.boundary, "publication directory");
    assert.deepEqual((await readdir(f.child)).sort(), [fenceName, finalName]);
    await assert.rejects(store(f.root, canonical), refusal);
    assert.equal(events.at(-1)?.boundary, "publication directory");
  });
}

for (const [index, [phase, expectedMembers]] of boundaries.entries()) {
  test(`failed ${phase} fsync never acknowledges or replays the reservation`, {
    skip: unsupported,
  }, async (t) => {
    const f = await fixture(t);
    const events = await watchSyncs(t, f, (boundary) => {
      if (boundary === phase) throw new Error("synthetic fsync failure");
    });
    await assert.rejects(store(f.root, canonical), refusal);
    const expected = boundaries
      .slice(0, index + 1)
      .map(([boundary, members]) => ({ boundary, members }));
    assert.deepEqual(events, expected);
    assert.deepEqual((await readdir(f.child)).sort(), expectedMembers);
    await assert.rejects(store(f.root, different), refusal);
    assert.deepEqual(events, expected);
    assert.deepEqual((await readdir(f.child)).sort(), expectedMembers);
  });
}
