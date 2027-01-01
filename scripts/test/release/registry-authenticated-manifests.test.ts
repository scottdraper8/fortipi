import assert from "node:assert/strict";
import fs from "node:fs";
import { mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { syncBuiltinESMExports } from "node:module";
import { dirname, resolve } from "node:path";
import test, { type TestContext } from "node:test";
import { create } from "tar";
import {
  archiveInventory,
  loadCandidateFromAuthenticatedDigest,
  loadCandidateManifestsFromAuthenticatedDigest,
} from "../../prepare-release.ts";
import {
  canonicalJson,
  inventory,
  SYNTHETIC_SCOPE,
  saveJson,
  sha256,
  sha512,
} from "../../verify-release-gates.ts";
import { candidate, fact, temporary } from "./fixtures.ts";

// TEST producer with real archives and local digest custody, not hosted producer authority.
async function testCandidate(
  t: TestContext,
  finalManifest?: { change: (original: Buffer) => Buffer; recordPackedBytes?: boolean },
) {
  const scratch = await temporary("fortipi-test-packed-manifests-");
  t.after(() => rm(scratch, { recursive: true, force: true }));
  const directory = resolve(scratch, "candidate");
  const path = resolve(directory, "candidate.json");
  const assets = Buffer.from("{}\n");
  const c = {
    ...candidate(),
    scope: SYNTHETIC_SCOPE,
    publishable: false,
    createdAt: "2027-01-01T00:00:00.000Z",
    assetManifestSha256: sha256(assets),
  };
  const last = c.packages.at(-1);
  assert.ok(last);
  const originals = new Map<string, Buffer>();
  await mkdir(resolve(directory, "packs"), { recursive: true });
  for (const pkg of c.packages) {
    pkg.name = `@${c.scope}/${pkg.sourceName}`;
    const staging = resolve(scratch, pkg.sourceName);
    const original = Buffer.from(
      `{\r\n  "version" : "${pkg.version}",\r\n\t"description": "TEST — ${pkg.sourceName}",\r\n  "name": "${pkg.name}"\r\n}\r\n\r\n`,
    );
    originals.set(pkg.name, original);
    const files: [string, Buffer][] = [["package.json", original]];
    if (pkg.sourceName === "fortipi-cli") {
      files.push(["worker-assets/asset-manifest.json", assets]);
      files.push(["node_modules/fixture/package.json", Buffer.from('{"name":"fixture"}')]);
    }
    pkg.entries = [];
    for (const [name, bytes] of files) {
      const file = resolve(staging, "package", name);
      const packed =
        name === "package.json" && pkg === last && finalManifest
          ? finalManifest.change(bytes)
          : bytes;
      await mkdir(dirname(file), { recursive: true });
      await writeFile(file, packed, { mode: 0o600 });
      pkg.entries.push(fact(name, finalManifest?.recordPackedBytes ? packed : bytes));
    }
    pkg.entries.sort((a, b) => a.path.localeCompare(b.path, "en"));
    const archive = resolve(directory, pkg.tarball);
    await create(
      {
        cwd: staging,
        file: archive,
        // Keep the padded manifest controls below the separate decompression ratio bound.
        gzip: { level: 0 },
        onWriteEntry(entry) {
          entry.mode = entry.type === "Directory" ? 0o700 : 0o600;
        },
      },
      ["package"],
    );
    const bytes = await readFile(archive);
    pkg.sha256 = sha256(bytes);
    pkg.integrity = sha512(bytes);
  }
  await mkdir(resolve(directory, "image"));
  await writeFile(resolve(directory, "sbom.json"), "{}");
  await writeFile(
    resolve(directory, "image/sources-and-notices.tar"),
    "TEST source-kit placeholder",
  );
  c.files = await inventory(directory);
  const digest = sha256(`${canonicalJson(c)}\n`);
  assert.equal(await saveJson(path, c), digest);
  if (process.platform === "win32") {
    const { protectWindowsPayloadTree } = await import(
      "../../../packages/fortipi-executor/src/platform/windows.ts"
    );
    await protectWindowsPayloadTree(directory);
  }
  return { c, path, directory, digest, originals, last };
}

test("reads exact owned manifests from one authenticated archive pass and returns detached copies", async (t) => {
  const { c, path, directory, digest, originals, last } = await testCandidate(t);
  assert.deepEqual(await loadCandidateFromAuthenticatedDigest(path, digest), {
    candidate: c,
    hash: digest,
    directory,
  });
  const original = originals.get(last.name);
  assert.ok(original);
  assert.deepEqual(await archiveInventory(resolve(directory, last.tarball)), {
    entries: last.entries,
    manifest: JSON.parse(original.toString("utf8")),
  });

  const archives = c.packages.map((pkg) => resolve(directory, pkg.tarball));
  const streams = t.mock.method(fs, "createReadStream");
  const opens = t.mock.method(fs.promises, "open");
  const reads = t.mock.method(fs.promises, "readFile");
  syncBuiltinESMExports();
  try {
    const view = await loadCandidateManifestsFromAuthenticatedDigest(path, digest);
    assert.equal(view.candidateSha256, digest);
    assert.ok(Object.isFrozen(view));
    await rm(directory, { recursive: true });
    for (const [name, bytes] of originals) {
      const read = view.readManifest(name);
      assert.ok(read);
      assert.deepEqual(Buffer.from(read), bytes);
      assert.equal(read.buffer.byteLength, read.byteLength);
      read.fill(0);
      assert.deepEqual(view.readManifest(name), Uint8Array.from(bytes));
    }
    for (const name of [
      last.name.toUpperCase(),
      last.sourceName,
      last.tarball,
      "package.json",
      "fixture",
    ])
      assert.equal(view.readManifest(name), undefined);
    assert.equal(streams.mock.callCount(), 0, "Archive parse must not open a path stream");
    for (const archive of archives) {
      assert.equal(
        opens.mock.calls.filter(({ arguments: [file] }) => file === archive).length,
        2,
        "Only payload inventory and the verified snapshot may open each archive",
      );
      assert.ok(!reads.mock.calls.some(({ arguments: [file] }) => file === archive));
    }
  } finally {
    streams.mock.restore();
    opens.mock.restore();
    reads.mock.restore();
    syncBuiltinESMExports();
  }
});

test("rejects the wrong candidate digest before touching missing payload", async (t) => {
  const { path, directory, digest } = await testCandidate(t);
  await rm(resolve(directory, "packs"), { recursive: true });
  await assert.rejects(
    loadCandidateManifestsFromAuthenticatedDigest(path, sha256("different TEST candidate")),
    /Authenticated candidate digest differs/,
  );
  await assert.rejects(loadCandidateManifestsFromAuthenticatedDigest(path, digest), {
    code: "ENOENT",
  });
});

test("rejects changed payload and both same-size and resized final manifests", async (t) => {
  const { path, directory, digest, last } = await testCandidate(t);
  const finalArchive = resolve(directory, last.tarball);
  await writeFile(finalArchive, Buffer.alloc((await readFile(finalArchive)).length));
  await assert.rejects(
    loadCandidateManifestsFromAuthenticatedDigest(path, digest),
    /Artifact payload differs from retained inventory/,
  );
  // The changed packs match candidate payload SHA/SRI but not the original manifest inventory.
  const sameSize = await testCandidate(t, {
    change: (original) => Buffer.from(original.toString("utf8").replace(" : ", ":  ")),
  });
  await assert.rejects(
    loadCandidateManifestsFromAuthenticatedDigest(sameSize.path, sameSize.digest),
    /Authorized archive hash differs/,
  );
  const resized = await testCandidate(t, {
    change: (original) => Buffer.concat([original, Buffer.from("\n")]),
  });
  await assert.rejects(
    loadCandidateManifestsFromAuthenticatedDigest(resized.path, resized.digest),
    /Authorized archive size differs/,
  );
});

test("rejects the final package's wrong version despite matching candidate, archive, and member digests", async (t) => {
  const wrongVersion = "0.1.1";
  const { path, digest, last } = await testCandidate(t, {
    change: (original) =>
      Buffer.from(original.toString("utf8").replace('"0.1.0"', `"${wrongVersion}"`)),
    recordPackedBytes: true,
  });
  await assert.rejects(loadCandidateManifestsFromAuthenticatedDigest(path, digest), {
    code: "ERR_ASSERTION",
    actual: wrongVersion,
    expected: last.version,
  });
});

test("bounds raw manifest retention without narrowing the ordinary loader", async (t) => {
  const limit = 1024 * 1024;
  const padTo = (bytes: Buffer, size: number) =>
    Buffer.concat([bytes, Buffer.alloc(size - bytes.length, 0x20)]);
  const atLimit = await testCandidate(t, {
    change: (original) => padTo(original, limit),
    recordPackedBytes: true,
  });
  const original = atLimit.originals.get(atLimit.last.name);
  assert.ok(original);
  const view = await loadCandidateManifestsFromAuthenticatedDigest(atLimit.path, atLimit.digest);
  assert.deepEqual(view.readManifest(atLimit.last.name), Uint8Array.from(padTo(original, limit)));

  const { path, digest } = await testCandidate(t, {
    change: (original) => padTo(original, limit + 1),
    recordPackedBytes: true,
  });
  assert.equal((await loadCandidateFromAuthenticatedDigest(path, digest)).hash, digest);
  await assert.rejects(
    loadCandidateManifestsFromAuthenticatedDigest(path, digest),
    /Packed manifest byte bound/,
  );
});
