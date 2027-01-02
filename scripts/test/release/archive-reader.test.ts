import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import fs from "node:fs";
import { appendFile, chmod, mkdir, mkdtemp, open, realpath, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { resolve } from "node:path";
import test, { mock } from "node:test";
import { create, Header } from "tar";
import { archiveInventory, openPlatformRecoveryCandidate } from "../../prepare-release.ts";
import { inventory, regularBytes, saveJson, sha256, sha512 } from "../../verify-release-gates.ts";
import { candidate, fixtureEnvironment, temporary } from "./fixtures.ts";

test("a rejected tar header stops input before a following bounded large member is drained", async () => {
  const directory = await mkdtemp(resolve(await realpath(tmpdir()), "fortipi-tar-stop-"));
  const file = resolve(directory, "rejected.tar");
  const header = (path: string, size: number, linkpath?: string) => {
    const value = new Header({
      path,
      size,
      mode: 0o644,
      type: linkpath ? "SymbolicLink" : "File",
      ...(linkpath ? { linkpath } : {}),
    });
    value.encode();
    assert.ok(value.block);
    return value.block;
  };
  let readBytes = 0;
  let tracker: ReturnType<typeof mock.method> | undefined;
  try {
    const manifest = Buffer.from('{"name":"archive-reader-fixture","version":"0.0.0"}');
    const handle = await open(file, "wx", 0o600);
    try {
      await handle.write(header("package/package.json", manifest.length));
      await handle.write(Buffer.concat([manifest, Buffer.alloc(512 - manifest.length)]));
      await handle.write(header("package/rejected", 0, "../../outside"));
      await handle.write(header("package/padding", 18_000_000));
      await handle.truncate(2048 + Math.ceil(18_000_000 / 512) * 512 + 1024);
    } finally {
      await handle.close();
    }
    const original = fs.read;
    tracker = mock.method(fs, "read", (...args: unknown[]) => {
      const callback = args.pop();
      assert.equal(typeof callback, "function");
      return Reflect.apply(original, fs, [
        ...args,
        (error: unknown, bytes: number, buffer: unknown) => {
          readBytes += bytes;
          Reflect.apply(callback as (...values: unknown[]) => unknown, fs, [error, bytes, buffer]);
        },
      ]);
    });
    await assert.rejects(archiveInventory(file), /prefix\/link rejected/);
    assert.ok(readBytes > 0, "The transparent observer must see real filesystem reads");
    assert.ok(readBytes <= 262144, `Rejected input was drained: ${readBytes} bytes read`);
  } finally {
    tracker?.mock.restore();
    await rm(directory, { recursive: true, force: true });
  }
});

test("the streaming reader retains normal gzip member bytes and manifest", async () => {
  const directory = await mkdtemp(resolve(await realpath(tmpdir()), "fortipi-tar-positive-"));
  try {
    await mkdir(resolve(directory, "package"));
    await writeFile(resolve(directory, "package/package.json"), '{"name":"reader-fixture"}');
    await writeFile(resolve(directory, "package/data.txt"), "retained bytes\n");
    const file = resolve(directory, "positive.tgz");
    await create({ file, cwd: directory, gzip: true }, ["package"]);
    const result = await archiveInventory(file);
    await assert.rejects(archiveInventory(file, undefined, {}), /Unrecognized archive authority/);
    assert.equal(result.manifest.name, "reader-fixture");
    assert.deepEqual(
      result.entries.map((entry) => entry.path),
      ["data.txt", "package.json"],
    );
    assert.equal(result.entries[0]?.size, 15);
    assert.equal(
      result.entries[0]?.sha256,
      createHash("sha256").update("retained bytes\n").digest("hex"),
    );
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test("recovery binds a full archive interpretation to fresh metadata and payload bytes", async (t) => {
  fixtureEnvironment(t, {});
  const root = await temporary("fortipi-checked-archive-");
  t.after(() => rm(root, { recursive: true, force: true }));
  const payload = resolve(root, "payload");
  await mkdir(resolve(payload, "packs"), { recursive: true });
  await mkdir(resolve(payload, "image"));
  await writeFile(resolve(payload, "image/sources-and-notices.tar"), "source notices\n");
  const sbom = resolve(payload, "sbom.json");
  await writeFile(sbom, "{}\n");
  const metadata = candidate();
  for (const pkg of metadata.packages) {
    const cwd = resolve(root, pkg.sourceName);
    const members = resolve(cwd, "package");
    await mkdir(members, { recursive: true });
    await saveJson(resolve(members, "package.json"), { name: pkg.name, version: pkg.version });
    if (pkg.sourceName === "fortipi-cli") {
      await mkdir(resolve(members, "worker-assets"));
      metadata.assetManifestSha256 = await saveJson(
        resolve(members, "worker-assets/asset-manifest.json"),
        {},
      );
    }
    const archive = resolve(payload, pkg.tarball);
    const gzip = pkg.sourceName !== "fortipi-contract";
    await create({ file: archive, cwd, gzip }, ["package"]);
    // Tar zero padding extends past the parser's end marker and the first input chunk.
    if (!gzip) await appendFile(archive, Buffer.alloc(192 * 1024));
    const bytes = await regularBytes(archive);
    pkg.sha256 = sha256(bytes);
    pkg.integrity = sha512(bytes);
    pkg.entries = await inventory(members);
  }
  metadata.files = await inventory(payload);
  const path = resolve(payload, "candidate.json");
  const hash = await saveJson(path, metadata);
  const loaded = await openPlatformRecoveryCandidate(path, hash);
  assert.equal(loaded.hash, hash);
  await loaded.recheck();

  await writeFile(sbom, "[]\n");
  await assert.rejects(loaded.recheck(), /Artifact payload differs from retained inventory/);
  await writeFile(sbom, "{}\n");
  await loaded.recheck();
  if (process.platform !== "win32") {
    await chmod(sbom, 0o666);
    await assert.rejects(loaded.recheck(), /Writable artifact payload/);
    await chmod(sbom, 0o644);
  }
  const extra = resolve(payload, "extra.json");
  await saveJson(extra, {});
  await assert.rejects(loaded.recheck(), /Artifact payload differs from retained inventory/);
  await rm(extra);

  const pkg = metadata.packages[0];
  assert.ok(pkg);
  const badIntegrity = sha512(Buffer.from("unrelated bytes"));
  assert.notEqual(pkg.integrity, badIntegrity);
  const invalidHash = await saveJson(
    path,
    {
      ...metadata,
      packages: [{ ...pkg, integrity: badIntegrity }, ...metadata.packages.slice(1)],
    },
    false,
  );
  await assert.rejects(loaded.recheck(), /Recovery candidate digest differs/);
  await assert.rejects(
    openPlatformRecoveryCandidate(path, invalidHash),
    /Archive compressed SHA-512 differs/,
  );
  assert.equal(await saveJson(path, metadata, false), hash);
  await loaded.recheck();
  process.env.GITHUB_ACTIONS = "true";
  process.env.GITHUB_JOB = "policy-and-integration";
  await assert.rejects(loaded.recheck(), /Workflow candidate artifact reference required/);
});
