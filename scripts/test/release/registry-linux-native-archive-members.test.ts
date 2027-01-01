import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { repository } from "../../build-workspaces.ts";
import { readRegistryLinuxSharpMembers } from "../../registry-linux-selection.ts";
import {
  collectRuntimeClosure,
  readRegistryLinuxSharpMembers as runtimeReadSharpMembers,
} from "../../runtime-closure.ts";

const glibc = "@img/sharp-linux-x64@0.35.5";
const libvips = "@img/sharp-libvips-linux-x64@1.3.4";
const musl = "@img/sharp-linuxmusl-x64@0.35.5";

function cached(id: string) {
  const filename = createHash("sha256").update(id).digest("hex");
  return readFile(`${repository}/dist/supply-chain/archives/${filename}.tgz`);
}

test("pinned Linux Sharp and libvips archive bytes yield the exact native member records offline", {
  timeout: 90_000,
}, async (t) => {
  const inputs = await Promise.all([cached(glibc), cached(libvips), cached(musl)]).catch(
    (error: unknown) => {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") return undefined;
      throw error;
    },
  );
  if (!inputs) {
    t.skip("reviewed Linux native archives must be staged locally");
    return;
  }
  t.mock.method(globalThis, "fetch", () => {
    throw new Error("Native source test requires a prepared offline review cache");
  });
  const closure = await collectRuntimeClosure(repository);
  const [sharpBytes, vipsBytes, muslBytes] = inputs;
  const owner = "fortipi-cli";
  const platform = { os: ["linux"], cpu: ["x64"], libc: ["glibc"] };
  for (const [context, bytes, expected] of [
    [
      glibc,
      sharpBytes,
      {
        path: "lib/sharp-linux-x64-0.35.5.node",
        mode: 0o644,
        size: 415112,
        sha256: "cf896cc1b7f3ae9c3e8eb3d7b2b198b8de2824ff7d0681d684bab5a825def335",
      },
    ],
    [
      libvips,
      vipsBytes,
      {
        path: "lib/libvips-cpp.so.8.18.7",
        mode: 0o644,
        size: 18699288,
        sha256: "4aa73553408c3964071728f4a231a8e86918e39bc49f1fbae75355f7ea933ea9",
      },
    ],
  ] as const) {
    const inventory = await readRegistryLinuxSharpMembers(closure, owner, context, bytes);
    assert.equal(inventory.context, context);
    assert.equal(inventory.archiveId, context);
    assert.equal(inventory.sourceName, owner);
    assert.equal(inventory.sourceCommit, closure.sourceCommit);
    assert.equal(inventory.lockSha256, closure.inputs.lockSha256);
    assert.equal(inventory.reviewSha256, closure.inputs.reviewSha256);
    assert.deepEqual(inventory.platform, platform);
    assert.deepEqual(inventory.nativeFiles, [expected.path]);
    assert.deepEqual(
      inventory.files.find(({ path }) => path === expected.path),
      expected,
    );
    assert.equal(
      inventory.files.find(({ path }) => path === "package.json")?.sha256,
      inventory.manifestSha256,
    );
    assert.ok(
      Object.isFrozen(inventory) &&
        Object.isFrozen(inventory.files) &&
        inventory.files.every(Object.isFrozen),
    );
  }
  await assert.rejects(
    readRegistryLinuxSharpMembers(structuredClone(closure), owner, glibc, sharpBytes),
    /trusted checkout/,
  );
  await assert.rejects(
    readRegistryLinuxSharpMembers(closure, "fortipi-client", glibc, sharpBytes),
    /retained Linux Sharp/,
  );
  assert.equal(readRegistryLinuxSharpMembers, runtimeReadSharpMembers);
  await assert.rejects(
    runtimeReadSharpMembers(closure, owner, musl, muslBytes),
    /retained Linux Sharp/,
  );
  await assert.rejects(
    readRegistryLinuxSharpMembers(closure, owner, glibc, vipsBytes),
    /archive SHA-256 changed/,
  );
  const altered = new Uint8Array(sharpBytes);
  altered[0] = altered[0]! ^ 1;
  await assert.rejects(
    readRegistryLinuxSharpMembers(closure, owner, glibc, altered),
    /archive SHA-256 changed/,
  );
});
