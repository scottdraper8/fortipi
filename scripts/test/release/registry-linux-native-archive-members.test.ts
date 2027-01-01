import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import test from "node:test";
import { repository } from "../../build-workspaces.ts";
import { readRegistryLinuxSharpMembers } from "../../registry-linux-selection.ts";
import {
  collectRuntimeClosure,
  readRegistryLinuxCliPlatformMembers,
  readRegistryLinuxCliPlatformPeers,
  readRegistryLinuxSharpMembers as runtimeReadSharpMembers,
} from "../../runtime-closure.ts";

const glibc = "@img/sharp-linux-x64@0.35.5";
const libvips = "@img/sharp-libvips-linux-x64@1.3.4";
const musl = "@img/sharp-linuxmusl-x64@0.35.5";
const esbuild = "@esbuild/linux-x64@0.28.2";
const workerd = "@cloudflare/workerd-linux-64@1.20261207.1";

// Recorded from the reviewed tar headers and member bytes, without installing the packages.
const expectedArchives = {
  [esbuild]: {
    archiveSha256: "9573bb2233aab0f9ea7647d5cca9726113cc1768de61d66b17267f4db84488f6",
    manifestSha256: "a3924c1835c7849adeb3d82ac24525da0d4190607b60d05265dc6746bde2ddb8",
    fileCount: 3,
    member: {
      path: "bin/esbuild",
      mode: 0o755,
      size: 11427952,
      sha256: "e1698a3d5c6c0798fee4fd3b5cc816651f460c63d390a7a26ea4beb0b1884100",
    },
  },
  [workerd]: {
    archiveSha256: "f8757b44df8774328af48781fa5a3e151ba3ccb29182ec0cc9a463ee6a185ede",
    manifestSha256: "ec68bacde75d77cf595747746081108b6536bb65c520a38f7b16856291116a44",
    fileCount: 3,
    member: {
      path: "bin/workerd",
      mode: 0o755,
      size: 159445592,
      sha256: "f6f4081700beb143c54e006c86250043a7dd05a37713ea2256dca6bbbd9a75ff",
    },
  },
  [glibc]: {
    archiveSha256: "556787285d3244c07686a355de5b5a4c4d0019a12785bf24764e756a96ea3334",
    manifestSha256: "181c58413d16ac3ce035f39c94c614031e03c023d88315712a81ed210c9fa04c",
    fileCount: 5,
    member: {
      path: "lib/sharp-linux-x64-0.35.5.node",
      mode: 0o644,
      size: 415112,
      sha256: "cf896cc1b7f3ae9c3e8eb3d7b2b198b8de2824ff7d0681d684bab5a825def335",
    },
  },
  [libvips]: {
    archiveSha256: "e371cb713fc8822c96a0d3fb60a3d092799d0aefab6d7f1fb3b72d8d75f1d109",
    manifestSha256: "2c5f6f9abf74c1492622d5dc4e4da056ab0712fd71de61e03a687c88b8cdab4e",
    fileCount: 6,
    member: {
      path: "lib/libvips-cpp.so.8.18.7",
      mode: 0o644,
      size: 18699288,
      sha256: "4aa73553408c3964071728f4a231a8e86918e39bc49f1fbae75355f7ea933ea9",
    },
  },
} as const;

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
  for (const [context, bytes] of [
    [glibc, sharpBytes],
    [libvips, vipsBytes],
  ] as const) {
    const { member: expected } = expectedArchives[context];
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
  await assert.rejects(
    readRegistryLinuxCliPlatformMembers(closure, owner, musl, muslBytes),
    /retained Linux CLI platform archive context/,
  );
  await assert.rejects(
    readRegistryLinuxCliPlatformMembers(closure, owner, glibc, muslBytes),
    /archive SHA-256 changed/,
  );
});

test("only exact retained CLI platform archives supply original file records and peers offline", {
  timeout: 90_000,
}, async (t) => {
  const contexts = [esbuild, workerd, glibc, libvips] as const;
  const inputs = await Promise.all(
    contexts.map(async (context) => {
      try {
        return { context, bytes: await cached(context) };
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
        return { context, bytes: undefined };
      }
    }),
  );
  const witness = inputs.find(({ bytes }) => bytes !== undefined);
  if (!witness?.bytes) {
    t.skip(`Missing reviewed archives: ${contexts.join(", ")}`);
    return;
  }
  t.mock.method(globalThis, "fetch", () => {
    throw new Error("Native source test requires a prepared offline review cache");
  });
  const closure = await collectRuntimeClosure(repository);
  const owner = "fortipi-cli";
  for (const { context, bytes } of inputs) {
    await t.test(context, { skip: !bytes && `Missing reviewed archive: ${context}` }, async () => {
      assert.ok(bytes);
      const source = closure.archives.find(({ id }) => id === context);
      assert.ok(source?.platform);
      const { archiveSha256, manifestSha256, fileCount, member } = expectedArchives[context];
      const expectedFacts = {
        sourceCommit: closure.sourceCommit,
        lockSha256: closure.inputs.lockSha256,
        reviewSha256: closure.inputs.reviewSha256,
        sourceName: owner,
        context,
        archiveId: context,
        archiveSha256,
        manifestSha256,
        platform: {
          os: ["linux"],
          cpu: ["x64"],
          libc: context === glibc || context === libvips ? ["glibc"] : [],
        },
        peerDependencies: {},
      };
      const facts = await readRegistryLinuxCliPlatformPeers(closure, owner, context, bytes);
      assert.deepEqual(facts, expectedFacts);
      assert.ok(Object.isFrozen(facts) && Object.isFrozen(facts.peerDependencies));

      const inventory = await readRegistryLinuxCliPlatformMembers(closure, owner, context, bytes);
      const { files, ...identity } = inventory;
      assert.deepEqual(identity, { ...expectedFacts, integrity: source.integrity });
      assert.equal(files.length, fileCount);
      assert.deepEqual(
        files.find(({ path }) => path === member.path),
        member,
      );
      assert.equal(files.find(({ path }) => path === "package.json")?.sha256, manifestSha256);
      assert.ok(Object.isFrozen(inventory) && Object.isFrozen(inventory.peerDependencies));
      assert.ok(Object.isFrozen(files) && files.every(Object.isFrozen));
      assert.ok(Object.isFrozen(inventory.platform));
      assert.notEqual(inventory.platform, source.platform);
      for (const axis of ["os", "cpu", "libc"] as const) {
        assert.notEqual(inventory.platform[axis], source.platform[axis]);
        assert.ok(Object.isFrozen(inventory.platform[axis]));
      }
      if (context === esbuild || context === workerd) {
        await assert.rejects(
          runtimeReadSharpMembers(closure, owner, context, bytes),
          /retained Linux Sharp/,
        );
      }
    });
  }
  const { context, bytes } = witness;
  const altered = Buffer.from(bytes);
  altered.writeUInt8(altered.readUInt8(0) ^ 1, 0);
  for (const readPlatform of [
    readRegistryLinuxCliPlatformPeers,
    readRegistryLinuxCliPlatformMembers,
  ]) {
    await assert.rejects(
      readPlatform(structuredClone(closure), owner, context, bytes),
      /trusted checkout/,
    );
    await assert.rejects(
      readPlatform(closure, "fortipi-client", context, bytes),
      /CLI source owner/,
    );
    for (const unselected of [musl, `${context}(different-peer@1.0.0)`]) {
      await assert.rejects(
        readPlatform(closure, owner, unselected, bytes),
        /retained Linux CLI platform archive context/,
      );
    }
    await assert.rejects(readPlatform(closure, owner, context, new Uint8Array()), /archive length/);
    for (const wrongBytes of [altered, bytes.subarray(0, -1)]) {
      await assert.rejects(
        readPlatform(closure, owner, context, wrongBytes),
        /archive SHA-256 changed/,
      );
    }
  }
});
