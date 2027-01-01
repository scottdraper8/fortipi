import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { access, readFile } from "node:fs/promises";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import {
  projectRegistryCliExpectedMembers,
  type RegistryCliOriginalArchive,
} from "../../registry-cli-expected-members.ts";
import type { RegistryCliPhysicalPlan } from "../../registry-cli-physical-plan.ts";
import { readRegistryCliUpstreamInventory } from "../../registry-cli-upstream-inventory.ts";
import { projectRegistryLinuxSelection } from "../../registry-linux-projection.ts";
import type { RegistryNpmPreflight } from "../../registry-npm-lock.ts";
import {
  collectRuntimeClosure,
  type RuntimeArchiveSource,
  runtimeClosureDigest,
} from "../../runtime-closure.ts";

const repository = fileURLToPath(new URL("../../../", import.meta.url));
const cache = `${repository}dist/supply-chain/archives`;
const hash = (text: string) => createHash("sha256").update(text).digest("hex");
const cached = (context: string) => readFile(`${cache}/${hash(context)}.tgz`);
const wasm = "@img/sharp-wasm32@0.35.5";
const emnapi = "@emnapi/runtime@1.11.3";
const tslib = "tslib@2.9.1";
const root = "node_modules/@fixture/fortipi-cli";

// Review pins and original header sizes/counts from the three frozen public archives.
const reviewed = {
  [wasm]: {
    archiveSha256: "c68abdf53e1ad2d7b27b53385a3862e16d4bde02ce6d121892ee36f0bfe5bb38",
    integrity:
      "sha512-Ptsga1su4tQx+LLF1ECS9U6nz5kmrXKo6XVbtR48Ke3ZRxxgaWBu7IDtEe1quo8hiupwm6WFqxVlXaSf7IINGQ==",
    manifestSha256: "59d5eeaaac1c43434701f08e9ea78648aa54011159ff2eb192550432608e05c1",
    manifestSize: 855,
    count: 7,
  },
  [emnapi]: {
    archiveSha256: "e6eb8913a08b551436d65f9a5cfbdcc8006f58e6798226d24e695c25679b5e49",
    integrity:
      "sha512-Xz4Tpyki7XyrpbUK1jR1AhdAdaXyhhY4lZ3neLodmhpuWfy2PAQN5B46sAiU4liOXGLkHypn/qU+jvfWSCYYLA==",
    manifestSha256: "751db16171cb4d111905122be8a4c0dc2b5c82e6ba2a590ca24fbc6cca048f93",
    manifestSize: 1187,
    count: 17,
  },
  [tslib]: {
    archiveSha256: "8092ae46b512c361b086443cc1b6ae94bfe2587b75034663e4b89d24ba40670a",
    integrity:
      "sha512-a4Ux9VKuIMHsOS7ENbEq6hK2ZGYIT27Rtl0E4eD9KqwxhKiQeMZE/9xb3IdYwWaSOyIBQLExhQgXDTYoiCxnWA==",
    manifestSha256: "7e9ccc6977540dd94f86f98d0ab9ac405cd3507ac5a2c34752498b250718366b",
    manifestSize: 1219,
    count: 14,
  },
} as const;

function placement(source: RuntimeArchiveSource, context = source.id) {
  const { id, name, version, archiveSha256, integrity, manifestSha256, externalNative } = source;
  return {
    address: {
      kind: "external",
      path: `node_modules/${name}`,
      archive: {
        name,
        version,
        sha256: archiveSha256,
        integrity,
        locator: `https://registry.npmjs.org/${name}/-/${name.split("/").at(-1)}-${version}.tgz`,
      },
    },
    binding: {
      kind: "context",
      context,
      archive: { id, name, version, archiveSha256, integrity, manifestSha256, externalNative },
    },
  } as const;
}

test("joins reviewed CLI source members only to matching retained same-cache archive inputs", {
  timeout: 90_000,
}, async (t) => {
  try {
    await access(cache);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
    t.skip("requires a frozen local copy of the reviewed original archive cache");
    return;
  }
  t.mock.method(globalThis, "fetch", () => {
    throw new Error("Frozen original archive missing");
  });
  const closure = await collectRuntimeClosure(repository);
  const custody = {
    candidateSha256: hash("fixture candidate"),
    closureSha256: runtimeClosureDigest(closure),
    sourceCommit: closure.sourceCommit,
    lockSha256: hash("fixture admitted npm lock"),
  };
  const expected = {
    ...custody,
    runtimeLockSha256: closure.inputs.lockSha256,
    runtimeReviewSha256: closure.inputs.reviewSha256,
  };
  const sourceFor = (id: string) => {
    const source = closure.archives.find((row) => row.id === id);
    assert.ok(source);
    return source;
  };
  const rowFor = (id: string) => {
    const node = closure.contexts.find((row) => row.archiveId === id);
    assert.ok(node);
    return placement(sourceFor(id), node.key);
  };
  const rows = ([wasm, emnapi, tslib] as const).map((id) => ({ id, row: rowFor(id) }));
  const bare = projectRegistryLinuxSelection(closure, "fortipi-cli");
  assert.equal(bare.retainedContexts[wasm], undefined);
  assert.equal(bare.retainedContexts[emnapi], undefined);
  // The audit found a direct packed root; it is absent from the bare source selection.
  const anchored = projectRegistryLinuxSelection(closure, "fortipi-cli", {
    "@img/sharp-wasm32": wasm,
  });
  for (const { id, row } of rows) {
    assert.equal(row.binding.context, id);
    assert.equal(anchored.retainedContexts[id]?.id, id);
  }
  const cli = {
    address: {
      kind: "external",
      path: root,
      archive: {
        name: "@fixture/fortipi-cli",
        version: "1.0.0",
        sha256: hash("fixture CLI"),
        integrity: reviewed[wasm].integrity,
        locator: "https://fixture.invalid/cli.tgz",
      },
    },
    binding: { kind: "owned", sourceName: "fortipi-cli" },
  } as const;
  const basePlan = {
    ...custody,
    rootAddress: root,
    profile: { os: "linux", cpu: "x64", libc: "glibc" },
    retained: [cli, ...rows.map(({ row }) => row)],
    lockOnly: [],
    cuts: [],
  } satisfies RegistryCliPhysicalPlan;

  // Only the archive bytes and authenticated source are genuine; placements are controlled inputs.
  const inventories: RegistryCliOriginalArchive[] = [];
  for (const { id, row } of rows) {
    const source = sourceFor(id);
    const { archiveSha256, integrity, manifestSha256, manifestSize, count } = reviewed[id];
    const admitted = Object.freeze({
      ...row.address,
      archive: Object.freeze({ ...row.address.archive, sha256: archiveSha256, integrity }),
    });
    const reads: string[] = [];
    const inventory = await readRegistryCliUpstreamInventory({
      closure,
      plan: basePlan,
      address: row.address.path,
      inspection: Object.freeze({
        lockSha256: custody.lockSha256,
        addresses: Object.freeze([admitted]),
        readArchive: async (address: string) => {
          assert.equal(address, admitted.path);
          reads.push(address);
          return cached(id);
        },
      }),
    });
    assert.deepEqual(reads, [row.address.path]);
    assert.deepEqual(inventory.custody, custody);
    const { files, ...identity } = inventory.archive;
    assert.deepEqual(identity, {
      sourceName: "fortipi-cli",
      name: source.name,
      version: source.version,
      sourceCommit: custody.sourceCommit,
      lockSha256: expected.runtimeLockSha256,
      reviewSha256: expected.runtimeReviewSha256,
      context: id,
      archiveId: id,
      archiveSha256,
      integrity,
      manifestSha256,
    });
    assert.equal(files.length, count);
    assert.deepEqual(
      files.find((file) => file.path === "package.json"),
      {
        path: "package.json",
        size: manifestSize,
        mode: 0o644,
        sha256: manifestSha256,
      },
    );
    assert.deepEqual(files, source.files);
    assert.notEqual(files, source.files);
    assert.ok(files.every((file, i) => file !== source.files[i] && Object.isFrozen(file)));
    assert.ok([inventory, inventory.custody, inventory.archive, files].every(Object.isFrozen));
    inventories.push(inventory);
  }

  await t.test(
    "projects the original external WASM and keeps the conditional tslib mount separate",
    () => {
      const bundledPath = "node_modules/tslib";
      const bundle = {
        address: {
          kind: "bundled",
          path: `${root}/${bundledPath}`,
          bundlePath: bundledPath,
          ownerAddress: root,
          name: "tslib",
          version: "2.9.1",
        },
        binding: rowFor(tslib).binding,
      } as const;
      const owned: RegistryCliOriginalArchive = {
        kind: "owned",
        address: root,
        custody,
        archive: {
          ...cli.address.archive,
          sourceName: cli.binding.sourceName,
          manifestSha256: hash("CLI manifest"),
          entries: [
            { path: "package.json", size: 12, mode: 0o644, sha256: hash("CLI manifest") },
            {
              path: `${bundledPath}/package.json`,
              size: 21,
              mode: 0o644,
              sha256: hash("Bundled tslib manifest"),
            },
          ],
        },
      };
      const plan = { ...basePlan, retained: [...basePlan.retained, bundle] };
      const projected = projectRegistryCliExpectedMembers({
        plan,
        expected,
        inventories: [owned, ...inventories],
      });
      const wasmPath = "lib/sharp-wasm32-0.35.5.node.wasm";
      const wasmAddress = rowFor(wasm).address.path;
      assert.deepEqual(projected.members[`${wasmAddress}/${wasmPath}`], {
        path: `${wasmAddress}/${wasmPath}`,
        archiveAddress: wasmAddress,
        packageAddress: wasmAddress,
        archivePath: wasmPath,
        size: 9_150_351,
        mode: 0o644,
        sha256: "22f22b41516f08077500b3472fc1c4ee55f9686cbb90cef361b71f0bee94a440",
      });
      assert.equal(projected.members[`${bundle.address.path}/package.json`]?.archiveAddress, root);
      assert.equal(projected.members[`${bundledPath}/package.json`]?.archiveAddress, bundledPath);
    },
  );

  await t.test(
    "refuses structure, scope and identity mismatches before reading bytes",
    async () => {
      const row = rowFor(wasm);
      const { address } = row;
      let reads = 0;
      const inspection = {
        lockSha256: custody.lockSha256,
        addresses: [address],
        readArchive: async () => {
          reads++;
          throw new Error("Unexpected cache read");
        },
      } satisfies Pick<RegistryNpmPreflight, "lockSha256" | "addresses" | "readArchive">;
      const input = { closure, plan: basePlan, address: address.path, inspection };
      const readRow = (current: RegistryCliPhysicalPlan["retained"][number]) =>
        readRegistryCliUpstreamInventory({
          ...input,
          address: current.address.path,
          plan: { ...basePlan, retained: [cli, current] },
          inspection: { ...inspection, addresses: [current.address] },
        });
      await assert.rejects(
        readRegistryCliUpstreamInventory({ ...input, closure: structuredClone(closure) }),
        /trusted checkout/,
      );
      for (const override of [
        { closureSha256: hash("foreign closure") },
        { sourceCommit: "a".repeat(40) },
      ]) {
        await assert.rejects(
          readRegistryCliUpstreamInventory({ ...input, plan: { ...basePlan, ...override } }),
          /trusted source closure/,
        );
      }
      await assert.rejects(
        readRegistryCliUpstreamInventory({
          ...input,
          inspection: { ...inspection, lockSha256: hash("another lock") },
        }),
        /admitted custody/,
      );
      for (const plan of [
        { ...basePlan, retained: [cli], lockOnly: [row] },
        { ...basePlan, lockOnly: [row] },
        { ...basePlan, retained: [cli, row, row] },
      ]) {
        await assert.rejects(
          readRegistryCliUpstreamInventory({ ...input, plan }),
          /one retained external context/,
        );
      }
      await assert.rejects(
        readRow({ ...row, binding: cli.binding }),
        /one retained external context/,
      );
      await assert.rejects(
        readRow({
          ...row,
          address: {
            kind: "bundled",
            path: `${root}/${row.address.path}`,
            name: row.address.archive.name,
            version: row.address.archive.version,
            ownerAddress: root,
            bundlePath: row.address.path,
          },
        }),
        /one retained external context/,
      );
      for (const addresses of [
        [],
        [address, address],
        [
          {
            ...address,
            archive: { ...address.archive, locator: `${address.archive.locator}.other` },
          },
        ],
      ]) {
        await assert.rejects(
          readRegistryCliUpstreamInventory({ ...input, inspection: { ...inspection, addresses } }),
          /admitted archive or locator/,
        );
      }
      for (const current of [
        {
          ...row,
          binding: {
            ...row.binding,
            archive: { ...row.binding.archive, manifestSha256: hash("not the original manifest") },
          },
        },
        { ...row, binding: { ...row.binding, archive: rowFor(emnapi).binding.archive } },
        {
          ...row,
          address: {
            ...address,
            archive: { ...address.archive, integrity: reviewed[emnapi].integrity },
          },
        },
      ]) {
        await assert.rejects(readRow(current), /reviewed context identity/);
      }
      await assert.rejects(
        readRow({ ...row, binding: { ...row.binding, context: `${wasm}(peer@1.0.0)` } }),
        /Unknown or foreign/,
      );
      await assert.rejects(readRow(rowFor("@earendil-works/pi-tui@1.6.0")), /Unknown or foreign/);
      await assert.rejects(readRow(rowFor("@img/sharp-linux-x64@0.35.5")), /platform reader/);
      await assert.rejects(readRow(rowFor("@cloudflare/workers-utils@0.63.0")), /was patched/);
      await assert.rejects(readRow(rowFor("agent-base@7.1.4")), /coalesced source aliases/);
      await assert.rejects(
        readRow(rowFor("sharp@0.35.5")),
        /Unsupported registry CLI upstream context/,
      );
      assert.equal(reads, 0);
    },
  );

  await t.test(
    "refuses missing, changed and foreign cache bytes for the admitted locator",
    async () => {
      const { address } = rowFor(wasm);
      const changed = await cached(wasm);
      changed.writeUInt8(changed.readUInt8(0) ^ 1, 0);
      for (const [bytes, error] of [
        [new Uint8Array(), /archive length/],
        [changed, /SHA-256 changed/],
        [await cached(emnapi), /SHA-256 changed/],
      ] as const) {
        await assert.rejects(
          readRegistryCliUpstreamInventory({
            closure,
            plan: basePlan,
            address: address.path,
            inspection: {
              lockSha256: custody.lockSha256,
              addresses: [address],
              readArchive: async () => bytes,
            },
          }),
          error,
        );
      }
    },
  );
});
