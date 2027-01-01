import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { test } from "node:test";
import { repository } from "../../build-workspaces.ts";
import {
  projectRegistryCliExpectedMembers,
  type RegistryCliOriginalArchive,
} from "../../registry-cli-expected-members.ts";
import type { RegistryCliPhysicalPlan } from "../../registry-cli-physical-plan.ts";
import {
  collectRuntimeClosure,
  readRegistryLinuxCliPlatformMembers,
  runtimeClosureDigest,
} from "../../runtime-closure.ts";

const hash = (text: string) => createHash("sha256").update(text).digest("hex");
const sri = (text: string) => `sha512-${createHash("sha512").update(text).digest("base64")}`;
const cliName = "@fixture/fortipi-cli";
const root = `node_modules/${cliName}`;
const contract = `${root}/node_modules/@fixture/fortipi-contract`;
const bridge = `${root}/node_modules/@fixture/bridge`;
const bundled = `${bridge}/node_modules/same`;
const external = "node_modules/same";
const nestedExternal = `${bridge}/node_modules/@fixture/peer`;
const otherBundle = `${contract}/node_modules/same`;
const omitted = `${bridge}/node_modules/cut`;
const { length: archivePrefix } = `${root}/`;

function file(path: string, text: string, mode = 0o644) {
  return { path, sha256: hash(text), size: Buffer.byteLength(text), mode };
}

function runtime(name: string) {
  const id = `${name}@1.0.0`;
  return {
    id,
    name,
    version: "1.0.0",
    archiveSha256: hash(id),
    integrity: sri(id),
    manifestSha256: hash(`${id} original manifest`),
    externalNative: false,
  };
}

function upstreamPlacement(path: string, archive: ReturnType<typeof runtime>) {
  const { name, version, archiveSha256: sha256, integrity, id } = archive;
  return {
    address: {
      kind: "external",
      path,
      archive: { name, version, sha256, integrity, locator: `https://example.invalid/${name}.tgz` },
    },
    binding: { kind: "context", context: id, archive },
  } as const;
}

type Placement = RegistryCliPhysicalPlan["retained"][number];
type FixtureArchive = { inventory: RegistryCliOriginalArchive; placement: Placement };

function fixture(
  overrides: Partial<Parameters<typeof projectRegistryCliExpectedMembers>[0]["expected"]> = {},
) {
  const expected = {
    candidateSha256: hash("candidate"),
    closureSha256: hash("closure"),
    sourceCommit: "a".repeat(40),
    lockSha256: hash("discovery lock"),
    runtimeLockSha256: hash("runtime lock"),
    runtimeReviewSha256: hash("source review"),
    ...overrides,
  };
  const { candidateSha256, closureSha256, sourceCommit, lockSha256 } = expected;
  const custody = { candidateSha256, closureSha256, sourceCommit, lockSha256 };
  function owned(path: string, sourceName: string, extra: ReturnType<typeof file>[]) {
    const name = `@fixture/${sourceName}`;
    const manifest = file("package.json", `${name} packed manifest`);
    const identity = { name, version: "1.0.0", sha256: hash(name), integrity: sri(name) };
    return {
      inventory: {
        kind: "owned",
        address: path,
        custody: { ...custody },
        archive: {
          ...identity,
          sourceName,
          manifestSha256: manifest.sha256,
          entries: [manifest, ...extra],
        },
      },
      placement: {
        address: {
          kind: "external",
          path,
          archive: { ...identity, locator: `https://example.invalid/${name}.tgz` },
        },
        binding: { kind: "owned", sourceName },
      },
    } satisfies FixtureArchive;
  }
  function upstream(path: string, name: string) {
    const archive = runtime(name);
    return {
      inventory: {
        kind: "upstream",
        address: path,
        custody: { ...custody },
        archive: {
          name,
          version: archive.version,
          sourceName: "fortipi-cli",
          sourceCommit: expected.sourceCommit,
          lockSha256: expected.runtimeLockSha256,
          reviewSha256: expected.runtimeReviewSha256,
          context: archive.id,
          archiveId: archive.id,
          archiveSha256: archive.archiveSha256,
          integrity: archive.integrity,
          manifestSha256: archive.manifestSha256,
          files: [
            file("package.json", `${archive.id} original manifest`),
            file("lib/run", "original bytes", 0o751),
          ],
        },
      },
      placement: upstreamPlacement(path, archive),
    } satisfies FixtureArchive;
  }
  function bundle(path: string, ownerAddress: string, name: string) {
    const archive = runtime(name);
    return {
      address: {
        kind: "bundled",
        path,
        name,
        version: archive.version,
        ownerAddress,
        bundlePath: path.slice(ownerAddress.length + 1),
      },
      binding: { kind: "context", context: archive.id, archive },
    } as const;
  }
  const cli = owned(root, "fortipi-cli", [
    file("index.js", "CLI", 0o640),
    file(`${bridge.slice(archivePrefix)}/package.json`, "bridge in CLI pack"),
    file(`${bundled.slice(archivePrefix)}/package.json`, "same with reviewed patch"),
    file(`${bundled.slice(archivePrefix)}/lib/run`, "packed bytes", 0o644),
  ]);
  const ownContract = owned(contract, "fortipi-contract", [
    file("node_modules/same/package.json", "same inside other owned pack"),
  ]);
  const ext = upstream(external, "same");
  const nested = upstream(nestedExternal, "@fixture/peer");
  const retained = [
    cli.placement,
    ext.placement,
    bundle(bundled, root, "same"),
    nested.placement,
    bundle(bridge, root, "@fixture/bridge"),
    ownContract.placement,
    bundle(otherBundle, contract, "same"),
  ];
  const lockOnly = [
    bundle(omitted, root, "cut"),
    upstreamPlacement("node_modules/skipped", runtime("skipped")),
  ];
  const plan = {
    ...custody,
    rootAddress: root,
    profile: { os: "linux", cpu: "x64", libc: "glibc" },
    retained,
    lockOnly,
    cuts: [],
  } satisfies RegistryCliPhysicalPlan;
  const inventories = [ext.inventory, ownContract.inventory, cli.inventory, nested.inventory];
  return { plan, expected, inventories, cli, ownContract, ext, nested, upstream };
}

test("attributes distinct external and bundled copies to their original archive and nearest retained package", () => {
  const input = fixture();
  const projected = projectRegistryCliExpectedMembers(input);
  assert.deepEqual(
    Object.keys(projected.archives).sort(),
    [root, contract, external, nestedExternal].sort(),
  );
  assert.deepEqual(
    Object.keys(projected.members).sort(),
    [
      `${root}/index.js`,
      `${root}/package.json`,
      `${bridge}/package.json`,
      `${bundled}/package.json`,
      `${bundled}/lib/run`,
      `${contract}/package.json`,
      `${otherBundle}/package.json`,
      `${external}/package.json`,
      `${external}/lib/run`,
      `${nestedExternal}/package.json`,
      `${nestedExternal}/lib/run`,
    ].sort(),
  );
  assert.equal(projected.rootAddress, root);
  for (const key of Object.keys(input.expected) as (keyof typeof input.expected)[]) {
    assert.equal(projected[key], input.expected[key]);
  }
  assert.deepEqual(projected.archives[external], {
    kind: "upstream",
    name: "same",
    version: "1.0.0",
    sha256: hash("same@1.0.0"),
    integrity: sri("same@1.0.0"),
    manifestSha256: hash("same@1.0.0 original manifest"),
    sourceName: "fortipi-cli",
    context: "same@1.0.0",
    archiveId: "same@1.0.0",
  });
  assert.deepEqual(projected.archives[root], {
    kind: "owned",
    name: cliName,
    version: "1.0.0",
    sha256: hash(cliName),
    integrity: sri(cliName),
    sourceName: "fortipi-cli",
    manifestSha256: hash(`${cliName} packed manifest`),
  });
  const packed = `${bundled}/lib/run`;
  const raw = `${external}/lib/run`;
  assert.deepEqual(projected.members[packed], {
    path: packed,
    archiveAddress: root,
    packageAddress: bundled,
    archivePath: "node_modules/@fixture/bridge/node_modules/same/lib/run",
    sha256: hash("packed bytes"),
    size: 12,
    mode: 0o644,
  });
  assert.deepEqual(projected.members[raw], {
    path: raw,
    archiveAddress: external,
    packageAddress: external,
    archivePath: "lib/run",
    sha256: hash("original bytes"),
    size: 14,
    mode: 0o751,
  });
  assert.equal(
    projected.members[`${bundled}/package.json`]?.sha256,
    hash("same with reviewed patch"),
  );
  assert.equal(projected.members[`${otherBundle}/package.json`]?.archiveAddress, contract);
  assert.equal(projected.members[`${nestedExternal}/lib/run`]?.archiveAddress, nestedExternal);
  assert.ok(Object.values(projected.members).every(Object.isFrozen));
  assert.ok(Object.values(projected.archives).every(Object.isFrozen));
  for (const fact of [projected, projected.archives, projected.members])
    assert.ok(Object.isFrozen(fact));
  assert.ok(!Object.isFrozen(input.cli.inventory.archive.entries));
  input.cli.inventory.archive.entries.splice(0);
  input.ext.inventory.archive.files.splice(0);
  input.expected.candidateSha256 = hash("changed");
  assert.equal(projected.candidateSha256, hash("candidate"));
  assert.equal(projected.members[packed]?.sha256, hash("packed bytes"));
  assert.equal(projected.members[raw]?.mode, 0o751);
});

test("projects the exact same owned archive separately at two mounts with their own bundles", () => {
  const input = fixture();
  const { ownContract } = input;
  const repeated = `${bridge}/node_modules/@fixture/fortipi-contract`;
  const repeatedBundle = `${repeated}/node_modules/same`;
  const bundle = input.plan.retained.find(({ address }) => address.path === otherBundle);
  assert.ok(bundle?.address.kind === "bundled");
  const projected = projectRegistryCliExpectedMembers({
    ...input,
    plan: {
      ...input.plan,
      retained: [
        ...input.plan.retained,
        { ...ownContract.placement, address: { ...ownContract.placement.address, path: repeated } },
        { ...bundle, address: { ...bundle.address, path: repeatedBundle, ownerAddress: repeated } },
      ],
    },
    inventories: [...input.inventories, { ...ownContract.inventory, address: repeated }],
  });
  assert.deepEqual(projected.archives[contract], projected.archives[repeated]);
  assert.notEqual(projected.archives[contract], projected.archives[repeated]);
  for (const [archiveAddress, bundleAddress] of [
    [contract, otherBundle],
    [repeated, repeatedBundle],
  ] as const) {
    const manifest = `${archiveAddress}/package.json`;
    const bundledManifest = `${bundleAddress}/package.json`;
    assert.deepEqual(
      Object.values(projected.members).filter((member) => member.archiveAddress === archiveAddress),
      [
        {
          ...file("node_modules/same/package.json", "same inside other owned pack"),
          path: bundledManifest,
          archivePath: "node_modules/same/package.json",
          archiveAddress,
          packageAddress: bundleAddress,
        },
        {
          ...file("package.json", "@fixture/fortipi-contract packed manifest"),
          path: manifest,
          archivePath: "package.json",
          archiveAddress,
          packageAddress: archiveAddress,
        },
      ],
    );
  }
});

test("refuses an exact cross-inventory collision at a retained nested external mount", () => {
  const input = fixture();
  const local = `${nestedExternal.slice(archivePrefix)}/lib/run`;
  const base = projectRegistryCliExpectedMembers(input);
  const path = `${root}/${local}`;
  assert.equal(base.members[path]?.archiveAddress, nestedExternal);
  const [raw] = input.nested.inventory.archive.files.filter(({ path }) => path === "lib/run");
  assert.ok(raw);
  input.cli.inventory.archive.entries.push({ ...raw, path: local });
  assert.throws(
    () => projectRegistryCliExpectedMembers(input),
    /Unexpected nested registry CLI archive member/,
  );
});

test("requires exactly one original inventory at every retained outer address", () => {
  const input = fixture();
  const { inventories, ext } = input;
  assert.throws(
    () => projectRegistryCliExpectedMembers({ ...input, inventories: inventories.slice(1) }),
    /inventory coverage/,
  );
  assert.throws(
    () =>
      projectRegistryCliExpectedMembers({ ...input, inventories: [...inventories, ext.inventory] }),
    /inventory coverage/,
  );
  for (const address of [
    omitted,
    "node_modules/skipped",
    bundled,
    "node_modules/foreign",
    `${external}/`,
    `./${external}`,
  ]) {
    assert.throws(
      () =>
        projectRegistryCliExpectedMembers({
          ...input,
          inventories: [{ ...ext.inventory, address }, ...inventories.slice(1)],
        }),
      /Unexpected registry CLI inventory address|retained outer archive/,
      address,
    );
  }
  assert.throws(
    () =>
      projectRegistryCliExpectedMembers({
        ...input,
        inventories: [input.ownContract.inventory, ...inventories.slice(1)],
      }),
    /Unexpected registry CLI inventory address/,
  );
});

test("separately binds plan custody, outer archive, context, source pins and original root bytes", () => {
  const input = fixture();
  const { inventories, expected, ext } = input;
  for (const key of ["candidateSha256", "sourceCommit", "closureSha256", "lockSha256"] as const) {
    const wrong = { ...expected, [key]: "b".repeat(expected[key].length) };
    assert.throws(
      () => projectRegistryCliExpectedMembers({ ...input, expected: wrong }),
      /plan identity/,
      key,
    );
    assert.throws(
      () =>
        projectRegistryCliExpectedMembers({
          ...input,
          inventories: [{ ...ext.inventory, custody: wrong }, ...inventories.slice(1)],
        }),
      /inventory custody/,
      key,
    );
  }
  for (const key of [
    "name",
    "version",
    "integrity",
    "archiveSha256",
    "manifestSha256",
    "context",
    "archiveId",
    "sourceName",
    "sourceCommit",
    "lockSha256",
    "reviewSha256",
  ] as const) {
    const virgin = ext.inventory.archive[key];
    const wrong = `${virgin.slice(0, -1)}${virgin.endsWith("a") ? "b" : "a"}`;
    const archive = { ...ext.inventory.archive, [key]: wrong };
    assert.throws(
      () =>
        projectRegistryCliExpectedMembers({
          ...input,
          inventories: [{ ...ext.inventory, archive }, ...inventories.slice(1)],
        }),
      /archive identity|original runtime identity/,
      key,
    );
  }
  const archive = {
    ...ext.inventory.archive,
    files: [
      file("package.json", "transformed source manifest"),
      ...ext.inventory.archive.files.slice(1),
    ],
  };
  assert.throws(
    () =>
      projectRegistryCliExpectedMembers({
        ...input,
        inventories: [{ ...ext.inventory, archive }, ...inventories.slice(1)],
      }),
    /root member identity/,
  );
  const owned = input.cli.inventory;
  assert.throws(
    () =>
      projectRegistryCliExpectedMembers({
        ...input,
        inventories: inventories.map((row) =>
          row === owned
            ? { ...owned, archive: { ...owned.archive, sourceName: "fortipi-client" } }
            : row,
        ),
      }),
    /owned inventory binding/,
  );
});

test("rejects altered placement roots and bundle ownership rather than inferring mounts", () => {
  const { plan, ...input } = fixture();
  assert.throws(
    () => projectRegistryCliExpectedMembers({ ...input, plan: { ...plan, rootAddress: external } }),
    /CLI root/,
  );
  const retained = plan.retained.map((row) =>
    row.address.path === otherBundle && row.address.kind === "bundled"
      ? {
          ...row,
          address: {
            ...row.address,
            ownerAddress: root,
            bundlePath: otherBundle.slice(archivePrefix),
          },
        }
      : row,
  );
  assert.throws(
    () => projectRegistryCliExpectedMembers({ ...input, plan: { ...plan, retained } }),
    /nearest outer archive/,
  );
  assert.throws(
    () =>
      projectRegistryCliExpectedMembers({
        ...input,
        plan: { ...plan, lockOnly: [...plan.lockOnly, input.cli.placement] },
      }),
    /Duplicate|owned archive placement/,
  );
  const wrong = plan.retained.map((row) =>
    row.address.path === nestedExternal
      ? { ...row, address: { ...row.address, path: `${bridge}/node_modules//peer` } }
      : row,
  );
  assert.throws(
    () => projectRegistryCliExpectedMembers({ ...input, plan: { ...plan, retained: wrong } }),
    /expected address/,
  );
});

test("rejects missing manifests, unsupported npm metadata, foreign or cut mounts, and path collisions", () => {
  {
    const input = fixture();
    input.cli.inventory.archive.entries.splice(3, 1); // Leaves the nested bundle executable without its manifest.
    assert.throws(
      () => projectRegistryCliExpectedMembers(input),
      /Missing registry CLI package manifest/,
    );
  }
  const cases: [string[], RegExp][] = [
    [["node_modules/unknown/package.json"], /Unexpected nested/],
    [[`${omitted.slice(archivePrefix)}/package.json`], /Unexpected nested/],
    [[`${contract.slice(archivePrefix)}/package.json`], /Unexpected nested/],
    [["lib/node_modules/hidden/package.json"], /Unsafe artifact path/],
    [["node_modules/@fixture/bridge"], /Incomplete.*bundle member path/],
    [["dist//run"], /Unsafe artifact path/],
    [["dist/./run"], /Unsafe artifact path/],
    [["dist/../run"], /Unsafe artifact path/],
    [["dist\\run"], /Unsafe artifact path/],
    [["dist/run\n"], /Unsupported.*path/],
    [["node_modules/.package-lock.json"], /Unsupported.*path/],
    [[".package-lock.json"], /Unsupported.*path/],
    [["node_modules/.bin/tool"], /Unsupported.*path/],
    [["index.js"], /member path collision/],
    [["INDEX.JS"], /member path collision/],
    [["lib/tool", "lib/tool.js", "lib/tool/child"], /member path collision/],
    [["Lib/a", "lib/b"], /directory alias/],
  ];
  for (const [paths, reason] of cases) {
    const input = fixture();
    input.cli.inventory.archive.entries.push(...paths.map((path) => file(path, "unexpected")));
    assert.throws(() => projectRegistryCliExpectedMembers(input), reason, paths.join(", "));
  }
});

test("applies the 255-byte ASCII component bound only to retained addresses and emitted files", () => {
  const input = fixture();
  const limit = "a".repeat(255);
  const excessive = `${limit}a`;
  const addRetained = (name: string) => {
    const added = input.upstream(`node_modules/${name}`, name);
    return {
      ...input,
      plan: { ...input.plan, retained: [...input.plan.retained, added.placement] },
      inventories: [...input.inventories, added.inventory],
    };
  };
  const lockOnly = [
    ...input.plan.lockOnly,
    ...[excessive, "con", "trailing."].map((name) =>
      upstreamPlacement(`node_modules/${name}`, runtime(name)),
    ),
  ];
  const owned = input.cli.inventory.archive.entries;
  const upstream = input.ext.inventory.archive.files;
  owned.push(file(`dir/${limit}`, "owned"));
  upstream.push(file(`${limit}/run`, "upstream"));
  const admitted = addRetained(limit);
  const projected = projectRegistryCliExpectedMembers({
    ...admitted,
    plan: { ...admitted.plan, lockOnly },
  });
  assert.ok(projected.members[`node_modules/${limit}/package.json`]);
  assert.ok(projected.members[`${root}/dir/${limit}`]);
  assert.ok(projected.members[`${external}/${limit}/run`]);
  for (const { address } of lockOnly) {
    assert.ok(!Object.hasOwn(projected.archives, address.path));
    assert.ok(!Object.hasOwn(projected.members, `${address.path}/package.json`));
  }
  assert.throws(
    () => projectRegistryCliExpectedMembers(addRetained(excessive)),
    /Retained registry CLI address component bound/,
  );
  assert.throws(
    () => projectRegistryCliExpectedMembers(addRetained("con")),
    /Unsafe retained registry CLI address/,
  );
  const malformed = upstreamPlacement("node_modules//structural", runtime("structural"));
  assert.throws(
    () =>
      projectRegistryCliExpectedMembers({
        ...input,
        plan: { ...input.plan, lockOnly: [...lockOnly, malformed] },
      }),
    /Invalid registry CLI expected address package/,
  );
  for (const entries of [owned, upstream]) {
    for (const path of [`dir/${excessive}`, `${excessive}/run`]) {
      entries.push(file(path, "oversized component"));
      assert.throws(
        () => projectRegistryCliExpectedMembers(input),
        /original member component bound/,
      );
      entries.pop();
    }
  }
});

test("refuses bounded address, member, and aggregate byte overflows and malformed raw facts", () => {
  const input = fixture();
  assert.throws(
    () =>
      projectRegistryCliExpectedMembers({
        ...input,
        plan: { ...input.plan, lockOnly: new Array(8192) },
      }),
    /address bound/,
  );
  const oversized = input.cli.inventory;
  assert.throws(
    () =>
      projectRegistryCliExpectedMembers({
        ...input,
        inventories: input.inventories.map((row) =>
          row === oversized
            ? { ...oversized, archive: { ...oversized.archive, entries: new Array(50_001) } }
            : row,
        ),
      }),
    /file count bound/,
  );
  const bytes = 256 * 1024 * 1024;
  for (const row of [
    input.cli.inventory,
    input.ownContract.inventory,
    input.ext.inventory,
    input.nested.inventory,
  ]) {
    const files = row.kind === "owned" ? row.archive.entries : row.archive.files;
    for (const name of ["one", "two"]) files.push({ ...file(name, "metadata only"), size: bytes });
  }
  input.nested.inventory.archive.files.push(file("overflow", "one more file"));
  assert.throws(() => projectRegistryCliExpectedMembers(input), /member byte bound/);
  for (const invalid of [
    { size: bytes + 1 },
    { size: -1 },
    { mode: 0o4755 },
    { mode: 1.5 },
    { sha256: `${hash("valid")}\n` },
  ]) {
    const next = fixture();
    next.ext.inventory.archive.files.push({ ...file("invalid", "raw"), ...invalid });
    assert.throws(
      () => projectRegistryCliExpectedMembers(next),
      /original member size, mode or digest/,
    );
  }
});

// Complete raw file facts independently recorded from the reviewed tar headers and bytes.
const platformWitnesses = {
  "@esbuild/linux-x64@0.28.2": [
    [
      "bin/esbuild",
      0o755,
      11427952,
      "e1698a3d5c6c0798fee4fd3b5cc816651f460c63d390a7a26ea4beb0b1884100",
    ],
    [
      "package.json",
      0o644,
      372,
      "a3924c1835c7849adeb3d82ac24525da0d4190607b60d05265dc6746bde2ddb8",
    ],
    ["README.md", 0o644, 141, "3b0ebdffe92e5b77c948c4ac0bf4bc4a38803b15405d0425b517705221c27a2f"],
  ],
  "@cloudflare/workerd-linux-64@1.20261207.1": [
    [
      "bin/workerd",
      0o755,
      159445592,
      "f6f4081700beb143c54e006c86250043a7dd05a37713ea2256dca6bbbd9a75ff",
    ],
    [
      "package.json",
      0o644,
      366,
      "ec68bacde75d77cf595747746081108b6536bb65c520a38f7b16856291116a44",
    ],
    ["README.md", 0o644, 255, "a83d910f7f57cde841b7b86502473b770a8724532a0e3a996e65407ad6844343"],
  ],
  "@img/sharp-linux-x64@0.35.5": [
    ["LICENSE", 0o644, 10273, "73ba74dfaa520b49a401b5d21459a8523a146f3b7518a833eea5efa85130bf68"],
    ["index.cjs", 0o644, 135, "01ae7daa0380ea031c8c5133808f5afb5a42ca00ee9057139e28c5b885705c4a"],
    [
      "package.json",
      0o644,
      921,
      "181c58413d16ac3ce035f39c94c614031e03c023d88315712a81ed210c9fa04c",
    ],
    ["README.md", 0o644, 697, "8f8f907a15368c3ab82e675dde406263c321e1d14533285f6827da72b2bb7f55"],
    [
      "lib/sharp-linux-x64-0.35.5.node",
      0o644,
      415112,
      "cf896cc1b7f3ae9c3e8eb3d7b2b198b8de2824ff7d0681d684bab5a825def335",
    ],
  ],
  "@img/sharp-libvips-linux-x64@1.3.4": [
    [
      "lib/libvips-cpp.so.8.18.7",
      0o644,
      18699288,
      "4aa73553408c3964071728f4a231a8e86918e39bc49f1fbae75355f7ea933ea9",
    ],
    [
      "lib/glib-2.0/include/glibconfig.h",
      0o644,
      5923,
      "07baaf7ef57ac20fa5e0220ab88b9cf2f23d6a433b5305360ef285b36633d9ca",
    ],
    ["lib/index.js", 0o644, 28, "516a08c06660cddb50d5f30ccac29a0514b05724956a11e8a7e6b799f2e1ab72"],
    [
      "package.json",
      0o644,
      935,
      "2c5f6f9abf74c1492622d5dc4e4da056ab0712fd71de61e03a687c88b8cdab4e",
    ],
    [
      "versions.json",
      0o644,
      596,
      "e2611d5d854815a8b33c8a3d2ec649511a9596ccf16844e8eae7cf81e79881c4",
    ],
    ["README.md", 0o644, 4331, "b4fb1a9f5909cfd58edb4177c2028ce3033cf8651aef740a554c1dc58b3c5ee3"],
  ],
} as const;

test("places the complete original file sets from all four retained platform archives", {
  timeout: 90_000,
}, async (t) => {
  const witnesses = Object.entries(platformWitnesses);
  const cached = await Promise.all(
    witnesses.map(async ([id]) => {
      try {
        return await readFile(`${repository}/dist/supply-chain/archives/${hash(id)}.tgz`);
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
        return undefined;
      }
    }),
  );
  const missing = witnesses.filter((_, index) => !cached[index]).map(([id]) => id);
  if (missing.length) {
    t.skip(`Missing reviewed local archives: ${missing.join(", ")}`);
    return;
  }
  t.mock.method(globalThis, "fetch", () => {
    throw new Error("Prepared offline review cache required");
  });
  const closure = await collectRuntimeClosure(repository);
  const {
    plan,
    expected,
    inventories: fixtureInventories,
    cli,
  } = fixture({
    sourceCommit: closure.sourceCommit,
    closureSha256: runtimeClosureDigest(closure),
    runtimeLockSha256: closure.inputs.lockSha256,
    runtimeReviewSha256: closure.inputs.reviewSha256,
  });
  const retained: Placement[] = [...plan.retained];
  const inventories: RegistryCliOriginalArchive[] = [...fixtureInventories];
  // The placements and candidate pack are fixture facts; only the cache members are real.
  for (const [index, [id]] of witnesses.entries()) {
    const original = cached[index];
    const source = closure.archives.find((archive) => archive.id === id);
    assert.ok(original && source);
    const address = `node_modules/${source.name}`;
    const archive = await readRegistryLinuxCliPlatformMembers(closure, "fortipi-cli", id, original);
    inventories.push({
      kind: "upstream",
      address,
      custody: cli.inventory.custody,
      archive: { name: source.name, version: source.version, ...archive },
    });
    retained.push(upstreamPlacement(address, source));
  }
  const projected = projectRegistryCliExpectedMembers({
    expected,
    plan: { ...plan, retained },
    inventories,
  });
  for (const [id, files] of witnesses) {
    const archiveAddress = `node_modules/${id.slice(0, id.lastIndexOf("@"))}`;
    assert.equal(projected.archives[archiveAddress]?.kind, "upstream");
    assert.deepEqual(
      Object.keys(projected.members)
        .filter((path) => path.startsWith(`${archiveAddress}/`))
        .sort(),
      files.map(([path]) => `${archiveAddress}/${path}`).sort(),
      id,
    );
    for (const [archivePath, mode, size, sha256] of files) {
      const path = `${archiveAddress}/${archivePath}`;
      assert.deepEqual(projected.members[path], {
        path,
        archivePath,
        archiveAddress,
        packageAddress: archiveAddress,
        mode,
        size,
        sha256,
      });
    }
  }
});
