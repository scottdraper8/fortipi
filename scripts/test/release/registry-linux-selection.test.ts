import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { registerHooks } from "node:module";
import test from "node:test";
import { parseAllDocuments } from "yaml";
import type { RuntimeArchiveSource, RuntimeClosure } from "../../runtime-closure.ts";

const repository = new URL("../../../", import.meta.url);
const passiveImports = new Set([
  "scripts/registry-linux-selection.ts",
  "scripts/registry-linux-projection.ts",
  "scripts/runtime-closure.ts",
  "scripts/dependency-patches.ts",
  "scripts/pnpm-executable.ts",
  "scripts/check-security-overrides.ts",
  "tools/unstale/review-supply-chain.ts",
]);
const hooks = registerHooks({
  resolve(specifier, context, nextResolve) {
    const result = nextResolve(specifier, context);
    if (result.url.startsWith(repository.href)) {
      const path = result.url.slice(repository.href.length);
      assert.ok(
        path.startsWith("node_modules/") || passiveImports.has(path),
        `Unexpected cold import: ${path}`,
      );
    }
    return result;
  },
});
const { deriveRegistryLinuxSelection, projectRegistryLinuxSelection } = await import(
  "../../registry-linux-selection.ts"
).finally(() => hooks.deregister());

type Platform = RuntimeArchiveSource["platform"];
const cli = "fortipi-cli";
const tui = "fortipi-tui";
const sharp = "sharp@9.4.0(peer@2.0.0)";
const bindingName = "@img/sharp-linux-x64";
const libvipsName = "@img/sharp-libvips-linux-x64";
const binding = "@img/sharp-linux-x64@11.2.0(addon-peer@3.1.0)";
const libvips = "@img/sharp-libvips-linux-x64@4.6.1(codec@1.0.0)";
const muslBinding = "@img/sharp-linuxmusl-x64@11.2.0";
const muslLibvips = "@img/sharp-libvips-linuxmusl-x64@4.6.1";
const shared = "helper@2.0.0(peer@1.0.0)";
const exclusive = "helper@2.0.0(peer@2.0.0)";
const untagged = "untagged@1.0.0";
const multi = "multi@1.0.0";
const other = "other@3.0.0";
const compatible = { os: ["linux"], cpu: ["x64"], libc: ["glibc"] };
const musl = { os: ["linux"], cpu: ["x64"], libc: ["musl"] };

function archive(
  name: string,
  version: string,
  stamp: string,
  platform: Platform = null,
  externalNative = platform !== null,
) {
  return {
    id: `${name}@${version}`,
    name,
    version,
    integrity: `sha512-${stamp.repeat(85)}A==`,
    archiveSha256: stamp.repeat(64),
    manifestSha256: "9".repeat(64),
    externalNative,
    platform,
  };
}

function context(
  key: string,
  archiveId: string,
  dependencies: Record<string, string> = {},
  optionalDependencies: Record<string, string> = {},
) {
  return { key, archiveId, dependencies, optionalDependencies, transitivePeerDependencies: [] };
}

function fixture() {
  return {
    owners: [
      {
        sourceName: cli,
        roots: { sharp },
        ownDependencies: [tui],
        contexts: [
          sharp,
          binding,
          libvips,
          muslBinding,
          muslLibvips,
          shared,
          exclusive,
          untagged,
          multi,
          other,
        ],
      },
      {
        sourceName: tui,
        roots: { helper: exclusive, untagged },
        ownDependencies: [],
        contexts: [exclusive, untagged],
      },
    ],
    contexts: [
      context(
        sharp,
        "sharp@9.4.0",
        { multi: "0.9.0", other: "0.1.0" },
        {
          [bindingName]: "11.2.0(addon-peer@3.1.0)",
          [libvipsName]: "4.6.1(codec@1.0.0)",
          "@img/sharp-linuxmusl-x64": "11.2.0",
          "@img/sharp-libvips-linuxmusl-x64": "4.6.1",
          untagged: "1.0.0",
          multi: "1.0.0",
          other: "3.0.0",
        },
      ),
      context(binding, "@img/sharp-linux-x64@11.2.0", {}, { [libvipsName]: "4.6.1(codec@1.0.0)" }),
      context(libvips, "@img/sharp-libvips-linux-x64@4.6.1"),
      context(
        muslBinding,
        muslBinding,
        { helper: "2.0.0(peer@2.0.0)", multi: "1.0.0" },
        {
          "@img/sharp-libvips-linuxmusl-x64": "4.6.1",
        },
      ),
      context(muslLibvips, muslLibvips, { helper: "2.0.0(peer@1.0.0)" }),
      context(shared, "helper@2.0.0", { helper: "2.0.0(peer@1.0.0)" }),
      context(exclusive, "helper@2.0.0"),
      context(untagged, untagged),
      context(multi, multi, { helper: "2.0.0(peer@1.0.0)" }),
      context(other, other),
    ],
    archives: [
      archive("sharp", "9.4.0", "1"),
      archive(bindingName, "11.2.0", "2", compatible),
      archive(libvipsName, "4.6.1", "3", compatible),
      archive("@img/sharp-linuxmusl-x64", "11.2.0", "4", musl),
      archive("@img/sharp-libvips-linuxmusl-x64", "4.6.1", "5", musl),
      archive("helper", "2.0.0", "6", compatible),
      archive("untagged", "1.0.0", "7", null, true),
      archive("multi", "1.0.0", "8", { os: ["darwin", "linux"], cpu: ["x64", "arm64"], libc: [] }),
      archive("other", "3.0.0", "9", { os: ["darwin"], cpu: ["arm64"], libc: [] }),
    ],
  };
}
type Fixture = ReturnType<typeof fixture>;
function present<T>(value: T | undefined, label: string): T {
  assert.ok(value !== undefined, `Missing fixture row: ${label}`);
  return value;
}
const cliOwner = (source: Fixture) => present(source.owners[0], cli);
const node = (source: Fixture, key: string) =>
  present(
    source.contexts.find((row) => row.key === key),
    key,
  );
const reviewed = (source: Fixture, name: string) =>
  present(
    source.archives.find((row) => row.name === name),
    name,
  );

// These expectations are hand-authored, including the full peer-context keys of both anchors.
test("cuts incompatible optional frontiers but retains a shared descendant via a required edge", () => {
  const source = fixture();
  const before = structuredClone(source);
  const selection = projectRegistryLinuxSelection(source, cli);
  assert.equal(selection.sourceName, cli);
  assert.deepEqual(selection.profile, { os: "linux", cpu: "x64", libc: "glibc" });
  assert.deepEqual(selection.roots, { sharp });
  assert.deepEqual(
    Object.keys(selection.retainedContexts),
    [binding, libvips, shared, multi, sharp, untagged].sort(),
  );
  assert.deepEqual(selection.prunedContexts, [muslBinding, muslLibvips, other].sort());
  assert.deepEqual(
    selection.unreachableContexts,
    [muslBinding, muslLibvips, exclusive, other].sort(),
  );
  assert.deepEqual(selection.prunedFrontiers, [
    {
      parent: sharp,
      dependency: "@img/sharp-libvips-linuxmusl-x64",
      target: muslLibvips,
      mismatches: ["libc"],
    },
    {
      parent: sharp,
      dependency: "@img/sharp-linuxmusl-x64",
      target: muslBinding,
      mismatches: ["libc"],
    },
    { parent: sharp, dependency: "other", target: other, mismatches: ["os", "cpu"] },
  ]);
  assert.deepEqual(selection.sharp, [{ parent: sharp, binding, libvips }]);
  assert.deepEqual(selection.retainedContexts[binding], {
    id: "@img/sharp-linux-x64@11.2.0",
    name: "@img/sharp-linux-x64",
    version: "11.2.0",
    integrity: `sha512-${"2".repeat(85)}A==`,
    archiveSha256: "2".repeat(64),
    manifestSha256: "9".repeat(64),
    externalNative: true,
  });
  const otherOwner = projectRegistryLinuxSelection(source, tui);
  assert.deepEqual(Object.keys(otherOwner.retainedContexts), [exclusive, untagged]);
  assert.deepEqual(otherOwner.retainedContexts[exclusive], selection.retainedContexts[shared]);
  assert.deepEqual(otherOwner.sharp, []);
  assert.deepEqual(otherOwner.unreachableContexts, []);
  assert.deepEqual(source, before);
});

for (const [axis, incompatible] of [
  ["os", "darwin"],
  ["cpu", "arm64"],
  ["libc", "musl"],
] as const) {
  test(`an optional edge is cut for a mismatch on ${axis} alone`, () => {
    const source = fixture();
    reviewed(source, "other").platform = { ...compatible, [axis]: [incompatible] };
    const selection = projectRegistryLinuxSelection(source, cli);
    assert.deepEqual(
      selection.prunedFrontiers.find(({ target }) => target === other),
      { parent: sharp, dependency: "other", target: other, mismatches: [axis] },
    );
    assert.ok(selection.prunedContexts.includes(other));
    assert.ok(selection.unreachableContexts.includes(other));
    assert.ok(!Object.hasOwn(selection.retainedContexts, other));
  });
}

test("an incompatible required path or root cannot be hidden by an optional frontier", () => {
  const required = fixture();
  node(required, multi).dependencies["@img/sharp-linuxmusl-x64"] = "11.2.0";
  assert.throws(
    () => projectRegistryLinuxSelection(required, cli),
    /Incompatible required.*multi.*linuxmusl/,
  );

  const root = fixture();
  Object.assign(cliOwner(root).roots, { "@img/sharp-linuxmusl-x64": muslBinding });
  assert.throws(
    () => projectRegistryLinuxSelection(root, cli),
    /Incompatible.*source root.*linuxmusl/,
  );
});

test("unknown or untagged optional edges cannot be excluded without source facts", () => {
  const contextMissing = fixture();
  contextMissing.contexts = contextMissing.contexts.filter(({ key }) => key !== untagged);
  assert.throws(
    () => projectRegistryLinuxSelection(contextMissing, cli),
    /Missing.*source context.*untagged/,
  );

  const archiveMissing = fixture();
  archiveMissing.archives = archiveMissing.archives.filter(({ id }) => id !== multi);
  assert.throws(
    () => projectRegistryLinuxSelection(archiveMissing, cli),
    /Missing reviewed.*archive.*multi/,
  );
});

test("rejects unsupported selector forms even below an incompatible optional frontier", () => {
  const cases: readonly [string, Platform][] = [
    ["negation", { os: ["!linux"], cpu: [], libc: [] }],
    ["wildcard", { os: [], cpu: ["*"], libc: [] }],
    ["unknown literal", { os: [], cpu: [], libc: ["gnu"] }],
    ["wrong axis", { os: ["x64"], cpu: [], libc: [] }],
    ["duplicate", { os: ["linux", "linux"], cpu: [], libc: [] }],
    ["scalar", { os: [], cpu: [], libc: "glibc" } as unknown as Platform],
    ["missing dimension", { os: [], cpu: [] } as unknown as Platform],
  ];
  for (const [label, platform] of cases) {
    const source = fixture();
    reviewed(source, "helper").platform = platform;
    // The helper archive is now reachable only through the cut musl frontier.
    delete node(source, multi).dependencies.helper;
    node(source, muslLibvips).dependencies.helper = "2.0.0(peer@2.0.0)";
    const owner = cliOwner(source);
    owner.contexts = owner.contexts.filter((key) => key !== shared);
    assert.throws(
      () => projectRegistryLinuxSelection(source, cli),
      /Unsupported registry Linux.*selector/,
      label,
    );
  }
});

test("requires exact unpruned owner inventory and bounds graph work", () => {
  const missing = fixture();
  const owner = cliOwner(missing);
  owner.contexts = owner.contexts.filter((key) => key !== exclusive);
  assert.throws(
    () => projectRegistryLinuxSelection(missing, cli),
    /Missing.*owner context.*helper/,
  );

  const extra = fixture();
  cliOwner(extra).contexts.push("known-but-unreachable@1.0.0");
  extra.contexts.push(context("known-but-unreachable@1.0.0", "known-but-unreachable@1.0.0"));
  extra.archives.push(archive("known-but-unreachable", "1.0.0", "a"));
  assert.throws(() => projectRegistryLinuxSelection(extra, cli), /Extra.*owner contexts/);

  const duplicate = fixture();
  cliOwner(duplicate).contexts.push(sharp);
  assert.throws(() => projectRegistryLinuxSelection(duplicate, cli), /Duplicate.*owner context/);
  assert.throws(
    () => projectRegistryLinuxSelection(fixture(), "fortipi-client"),
    /Unknown.*source owner/,
  );

  const wide = fixture();
  node(wide, sharp).dependencies = Object.fromEntries(
    Array.from({ length: 513 }, (_, i) => [`alias${i}`, "1.0.0"]),
  );
  assert.throws(() => projectRegistryLinuxSelection(wide, cli), /per-map edge bound/);

  const names = Array.from({ length: 182 }, (_, i) => `dense-${i}`);
  const keys = names.map((name) => `${name}@1.0.0`);
  const edges = Object.fromEntries(names.map((name) => [name, "1.0.0"]));
  const dense = {
    owners: [
      {
        sourceName: cli,
        roots: { "dense-0": "dense-0@1.0.0" },
        contexts: keys,
        ownDependencies: [],
      },
    ],
    contexts: keys.map((key) => context(key, key, edges)),
    archives: names.map((name) => archive(name, "1.0.0", "a")),
  };
  assert.throws(() => projectRegistryLinuxSelection(dense, cli), /source edge bound/);
});

test("removing only the binding-to-libvips edge fails even with both direct Sharp optionals", () => {
  const source = fixture();
  delete node(source, binding).optionalDependencies[libvipsName];
  assert.throws(
    () => projectRegistryLinuxSelection(source, cli),
    /Sharp binding lacks exact libvips optional edge/,
  );
});

test("the binding edge must stay optional and name the exact same full libvips context", () => {
  const required = fixture();
  const requiredBinding = node(required, binding);
  delete requiredBinding.optionalDependencies[libvipsName];
  requiredBinding.dependencies[libvipsName] = "4.6.1(codec@1.0.0)";
  assert.throws(
    () => projectRegistryLinuxSelection(required, cli),
    /Sharp binding lacks exact libvips optional edge/,
  );

  const otherContext = fixture();
  const alternate = "@img/sharp-libvips-linux-x64@4.6.1(codec@2.0.0)";
  cliOwner(otherContext).contexts.push(alternate);
  otherContext.contexts.push(context(alternate, "@img/sharp-libvips-linux-x64@4.6.1"));
  node(otherContext, binding).optionalDependencies[libvipsName] = "4.6.1(codec@2.0.0)";
  assert.throws(
    () => projectRegistryLinuxSelection(otherContext, cli),
    /Sharp binding lacks exact libvips optional edge/,
  );
});

test("Sharp needs both direct optional edges and reviewed archive identities", () => {
  const indirect = fixture();
  delete node(indirect, sharp).optionalDependencies[libvipsName];
  assert.throws(
    () => projectRegistryLinuxSelection(indirect, cli),
    /Missing retained Sharp direct optional.*libvips/,
  );

  const required = fixture();
  delete node(required, sharp).optionalDependencies[bindingName];
  node(required, sharp).dependencies[bindingName] = "11.2.0(addon-peer@3.1.0)";
  assert.throws(
    () => projectRegistryLinuxSelection(required, cli),
    /Missing retained Sharp direct optional.*linux-x64/,
  );

  const unreviewed = fixture();
  reviewed(unreviewed, bindingName).manifestSha256 = "";
  assert.throws(
    () => projectRegistryLinuxSelection(unreviewed, cli),
    /Invalid reviewed.*archive identity.*sharp-linux-x64/,
  );
});

for (const [name, key] of [
  [bindingName, binding],
  [libvipsName, libvips],
] as const) {
  for (const axis of ["os", "cpu", "libc"] as const) {
    test(`${name} requires an explicit ${axis} selector`, () => {
      const source = fixture();
      reviewed(source, name).platform = { ...compatible, [axis]: [] };
      assert.throws(() => projectRegistryLinuxSelection(source, cli), {
        message: `Sharp anchor lacks explicit Linux x64 glibc selectors: ${key}`,
      });
    });
  }
}

for (const field of ["integrity", "archiveSha256", "manifestSha256"] as const) {
  for (const shape of ["array", "object"] as const) {
    test(`reviewed ${field} rejects a non-string ${shape} with a valid digest representation`, () => {
      const source = fixture();
      const identity = reviewed(source, bindingName);
      const digest = identity[field];
      const invalid = shape === "array" ? [digest] : { toString: () => digest };
      identity[field] = invalid as unknown as string;
      assert.throws(() => projectRegistryLinuxSelection(source, cli), {
        message: `Invalid reviewed registry Linux archive identity: ${binding}`,
      });
    });
  }
}

test("a copied closure is not trusted, even if its graph projects successfully in fixture mode", () => {
  const graph = fixture();
  const closure: RuntimeClosure = {
    ...graph,
    schemaVersion: 1,
    sourceCommit: "1".repeat(40),
    inputs: {
      lockSha256: "2".repeat(64),
      reviewSha256: "3".repeat(64),
      patchReviewSha256: "4".repeat(64),
      rootPackageSha256: "5".repeat(64),
      licensePolicySha256: "6".repeat(64),
      rootLicenseSha256: "7".repeat(64),
      embeddedFreezeSha256: "8".repeat(64),
      packageManifests: {},
      patches: {},
    },
    externalSubtrees: [],
    archives: graph.archives.map((row) => ({
      ...row,
      nativeFiles: [],
      manifest: null,
      files: [],
      sourceAliases: [],
      blockedConveyancePaths: [],
      patch: null,
    })),
  };
  projectRegistryLinuxSelection(closure, cli);
  const copy: RuntimeClosure = JSON.parse(JSON.stringify(closure));
  assert.deepEqual(copy, closure);
  assert.throws(
    () => deriveRegistryLinuxSelection(Object.freeze(copy), cli),
    /not derived from trusted checkout inputs/,
  );
});

interface LockSelectors {
  resolution: { integrity: string };
  os?: string[];
  cpu?: string[];
  libc?: string[];
}
interface LockSnapshot {
  optionalDependencies?: Record<string, string>;
}

test("pinned repository lock control distinguishes x64 libc branches and preserves the exact Sharp triangle", async () => {
  const documents = parseAllDocuments(
    await readFile(new URL("pnpm-lock.yaml", repository), "utf8"),
  );
  assert.equal(documents.length, 2);
  const document = present(documents[1], "workspace lock");
  assert.deepEqual(document.errors, []);
  const lock = document.toJSON() as {
    packages: Record<string, LockSelectors>;
    snapshots: Record<string, LockSnapshot>;
  };
  const review = JSON.parse(
    await readFile(new URL("tools/unstale/supply-chain.json", repository), "utf8"),
  ) as {
    packages: Record<
      string,
      Pick<
        RuntimeArchiveSource,
        "name" | "version" | "integrity" | "archiveSha256" | "manifestSha256"
      >
    >;
  };
  const sharpKey = "sharp@0.35.5(@types/node@26.6.7)";
  const glibcBinding = "@img/sharp-linux-x64@0.35.5";
  const glibcLibvips = "@img/sharp-libvips-linux-x64@1.3.4";
  const otherBinding = "@img/sharp-linuxmusl-x64@0.35.5";
  const otherLibvips = "@img/sharp-libvips-linuxmusl-x64@1.3.4";
  const targets = [glibcBinding, glibcLibvips, otherBinding, otherLibvips];
  const inventory = [sharpKey, ...targets];
  const selectedNames = new Set(targets.map((id) => present(review.packages[id], id).name));
  // This control uses only the x64 Sharp slice, not the whole source-owner lock closure.
  const source = {
    owners: [
      {
        sourceName: "lock-control",
        roots: { sharp: sharpKey },
        ownDependencies: [],
        contexts: inventory,
      },
    ],
    contexts: inventory.map((key) =>
      context(
        key,
        key === sharpKey ? "sharp@0.35.5" : key,
        {},
        Object.fromEntries(
          Object.entries(present(lock.snapshots[key], key).optionalDependencies ?? {}).filter(
            ([name]) => selectedNames.has(name),
          ),
        ),
      ),
    ),
    archives: ["sharp@0.35.5", ...targets].map((id) => {
      const { os, cpu, libc, resolution } = present(lock.packages[id], id);
      const identity = present(review.packages[id], id);
      assert.equal(resolution.integrity, identity.integrity, id);
      const platform =
        os || cpu || libc ? { os: os ?? [], cpu: cpu ?? [], libc: libc ?? [] } : null;
      return { id, ...identity, platform, externalNative: platform !== null };
    }),
  };
  const selection = projectRegistryLinuxSelection(source, "lock-control");
  assert.deepEqual(selection.sharp, [
    { parent: sharpKey, binding: glibcBinding, libvips: glibcLibvips },
  ]);
  assert.deepEqual(Object.keys(selection.retainedContexts), [glibcLibvips, glibcBinding, sharpKey]);
  assert.deepEqual(selection.unreachableContexts, [otherLibvips, otherBinding]);
  assert.deepEqual(selection.prunedFrontiers, [
    {
      parent: sharpKey,
      dependency: "@img/sharp-libvips-linuxmusl-x64",
      target: otherLibvips,
      mismatches: ["libc"],
    },
    {
      parent: sharpKey,
      dependency: "@img/sharp-linuxmusl-x64",
      target: otherBinding,
      mismatches: ["libc"],
    },
  ]);
  assert.equal(
    selection.retainedContexts[glibcBinding]?.archiveSha256,
    "556787285d3244c07686a355de5b5a4c4d0019a12785bf24764e756a96ea3334",
  );
  assert.equal(
    selection.retainedContexts[glibcLibvips]?.archiveSha256,
    "e371cb713fc8822c96a0d3fb60a3d092799d0aefab6d7f1fb3b72d8d75f1d109",
  );
});
