import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { createRequire } from "node:module";
import { relative, resolve, sep } from "node:path";
import { test } from "node:test";
import type { RuntimeConveyanceReceipt } from "../../check-licenses.ts";
import { projectRegistryOwnerClosure } from "../../registry-owner-closure.ts";
import {
  compareRegistryOwnerConveyance,
  registryConveyanceMaxBytes,
  registryConveyancePath,
  verifyRegistryOwnerConveyance,
} from "../../registry-owner-conveyance.ts";
import type {
  RuntimeArchiveSource,
  RuntimeClosure,
  RuntimeFileRecord,
} from "../../runtime-closure.ts";

const hash = (bytes: string | Uint8Array) => createHash("sha256").update(bytes).digest("hex");
const commit = "4".repeat(40);
const names = [
  "fortipi-contract",
  "fortipi-client",
  "fortipi-tui",
  "fortipi-cli",
  "fortipi-executor",
];
const file = (path: string, text: string, mode = 0o644) => ({
  path,
  size: Buffer.byteLength(text),
  mode,
  sha256: hash(text),
});
const sdkName = "@anthropic-ai/sdk";
const sdkId = `${sdkName}@0.129.0`;
const sdkHash = "dafba131471d2fe98faddbaed7fb8d590efa334dff881fdee6a0d8a6e1e2dfb2";
const sdkPath = "node_modules/@anthropic-ai/sdk";
const cli = "fortipi-cli";
const client = "fortipi-client";
const unmodifiedStatus = "unmodified upstream archive";
const fixturePatch = {
  path: "patches/helper.patch",
  sha256: hash("synthetic patch"),
  source: `https://github.com/example/helper/commit/${"8".repeat(40)}`,
  reason: "Fixture transformation",
  files: {
    "run.js": {
      originalSha256: hash("upstream helper"),
      patchedSha256: hash("patched helper"),
    },
  },
};
const patchedStatus = `Modified by FortiPi: Fixture transformation; patches/helper.patch; SHA256 ${fixturePatch.sha256}; source ${fixturePatch.source}`;

function archive(
  name: string,
  version: string,
  extra: RuntimeFileRecord[] = [],
  manifestFields: Record<string, unknown> = {},
) {
  const id = `${name}@${version}`;
  const manifest = { name, version, license: "MIT", ...manifestFields };
  const manifestFile = file("package.json", JSON.stringify(manifest));
  return {
    id,
    name,
    version,
    manifest,
    files: [manifestFile, ...extra],
    integrity: `sha512-${createHash("sha512").update(id).digest("base64")}`,
    archiveSha256: hash(`${id} fixture archive`),
    manifestSha256: manifestFile.sha256,
    nativeFiles: [],
    externalNative: false,
    platform: null,
    sourceAliases: [],
    blockedConveyancePaths: [],
    patch: null,
  } satisfies RuntimeArchiveSource;
}
function native(name: string): RuntimeArchiveSource {
  return { ...archive(name, "1.0.0"), manifest: null, files: [], externalNative: true };
}
function context(
  key: string,
  dependencies: Record<string, string> = {},
  optionalDependencies: Record<string, string> = {},
) {
  return {
    key,
    archiveId: key.split("(")[0]!,
    dependencies,
    optionalDependencies,
    transitivePeerDependencies: [],
  };
}
function component(
  archive: RuntimeArchiveSource,
  instances: { path: string; context: string }[],
  modes: Record<string, number> = {},
): RuntimeConveyanceReceipt["components"][number] {
  return {
    archiveId: archive.id,
    license: "MIT",
    integrity: archive.integrity,
    archiveSha256: archive.archiveSha256,
    manifestSha256: archive.manifestSha256,
    licenses: {},
    attribution: null,
    obligations: null,
    changeStatus: unmodifiedStatus,
    patch: null,
    addresses: instances,
    files: instances.flatMap(({ path, context }) =>
      archive.files.map((item) => ({
        path: `${path}/${item.path}`,
        size: item.size,
        mode: modes[item.path] ?? 0o644,
        sha256: item.sha256,
        context,
        archivePath: item.path,
      })),
    ),
  };
}
function encode(value: unknown): Buffer {
  // Fixture writer is independent of the consumer's canonical JSON implementation.
  return Buffer.from(
    `${JSON.stringify(value, (_key, node: unknown) => {
      if (node && typeof node === "object" && !Array.isArray(node))
        return Object.fromEntries(
          Object.entries(node).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)),
        );
      return node;
    })}\n`,
  );
}
function records(files: RuntimeConveyanceReceipt["components"][number]["files"]) {
  return files.map(({ path, size, mode, sha256 }) => ({ path, size, mode, sha256 }));
}

function fixture({
  sdk,
  placement,
  nestedEdge,
  contradictNested = false,
  patched = false,
  manifestPatch,
  shadowed,
}: {
  sdk?: { owner?: string; address?: string; context?: string; digest?: string; local?: string };
  placement?: "hoisted" | "transitive";
  nestedEdge?: "required" | "optional";
  contradictNested?: boolean;
  patched?: boolean;
  manifestPatch?: "reviewed" | "wrong-origin" | "wrong-emitted";
  shadowed?: "other-owner" | "external-subtree";
} = {}) {
  const transitive = placement === "transitive";
  const bridge = archive("bridge", "1.0.0", [], { dependencies: { "z-widget": "1.0.0" } });
  const helperFields = {
    bin: "./run.js",
    ...(transitive ? { dependencies: { bridge: "1.0.0" } } : {}),
  };
  const helperFiles = [file("run.js", patched ? "patched helper" : "upstream helper")];
  const rawHelper = archive("helper", "1.0.0", helperFiles, helperFields);
  const emitted = manifestPatch
    ? archive("helper", "1.0.0", helperFiles, {
        ...helperFields,
        description: "transformed manifest",
      })
    : rawHelper;
  const reviewedPatch = manifestPatch
    ? {
        ...fixturePatch,
        sha256: hash("synthetic manifest-only patch"),
        files: {
          "package.json": {
            originalSha256:
              manifestPatch === "wrong-origin"
                ? hash("different raw manifest")
                : rawHelper.manifestSha256,
            patchedSha256:
              manifestPatch === "wrong-emitted"
                ? hash("different emitted manifest")
                : emitted.manifestSha256,
          },
        },
      }
    : patched
      ? structuredClone(fixturePatch)
      : null;
  const helper = {
    ...emitted,
    manifestSha256: rawHelper.manifestSha256,
    patch: reviewedPatch,
  };
  const widget = archive("z-widget", "1.0.0", [file("Z-entry.js", "widget fixture", 0o711)]);
  const externalA = native("native-a");
  const externalZ = native("native_z");
  const omitted = archive("omitted", "1.0.0");
  const sdkLocal = sdk?.local ?? "lib/credentials/oidc-federation.mjs";
  const sdkArchive: RuntimeArchiveSource = {
    ...archive(sdkName, "0.129.0", [file(sdkLocal, "synthetic SDK fixture")]),
    archiveSha256: sdk?.digest ?? sdkHash,
    blockedConveyancePaths: [sdkLocal],
  };
  const sdkContext = sdk?.context ?? `${sdkId}(zod@4.6.7)`;
  const stableRef = "1.0.0(peer@1.0.0)";
  const otherRef = "1.0.0(peer@2.0.0)";
  const widgetStable = `z-widget@${stableRef}`;
  const widgetOther = `z-widget@${otherRef}`;
  const sdkOwner = sdk?.owner ?? cli;
  const addSdk = sdk && sdkOwner === cli;
  const optionalWins = nestedEdge === "optional";
  const hoisted = placement === "hoisted";
  const otherOwner = shadowed === "other-owner";
  const externalShadow = shadowed === "external-subtree";
  const roots = { helper: helper.id, "z-widget": widgetStable };
  const domains = [
    helper.id,
    externalA.id,
    externalZ.id,
    omitted.id,
    widgetStable,
    ...(otherOwner ? [] : [widgetOther]),
    ...(transitive ? [bridge.id] : []),
  ];
  const lock = hash("source lock");
  const policy = hash("tool policy");
  const source: RuntimeClosure = {
    schemaVersion: 1,
    sourceCommit: commit,
    inputs: {
      lockSha256: lock,
      reviewSha256: policy,
      patchReviewSha256: hash("patch review"),
      rootPackageSha256: hash("root package"),
      licensePolicySha256: hash("license policy"),
      rootLicenseSha256: hash("root license"),
      embeddedFreezeSha256: hash("freeze"),
      packageManifests: {},
      patches: reviewedPatch ? { [helper.id]: reviewedPatch.sha256 } : {},
    },
    owners: names.map((sourceName) => ({
      sourceName,
      ownDependencies: [],
      roots:
        sourceName === cli
          ? roots
          : otherOwner && sourceName === client
            ? { "z-widget": widgetOther }
            : sdk && sourceName === sdkOwner
              ? { [sdkName]: sdkContext }
              : {},
      contexts:
        sourceName === cli
          ? [...(addSdk ? [sdkContext] : []), ...domains]
          : otherOwner && sourceName === client
            ? [widgetOther]
            : sdk && sourceName === sdkOwner
              ? [sdkContext]
              : [],
    })),
    contexts: [
      context(
        helper.id,
        {
          ...(transitive
            ? { bridge: "1.0.0" }
            : { "z-widget": optionalWins || hoisted ? stableRef : otherRef }),
          ...(addSdk ? { [sdkName]: sdkContext.slice(sdkName.length + 1) } : {}),
        },
        optionalWins || shadowed ? { "z-widget": shadowed ? stableRef : otherRef } : {},
      ),
      context(externalA.id, {
        omitted: "1.0.0",
        ...(externalShadow ? { "z-widget": otherRef } : {}),
      }),
      context(externalZ.id),
      context(omitted.id),
      context(widgetStable, nestedEdge || hoisted ? { "z-widget": otherRef } : {}, {
        "native-a": "1.0.0",
        native_z: "1.0.0",
      }),
      context(widgetOther),
      ...(transitive ? [context(bridge.id, { "z-widget": otherRef })] : []),
      ...(sdk ? [context(sdkContext)] : []),
    ],
    archives: [
      helper,
      widget,
      externalA,
      externalZ,
      omitted,
      ...(transitive ? [bridge] : []),
      ...(sdk ? [sdkArchive] : []),
    ],
    externalSubtrees: [
      {
        context: externalA.id,
        exactDependencies: { omitted: "1.0.0", ...(externalShadow ? { "z-widget": "1.0.0" } : {}) },
        peerBindings: {},
      },
    ],
  };
  const helperBundle = component(helper, [{ path: "node_modules/helper", context: helper.id }], {
    "run.js": 0o755,
  });
  if (reviewedPatch) {
    helperBundle.patch = structuredClone(reviewedPatch);
    helperBundle.changeStatus = `Modified by FortiPi: Fixture transformation; patches/helper.patch; SHA256 ${reviewedPatch.sha256}; source ${reviewedPatch.source}`;
  }
  const widgetAddresses = [{ path: "node_modules/z-widget", context: widgetStable }];
  if (!hoisted && !shadowed)
    widgetAddresses.push({
      path: "node_modules/helper/node_modules/z-widget",
      context: contradictNested ? widgetStable : widgetOther,
    });
  // Keep both full source contexts represented even in the contradictory fixture.
  if (nestedEdge || hoisted)
    widgetAddresses.push({
      path: "node_modules/z-widget/node_modules/z-widget",
      context: widgetOther,
    });
  const widgetBundle = component(widget, widgetAddresses, { "Z-entry.js": 0o755 });
  const sdkBundle = component(sdkArchive, [{ path: sdk?.address ?? sdkPath, context: sdkContext }]);
  const closureSha256 = hash(JSON.stringify(source));
  const packages = names.map((name) => {
    const hasSdk = Boolean(sdk && name === sdkOwner);
    const isCli = name === cli;
    const components = [
      ...(hasSdk ? [sdkBundle] : []),
      ...(isCli ? [helperBundle, widgetBundle] : []),
      ...(isCli && transitive
        ? [
            component(bridge, [
              { path: "node_modules/helper/node_modules/bridge", context: bridge.id },
            ]),
          ]
        : []),
      ...(otherOwner && name === client
        ? [
            component(widget, [{ path: "node_modules/z-widget", context: widgetOther }], {
              "Z-entry.js": 0o755,
            }),
          ]
        : []),
    ];
    const permittedBlockedFiles = hasSdk ? records([sdkBundle.files[1]!]) : [];
    const external: RuntimeConveyanceReceipt["external"] = isCli
      ? [
          { context: externalA.id, archiveId: externalA.id, reason: "native" },
          { context: externalZ.id, archiveId: externalZ.id, reason: "native" },
          { context: omitted.id, archiveId: omitted.id, reason: "outside-bundled-reachability" },
          ...(externalShadow
            ? [
                {
                  context: widgetOther,
                  archiveId: widget.id,
                  reason: "outside-bundled-reachability" as const,
                },
              ]
            : []),
        ]
      : [];
    const collator = new Intl.Collator("en");
    const byPath = (a: { path: string }, b: { path: string }) => collator.compare(a.path, b.path);
    const placed = components.flatMap((c) => c.addresses).sort(byPath);
    const ordered = records(components.flatMap((c) => c.files)).sort(byPath);
    // Producer insertion order and totals are independently specified, including the fields
    // not published verbatim in the receipt. No verifier helper supplies the digest.
    const plan = {
      schemaVersion: 1,
      publicationReady: false,
      sourceName: name,
      sourceCommit: commit,
      closureSha256,
      files: ordered,
      totalBytes: ordered.reduce((sum, member) => sum + member.size, 0),
      addresses: placed,
      externalNative: isCli ? { native_z: "1.0.0", "native-a": "1.0.0" } : {},
      blockedConveyancePaths: permittedBlockedFiles.map((member) => member.path),
    };
    const conveyance: RuntimeConveyanceReceipt = {
      schemaVersion: 1,
      sourceName: name,
      sourceCommit: commit,
      closureSha256,
      planSha256: hash(JSON.stringify(plan)),
      licensePolicySha256: source.inputs.licensePolicySha256,
      rootLicenseSha256: source.inputs.rootLicenseSha256,
      components,
      external,
      permittedBlockedFiles,
    };
    return { package: name, conveyance, files: [], texts: [] };
  });
  const receipt = { schemaVersion: 1, packages };
  const candidate = {
    sourceCommit: commit,
    scope: "fixture-scope",
    version: "0.1.0",
    hashes: { lock, toolchainPolicy: policy },
    files: [file(registryConveyancePath, encode(receipt).toString(), 0o600)],
    packages: packages.map((row) => ({
      sourceName: row.package,
      name: `@fixture-scope/${row.package}`,
      version: "0.1.0",
      entries: [
        file("package.json", `owned ${row.package}`),
        ...records(row.conveyance.components.flatMap((c) => c.files)),
      ],
    })),
  };
  const verify = (bytes = encode(receipt), bind = true) => {
    if (bind)
      candidate.files[0] = {
        path: registryConveyancePath,
        size: bytes.length,
        mode: 0o600,
        sha256: hash(bytes),
      };
    return compareRegistryOwnerConveyance(candidate, source, bytes);
  };
  return {
    source,
    receipt,
    candidate,
    verify,
    cli: packages[3]!.conveyance,
    entries: candidate.packages[3]!.entries,
  };
}

test("reconstructs exact dependency-only plan over all owners and two full peer contexts", () => {
  const f = fixture();
  const result = f.verify();
  assert.equal(result.owners.length, 5);
  assert.equal(result.receiptSha256, hash(encode(f.receipt)));
  const owner = result.owners[3]!;
  assert.equal(owner.packageName, "@fixture-scope/fortipi-cli");
  assert.equal(owner.planSha256, f.cli.planSha256);
  assert.deepEqual(
    owner.addresses.map((entry) => entry.context),
    ["helper@1.0.0", "z-widget@1.0.0(peer@2.0.0)", "z-widget@1.0.0(peer@1.0.0)"],
  );
  assert.deepEqual(
    owner.external.map(({ reason }) => reason),
    ["native", "native", "outside-bundled-reachability"],
  );
  assert.throws(
    () =>
      verifyRegistryOwnerConveyance(
        { candidate: f.candidate, hash: "a".repeat(64) },
        f.source,
        encode(f.receipt),
      ),
    /not derived from trusted checkout/,
  );
});

test("checks candidate byte record before parsing, and refuses noncanonical exact bytes", () => {
  const f = fixture();
  const malformed = Buffer.alloc(encode(f.receipt).length, 0);
  assert.throws(() => f.verify(malformed, false), /Candidate conveyance SHA256/);
  assert.throws(() => f.verify(malformed), SyntaxError);
  assert.throws(() => f.verify(Buffer.from(JSON.stringify(f.receipt))), /Noncanonical/);
  const duplicate = Buffer.from(
    encode(f.receipt).toString().replace(/\n$/, "").replace(/}$/, ',"schemaVersion":1}\n'),
  );
  assert.throws(() => f.verify(duplicate), /Noncanonical/);
  assert.throws(
    () => f.verify(Buffer.alloc(registryConveyanceMaxBytes + 1)),
    /Conveyance byte bound/,
  );
  f.verify();
  f.candidate.files.push({ ...f.candidate.files[0]! });
  assert.throws(() => f.verify(encode(f.receipt), false), /file record differs/);
  f.candidate.files.pop();
  f.candidate.files[0]!.mode = 0o644;
  assert.throws(() => f.verify(encode(f.receipt), false), /file record differs/);
});

test("refuses owner row duplication, omission and scope substitution", () => {
  const f = fixture();
  const before = f.receipt.packages.pop()!;
  assert.throws(() => f.verify(), /Missing conveyance owner/);
  f.receipt.packages.push(f.receipt.packages[0]!);
  assert.throws(() => f.verify(), /Duplicate or unexpected conveyance owner/);
  f.receipt.packages[4] = before;
  f.candidate.packages[0]!.name = "@other/fortipi-contract";
  assert.throws(() => f.verify(), /scope\/version differs/);
});

test("binds source, policy, closure and producer digest separately from receipt byte identity", () => {
  const cases = [
    ["sourceCommit", /source differs/],
    ["closureSha256", /closure differs/],
    ["licensePolicySha256", /license policy differs/],
    ["rootLicenseSha256", /root license differs/],
    ["planSha256", /producer plan SHA256 differs/],
  ] as const;
  for (const [key, error] of cases) {
    const f = fixture();
    f.cli[key] = "f".repeat(f.cli[key].length);
    assert.throws(() => f.verify(), error);
  }
  const f = fixture();
  f.candidate.hashes.lock = hash("different input");
  assert.throws(() => f.verify(), /owner lock differs/);
});

test("same-version root context substitution fails even with both peer contexts and identical bytes", () => {
  const f = fixture({ placement: "hoisted" });
  const widget = f.cli.components[1]!;
  const [a, b] = widget.addresses;
  [a!.context, b!.context] = [b!.context, a!.context];
  for (const record of widget.files)
    record.context = record.path.startsWith(`${b!.path}/`) ? b!.context : a!.context;
  assert.throws(() => f.verify(), /root context differs/);
});

test("explicit nested addresses follow the parent's direct full context, with optional precedence", () => {
  for (const nestedEdge of ["required", "optional"] as const) {
    const matching = fixture({ nestedEdge });
    const contradictory = fixture({ nestedEdge, contradictNested: true });
    const accepted = matching.verify().owners.find(({ sourceName }) => sourceName === cli);
    assert.ok(accepted);
    assert.deepEqual(contradictory.source, matching.source);
    assert.deepEqual(contradictory.candidate.packages, matching.candidate.packages);
    assert.deepEqual(
      new Set(contradictory.cli.components.flatMap((c) => c.addresses.map((a) => a.context))),
      new Set(accepted.addresses.map((a) => a.context)),
    );
    assert.notEqual(contradictory.cli.planSha256, accepted.planSha256);
    assert.throws(
      () => contradictory.verify(encode(contradictory.receipt), false),
      /nested context differs from parent direct edge/,
    );
  }
});

test("does not require a nested child for a hoisted edge", () => {
  const hoisted = fixture({ placement: "hoisted" }).verify().owners[3]!;
  assert.ok(
    !hoisted.addresses.some(({ path }) => path === "node_modules/helper/node_modules/z-widget"),
  );
  assert.ok(hoisted.addresses.some(({ path }) => path === "node_modules/z-widget"));
});

test("accepts a transitive placement beside the bridge that resolves it", () => {
  const f = fixture({ placement: "transitive" });
  const root = resolve("synthetic-pack");
  const suffix = "/package.json";
  const manifests = new Set(
    f.entries
      .filter(({ path }) => path.startsWith("node_modules/") && path.endsWith(suffix))
      .map(({ path }) => path.slice(0, -suffix.length)),
  );
  // Ask Node for search paths, but consult only the fixture's in-memory pack records.
  const locate = (from: string, name: string) =>
    createRequire(resolve(root, from, "package.json"))
      .resolve.paths(name)
      ?.map((path) => relative(root, resolve(path, name)).split(sep).join("/"))
      .find((path) => manifests.has(path));
  const helper = locate("", "helper");
  const topWidget = locate("", "z-widget");
  assert.equal(helper, "node_modules/helper");
  assert.equal(topWidget, "node_modules/z-widget");
  const bridge = locate(helper, "bridge");
  assert.equal(bridge, "node_modules/helper/node_modules/bridge");
  const widget = locate(bridge, "z-widget");
  assert.equal(widget, "node_modules/helper/node_modules/z-widget");
  assert.deepEqual(manifests, new Set([helper, topWidget, bridge, widget]));
  const contexts = new Map(f.source.contexts.map((node) => [node.key, node]));
  assert.deepEqual(contexts.get("helper@1.0.0")?.dependencies, { bridge: "1.0.0" });
  assert.deepEqual(contexts.get("helper@1.0.0")?.optionalDependencies, {});
  assert.deepEqual(contexts.get("bridge@1.0.0")?.dependencies, { "z-widget": "1.0.0(peer@2.0.0)" });
  const { addresses } = f.verify().owners[3]!;
  assert.deepEqual(
    new Map(addresses.map(({ path, context }) => [path, context])),
    new Map([
      [helper, "helper@1.0.0"],
      [topWidget, "z-widget@1.0.0(peer@1.0.0)"],
      [bridge, "bridge@1.0.0"],
      [widget, "z-widget@1.0.0(peer@2.0.0)"],
    ]),
  );
});

for (const shadowed of ["other-owner", "external-subtree"] as const) {
  test(`preserves shadowed raw edges without requiring their bundle placement: ${shadowed}`, () => {
    const f = fixture({ shadowed });
    const shadow = "z-widget@1.0.0(peer@2.0.0)";
    const effective = "z-widget@1.0.0(peer@1.0.0)";
    const { owners } = projectRegistryOwnerClosure(f.candidate, f.source, { kind: "combined" });
    const logical = owners[`@fixture-scope/${cli}`]!.contexts;
    const helper = logical["helper@1.0.0"]!;
    assert.deepEqual(helper.required, { "z-widget": shadow });
    assert.deepEqual(helper.optional, { "z-widget": effective });
    const external = shadowed === "external-subtree";
    assert.equal(Object.hasOwn(logical, shadow), external);
    assert.equal(Object.hasOwn(owners[`@fixture-scope/${client}`]!.contexts, shadow), !external);
    const conveyed = f.verify().owners;
    assert.deepEqual(conveyed[3]!.addresses, [
      { path: "node_modules/helper", context: "helper@1.0.0" },
      { path: "node_modules/z-widget", context: effective },
    ]);
    if (external) {
      assert.deepEqual(logical["native-a@1.0.0"]?.required, {
        omitted: "omitted@1.0.0",
        "z-widget": shadow,
      });
      assert.deepEqual(
        conveyed[3]!.external.find(({ context }) => context === shadow),
        {
          context: shadow,
          archiveId: "z-widget@1.0.0",
          reason: "outside-bundled-reachability",
        },
      );
    } else {
      assert.deepEqual(conveyed[1]!.addresses, [
        { path: "node_modules/z-widget", context: shadow },
      ]);
    }
  });
}

test("ordinary optional precedence does not resolve conflicting manifest peer bindings", () => {
  const f = fixture({ shadowed: "external-subtree" });
  const source = {
    ...f.source,
    archives: f.source.archives.map((row) =>
      row.id === "helper@1.0.0"
        ? { ...row, manifest: { ...row.manifest, peerDependencies: { "z-widget": "^1.0.0" } } }
        : row,
    ),
  };
  assert.throws(
    () => projectRegistryOwnerClosure(f.candidate, source, { kind: "combined" }),
    /Conflicting snapshot peer bindings: z-widget/,
  );
});

test("validates address against matching member path, normalized path and parent placement", () => {
  const f = fixture();
  const widget = f.cli.components[1]!;
  const address = widget.addresses[1]!;
  const old = address.path;
  address.path = "node_modules/missing-parent/node_modules/z-widget";
  assert.throws(() => f.verify(), /member address differs/);
  address.path = "node_modules/helper/../node_modules/z-widget";
  assert.throws(() => f.verify(), /Invalid conveyance path/);
  address.path = "node_modules/missing-parent/node_modules/z-widget";
  for (const member of [...widget.files, ...f.entries])
    if (member.path.startsWith(`${old}/`)) member.path = member.path.replace(old, address.path);
  assert.throws(() => f.verify(), /Noncanonical owner-relative conveyance address/);
});

test("matches archive identity, exact member bytes and candidate modes independently", () => {
  for (const field of ["archiveSha256", "manifestSha256", "integrity"] as const) {
    const f = fixture();
    f.cli.components[0]![field] = hash("substitution");
    assert.throws(() => f.verify(), new RegExp(`Conveyance ${field} differs`));
  }
  const f = fixture();
  const bin = f.entries.find((entry) => entry.path === "node_modules/helper/run.js")!;
  bin.mode = 0o644;
  assert.throws(() => f.verify(), /Candidate dependency member differs/);
  f.cli.components[0]!.files[1]!.mode = bin.mode;
  assert.throws(() => f.verify(), /Reviewed conveyance member differs/);
  bin.mode = 0o755;
  f.cli.components[0]!.files[1]!.mode = bin.mode;
  bin.size++;
  assert.throws(() => f.verify(), /Candidate dependency member differs/);
  bin.size--;
  bin.sha256 = hash("different payload");
  assert.throws(() => f.verify(), /Candidate dependency member differs/);
  const member = f.cli.components[0]!.files[1]!;
  member.sha256 = bin.sha256;
  assert.throws(() => f.verify(), /Reviewed conveyance member differs/);
});

test("binds raw manifest identity and the exact reviewed emitted member independently", () => {
  fixture({ manifestPatch: "reviewed" }).verify();
  assert.throws(
    () => fixture({ manifestPatch: "wrong-origin" }).verify(),
    /Conveyed manifest patch origin differs/,
  );
  assert.throws(
    () => fixture({ manifestPatch: "wrong-emitted" }).verify(),
    /Conveyed manifest identity differs/,
  );
});

test("binds patch records and producer change status independently for patched and unmodified archives", () => {
  for (const patched of [false, true]) {
    const f = fixture({ patched });
    f.verify();
    const [helper] = f.cli.components;
    assert.ok(helper);
    const { patch } = helper;
    helper.patch = patched
      ? {
          ...fixturePatch,
          files: {
            "run.js": { ...fixturePatch.files["run.js"], originalSha256: hash("wrong upstream") },
          },
        }
      : structuredClone(fixturePatch);
    assert.throws(() => f.verify(), /Conveyance patch differs/);

    helper.patch = patch;
    helper.changeStatus = patched ? unmodifiedStatus : patchedStatus;
    assert.throws(() => f.verify(), /Conveyance changeStatus differs/);
  }
});

test("refuses unaccounted members, missing manifests, missing contexts and a false external complement", () => {
  const extra = fixture();
  extra.entries.push(file("node_modules/helper/extra.js", "extra"));
  assert.throws(() => extra.verify(), /Unrepresented candidate dependency members/);
  const missing = fixture();
  missing.cli.components[0]!.files.shift();
  missing.entries.splice(1, 1);
  assert.throws(() => missing.verify(), /lacks an exact manifest/);
  const coverage = fixture();
  coverage.cli.components[1]!.addresses.pop();
  coverage.cli.components[1]!.files.splice(2);
  coverage.entries.splice(-2);
  assert.throws(() => coverage.verify(), /Missing bundled source context/);
  const external = fixture();
  external.cli.external[2]!.reason = "native";
  assert.throws(() => external.verify(), /external complement differs/);
  external.cli.external.pop();
  assert.throws(() => external.verify(), /external complement differs/);
});

test("only the exact source-bound SDK member at the reviewed CLI address is an exception", () => {
  const f = fixture({ sdk: {} });
  const verified = f.verify();
  assert.deepEqual(verified.owners[3]!.permittedBlockedFiles, f.cli.permittedBlockedFiles);
  f.cli.permittedBlockedFiles[0]!.size++;
  assert.throws(() => f.verify(), /SDK permissions differ/);
  for (const variation of [
    { owner: "fortipi-contract" },
    { address: "node_modules/helper/node_modules/@anthropic-ai/sdk" },
    { context: `${sdkId}(zod@4.6.8)` },
    { digest: hash("another SDK archive") },
    { local: "lib/credentials/unreviewed.mjs" },
  ])
    assert.throws(() => fixture({ sdk: variation }).verify(), /not the reviewed CLI SDK exception/);
  const tampered = fixture({ sdk: {} });
  const member = tampered.cli.components[0]!.files[1]!;
  const candidateMember = tampered.entries.find((entry) => entry.path === member.path)!;
  candidateMember.sha256 =
    member.sha256 =
    tampered.cli.permittedBlockedFiles[0]!.sha256 =
      hash("other fixture bytes");
  assert.throws(() => tampered.verify(), /Reviewed conveyance member differs/);
});
