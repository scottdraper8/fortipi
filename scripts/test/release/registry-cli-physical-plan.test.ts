import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";
import {
  compareRegistryCliPhysicalPlan,
  deriveRegistryCliPhysicalPlan,
} from "../../registry-cli-physical-plan.ts";
import type { RegistryNpmAddress } from "../../registry-npm-lock.ts";
import {
  type RuntimeArchiveSource,
  type RuntimeClosure,
  runtimeClosureDigest,
} from "../../runtime-closure.ts";

const hash = (value: string) => createHash("sha256").update(value).digest("hex");
const sri = (value: string) => `sha512-${createHash("sha512").update(value).digest("base64")}`;
const version = "1.0.0";
const cli = "fortipi-cli";
const contract = "fortipi-contract";
const scope = "fixture";
const cliName = `@${scope}/${cli}`;
const contractName = `@${scope}/${contract}`;
const root = `node_modules/${cliName}`;
const contractPath = `node_modules/${contractName}`;
const bridge = `${root}/node_modules/bridge`;
const leaf = `${bridge}/node_modules/leaf`;
const alternate = `${bridge}/node_modules/alternate`;
const widget = `${root}/node_modules/widget`;
const alternateWidget = `${alternate}/node_modules/widget`;
const alternatePeer = `${alternate}/node_modules/peer`;
const shared = "node_modules/shared";
const exclusive = "node_modules/exclusive";
const glibc = "@img/sharp-linux-x64";
const libvips = "@img/sharp-libvips-linux-x64";
const musl = "@img/sharp-linuxmusl-x64";
const wasm = "@img/sharp-wasm32";
const esbuild = "@esbuild/linux-x64";
const workerd = "@cloudflare/workerd-linux-64";
const widgetOne = "1.0.0(peer@1.0.0)";
const widgetTwo = "1.0.0(peer@2.0.0)";
const key = (name: string, reference = version) => `${name}@${reference}`;

function archive(
  name: string,
  release = version,
  options: Partial<RuntimeArchiveSource> = {},
): RuntimeArchiveSource {
  const id = key(name, release);
  return {
    id,
    name,
    version: release,
    archiveSha256: hash(id),
    integrity: sri(id),
    manifestSha256: hash(`${id} manifest`),
    manifest: {},
    externalNative: false,
    platform: null,
    nativeFiles: [],
    files: [],
    sourceAliases: [],
    blockedConveyancePaths: [],
    patch: null,
    ...options,
  };
}

function platform(name: string, libc: string[] = []) {
  return archive(name, version, {
    manifest: null,
    externalNative: true,
    platform: { os: ["linux"], cpu: ["x64"], libc },
  });
}

function context(name: string, dependencies = {}, optionalDependencies = {}, reference = version) {
  return {
    key: key(name, reference),
    archiveId: key(name, reference.split("(")[0]),
    dependencies,
    optionalDependencies,
    transitivePeerDependencies: [],
  };
}

function fixture({
  wrongNearest = false,
  childPeer = false,
  siblingAndLocal = false,
  wrongPeerRange = false,
  keepCut = false,
  bundleShared = false,
} = {}) {
  const contexts = [
    context("bridge", { leaf: version, alternate: version }),
    context("leaf", { widget: widgetOne }),
    context("alternate", { widget: widgetTwo }),
    context("widget", { peer: version }, {}, widgetOne),
    context("widget", { peer: "2.0.0" }, {}, widgetTwo),
    context("peer"),
    context("peer", {}, {}, "2.0.0"),
    context("sharp", {}, { [glibc]: version, [libvips]: version, [musl]: version }),
    context(glibc, { shared: version }, { [libvips]: version }),
    context(libvips),
    context(musl, { shared: version, exclusive: version, [wasm]: version }),
    context(wasm, { shared: version }),
    context("shared"),
    context("exclusive"),
    context("esbuild", {}, { [esbuild]: version }),
    context(esbuild),
    context("workerd", {}, { [workerd]: version }),
    context(workerd),
  ];
  const archives = [
    ...[
      "bridge",
      "leaf",
      "alternate",
      "peer",
      "sharp",
      "shared",
      "exclusive",
      "esbuild",
      "workerd",
    ].map((name) => archive(name)),
    archive("peer", "2.0.0"),
    archive("widget", version, {
      manifest: { peerDependencies: { peer: wrongPeerRange ? "^1.0.0" : "*" } },
    }),
    archive(wasm, version, { externalNative: true }),
    platform(glibc, ["glibc"]),
    platform(libvips, ["glibc"]),
    platform(musl, ["musl"]),
    platform(esbuild),
    platform(workerd),
  ];
  const lockSha256 = hash("source lock");
  const reviewSha256 = hash("source review");
  const sourceCommit = "a".repeat(40);
  const owners = [cli, contract, "fortipi-tui", "fortipi-client", "fortipi-executor"];
  const closure: RuntimeClosure = {
    schemaVersion: 1,
    sourceCommit,
    contexts,
    archives,
    externalSubtrees: [],
    owners: owners.map((sourceName) =>
      sourceName === cli
        ? {
            sourceName,
            ownDependencies: [contract],
            contexts: contexts.map(({ key }) => key),
            roots: {
              bridge: key("bridge"),
              sharp: key("sharp"),
              esbuild: key("esbuild"),
              workerd: key("workerd"),
            },
          }
        : { sourceName, ownDependencies: [], contexts: [], roots: {} },
    ),
    inputs: {
      lockSha256,
      reviewSha256,
      patchReviewSha256: hash("patches"),
      rootPackageSha256: hash("package"),
      licensePolicySha256: hash("policy"),
      rootLicenseSha256: hash("license"),
      embeddedFreezeSha256: hash("freeze"),
      packageManifests: {},
      patches: {},
    },
  };
  const manifests: Record<string, Uint8Array> = {};
  const packages = owners.map((sourceName) => {
    const name = `@${scope}/${sourceName}`;
    const contents = JSON.stringify({
      name,
      version,
      ...(sourceName === cli
        ? {
            dependencies: {
              [contractName]: version,
              bridge: version,
              sharp: version,
              esbuild: version,
              workerd: version,
              peer: version,
              widget: version,
              ...(bundleShared ? { shared: version } : {}),
            },
            optionalDependencies: {
              [glibc]: version,
              [libvips]: version,
              [esbuild]: version,
              [workerd]: version,
              [musl]: version,
              [wasm]: version,
            },
          }
        : {}),
    });
    const bytes = new TextEncoder().encode(contents);
    if (sourceName === cli || sourceName === contract) manifests[name] = bytes;
    const entries = [
      { path: "package.json", size: bytes.length, mode: 0o644, sha256: hash(contents) },
    ];
    return { name, sourceName, version, sha256: hash(name), integrity: sri(name), entries };
  });
  const authenticated = {
    hash: hash("candidate"),
    candidate: {
      scope,
      version,
      sourceCommit,
      hashes: { lock: lockSha256, toolchainPolicy: reviewSha256 },
      packages,
    },
  };

  // Explicit physical oracle: a leaf can reach the CLI's widget across two package ancestors.
  // The second widget has the same bytes, but its own reviewed peer context and relative address.
  const second = wrongNearest ? `${bridge}/node_modules/widget` : alternateWidget;
  const bundles = [
    { path: bridge, context: key("bridge") },
    { path: leaf, context: key("leaf") },
    { path: alternate, context: key("alternate") },
    { path: widget, context: key("widget", widgetOne) },
    { path: second, context: key("widget", widgetTwo) },
    { path: `${root}/node_modules/peer`, context: key("peer") },
    {
      path: childPeer
        ? `${second}/node_modules/peer`
        : wrongNearest
          ? `${bridge}/node_modules/peer`
          : alternatePeer,
      context: key("peer", "2.0.0"),
    },
    ...(siblingAndLocal
      ? [{ path: `${second}/node_modules/peer`, context: key("peer", "2.0.0") }]
      : []),
    ...["sharp", "esbuild", "workerd", ...(bundleShared ? ["shared"] : [])].map((name) => ({
      path: `${root}/node_modules/${name}`,
      context: key(name),
    })),
  ];
  const externalNames = [glibc, libvips, esbuild, workerd, "shared", musl, "exclusive", wasm];
  const external = externalNames
    .filter((name) => !bundleShared || name !== "shared")
    .map((name) => ({
      context: key(name),
      archiveId: key(name),
      reason: name.startsWith("@")
        ? ("native" as const)
        : ("outside-bundled-reachability" as const),
    }));
  const conveyance = {
    sourceCommit,
    candidateSha256: authenticated.hash,
    closureSha256: runtimeClosureDigest(closure),
    receiptSha256: hash("conveyance"),
    owners: packages.map(({ name, sourceName }) => ({
      sourceName,
      packageName: name,
      planSha256: hash(name),
      files: [],
      permittedBlockedFiles: [],
      addresses:
        sourceName === cli
          ? bundles.map(({ path, context }) => ({ path: path.slice(root.length + 1), context }))
          : [],
      external: sourceName === cli ? external : [],
    })),
  };
  const addresses: RegistryNpmAddress[] = packages
    .slice(0, 2)
    .map(({ name, sha256, integrity }) => ({
      kind: "external",
      path: `node_modules/${name}`,
      archive: {
        name,
        version,
        sha256,
        integrity,
        locator: `https://registry.example/${name}.tgz`,
      },
    }));
  for (const { path, context } of bundles) {
    const name = path.split("/node_modules/").at(-1);
    assert.ok(name);
    addresses.push({
      kind: "bundled",
      path,
      ownerAddress: root,
      bundlePath: path.slice(root.length + 1),
      name,
      version: context === key("peer", "2.0.0") ? "2.0.0" : version,
    });
  }
  for (const name of externalNames.filter(
    (name) => keepCut || (name !== musl && name !== "exclusive"),
  )) {
    const source = archives.find((item) => item.name === name);
    assert.ok(source);
    addresses.push({
      kind: "external",
      path: `node_modules/${name}`,
      archive: {
        name,
        version,
        sha256: source.archiveSha256,
        integrity: source.integrity,
        locator: `https://registry.example/${name}.tgz`,
      },
    });
  }
  const platformPeers = [glibc, libvips, esbuild, workerd].map((name) => {
    const source = archives.find((item) => item.name === name);
    assert.ok(source?.platform);
    return {
      sourceCommit,
      lockSha256,
      reviewSha256,
      sourceName: cli,
      context: key(name),
      archiveId: key(name),
      archiveSha256: source.archiveSha256,
      manifestSha256: source.manifestSha256,
      platform: source.platform,
      peerDependencies: {},
    };
  });
  return {
    authenticated,
    closure,
    conveyance,
    inspection: { lockSha256: hash("lock"), roots: { [cliName]: version }, addresses },
    platformPeers,
    packedManifests: manifests,
  };
}

function without(input: ReturnType<typeof fixture>, path: string) {
  input.inspection.addresses = input.inspection.addresses.filter((row) => row.path !== path);
}

test("one CLI root joins hoisted owned, bundled and external full contexts", () => {
  const input = fixture();
  const plan = compareRegistryCliPhysicalPlan(input);
  assert.equal(plan.rootAddress, root);
  assert.equal(plan.lockSha256, input.inspection.lockSha256);
  assert.deepEqual(plan.profile, { os: "linux", cpu: "x64", libc: "glibc" });
  const at = new Map(plan.retained.map(({ address, binding }) => [address.path, binding]));
  assert.deepEqual(at.get(contractPath), { kind: "owned", sourceName: contract });
  assert.deepEqual(
    [...at]
      .filter(([, binding]) => binding.kind === "context")
      .map(([path, binding]) => [path, binding.kind === "context" && binding.context])
      .sort(),
    [
      [widget, key("widget", widgetOne)],
      [alternateWidget, key("widget", widgetTwo)],
      [`${root}/node_modules/peer`, key("peer")],
      [alternatePeer, key("peer", "2.0.0")],
      [bridge, key("bridge")],
      [leaf, key("leaf")],
      [alternate, key("alternate")],
      [`${root}/node_modules/sharp`, key("sharp")],
      [`${root}/node_modules/esbuild`, key("esbuild")],
      [`${root}/node_modules/workerd`, key("workerd")],
      [`node_modules/${glibc}`, key(glibc)],
      [`node_modules/${libvips}`, key(libvips)],
      [`node_modules/${esbuild}`, key(esbuild)],
      [`node_modules/${workerd}`, key(workerd)],
      [`node_modules/${wasm}`, key(wasm)],
      [shared, key("shared")],
    ].sort(),
  );
  assert.deepEqual(plan.lockOnly, []);
  assert.deepEqual(plan.cuts, [
    {
      parent: cli,
      dependency: musl,
      target: key(musl),
      mismatches: ["libc"],
      parentAddress: root,
      targetAddress: undefined,
    },
    {
      parent: key("sharp"),
      dependency: musl,
      target: key(musl),
      mismatches: ["libc"],
      parentAddress: `${root}/node_modules/sharp`,
      targetAddress: undefined,
    },
  ]);
  assert.throws(() => deriveRegistryCliPhysicalPlan(input), /trusted checkout inputs/);
});

test("an exact external archive cannot replace its conveyed bundled placement", () => {
  const input = fixture({ bundleShared: true });
  const { addresses } = input.inspection;
  const bundledPath = `${root}/node_modules/shared`;
  const external = addresses.find(({ path }) => path === shared);
  assert.ok(external?.kind === "external");
  assert.ok(addresses.some(({ path, kind }) => path === bundledPath && kind === "bundled"));
  compareRegistryCliPhysicalPlan(input);
  input.inspection.addresses = addresses.map((row) =>
    row.path === bundledPath ? { ...external, path: bundledPath } : row,
  );
  assert.throws(
    () => compareRegistryCliPhysicalPlan(input),
    /Missing retained registry CLI bundle placement: .*node_modules\/shared/,
  );
});

test("the nearest package context and peer cannot be bypassed by the right bytes elsewhere", () => {
  assert.throws(
    () => compareRegistryCliPhysicalPlan(fixture({ wrongNearest: true })),
    /Nearest registry CLI bundle context differs: .*bridge\/node_modules\/widget -> widget@1\.0\.0\(peer@1\.0\.0\)/,
  );
  assert.throws(
    () => compareRegistryCliPhysicalPlan(fixture({ childPeer: true })),
    /Local registry CLI peer shadow/,
  );
  assert.throws(
    () => compareRegistryCliPhysicalPlan(fixture({ siblingAndLocal: true })),
    /Local registry CLI peer shadow/,
  );
  assert.throws(
    () => compareRegistryCliPhysicalPlan(fixture({ wrongPeerRange: true })),
    /Registry CLI peer range differs/,
  );
});

test("exact optional cuts permit an absent subtree or bind its lock-only rows, not a missing shared child", () => {
  const input = fixture({ keepCut: true });
  const plan = compareRegistryCliPhysicalPlan(input);
  assert.deepEqual(
    plan.lockOnly.map(({ address }) => address.path),
    [`node_modules/${musl}`, exclusive],
  );
  assert.equal(plan.cuts[0]?.targetAddress, `node_modules/${musl}`);
  assert.ok(plan.retained.some(({ address }) => address.path === shared));
  const missing = fixture();
  without(missing, shared);
  assert.throws(
    () => compareRegistryCliPhysicalPlan(missing),
    /Missing retained registry CLI edge: .* -> shared@1\.0\.0/,
  );
  const missingLibvips = fixture();
  without(missingLibvips, `node_modules/${libvips}`);
  assert.throws(
    () => compareRegistryCliPhysicalPlan(missingLibvips),
    /Missing registry CLI source root: .* -> @img\/sharp-libvips-linux-x64@1\.0\.0/,
  );
  const vips = input.inspection.addresses.find((row) => row.path === `node_modules/${libvips}`);
  assert.ok(vips?.kind === "external");
  assert.throws(
    () =>
      compareRegistryCliPhysicalPlan({
        ...input,
        inspection: {
          ...input.inspection,
          addresses: [
            ...input.inspection.addresses,
            {
              ...vips,
              path: `node_modules/${glibc}/node_modules/${libvips}`,
              archive: { ...vips.archive, sha256: hash("different libvips archive") },
            },
          ],
        },
      }),
    /Nearest registry CLI external context differs: .*sharp-linux-x64\/node_modules\/@img\/sharp-libvips-linux-x64/,
  );
  without(input, `node_modules/${musl}`);
  assert.throws(
    () => compareRegistryCliPhysicalPlan(input),
    /Unbound registry CLI address: node_modules\/exclusive/,
  );
});

test("packed compatible external anchors and transitive shared copies are independently required", () => {
  const input = fixture({ bundleShared: true });
  const plan = compareRegistryCliPhysicalPlan(input);
  for (const path of [`node_modules/${wasm}`, `${root}/node_modules/shared`, shared])
    assert.ok(plan.retained.some(({ address }) => address.path === path));
  without(input, `node_modules/${wasm}`);
  assert.throws(
    () => compareRegistryCliPhysicalPlan(input),
    /Missing registry CLI source root: .* -> @img\/sharp-wasm32@1\.0\.0/,
  );
  const wrong = fixture();
  wrong.packedManifests[cliName] = new TextEncoder().encode(
    JSON.stringify({ name: cliName, version }),
  );
  assert.throws(() => compareRegistryCliPhysicalPlan(wrong), /Registry packed manifest differs/);
});

test("admission requires the exact root, owner archive and same-closure conveyance and platform peers", () => {
  const input = fixture();
  const { inspection, conveyance, platformPeers } = input;
  assert.throws(
    () =>
      compareRegistryCliPhysicalPlan({
        ...input,
        inspection: { ...inspection, roots: { ...inspection.roots, [contractName]: version } },
      }),
    /single exact admitted CLI root/,
  );
  assert.throws(
    () =>
      compareRegistryCliPhysicalPlan({
        ...input,
        inspection: { ...inspection, roots: { [cliName]: "2.0.0" } },
      }),
    /single exact admitted CLI root/,
  );
  assert.throws(
    () =>
      compareRegistryCliPhysicalPlan({
        ...input,
        conveyance: { ...conveyance, closureSha256: hash("different closure") },
      }),
    /does not bind the candidate and source closure/,
  );
  assert.throws(
    () =>
      compareRegistryCliPhysicalPlan({
        ...input,
        conveyance: {
          ...conveyance,
          owners: conveyance.owners.map((row) =>
            row.sourceName === cli ? { ...row, packageName: contractName } : row,
          ),
        },
      }),
    /Missing exact registry conveyance owner/,
  );
  assert.throws(
    () => compareRegistryCliPhysicalPlan({ ...input, platformPeers: platformPeers.slice(1) }),
    /all four exact/,
  );
  assert.throws(
    () =>
      compareRegistryCliPhysicalPlan({
        ...input,
        platformPeers: platformPeers.map((fact) =>
          fact.context === key(glibc)
            ? { ...fact, manifestSha256: hash("different manifest") }
            : fact,
        ),
      }),
    /platform peer identity differs/,
  );
  inspection.addresses = inspection.addresses.map((row) =>
    row.kind === "external" && row.path === root
      ? { ...row, archive: { ...row.archive, sha256: hash("wrong CLI archive") } }
      : row,
  );
  assert.throws(() => compareRegistryCliPhysicalPlan(input), /owned archive differs/);
});

test("platform peer declarations are used rather than inferred from ordinary edges", () => {
  const input = fixture();
  const withLibvipsPeer = (name: string, optional: boolean) => ({
    ...input,
    platformPeers: input.platformPeers.map((fact) =>
      fact.context === key(libvips)
        ? { ...fact, peerDependencies: { [name]: { range: "*", optional } } }
        : fact,
    ),
  });
  compareRegistryCliPhysicalPlan(withLibvipsPeer("absent-peer", true));
  assert.throws(
    () => compareRegistryCliPhysicalPlan(withLibvipsPeer("absent-peer", false)),
    /Unbound registry CLI peer: .* -> absent-peer/,
  );
  assert.throws(
    () => compareRegistryCliPhysicalPlan(withLibvipsPeer("shared", true)),
    /Unbound registry CLI peer: .* -> shared/,
  );
});

test("an admitted row still needs exact archive, scope, path and reachability", () => {
  const input = fixture();
  const { inspection } = input;
  const addresses = inspection.addresses;
  const row = addresses.find((item) => item.path === `node_modules/${glibc}`);
  assert.ok(row?.kind === "external");
  assert.throws(
    () =>
      compareRegistryCliPhysicalPlan({
        ...input,
        inspection: {
          ...inspection,
          addresses: addresses.map((item) =>
            item === row
              ? { ...row, archive: { ...row.archive, integrity: sri("different bytes") } }
              : item,
          ),
        },
      }),
    /Nearest registry CLI external context differs/,
  );
  assert.throws(
    () =>
      compareRegistryCliPhysicalPlan({
        ...input,
        inspection: {
          ...inspection,
          addresses: [...addresses, { ...row, path: `${contractPath}/node_modules/${glibc}` }],
        },
      }),
    /Unbound registry CLI address/,
  );
  assert.throws(
    () =>
      compareRegistryCliPhysicalPlan({
        ...input,
        inspection: {
          ...inspection,
          addresses: [...addresses, { ...row, path: `node_modules/../node_modules/${glibc}` }],
        },
      }),
    /Invalid registry CLI address/,
  );
  assert.throws(
    () =>
      compareRegistryCliPhysicalPlan({
        ...input,
        inspection: {
          ...inspection,
          addresses: addresses.map((item) =>
            item.kind === "bundled" && item.path === leaf
              ? { ...item, ownerAddress: contractPath }
              : item,
          ),
        },
      }),
    /lacks its exact nearest archive owner/,
  );
});
