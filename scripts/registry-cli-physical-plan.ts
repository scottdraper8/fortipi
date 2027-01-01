import assert from "node:assert/strict";
import { createRequire } from "node:module";
import {
  assertRegistryLinuxCliPlatformContext,
  projectRegistryLinuxSelection,
  registryLinuxMismatches,
} from "./registry-linux-projection.ts";
import type { RegistryNpmAddress, RegistryNpmInspection } from "./registry-npm-lock.ts";
import {
  type AuthenticatedRegistryCandidateIdentity,
  projectRegistryOwnerClosure,
  type RegistryOwnerProjection,
} from "./registry-owner-closure.ts";
import type { verifyRegistryOwnerConveyance } from "./registry-owner-conveyance.ts";
import {
  assertTrustedRuntimeClosure,
  type RuntimeClosure,
  type readRegistryLinuxCliPlatformPeers,
  runtimeClosureDigest,
} from "./runtime-closure.ts";
import { type CandidatePackage, sha256 } from "./verify-release-gates.ts";

const cli = "fortipi-cli";
const modules = "node_modules/";
const nested = `/${modules}`;
const digest = /^[a-f0-9]{64}$/;
const packageName = /^(?:@[a-z0-9][a-z0-9._-]*\/)?[a-z0-9][a-z0-9._-]*$/;
const require = createRequire(import.meta.url);

function satisfies(version: string, range: string): boolean {
  const semver: { satisfies(version: string, range: string): boolean } = require("semver");
  return semver.satisfies(version, range);
}

type OwnedArchive = Readonly<
  Pick<CandidatePackage, "sourceName" | "name" | "version" | "sha256" | "integrity" | "entries">
>;
type PlatformPeers = Awaited<ReturnType<typeof readRegistryLinuxCliPlatformPeers>>;
type Conveyance = ReturnType<typeof verifyRegistryOwnerConveyance>;
type Graph = RegistryOwnerProjection["owners"][string];
type Selection = ReturnType<typeof projectRegistryLinuxSelection>;
type Frontier = Selection["prunedFrontiers"][number];

interface Inputs {
  readonly authenticated: Omit<AuthenticatedRegistryCandidateIdentity, "candidate"> & {
    readonly candidate: Omit<AuthenticatedRegistryCandidateIdentity["candidate"], "packages"> & {
      readonly packages: readonly OwnedArchive[];
    };
  };
  readonly closure: RuntimeClosure;
  readonly conveyance: Conveyance;
  readonly inspection: Pick<RegistryNpmInspection, "roots" | "addresses" | "lockSha256">;
  readonly platformPeers: readonly PlatformPeers[];
  /** Exact candidate pack root manifests from the original scoped cache inspection. */
  readonly packedManifests: Readonly<Record<string, Uint8Array>>;
}
interface Owner {
  readonly pack: OwnedArchive;
  readonly graph: Graph;
  readonly selection: Selection;
  readonly bundles: ReadonlyMap<string, string>;
  readonly rootCuts: readonly Frontier[];
  readonly frontiers: ReadonlyMap<string, ReadonlyMap<string, Frontier>>;
}
interface Scope {
  readonly owner: Owner;
  readonly ownerAddress: string;
}
interface Placement {
  readonly address: RegistryNpmAddress;
  readonly binding:
    | { readonly kind: "owned"; readonly sourceName: string }
    | {
        readonly kind: "context";
        readonly context: string;
        readonly archive: Graph["contexts"][string]["archive"];
      };
}
interface Cut extends Frontier {
  readonly parentAddress: string;
  readonly targetAddress: string | undefined;
}

/** Admitted lock placement for the logical target, not an installed inventory. */
export interface RegistryCliPhysicalPlan {
  readonly candidateSha256: string;
  readonly closureSha256: string;
  readonly sourceCommit: string;
  readonly lockSha256: string;
  readonly rootAddress: string;
  readonly profile: Selection["profile"];
  readonly retained: readonly Placement[];
  readonly lockOnly: readonly Placement[];
  readonly cuts: readonly Cut[];
}

interface Visit extends Scope {
  readonly path: string;
  readonly context: string;
  readonly node: Graph["contexts"][string];
}

function parent(path: string): string {
  const split = path.lastIndexOf(nested);
  return split < 0 ? "" : path.slice(0, split);
}

function own<T>(rows: Readonly<Record<string, T>>, key: string): T | undefined {
  return Object.hasOwn(rows, key) ? rows[key] : undefined;
}

function indexAddresses(addresses: readonly RegistryNpmAddress[]) {
  assert.ok(addresses.length <= 8192, "Registry CLI address bound exceeded");
  const byPath = new Map<string, RegistryNpmAddress>();
  for (const row of addresses) {
    const { path } = row;
    assert.ok(path.length <= 4096 && path.startsWith(modules), "Invalid registry CLI address");
    const names = path.slice(modules.length).split(nested);
    assert.ok(
      names.every(
        (name) => packageName.exec(name)?.[0] === name && name.split("/").at(-1) !== "node_modules",
      ) && names.at(-1) === (row.kind === "bundled" ? row.name : row.archive.name),
      "Invalid registry CLI address package",
    );
    assert.ok(!byPath.has(path), `Duplicate registry CLI address: ${path}`);
    byPath.set(path, row);
  }
  for (const [path, row] of byPath) {
    let ancestor = parent(path);
    assert.ok(!ancestor || byPath.has(ancestor), `Registry CLI address lacks its parent: ${path}`);
    if (row.kind !== "bundled") continue;
    while (ancestor && byPath.get(ancestor)?.kind === "bundled") ancestor = parent(ancestor);
    assert.ok(
      ancestor &&
        row.ownerAddress === ancestor &&
        row.bundlePath === path.slice(ancestor.length + 1),
      `Registry CLI bundle lacks its exact nearest archive owner: ${path}`,
    );
  }
  return byPath;
}

function withPlatformPeerManifests(
  closure: RuntimeClosure,
  selected: Selection,
  peers: readonly PlatformPeers[],
) {
  const byId = new Map(closure.archives.map((archive) => [archive.id, archive]));
  const selectedPlatforms = Object.entries(selected.retainedContexts).filter(
    ([, { id }]) => byId.get(id)?.platform,
  );
  const facts = new Map(peers.map((fact) => [fact.context, fact]));
  assert.ok(
    selectedPlatforms.length === 4 && peers.length === 4 && facts.size === 4,
    "Expected all four exact registry CLI platform peer inputs",
  );
  const manifests = new Map<string, Readonly<Record<string, unknown>>>();
  for (const [key, archive] of selectedPlatforms) {
    assertRegistryLinuxCliPlatformContext(closure, cli, key);
    const fact = facts.get(key);
    assert.ok(
      fact &&
        fact.sourceName === cli &&
        fact.sourceCommit === closure.sourceCommit &&
        fact.lockSha256 === closure.inputs.lockSha256 &&
        fact.reviewSha256 === closure.inputs.reviewSha256 &&
        fact.archiveId === archive.id &&
        fact.archiveSha256 === archive.archiveSha256 &&
        fact.manifestSha256 === archive.manifestSha256,
      `Registry CLI platform peer identity differs: ${key}`,
    );
    assert.deepEqual(
      fact.platform,
      byId.get(archive.id)?.platform,
      "Registry CLI peer selectors differ",
    );
    assert.ok(
      fact.peerDependencies &&
        typeof fact.peerDependencies === "object" &&
        !Array.isArray(fact.peerDependencies),
      `Missing registry CLI peer declarations: ${key}`,
    );
    const declarations = Object.entries(fact.peerDependencies);
    assert.ok(
      declarations.every(([, peer]) => typeof peer?.optional === "boolean"),
      `Invalid registry CLI peer optionality: ${key}`,
    );
    manifests.set(archive.id, {
      peerDependencies: Object.fromEntries(declarations.map(([name, peer]) => [name, peer.range])),
      peerDependenciesMeta: Object.fromEntries(
        declarations.map(([name, peer]) => [name, { optional: peer.optional }]),
      ),
    });
  }
  return closure.archives.map((archive) => {
    const manifest = manifests.get(archive.id);
    return manifest ? { ...archive, manifest } : archive;
  });
}

function packedDependencies(pack: OwnedArchive, bytes: Uint8Array | undefined) {
  const manifests = pack.entries.filter(({ path }) => path === "package.json");
  const [expected] = manifests;
  assert.ok(
    bytes &&
      bytes.byteLength > 0 &&
      bytes.byteLength <= 1_048_576 &&
      manifests.length === 1 &&
      expected?.size === bytes.byteLength &&
      expected.mode === 0o644 &&
      expected.sha256 === sha256(bytes),
    `Registry packed manifest differs: ${pack.name}`,
  );
  const manifest = JSON.parse(
    new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes),
  );
  assert.ok(manifest && manifest.name === pack.name && manifest.version === pack.version);
  assert.deepEqual(manifest.peerDependencies ?? {}, {}, "Unsupported owned root peers");
  const result = new Map<string, { version: string; optional: boolean }>();
  for (const [field, optional] of [
    ["dependencies", false],
    ["optionalDependencies", true],
  ] as const) {
    if (!Object.hasOwn(manifest, field)) continue;
    const declarations: unknown = manifest[field];
    assert.ok(declarations && typeof declarations === "object" && !Array.isArray(declarations));
    const pairs = Object.entries(declarations);
    assert.ok(pairs.length <= 512, "Registry packed dependency bound exceeded");
    for (const [name, version] of pairs) {
      assert.ok(packageName.exec(name)?.[0] === name && typeof version === "string");
      result.set(name, { version, optional });
    }
  }
  return result;
}

/** Pure comparison only. Structurally matching inputs and its output do not confer authority. */
export function compareRegistryCliPhysicalPlan({
  authenticated,
  closure,
  conveyance,
  inspection,
  platformPeers,
  packedManifests,
}: Inputs): RegistryCliPhysicalPlan {
  const { candidate, hash } = authenticated;
  const closureSha256 = runtimeClosureDigest(closure);
  assert.ok(
    digest.test(hash) &&
      conveyance.candidateSha256 === hash &&
      conveyance.sourceCommit === closure.sourceCommit &&
      conveyance.closureSha256 === closureSha256,
    "Registry CLI conveyance does not bind the candidate and source closure",
  );
  assert.match(inspection.lockSha256, digest, "Invalid admitted npm lock identity");
  const cliName = `@${candidate.scope}/${cli}`;
  const roots = Object.entries(inspection.roots);
  assert.ok(
    roots.length === 1 && roots[0]?.[0] === cliName && roots[0][1] === candidate.version,
    "Expected the single exact admitted CLI root",
  );
  const cliSelection = projectRegistryLinuxSelection(closure, cli);
  const archives = withPlatformPeerManifests(closure, cliSelection, platformPeers);
  const projection = projectRegistryOwnerClosure(
    candidate,
    { ...closure, archives },
    { kind: "single", root: cliName },
  );
  const packs = new Map(candidate.packages.map((pack) => [pack.name, pack]));
  const conveyed = new Map(conveyance.owners.map((row) => [row.sourceName, row]));
  assert.equal(conveyed.size, conveyance.owners.length, "Duplicate registry conveyance owner");
  const owners = new Map<string, Owner>();
  const archivesById = new Map(archives.map((archive) => [archive.id, archive]));
  assert.equal(Object.keys(packedManifests).length, Object.keys(projection.owners).length);
  for (const [name, graph] of Object.entries(projection.owners)) {
    const pack = packs.get(name);
    const row = pack && conveyed.get(pack.sourceName);
    assert.ok(
      pack && row?.packageName === name,
      `Missing exact registry conveyance owner: ${name}`,
    );
    const dependencies = packedDependencies(pack, own(packedManifests, name));
    assert.deepEqual(graph.ownedEdges.optional, {}, "Unsupported optional owned roots");
    assert.deepEqual(graph.ownedEdges.peer, {}, "Unsupported owned peer roots");
    for (const [owned, version] of Object.entries(graph.ownedEdges.required))
      assert.deepEqual(
        dependencies.get(owned),
        { version, optional: false },
        `Missing packed owned edge: ${owned}`,
      );
    const bundles = new Map(row.addresses.map(({ path, context }) => [path, context]));
    const externalContexts = new Map<string, string | null>();
    for (const { archiveId, context } of row.external) {
      assert.equal(
        own(graph.contexts, context)?.archive.id,
        archiveId,
        "Registry conveyance external context differs",
      );
      // An external row has no context label independent of its reviewed archive identity.
      externalContexts.set(archiveId, externalContexts.has(archiveId) ? null : context);
    }
    const extraRoots = new Map<string, string>();
    const rootCuts: Frontier[] = [];
    for (const dependency of Object.keys(graph.roots))
      assert.ok(dependencies.has(dependency), `Missing packed source root: ${dependency}`);
    for (const [local] of bundles) {
      if (!parent(local))
        assert.ok(
          dependencies.has(local.slice(modules.length)),
          `Missing packed bundle root: ${local}`,
        );
    }
    for (const [dependency, { version, optional }] of dependencies) {
      if (own(graph.ownedEdges.required, dependency)) continue;
      const bundling = bundles.get(`${modules}${dependency}`);
      const root = own(graph.roots, dependency);
      assert.ok(
        !bundling || !root || bundling === root,
        `Packed root conflicts with conveyed context: ${dependency}`,
      );
      const context = root ?? bundling ?? externalContexts.get(`${dependency}@${version}`);
      const node = context ? own(graph.contexts, context) : undefined;
      const archive = node && archivesById.get(node.archive.id);
      assert.ok(
        context && archive?.name === dependency && archive.version === version,
        `Unbound exact packed dependency: ${dependency}`,
      );
      const mismatches = registryLinuxMismatches(archive);
      if (mismatches.length) {
        assert.ok(optional && !root, `Incompatible required packed root: ${dependency}`);
        rootCuts.push({ parent: pack.sourceName, dependency, target: context, mismatches });
      } else if (!root) extraRoots.set(dependency, context);
    }
    const selection = projectRegistryLinuxSelection(
      closure,
      pack.sourceName,
      Object.fromEntries(extraRoots),
    );
    owners.set(name, {
      pack,
      selection,
      graph,
      rootCuts,
      frontiers: new Map(
        [...Map.groupBy(selection.prunedFrontiers, ({ parent }) => parent)].map(([key, cuts]) => [
          key,
          new Map(cuts.map((cut) => [cut.dependency, cut])),
        ]),
      ),
      bundles,
    });
  }

  const byPath = indexAddresses(inspection.addresses);
  function nearest(from: string, name: string): string | undefined {
    for (;;) {
      const path = `${from ? `${from}/` : ""}${modules}${name}`;
      if (byPath.has(path)) return path;
      if (!from) return undefined;
      from = parent(from);
    }
  }

  const retained = new Map<string, Placement>();
  const lockOnly = new Map<string, Placement>();
  const owned = new Map<string, Scope>();
  const retainedVisits: Visit[] = [];
  const omittedVisits: Visit[] = [];
  const queued = new Set<string>();
  const cuts: Cut[] = [];
  function bindContext(scope: Scope, context: string, path: string, omitted: boolean) {
    const { owner, ownerAddress } = scope;
    const node = own(owner.graph.contexts, context);
    const address = byPath.get(path);
    assert.ok(node && address, `Unknown registry CLI edge context: ${context}`);
    const { archive } = node;
    assert.ok(
      omitted || own(owner.selection.retainedContexts, context),
      `Incompatible retained registry CLI context: ${context}`,
    );
    if (address.kind === "bundled") {
      assert.ok(
        address.ownerAddress === ownerAddress &&
          owner.bundles.get(address.bundlePath) === context &&
          address.name === archive.name &&
          address.version === archive.version &&
          !archive.externalNative,
        `Nearest registry CLI bundle context differs: ${path} -> ${context}`,
      );
    } else {
      assert.ok(
        address.archive.name === archive.name &&
          address.archive.version === archive.version &&
          address.archive.sha256 === archive.archiveSha256 &&
          address.archive.integrity === archive.integrity,
        `Nearest registry CLI external context differs: ${path} -> ${context}`,
      );
    }
    const prior = retained.get(path) ?? lockOnly.get(path);
    assert.ok(
      !prior || (prior.binding.kind === "context" && prior.binding.context === context),
      `Registry CLI address conflates full contexts: ${path}`,
    );
    if (omitted && retained.has(path)) return;
    (omitted ? lockOnly : retained).set(path, {
      address,
      binding: { kind: "context", context, archive },
    });
    const key = `${ownerAddress}\n${path}`;
    if (queued.has(key)) return;
    queued.add(key);
    (omitted ? omittedVisits : retainedVisits).push({ owner, ownerAddress, path, context, node });
  }

  function bindOwner(name: string, path: string) {
    const owner = owners.get(name);
    const address = byPath.get(path);
    assert.ok(
      owner &&
        address?.kind === "external" &&
        address.archive.name === name &&
        address.archive.version === owner.pack.version &&
        address.archive.sha256 === owner.pack.sha256 &&
        address.archive.integrity === owner.pack.integrity,
      `Registry CLI owned archive differs: ${path}`,
    );
    if (owned.has(path)) return;
    assert.ok(
      !retained.has(path),
      `Registry CLI owned address also has a dependency context: ${path}`,
    );
    const scope = { owner, ownerAddress: path };
    owned.set(path, scope);
    retained.set(path, { address, binding: { kind: "owned", sourceName: owner.pack.sourceName } });
  }

  const rootAddress = `${modules}${cliName}`;
  const deferred: { scope: Scope; context: string; path: string }[] = [];
  bindOwner(cliName, rootAddress);
  for (const scope of owned.values()) {
    const { owner, ownerAddress } = scope;
    for (const name of Object.keys(owner.graph.ownedEdges.required)) {
      const path = nearest(ownerAddress, name);
      assert.ok(path, `Missing registry CLI owned edge: ${ownerAddress} -> ${name}`);
      bindOwner(name, path);
    }
    for (const [name, context] of Object.entries(owner.selection.roots)) {
      const path = nearest(ownerAddress, name);
      assert.ok(path, `Missing registry CLI source root: ${ownerAddress} -> ${context}`);
      bindContext(scope, context, path, false);
    }
    for (const cut of owner.rootCuts) {
      const resolved = nearest(ownerAddress, cut.dependency);
      cuts.push({ ...cut, parentAddress: ownerAddress, targetAddress: resolved });
      if (resolved) deferred.push({ scope, context: cut.target, path: resolved });
    }
  }

  for (const visit of retainedVisits) {
    const { path, owner, context, node } = visit;
    const frontiers = owner.frontiers.get(context);
    assert.equal(node.peers.kind, "verified", `Missing registry CLI manifest peers: ${context}`);
    for (const [name, target] of Object.entries({ ...node.required, ...node.optional })) {
      if (own(node.peers.declarations, name)) continue;
      const resolved = nearest(path, name);
      const cut = frontiers?.get(name);
      if (cut) {
        assert.equal(cut.target, target, "Registry CLI optional frontier target differs");
        cuts.push({ ...cut, parentAddress: path, targetAddress: resolved });
        if (resolved) deferred.push({ scope: visit, context: target, path: resolved });
        continue;
      }
      assert.ok(resolved, `Missing retained registry CLI edge: ${path} -> ${target}`);
      bindContext(visit, target, resolved, false);
    }
    const source = archivesById.get(node.archive.id);
    const ordinary = {
      ...(source?.manifest?.dependencies as object),
      ...(source?.manifest?.optionalDependencies as object),
    };
    for (const [name, peer] of Object.entries(node.peers.declarations)) {
      assert.ok(
        !Object.hasOwn(ordinary, name) &&
          (!source?.platform || peer.resolution.kind === "unresolved"),
        `Unsupported or unverified ordinary and peer overlap: ${context} -> ${name}`,
      );
      // Resolve the actual nearest package first; a peer-only local shadow is invalid.
      const resolved = nearest(path, name);
      assert.ok(
        !resolved || parent(resolved) !== path,
        `Local registry CLI peer shadow: ${path} -> ${name}`,
      );
      if (peer.resolution.kind === "unresolved") {
        assert.ok(peer.optional && !resolved, `Unbound registry CLI peer: ${path} -> ${name}`);
        continue;
      }
      const exact = peer.resolution.context;
      const target = own(owner.graph.contexts, exact);
      assert.ok(
        target && satisfies(target.archive.version, peer.range),
        `Registry CLI peer range differs: ${path} -> ${name}`,
      );
      const cut = frontiers?.get(name);
      if (cut) {
        assert.ok(
          peer.optional && cut.target === exact,
          `Incompatible or different registry CLI peer: ${path} -> ${name}`,
        );
        cuts.push({ ...cut, parentAddress: path, targetAddress: resolved });
        if (resolved) deferred.push({ scope: visit, context: exact, path: resolved });
      } else {
        assert.ok(resolved, `Missing resolved registry CLI peer: ${path} -> ${name}`);
        bindContext(visit, exact, resolved, false);
      }
    }
  }

  // A lock can describe a cut branch even when that branch will not be installed.
  // Follow only its exact source edges, without requiring any of the omitted rows.
  for (const { scope, context, path } of deferred) bindContext(scope, context, path, true);
  for (const visit of omittedVisits) {
    const { path, node } = visit;
    for (const [name, target] of Object.entries({ ...node.required, ...node.optional })) {
      const resolved = nearest(path, name);
      if (resolved) bindContext(visit, target, resolved, true);
    }
  }

  for (const [path, { owner }] of owned) {
    for (const [local, context] of owner.bundles) {
      if (!own(owner.selection.retainedContexts, context)) continue;
      const placement = retained.get(`${path}/${local}`);
      assert.ok(
        placement?.address.kind === "bundled" &&
          placement.address.ownerAddress === path &&
          placement.address.bundlePath === local &&
          placement.binding.kind === "context" &&
          placement.binding.context === context,
        `Missing retained registry CLI bundle placement: ${path}/${local}`,
      );
    }
  }
  for (const path of byPath.keys()) {
    assert.ok(retained.has(path) || lockOnly.has(path), `Unbound registry CLI address: ${path}`);
    assert.ok(
      !retained.has(path) || !parent(path) || retained.has(parent(path)),
      `Retained registry CLI address is inside an omitted branch: ${path}`,
    );
  }
  const sorted = (rows: ReadonlyMap<string, Placement>) =>
    [...rows.values()].sort((a, b) => a.address.path.localeCompare(b.address.path, "en"));
  return structuredClone({
    candidateSha256: hash,
    closureSha256,
    sourceCommit: closure.sourceCommit,
    lockSha256: inspection.lockSha256,
    rootAddress,
    profile: cliSelection.profile,
    retained: sorted(retained),
    lockOnly: sorted(lockOnly),
    cuts,
  });
}

/** The caller must supply authenticated conveyance and exact same-cache peers within the original inspection. */
export function deriveRegistryCliPhysicalPlan(input: Inputs) {
  assertTrustedRuntimeClosure(input.closure);
  return compareRegistryCliPhysicalPlan(input);
}
