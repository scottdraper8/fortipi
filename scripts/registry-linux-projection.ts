import assert from "node:assert/strict";
import type { RuntimeArchiveSource, RuntimeClosure, RuntimeContext } from "./runtime-closure.ts";

const profile = Object.freeze({ os: "linux", cpu: "x64", libc: "glibc" } as const);
const axes = ["os", "cpu", "libc"] as const;
type Axis = (typeof axes)[number];

// Only the positive selector vocabulary reviewed in the current lock is supported.
const selectors: Record<Axis, ReadonlySet<string>> = {
  os: new Set([
    "aix",
    "android",
    "darwin",
    "freebsd",
    "linux",
    "netbsd",
    "openbsd",
    "openharmony",
    "sunos",
    "win32",
  ]),
  cpu: new Set([
    "arm",
    "arm64",
    "ia32",
    "loong64",
    "mips64el",
    "ppc64",
    "riscv64",
    "s390x",
    "wasm32",
    "x64",
  ]),
  libc: new Set(["glibc", "musl"]),
};
const maxRows = 8192;
const maxOwners = 32;
const maxEdgesPerMap = 512;
const maxEdges = 32_768;
const maxContextLength = 4096;
const sharpBinding = "@img/sharp-linux-x64";
const sharpLibvips = "@img/sharp-libvips-linux-x64";
const cliPlatformNames = [
  "@esbuild/linux-x64",
  "@cloudflare/workerd-linux-64",
  sharpBinding,
  sharpLibvips,
];

type ArchiveIdentity = Readonly<
  Pick<
    RuntimeArchiveSource,
    "id" | "name" | "version" | "integrity" | "archiveSha256" | "manifestSha256" | "externalNative"
  >
>;
type SourceArchive = ArchiveIdentity & Pick<RuntimeArchiveSource, "platform">;
type SelectionSource = Pick<RuntimeClosure, "owners" | "contexts"> & {
  readonly archives: readonly SourceArchive[];
};
interface Edge {
  readonly dependency: string;
  readonly target: string;
  readonly optional: boolean;
}
interface Node {
  readonly archive: SourceArchive;
  readonly mismatches: readonly Axis[];
  readonly edges: ReadonlyMap<string, Edge>;
}
interface Frontier {
  readonly parent: string;
  readonly dependency: string;
  readonly target: string;
  readonly mismatches: readonly Axis[];
}

/** A single source owner's logical expectation, not an installed tree or authorization. */
export interface RegistryLinuxSelection {
  readonly sourceName: string;
  readonly profile: typeof profile;
  readonly roots: Readonly<Record<string, string>>;
  readonly retainedContexts: Readonly<Record<string, ArchiveIdentity>>;
  /** Unique direct targets of cut frontiers, not the whole omitted subtree. */
  readonly prunedContexts: readonly string[];
  readonly unreachableContexts: readonly string[];
  readonly prunedFrontiers: readonly Frontier[];
  readonly sharp: readonly {
    readonly parent: string;
    readonly binding: string;
    readonly libvips: string;
  }[];
}

function uniqueIndex<T>(rows: readonly T[], keyOf: (row: T) => string, label: string) {
  const index = new Map(rows.map((row) => [keyOf(row), row]));
  assert.equal(index.size, rows.length, `Duplicate registry Linux ${label}`);
  return index;
}

/** Selector comparison only; callers authenticate and bind the source archive. */
export function registryLinuxMismatches({ platform, id }: SourceArchive): readonly Axis[] {
  if (platform === null) return [];
  return axes.filter((axis) => {
    const values = platform?.[axis];
    const supported = selectors[axis];
    assert.ok(
      Array.isArray(values) && values.length <= supported.size,
      `Unsupported registry Linux ${axis} selectors: ${id}`,
    );
    const seen = new Set<string>();
    for (const value of values) {
      assert.ok(
        supported.has(value) && !seen.has(value),
        `Unsupported registry Linux ${axis} selector: ${id}`,
      );
      seen.add(value);
    }
    return seen.size > 0 && !seen.has(profile[axis]);
  });
}

function archiveIdentity({
  id,
  name,
  version,
  integrity,
  archiveSha256,
  manifestSha256,
  externalNative,
}: SourceArchive): ArchiveIdentity {
  return { id, name, version, integrity, archiveSha256, manifestSha256, externalNative };
}

function assertArchive(key: string, archive: SourceArchive): void {
  assert.ok(
    archive.id === key.split("(", 1)[0] &&
      archive.id === `${archive.name}@${archive.version}` &&
      typeof archive.integrity === "string" &&
      /^sha512-[A-Za-z0-9+/]{86}==$/.test(archive.integrity) &&
      typeof archive.archiveSha256 === "string" &&
      /^[a-f0-9]{64}$/.test(archive.archiveSha256) &&
      typeof archive.manifestSha256 === "string" &&
      /^[a-f0-9]{64}$/.test(archive.manifestSha256),
    `Invalid reviewed registry Linux archive identity: ${key}`,
  );
}

function* boundedEntries(map: Readonly<Record<string, string>>) {
  let count = 0;
  for (const name in map) {
    if (!Object.hasOwn(map, name)) continue;
    assert.ok(++count <= maxEdgesPerMap, "Registry Linux per-map edge bound exceeded");
    const value = map[name];
    assert.ok(typeof value === "string", "Invalid registry Linux edge reference");
    yield [name, value] as const;
  }
}

function effectiveEdges(context: RuntimeContext, countEdge: () => void): ReadonlyMap<string, Edge> {
  const edges = new Map<string, Edge>();
  for (const optional of [true, false]) {
    const references = optional ? context.optionalDependencies : context.dependencies;
    for (const [dependency, reference] of boundedEntries(references)) {
      countEdge();
      if (!edges.has(dependency)) {
        assert.ok(
          reference.length > 0 && dependency.length + reference.length < maxContextLength,
          "Invalid registry Linux edge reference",
        );
        edges.set(dependency, { dependency, target: `${dependency}@${reference}`, optional });
      }
    }
  }
  return edges;
}

function sharpAnchors(
  parent: string,
  getNode: (key: string) => Node,
  retained: ReadonlySet<string>,
) {
  const sharp = getNode(parent);
  function directAnchor(name: string): string {
    const edge = sharp.edges.get(name);
    assert.ok(
      edge?.optional && retained.has(edge.target),
      `Missing retained Sharp direct optional: ${parent} -> ${name}`,
    );
    const { archive } = getNode(edge.target);
    assert.ok(
      archive.name === name &&
        axes.every((axis) => archive.platform?.[axis].includes(profile[axis])),
      `Sharp anchor lacks explicit Linux x64 glibc selectors: ${edge.target}`,
    );
    return edge.target;
  }
  const binding = directAnchor(sharpBinding);
  const libvips = directAnchor(sharpLibvips);
  const edge = getNode(binding).edges.get(sharpLibvips);
  assert.ok(
    edge?.optional && edge.target === libvips,
    `Sharp binding lacks exact libvips optional edge: ${binding} -> ${libvips}`,
  );
  return { parent, binding, libvips };
}

/** Pure fixture projection. This does not authenticate the source or mint any authority. */
export function projectRegistryLinuxSelection(
  source: SelectionSource,
  sourceName: string,
  extraRoots: Readonly<Record<string, string>> = {},
): RegistryLinuxSelection {
  assert.ok(
    source.contexts.length <= maxRows &&
      source.archives.length <= maxRows &&
      source.owners.length <= maxOwners,
    "Registry Linux source row bound exceeded",
  );
  const owner = uniqueIndex(source.owners, (row) => row.sourceName, "owner").get(sourceName);
  assert.ok(owner, "Unknown registry Linux source owner");
  assert.ok(owner.contexts.length <= maxRows, "Registry Linux owner inventory bound exceeded");
  const listed = new Set(owner.contexts);
  assert.equal(listed.size, owner.contexts.length, "Duplicate registry Linux owner context");

  const contexts = uniqueIndex(source.contexts, (row) => row.key, "context");
  const archives = uniqueIndex(source.archives, (row) => row.id, "archive");
  const roots = new Map(boundedEntries(owner.roots));
  const pending = new Set(roots.values());
  const graph = new Map<string, Node>();
  let edges = roots.size;
  // Validate the owner's entire effective source graph before applying the target policy.
  for (const key of pending) {
    assert.ok(
      typeof key === "string" && key.length <= maxContextLength,
      "Invalid registry Linux context key",
    );
    assert.ok(listed.has(key), `Missing registry Linux owner context: ${key}`);
    const context = contexts.get(key);
    assert.ok(context, `Missing registry Linux source context: ${key}`);
    const archive = archives.get(context.archiveId);
    assert.ok(archive, `Missing reviewed registry Linux archive: ${key}`);
    assertArchive(key, archive);
    const effective = effectiveEdges(context, () => {
      assert.ok(++edges <= maxEdges, "Registry Linux source edge bound exceeded");
    });
    graph.set(key, { archive, mismatches: registryLinuxMismatches(archive), edges: effective });
    for (const edge of effective.values()) pending.add(edge.target);
  }
  assert.equal(graph.size, listed.size, "Extra registry Linux owner contexts");

  function getNode(key: string): Node {
    const node = graph.get(key);
    assert.ok(node, `Missing validated registry Linux context: ${key}`);
    return node;
  }
  for (const [name, key] of boundedEntries(extraRoots)) {
    const prior = roots.get(name);
    assert.ok(prior === undefined || prior === key, `Conflicting registry Linux root: ${name}`);
    roots.set(name, key);
  }
  for (const [name, key] of roots) {
    const node = getNode(key);
    assert.equal(node.archive.name, name, `Invalid registry Linux source root: ${name}`);
    assert.ok(!node.mismatches.length, `Incompatible registry Linux source root: ${key}`);
  }

  const retained = new Set(roots.values());
  const frontiers: Frontier[] = [];
  for (const parent of retained) {
    for (const { dependency, target, optional } of getNode(parent).edges.values()) {
      const { mismatches } = getNode(target);
      if (!mismatches.length) retained.add(target);
      else {
        assert.ok(optional, `Incompatible required registry Linux edge: ${parent} -> ${target}`);
        frontiers.push({ parent, dependency, target, mismatches });
      }
    }
  }

  const retainedKeys = [...retained].sort();
  return {
    sourceName,
    profile,
    roots: Object.fromEntries(roots),
    retainedContexts: Object.fromEntries(
      retainedKeys.map((key) => [key, archiveIdentity(getNode(key).archive)]),
    ),
    prunedContexts: [...new Set(frontiers.map(({ target }) => target))].sort(),
    unreachableContexts: [...listed].filter((key) => !retained.has(key)).sort(),
    prunedFrontiers: frontiers.sort(
      (a, b) =>
        a.parent.localeCompare(b.parent, "en") || a.dependency.localeCompare(b.dependency, "en"),
    ),
    sharp: retainedKeys
      .filter((key) => getNode(key).archive.name === "sharp")
      .map((key) => sharpAnchors(key, getNode, retained)),
  };
}

/** Checks membership in the exact CLI platform slice, without authenticating the source. */
export function assertRegistryLinuxCliPlatformContext(
  source: SelectionSource,
  sourceName: string,
  contextKey: string,
): void {
  assert.equal(sourceName, "fortipi-cli", "Expected the registry Linux CLI source owner");
  const selection = projectRegistryLinuxSelection(source, sourceName);
  const platforms = new Map(source.archives.map(({ id, platform }) => [id, platform]));
  const remaining = new Set(cliPlatformNames);
  const selected = new Map<string, string>();
  for (const [key, { id, name }] of Object.entries(selection.retainedContexts)) {
    const platform = platforms.get(id);
    if (!platform) continue;
    assert.ok(
      remaining.delete(name) &&
        platform.os.includes(profile.os) &&
        platform.cpu.includes(profile.cpu),
      `Unexpected retained CLI platform context: ${key}`,
    );
    selected.set(name, key);
  }
  assert.equal(remaining.size, 0, "Missing retained CLI platform contexts");
  const [sharp] = selection.sharp;
  assert.ok(
    selection.sharp.length === 1 &&
      sharp?.binding === selected.get(sharpBinding) &&
      sharp?.libvips === selected.get(sharpLibvips),
    "Expected exact retained CLI Sharp platform anchors",
  );
  assert.ok(
    [...selected.values()].includes(contextKey),
    "Expected a retained Linux CLI platform archive context",
  );
}
