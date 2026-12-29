import assert from "node:assert/strict";
import { isDeepStrictEqual } from "node:util";
import {
  assertTrustedRuntimeClosure,
  type RuntimeArchiveSource,
  type RuntimeClosure,
} from "./runtime-closure.ts";
import type { CandidateManifest, CandidatePackage } from "./verify-release-gates.ts";

type Edges = Readonly<Record<string, string>>;
type OwnedPackage = Readonly<Pick<CandidatePackage, "sourceName" | "name" | "version">>;
export interface RegistryOwnerCoordinates {
  readonly sourceCommit: string;
  readonly scope: string;
  readonly version: string;
  readonly hashes: Readonly<Pick<CandidateManifest["hashes"], "lock" | "toolchainPolicy">>;
  readonly packages: readonly OwnedPackage[];
}

/** The caller supplies this identity from prior candidate authentication, not a receipt or lock. */
export interface AuthenticatedRegistryCandidateIdentity {
  readonly candidate: RegistryOwnerCoordinates;
  readonly hash: string;
}

export type RegistryOwnerSelection =
  | { readonly kind: "single"; readonly root: string }
  | { readonly kind: "combined" };

type ArchiveIdentity = Readonly<
  Pick<
    RuntimeArchiveSource,
    "id" | "name" | "version" | "integrity" | "archiveSha256" | "manifestSha256" | "externalNative"
  >
>;
type ExternalSubtree = Readonly<RuntimeClosure["externalSubtrees"][number]>;
interface LogicalSource extends Pick<RuntimeClosure, "owners" | "contexts" | "externalSubtrees"> {
  readonly sourceCommit: string;
  readonly inputs: Readonly<Pick<RuntimeClosure["inputs"], "lockSha256" | "reviewSha256">>;
  readonly archives: readonly (ArchiveIdentity & Pick<RuntimeArchiveSource, "manifest">)[];
}

type ManifestPeers =
  | { readonly kind: "unavailable" }
  | { readonly kind: "verified"; readonly declarations: Readonly<Record<string, ManifestPeer>> };
interface ManifestPeer {
  readonly range: string;
  readonly optional: boolean;
  readonly resolution:
    | { readonly kind: "resolved"; readonly context: string }
    | { readonly kind: "unresolved" };
}
interface LogicalContext {
  readonly archive: ArchiveIdentity;
  readonly required: Edges;
  readonly optional: Edges;
  readonly peers: ManifestPeers;
  readonly transitivePeerDependencies: readonly string[];
  readonly externalSubtree: ExternalSubtree | null;
}
interface LogicalOwner {
  readonly ownedEdges: { readonly required: Edges; readonly optional: Edges; readonly peer: Edges };
  readonly roots: Edges;
  readonly contexts: Readonly<Record<string, LogicalContext>>;
}
/** Logical data only. Keys are scoped owners and complete source context keys, not addresses. */
export interface RegistryOwnerProjection {
  readonly scope: string;
  readonly version: string;
  readonly roots: Edges;
  readonly owners: Readonly<Record<string, LogicalOwner>>;
}

function uniqueIndex<T>(rows: readonly T[], keyOf: (row: T) => string, label: string) {
  const index = new Map(rows.map((row) => [keyOf(row), row]));
  assert.equal(index.size, rows.length, `Duplicate ${label}`);
  return index;
}

function contextEdges(references: Edges): Edges {
  return Object.fromEntries(
    Object.entries(references).map(([name, reference]) => [name, `${name}@${reference}`]),
  );
}

function manifestRecord(value: unknown, field: string): Readonly<Record<string, unknown>> {
  if (value === undefined) return {};
  assert.ok(
    value !== null && typeof value === "object" && !Array.isArray(value),
    `Invalid ${field}`,
  );
  return value as Readonly<Record<string, unknown>>;
}

function projectManifestPeers(
  manifest: RuntimeArchiveSource["manifest"],
  required: Edges,
  optional: Edges,
): ManifestPeers {
  if (manifest === null) return { kind: "unavailable" };
  const ranges = manifestRecord(manifest.peerDependencies, "peerDependencies");
  const metadata = manifestRecord(manifest.peerDependenciesMeta, "peerDependenciesMeta");
  const declarations = Object.entries(ranges).map(([name, range]): [string, ManifestPeer] => {
    assert.ok(typeof range === "string", `Invalid manifest peer range: ${name}`);
    const meta = manifestRecord(
      Object.hasOwn(metadata, name) ? metadata[name] : undefined,
      `peerDependenciesMeta for ${name}`,
    );
    assert.ok(
      meta.optional === undefined || typeof meta.optional === "boolean",
      `Invalid manifest peer optionality: ${name}`,
    );
    // Only the snapshot's direct edge can supply a binding, including the target's full context.
    const requiredTarget = Object.hasOwn(required, name) ? required[name] : undefined;
    const optionalTarget = Object.hasOwn(optional, name) ? optional[name] : undefined;
    assert.ok(
      requiredTarget === undefined ||
        optionalTarget === undefined ||
        requiredTarget === optionalTarget,
      `Conflicting snapshot peer bindings: ${name}`,
    );
    const context = requiredTarget ?? optionalTarget;
    return [
      name,
      {
        range,
        optional: meta.optional === true,
        resolution: context === undefined ? { kind: "unresolved" } : { kind: "resolved", context },
      },
    ];
  });
  return { kind: "verified", declarations: Object.fromEntries(declarations) };
}

/** Pure projection, including for synthetic inputs. Does not authenticate either argument. */
export function projectRegistryOwnerClosure(
  candidate: RegistryOwnerCoordinates,
  source: LogicalSource,
  selection: RegistryOwnerSelection,
): RegistryOwnerProjection {
  assert.equal(candidate.sourceCommit, source.sourceCommit, "Registry owner source differs");
  assert.equal(candidate.hashes.lock, source.inputs.lockSha256, "Registry owner lock differs");
  assert.equal(
    candidate.hashes.toolchainPolicy,
    source.inputs.reviewSha256,
    "Registry owner review differs",
  );
  const { scope, version } = candidate;
  const owners = uniqueIndex(source.owners, (owner) => owner.sourceName, "source owner");
  const packages = uniqueIndex(candidate.packages, (row) => row.sourceName, "candidate owner");
  assert.ok(
    owners.size === 5 && packages.size === owners.size,
    "Expected all five registry owners",
  );
  const aliases = new Map<string, RuntimeClosure["owners"][number]>();
  for (const [sourceName, owner] of owners) {
    const name = `@${scope}/${sourceName}`;
    const row = packages.get(sourceName);
    assert.ok(
      row?.name === name && row.version === version,
      "Registry owner scope/version differs",
    );
    aliases.set(name, owner);
  }
  const roots = selection.kind === "combined" ? [...aliases.keys()] : [selection.root];
  const contexts = uniqueIndex(source.contexts, (context) => context.key, "source context");
  const archives = uniqueIndex(source.archives, (archive) => archive.id, "reviewed archive");
  const external = uniqueIndex(source.externalSubtrees, (tree) => tree.context, "external subtree");
  const projected = new Map<string, LogicalOwner>();

  const pending = [...roots];
  for (const name of pending) {
    if (projected.has(name)) continue;
    const owner = aliases.get(name);
    assert.ok(owner, "Unknown scoped registry owner");
    const own = new Map<string, string>();
    for (const dependency of owner.ownDependencies) {
      const target = packages.get(dependency);
      assert.ok(target && !own.has(target.name), "Invalid source-owned dependency");
      own.set(target.name, target.version);
      pending.push(target.name);
    }

    const reachable = new Map<string, LogicalContext>();
    const keys = Object.values(owner.roots);
    for (const key of keys) {
      if (reachable.has(key)) continue;
      const node = contexts.get(key);
      assert.ok(node, "Missing source context");
      const archive = archives.get(node.archiveId);
      assert.ok(archive, "Missing reviewed archive");
      const { id, name, version, integrity, archiveSha256, manifestSha256, externalNative } =
        archive;
      const required = contextEdges(node.dependencies);
      const optional = contextEdges(node.optionalDependencies);
      const subtree = external.get(key);
      reachable.set(key, {
        archive: { id, name, version, integrity, archiveSha256, manifestSha256, externalNative },
        required,
        optional,
        peers: projectManifestPeers(archive.manifest, required, optional),
        transitivePeerDependencies: [...node.transitivePeerDependencies],
        externalSubtree: subtree ? structuredClone(subtree) : null,
      });
      keys.push(...Object.values(required), ...Object.values(optional));
    }
    const listed = new Set(owner.contexts);
    assert.ok(
      listed.size === owner.contexts.length &&
        listed.size === reachable.size &&
        [...reachable.keys()].every((key) => listed.has(key)),
      "Source owner context inventory differs from its roots",
    );
    projected.set(name, {
      ownedEdges: { required: Object.fromEntries(own), optional: {}, peer: {} },
      roots: { ...owner.roots },
      contexts: Object.fromEntries(reachable),
    });
  }
  return {
    scope,
    version,
    roots: Object.fromEntries(roots.map((name) => [name, version])),
    owners: Object.fromEntries(projected),
  };
}

/** Binds logical expectations only. Candidate/source acquisition and all installed claims are upstream or later gates. */
export function deriveRegistryOwnerClosure(
  authenticated: AuthenticatedRegistryCandidateIdentity,
  closure: RuntimeClosure,
  selection: RegistryOwnerSelection,
) {
  assertTrustedRuntimeClosure(closure);
  assert.match(authenticated.hash, /^[a-f0-9]{64}$/, "Invalid authenticated candidate identity");
  return {
    candidateSha256: authenticated.hash,
    sourceCommit: closure.sourceCommit,
    lockSha256: closure.inputs.lockSha256,
    reviewSha256: closure.inputs.reviewSha256,
    projection: projectRegistryOwnerClosure(authenticated.candidate, closure, selection),
  };
}

/** Compares complete logical graphs; platform omissions and physical resolution do not belong here. */
export function assertRegistryOwnerProjection(
  observed: RegistryOwnerProjection,
  expected: RegistryOwnerProjection,
): void {
  if (isDeepStrictEqual(observed, expected)) return;
  assert.ok(
    observed.scope === expected.scope && observed.version === expected.version,
    "Registry projection scope/version differs",
  );
  assert.ok(isDeepStrictEqual(observed.roots, expected.roots), "Registry projection roots differ");
  assert.equal(Object.keys(observed.owners).length, Object.keys(expected.owners).length);
  for (const [name, owner] of Object.entries(expected.owners)) {
    const actual = Object.hasOwn(observed.owners, name) ? observed.owners[name] : undefined;
    assert.ok(actual, `Missing reachable registry owner: ${name}`);
    assert.ok(
      isDeepStrictEqual(actual.ownedEdges, owner.ownedEdges),
      `Owned edges differ: ${name}`,
    );
    assert.ok(isDeepStrictEqual(actual.roots, owner.roots), `External roots differ: ${name}`);
    assert.ok(
      isDeepStrictEqual(actual.contexts, owner.contexts),
      `Reviewed contexts differ: ${name}`,
    );
  }
  assert.fail("Unexpected registry projection fields");
}
