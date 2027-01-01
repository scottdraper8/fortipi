import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { isDeepStrictEqual } from "node:util";
import { assetPath } from "../packages/fortipi-cli/src/asset-manifest.ts";
import { canonicalJson } from "../packages/fortipi-contract/src/canonical-json.ts";
import { patchStatus } from "./dependency-patches.ts";
import {
  type AuthenticatedRegistryCandidateIdentity,
  projectRegistryOwnerClosure,
  type RegistryOwnerCoordinates,
  type RegistryOwnerProjection,
} from "./registry-owner-closure.ts";
import {
  assertTrustedRuntimeClosure,
  isReviewedRuntimeSdkMember,
  packedMode,
  type RuntimeArchiveSource,
  type RuntimeClosure,
  type RuntimeFileRecord,
  runtimeClosureDigest,
  runtimeFileTotal,
  runtimePathIsConveyable,
} from "./runtime-closure.ts";

export const registryConveyancePath = "supply-chain/runtime-conveyance.json";
export const registryConveyanceMaxBytes = 32_000_000;

type File = Readonly<RuntimeFileRecord>;
type Pack = RegistryOwnerCoordinates["packages"][number] & { readonly entries: readonly File[] };
interface ConveyanceCandidate extends RegistryOwnerCoordinates {
  readonly files: readonly File[];
  readonly packages: readonly Pack[];
}
/** Both inventories must come from the same upstream candidate authentication as its identity. */
export interface AuthenticatedRegistryConveyanceCandidate
  extends AuthenticatedRegistryCandidateIdentity {
  readonly candidate: ConveyanceCandidate;
}
type Address = { path: string; context: string };
type Dict = Record<string, unknown>;
const sha256 = (bytes: Uint8Array | string) => createHash("sha256").update(bytes).digest("hex");
const byPath = (a: { path: string }, b: { path: string }) => a.path.localeCompare(b.path, "en");

function closed(value: unknown, fields: readonly string[], label: string): Dict {
  assert.ok(value && typeof value === "object" && !Array.isArray(value), `Invalid ${label}`);
  assert.ok(
    Object.keys(value).length === fields.length && fields.every((key) => Object.hasOwn(value, key)),
    `Unexpected ${label} fields`,
  );
  return value as Dict;
}
function rows(value: unknown, maximum: number, label: string): unknown[] {
  assert.ok(Array.isArray(value) && value.length <= maximum, `Invalid ${label} count`);
  return value;
}
function path(value: unknown): string {
  assert.ok(
    typeof value === "string" && value.length <= 4096 && assetPath(value),
    "Invalid conveyance path",
  );
  return value;
}
function exact(actual: unknown, expected: unknown, label: string): void {
  assert.ok(isDeepStrictEqual(actual, expected), `${label} differs`);
}

function bindReceipt(bytes: Uint8Array, files: readonly File[]) {
  assert.ok(
    bytes.byteLength > 0 && bytes.byteLength <= registryConveyanceMaxBytes,
    "Conveyance byte bound",
  );
  const matches = files.filter((file) => file.path.toLowerCase() === registryConveyancePath);
  const [file] = matches;
  assert.ok(
    matches.length === 1 &&
      file?.path === registryConveyancePath &&
      file.mode === 0o600 &&
      file.size === bytes.byteLength,
    "Candidate conveyance file record differs",
  );
  const snapshot = Buffer.from(bytes);
  const receiptSha256 = sha256(snapshot);
  assert.equal(receiptSha256, file.sha256, "Candidate conveyance SHA256 differs");
  const parsed: unknown = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(snapshot));
  assert.ok(
    snapshot.equals(Buffer.from(`${canonicalJson(parsed)}\n`)),
    "Noncanonical conveyance JSON",
  );
  const receipt = closed(parsed, ["schemaVersion", "packages"], "conveyance envelope");
  assert.equal(receipt.schemaVersion, 1, "Unsupported conveyance envelope");
  return { receipt, receiptSha256 };
}

function compareOwner(
  row: Dict,
  pack: Pack,
  graph: RegistryOwnerProjection["owners"][string],
  sourceOwner: RuntimeClosure["owners"][number],
  closure: RuntimeClosure,
  closureSha256: string,
  sources: ReadonlyMap<
    string,
    { archive: RuntimeArchiveSource; members: ReadonlyMap<string, File> }
  >,
) {
  const { sourceName } = sourceOwner;
  const { sourceCommit } = closure;
  const info = closed(
    row.conveyance,
    [
      "schemaVersion",
      "sourceName",
      "sourceCommit",
      "closureSha256",
      "planSha256",
      "licensePolicySha256",
      "rootLicenseSha256",
      "components",
      "external",
      "permittedBlockedFiles",
    ],
    "owner conveyance",
  );
  assert.equal(info.schemaVersion, 1, "Unsupported owner conveyance");
  assert.equal(info.sourceName, sourceName, "Conveyance owner differs");
  assert.equal(info.sourceCommit, sourceCommit, "Conveyance source differs");
  assert.equal(info.closureSha256, closureSha256, "Conveyance closure differs");
  assert.equal(
    info.licensePolicySha256,
    closure.inputs.licensePolicySha256,
    "Conveyance license policy differs",
  );
  assert.equal(
    info.rootLicenseSha256,
    closure.inputs.rootLicenseSha256,
    "Conveyance root license differs",
  );

  const packMembers = new Map<string, File>();
  const seenPaths = new Set<string>();
  for (const file of pack.entries) {
    if (!file.path.startsWith("node_modules/")) continue;
    const key = path(file.path).toLowerCase();
    assert.ok(!seenPaths.has(key), "Duplicate candidate dependency member");
    seenPaths.add(key);
    packMembers.set(file.path, file);
  }
  const dependencyCount = packMembers.size;
  const owned = new Map(Object.entries(graph.contexts));
  const placed = new Map<string, Address>();
  const represented = new Set<string>();
  const components = new Set<string>();
  const files: RuntimeFileRecord[] = [];
  const blocked = new Set<string>();
  const manifests = new Set<string>();
  for (const value of rows(info.components, owned.size, "conveyance component")) {
    // License texts and attribution are retained evidence, not requalified by this dependency join.
    const component = closed(
      value,
      [
        "archiveId",
        "license",
        "integrity",
        "archiveSha256",
        "manifestSha256",
        "licenses",
        "attribution",
        "obligations",
        "changeStatus",
        "patch",
        "addresses",
        "files",
      ],
      "conveyance component",
    );
    const id = component.archiveId;
    assert.ok(
      typeof id === "string" && !components.has(id),
      "Duplicate or invalid conveyance archive",
    );
    const source = sources.get(id);
    assert.ok(source, "Missing reviewed conveyance archive");
    const { archive, members } = source;
    assert.ok(
      !archive.externalNative && !archive.nativeFiles.length && archive.manifest,
      "Non-bundleable reviewed archive",
    );
    const manifest = archive.manifest;
    for (const key of ["integrity", "archiveSha256", "manifestSha256"] as const)
      assert.equal(component[key], archive[key], `Conveyance ${key} differs`);
    exact(component.patch, archive.patch, "Conveyance patch");
    assert.equal(
      component.changeStatus,
      patchStatus(archive.patch ?? undefined),
      "Conveyance changeStatus differs",
    );
    components.add(id);

    const addresses = new Map<string, Address>();
    for (const entry of rows(component.addresses, dependencyCount, "conveyance address")) {
      const binding = closed(entry, ["path", "context"], "conveyance address");
      const address = path(binding.path);
      const context = binding.context;
      assert.ok(
        typeof context === "string" && owned.get(context)?.archive.id === id,
        "Conveyance context is not owned by this package/archive",
      );
      assert.ok(!placed.has(address), "Duplicate conveyance address");
      const expected = { path: address, context };
      placed.set(address, expected);
      addresses.set(address, expected);
      represented.add(context);
    }
    assert.ok(addresses.size > 0, "Conveyance component has no address");
    for (const entry of rows(component.files, packMembers.size, "conveyance member")) {
      const member = closed(
        entry,
        ["path", "size", "mode", "sha256", "context", "archivePath"],
        "conveyance member",
      );
      const filePath = path(member.path);
      const local = path(member.archivePath);
      const prefix = filePath.slice(0, -(local.length + 1));
      const address = addresses.get(prefix);
      assert.ok(
        address &&
          member.context === address.context &&
          filePath === `${address.path}/${local}` &&
          !local.split("/").includes("node_modules"),
        "Conveyance member address differs",
      );
      const original = members.get(local);
      assert.ok(original, "Conveyance member is absent from reviewed source");
      const { size, sha256 } = original;
      const mode = packedMode(original, manifest);
      const file = { path: filePath, size, mode, sha256 };
      exact(
        member,
        { ...file, context: address.context, archivePath: local },
        "Reviewed conveyance member",
      );
      exact(packMembers.get(filePath), file, "Candidate dependency member");
      packMembers.delete(filePath);
      files.push(file);
      if (local === "package.json") {
        const patch = archive.patch?.files[local];
        if (patch)
          assert.equal(
            patch.originalSha256,
            archive.manifestSha256,
            "Conveyed manifest patch origin differs",
          );
        assert.equal(
          sha256,
          patch?.patchedSha256 ?? archive.manifestSha256,
          "Conveyed manifest identity differs",
        );
        manifests.add(address.path);
      }
      if (!runtimePathIsConveyable(filePath)) {
        assert.ok(
          sourceName === "fortipi-cli" &&
            address.path === "node_modules/@anthropic-ai/sdk" &&
            address.context === "@anthropic-ai/sdk@0.129.0(zod@4.6.7)" &&
            isReviewedRuntimeSdkMember(archive, local),
          "Blocked conveyance member is not the reviewed CLI SDK exception",
        );
        blocked.add(filePath);
      }
    }
  }
  assert.equal(packMembers.size, 0, "Unrepresented candidate dependency members");
  assert.equal(manifests.size, placed.size, "Conveyance address lacks an exact manifest member");

  const top = new Map<string, string>();
  for (const { path, context } of placed.values()) {
    const { name } = owned.get(context)!.archive;
    const root = `node_modules/${name}`;
    if (path === root) {
      top.set(name, context);
      continue;
    }
    const parent = path.endsWith(`/${root}`) && placed.get(path.slice(0, -(root.length + 1)));
    assert.ok(parent, "Noncanonical owner-relative conveyance address");
    const node = owned.get(parent.context);
    assert.ok(node, "Missing source context for conveyance parent");
    const { required, optional } = node;
    // The producer overlays optional dependencies on required dependencies for direct edges.
    const direct = Object.hasOwn(optional, name)
      ? optional[name]
      : Object.hasOwn(required, name)
        ? required[name]
        : undefined;
    if (direct !== undefined)
      assert.equal(context, direct, "Conveyance nested context differs from parent direct edge");
  }
  for (const [name, context] of Object.entries(graph.roots)) {
    const bundled = !owned.get(context)!.archive.externalNative;
    assert.equal(top.get(name), bundled ? context : undefined, "Conveyance root context differs");
  }
  // Hoisted pure-JS descendants of external subtrees may also be top-level anchors.
  // This checks logical coverage without resolving an installed or nearest physical address.
  const reached = new Set<string>();
  const pending = [...top.values()];
  for (const context of pending) {
    if (reached.has(context)) continue;
    const node = owned.get(context);
    assert.ok(node, "Missing source context for conveyance");
    if (node.archive.externalNative) continue;
    assert.ok(represented.has(context), "Missing bundled source context");
    reached.add(context);
    pending.push(...Object.values({ ...node.required, ...node.optional }));
  }
  assert.equal(reached.size, represented.size, "Bundled context lacks a source anchor");

  const externalNative = new Map<string, string>();
  const external = [];
  for (const context of sourceOwner.contexts) {
    const { id: archiveId, name, version, externalNative: native } = owned.get(context)!.archive;
    if (native) {
      assert.equal(
        externalNative.get(name) ?? version,
        version,
        "Conflicting external native versions",
      );
      externalNative.set(name, version);
    }
    if (!represented.has(context))
      external.push({
        context,
        archiveId,
        reason: native ? ("native" as const) : ("outside-bundled-reachability" as const),
      });
  }
  exact(info.external, external, "Conveyance external complement");
  files.sort(byPath);
  const permittedBlockedFiles = files.filter((file) => blocked.has(file.path));
  exact(info.permittedBlockedFiles, permittedBlockedFiles, "Conveyance SDK permissions");

  // The producer hashes JSON.stringify(plan) in createRuntimeBundle field order,
  // not canonicalJson. Rebuild only the serialized data, never a trusted plan.
  const addresses = [...placed.values()].sort(byPath);
  const planSha256 = sha256(
    JSON.stringify({
      schemaVersion: 1,
      publicationReady: false,
      sourceName,
      sourceCommit,
      closureSha256,
      files,
      totalBytes: runtimeFileTotal(files),
      addresses,
      externalNative: Object.fromEntries(
        [...externalNative].sort(([a], [b]) => a.localeCompare(b, "en")),
      ),
      blockedConveyancePaths: permittedBlockedFiles.map((file) => file.path),
    }),
  );
  assert.equal(info.planSha256, planSha256, "Conveyance producer plan SHA256 differs");
  return {
    sourceName,
    packageName: pack.name,
    planSha256,
    addresses,
    files,
    external,
    permittedBlockedFiles,
  };
}

/** Pure comparison over supplied records. A matching fixture does not authenticate its inputs. */
export function compareRegistryOwnerConveyance(
  candidate: ConveyanceCandidate,
  closure: RuntimeClosure,
  bytes: Uint8Array,
) {
  const { receipt, receiptSha256 } = bindReceipt(bytes, candidate.files);
  const graph = projectRegistryOwnerClosure(candidate, closure, { kind: "combined" });
  const closureSha256 = runtimeClosureDigest(closure);
  const byOwner = new Map(closure.owners.map((owner) => [owner.sourceName, owner]));
  const packs = new Map(candidate.packages.map((pack) => [pack.sourceName, pack]));
  const sources = new Map(
    closure.archives.map((archive) => [
      archive.id,
      {
        archive,
        members: new Map(archive.files.map((file) => [file.path, file])),
      },
    ]),
  );
  const owners = rows(receipt.packages, byOwner.size, "conveyance owner").map((entry) => {
    const row = closed(entry, ["package", "conveyance", "files", "texts"], "conveyance owner row");
    assert.ok(typeof row.package === "string", "Invalid conveyance owner name");
    const owner = byOwner.get(row.package);
    assert.ok(owner, "Duplicate or unexpected conveyance owner");
    byOwner.delete(row.package);
    const pack = packs.get(row.package)!;
    return compareOwner(
      row,
      pack,
      graph.owners[pack.name]!,
      owner,
      closure,
      closureSha256,
      sources,
    );
  });
  assert.equal(byOwner.size, 0, "Missing conveyance owner");
  return { sourceCommit: closure.sourceCommit, closureSha256, receiptSha256, owners };
}

/** Production boundary: neither this join nor a retained receipt can mint source/candidate authority. */
export function verifyRegistryOwnerConveyance(
  authenticated: AuthenticatedRegistryConveyanceCandidate,
  closure: RuntimeClosure,
  bytes: Uint8Array,
) {
  assertTrustedRuntimeClosure(closure);
  assert.match(authenticated.hash, /^[a-f0-9]{64}$/, "Invalid authenticated candidate identity");
  return {
    candidateSha256: authenticated.hash,
    ...compareRegistryOwnerConveyance(authenticated.candidate, closure, bytes),
  };
}
