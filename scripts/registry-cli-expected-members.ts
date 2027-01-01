import assert from "node:assert/strict";
import { assetPath } from "../packages/fortipi-cli/src/asset-manifest.ts";
import type { RegistryCliPhysicalPlan } from "./registry-cli-physical-plan.ts";
import type { ReviewedNpmArchive } from "./registry-npm-lock.ts";
import type { RuntimeFileRecord, readRegistryLinuxCliPlatformMembers } from "./runtime-closure.ts";
import { commitPattern, hashPattern, packageEntryPath, safePath } from "./verify-release-gates.ts";

type Placement = RegistryCliPhysicalPlan["retained"][number];
type File = Readonly<RuntimeFileRecord>;
type ArchiveIdentity = Pick<ReviewedNpmArchive, "name" | "version" | "sha256" | "integrity">;
type Custody = Pick<
  RegistryCliPhysicalPlan,
  "candidateSha256" | "closureSha256" | "sourceCommit" | "lockSha256"
>;
interface ExpectedCustody extends Custody {
  // Source pins for original archive facts, not the discovery npm lock digest.
  readonly runtimeLockSha256: string;
  readonly runtimeReviewSha256: string;
}
type OriginalRuntimeMembers = Pick<
  Awaited<ReturnType<typeof readRegistryLinuxCliPlatformMembers>>,
  | "sourceName"
  | "sourceCommit"
  | "lockSha256"
  | "reviewSha256"
  | "context"
  | "archiveId"
  | "archiveSha256"
  | "integrity"
  | "manifestSha256"
  | "files"
>;

/** One original inventory per retained outer address, even when the same archive occurs twice. */
export type RegistryCliOriginalArchive = Readonly<{ address: string; custody: Custody }> &
  (
    | {
        readonly kind: "owned";
        readonly archive: Readonly<
          ArchiveIdentity & {
            sourceName: string;
            manifestSha256: string;
            entries: readonly File[];
          }
        >;
      }
    | {
        readonly kind: "upstream";
        readonly archive: Readonly<
          Pick<ArchiveIdentity, "name" | "version"> & OriginalRuntimeMembers
        >;
      }
  );

interface Inputs {
  readonly plan: RegistryCliPhysicalPlan;
  readonly expected: ExpectedCustody;
  readonly inventories: readonly RegistryCliOriginalArchive[];
}

type ArchiveFacts = Readonly<ArchiveIdentity & { sourceName: string; manifestSha256: string }> &
  (
    | Readonly<{ kind: "owned" }>
    | Readonly<{ kind: "upstream"; context: string; archiveId: string }>
  );
interface Member extends File {
  readonly archiveAddress: string;
  readonly archivePath: string;
  readonly packageAddress: string;
}
interface PendingMember {
  readonly path: string;
  readonly folded: string;
  readonly archiveAddress: string;
  readonly packageAddress: string;
  readonly file: File;
}

const modules = "node_modules/";
const nested = `/${modules}`;
const maxAddresses = 8192;
const maxPath = 4096;
const maxComponentBytes = 255;
const maxArchiveFiles = 50_000;
const maxFiles = 100_000;
const MiB = 1024 * 1024;
const maxMemberBytes = 256 * MiB;
const maxArchiveBytes = 768 * MiB;
const maxBytes = 2048 * MiB;
const maxPathBytes = 32 * MiB;
const namePattern = /^(?:@[a-z0-9][a-z0-9._-]*\/)?[a-z0-9][a-z0-9._-]*$/;
const sriPattern = /^sha512-[A-Za-z0-9+/]{85}[AQgw]==$/;
const npmMetadata = /(?:^|\/)(?:\.bin|\.package-lock\.json)(?:\/|$)/i;
const custodyFields = ["candidateSha256", "closureSha256", "sourceCommit", "lockSha256"] as const;

function matches(pattern: RegExp, value: string) {
  return typeof value === "string" && pattern.exec(value)?.[0] === value;
}

function sameCustody(actual: Custody, expected: Custody) {
  return custodyFields.every((key) => actual[key] === expected[key]);
}

function parent(path: string) {
  const index = path.lastIndexOf(nested);
  return index < 0 ? "" : path.slice(0, index);
}

// The retained address and member path grammars admit only ASCII.
function boundedComponents(path: string) {
  return path.split("/").every((part) => part.length <= maxComponentBytes);
}

function indexPlan(plan: RegistryCliPhysicalPlan) {
  assert.ok(
    plan.retained.length > 0 && plan.retained.length + plan.lockOnly.length <= maxAddresses,
    "Registry CLI expected address bound exceeded",
  );
  const placements = new Map<string, { placement: Placement; retained: boolean }>();
  for (const group of ["retained", "lockOnly"] as const) {
    const retained = group === "retained";
    for (const placement of plan[group]) {
      const { address, binding } = placement;
      const { path } = address;
      assert.ok(
        typeof path === "string" &&
          path.length <= maxPath &&
          path.startsWith(modules) &&
          (address.kind === "external" || address.kind === "bundled") &&
          (binding.kind === "owned" || binding.kind === "context"),
        "Invalid registry CLI expected address",
      );
      const names = path.slice(modules.length).split(nested);
      const identity = address.kind === "external" ? address.archive : address;
      assert.ok(
        names.every(
          (name) => matches(namePattern, name) && name.split("/").at(-1) !== "node_modules",
        ) && names.at(-1) === identity.name,
        "Invalid registry CLI expected address package",
      );
      assert.ok(!placements.has(path), "Duplicate registry CLI expected address");
      assert.ok(
        binding.kind !== "owned" || (address.kind === "external" && retained),
        "Invalid owned archive placement",
      );
      if (retained) {
        assert.ok(assetPath(path), "Unsafe retained registry CLI address");
        assert.ok(boundedComponents(path), "Retained registry CLI address component bound");
      }
      placements.set(path, { placement, retained });
    }
  }
  const root = placements.get(plan.rootAddress);
  assert.ok(
    root?.retained &&
      !parent(plan.rootAddress) &&
      root.placement.address.kind === "external" &&
      root.placement.binding.kind === "owned" &&
      root.placement.binding.sourceName === "fortipi-cli" &&
      /^@[^/]+\/fortipi-cli$/.test(root.placement.address.archive.name),
    "Missing exact retained CLI root",
  );
  for (const [
    path,
    {
      placement: { address },
      retained,
    },
  ] of placements) {
    const ancestor = parent(path);
    const containing = placements.get(ancestor);
    assert.ok(
      !ancestor || (containing && (!retained || containing.retained)),
      "Invalid registry CLI parent placement",
    );
    if (address.kind !== "bundled") continue;
    const immediateParent = containing?.placement.address;
    const ownerAddress =
      immediateParent?.kind === "bundled" ? immediateParent.ownerAddress : immediateParent?.path;
    assert.ok(
      ownerAddress &&
        address.ownerAddress === ownerAddress &&
        address.bundlePath === path.slice(ownerAddress.length + 1),
      "Registry CLI bundle differs from its nearest outer archive",
    );
  }
  return placements;
}

function bindInventory(
  row: RegistryCliOriginalArchive,
  expected: ExpectedCustody,
  placement: Placement,
) {
  const { address, binding } = placement;
  const { archive, kind } = row;
  assert.ok(kind === "owned" || kind === "upstream", "Invalid registry CLI inventory kind");
  assert.ok(sameCustody(row.custody, expected), "Registry CLI inventory custody differs");
  assert.ok(address.kind === "external", "Inventory requires a retained outer archive");
  const { name, version, sha256, integrity } = address.archive;
  const { sourceName, manifestSha256 } = archive;
  assert.ok(
    name === archive.name &&
      version === archive.version &&
      sha256 === (row.kind === "owned" ? row.archive.sha256 : row.archive.archiveSha256) &&
      integrity === archive.integrity &&
      matches(hashPattern, sha256) &&
      matches(sriPattern, integrity) &&
      matches(hashPattern, manifestSha256),
    "Registry CLI inventory archive identity differs",
  );
  const identity = { name, version, sha256, integrity, sourceName, manifestSha256 };
  if (kind === "owned") {
    assert.ok(
      binding.kind === "owned" &&
        binding.sourceName === sourceName &&
        name.startsWith("@") &&
        name.split("/")[1] === sourceName,
      "Registry CLI owned inventory binding differs",
    );
    return { facts: { kind, ...identity } satisfies ArchiveFacts, files: archive.entries };
  }
  const original = row.archive;
  const { context, archiveId } = original;
  // The source owner on original runtime facts denotes the inspected CLI cohort, not a mount.
  assert.ok(
    binding.kind === "context" &&
      binding.context === context &&
      binding.archive.id === archiveId &&
      binding.archive.name === name &&
      binding.archive.version === version &&
      binding.archive.archiveSha256 === sha256 &&
      binding.archive.integrity === integrity &&
      binding.archive.manifestSha256 === manifestSha256 &&
      sourceName === "fortipi-cli" &&
      original.sourceCommit === expected.sourceCommit &&
      original.lockSha256 === expected.runtimeLockSha256 &&
      original.reviewSha256 === expected.runtimeReviewSha256,
    "Registry CLI original runtime identity differs",
  );
  return {
    facts: { kind, ...identity, context, archiveId } satisfies ArchiveFacts,
    files: original.files,
  };
}

function memberMount(path: string): string {
  if (!path.startsWith(modules)) return "";
  const last = path.lastIndexOf(nested);
  const start = last < 0 ? modules.length : last + nested.length;
  const slash = path.indexOf("/", start);
  const end = path[start] === "@" && slash !== -1 ? path.indexOf("/", slash + 1) : slash;
  assert.ok(end !== -1, "Incomplete registry CLI bundle member path");
  return path.slice(0, end);
}

function checkCollisions(pending: PendingMember[]) {
  // The slash sentinel sorts a file next to descendants, even with siblings such as `file.js`.
  pending.sort((a, b) => (a.folded < b.folded ? -1 : a.folded > b.folded ? 1 : 0));
  let previous: PendingMember | undefined;
  for (const member of pending) {
    if (previous) {
      assert.ok(!member.folded.startsWith(previous.folded), "Registry CLI member path collision");
      let sharedSlash = 0;
      for (let i = 0; i < previous.folded.length && previous.folded[i] === member.folded[i]; i++) {
        if (member.folded[i] === "/") sharedSlash = i;
      }
      assert.ok(
        member.path.slice(0, sharedSlash) === previous.path.slice(0, sharedSlash),
        "Registry CLI member directory alias",
      );
    }
    previous = member;
  }
}

/** Projects original file facts only. The caller authenticates the plan and inventory snapshots. */
export function projectRegistryCliExpectedMembers({ plan, expected, inventories }: Inputs) {
  const {
    candidateSha256,
    closureSha256,
    sourceCommit,
    lockSha256,
    runtimeLockSha256,
    runtimeReviewSha256,
  } = expected;
  assert.ok(
    matches(commitPattern, sourceCommit) &&
      [candidateSha256, closureSha256, lockSha256, runtimeLockSha256, runtimeReviewSha256].every(
        (value) => matches(hashPattern, value),
      ) &&
      sameCustody(plan, expected),
    "Registry CLI expected plan identity differs",
  );
  const placements = indexPlan(plan);
  const outerCount = plan.retained.filter(({ address }) => address.kind === "external").length;
  assert.ok(inventories.length === outerCount, "Registry CLI inventory coverage differs");
  const bound = new Map<string, ReturnType<typeof bindInventory>>();
  let fileCount = 0;
  for (const row of inventories) {
    assert.ok(
      typeof row.address === "string" && row.address.length <= maxPath,
      "Invalid registry CLI inventory address",
    );
    const planned = placements.get(row.address);
    assert.ok(
      planned?.retained && !bound.has(row.address),
      "Unexpected registry CLI inventory address",
    );
    const inventory = bindInventory(row, expected, planned.placement);
    assert.ok(
      Array.isArray(inventory.files) &&
        inventory.files.length > 0 &&
        inventory.files.length <= maxArchiveFiles,
      "Registry CLI original file count bound exceeded",
    );
    fileCount += inventory.files.length;
    assert.ok(fileCount <= maxFiles, "Registry CLI total file count bound exceeded");
    bound.set(row.address, inventory);
  }

  const pending: PendingMember[] = [];
  const manifests = new Set<string>();
  let bytes = 0;
  let pathBytes = 0;
  for (const [archiveAddress, { facts, files }] of bound) {
    let archiveBytes = 0;
    for (const file of files) {
      assert.ok(
        file && Object.keys(file).length === 4,
        "Invalid registry CLI original member record",
      );
      const { path: local, size, mode, sha256 } = file;
      assert.ok(
        typeof local === "string" &&
          local.length + archiveAddress.length + 1 <= maxPath &&
          local === local.trim() &&
          !npmMetadata.test(local),
        "Unsupported registry CLI original member path",
      );
      const mount = memberMount(local);
      const relativeMember = mount ? local.slice(mount.length + 1) : local;
      if (facts.kind === "owned") packageEntryPath(local);
      else {
        assert.ok(assetPath(local), "Unsafe registry CLI original archive path");
        safePath(relativeMember);
      }
      assert.ok(boundedComponents(local), "Registry CLI original member component bound");
      assert.ok(
        Number.isSafeInteger(size) &&
          size >= 0 &&
          size <= maxMemberBytes &&
          Number.isSafeInteger(mode) &&
          mode >= 0 &&
          mode <= 0o777 &&
          matches(hashPattern, sha256),
        "Invalid registry CLI original member size, mode or digest",
      );
      bytes += size;
      archiveBytes += size;
      pathBytes += archiveAddress.length + local.length + 1;
      assert.ok(
        bytes <= maxBytes && archiveBytes <= maxArchiveBytes && pathBytes <= maxPathBytes,
        "Registry CLI original member byte bound exceeded",
      );
      const packageAddress = mount ? `${archiveAddress}/${mount}` : archiveAddress;
      if (mount) {
        const planned = placements.get(packageAddress);
        const bundle = planned?.placement.address;
        assert.ok(
          planned?.retained &&
            bundle?.kind === "bundled" &&
            bundle.ownerAddress === archiveAddress &&
            bundle.bundlePath === mount,
          "Unexpected nested registry CLI archive member",
        );
      }
      if (relativeMember === "package.json") {
        // Bundle manifests belong to the original owner pack, including any reviewed patches.
        assert.ok(
          size > 0 && (mount || sha256 === facts.manifestSha256),
          "Registry CLI root member identity differs",
        );
        manifests.add(packageAddress);
      }
      const path = `${archiveAddress}/${local}`;
      pending.push({
        path,
        folded: `${path.toLowerCase()}/`,
        archiveAddress,
        packageAddress,
        file,
      });
    }
  }
  assert.ok(
    manifests.size === plan.retained.length,
    "Missing registry CLI package manifest member",
  );
  checkCollisions(pending);

  const archives: Record<string, ArchiveFacts> = Object.create(null);
  for (const { address } of plan.retained) {
    const inventory = bound.get(address.path);
    if (inventory) archives[address.path] = Object.freeze(inventory.facts);
  }
  const members: Record<string, Member> = Object.create(null);
  for (const { path, archiveAddress, packageAddress, file } of pending) {
    const { path: archivePath, size, mode, sha256 } = file;
    members[path] = Object.freeze({
      path,
      archiveAddress,
      packageAddress,
      archivePath,
      size,
      mode,
      sha256,
    });
  }
  return Object.freeze({
    candidateSha256,
    closureSha256,
    sourceCommit,
    lockSha256,
    runtimeLockSha256,
    runtimeReviewSha256,
    rootAddress: plan.rootAddress,
    archives: Object.freeze(archives),
    members: Object.freeze(members),
  });
}
