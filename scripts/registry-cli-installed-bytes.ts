import { createHash } from "node:crypto";
import { type BigIntStats, constants } from "node:fs";
import { type FileHandle, lstat, open, opendir, realpath } from "node:fs/promises";
import { join, resolve, sep } from "node:path";
import { isDeepStrictEqual } from "node:util";
import { assetPath } from "../packages/fortipi-cli/src/asset-manifest.ts";
import type { projectRegistryCliExpectedMembers } from "./registry-cli-expected-members.ts";
import type { RegistryCliPhysicalPlan } from "./registry-cli-physical-plan.ts";
import { compareRegistryNpmHiddenLock } from "./registry-npm-hidden-lock.ts";
import type { RegistryNpmAddress, RegistryNpmInspection } from "./registry-npm-lock.ts";

const modules = "node_modules";
const rootLock = "package-lock.json";
const hiddenLock = ".package-lock.json";
const MiB = 1024 * 1024;
const maxLockBytes = 16 * MiB;
const maxPath = 4096;
const maxEntries = 200_000;
const noFollowRead = constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK;
const unsafeMode = 0o7022n;
const digest = /^[a-f0-9]{64}$/;

type Expected = ReturnType<typeof projectRegistryCliExpectedMembers>;
type Member = Expected["members"][string];
type FileFacts = Readonly<{ size: number; observedMode: number }>;
type InstalledMember = Readonly<Member & FileFacts>;
type InstalledBytes = Readonly<
  Omit<Expected, "members"> &
    ReturnType<typeof compareRegistryNpmHiddenLock> & {
      members: Readonly<Record<string, InstalledMember>>;
      discoveryLock: FileFacts;
      hiddenLock: FileFacts;
    }
>;
interface Inputs {
  readonly plan: RegistryCliPhysicalPlan;
  readonly expected: Expected;
  readonly inspection: RegistryNpmInspection;
}

type Entries = Map<string, Member | DirectoryEntries>;
interface DirectoryEntries {
  readonly children: Entries;
}
interface Directory {
  readonly path: string;
  readonly stat: BigIntStats;
  readonly parent?: Directory;
}

class InvalidInstalledTree extends Error {}

function requireFact(condition: unknown, message: string): asserts condition {
  if (!condition) throw new InvalidInstalledTree(message);
}

async function confined<T>(read: () => Promise<T>): Promise<T> {
  try {
    return await read();
  } catch (error) {
    if (error instanceof InvalidInstalledTree) throw error;
    throw new InvalidInstalledTree("Registry CLI installed tree could not be read");
  }
}

function bindPlan({ plan, expected, inspection }: Inputs) {
  requireFact(
    plan.candidateSha256 === expected.candidateSha256 &&
      plan.closureSha256 === expected.closureSha256 &&
      plan.sourceCommit === expected.sourceCommit &&
      plan.lockSha256 === expected.lockSha256 &&
      plan.lockSha256 === inspection.lockSha256 &&
      plan.rootAddress === expected.rootAddress,
    "Registry CLI installed plan identity differs",
  );
  const count = plan.retained.length + plan.lockOnly.length;
  requireFact(
    count <= 8192 && count === inspection.addresses.length,
    "Registry CLI inspection address coverage differs",
  );
  const actual = new Map(inspection.addresses.map((address) => [address.path, address]));
  requireFact(actual.size === count, "Registry CLI inspection address coverage differs");
  const retained = new Map<string, RegistryNpmAddress>();
  let archives = 0;
  for (const group of ["retained", "lockOnly"] as const) {
    for (const { address, binding } of plan[group]) {
      requireFact(
        isDeepStrictEqual(actual.get(address.path), address),
        "Registry CLI inspection address differs",
      );
      actual.delete(address.path);
      if (group === "lockOnly") continue;
      retained.set(address.path, address);
      if (address.kind !== "external") continue;
      archives++;
      const archive = expected.archives[address.path];
      const original = address.archive;
      requireFact(
        archive &&
          archive.name === original.name &&
          archive.version === original.version &&
          archive.sha256 === original.sha256 &&
          archive.integrity === original.integrity &&
          (binding.kind === "owned"
            ? archive.kind === "owned" && archive.sourceName === binding.sourceName
            : archive.kind === "upstream" &&
              archive.context === binding.context &&
              archive.archiveId === binding.archive.id &&
              archive.manifestSha256 === binding.archive.manifestSha256),
        "Registry CLI expected archive attribution differs",
      );
    }
  }
  requireFact(
    archives === Object.keys(expected.archives).length,
    "Registry CLI expected archive coverage differs",
  );
  const root = retained.get(plan.rootAddress);
  const roots = Object.entries(inspection.roots);
  requireFact(
    root?.kind === "external" &&
      roots.length === 1 &&
      roots[0]?.[0] === root.archive.name &&
      roots[0][1] === root.archive.version &&
      root.path === `${modules}/${root.archive.name}`,
    "Registry CLI inspection root differs",
  );
  return retained;
}

function indexExpected(expected: Expected, retained: ReadonlyMap<string, RegistryNpmAddress>) {
  const entries: Entries = new Map();
  const members = Object.entries(expected.members);
  requireFact(members.length <= 100_000, "Registry CLI installed member count exceeds bound");
  let count = 0;
  let bytes = 0;
  let pathBytes = 0;
  const manifests = new Set<string>();
  for (const [path, member] of members) {
    const address = retained.get(member.packageAddress);
    const archive = address?.kind === "bundled" ? address.ownerAddress : address?.path;
    requireFact(
      path === member.path &&
        path.length <= maxPath &&
        path === path.trim() &&
        assetPath(path) &&
        !/(?:^|\/)(?:\.bin|\.package-lock\.json)(?:\/|$)/i.test(path) &&
        path.startsWith(`${member.packageAddress}/`) &&
        address &&
        archive === member.archiveAddress &&
        path === `${archive}/${member.archivePath}`,
      "Invalid expected registry CLI installed path",
    );
    requireFact(
      Number.isSafeInteger(member.size) &&
        member.size >= 0 &&
        member.size <= 256 * MiB &&
        Number.isInteger(member.mode) &&
        member.mode >= 0 &&
        member.mode <= 0o777 &&
        digest.exec(member.sha256)?.[0] === member.sha256,
      "Invalid expected registry CLI installed file facts",
    );
    bytes += member.size;
    pathBytes += path.length;
    requireFact(bytes <= 2048 * MiB && pathBytes <= 32 * MiB, "Installed member bound exceeded");
    if (path === `${address.path}/package.json`) manifests.add(address.path);

    const [prefix, ...parts] = path.split("/");
    requireFact(prefix === modules && parts.length > 0, "Invalid installed member prefix");
    let children = entries;
    for (const [index, part] of parts.entries()) {
      requireFact(part.length <= 255, "Installed member component exceeds bound");
      const existing = children.get(part);
      if (!existing) requireFact(++count <= maxEntries, "Installed entry bound exceeded");
      if (index === parts.length - 1) {
        requireFact(!existing, "Registry CLI installed member collision");
        children.set(part, member);
      } else if (existing) {
        requireFact("children" in existing, "Registry CLI installed member collision");
        children = existing.children;
      } else {
        const next: Entries = new Map();
        children.set(part, { children: next });
        children = next;
      }
    }
  }
  requireFact(manifests.size === retained.size, "Missing expected registry CLI package manifest");
  return entries;
}

function sameEntry(before: BigIntStats, after: BigIntStats) {
  return (
    before.dev === after.dev &&
    before.ino === after.ino &&
    before.mode === after.mode &&
    before.nlink === after.nlink &&
    before.size === after.size &&
    before.mtimeNs === after.mtimeNs &&
    before.ctimeNs === after.ctimeNs
  );
}

async function checkDirectory(directory: Directory): Promise<void> {
  if (directory.parent) await checkDirectory(directory.parent);
  requireFact(
    sameEntry(directory.stat, await lstat(directory.path, { bigint: true })),
    "Registry CLI installed directory changed",
  );
}

async function projectDirectory(path: string): Promise<Directory> {
  requireFact(
    path.startsWith(sep) && path.length <= maxPath && resolve(path) === path,
    "Invalid registry CLI inspection directory",
  );
  let current: string = sep;
  for (const component of path.slice(1).split(sep)) {
    current = join(current, component);
    const stat = await lstat(current, { bigint: true });
    requireFact(stat.isDirectory(), "Registry CLI inspection directory alias");
  }
  const stat = await lstat(path, { bigint: true });
  requireFact(
    stat.isDirectory() &&
      (stat.mode & 0o7077n) === 0n &&
      stat.uid === BigInt(process.getuid?.() ?? -1) &&
      (await realpath(path)) === path,
    "Registry CLI inspection directory is not private and canonical",
  );
  return { path, stat };
}

async function childDirectory(parent: Directory, name: string): Promise<Directory> {
  await checkDirectory(parent);
  const path = join(parent.path, name);
  const stat = await lstat(path, { bigint: true });
  requireFact(
    stat.isDirectory() && stat.dev === parent.stat.dev && (stat.mode & unsafeMode) === 0n,
    "Invalid registry CLI installed directory type, device or mode",
  );
  return { path, stat, parent };
}

async function requireEntries(directory: Directory, required: Iterable<string>, ignore?: string) {
  const unseen = new Set(required);
  await checkDirectory(directory);
  await using pinned = await open(directory.path, noFollowRead | constants.O_DIRECTORY);
  requireFact(
    sameEntry(directory.stat, await pinned.stat({ bigint: true })),
    "Registry CLI installed directory changed",
  );
  // Node's opendir is path-based. The pinned descriptor and stat checks supplement exclusive use.
  for await (const { name } of await opendir(directory.path)) {
    if (name === ignore) continue;
    requireFact(unseen.delete(name), "Unexpected registry CLI installed entry");
  }
  requireFact(unseen.size === 0, "Missing registry CLI installed entry");
  requireFact(
    sameEntry(directory.stat, await pinned.stat({ bigint: true })),
    "Registry CLI installed directory changed",
  );
  await checkDirectory(directory);
}

async function readRegular<T>(
  directory: Directory,
  name: string,
  min: number,
  max: number,
  read: (handle: FileHandle, size: number) => Promise<T>,
) {
  await checkDirectory(directory);
  const path = join(directory.path, name);
  const entry = await lstat(path, { bigint: true });
  requireFact(
    entry.isFile() && entry.nlink === 1n && entry.dev === directory.stat.dev,
    "Invalid registry CLI installed file type, link count or device",
  );
  requireFact((entry.mode & unsafeMode) === 0n, "Unsafe registry CLI installed file mode");
  requireFact(
    entry.size >= BigInt(min) && entry.size <= BigInt(max),
    "Registry CLI installed file size differs or exceeds bound",
  );
  const size = Number(entry.size);
  await using handle = await open(path, noFollowRead);
  async function check() {
    await checkDirectory(directory);
    requireFact(
      sameEntry(entry, await handle.stat({ bigint: true })) &&
        sameEntry(entry, await lstat(path, { bigint: true })),
      "Registry CLI installed file changed",
    );
  }
  await check();
  const result = await read(handle, size);
  requireFact(
    (await handle.read(Buffer.alloc(1), 0, 1, size)).bytesRead === 0,
    "Registry CLI installed file grew during read",
  );
  await check();
  return { result, facts: Object.freeze({ size, observedMode: Number(entry.mode & 0o777n) }) };
}

async function readExactly(
  handle: FileHandle,
  size: number,
  buffer: Buffer,
  consume: (bytes: Buffer, position: number) => void,
) {
  let offset = 0;
  while (offset < size) {
    const { bytesRead } = await handle.read(
      buffer,
      0,
      Math.min(buffer.length, size - offset),
      offset,
    );
    requireFact(bytesRead > 0, "Registry CLI installed file ended during read");
    consume(buffer.subarray(0, bytesRead), offset);
    offset += bytesRead;
  }
}

/**
 * Requires independently admitted, unchanged inputs and exclusive post-ci inspection after all
 * writers have joined. Path-based reads are not atomic or a sandbox, and device checks cannot
 * establish the absence of same-device mounts. The reported installed modes are observations only.
 */
export async function verifyRegistryCliInstalledBytes(input: Inputs): Promise<InstalledBytes> {
  const { plan, expected, inspection } = input;
  requireFact(
    constants.O_NOFOLLOW && constants.O_NONBLOCK && constants.O_DIRECTORY,
    "Registry CLI descriptor checks unavailable",
  );
  const entries = indexExpected(expected, bindPlan(input));
  const buffer = Buffer.alloc(64 * 1024);
  const { installed, discovery, hidden } = await confined(async () => {
    const project = await projectDirectory(inspection.directory);
    await requireEntries(project, [rootLock, modules], "package.json");
    const installed = await childDirectory(project, modules);
    await requireEntries(installed, [...entries.keys(), hiddenLock]);
    function lock(directory: Directory, name: string) {
      return readRegular(directory, name, 1, maxLockBytes, async (handle, size) => {
        const bytes = Buffer.alloc(size);
        await readExactly(handle, size, buffer, (chunk, offset) => chunk.copy(bytes, offset));
        return bytes;
      });
    }
    const discovery = await lock(project, rootLock);
    const hidden = await lock(installed, hiddenLock);
    return { installed, discovery, hidden };
  });
  const locks = compareRegistryNpmHiddenLock({
    plan,
    discoveryLock: discovery.result,
    hiddenLock: hidden.result,
  });

  const members: Record<string, InstalledMember> = Object.create(null);
  async function walk(directory: Directory, children: Entries) {
    for (const [name, entry] of children) {
      if ("children" in entry) {
        const child = await childDirectory(directory, name);
        await requireEntries(child, entry.children.keys());
        await walk(child, entry.children);
      } else {
        const { facts } = await readRegular(
          directory,
          name,
          entry.size,
          entry.size,
          async (file, size) => {
            const hash = createHash("sha256");
            await readExactly(file, size, buffer, (chunk) => hash.update(chunk));
            requireFact(
              hash.digest("hex") === entry.sha256,
              "Registry CLI installed file digest differs",
            );
          },
        );
        members[entry.path] = Object.freeze({ ...entry, ...facts });
      }
    }
    await checkDirectory(directory);
  }
  await confined(() => walk(installed, entries));
  return Object.freeze({
    ...expected,
    members: Object.freeze(members),
    ...locks,
    discoveryLock: discovery.facts,
    hiddenLock: hidden.facts,
  });
}
