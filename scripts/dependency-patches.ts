import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { lstat, readFile, realpath } from "node:fs/promises";
import { basename, dirname, resolve, sep } from "node:path";
import { parse, parseAllDocuments } from "yaml";

export interface DependencyPatch {
  path: string;
  sha256: string;
  source: string;
  reason: string;
  files: Record<string, { originalSha256: string; patchedSha256: string }>;
}
const hash = (bytes: Uint8Array) => createHash("sha256").update(bytes).digest("hex");
const safe = (path: string) =>
  /^[A-Za-z0-9_./@+-]+$/.test(path) &&
  path.split("/").every((part) => part && part !== "." && part !== "..");

interface PatchLock {
  patchedDependencies?: Record<string, string>;
  importers: Record<string, { devDependencies?: Record<string, { version: string }> }>;
  snapshots: Record<string, { dependencies?: Record<string, string> }>;
}

interface InstalledPatchFixtureMember {
  destination: string;
  bytes: Buffer;
}

const workerModules = "apps/worker/node_modules";
const wranglerName = "wrangler";
const wrangler = `${wranglerName}@4.172.1`;
const wranglerChildren = new Set(["@cloudflare/workers-utils@0.63.0", "miniflare@5.20261207.1"]);

async function nearestPackage(root: string, from: string, name: string): Promise<string> {
  for (let path = from; ; path = dirname(path)) {
    if (basename(path) !== "node_modules") {
      const candidate = resolve(path, "node_modules", name);
      try {
        await lstat(candidate);
        return candidate;
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
      }
    }
    if (path === root) throw new Error(`Missing installed dependency of ${wrangler}: ${name}`);
  }
}

async function installedMember(directory: string, file: string): Promise<Buffer> {
  const path = resolve(directory, file);
  assert.equal(await realpath(path), path, `Installed patch member follows a symlink: ${file}`);
  const stat = await lstat(path);
  assert.ok(stat.isFile(), `Nonregular installed patch member: ${file}`);
  if (file === "package.json") assert.ok(stat.size <= 1024 * 1024, "Oversized installed manifest");
  return readFile(path);
}

async function verifyInstalledPatches(
  root: string,
  patches: Record<string, DependencyPatch>,
  lock: PatchLock,
  fixtureMembers?: InstalledPatchFixtureMember[],
): Promise<void> {
  root = await realpath(root);
  const verified = new Map<string, string>();
  async function verify(id: string): Promise<string> {
    const prior = verified.get(id);
    if (prior) return prior;
    const patch = patches[id];
    assert.ok(patch, `Missing review for installed patch owner: ${id}`);
    const at = id.lastIndexOf("@");
    const name = id.slice(0, at);
    const version = id.slice(at + 1);
    let candidate = resolve(root, workerModules, name);
    const childOfWrangler = wranglerChildren.has(id);
    if (childOfWrangler) {
      const parent = await verify(wrangler);
      const parentPatch = patches[wrangler];
      assert.ok(parentPatch);
      const ref = lock.importers["apps/worker"]?.devDependencies?.[wranglerName]?.version;
      const context = `${wranglerName}@${ref}`;
      assert.ok(
        context.startsWith(`${wrangler}(patch_hash=${parentPatch.sha256})`),
        `Missing frozen Worker patch import: ${wrangler}`,
      );
      const child = lock.snapshots[context]?.dependencies?.[name];
      assert.ok(
        child?.startsWith(`${version}(patch_hash=${patch.sha256})`) &&
          Object.hasOwn(lock.snapshots, `${name}@${child}`),
        `Missing frozen patch edge: ${wrangler} -> ${id}`,
      );
      candidate = await nearestPackage(root, parent, name);
    }
    const directory = await realpath(candidate);
    assert.ok(directory.startsWith(`${root}${sep}`), `Installed patch escapes checkout: ${id}`);
    const manifest = await installedMember(directory, "package.json");
    const identity = JSON.parse(manifest.toString("utf8"));
    assert.equal(identity.name, name, `Installed patch package name differs: ${id}`);
    assert.equal(identity.version, version, `Installed patch package version differs: ${id}`);
    const fixtureOwner = childOfWrangler ? `${wranglerName}/node_modules/${name}` : name;
    for (const [file, identities] of Object.entries(patch.files)) {
      const bytes = file === "package.json" ? manifest : await installedMember(directory, file);
      assert.equal(hash(bytes), identities.patchedSha256, `Installed patch differs: ${id}/${file}`);
      fixtureMembers?.push({ destination: `${workerModules}/${fixtureOwner}/${file}`, bytes });
    }
    verified.set(id, directory);
    return directory;
  }
  for (const id of Object.keys(patches)) await verify(id);
}

async function reviewedPatches(
  root: string,
): Promise<{ patches: Record<string, DependencyPatch>; lock: PatchLock }> {
  let patches: Record<string, DependencyPatch> = {};
  try {
    patches = JSON.parse(await readFile(resolve(root, "patches/review.json"), "utf8"));
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
  }
  const workspace = parse(await readFile(resolve(root, "pnpm-workspace.yaml"), "utf8"));
  const declarations = Object.fromEntries(
    Object.entries(patches).map(([id, patch]) => [id, patch.path]),
  );
  assert.deepEqual(
    workspace.patchedDependencies ?? {},
    declarations,
    "Unreviewed pnpm patch declaration",
  );
  const documents = parseAllDocuments(await readFile(resolve(root, "pnpm-lock.yaml"), "utf8"));
  assert.equal(documents.length, 2);
  for (const document of documents) assert.equal(document.errors.length, 0);
  const applicationLock = documents[1];
  assert.ok(applicationLock);
  const lock = applicationLock.toJSON() as PatchLock;
  const locked = lock.patchedDependencies ?? {};
  assert.deepEqual(
    locked,
    Object.fromEntries(Object.entries(patches).map(([id, patch]) => [id, patch.sha256])),
    "Patch lock identity differs from review",
  );
  for (const [id, patch] of Object.entries(patches)) {
    assert.match(id, /^(?:@[a-z0-9-]+\/)?[a-z0-9-]+@\d+\.\d+\.\d+$/);
    assert.ok(
      safe(patch.path) && patch.path.startsWith("patches/") && patch.path.endsWith(".patch"),
    );
    assert.match(patch.sha256, /^[a-f0-9]{64}$/);
    assert.match(
      patch.source,
      /^https:\/\/github.com\/[a-zA-Z0-9_-]+\/[a-zA-Z0-9_-]+\/(?:commit|blob)\/[a-f0-9]{40}(?:\/.*)?$/,
    );
    assert.ok(patch.reason.length > 0 && Object.keys(patch.files).length > 0);
    const path = resolve(root, patch.path);
    const stat = await lstat(path);
    assert.ok(stat.isFile() && !stat.isSymbolicLink() && stat.size <= 65536);
    const bytes = await readFile(path);
    assert.equal(hash(bytes), patch.sha256, `Reviewed patch changed: ${id}`);
    const changed = [...bytes.toString().matchAll(/^diff --git a\/(\S+) b\/(\S+)$/gm)].map(
      (match) => {
        assert.equal(match[1], match[2], "Dependency patches cannot rename files");
        return match[1];
      },
    );
    assert.deepEqual(
      changed.sort(),
      Object.keys(patch.files).sort(),
      "Patch file inventory differs from review",
    );
    for (const [file, identities] of Object.entries(patch.files)) {
      assert.ok(safe(file));
      assert.match(identities.originalSha256, /^[a-f0-9]{64}$/);
      assert.match(identities.patchedSha256, /^[a-f0-9]{64}$/);
    }
  }
  return { patches, lock };
}

/** Declared pnpm transformations retain the authenticated upstream archive identity. */
export async function dependencyPatches(
  root: string,
  installed = false,
): Promise<Record<string, DependencyPatch>> {
  const { patches, lock } = await reviewedPatches(root);
  if (installed) await verifyInstalledPatches(root, patches, lock);
  return patches;
}

/** Verified declared bytes with fixture-relative destinations, never installed source paths. */
export async function installedPatchFixtureMembers(
  root: string,
): Promise<InstalledPatchFixtureMember[]> {
  const { patches, lock } = await reviewedPatches(root);
  const members: InstalledPatchFixtureMember[] = [];
  await verifyInstalledPatches(root, patches, lock, members);
  return members;
}

export function patchStatus(patch: DependencyPatch | undefined): string {
  return patch
    ? `Modified by FortiPi: ${patch.reason}; ${patch.path}; SHA256 ${patch.sha256}; source ${patch.source}`
    : "unmodified upstream archive";
}
