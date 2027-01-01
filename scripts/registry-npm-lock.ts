import { createHash } from "node:crypto";
import { type BigIntStats, constants } from "node:fs";
import { lstat, mkdir, mkdtemp, open, realpath, rm, writeFile } from "node:fs/promises";
import { isAbsolute, join, relative, sep } from "node:path";

interface PackageIdentity {
  readonly name: string;
  readonly version: string;
}

export interface ReviewedNpmArchive extends PackageIdentity {
  readonly locator: string;
  readonly sha256: string;
  readonly integrity: string;
}

export interface ReviewedNpmBundle {
  readonly owner: PackageIdentity;
  readonly path: string;
  readonly version: string;
}

interface NpmLockInput {
  readonly checkout: string;
  readonly scratchParent: string;
  readonly registry: string;
  readonly roots: Readonly<Record<string, string>>;
  readonly archives: readonly ReviewedNpmArchive[];
  readonly bundles: readonly ReviewedNpmBundle[];
}

interface NpmCommand {
  readonly cwd: string;
  readonly args: readonly string[];
  readonly env: Readonly<Record<string, string>>;
}

type CacheArchive = Pick<ReviewedNpmArchive, "locator" | "sha256" | "integrity">;

function cacheIdentity({ locator, sha256, integrity }: CacheArchive): CacheArchive {
  return { locator, sha256, integrity };
}

export type RegistryNpmAddress =
  | Readonly<{ kind: "external"; path: string; archive: ReviewedNpmArchive }>
  | Readonly<{
      kind: "bundled";
      path: string;
      name: string;
      version: string;
      ownerAddress: string;
      bundlePath: string;
    }>;

/** The verified lock selection, without access to the installation directory. */
export interface RegistryNpmPreflight {
  readonly lockSha256: string;
  /** Exact dependencies of the admitted lock's root row, independent of hoisting. */
  readonly roots: Readonly<Record<string, string>>;
  readonly addresses: readonly RegistryNpmAddress[];
  // Only admitted external addresses are readable. A bundle belongs to its recorded owner.
  readonly readArchive: (externalAddress: string) => Promise<Uint8Array>;
}

export interface RegistryNpmInspection extends RegistryNpmPreflight {
  readonly directory: string;
}

// The caller must establish OS-enforced scopes, including denying npmrc and checkout access.
// Use authenticated pinned Node/npm with exact cwd/argv/env and no shell. Reap children and close
// their transports before any port settles, including on failure. No production runner is supplied.
export interface NpmLockDiscoveryScope {
  // Only the discovery project/cache/tmp are writable. Egress is limited to the configured origin.
  runLockOnly(command: NpmCommand): Promise<void>;
  // No filesystem writes. Read one exact locator on that origin with no redirects or cache fallback.
  readArchive(locator: string, maxBytes: number): Promise<Uint8Array>;
}

export interface NpmOfflineReifyScope {
  // No network. Write only to this invocation's fresh cache, from the supplied bytes.
  seedVerifiedArchive(
    cache: string,
    archive: CacheArchive & { readonly bytes: Uint8Array },
  ): Promise<void>;
  // Read-only and offline: return bounded bytes actually stored for this exact locator/digest
  // in this cache. No fallback to the seed input, another cache, or a network response.
  readCachedArchive(cache: string, archive: CacheArchive, maxBytes: number): Promise<Uint8Array>;
  // No network. Only this project's node_modules and the distinct cache/tmp are writable.
  // In particular, the project directory and its admitted manifest/lock must not be mutable.
  runOfflineCi(command: NpmCommand): Promise<void>;
}

const namePattern = /^(?:@[a-z0-9][a-z0-9._-]*\/)?[a-z0-9][a-z0-9._-]*$/;
const versionPattern =
  /^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/;
const modules = "node_modules/";
const lockName = "package-lock.json";
const manifestName = "package.json";
const maxLockBytes = 16 * 1024 * 1024;
const maxArchiveBytes = 128 * 1024 * 1024;
const privateDirectoryMode = 0o700;
const exclusiveFile = { flag: "wx", mode: 0o600 } as const;

function requireFact(condition: unknown, code: string): asserts condition {
  if (!condition) throw new Error(code);
}

function packageName(value: string): boolean {
  return namePattern.test(value) && value.split("/").at(-1) !== "node_modules";
}

function exactVersion(value: string): boolean {
  const match = versionPattern.exec(value);
  return match !== null && !match[1]?.split(".").some((part) => /^0\d+$/.test(part));
}

function identity({ name, version }: PackageIdentity): string {
  return `${name}@${version}`;
}

function address(path: string): string[] {
  requireFact(path.startsWith(modules), "npm_lock_address_invalid");
  const names = path.slice(modules.length).split(`/${modules}`);
  requireFact(names.every(packageName), "npm_lock_address_invalid");
  return names;
}

function canonicalUrl(value: string): URL {
  const url = URL.parse(value);
  requireFact(
    url &&
      url.href === value &&
      !url.username &&
      !url.password &&
      !/[?#]/.test(value) &&
      (url.protocol === "https:" || (url.protocol === "http:" && url.hostname === "127.0.0.1")),
    "npm_registry_url_invalid",
  );
  return url;
}

function review(input: NpmLockInput) {
  const registry = canonicalUrl(input.registry);
  requireFact(registry.pathname === "/", "npm_registry_url_invalid");
  const archives = new Map<string, ReviewedNpmArchive>();
  const locators = new Set<string>();
  for (const archive of input.archives) {
    const locator = canonicalUrl(archive.locator);
    requireFact(
      packageName(archive.name) &&
        exactVersion(archive.version) &&
        locator.origin === registry.origin &&
        locator.pathname !== "/" &&
        /^[a-f0-9]{64}$/.test(archive.sha256) &&
        /^sha512-[A-Za-z0-9+/]{85}[AQgw]==$/.test(archive.integrity) &&
        !archives.has(identity(archive)) &&
        !locators.has(archive.locator),
      "npm_reviewed_archive_invalid",
    );
    const { name, version } = archive;
    archives.set(identity(archive), { name, version, ...cacheIdentity(archive) });
    locators.add(archive.locator);
  }
  const bundles = new Map<string, string>();
  for (const bundle of input.bundles) {
    address(bundle.path);
    const owner = identity(bundle.owner);
    const key = `${owner}:${bundle.path}`;
    requireFact(
      archives.has(owner) && exactVersion(bundle.version) && !bundles.has(key),
      "npm_reviewed_bundle_invalid",
    );
    bundles.set(key, bundle.version);
  }
  const roots = Object.entries(input.roots);
  requireFact(
    roots.length > 0 &&
      roots.every(
        ([name, version]) =>
          packageName(name) && exactVersion(version) && archives.has(identity({ name, version })),
      ),
    "npm_reviewed_roots_invalid",
  );
  return { registry: registry.href, roots, archives, bundles };
}

function object(value: unknown): Record<string, unknown> {
  requireFact(value && typeof value === "object" && !Array.isArray(value), "npm_lock_invalid");
  return value as Record<string, unknown>;
}

function parseLock(lock: Buffer): Record<string, unknown> {
  let value: unknown;
  try {
    value = JSON.parse(lock.toString("utf8"));
  } catch {
    throw new Error("npm_lock_invalid");
  }
  return object(value);
}

function reviewedSelection(lock: Buffer, reviewed: ReturnType<typeof review>) {
  const document = parseLock(lock);
  requireFact(document.lockfileVersion === 3, "npm_lock_invalid");
  const packages = object(document.packages);
  const dependencies = object(object(packages[""]).dependencies);
  requireFact(
    Object.keys(dependencies).length === reviewed.roots.length &&
      reviewed.roots.every(
        ([name, version]) => Object.hasOwn(dependencies, name) && dependencies[name] === version,
      ),
    "npm_lock_roots_changed",
  );

  const external = new Map<string, ReviewedNpmArchive>();
  const bundled: { path: string; name: string; version: string }[] = [];
  for (const [path, value] of Object.entries(packages)) {
    if (path === "") continue;
    const name = address(path).at(-1);
    const row = object(value);
    requireFact(
      name !== undefined &&
        typeof row.version === "string" &&
        exactVersion(row.version) &&
        !Object.hasOwn(row, "link") &&
        (!Object.hasOwn(row, "name") || row.name === name),
      "npm_lock_entry_invalid",
    );
    if (row.inBundle === true) {
      requireFact(
        !Object.hasOwn(row, "resolved") && !Object.hasOwn(row, "integrity"),
        "npm_lock_bundle_invalid",
      );
      bundled.push({ path, name, version: row.version });
    } else {
      requireFact(!Object.hasOwn(row, "inBundle"), "npm_lock_entry_invalid");
      const archive = reviewed.archives.get(identity({ name, version: row.version }));
      requireFact(archive, "npm_lock_selection_unreviewed");
      requireFact(row.resolved === archive.locator, "npm_lock_locator_mismatch");
      requireFact(row.integrity === archive.integrity, "npm_lock_integrity_mismatch");
      external.set(path, archive);
    }
  }
  for (const [name, expected] of reviewed.roots) {
    requireFact(external.get(modules + name)?.version === expected, "npm_lock_roots_changed");
  }
  const addresses: RegistryNpmAddress[] = [...external].map(([path, archive]) =>
    Object.freeze({ kind: "external", path, archive: Object.freeze({ ...archive }) }),
  );
  for (const row of bundled) {
    let ownerAddress = row.path;
    while (ownerAddress.includes(`/${modules}`)) {
      ownerAddress = ownerAddress.slice(0, ownerAddress.lastIndexOf(`/${modules}`));
      if (external.has(ownerAddress)) break;
    }
    const owner = external.get(ownerAddress);
    const bundlePath = row.path.slice(ownerAddress.length + 1);
    requireFact(
      owner && reviewed.bundles.get(`${identity(owner)}:${bundlePath}`) === row.version,
      "npm_lock_bundle_unreviewed",
    );
    addresses.push(Object.freeze({ kind: "bundled", ...row, ownerAddress, bundlePath }));
  }
  return {
    external,
    archives: [...new Set(external.values())].map(cacheIdentity),
    roots: Object.freeze({ ...dependencies }) as Readonly<Record<string, string>>,
    addresses: Object.freeze(addresses),
  };
}

async function confined<T>(operation: () => Promise<T>, code: string): Promise<T> {
  try {
    return await operation();
  } catch {
    throw new Error(code);
  }
}

async function workspace(phase: string, registry: string, manifest: Buffer, offline: boolean) {
  const cwd = join(phase, "project");
  const cache = join(phase, "cache");
  const home = join(phase, "home");
  const tmp = join(phase, "tmp");
  await mkdir(phase, { mode: privateDirectoryMode });
  for (const dir of [cwd, cache, home, tmp]) await mkdir(dir, { mode: privateDirectoryMode });
  await writeFile(join(cwd, manifestName), manifest, exclusiveFile);
  const command: NpmCommand = {
    cwd,
    args: [
      ...(offline ? ["ci", "--offline"] : ["install", "--package-lock-only"]),
      `--prefix=${cwd}`,
      `--registry=${registry}`,
      `--cache=${cache}`,
      `--userconfig=${join(home, "disabled-user-config")}`,
      `--globalconfig=${join(home, "disabled-global-config")}`,
      "--ignore-scripts",
      "--no-bin-links",
      "--no-audit",
      "--no-fund",
      "--no-update-notifier",
      "--no-global",
      "--no-workspaces",
      "--allow-file=none",
      "--allow-git=none",
      "--allow-directory=none",
      // npm needs remote owner archives to discover bundles. The runner, not this flag, confines egress.
      "--allow-remote=all",
      "--replace-registry-host=never",
      "--strict-ssl",
      "--package-lock=true",
      "--lockfile-version=3",
      "--omit-lockfile-registry-resolved=false",
      "--fetch-retries=0",
      "--logs-max=0",
      "--loglevel=silent",
    ],
    env: { HOME: home, USERPROFILE: home, TMPDIR: tmp, TMP: tmp, TEMP: tmp, PATH: home, LANG: "C" },
  };
  return { cwd, cache, command };
}

interface PrivateDirectory {
  readonly path: string;
  check(): Promise<void>;
}

function sameInode(first: BigIntStats, second: BigIntStats): boolean {
  return first.dev === second.dev && first.ino === second.ino;
}

function sameFile(first: BigIntStats, second: BigIntStats): boolean {
  return (
    second.isFile() &&
    second.nlink === 1n &&
    sameInode(first, second) &&
    first.size === second.size &&
    first.mtimeNs === second.mtimeNs &&
    first.ctimeNs === second.ctimeNs
  );
}

async function withPinnedDirectory<T>(
  path: string,
  parent: PrivateDirectory | undefined,
  use: (dir: PrivateDirectory) => Promise<T>,
): Promise<T> {
  const dir = await confined(async () => {
    await parent?.check();
    return open(path, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
  }, "npm_phase_directory_invalid");
  try {
    const original = await dir.stat({ bigint: true });
    const pinned = {
      path,
      async check() {
        await confined(async () => {
          await parent?.check();
          for (const stat of [
            await dir.stat({ bigint: true }),
            await lstat(path, { bigint: true }),
          ]) {
            requireFact(
              stat.isDirectory() && (stat.mode & 0o077n) === 0n && sameInode(original, stat),
              "npm_phase_directory_invalid",
            );
          }
        }, "npm_phase_directory_invalid");
      },
    };
    await pinned.check();
    return await use(pinned);
  } finally {
    await dir.close();
  }
}

async function withRegularFile<T>(
  directory: PrivateDirectory,
  file: string,
  limit: number,
  invalid: string,
  use: (read: (code?: string) => Promise<Buffer>) => Promise<T>,
): Promise<T> {
  await directory.check();
  const path = join(directory.path, file);
  const { entry, handle } = await confined(async () => {
    const entry = await lstat(path, { bigint: true });
    requireFact(entry.isFile() && entry.nlink === 1n && entry.size <= BigInt(limit), invalid);
    const handle = await open(
      path,
      constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK,
    );
    return { entry, handle };
  }, invalid);
  try {
    return await use(async (code = invalid) => {
      await directory.check();
      const bytes = await confined(async () => {
        async function checkEntry() {
          requireFact(sameFile(entry, await handle.stat({ bigint: true })), code);
          requireFact(sameFile(entry, await lstat(path, { bigint: true })), code);
        }
        await checkEntry();
        const bytes = Buffer.alloc(Number(entry.size));
        let offset = 0;
        while (offset < bytes.length) {
          const { bytesRead } = await handle.read(bytes, offset, bytes.length - offset, offset);
          requireFact(bytesRead > 0, code);
          offset += bytesRead;
        }
        requireFact((await handle.read(Buffer.alloc(1), 0, 1, offset)).bytesRead === 0, code);
        await checkEntry();
        return bytes;
      }, code);
      await directory.check();
      return bytes;
    });
  } finally {
    await handle.close();
  }
}

function regularBytes(directory: PrivateDirectory, file: string, limit: number, code: string) {
  return withRegularFile(directory, file, limit, code, (read) => read());
}

function assertArchiveByteBound(bytes: Uint8Array, source: "archive" | "cache") {
  requireFact(
    bytes.byteLength > 0 && bytes.byteLength <= maxArchiveBytes,
    `npm_${source}_size_invalid`,
  );
}

function verifyArchiveDigests(
  bytes: Uint8Array,
  archive: CacheArchive,
  source: "archive" | "cache",
) {
  requireFact(
    createHash("sha256").update(bytes).digest("hex") === archive.sha256,
    `npm_${source}_sha256_mismatch`,
  );
  requireFact(
    `sha512-${createHash("sha512").update(bytes).digest("base64")}` === archive.integrity,
    `npm_${source}_integrity_mismatch`,
  );
}

async function discoverLock(
  root: PrivateDirectory,
  registry: string,
  manifest: Buffer,
  discovery: NpmLockDiscoveryScope,
): Promise<Buffer> {
  const path = join(root.path, "discovery");
  const first = await workspace(path, registry, manifest, false);
  const lock = await withPinnedDirectory(path, root, (phase) =>
    withPinnedDirectory(first.cwd, phase, async (project) => {
      await confined(() => discovery.runLockOnly(first.command), "npm_lock_discovery_failed");
      const admitted = await regularBytes(project, lockName, maxLockBytes, "npm_lock_file_invalid");
      const produced = await regularBytes(
        project,
        manifestName,
        maxLockBytes,
        "npm_manifest_file_invalid",
      );
      requireFact(manifest.equals(produced), "npm_manifest_changed");
      return admitted;
    }),
  );
  await rm(path, { recursive: true });
  return lock;
}

async function verifiedCacheArchive(
  cache: PrivateDirectory,
  archive: CacheArchive,
  offline: NpmOfflineReifyScope,
  checkScope?: () => void,
) {
  await cache.check();
  checkScope?.();
  const stored = await confined(
    () => offline.readCachedArchive(cache.path, cacheIdentity(archive), maxArchiveBytes),
    "npm_cache_read_failed",
  );
  checkScope?.();
  assertArchiveByteBound(stored, "cache");
  const bytes = new Uint8Array(stored);
  verifyArchiveDigests(bytes, archive, "cache");
  await cache.check();
  checkScope?.();
  return bytes;
}

async function admitCache(
  cache: PrivateDirectory,
  stage: PrivateDirectory,
  archives: readonly CacheArchive[],
  offline: NpmOfflineReifyScope,
) {
  for (const [index, archive] of archives.entries()) {
    const bytes = await regularBytes(
      stage,
      String(index),
      maxArchiveBytes,
      "npm_staged_archive_invalid",
    );
    assertArchiveByteBound(bytes, "archive");
    verifyArchiveDigests(bytes, archive, "archive");
    await cache.check();
    await confined(
      () => offline.seedVerifiedArchive(cache.path, { ...archive, bytes }),
      "npm_cache_seed_failed",
    );
    await stage.check();
    await rm(join(stage.path, String(index)));
  }
  for (const archive of archives) await verifiedCacheArchive(cache, archive, offline);
  await cache.check();
}

async function inspectSelection<T>(
  cache: PrivateDirectory,
  lockSha256: string,
  selection: ReturnType<typeof reviewedSelection>,
  offline: NpmOfflineReifyScope,
  checkInputs: () => Promise<void>,
  inspect: (view: RegistryNpmPreflight) => Promise<T>,
) {
  let inspectionOpen = true;
  let failed = false;
  let reading: Promise<Uint8Array> | undefined;
  const checkOpen = () => requireFact(inspectionOpen, "npm_inspection_closed");
  const readArchive = (externalAddress: string) => {
    checkOpen();
    requireFact(!failed && !reading, "npm_inspection_archive_unavailable");
    const archive = selection.external.get(externalAddress);
    requireFact(archive, "npm_inspection_address_unreviewed");
    const pending = (async () => {
      try {
        await checkInputs();
        const bytes = await verifiedCacheArchive(cache, archive, offline, checkOpen);
        await checkInputs();
        checkOpen();
        return bytes;
      } catch (error) {
        failed = true;
        throw error;
      } finally {
        reading = undefined;
      }
    })();
    reading = pending;
    // A callback may fail before awaiting its read; the controller still drains it.
    void pending.catch(() => {});
    return pending;
  };
  try {
    const result = await inspect(
      Object.freeze({
        lockSha256,
        roots: selection.roots,
        addresses: selection.addresses,
        readArchive,
      }),
    );
    inspectionOpen = false;
    await reading;
    requireFact(!failed, "npm_inspection_archive_unavailable");
    await checkInputs();
    await cache.check();
    return result;
  } finally {
    inspectionOpen = false;
    await reading?.catch(() => {});
  }
}

async function reify<T>(
  project: PrivateDirectory,
  cache: PrivateDirectory,
  stage: PrivateDirectory,
  input: {
    lock: Buffer;
    manifest: Buffer;
    selection: ReturnType<typeof reviewedSelection>;
    command: NpmCommand;
  },
  offline: NpmOfflineReifyScope,
  inspect: (tree: RegistryNpmInspection) => Promise<T>,
  preflight?: (view: RegistryNpmPreflight) => Promise<void>,
): Promise<T> {
  const { lock, manifest, selection, command } = input;
  await writeFile(join(project.path, lockName), lock, exclusiveFile);
  return withRegularFile(project, lockName, maxLockBytes, "npm_lock_file_invalid", (readLock) =>
    withRegularFile(
      project,
      manifestName,
      maxLockBytes,
      "npm_manifest_file_invalid",
      async (readManifest) => {
        async function checkInputs() {
          requireFact(lock.equals(await readLock("npm_lock_changed")), "npm_lock_changed");
          requireFact(
            manifest.equals(await readManifest("npm_manifest_changed")),
            "npm_manifest_changed",
          );
        }
        await checkInputs();
        await admitCache(cache, stage, selection.archives, offline);
        await checkInputs();
        const lockSha256 = createHash("sha256").update(lock).digest("hex");
        if (preflight) {
          await inspectSelection(cache, lockSha256, selection, offline, checkInputs, preflight);
        }
        await confined(() => offline.runOfflineCi(command), "npm_offline_ci_failed");
        await checkInputs();
        return inspectSelection(cache, lockSha256, selection, offline, checkInputs, (view) =>
          inspect(Object.freeze({ ...view, directory: project.path })),
        );
      },
    ),
  );
}

// The caller supplies a stable trusted scratch parent and verified ports. No concurrent writers
// or directory replacements are allowed during controller reads, between cache admission and ci,
// or during inspection. Node path-based opens are not directory-relative; pinning and no-follow
// checks supplement that exclusion, not a sandbox. Both callbacks are passive and their archive
// readers are scoped independently. Preflight can reject the verified selection before npm ci.
// This checks selections and archive inputs, not edges, omissions, installed inventory or provenance.
export async function withRegistryNpmTree<T>(
  input: NpmLockInput,
  discovery: NpmLockDiscoveryScope,
  offline: NpmOfflineReifyScope,
  inspect: (tree: RegistryNpmInspection) => Promise<T>,
  preflight?: (view: RegistryNpmPreflight) => Promise<void>,
): Promise<T> {
  const reviewed = review(input);
  requireFact(
    constants.O_NOFOLLOW && constants.O_DIRECTORY && constants.O_NONBLOCK,
    "npm_descriptor_custody_unavailable",
  );
  const [checkout, parent] = await Promise.all([
    realpath(input.checkout),
    realpath(input.scratchParent),
  ]);
  const fromCheckout = relative(checkout, parent);
  requireFact(
    isAbsolute(fromCheckout) || fromCheckout === ".." || fromCheckout.startsWith(`..${sep}`),
    "npm_scratch_inside_checkout",
  );
  const scratch = await mkdtemp(join(parent, "registry-npm-lock-"));
  try {
    return await withPinnedDirectory(scratch, undefined, async (root) => {
      const manifest = Buffer.from(
        JSON.stringify({ private: true, dependencies: Object.fromEntries(reviewed.roots) }),
      );
      const lock = await discoverLock(root, reviewed.registry, manifest, discovery);
      const selection = reviewedSelection(lock, reviewed);
      const stageDir = join(root.path, "stage");
      await mkdir(stageDir, { mode: privateDirectoryMode });
      return await withPinnedDirectory(stageDir, root, async (stage) => {
        for (const [index, archive] of selection.archives.entries()) {
          const incoming = await confined(
            () => discovery.readArchive(archive.locator, maxArchiveBytes),
            "npm_archive_read_failed",
          );
          assertArchiveByteBound(incoming, "archive");
          const bytes = Buffer.from(incoming);
          verifyArchiveDigests(bytes, archive, "archive");
          await stage.check();
          await writeFile(join(stage.path, String(index)), bytes, exclusiveFile);
        }
        const offlineDir = join(root.path, "offline");
        const second = await workspace(offlineDir, reviewed.registry, manifest, true);
        return await withPinnedDirectory(offlineDir, root, (phase) =>
          withPinnedDirectory(second.cwd, phase, (project) =>
            withPinnedDirectory(second.cache, phase, (cache) =>
              reify(
                project,
                cache,
                stage,
                { lock, manifest, selection, command: second.command },
                offline,
                inspect,
                preflight,
              ),
            ),
          ),
        );
      });
    });
  } finally {
    await rm(scratch, { recursive: true, force: true });
  }
}
