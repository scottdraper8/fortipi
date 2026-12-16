import { randomUUID } from "node:crypto";
import type { Stats } from "node:fs";
import { constants } from "node:fs";
import { lstat, mkdir, open, realpath, rename, unlink } from "node:fs/promises";
import { homedir } from "node:os";
import { basename, dirname, isAbsolute, join, relative, resolve } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import type { CredentialRef, TransferDescriptor } from "fortipi-contract/executor";
import { linux } from "./platform/linux.js";
import { macos } from "./platform/macos.js";
import type { PlatformAdapter } from "./platform/types.js";
import { windows } from "./platform/windows.js";
import type { LocalPolicy } from "./policy.js";

export interface Limits {
  chunkBytes: number;
  fileBytes: number;
  snapshotBytes: number;
  manifestEntries: number;
  inlineTailBytes: number;
  artifactBytes: number;
  outputBytesPerJob: number;
  activeMutatingJobs: number;
  queuedAdmissions: number;
  transferConcurrency: number;
  ledgerBytes: number;
  historyRows: number;
}
export const defaults: Limits = {
  chunkBytes: 262144,
  fileBytes: 4194304,
  snapshotBytes: 16777216,
  manifestEntries: 512,
  inlineTailBytes: 32768,
  artifactBytes: 1048576,
  outputBytesPerJob: 8388608,
  activeMutatingJobs: 1,
  queuedAdmissions: 4,
  transferConcurrency: 2,
  ledgerBytes: 134217728,
  historyRows: 10000,
};
export function effectiveLimits(...sets: Partial<Limits>[]): Limits {
  const result = { ...defaults };
  for (const set of sets)
    for (const key of Object.keys(result) as (keyof Limits)[]) {
      const value = set[key];
      if (value !== undefined) {
        if (!Number.isSafeInteger(value) || value < 1) throw new Error("invalid capacity");
        result[key] = Math.min(result[key], value);
      }
    }
  return result;
}
export interface Binding {
  rootBindingId: string;
  workspaceId: string;
  bindingVersion: number;
  path: string;
  revision: string;
  manifestHash: string;
  providerKind: "local" | "computer";
}
export interface Profile {
  version: 1;
  origin: string;
  deploymentId: string;
  executorId: string;
  executorGeneration: number;
  credential: CredentialRef;
  token: string;
  credentialExpiresAt?: number;
  ledgerId: string;
  bindings: Binding[];
  resources: TransferDescriptor["consumer"];
  policy: LocalPolicy;
  limits: Partial<Limits>;
}
export function adapter(): PlatformAdapter {
  if (process.platform === "linux") return linux();
  if (process.platform === "darwin") return macos();
  if (process.platform === "win32") return windows();
  throw new Error("unsupported native platform");
}
export function stateHome(): string {
  if (process.platform === "win32") {
    const value = process.env.LOCALAPPDATA;
    if (!value || !isAbsolute(value)) throw new Error("LOCALAPPDATA required");
    return join(value, "FortiPi", "Executor");
  }
  if (process.platform === "darwin")
    return join(homedir(), "Library", "Application Support", "FortiPi", "Executor");
  const xdg = process.env.XDG_STATE_HOME;
  if (xdg && !isAbsolute(xdg)) throw new Error("XDG_STATE_HOME must be absolute");
  return join(xdg || join(homedir(), ".local", "state"), "fortipi", "executor");
}
export function contains(parent: string, child: string): boolean {
  const rel = relative(parent, child);
  return rel === "" || (!rel.startsWith("..") && !isAbsolute(rel));
}
export function validateOrigin(input: string, local = false): string {
  const url = new URL(input);
  if (
    url.username ||
    url.password ||
    url.search ||
    url.hash ||
    url.pathname !== "/" ||
    (url.protocol !== "https:" &&
      !(
        local &&
        url.protocol === "http:" &&
        ["127.0.0.1", "[::1]", "localhost"].includes(url.hostname)
      ))
  )
    throw new Error("HTTPS origin required");
  return url.origin;
}
export async function secureDirectory(path: string, platform = adapter()): Promise<void> {
  const absolute = resolve(path);
  let stat: Stats | undefined;
  try {
    stat = await lstat(absolute);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
    const parent = dirname(absolute);
    try {
      await lstat(parent);
    } catch {
      await secureDirectory(parent, platform);
    }
    await mkdir(absolute, { mode: 0o700 });
    await platform.protect(absolute, true);
  }
  if (stat?.isSymbolicLink()) throw new Error("state symlink");
  await platform.verifyProtection(absolute, true);
  if ((await realpath(absolute)) !== absolute) throw new Error("state path alias");
}
async function replacePrivateFile(source: string, target: string): Promise<void> {
  for (let attempt = 0; ; attempt++) {
    try {
      await rename(source, target);
      return;
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code;
      if (
        process.platform !== "win32" ||
        !["EACCES", "EBUSY", "EPERM"].includes(code ?? "") ||
        attempt === 31
      )
        throw error;
      await delay(5);
    }
  }
}

export async function privateWrite(
  path: string,
  data: string | Uint8Array,
  platform = adapter(),
  exclusive = false,
): Promise<void> {
  await platform.verifyProtection(dirname(path), true);
  const target = exclusive ? path : `${path}.${randomUUID()}.tmp`;
  const fd = await open(target, constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY, 0o600);
  try {
    await platform.protect(target, false);
    await fd.writeFile(data);
    await fd.sync();
  } finally {
    await fd.close();
  }
  await platform.verifyProtection(target, false);
  if (!exclusive) {
    try {
      await platform.verifyProtection(path, false);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
    }
    try {
      await replacePrivateFile(target, path);
    } catch (error) {
      try {
        await unlink(target);
      } catch (cleanupError) {
        throw new AggregateError(
          [error, cleanupError],
          "protected file replacement and cleanup failed",
        );
      }
      throw error;
    }
  }
  await syncDirectory(dirname(path));
}
export async function syncDirectory(path: string): Promise<void> {
  if (process.platform === "win32") return; // Node cannot fsync a Windows directory handle; SQLite still uses FULL.
  const fd = await open(path, constants.O_RDONLY);
  try {
    await fd.sync();
  } finally {
    await fd.close();
  }
}
export async function privateRead(
  path: string,
  platform = adapter(),
  limit = 1048576,
): Promise<string> {
  return (await privateBytes(path, platform, limit)).toString("utf8");
}
export class ConcurrentProtectedFileReplacement extends Error {}

function sameSnapshot(a: Stats, b: Stats): boolean {
  return (
    a.dev === b.dev &&
    a.ino === b.ino &&
    a.nlink === 1 &&
    b.nlink === 1 &&
    a.size === b.size &&
    a.mtimeMs === b.mtimeMs &&
    a.ctimeMs === b.ctimeMs
  );
}

async function readRegularSnapshot(
  path: string,
  limit: number,
): Promise<{ bytes: Buffer; stat: Stats }> {
  const before = await lstat(path);
  if (before.nlink === 0) throw new ConcurrentProtectedFileReplacement("profile replacement");
  if (!before.isFile() || before.isSymbolicLink() || before.nlink !== 1)
    throw new Error("input must be a regular unlinked file");
  if (before.size > limit) throw new Error("profile size");
  const fd = await open(
    path,
    constants.O_RDONLY | (process.platform === "win32" ? 0 : constants.O_NOFOLLOW),
  );
  try {
    const opened = await fd.stat();
    if (!sameSnapshot(opened, before))
      throw new ConcurrentProtectedFileReplacement("profile replacement");
    const value = Buffer.alloc(Math.min(limit, opened.size) + 1);
    let length = 0;
    while (length < value.length) {
      const read = await fd.read(value, length, value.length - length, length);
      if (!read.bytesRead) break;
      length += read.bytesRead;
    }
    const final = await fd.stat();
    const after = await lstat(path);
    if (
      length !== opened.size ||
      length > limit ||
      !sameSnapshot(final, opened) ||
      !sameSnapshot(after, opened)
    )
      throw new ConcurrentProtectedFileReplacement("profile changed");
    return { bytes: value.subarray(0, length), stat: after };
  } finally {
    await fd.close();
  }
}

function concurrentReplacement(error: unknown): boolean {
  return (
    error instanceof ConcurrentProtectedFileReplacement ||
    (error instanceof Error && "code" in error && error.code === "ENOENT")
  );
}

async function verifyStableProtection(path: string, platform: PlatformAdapter): Promise<Stats> {
  const before = await lstat(path);
  if (before.nlink === 0) throw new ConcurrentProtectedFileReplacement("profile replacement");
  try {
    await platform.verifyProtection(path, false);
  } catch (error) {
    const after = await lstat(path).catch(() => undefined);
    if (!after || !sameSnapshot(before, after))
      throw new ConcurrentProtectedFileReplacement(
        "profile changed during protection verification",
      );
    throw error;
  }
  const after = await lstat(path);
  if (!sameSnapshot(before, after))
    throw new ConcurrentProtectedFileReplacement("profile changed during protection verification");
  return after;
}

export async function privateBytes(
  path: string,
  platform = adapter(),
  limit = 1048576,
): Promise<Buffer> {
  await platform.verifyProtection(dirname(path), true);
  if ((await realpath(dirname(path))) !== resolve(dirname(path)))
    throw new Error("private parent alias");
  let last: unknown;
  for (let attempt = 0; attempt < 4; attempt++) {
    try {
      const protectedBefore = await verifyStableProtection(path, platform);
      const value = await readRegularSnapshot(path, limit);
      if (!sameSnapshot(protectedBefore, value.stat))
        throw new ConcurrentProtectedFileReplacement(
          "profile replaced after protection verification",
        );
      const protectedAfter = await verifyStableProtection(path, platform);
      if (!sameSnapshot(value.stat, protectedAfter))
        throw new ConcurrentProtectedFileReplacement("profile replaced after protected read");
      return value.bytes;
    } catch (error) {
      last = error;
      if (!concurrentReplacement(error)) throw error;
    }
  }
  try {
    await lstat(path);
  } catch (error) {
    if (error instanceof Error && "code" in error && error.code === "ENOENT") throw error;
  }
  if (last instanceof ConcurrentProtectedFileReplacement) throw last;
  throw new ConcurrentProtectedFileReplacement("protected file replacement did not stabilize");
}
/** Bounded coherent regular-file read for nonsecret DEVICE input; privateBytes adds secret protection. */
export async function readRegularBytes(path: string, limit = 1048576): Promise<Buffer> {
  return (await readRegularSnapshot(path, limit)).bytes;
}
export async function loadProfile(
  path: string,
  platform = adapter(),
  local = false,
): Promise<Profile> {
  let p: Profile;
  try {
    p = JSON.parse(await privateRead(path, platform)) as Profile;
  } catch (error) {
    if (error instanceof ConcurrentProtectedFileReplacement) throw error;
    throw new Error("invalid or unsafe protected executor profile");
  }
  return validateProfile(p, path, local);
}
function validLocalPolicy(policy: unknown): policy is LocalPolicy {
  if (!policy || typeof policy !== "object" || Array.isArray(policy)) return false;
  const value = policy as Record<string, unknown>;
  if (
    Object.keys(value).some(
      (key) => !["consent", "requireConfinement", "rules", "trustedHost", "version"].includes(key),
    ) ||
    !Number.isSafeInteger(value.version) ||
    (value.version as number) < 1 ||
    typeof value.trustedHost !== "boolean" ||
    typeof value.requireConfinement !== "boolean" ||
    !Array.isArray(value.rules) ||
    value.rules.length > 100
  )
    return false;
  for (const rule of value.rules) {
    if (!rule || typeof rule !== "object" || Array.isArray(rule)) return false;
    const record = rule as Record<string, unknown>;
    if (
      Object.keys(record).sort().join(",") !== "argumentDigest,rootBindingId,tool,workspaceId" ||
      typeof record.workspaceId !== "string" ||
      !/^[A-Za-z0-9_-]{1,128}$/.test(record.workspaceId) ||
      typeof record.rootBindingId !== "string" ||
      !/^[A-Za-z0-9_-]{1,128}$/.test(record.rootBindingId) ||
      record.tool !== "shell" ||
      typeof record.argumentDigest !== "string" ||
      !/^[a-f0-9]{64}$/.test(record.argumentDigest)
    )
      return false;
  }
  if (value.consent === undefined) return true;
  if (!value.consent || typeof value.consent !== "object" || Array.isArray(value.consent))
    return false;
  const consent = value.consent as Record<string, unknown>;
  return (
    Object.keys(consent).sort().join(",") === "acceptedAt,disclosure,osUser" &&
    Number.isSafeInteger(consent.acceptedAt) &&
    (consent.acceptedAt as number) > 0 &&
    consent.disclosure === "daemon-user-files-and-network" &&
    typeof consent.osUser === "string" &&
    consent.osUser.length > 0 &&
    consent.osUser.length <= 512 &&
    !consent.osUser.includes("\0")
  );
}

export async function validateProfile(p: Profile, path: string, local = false): Promise<Profile> {
  if (
    p.version !== 1 ||
    !/^[A-Za-z0-9_-]{1,128}$/.test(p.executorId) ||
    !/^[A-Za-z0-9_-]{1,128}$/.test(p.ledgerId) ||
    !Number.isSafeInteger(p.executorGeneration) ||
    p.executorGeneration < 0 ||
    typeof p.token !== "string" ||
    !/^[\x21-\x7e]{16,4096}$/.test(p.token) ||
    !Array.isArray(p.bindings) ||
    p.bindings.length > 100 ||
    !p.credential ||
    !p.resources ||
    !validLocalPolicy(p.policy)
  )
    throw new Error("invalid executor profile");
  p.origin = validateOrigin(p.origin, local);
  for (const b of p.bindings) {
    b.path = await realpath(b.path);
    if (contains(b.path, resolve(path)) || contains(b.path, await futurePath(stateHome())))
      throw new Error("state must be outside workspaces");
  }
  for (let current = dirname(resolve(path)); ; current = dirname(current)) {
    try {
      await lstat(join(current, ".git"));
      throw new Error("profile inside checkout");
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
    }
    if (dirname(current) === current) break;
  }
  effectiveLimits(p.limits);
  return p;
}
async function futurePath(path: string): Promise<string> {
  try {
    return await realpath(path);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT" || dirname(path) === path) throw error;
    return join(await futurePath(dirname(path)), basename(path));
  }
}
