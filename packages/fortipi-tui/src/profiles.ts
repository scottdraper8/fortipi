import { rename, unlink } from "node:fs/promises";
import { homedir } from "node:os";
import { dirname, isAbsolute, join, resolve } from "node:path";
import type { TreeReply, TreeStreamAction } from "fortipi-client/node";
import { FortiPiError } from "fortipi-client/node";
import { checkProtected, protectDirectory, readProtected, writeProtected } from "./credentials.js";
import { treePermissions } from "./keys.js";

export interface TreeStoredIntent {
  requestId: string;
  rootId: string;
  nodeId: string;
  kind: "launch" | "queue" | "steer" | "interrupt" | "close" | "reply";
  generation: number;
  activeGeneration: number;
  digest: string;
  scopeDigest: string;
  status: "pending" | "uncertain" | "accepted" | "denied" | "stale";
  pendingRequestId?: string;
  expectedVersion?: number;
  reply?: TreeReply["reply"];
  receipt?: {
    operationId: string;
    nodeId: string;
    state: "starting" | "open" | "closing" | "closed";
    taskId: string | null;
  };
}
/** Nonsecret recovery metadata; no commands, message bodies, bearer values or AuthContexts. */
export interface TreeRecoveryState {
  version: 1;
  origin: string;
  agentId: string;
  deploymentId: string;
  principalId: string;
  roots: string[];
  actions: TreeStreamAction[];
  focusId?: string;
  cursors: { rootId: string; after: number }[];
  pending: TreeStoredIntent[];
}
export interface TreeStateStore {
  read(): Promise<readonly TreeRecoveryState[]>;
  write(state: TreeRecoveryState, beforeSendIntentId?: string): Promise<void>;
  forget?(state: TreeRecoveryState, requestId: string, digest: string): Promise<void>;
}
const id = (v: unknown): v is string => typeof v === "string" && /^[A-Za-z0-9_-]{1,128}$/.test(v);
const natural = (v: unknown) => Number.isSafeInteger(v) && Number(v) >= 0;
const object = (v: unknown, keys: readonly string[]): v is Record<string, unknown> =>
  !!v &&
  typeof v === "object" &&
  !Array.isArray(v) &&
  Object.keys(v).every((key) => keys.includes(key));
export function validTreeRecoveryState(value: unknown): value is TreeRecoveryState {
  if (
    !object(value, [
      "version",
      "origin",
      "agentId",
      "deploymentId",
      "principalId",
      "roots",
      "actions",
      "focusId",
      "cursors",
      "pending",
    ]) ||
    value.version !== 1 ||
    typeof value.origin !== "string" ||
    value.origin.length > 4096 ||
    !id(value.agentId) ||
    !id(value.deploymentId) ||
    !id(value.principalId) ||
    (value.focusId !== undefined && !id(value.focusId)) ||
    !Array.isArray(value.roots) ||
    !value.roots.length ||
    value.roots.length > 100 ||
    !value.roots.every(id) ||
    !Array.isArray(value.actions) ||
    !value.actions.length ||
    !value.actions.includes("events.read") ||
    !value.actions.every((a) => (treePermissions as readonly unknown[]).includes(a)) ||
    !Array.isArray(value.cursors) ||
    value.cursors.length > 100 ||
    !value.cursors.every(
      (c) => object(c, ["rootId", "after"]) && id(c.rootId) && natural(c.after),
    ) ||
    !Array.isArray(value.pending) ||
    value.pending.length > 32
  )
    return false;
  try {
    if (
      new URL(value.origin).origin !== value.origin ||
      new URL(value.origin).username ||
      new URL(value.origin).password
    )
      return false;
  } catch {
    return false;
  }
  for (const item of value.pending) {
    if (
      !object(item, [
        "requestId",
        "rootId",
        "nodeId",
        "kind",
        "generation",
        "activeGeneration",
        "digest",
        "scopeDigest",
        "status",
        "pendingRequestId",
        "expectedVersion",
        "reply",
        "receipt",
      ]) ||
      !id(item.requestId) ||
      !id(item.rootId) ||
      !id(item.nodeId) ||
      !natural(item.generation) ||
      !natural(item.activeGeneration) ||
      typeof item.kind !== "string" ||
      !["launch", "queue", "steer", "interrupt", "close", "reply"].includes(item.kind) ||
      typeof item.status !== "string" ||
      !["pending", "uncertain", "accepted", "denied", "stale"].includes(item.status) ||
      typeof item.digest !== "string" ||
      !/^[a-f0-9]{64}$/.test(item.digest) ||
      typeof item.scopeDigest !== "string" ||
      !/^[a-f0-9]{64}$/.test(item.scopeDigest) ||
      (item.pendingRequestId !== undefined && !id(item.pendingRequestId)) ||
      (item.expectedVersion !== undefined && !natural(item.expectedVersion)) ||
      (item.reply !== undefined &&
        (typeof item.reply !== "string" ||
          !["approve", "reject", "resume", "next-submit"].includes(item.reply)))
    )
      return false;
    if (
      item.kind === "reply" &&
      (item.pendingRequestId === undefined ||
        item.expectedVersion === undefined ||
        item.reply === undefined)
    )
      return false;
    if (
      item.receipt !== undefined &&
      (!object(item.receipt, ["operationId", "nodeId", "state", "taskId"]) ||
        !id(item.receipt.operationId) ||
        !id(item.receipt.nodeId) ||
        typeof item.receipt.state !== "string" ||
        !["starting", "open", "closing", "closed"].includes(item.receipt.state) ||
        (item.receipt.taskId !== null && !id(item.receipt.taskId)))
    )
      return false;
  }
  return true;
}

export interface Profile {
  name: string;
  endpoint: string;
  credentialFile: string;
  agentId?: string;
  conversationId?: string;
  allowLoopbackHttp?: boolean;
  treeState?: TreeRecoveryState[];
}
export interface Profiles {
  version: 1;
  profiles: Profile[];
}
export function profileDirectory(): string {
  return process.platform === "win32"
    ? join(process.env.LOCALAPPDATA ?? join(homedir(), "AppData", "Local"), "FortiPi")
    : process.platform === "darwin"
      ? join(homedir(), "Library", "Application Support", "FortiPi")
      : join(process.env.XDG_CONFIG_HOME ?? join(homedir(), ".config"), "fortipi");
}
export function profilePath(): string {
  return join(profileDirectory(), "profiles.json");
}
export async function loadProfiles(path = profilePath()): Promise<Profiles> {
  let value: unknown;
  try {
    value = JSON.parse(await readProtected(path));
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return { version: 1, profiles: [] };
    throw new FortiPiError("invalid_profiles");
  }
  if (
    !value ||
    typeof value !== "object" ||
    (value as Profiles).version !== 1 ||
    !Array.isArray((value as Profiles).profiles) ||
    (value as Profiles).profiles.length > 100
  )
    throw new FortiPiError("invalid_profiles");
  const names = new Set<string>();
  for (const p of (value as Profiles).profiles) {
    if (
      !p ||
      typeof p.name !== "string" ||
      !/^[A-Za-z0-9_-]{1,64}$/.test(p.name) ||
      names.has(p.name) ||
      typeof p.endpoint !== "string" ||
      typeof p.credentialFile !== "string" ||
      !isAbsolute(p.credentialFile) ||
      (p.agentId !== undefined && !/^[A-Za-z0-9_-]{1,128}$/.test(p.agentId)) ||
      (p.conversationId !== undefined && !/^[A-Za-z0-9_-]{1,128}$/.test(p.conversationId)) ||
      (p.allowLoopbackHttp !== undefined && typeof p.allowLoopbackHttp !== "boolean") ||
      (p.treeState !== undefined &&
        (!Array.isArray(p.treeState) ||
          p.treeState.length > 8 ||
          !p.treeState.every(validTreeRecoveryState)))
    )
      throw new FortiPiError("invalid_profiles");
    names.add(p.name);
  }
  return value as Profiles;
}
export async function saveProfiles(profiles: Profiles, path = profilePath()): Promise<void> {
  if (
    profiles.profiles.some(
      (profile) =>
        profile.treeState !== undefined &&
        (!Array.isArray(profile.treeState) ||
          profile.treeState.length > 8 ||
          !profile.treeState.every(validTreeRecoveryState)),
    )
  )
    throw new FortiPiError("invalid_profiles");
  path = resolve(path);
  await protectDirectory(dirname(path));
  try {
    await checkProtected(path);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
  }
  const temp = `${path}.${globalThis.crypto.randomUUID()}.tmp`;
  try {
    await writeProtected(temp, `${JSON.stringify(profiles, null, 2)}\n`);
    await rename(temp, path);
  } finally {
    await unlink(temp).catch(() => {});
  }
}
