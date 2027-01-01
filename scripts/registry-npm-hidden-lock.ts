import { createHash } from "node:crypto";
import { isDeepStrictEqual } from "node:util";
import { isSharedArrayBuffer } from "node:util/types";
import type { RegistryCliPhysicalPlan } from "./registry-cli-physical-plan.ts";
import type { RegistryNpmAddress } from "./registry-npm-lock.ts";

const maxLockBytes = 16 * 1024 * 1024;
const maxAddresses = 8192;
const maxDepth = 32;
const maxValues = 262_144;
const modules = "node_modules/";
const nested = `/${modules}`;
const packageName = /^(?:@[a-z0-9][a-z0-9._-]*\/)?[a-z0-9][a-z0-9._-]*$/;
const integrity = /^sha512-[A-Za-z0-9+/]{85}[AQgw]==$/;

type Json = null | boolean | number | string | Json[] | JsonObject;
interface JsonObject {
  [key: string]: Json | undefined;
}

type Placement = Pick<RegistryCliPhysicalPlan["retained"][number], "address">;
type AdmittedPlan = Pick<RegistryCliPhysicalPlan, "lockSha256"> & {
  readonly retained: readonly Placement[];
  readonly lockOnly: readonly Placement[];
};
interface Inputs {
  readonly plan: AdmittedPlan;
  readonly discoveryLock: Uint8Array;
  readonly hiddenLock: Uint8Array;
}

function requireFact(condition: unknown, message: string): asserts condition {
  if (!condition) throw new Error(message);
}

// JSON.parse alone discards duplicate keys. Decode string tokens with the native parser but
// check each decoded key before insertion. Only safe integer number tokens are supported.
function parseJson(bytes: Uint8Array, label: string): Json {
  const invalid = `${label}: invalid JSON`;
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    throw new Error(`${label}: invalid UTF-8`);
  }
  let offset = 0;
  let values = 0;
  const space = /[ \t\r\n]*/y;
  const scalar = /true|false|null|-?(?:0|[1-9][0-9]*)/y;
  function next() {
    space.lastIndex = offset;
    space.exec(text);
    offset = space.lastIndex;
    return text[offset];
  }
  function consume(char: string) {
    if (next() !== char) return false;
    offset++;
    return true;
  }
  function readString() {
    requireFact(next() === '"', invalid);
    const start = offset++;
    while (offset < text.length) {
      const char = text[offset++];
      if (char === "\\") offset++;
      else if (char === '"') {
        let decoded: string;
        try {
          decoded = JSON.parse(text.slice(start, offset));
        } catch {
          throw new Error(invalid);
        }
        requireFact(decoded.isWellFormed(), invalid);
        return decoded;
      }
    }
    throw new Error(invalid);
  }
  function value(depth: number): Json {
    requireFact(depth <= maxDepth && ++values <= maxValues, `${label}: JSON bound exceeded`);
    const char = next();
    if (char === "{") {
      offset++;
      const object: JsonObject = Object.create(null);
      if (consume("}")) return object;
      do {
        const key = readString();
        requireFact(!Object.hasOwn(object, key), `${label}: duplicate JSON key`);
        requireFact(consume(":"), invalid);
        object[key] = value(depth + 1);
      } while (consume(","));
      requireFact(consume("}"), invalid);
      return object;
    }
    if (char === "[") {
      offset++;
      const array: Json[] = [];
      if (consume("]")) return array;
      do {
        array.push(value(depth + 1));
      } while (consume(","));
      requireFact(consume("]"), invalid);
      return array;
    }
    if (char === '"') return readString();
    scalar.lastIndex = offset;
    const token = scalar.exec(text)?.[0];
    requireFact(token, invalid);
    offset = scalar.lastIndex;
    if (token === "true") return true;
    if (token === "false") return false;
    if (token === "null") return null;
    const number = Number(token);
    requireFact(Number.isSafeInteger(number), `${label}: unsupported JSON number`);
    return number;
  }
  const result = value(1);
  requireFact(next() === undefined, invalid);
  return result;
}

function object(value: Json | undefined): value is JsonObject {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function parseLock(bytes: Uint8Array, label: string) {
  const doc = parseJson(bytes, label);
  // Pinned npm v3 for the private project, which has no explicit name or version in its manifest.
  requireFact(
    object(doc) &&
      Object.keys(doc).length === 4 &&
      doc.lockfileVersion === 3 &&
      typeof doc.name === "string" &&
      doc.name.length > 0 &&
      doc.requires === true &&
      object(doc.packages),
    `${label}: unsupported top-level format`,
  );
  return { name: doc.name, packages: doc.packages };
}

function indexPlan(plan: AdmittedPlan) {
  requireFact(
    plan.retained.length > 0 && plan.retained.length + plan.lockOnly.length <= maxAddresses,
    "Invalid npm placement count",
  );
  const placements = new Map<string, { address: RegistryNpmAddress; retained: boolean }>();
  for (const group of ["retained", "lockOnly"] as const) {
    for (const { address } of plan[group]) {
      const { path } = address;
      requireFact(path.length <= 4096 && path.startsWith(modules), "Invalid planned npm address");
      const names = path.slice(modules.length).split(nested);
      requireFact(
        names.every(
          (name) =>
            packageName.exec(name)?.[0] === name && name.split("/").at(-1) !== "node_modules",
        ) && names.at(-1) === (address.kind === "bundled" ? address.name : address.archive.name),
        "Invalid planned npm address",
      );
      requireFact(!placements.has(path), "Duplicate planned npm address");
      placements.set(path, { address, retained: group === "retained" });
    }
  }
  return placements;
}

function matchIdentity(row: JsonObject, address: RegistryNpmAddress) {
  const identity = address.kind === "external" ? address.archive : address;
  requireFact(
    typeof row.version === "string" &&
      row.version === identity.version &&
      (!Object.hasOwn(row, "name") || row.name === identity.name) &&
      !Object.hasOwn(row, "link"),
    "Discovery npm package identity differs",
  );
  if (address.kind === "external") {
    requireFact(
      !Object.hasOwn(row, "inBundle") &&
        typeof row.resolved === "string" &&
        row.resolved.length > 0 &&
        row.resolved === address.archive.locator &&
        typeof row.integrity === "string" &&
        integrity.exec(row.integrity)?.[0] === row.integrity &&
        row.integrity === address.archive.integrity,
      "Discovery npm external provenance differs",
    );
  } else {
    requireFact(
      row.inBundle === true && !Object.hasOwn(row, "resolved") && !Object.hasOwn(row, "integrity"),
      "Discovery npm bundle provenance differs",
    );
  }
}

function sha256(bytes: Uint8Array) {
  return createHash("sha256").update(bytes).digest("hex");
}

/** Compares private byte snapshots against an independently admitted plan. A match does not verify archive bytes or the filesystem. */
export function compareRegistryNpmHiddenLock({ plan, discoveryLock, hiddenLock }: Inputs) {
  for (const bytes of [discoveryLock, hiddenLock]) {
    requireFact(
      !isSharedArrayBuffer(bytes.buffer) &&
        bytes.byteLength > 0 &&
        bytes.byteLength <= maxLockBytes,
      "Invalid npm lock byte input",
    );
  }
  const lockSha256 = sha256(discoveryLock);
  requireFact(lockSha256 === plan.lockSha256, "Discovery npm lock digest differs");
  const discovery = parseLock(discoveryLock, "Discovery npm lock");
  const hidden = parseLock(hiddenLock, "Hidden npm lock");
  requireFact(discovery.name === hidden.name, "Hidden npm lock project name differs");
  requireFact(object(discovery.packages[""]), "Missing discovery npm root record");
  requireFact(!Object.hasOwn(hidden.packages, ""), "Unexpected hidden npm root record");

  const placements = indexPlan(plan);
  requireFact(
    Object.keys(discovery.packages).length === placements.size + 1,
    "Discovery npm address coverage differs",
  );
  for (const [path, { address, retained }] of placements) {
    const original = discovery.packages[path];
    requireFact(object(original), "Missing planned discovery npm record");
    matchIdentity(original, address);
    if (address.kind === "bundled") {
      let parentPath = path;
      let owner: ReturnType<typeof placements.get>;
      while (parentPath.includes(nested)) {
        parentPath = parentPath.slice(0, parentPath.lastIndexOf(nested));
        const parent = placements.get(parentPath);
        if (parent?.address.kind === "external") {
          owner = parent;
          break;
        }
        if (!parent) break;
      }
      requireFact(
        owner &&
          (!retained || owner.retained) &&
          address.ownerAddress === parentPath &&
          address.bundlePath === path.slice(parentPath.length + 1),
        "Planned npm bundle owner or member path differs",
      );
    }
    if (retained) {
      const installed = hidden.packages[path];
      requireFact(object(installed), "Missing retained hidden npm record");
      requireFact(isDeepStrictEqual(installed, original), "Retained hidden npm record differs");
    } else {
      requireFact(!Object.hasOwn(hidden.packages, path), "Unexpected lock-only hidden npm record");
    }
  }
  requireFact(
    Object.keys(hidden.packages).length === plan.retained.length,
    "Unexpected hidden npm address",
  );
  return Object.freeze({
    lockSha256,
    hiddenLockSha256: sha256(hiddenLock),
    retainedCount: plan.retained.length,
    lockOnlyCount: plan.lockOnly.length,
  });
}
