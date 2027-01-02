import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { cp, mkdir, mkdtemp, readdir, readFile, rm, writeFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { promisify } from "node:util";
import { parseAllDocuments, stringify } from "yaml";
import { pnpmExecutable, verifyPnpmExecutable } from "./pnpm-executable.ts";

const run = promisify(execFile);
const policyPath = "tools/unstale/security-overrides.json";
const applicationLock = "pnpm-lock.yaml";
const workspacePath = "pnpm-workspace.yaml";
const supplyChainPath = "tools/unstale/supply-chain.json";
const identityPattern = /^(?:@[^/@]+\/)?[^/@]+@[^@/]+$/;
const advisoryPattern = /^GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}$/;
const advisoryResponseCache = new Map<string, Promise<Record<string, unknown>>>();

interface ReviewedOverride {
  selector: string;
  target: string;
  affectedIdentities: string[];
  advisories: string[];
  advisoryRepository: string;
  reason: string;
  upstreamTracking: string[];
  localTracking: string;
  created: string;
  expires: string;
  verification: string[];
}
interface ReviewedException {
  identity: string;
  allowedEdges: string[];
  advisories: string[];
  reason: string;
  upstreamTracking: string[];
  localTracking: string;
  created: string;
  expires: string;
  replacement: {
    package: string;
    current: string;
    dependency: string;
    safeVersion: string;
  };
  verification: string[];
}
interface RequiredResolution {
  identity: string;
  importers?: string[];
  parents?: string[];
}
export interface SecurityPolicy {
  format: 1;
  overrides: ReviewedOverride[];
  exceptions: ReviewedException[];
  resolutions: RequiredResolution[];
}
interface LockDocument {
  overrides?: Record<string, string>;
  importers: Record<string, Record<string, unknown>>;
  packages: Record<string, unknown>;
  snapshots: Record<string, Record<string, unknown>>;
}
interface CheckOptions {
  root?: string;
  now?: Date;
  live?: boolean;
  stale?: boolean;
  fetchImpl?: typeof fetch;
  pnpm?: string;
}
interface SecurityCheck {
  policy: SecurityPolicy;
  findings: Record<string, string[]>;
}
interface CommandFailure extends Error {
  code?: string | number;
  stdout?: string;
  stderr?: string;
}

function object(value: unknown, label: string): Record<string, unknown> {
  assert.ok(
    value && typeof value === "object" && !Array.isArray(value),
    `${label} must be an object`,
  );
  return value as Record<string, unknown>;
}
function exactKeys(
  value: Record<string, unknown>,
  required: string[],
  optional: string[],
  label: string,
): void {
  const allowed = new Set([...required, ...optional]);
  assert.deepEqual(
    Object.keys(value).filter((key) => !allowed.has(key)),
    [],
    `${label} contains unknown fields`,
  );
  for (const key of required) assert.ok(key in value, `${label}.${key} is required`);
}
function strings(value: unknown, label: string): string[] {
  assert.ok(Array.isArray(value) && value.length > 0, `${label} must be a non-empty array`);
  assert.ok(
    value.every((item) => typeof item === "string" && item.length > 0),
    `${label} is invalid`,
  );
  const result = value as string[];
  assert.equal(new Set(result).size, result.length, `${label} contains duplicates`);
  return result;
}
function exactIdentity(value: unknown, label: string): string {
  assert.ok(typeof value === "string" && identityPattern.test(value), `${label} is not exact`);
  return value;
}
function identityName(identity: string): string {
  return identity.slice(0, identity.lastIndexOf("@"));
}
function identityVersion(identity: string): string {
  return identity.slice(identity.lastIndexOf("@") + 1);
}
function snapshotIdentity(value: string): string {
  return value.replace(/\(.*/, "");
}
function dependencyIdentity(name: string, value: unknown): string | undefined {
  if (typeof value === "string") return `${name}@${value.replace(/\(.*/, "")}`;
  if (!value || typeof value !== "object") return undefined;
  const version = (value as { version?: unknown }).version;
  return typeof version === "string" ? `${name}@${version.replace(/\(.*/, "")}` : undefined;
}
function sorted(values: string[]): string[] {
  return [...values].sort((left, right) => left.localeCompare(right));
}
function versionParts(value: string): [number, number, number] {
  const match = /^(\d+)\.(\d+)\.(\d+)(?:-[0-9A-Za-z.-]+)?$/.exec(value);
  assert.ok(match, `Unsupported version: ${value}`);
  return [Number(match[1]), Number(match[2]), Number(match[3])];
}
function compareVersions(left: string, right: string): number {
  const [leftMajor, leftMinor, leftPatch] = versionParts(left);
  const [rightMajor, rightMinor, rightPatch] = versionParts(right);
  if (leftMajor !== rightMajor) return leftMajor - rightMajor;
  if (leftMinor !== rightMinor) return leftMinor - rightMinor;
  return leftPatch - rightPatch;
}
function rangeAllows(version: string, range: string): boolean {
  return range.split("||").some((part) => {
    const value = part.trim();
    if (/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/.test(value))
      return compareVersions(version, value) === 0;
    const match = /^(\^|~|>=)\s*(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)$/.exec(value);
    assert.ok(match, `Unsupported replacement dependency range: ${range}`);
    const minimum = match[2];
    assert.ok(minimum);
    if (compareVersions(version, minimum) < 0) return false;
    const current = versionParts(version);
    const base = versionParts(minimum);
    if (match[1] === ">=") return true;
    if (match[1] === "~") return current[0] === base[0] && current[1] === base[1];
    if (base[0] > 0) return current[0] === base[0];
    if (base[1] > 0) return current[0] === 0 && current[1] === base[1];
    return current[0] === 0 && current[1] === 0 && current[2] === base[2];
  });
}
function advisoryComparison(version: string, match: RegExpExecArray): boolean {
  const boundary = match[2];
  assert.ok(boundary);
  const comparison = compareVersions(version, boundary);
  switch (match[1]) {
    case "<":
      return comparison < 0;
    case "<=":
      return comparison <= 0;
    case ">":
      return comparison > 0;
    case ">=":
      return comparison >= 0;
    default:
      return comparison === 0;
  }
}
function advisoryIntervalVersion(value: string): boolean {
  return (
    /^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)$/.test(value) &&
    value.split(".").every((part) => Number.isSafeInteger(Number(part)))
  );
}
interface AdvisoryAlternative {
  stableOnly: boolean;
  stableBounds: boolean;
  allows(version: string): boolean;
}
function advisoryAlternative(alternative: string, range: string): AdvisoryAlternative {
  const conditions = alternative.split(",").map((condition) => condition.trim());
  const comparisons = conditions.map((condition) =>
    /^(<=|>=|<|>)?\s*(\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)$/.exec(condition),
  );
  if (comparisons.every((match) => match !== null))
    return {
      stableOnly: false,
      stableBounds: comparisons.every((match) => advisoryIntervalVersion(match[2] ?? "")),
      allows: (version) => comparisons.every((match) => advisoryComparison(version, match)),
    };

  // GitHub also publishes ordered, disjoint intervals with an optional open lower bound.
  const unsupported = `Unsupported advisory dependency range: ${range}`;
  let previousUpper: string | undefined;
  const intervals = conditions.map((condition, index) => {
    const pair = /^>=\s*(\d+\.\d+\.\d+)\s+<\s*(\d+\.\d+\.\d+)$/.exec(condition);
    const lower = pair?.[1];
    const upper =
      pair?.[2] ?? (index === 0 ? /^<\s*(\d+\.\d+\.\d+)$/.exec(condition)?.[1] : undefined);
    assert.ok(upper && advisoryIntervalVersion(upper), unsupported);
    assert.ok(lower === undefined || advisoryIntervalVersion(lower), unsupported);
    assert.ok(compareVersions(lower ?? "0.0.0", upper) < 0, unsupported);
    if (previousUpper !== undefined) {
      assert.ok(lower && compareVersions(previousUpper, lower) <= 0, unsupported);
    }
    previousUpper = upper;
    return { lower, upper };
  });
  return {
    stableOnly: true,
    stableBounds: true,
    allows: (version) =>
      intervals.some(
        ({ lower, upper }) =>
          (lower === undefined || compareVersions(version, lower) >= 0) &&
          compareVersions(version, upper) < 0,
      ),
  };
}
export function advisoryRangeAllows(version: string, range: string): boolean {
  const alternatives = range
    .split("||")
    .map((alternative) => advisoryAlternative(alternative, range));
  if (alternatives.some(({ stableOnly }) => stableOnly))
    assert.ok(
      advisoryIntervalVersion(version) && alternatives.every(({ stableBounds }) => stableBounds),
      `Unsupported advisory dependency range: ${range}`,
    );
  return alternatives.some(({ allows }) => allows(version));
}
function exactSet(actual: string[], expected: string[], label: string): void {
  assert.deepEqual(sorted(actual), sorted(expected), label);
}
function isoDate(value: unknown, label: string): string {
  assert.ok(typeof value === "string" && /^\d{4}-\d{2}-\d{2}$/.test(value), `${label} is invalid`);
  assert.equal(
    new Date(`${value}T00:00:00Z`).toISOString().slice(0, 10),
    value,
    `${label} is invalid`,
  );
  return value;
}
function tracking(value: unknown, label: string): string[] {
  const result = strings(value, label);
  assert.ok(
    result.every((url) => /^https:\/\/github\.com\/[^/]+\/[^/]+\/(?:issues|pull)\/\d+$/.test(url)),
    `${label} must contain GitHub issue or pull URLs`,
  );
  return result;
}
function localTracking(value: unknown, label: string): string {
  assert.ok(
    typeof value === "string" && /^https:\/\/github\.com\/[^/]+\/[^/]+\/issues\/\d+$/.test(value),
    `${label} must be a GitHub issue URL`,
  );
  return value;
}
function advisories(value: unknown, label: string): string[] {
  const result = strings(value, label);
  assert.ok(
    result.every((item) => advisoryPattern.test(item)),
    `${label} is invalid`,
  );
  assert.deepEqual(result, sorted(result), `${label} must be sorted`);
  return result;
}
function commonReview(
  value: Record<string, unknown>,
  label: string,
  now: Date,
): Pick<
  ReviewedOverride,
  | "advisories"
  | "reason"
  | "upstreamTracking"
  | "localTracking"
  | "created"
  | "expires"
  | "verification"
> {
  const reason = value.reason;
  assert.ok(typeof reason === "string" && reason.length >= 40, `${label}.reason is incomplete`);
  const created = isoDate(value.created, `${label}.created`);
  const expires = isoDate(value.expires, `${label}.expires`);
  const today = now.toISOString().slice(0, 10);
  assert.ok(created <= today, `${label} is not active yet`);
  assert.ok(expires >= today, `${label} expired on ${expires}`);
  assert.ok(created < expires, `${label} has an invalid review interval`);
  const verification = strings(value.verification, `${label}.verification`);
  assert.ok(
    verification.every((command) => command.startsWith("node ")),
    `${label}.verification must contain repository commands`,
  );
  return {
    advisories: advisories(value.advisories, `${label}.advisories`),
    reason,
    upstreamTracking: tracking(value.upstreamTracking, `${label}.upstreamTracking`),
    localTracking: localTracking(value.localTracking, `${label}.localTracking`),
    created,
    expires,
    verification,
  };
}

export function parseSecurityPolicy(raw: unknown, now = new Date()): SecurityPolicy {
  const top = object(raw, "security policy");
  exactKeys(top, ["format", "overrides", "exceptions", "resolutions"], [], "security policy");
  assert.equal(top.format, 1, "Unsupported security policy format");
  assert.ok(Array.isArray(top.overrides), "security policy overrides must be an array");
  assert.ok(Array.isArray(top.exceptions), "security policy exceptions must be an array");
  assert.ok(Array.isArray(top.resolutions), "security policy resolutions must be an array");
  const overrides = top.overrides.map((item, index): ReviewedOverride => {
    const value = object(item, `override ${index}`);
    exactKeys(
      value,
      [
        "selector",
        "target",
        "affectedIdentities",
        "advisories",
        "advisoryRepository",
        "reason",
        "upstreamTracking",
        "localTracking",
        "created",
        "expires",
        "verification",
      ],
      [],
      `override ${index}`,
    );
    assert.ok(
      typeof value.selector === "string" && value.selector.split(">").length === 2,
      `override ${index}.selector is invalid`,
    );
    const [parent, child] = value.selector.split(">") as [string, string];
    exactIdentity(parent, `override ${index} parent`);
    assert.ok(/^(?:@[^/]+\/)?[^@/>]+$/.test(child), `override ${index} child is invalid`);
    assert.ok(
      typeof value.target === "string" && value.target.length > 0,
      `override ${index}.target is invalid`,
    );
    const affectedIdentities = strings(
      value.affectedIdentities,
      `override ${index}.affectedIdentities`,
    ).map((identity) => exactIdentity(identity, `override ${index}.affectedIdentities`));
    assert.ok(
      affectedIdentities.every((identity) => identityName(identity) === child),
      `override ${index} affected identities do not match the selector`,
    );
    assert.ok(
      typeof value.advisoryRepository === "string" &&
        /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(value.advisoryRepository),
      `override ${index}.advisoryRepository is invalid`,
    );
    return {
      selector: value.selector,
      target: value.target,
      affectedIdentities,
      advisoryRepository: value.advisoryRepository,
      ...commonReview(value, `override ${index}`, now),
    };
  });
  const exceptions = top.exceptions.map((item, index): ReviewedException => {
    const value = object(item, `exception ${index}`);
    exactKeys(
      value,
      [
        "identity",
        "allowedEdges",
        "advisories",
        "reason",
        "upstreamTracking",
        "localTracking",
        "created",
        "expires",
        "replacement",
        "verification",
      ],
      [],
      `exception ${index}`,
    );
    const identity = exactIdentity(value.identity, `exception ${index}.identity`);
    const allowedEdges = strings(value.allowedEdges, `exception ${index}.allowedEdges`);
    assert.ok(
      allowedEdges.every((edge) => {
        const [parent, child, extra] = edge.split(">");
        return !extra && identityPattern.test(parent ?? "") && child === identity;
      }),
      `exception ${index}.allowedEdges is invalid`,
    );
    const replacement = object(value.replacement, `exception ${index}.replacement`);
    exactKeys(
      replacement,
      ["package", "current", "dependency", "safeVersion"],
      [],
      `exception ${index}.replacement`,
    );
    for (const key of ["package", "current", "dependency", "safeVersion"])
      assert.ok(typeof replacement[key] === "string" && replacement[key].length > 0);
    return {
      identity,
      allowedEdges,
      replacement: replacement as ReviewedException["replacement"],
      ...commonReview(value, `exception ${index}`, now),
    };
  });
  const resolutions = top.resolutions.map((item, index): RequiredResolution => {
    const value = object(item, `resolution ${index}`);
    exactKeys(value, ["identity"], ["importers", "parents"], `resolution ${index}`);
    const identity = exactIdentity(value.identity, `resolution ${index}.identity`);
    const importers = value.importers
      ? strings(value.importers, `resolution ${index}.importers`)
      : undefined;
    const parents = value.parents
      ? strings(value.parents, `resolution ${index}.parents`).map((parent) =>
          exactIdentity(parent, `resolution ${index}.parents`),
        )
      : undefined;
    assert.ok(importers || parents, `resolution ${index} has no reachability requirement`);
    return { identity, ...(importers ? { importers } : {}), ...(parents ? { parents } : {}) };
  });
  assert.equal(new Set(overrides.map(({ selector }) => selector)).size, overrides.length);
  assert.equal(new Set(exceptions.map(({ identity }) => identity)).size, exceptions.length);
  assert.equal(new Set(resolutions.map(({ identity }) => identity)).size, resolutions.length);
  return { format: 1, overrides, exceptions, resolutions };
}

export async function loadSecurityPolicy(
  root = resolve(import.meta.dirname, ".."),
  now = new Date(),
): Promise<SecurityPolicy> {
  return parseSecurityPolicy(JSON.parse(await readFile(resolve(root, policyPath), "utf8")), now);
}
function parseLock(text: string): LockDocument {
  const documents = parseAllDocuments(text);
  assert.ok(documents.length === 1 || documents.length === 2, "Unexpected pnpm lock documents");
  if (documents.length === 2) {
    const manager = object(documents[0]?.toJSON(), "pnpm manager lock");
    assert.equal(manager.overrides, undefined, "Manager lock must remain override-free");
  }
  const value = (documents.length === 1 ? documents[0] : documents[1])?.toJSON();
  const lock = object(value, "pnpm lock") as unknown as LockDocument;
  assert.ok(lock.importers && lock.packages && lock.snapshots, "pnpm lock is incomplete");
  return lock;
}
async function readLock(root: string, path = applicationLock): Promise<LockDocument> {
  return parseLock(await readFile(resolve(root, path), "utf8"));
}
function snapshotEdges(lock: LockDocument): string[] {
  const result: string[] = [];
  for (const [key, raw] of Object.entries(lock.snapshots)) {
    const parent = snapshotIdentity(key);
    const snapshot = object(raw, `snapshot ${key}`);
    for (const group of ["dependencies", "optionalDependencies"]) {
      const dependencies = snapshot[group];
      if (!dependencies || typeof dependencies !== "object" || Array.isArray(dependencies))
        continue;
      for (const [name, value] of Object.entries(dependencies)) {
        const child = dependencyIdentity(name, value);
        if (child) result.push(`${parent}>${child}`);
      }
    }
  }
  return result;
}
function importerIdentity(lock: LockDocument, importer: string, name: string): string | undefined {
  const record = lock.importers[importer];
  if (!record) return undefined;
  for (const group of ["dependencies", "devDependencies", "optionalDependencies"]) {
    const dependencies = record[group];
    if (!dependencies || typeof dependencies !== "object" || Array.isArray(dependencies)) continue;
    if (name in dependencies)
      return dependencyIdentity(name, (dependencies as Record<string, unknown>)[name]);
  }
  return undefined;
}
function parentEdges(lock: LockDocument, parent: string, childName: string): string[] {
  return snapshotEdges(lock).filter((edge) => edge.startsWith(`${parent}>${childName}@`));
}
function policyOverrideMap(policy: SecurityPolicy): Record<string, string> {
  return Object.fromEntries(policy.overrides.map(({ selector, target }) => [selector, target]));
}
function canonical(value: Record<string, string> | undefined): Record<string, string> {
  return Object.fromEntries(
    Object.entries(value ?? {}).sort(([left], [right]) => left.localeCompare(right)),
  );
}
function checkLockPolicy(lock: LockDocument, policy: SecurityPolicy): void {
  assert.deepEqual(
    canonical(lock.overrides),
    canonical(policyOverrideMap(policy)),
    "Lock overrides differ from reviewed policy",
  );
  const edges = snapshotEdges(lock);
  for (const override of policy.overrides) {
    const [parent, child] = override.selector.split(">") as [string, string];
    exactSet(
      parentEdges(lock, parent, child),
      [`${parent}>${child}@${override.target}`],
      `Override edge differs: ${override.selector}`,
    );
  }
  for (const exception of policy.exceptions) {
    assert.ok(
      exception.identity in lock.packages,
      `Missing exception identity: ${exception.identity}`,
    );
    exactSet(
      edges.filter((edge) => edge.endsWith(`>${exception.identity}`)),
      exception.allowedEdges,
      `Exception reachability differs: ${exception.identity}`,
    );
    for (const importer of Object.keys(lock.importers))
      assert.notEqual(
        importerIdentity(lock, importer, identityName(exception.identity)),
        exception.identity,
        `Exception became direct in ${importer}: ${exception.identity}`,
      );
  }
  for (const resolution of policy.resolutions) {
    const name = identityName(resolution.identity);
    for (const importer of resolution.importers ?? [])
      assert.equal(
        importerIdentity(lock, importer, name),
        resolution.identity,
        `Importer resolution differs: ${importer}>${resolution.identity}`,
      );
    for (const parent of resolution.parents ?? [])
      exactSet(
        parentEdges(lock, parent, name),
        [`${parent}>${resolution.identity}`],
        `Parent resolution differs: ${parent}>${resolution.identity}`,
      );
  }
}
export function checkSecurityLock(policy: SecurityPolicy, lockText: string): void {
  checkLockPolicy(parseLock(lockText), policy);
}

async function checkInstalled(root: string, policy: SecurityPolicy): Promise<void> {
  let entries: string[];
  let installedLock: string;
  try {
    entries = await readdir(resolve(root, "node_modules/.pnpm"));
    installedLock = await readFile(resolve(root, "node_modules/.pnpm/lock.yaml"), "utf8");
  } catch (error) {
    if (error instanceof Error && "code" in error && error.code === "ENOENT") return;
    throw error;
  }
  checkLockPolicy(parseLock(installedLock), policy);
  for (const resolution of policy.resolutions) {
    const name = identityName(resolution.identity).replace("/", "+");
    const version = identityVersion(resolution.identity);
    assert.ok(
      entries.some((entry) => entry.startsWith(`${name}@${version}`)),
      `Installed resolution missing: ${resolution.identity}`,
    );
  }
  for (const exception of policy.exceptions) {
    const name = identityName(exception.identity).replace("/", "+");
    const version = identityVersion(exception.identity);
    assert.ok(
      entries.some((entry) => entry.startsWith(`${name}@${version}`)),
      `Installed exception missing: ${exception.identity}`,
    );
  }
}
export function parseSupplyChainFindings(value: unknown): Record<string, string[]> {
  const supply = object(value, "supply-chain policy");
  const advisory = object(supply.advisory, "supply-chain advisory");
  assert.ok(Array.isArray(advisory.findings), "supply-chain findings must be an array");
  const result: Record<string, string[]> = {};
  for (const item of advisory.findings) {
    assert.ok(typeof item === "string", "supply-chain finding must be a string");
    const separator = item.lastIndexOf(": ");
    assert.ok(separator > 0, `Invalid supply-chain finding: ${item}`);
    const identity = exactIdentity(item.slice(0, separator), "supply-chain finding identity");
    const advisoryId = item.slice(separator + 2);
    assert.ok(advisoryPattern.test(advisoryId), `Invalid supply-chain advisory: ${advisoryId}`);
    const existing = result[identity] ?? [];
    existing.push(advisoryId);
    result[identity] = existing;
  }
  for (const identity of Object.keys(result)) {
    const values = result[identity];
    assert.ok(values);
    result[identity] = sorted(values);
  }
  return result;
}
export function checkGovernedFindings(
  policy: SecurityPolicy,
  actual: Record<string, string[]>,
): void {
  const expected = Object.fromEntries(
    policy.exceptions.map(({ identity, advisories: reviewed }) => [identity, reviewed]),
  );
  assert.deepEqual(
    Object.keys(actual).sort(),
    Object.keys(expected).sort(),
    "Supply-chain findings are not exactly governed",
  );
  for (const [identity, reviewed] of Object.entries(expected))
    exactSet(actual[identity] ?? [], reviewed, `Finding set changed: ${identity}`);
}
async function hashFile(path: string): Promise<string> {
  return createHash("sha256")
    .update(await readFile(path))
    .digest("hex");
}
async function checkOffline(
  root: string,
  policy: SecurityPolicy,
): Promise<{ lock: LockDocument; findings: Record<string, string[]> }> {
  const workspace = object(
    parseAllDocuments(await readFile(resolve(root, workspacePath), "utf8"))[0]?.toJSON(),
    "pnpm workspace",
  );
  assert.deepEqual(
    canonical(workspace.overrides as Record<string, string> | undefined),
    canonical(policyOverrideMap(policy)),
    "Workspace overrides differ from reviewed policy",
  );
  const lock = await readLock(root);
  checkLockPolicy(lock, policy);
  for (const path of ["tools/unstale/pnpm-lock.yaml"]) {
    const other = await readLock(root, path);
    assert.deepEqual(canonical(other.overrides), {}, `${path} must remain override-free`);
  }
  const recorded = parseSupplyChainFindings(
    JSON.parse(await readFile(resolve(root, supplyChainPath), "utf8")),
  );
  checkGovernedFindings(policy, recorded);
  await checkInstalled(root, policy);
  return { lock, findings: recorded };
}
async function osvFindings(
  identities: string[],
  fetchImpl: typeof fetch,
): Promise<Record<string, string[]>> {
  const findings: Record<string, string[]> = {};
  for (let offset = 0; offset < identities.length; offset += 100) {
    const batch = identities.slice(offset, offset + 100);
    const response = await fetchImpl("https://api.osv.dev/v1/querybatch", {
      method: "POST",
      headers: { "content-type": "application/json", "user-agent": "fortipi-security-policy" },
      body: JSON.stringify({
        queries: batch.map((identity) => ({
          package: { ecosystem: "npm", name: identityName(identity) },
          version: identityVersion(identity),
        })),
      }),
      signal: AbortSignal.timeout(60_000),
    });
    assert.ok(response.ok, `OSV unavailable: HTTP ${response.status}`);
    const payload = object(await response.json(), "OSV response");
    const results = payload.results;
    assert.ok(Array.isArray(results) && results.length === batch.length, "OSV response changed");
    batch.forEach((identity, index) => {
      const result = object(results[index], `OSV result ${identity}`);
      const vulnerabilities = Array.isArray(result.vulns) ? result.vulns : [];
      findings[identity] = sorted(
        vulnerabilities.map((item) => {
          const vulnerability = object(item, `OSV vulnerability ${identity}`);
          assert.ok(typeof vulnerability.id === "string", "OSV vulnerability ID missing");
          return vulnerability.id;
        }),
      );
    });
  }
  return findings;
}
function githubApi(url: string): string {
  return url
    .replace("https://github.com/", "https://api.github.com/repos/")
    .replace("/pull/", "/pulls/");
}
export function githubRequestHeaders(token = process.env.GITHUB_TOKEN): Record<string, string> {
  return {
    accept: "application/vnd.github+json",
    "user-agent": "fortipi-security-policy",
    ...(token ? { authorization: `Bearer ${token}` } : {}),
  };
}
async function advisoryResponse(
  url: string,
  advisoryId: string,
  fetchImpl: typeof fetch,
): Promise<Record<string, unknown>> {
  let pending = advisoryResponseCache.get(url);
  if (!pending) {
    pending = (async () => {
      const response = await fetchImpl(url, {
        headers: githubRequestHeaders(),
        signal: AbortSignal.timeout(30_000),
      });
      if (!response.ok && response.status === 403 && fetchImpl === fetch) {
        const endpoint = url.replace("https://api.github.com/", "");
        const authenticated = await run("gh", ["api", endpoint], {
          encoding: "utf8",
          timeout: 30_000,
          maxBuffer: 2 * 1024 * 1024,
        });
        return object(
          JSON.parse(authenticated.stdout) as unknown,
          `advisory response ${advisoryId}`,
        );
      }
      assert.ok(response.ok, `Advisory source unavailable: ${url} (HTTP ${response.status})`);
      return object(await response.json(), `advisory response ${advisoryId}`);
    })();
    advisoryResponseCache.set(url, pending);
  }
  return pending;
}
async function verifyOverrideAdvisories(
  override: ReviewedOverride,
  identity: string,
  fetchImpl: typeof fetch,
): Promise<void> {
  const name = identityName(identity);
  const version = identityVersion(identity);
  versionParts(override.target);
  for (const advisoryId of override.advisories) {
    const url = `https://api.github.com/repos/${override.advisoryRepository}/security-advisories/${advisoryId}`;
    const advisory = await advisoryResponse(url, advisoryId, fetchImpl);
    assert.equal(advisory.ghsa_id, advisoryId, `Advisory identity changed: ${advisoryId}`);
    assert.ok(advisory.published_at, `Advisory is not published: ${advisoryId}`);
    assert.ok(!advisory.withdrawn_at, `Advisory was withdrawn: ${advisoryId}`);
    assert.ok(Array.isArray(advisory.vulnerabilities), `Advisory schema changed: ${advisoryId}`);
    const ranges = advisory.vulnerabilities
      .map((item, index) => object(item, `advisory ${advisoryId} vulnerability ${index}`))
      .filter((item) => {
        const pkg = object(item.package, `advisory ${advisoryId} package`);
        return pkg.ecosystem === "npm" && pkg.name === name;
      })
      .map((item) => {
        assert.ok(
          typeof item.vulnerable_version_range === "string",
          `Advisory range missing: ${advisoryId}`,
        );
        return item.vulnerable_version_range;
      });
    assert.ok(ranges.length > 0, `Advisory package changed: ${advisoryId}`);
    assert.ok(
      ranges.some((range) => advisoryRangeAllows(version, range)),
      `Advisory no longer affects ${identity}: ${advisoryId}`,
    );
    assert.ok(
      ranges.every((range) => !advisoryRangeAllows(override.target, range)),
      `Override target remains vulnerable: ${override.selector} (${advisoryId})`,
    );
  }
}
async function verifyOverrideFindingSet(
  override: ReviewedOverride,
  identity: string,
  fetchImpl: typeof fetch,
): Promise<void> {
  const live = (await osvFindings([identity], fetchImpl))[identity] ?? [];
  const unexpected = live.filter((advisoryId) => !override.advisories.includes(advisoryId));
  assert.deepEqual(unexpected, [], `Override source finding set changed: ${identity}`);
  await verifyOverrideAdvisories(override, identity, fetchImpl);
}
async function checkTracking(policy: SecurityPolicy, fetchImpl: typeof fetch): Promise<void> {
  const records = [...policy.overrides, ...policy.exceptions];
  for (const record of records) {
    for (const url of [...record.upstreamTracking, record.localTracking]) {
      const endpoint = githubApi(url);
      const response = await fetchImpl(endpoint, {
        headers: githubRequestHeaders(),
        signal: AbortSignal.timeout(30_000),
      });
      let raw: unknown;
      if (!response.ok && response.status === 403 && fetchImpl === fetch) {
        const authenticated = await run(
          "gh",
          ["api", endpoint.replace("https://api.github.com/", "")],
          {
            encoding: "utf8",
            timeout: 30_000,
            maxBuffer: 2 * 1024 * 1024,
          },
        );
        raw = JSON.parse(authenticated.stdout) as unknown;
      } else {
        assert.ok(response.ok, `Tracking URL unavailable: ${url} (HTTP ${response.status})`);
        raw = await response.json();
      }
      const issue = object(raw, `tracking response ${url}`);
      assert.ok(
        issue.state === "open" || issue.state === "closed",
        `Tracking response changed: ${url}`,
      );
      if (url === record.localTracking)
        assert.equal(issue.state, "open", `Local tracking issue closed: ${url}`);
    }
  }
}
async function checkReplacements(policy: SecurityPolicy, fetchImpl: typeof fetch): Promise<void> {
  for (const exception of policy.exceptions) {
    const replacement = exception.replacement;
    const response = await fetchImpl(`https://registry.npmjs.org/${replacement.package}`, {
      headers: { accept: "application/json", "user-agent": "fortipi-security-policy" },
      signal: AbortSignal.timeout(30_000),
    });
    assert.ok(
      response.ok,
      `Registry unavailable for ${replacement.package}: HTTP ${response.status}`,
    );
    const metadata = object(await response.json(), `registry metadata ${replacement.package}`);
    const tags = object(metadata["dist-tags"], `registry tags ${replacement.package}`);
    const latest = tags.latest;
    assert.ok(typeof latest === "string", `Latest release missing: ${replacement.package}`);
    const versions = object(metadata.versions, `registry versions ${replacement.package}`);
    const manifest = object(versions[latest], `registry manifest ${replacement.package}@${latest}`);
    const dependencies = object(
      manifest.dependencies ?? {},
      `dependencies ${replacement.package}@${latest}`,
    );
    const range = dependencies[replacement.dependency];
    const safe =
      compareVersions(latest, replacement.current) > 0 &&
      (range === undefined ||
        (typeof range === "string" && rangeAllows(replacement.safeVersion, range)));
    assert.ok(
      !safe,
      `Security exception is stale: ${exception.identity}; use ${replacement.package}@${latest}`,
    );
  }
}
async function checkLive(
  policy: SecurityPolicy,
  lock: LockDocument,
  fetchImpl: typeof fetch,
): Promise<Record<string, string[]>> {
  const current = await osvFindings(Object.keys(lock.packages).sort(), fetchImpl);
  const governed = Object.fromEntries(
    Object.entries(current).filter(([, advisoryIds]) => advisoryIds.length),
  );
  checkGovernedFindings(policy, governed);
  for (const override of policy.overrides) {
    for (const identity of override.affectedIdentities)
      await verifyOverrideFindingSet(override, identity, fetchImpl);
    const target = `${override.selector.split(">")[1]}@${override.target}`;
    const targetFindings = (await osvFindings([target], fetchImpl))[target] ?? [];
    exactSet(targetFindings, [], `Live finding set changed: ${target}`);
  }
  await checkTracking(policy, fetchImpl);
  await checkReplacements(policy, fetchImpl);
  return governed;
}
async function applicationManifests(root: string): Promise<string[]> {
  const paths = ["package.json"];
  for (const base of ["apps", "packages"]) {
    for (const entry of await readdir(resolve(root, base), { withFileTypes: true }))
      if (entry.isDirectory()) paths.push(`${base}/${entry.name}/package.json`);
  }
  return paths;
}
async function copyStaleFixture(root: string, destination: string): Promise<void> {
  const paths = [...(await applicationManifests(root)), workspacePath, applicationLock, "patches"];
  for (const path of paths) {
    const source = resolve(root, path);
    const target = resolve(destination, path);
    await mkdir(dirname(target), { recursive: true });
    await cp(source, target, { recursive: true });
  }
}
function withoutOverride(text: string, selector: string): string {
  const workspace = object(parseAllDocuments(text)[0]?.toJSON(), "pnpm workspace");
  const overrides = object(workspace.overrides, "pnpm workspace overrides");
  assert.ok(selector in overrides, `Missing override for stale probe: ${selector}`);
  delete overrides[selector];
  workspace.overrides = overrides;
  return stringify(workspace, { lineWidth: 100 });
}
function releaseAgeExclusions(text: string): string[] {
  const workspace = object(parseAllDocuments(text)[0]?.toJSON(), "pnpm workspace");
  const values = workspace.minimumReleaseAgeExclude;
  assert.ok(Array.isArray(values), "minimumReleaseAgeExclude must be an array");
  return values.map((value, index) => exactIdentity(value, `minimumReleaseAgeExclude[${index}]`));
}
function withoutReleaseAgeExemption(text: string, identity: string): string {
  const workspace = object(parseAllDocuments(text)[0]?.toJSON(), "pnpm workspace");
  const exclusions = releaseAgeExclusions(text);
  assert.ok(exclusions.includes(identity), `Missing release-age exemption: ${identity}`);
  workspace.minimumReleaseAgeExclude = exclusions.filter((value) => value !== identity);
  return stringify(workspace, { lineWidth: 100 });
}
async function probeDirectory(root: string, prefix: string): Promise<string> {
  const parent = resolve(root, "dist/security-probes");
  await mkdir(parent, { recursive: true });
  return mkdtemp(resolve(parent, prefix));
}
function staleOverrideResolution(
  policy: SecurityPolicy,
  selector: string,
  lockText: string,
): string {
  const override = policy.overrides.find((item) => item.selector === selector);
  assert.ok(override, `Unknown override selector: ${selector}`);
  const lock = parseLock(lockText);
  const [parent, child] = selector.split(">") as [string, string];
  const edges = parentEdges(lock, parent, child);
  assert.equal(edges.length, 1, `Stale probe edge changed: ${selector}`);
  const edge = edges[0];
  assert.ok(edge);
  return edge.slice(edge.lastIndexOf(">") + 1);
}
export async function probeStaleOverride(
  root: string,
  policy: SecurityPolicy,
  selector: string,
  fetchImpl: typeof fetch,
  executable: string,
  argumentPrefix: string[] = [],
): Promise<void> {
  const override = policy.overrides.find((item) => item.selector === selector);
  assert.ok(override, `Unknown override selector: ${selector}`);
  await verifyPnpmExecutable(executable, process.env, argumentPrefix);
  const directory = await probeDirectory(root, "override-");
  try {
    await copyStaleFixture(root, directory);
    const workspace = resolve(directory, workspacePath);
    await writeFile(workspace, withoutOverride(await readFile(workspace, "utf8"), selector));
    await run(executable, [...argumentPrefix, "install", "--lockfile-only", "--ignore-scripts"], {
      cwd: directory,
      env: { ...process.env, CI: "true", COREPACK_ENABLE_PROJECT_SPEC: "0" },
      timeout: 180_000,
      maxBuffer: 4 * 1024 * 1024,
    });
    const identity = staleOverrideResolution(
      policy,
      selector,
      await readFile(resolve(directory, applicationLock), "utf8"),
    );
    if (!override.affectedIdentities.includes(identity))
      assert.fail(`Security override is stale: ${selector}`);
    await verifyOverrideFindingSet(override, identity, fetchImpl);
  } finally {
    await rm(directory, { recursive: true, force: true, maxRetries: 3, retryDelay: 50 });
  }
}
export function requiredReleaseAgeFailure(output: string, identity: string): boolean {
  exactIdentity(identity, "release-age exemption");
  const lines = output.split(/\r?\n/);
  if (!lines.some((line) => line.trim() === "Error: ERR_PNPM_NO_MATURE_MATCHING_VERSION"))
    return false;
  const immature = new Set<string>();
  for (const line of lines) {
    const match =
      /^\s+(\S+@\S+) was published at \S+, within the minimumReleaseAge cutoff \(\S+\)$/.exec(line);
    if (match?.[1]) immature.add(exactIdentity(match[1], "pnpm immature package"));
  }
  return immature.size === 1 && immature.has(identity);
}
export async function probeStaleReleaseAgeExemption(
  root: string,
  identity: string,
  executable: string,
  argumentPrefix: string[] = [],
): Promise<void> {
  exactIdentity(identity, "release-age exemption");
  await verifyPnpmExecutable(executable, process.env, argumentPrefix);
  const directory = await probeDirectory(root, "release-age-");
  try {
    await copyStaleFixture(root, directory);
    const workspace = resolve(directory, workspacePath);
    await writeFile(
      workspace,
      withoutReleaseAgeExemption(await readFile(workspace, "utf8"), identity),
    );
    await rm(resolve(directory, applicationLock), { force: true });
    try {
      await run(executable, [...argumentPrefix, "install", "--lockfile-only", "--ignore-scripts"], {
        cwd: directory,
        env: { ...process.env, CI: "true", COREPACK_ENABLE_PROJECT_SPEC: "0" },
        timeout: 180_000,
        maxBuffer: 4 * 1024 * 1024,
      });
    } catch (error) {
      const failure = error as CommandFailure;
      const output = `${failure.stdout ?? ""}\n${failure.stderr ?? ""}\n${failure.message}`;
      if (requiredReleaseAgeFailure(output, identity)) return;
      throw error;
    }
    assert.fail(`Release-age exemption is stale: ${identity}`);
  } finally {
    await rm(directory, { recursive: true, force: true, maxRetries: 3, retryDelay: 50 });
  }
}
async function checkStale(
  root: string,
  policy: SecurityPolicy,
  fetchImpl: typeof fetch,
  executable: string,
): Promise<void> {
  const guarded = [
    ...(await applicationManifests(root)),
    workspacePath,
    applicationLock,
    policyPath,
    supplyChainPath,
    "tools/unstale/pnpm-lock.yaml",
  ];
  const before = Object.fromEntries(
    await Promise.all(guarded.map(async (path) => [path, await hashFile(resolve(root, path))])),
  );
  try {
    for (const override of policy.overrides)
      await probeStaleOverride(root, policy, override.selector, fetchImpl, executable);
    const workspace = await readFile(resolve(root, workspacePath), "utf8");
    for (const identity of releaseAgeExclusions(workspace))
      await probeStaleReleaseAgeExemption(root, identity, executable);
  } finally {
    for (const [path, hash] of Object.entries(before))
      assert.equal(await hashFile(resolve(root, path)), hash, `Stale probe changed ${path}`);
  }
}

export async function checkSecurityOverrides(options: CheckOptions = {}): Promise<SecurityCheck> {
  const root = resolve(options.root ?? resolve(import.meta.dirname, ".."));
  const policy = await loadSecurityPolicy(root, options.now);
  const offline = await checkOffline(root, policy);
  const fetchImpl = options.fetchImpl ?? fetch;
  const findings = options.live
    ? await checkLive(policy, offline.lock, fetchImpl)
    : offline.findings;
  if (options.stale) {
    assert.ok(options.live, "--stale requires --live");
    await checkStale(root, policy, fetchImpl, options.pnpm ?? (await pnpmExecutable()));
  }
  return { policy, findings };
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const allowed = new Set(["--check", "--live", "--stale"]);
  assert.ok(
    process.argv.slice(2).every((argument) => allowed.has(argument)),
    "Unknown argument",
  );
  assert.ok(process.argv.includes("--check"), "Use --check");
  const { policy } = await checkSecurityOverrides({
    live: process.argv.includes("--live"),
    stale: process.argv.includes("--stale"),
  });
  console.log(
    `Security policy valid (${policy.overrides.length} override, ${policy.exceptions.length} exception).`,
  );
}
