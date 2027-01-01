import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { access, mkdir, readFile, writeFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { dirname, resolve } from "node:path";
import { archive, archiveEntries, hash } from "../tools/unstale/review-supply-chain.ts";
import { repository } from "./build-workspaces.ts";
import type { SupplyChain } from "./check-pins.ts";
import {
  checkGovernedFindings,
  checkSecurityOverrides,
  type SecurityPolicy,
} from "./check-security-overrides.ts";

const cveAuthority =
  "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2023/54xxx/CVE-2023-54404.json";
const githubAuthority = "https://api.github.com/advisories/GHSA-mrhx-c7xc-m3w5";

/** Authentication is confined to the fixed GitHub advisory endpoint. */
export async function readAdvisoryAuthority(
  url: string,
  githubToken: string | undefined,
  transport: typeof fetch = fetch,
): Promise<Buffer> {
  assert.ok(url === cveAuthority || url === githubAuthority, "Unknown advisory authority");
  const headers: Record<string, string> = {};
  if (url === githubAuthority) {
    headers.Accept = "application/vnd.github+json";
    headers["X-GitHub-Api-Version"] = "2022-11-28";
    if (githubToken) headers.Authorization = `Bearer ${githubToken}`;
  }
  const response = await transport(url, {
    headers,
    signal: AbortSignal.timeout(30_000),
    redirect: "error",
  });
  assert.ok(
    response.ok,
    `${url === githubAuthority ? "GitHub" : "CVE"} advisory authority unavailable: HTTP ${response.status}${response.headers.get("x-ratelimit-remaining") === "0" ? "; quota exhausted" : ""}`,
  );
  return Buffer.from(await response.arrayBuffer());
}

export function validateRejectedZodAuthorities(cve: unknown, github: unknown): void {
  const authority = cve as { cveMetadata: { cveId: string; state: string } };
  const advisory = github as {
    ghsa_id: string;
    cve_id: string;
    withdrawn_at: string | null;
    vulnerabilities: {
      package: { ecosystem: string; name: string };
      vulnerable_version_range: string;
      first_patched_version: string;
    }[];
  };
  assert.equal(authority.cveMetadata.cveId, "CVE-2023-54404");
  assert.equal(authority.cveMetadata.state, "REJECTED", "CVE status changed");
  assert.equal(advisory.ghsa_id, "GHSA-mrhx-c7xc-m3w5");
  assert.equal(advisory.cve_id, "CVE-2023-54404");
  assert.equal(advisory.withdrawn_at, null, "GHSA assessment changed");
  assert.equal(advisory.vulnerabilities.length, 1, "GHSA affected-version assessment changed");
  const vulnerability = advisory.vulnerabilities[0];
  assert.ok(vulnerability);
  assert.deepEqual(vulnerability.package, { ecosystem: "npm", name: "zod" });
  assert.equal(vulnerability.vulnerable_version_range, "< 4.6.6");
  assert.equal(vulnerability.first_patched_version, "4.6.6");
}

interface UnstaleFinding {
  identity: string;
  ids: string[];
  exactBody: boolean;
}

const advisoryIdPattern = /^(?:CVE-\d{4}-\d+|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})$/;

function unstaleFindings(output: string): UnstaleFinding[] {
  const headers = [
    ...output.matchAll(/^[ \t]+((?:@[^/\s]+\/)?[^\s]+) ([^\s]+) \([^\n)]*\):[ \t]*\r?$/gm),
  ];
  return headers.map((header, index) => {
    const body = output.slice(
      (header.index ?? 0) + header[0].length,
      headers[index + 1]?.index ?? output.length,
    );
    const lines = body
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean);
    const exactBody = lines.every((line) => advisoryIdPattern.test(line));
    return {
      identity: `${header[1]}@${header[2]}`,
      ids: exactBody ? [...new Set(lines)].sort() : [],
      exactBody,
    };
  });
}

const rejectedZodIdentity = "zod@4.6.7";
const rejectedZodCve = "CVE-2023-54404";
const rejectedZodGhsa = "GHSA-mrhx-c7xc-m3w5";

function hasRejectedZodFinding(
  findings: UnstaleFinding[],
  allowedOtherIdentities: readonly string[],
): boolean {
  if (
    findings.some(({ exactBody }) => !exactBody) ||
    new Set(findings.map(({ identity }) => identity)).size !== findings.length
  )
    return false;
  const zodFindings = findings.filter(({ identity }) => identity.startsWith("zod@"));
  if (zodFindings.length !== 1 || zodFindings[0]?.identity !== rejectedZodIdentity) return false;
  const allowed = new Set(allowedOtherIdentities);
  if (findings.some(({ identity }) => identity !== rejectedZodIdentity && !allowed.has(identity)))
    return false;
  const ids = zodFindings[0].ids;
  return (
    (ids.length === 1 && ids[0] === rejectedZodCve) ||
    (ids.length === 2 && ids[0] === rejectedZodCve && ids[1] === rejectedZodGhsa)
  );
}

export function rejectedZodFindingShape(
  output: string,
  allowedOtherIdentities: readonly string[] = [],
): boolean {
  return hasRejectedZodFinding(unstaleFindings(output), allowedOtherIdentities);
}

function governedEvidence(policy: SecurityPolicy, evidence: Record<string, string[]>): boolean {
  try {
    checkGovernedFindings(policy, evidence);
    return true;
  } catch {
    return false;
  }
}

export function governedUnstaleFindings(
  output: string,
  policy: SecurityPolicy,
  evidence: Record<string, string[]>,
): boolean {
  if (!governedEvidence(policy, evidence)) return false;
  const findings = unstaleFindings(output);
  if (
    findings.some(({ exactBody }) => !exactBody) ||
    new Set(findings.map(({ identity }) => identity)).size !== findings.length
  )
    return false;
  if (
    findings.some(({ identity }) => identity.startsWith("zod@")) &&
    !hasRejectedZodFinding(findings, Object.keys(evidence))
  )
    return false;
  const actual = Object.fromEntries(
    findings
      .filter(({ identity }) => identity !== rejectedZodIdentity)
      .map(({ identity, ids }) => [identity, ids]),
  );
  return governedEvidence(policy, actual);
}

const unstaleNoActionExplanation =
  " (critical or high at runtime or on a potentially active Cargo dependency, moderate at runtime with a blocked fix, or on a direct dependency when new or when no release fixes it, or critical outside proven runtime with no fix the ranges admit); the rest are counted, not shown.";

export function governedUnstaleSummary(
  output: string,
  policy: SecurityPolicy,
  evidence: Record<string, string[]>,
): boolean {
  if (!governedEvidence(policy, evidence)) return false;
  const report = output.trim();
  const match =
    /^Lockfile advisories: 0 of (\d+) (advisory|advisories) on (\d+) locked package versions call for action/.exec(
      report,
    );
  if (!match) return false;
  const advisoryCount = Number(match[1]);
  const lockedPackageCount = Number(match[3]);
  const expectedHeader = `Lockfile advisories: 0 of ${advisoryCount} ${advisoryCount === 1 ? "advisory" : "advisories"} on ${lockedPackageCount} locked package versions call for action`;
  if (
    !Number.isSafeInteger(advisoryCount) ||
    !Number.isSafeInteger(lockedPackageCount) ||
    report !== `${expectedHeader}${unstaleNoActionExplanation}` ||
    unstaleFindings(report).length
  )
    return false;
  const expected = Object.values(evidence).reduce((total, ids) => total + ids.length, 0);
  return advisoryCount === expected;
}

export async function rejectedZodAdvisory(
  output: string,
  allowedOtherIdentities: readonly string[] = [],
): Promise<boolean> {
  if (!rejectedZodFindingShape(output, allowedOtherIdentities)) return false;
  const disposition = await json<{
    package: string;
    version: string;
    cve: string;
    authorityURL: string;
    githubURL: string;
  }>(repository, "tools/unstale/advisory-disposition.json");
  assert.equal(disposition.package, "zod");
  assert.equal(disposition.version, "4.6.7");
  assert.equal(disposition.cve, "CVE-2023-54404");
  assert.equal(disposition.authorityURL, cveAuthority);
  assert.equal(disposition.githubURL, githubAuthority);
  const observations: { url: string; sha256: string }[] = [];
  const fetchSource = async (url: string): Promise<unknown> => {
    const raw = await readAdvisoryAuthority(url, process.env.GITHUB_TOKEN);
    observations.push({ url, sha256: hash(raw) });
    return JSON.parse(raw.toString()) as unknown;
  };
  validateRejectedZodAuthorities(
    await fetchSource(disposition.authorityURL),
    await fetchSource(disposition.githubURL),
  );
  await mkdir(resolve(repository, "dist/supply-chain"), { recursive: true });
  await writeFile(
    resolve(repository, "dist/supply-chain/advisory-disposition.json"),
    `${JSON.stringify({ ...disposition, observedAt: new Date().toISOString(), observations, result: "CVE authority rejects ID; GHSA range excludes pinned 4.6.7; stale Git-only OSV record remains disclosed" }, null, 2)}\n`,
  );
  console.log(
    "unstale CVE-2023-54404/zod4.6.7: current CVE authority REJECTED; current GHSA affects <4.6.6. Exact stale-feed disposition verified; all other actionable findings still block.",
  );
  return true;
}

import { json } from "./check-pins.ts";

// unstale v0.3.1 onboarding::Bound gives a short positive --wait at least 60s
// for setup and twice that for its last-resort report/exit. Leave another 30s
// (its default public-request timeout) for process/config startup and shutdown.
// --wait 0 instead selects a 300s setup bound; it does not mean immediate setup.
// https://github.com/vuca-dev/unstale/blob/v0.3.1/local/cli/src/onboarding.rs
const coverageTimeout = 150_000;

/** Public coverage only: never select model inference or read a user's model setup. */
export function unstaleEnvironment(input: NodeJS.ProcessEnv = process.env): NodeJS.ProcessEnv {
  const env: NodeJS.ProcessEnv = {
    UNSTALE_CACHE_DIR: resolve(repository, ".unstale/cache"),
    UNSTALE_CONFIG_DIR: resolve(repository, ".unstale/tool-config"),
    // Official v0.3.1 util::EDGE_INFERENCE_DEFAULT is true. Keep this governed
    // public registry/coverage check from collecting credentials or starting model steps.
    UNSTALE_EDGE_INFERENCE: "0",
  };
  for (const key of [
    "PATH",
    "HOME",
    "USERPROFILE",
    "LOCALAPPDATA",
    "APPDATA",
    "SystemRoot",
    "WINDIR",
    "TMPDIR",
    "TEMP",
    "TMP",
    "CI",
  ])
    if (input[key]) env[key] = input[key];
  const proxy = input.FORTIPI_UNSTALE_COVERAGE_PROXY;
  if (proxy !== undefined) {
    const match = /^http:\/\/127\.0\.0\.1:([1-9]\d{3,4})$/.exec(proxy);
    const port = Number(match?.[1]);
    assert.ok(
      match?.[0] === proxy && port >= 1024 && port <= 65535,
      "Expected a canonical private loopback CONNECT proxy for public Unstale coverage",
    );
    env.HTTPS_PROXY = proxy;
  }
  return env;
}

async function execute(
  binary: string,
  args: string[],
  timeout = 45_000,
): Promise<{ code: number; output: string }> {
  const operation = args[0];
  assert.ok(
    operation &&
      ["--version", "init", "notify", "status", "sync", "advisories"].includes(operation),
    "Unknown public unstale operation",
  );
  return new Promise((accept, reject) => {
    // Public registry/catalog queries receive no registry or application credentials.
    const env = unstaleEnvironment();
    const child = spawn(binary, args, {
      cwd: repository,
      env,
      stdio: ["ignore", "pipe", "pipe"],
      windowsHide: true,
    });
    let output = "";
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill("SIGKILL");
    }, timeout);
    const collect = (data: Buffer): void => {
      output += data.toString();
      if (output.length > 2_000_000) child.kill("SIGKILL");
    };
    child.stdout.on("data", collect);
    child.stderr.on("data", collect);
    child.once("error", (error) => {
      clearTimeout(timer);
      reject(error);
    });
    child.once("exit", (code) => {
      clearTimeout(timer);
      if (timedOut || output.length > 2_000_000)
        reject(
          new Error(
            `unstale ${operation} ${timedOut ? "timeout" : "output limit"}; coverage unavailable; retry after checking service`,
          ),
        );
      else accept({ code: code ?? 1, output });
    });
  });
}

async function main(): Promise<void> {
  const key = `${process.platform}-${process.arch}`;
  assert.ok(
    ["darwin-arm64", "darwin-x64", "linux-arm64", "linux-x64", "win32-x64"].includes(key),
    `Unsupported unstale platform ${key}`,
  );
  const name = `@unstale/cli-${key}`;
  const review = await json<SupplyChain>(repository, "tools/unstale/supply-chain.json");
  const record = review.packages[`${name}@0.3.1`];
  assert.ok(record, "Missing unstale native archive review");
  const require = createRequire(resolve(repository, "tools/unstale/package.json"));
  const launcherRequire = createRequire(require.resolve("@unstale/cli/package.json"));
  const manifest = launcherRequire.resolve(`${name}/package.json`);
  const relative = `bin/unstale${process.platform === "win32" ? ".exe" : ""}`;
  const binary = resolve(dirname(manifest), relative);
  const entries = archiveEntries(await archive(name, "0.3.1", record.integrity));
  const expected = entries.get(`package/${relative}`);
  assert.ok(expected, "Missing native unstale binary in reviewed archive");
  assert.equal(
    hash(await readFile(binary)),
    hash(expected),
    "Installed unstale native integrity mismatch",
  );
  assert.equal((await execute(binary, ["--version"])).output.trim(), "unstale 0.3.1");
  let initialized = true;
  try {
    await access(resolve(repository, ".unstale/config.json"));
  } catch {
    initialized = false;
  }
  if (!initialized) {
    const init = await execute(
      binary,
      ["init", "--yes", "--mode", "personal", "--no-animation", "--wait", "10"],
      coverageTimeout,
    );
    assert.equal(init.code, 0, `unstale setup failed: ${init.output}`);
  }
  const notify = await execute(binary, ["notify"]);
  assert.equal(notify.code, 0, `unstale notify failed: ${notify.output}`);
  const status = await execute(
    binary,
    ["status", "--wait", "10", "--no-animation"],
    coverageTimeout,
  );
  assert.equal(status.code, 0, `unstale status failed: ${status.output}`);
  const sync = await execute(binary, ["sync"], 60_000);
  const security = await checkSecurityOverrides({ root: repository, live: true, stale: true });
  const advisories = await execute(binary, ["advisories"]);
  assert.equal(advisories.code, 0, `unstale advisory lookup failed: ${advisories.output}`);
  const advisoryUnavailable =
    advisories.output.trim() ===
    "No lockfile advisory report yet: `unstale sync` reads OSV (cached a day).";
  assert.ok(
    advisoryUnavailable ||
      governedUnstaleSummary(advisories.output, security.policy, security.findings) ||
      (governedUnstaleFindings(advisories.output, security.policy, security.findings) &&
        (!unstaleFindings(advisories.output).some(
          ({ identity }) => identity === rejectedZodIdentity,
        ) ||
          (await rejectedZodAdvisory(advisories.output, Object.keys(security.findings))))),
    `Actionable unstale security findings: ${advisories.output}`,
  );
  if (advisoryUnavailable || sync.code !== 0)
    console.error(
      "unstale advisory refresh DEGRADED; retry unstale:check; fresh full-graph OSV review remains required",
    );
  const report = await readFile(resolve(repository, ".unstale/onboarding-report.md"), "utf8");
  const coverage = await readFile(resolve(repository, ".unstale/state/coverage.json"), "utf8");
  const acknowledged =
    !/no shared coverage acknowledged|no acknowledged public coverage|nothing was checked|no dependencies were read/i.test(
      `${status.output}\n${report}`,
    );
  await mkdir(resolve(repository, "dist/supply-chain"), { recursive: true });
  await writeFile(
    resolve(repository, "dist/supply-chain/unstale.json"),
    `${JSON.stringify({ version: "0.3.1", platform: key, notifyExit: notify.code, statusExit: status.code, syncExit: sync.code, advisoryExit: advisories.code, advisoryCoverage: advisoryUnavailable || sync.code !== 0 ? "degraded" : "checked", acknowledged, reportSha256: hash(Buffer.from(report)), coverageSha256: hash(Buffer.from(coverage)), observedAt: new Date().toISOString() }, null, 2)}\n`,
  );
  console.log(
    status.output
      .split("\n")
      .filter((line) => /Mapping your stack|Mapped \d+ direct|Coverage ·|Scope ·/.test(line))
      .join("\n"),
  );
  console.log(
    `unstale catalog/coverage: ${acknowledged ? "see saved report for acknowledged and missing packages" : "DEGRADED — no coverage acknowledgment; retry pnpm run unstale:check; exact OSV graph check remains separate"}`,
  );
}

if (import.meta.main) await main();
