import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { lookup } from "node:dns/promises";
import { once } from "node:events";
import {
  chmod,
  chown,
  lstat,
  mkdir,
  readFile,
  readlink,
  realpath,
  rm,
  writeFile,
} from "node:fs/promises";
import { createServer, get } from "node:https";
import { join } from "node:path";
import type { TLSSocket } from "node:tls";
import { fileURLToPath, URL } from "node:url";
import { promisify } from "node:util";
import {
  type FixtureTLS,
  fixtureTLS,
  syntheticWorkersHostname,
} from "../../../tests/clients/fixture-tls.ts";

const execute = promisify(execFile);
const tools = { ip: "/usr/sbin/ip", mount: "/usr/bin/mount", sudo: "/usr/bin/sudo" } as const;
const origin = new URL(`https://${syntheticWorkersHostname}`);
const repo = fileURLToPath(new URL("../../../", import.meta.url));
const script = fileURLToPath(import.meta.url);
const network = "/proc/self/ns/net";
const mounts = "/proc/self/ns/mnt";
const captureTest = "owned stale executor capture uses the isolated Workers HTTPS origin";
const stages = [
  "controller",
  "namespaces",
  "fixture",
  "trust",
  "unprivileged-port",
  "capture",
  "receipt",
] as const;
let stage: (typeof stages)[number] = "controller";
const captureRefusal =
  /Synthetic capture case capture-(?:success|ambiguous|occupied|wrong|unsaved): (?:invalid-request|requests-[0-9])/;
let control: string | undefined;

function childControl(error: unknown, field: "stdout" | "stderr") {
  if (!error || typeof error !== "object") return;
  const output = (error as Record<string, unknown>)[field];
  if (typeof output === "string") return output;
}

async function run(tool: keyof typeof tools, args: string[]) {
  return (await execute(tools[tool], args, { timeout: 60_000, maxBuffer: 32_768 })).stdout;
}

export async function proveOnlyLoopback() {
  const interfaces = JSON.parse(await run("ip", ["-j", "link", "show"]));
  assert.ok(Array.isArray(interfaces));
  assert.deepEqual(
    interfaces.map(({ ifname }) => ifname),
    ["lo"],
  );
  for (const family of ["-4", "-6"])
    assert.deepEqual(
      JSON.parse(await run("ip", ["-j", family, "route", "show", "table", "main"])),
      [],
    );
}

export async function assertIsolatedSyntheticOrigin(root: string) {
  assert.equal(process.platform, "linux");
  await proveOnlyLoopback();
  const fixtureHosts = await lstat(join(root, "hosts-fixture"));
  const boundHosts = await lstat("/etc/hosts");
  assert.ok(fixtureHosts.isFile() && boundHosts.isFile());
  assert.equal(boundHosts.dev, fixtureHosts.dev);
  assert.equal(boundHosts.ino, fixtureHosts.ino);
  const mounts = (await readFile("/proc/self/mountinfo", "utf8")).split("\n");
  const hostBindings = mounts
    .map((line) => line.split(" "))
    .filter((fields) => fields[4] === "/etc/hosts");
  assert.equal(hostBindings.length, 1);
  assert.ok(hostBindings[0]?.[5]?.split(",").includes("ro"));
  assert.deepEqual(await lookup(syntheticWorkersHostname, { all: true }), [
    { address: "127.0.0.1", family: 4 },
  ]);
}

export async function verifyNamespaceAncestor(pid: string) {
  assert.match(pid, /^[1-9]\d{0,8}$/);
  let current = process.ppid;
  for (let depth = 0; depth < 32 && current > 1; depth++) {
    if (String(current) === pid) {
      assert.notEqual(await readlink(network), await readlink(`/proc/${pid}/ns/net`));
      assert.notEqual(await readlink(mounts), await readlink(`/proc/${pid}/ns/mnt`));
      const status = await readFile(`/proc/${pid}/status`, "utf8");
      const owner = (field: "Uid" | "Gid") => {
        const value = new RegExp(
          `^${field}:\\s+([1-9]\\d{0,8})[ \\t]+\\1[ \\t]+\\1[ \\t]+\\1$`,
          "m",
        ).exec(status)?.[1];
        assert.ok(value);
        return Number(value);
      };
      return { uid: owner("Uid"), gid: owner("Gid") };
    }
    const status = await readFile(`/proc/${current}/status`, "utf8");
    const parent = /^PPid:\s+(\d+)$/m.exec(status)?.[1];
    assert.ok(parent);
    current = Number(parent);
  }
  throw new Error("Synthetic namespace controller not present");
}

/** Closed child environment for the separate operated Workerd rehearsal. */
export async function isolatedOriginEnvironment(directory: string, ca: string) {
  await mkdir(directory, { mode: 0o700 });
  const folders = {
    HOME: join(directory, "home"),
    TMPDIR: join(directory, "tmp"),
    XDG_CONFIG_HOME: join(directory, "config"),
    XDG_CACHE_HOME: join(directory, "cache"),
    XDG_DATA_HOME: join(directory, "data"),
    XDG_STATE_HOME: join(directory, "state"),
  };
  for (const path of Object.values(folders)) await mkdir(path, { mode: 0o700 });
  const configs = {
    NPM_CONFIG_USERCONFIG: join(directory, "user.npmrc"),
    NPM_CONFIG_GLOBALCONFIG: join(directory, "global.npmrc"),
  };
  for (const path of Object.values(configs)) await writeFile(path, "", { mode: 0o600, flag: "wx" });
  return {
    ...folders,
    ...configs,
    PATH: "/usr/bin:/bin:/usr/sbin:/sbin",
    LANG: "C.UTF-8",
    LC_ALL: "C",
    NODE_EXTRA_CA_CERTS: ca,
  };
}

async function proveCapture(tls: FixtureTLS, owner: { uid: number; gid: number }) {
  stage = "unprivileged-port";
  await execute("/usr/sbin/sysctl", ["-w", "net.ipv4.ip_unprivileged_port_start=443"], {
    timeout: 5000,
  });
  for (const path of [tls.directory, tls.ca, tls.cert, tls.key])
    await chown(path, owner.uid, owner.gid);
  const test = fileURLToPath(
    new URL("./selection-cleanup-intent-readback.test.ts", import.meta.url),
  );
  stage = "capture";
  const capture = await execute(
    "/usr/bin/setpriv",
    [
      "--reuid",
      String(owner.uid),
      "--regid",
      String(owner.gid),
      "--clear-groups",
      "--no-new-privs",
      process.execPath,
      "--test",
      "--test-reporter=tap",
      `--test-name-pattern=^${captureTest}$`,
      test,
    ],
    {
      cwd: repo,
      timeout: 30_000,
      maxBuffer: 32_768,
      env: {
        PATH: "/usr/bin:/bin:/usr/sbin:/sbin",
        LC_ALL: "C",
        HOME: tls.directory,
        NODE_EXTRA_CA_CERTS: tls.ca,
        FORTIPI_SYNTHETIC_STALE_NAMESPACE_ROOT: tls.directory,
      },
    },
  ).catch((error: unknown) => {
    control = captureRefusal.exec(childControl(error, "stdout") ?? "")?.[0];
    throw new Error("Synthetic capture did not complete");
  });
  assert.match(capture.stdout, new RegExp(`^ok 1 - ${captureTest}$`, "m"));
  assert.match(capture.stdout, /^# pass 1$/m);
  assert.match(capture.stdout, /^# skipped 0$/m);
  assert.equal(capture.stderr, "");
}

async function proveInNamespace(controller: string) {
  stage = "namespaces";
  assert.equal(process.platform, "linux");
  assert.equal(process.getuid?.(), 0);
  const owner = await verifyNamespaceAncestor(controller);
  await proveOnlyLoopback();
  await run("mount", ["--make-rprivate", "/"]);
  await run("ip", ["link", "set", "dev", "lo", "up"]);
  await proveOnlyLoopback();

  stage = "fixture";
  const tls = await fixtureTLS("synthetic-workers-origin");
  try {
    const hosts = join(tls.directory, "hosts-fixture");
    await writeFile(hosts, `127.0.0.1 localhost ${syntheticWorkersHostname}\n`, {
      flag: "wx",
      mode: 0o600,
    });
    await chmod(hosts, 0o644);
    await run("mount", ["--bind", hosts, "/etc/hosts"]);
    try {
      await run("mount", ["-o", "remount,bind,ro", "/etc/hosts"]);
      stage = "trust";
      assert.deepEqual(await lookup(syntheticWorkersHostname, { all: true }), [
        { address: "127.0.0.1", family: 4 },
      ]);
      assert.equal(origin.port, "");
      let requests = 0;
      let matched = false;
      const server = createServer(
        { key: await readFile(tls.key), cert: await readFile(tls.cert) },
        (request, response) => {
          requests++;
          const peer = request.socket as TLSSocket;
          matched =
            peer.servername === syntheticWorkersHostname &&
            request.headers.host === syntheticWorkersHostname &&
            request.url === "/fixture" &&
            request.method === "GET" &&
            request.headers.authorization === undefined;
          response.writeHead(matched ? 204 : 400).end();
        },
      );
      server.listen(443, "127.0.0.1");
      await once(server, "listening");
      try {
        function request(ca?: Buffer): Promise<number | undefined> {
          return new Promise((resolve, reject) => {
            const request = get(
              new URL("/fixture", origin),
              {
                agent: false,
                rejectUnauthorized: true,
                signal: AbortSignal.timeout(5_000),
                ...(ca ? { ca } : {}),
              },
              (response) => {
                response.resume();
                response.once("end", () => resolve(response.statusCode));
                response.once("error", reject);
              },
            );
            request.once("error", reject);
          });
        }
        await assert.rejects(request(), (error: unknown) =>
          [
            "SELF_SIGNED_CERT_IN_CHAIN",
            "UNABLE_TO_VERIFY_LEAF_SIGNATURE",
            "UNABLE_TO_GET_ISSUER_CERT_LOCALLY",
          ].includes((error as NodeJS.ErrnoException).code ?? ""),
        );
        assert.equal(requests, 0);
        assert.equal(await request(await readFile(tls.ca)), 204);
        assert.equal(requests, 1);
        assert.ok(matched);
        await proveOnlyLoopback();
      } finally {
        const closed = once(server, "close");
        server.close();
        server.closeAllConnections();
        await closed;
      }
      await proveCapture(tls, owner);
      await proveOnlyLoopback();
    } finally {
      await execute("/usr/bin/umount", ["/etc/hosts"], { timeout: 5_000, maxBuffer: 32_768 });
    }
  } finally {
    await rm(tls.directory, { recursive: true, force: true });
  }
  process.stdout.write(
    `${JSON.stringify({ schemaVersion: 1, outcome: "pass", componentOnly: true, distinctNetworkAndMountNamespaces: true, loopbackOnly: true, defaultHttpsPort: true, fixtureHostnameAndTlsVerified: true, untrustedCaRefusedBeforeHttp: true, requests: 1, ownedStaleCaptureControls: 5 })}\n`,
  );
}

async function main() {
  if (process.argv[2] === "namespace") {
    const controller = process.argv[3];
    assert.ok(controller && process.argv.length === 4);
    await proveInNamespace(controller);
    return;
  }
  assert.equal(process.platform, "linux");
  assert.equal(process.versions.node, "26.15.1");
  assert.ok((process.getuid?.() ?? 0) > 0 && (process.getgid?.() ?? 0) > 0);
  assert.equal(process.argv.length, 2);
  assert.equal(process.env.GITHUB_ACTIONS, "true");
  assert.equal(process.env.GITHUB_REPOSITORY, "scottdraper8/fortipi");
  assert.equal(process.env.GITHUB_REF, "refs/heads/ci/fortipi-origin-proof-owned-stale");
  assert.equal(process.env.GITHUB_JOB, "synthetic-origin");
  assert.equal(`${await realpath(process.cwd())}/`, repo);
  for (const key of [
    "FORTIPI_ADMIN_TOKEN",
    "CLOUDFLARE_API_TOKEN",
    "CLOUDFLARE_ACCOUNT_ID",
    "GITHUB_TOKEN",
  ])
    assert.ok(!Object.hasOwn(process.env, key));
  const result = await run("sudo", [
    "-n",
    "/usr/bin/env",
    "-i",
    "PATH=/usr/bin:/bin:/usr/sbin:/sbin",
    "LC_ALL=C",
    "/usr/bin/unshare",
    "--net",
    "--mount",
    "--fork",
    "--kill-child",
    process.execPath,
    script,
    "namespace",
    String(process.pid),
  ]).catch((error: unknown) => {
    const stderr = childControl(error, "stderr");
    if (stderr !== undefined) {
      const label = /^Synthetic Workers HTTPS fixture refused: ([a-z-]+)$/m.exec(stderr)?.[1];
      stage = stages.find((candidate) => candidate === label) ?? stage;
      control = captureRefusal.exec(stderr)?.[0];
    }
    throw new Error("Synthetic namespace did not complete");
  });
  stage = "receipt";
  assert.ok(result.length < 1024);
  const value = JSON.parse(result);
  assert.equal(value.outcome, "pass");
  assert.equal(value.requests, 1);
  assert.equal(value.ownedStaleCaptureControls, 5);
  process.stdout.write(`${JSON.stringify(value)}\n`);
}

if (import.meta.main) {
  try {
    await main();
  } catch {
    process.stderr.write(`Synthetic Workers HTTPS fixture refused: ${stage}\n`);
    if (control) process.stderr.write(`${control}\n`);
    process.exitCode = 1;
  }
}
