import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { lookup } from "node:dns/promises";
import { once } from "node:events";
import { readFile, readlink, realpath, rm, writeFile } from "node:fs/promises";
import { createServer, get } from "node:https";
import { join } from "node:path";
import type { TLSSocket } from "node:tls";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { fixtureTLS, syntheticWorkersHostname } from "../../../tests/clients/fixture-tls.ts";

const execute = promisify(execFile);
const tools = { ip: "/usr/sbin/ip", mount: "/usr/bin/mount", sudo: "/usr/bin/sudo" } as const;
const origin = new URL(`https://${syntheticWorkersHostname}`);
const repo = fileURLToPath(new URL("../../../", import.meta.url));
const script = fileURLToPath(import.meta.url);
const network = "/proc/self/ns/net";
const mounts = "/proc/self/ns/mnt";

async function run(tool: keyof typeof tools, args: string[]) {
  return (await execute(tools[tool], args, { timeout: 60_000, maxBuffer: 32_768 })).stdout;
}

async function proveOnlyLoopback() {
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

async function verifyNamespaceAncestor(pid: string) {
  assert.match(pid, /^[1-9]\d{0,8}$/);
  let current = process.ppid;
  for (let depth = 0; depth < 32 && current > 1; depth++) {
    if (String(current) === pid) {
      assert.notEqual(await readlink(network), await readlink(`/proc/${pid}/ns/net`));
      assert.notEqual(await readlink(mounts), await readlink(`/proc/${pid}/ns/mnt`));
      return;
    }
    const status = await readFile(`/proc/${current}/status`, "utf8");
    const parent = /^PPid:\s+(\d+)$/m.exec(status)?.[1];
    assert.ok(parent);
    current = Number(parent);
  }
  throw new Error("Synthetic namespace controller not present");
}

async function proveInNamespace(controller: string) {
  assert.equal(process.platform, "linux");
  assert.equal(process.getuid?.(), 0);
  await verifyNamespaceAncestor(controller);
  await proveOnlyLoopback();
  await run("mount", ["--make-rprivate", "/"]);
  await run("ip", ["link", "set", "dev", "lo", "up"]);
  await proveOnlyLoopback();

  const tls = await fixtureTLS("synthetic-workers-origin");
  try {
    const hosts = join(tls.directory, "hosts-fixture");
    await writeFile(hosts, `127.0.0.1 localhost ${syntheticWorkersHostname}\n`, {
      flag: "wx",
      mode: 0o600,
    });
    await run("mount", ["--bind", hosts, "/etc/hosts"]);
    try {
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
    } finally {
      await execute("/usr/bin/umount", ["/etc/hosts"], { timeout: 5_000, maxBuffer: 32_768 });
    }
  } finally {
    await rm(tls.directory, { recursive: true, force: true });
  }
  process.stdout.write(
    `${JSON.stringify({ schemaVersion: 1, outcome: "pass", componentOnly: true, distinctNetworkAndMountNamespaces: true, loopbackOnly: true, defaultHttpsPort: true, fixtureHostnameAndTlsVerified: true, untrustedCaRefusedBeforeHttp: true, requests: 1 })}\n`,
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
  assert.equal(process.argv.length, 2);
  assert.equal(process.env.GITHUB_ACTIONS, "true");
  assert.equal(process.env.GITHUB_REPOSITORY, "scottdraper8/fortipi");
  assert.equal(process.env.GITHUB_REF, "refs/heads/ci/fortipi-origin-proof-synthetic-https");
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
  ]);
  assert.ok(result.length < 1024);
  const value = JSON.parse(result);
  assert.equal(value.outcome, "pass");
  assert.equal(value.requests, 1);
  process.stdout.write(`${JSON.stringify(value)}\n`);
}

if (import.meta.main) {
  try {
    await main();
  } catch {
    process.stderr.write("Synthetic Workers HTTPS fixture refused\n");
    process.exitCode = 1;
  }
}
