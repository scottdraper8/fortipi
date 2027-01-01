import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { once } from "node:events";
import {
  chmod,
  lstat,
  mkdir,
  mkdtemp,
  readdir,
  readFile,
  realpath,
  rename,
  rm,
  symlink,
  truncate,
  writeFile,
} from "node:fs/promises";
import { createServer, type Server } from "node:http";
import type { AddressInfo, Socket } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import { projectRegistryCliExpectedMembers } from "../../registry-cli-expected-members.ts";
import { verifyRegistryCliInstalledBytes } from "../../registry-cli-installed-bytes.ts";
import type { RegistryCliPhysicalPlan } from "../../registry-cli-physical-plan.ts";
import {
  type NpmLockDiscoveryScope,
  type NpmOfflineReifyScope,
  type RegistryNpmInspection,
  type RegistryNpmPreflight,
  type ReviewedNpmArchive,
  withRegistryNpmTree,
} from "../../registry-npm-lock.ts";

type Command = Parameters<NpmLockDiscoveryScope["runLockOnly"]>[0];
const fixtureBin = "#!/bin/sh\nprintf fixture\n";
const sha256 = (bytes: string | Uint8Array) => createHash("sha256").update(bytes).digest("hex");

function confinedExec(
  cwd: string,
  exec: string,
  args: readonly string[],
  {
    env = { HOME: cwd, PATH: cwd, LANG: "C" },
    port,
    writable = [],
    readable = [],
    input,
  }: {
    env?: Command["env"];
    port?: number;
    writable?: readonly string[];
    readable?: readonly string[];
    input?: Uint8Array;
  } = {},
): Promise<Buffer> {
  const paths = (filter: string, values: readonly string[]) =>
    values.map((path) => `(${filter} ${JSON.stringify(path)})`).join(" ");
  const ancestors = new Set<string>();
  for (const start of [cwd, exec, ...readable]) {
    for (let path = dirname(start); path !== "/"; path = dirname(path)) ancestors.add(path);
  }
  const profile = [
    "(version 1)",
    "(allow default)",
    "(deny network*)",
    "(deny mach-lookup)",
    "(deny process-fork)",
    "(deny process-exec)",
    `(allow process-exec ${paths("literal", [exec])})`,
    "(deny file-read*)",
    `(allow file-read* ${paths("subpath", ["/System", "/usr/lib", "/usr/share", ...readable])})`,
    `(allow file-read* ${paths("literal", ["/", cwd, exec, "/dev/null", "/dev/random", "/dev/urandom"])})`,
    `(allow file-read-metadata ${paths("literal", [...ancestors])})`,
    '(deny file-read* (regex #"/(\\.npmrc|npmrc)$"))',
    "(deny file-write*)",
    ...(writable.length ? [`(allow file-write* ${paths("subpath", writable)})`] : []),
    ...(port === undefined ? [] : [`(allow network-outbound (remote tcp "localhost:${port}"))`]),
  ].join("\n");
  return new Promise((resolve, reject) => {
    const child = spawn("/usr/bin/sandbox-exec", ["-p", profile, exec, ...args], {
      cwd,
      env,
      stdio: ["pipe", "pipe", "ignore"],
    });
    let failed = false;
    let size = 0;
    const chunks: Buffer[] = [];
    const abort = () => {
      failed = true;
      child.kill("SIGKILL");
    };
    const timer = setTimeout(abort, 15_000);
    child.on("error", () => {
      failed = true;
    });
    child.stdout.on("data", (chunk: Buffer) => {
      size += chunk.length;
      if (size > 16 * 1024 * 1024) abort();
      else chunks.push(chunk);
    });
    child.stdin.on("error", abort);
    child.stdin.end(input);
    child.on("close", (code, signal) => {
      clearTimeout(timer);
      if (failed || code !== 0) reject(new Error(`confined child failed (${code ?? signal})`));
      else resolve(Buffer.concat(chunks, size));
    });
  });
}

async function archive(parent: string, id: string, manifest: object, bundle?: object) {
  const dir = join(parent, id);
  const pkg = join(dir, "package");
  await mkdir(pkg, { recursive: true });
  async function member(path: string, content: string, mode: number) {
    await writeFile(path, content, { flag: "wx", mode });
    await chmod(path, mode);
  }
  await member(join(pkg, "package.json"), JSON.stringify(manifest), 0o644);
  if (bundle) {
    const bundled = join(pkg, "node_modules/fixture-inside");
    await mkdir(bundled, { recursive: true });
    await member(join(bundled, "package.json"), JSON.stringify(bundle), 0o644);
    await member(join(pkg, "fixture-bin"), fixtureBin, 0o755);
  }
  const tarball = join(dir, "archive.tgz");
  await confinedExec(dir, "/usr/bin/bsdtar", ["-czf", tarball, "package"], {
    readable: [dir],
    writable: [dir],
  });
  return readFile(tarball);
}

function reviewed(
  name: string,
  version: string,
  locator: string,
  bytes: Buffer,
): ReviewedNpmArchive {
  return {
    name,
    version,
    locator,
    sha256: createHash("sha256").update(bytes).digest("hex"),
    integrity: `sha512-${createHash("sha512").update(bytes).digest("base64")}`,
  };
}

async function start(server: Server): Promise<number> {
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  return (server.address() as AddressInfo).port;
}

async function stop(server: Server): Promise<void> {
  if (!server.listening) return;
  const closed = once(server, "close");
  server.close();
  server.closeAllConnections();
  await closed;
}

async function absent(path: string) {
  await assert.rejects(lstat(path), { code: "ENOENT" });
}

const readObservation = `
const fs = require('node:fs');
const flags = fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK;
const fd = fs.openSync(process.argv[1], flags);
try {
  const before = fs.fstatSync(fd);
  if (!before.isFile() || before.nlink !== 1 || before.size > 16 * 1024 * 1024) throw new Error();
  const bytes = Buffer.alloc(before.size);
  for (let offset = 0; offset < bytes.length;) {
    const n = fs.readSync(fd, bytes, offset, bytes.length - offset, offset);
    if (n === 0) throw new Error();
    offset += n;
  }
  if (fs.readSync(fd, Buffer.alloc(1), 0, 1, bytes.length) !== 0) throw new Error();
  process.stdout.write(bytes);
} finally {
  fs.closeSync(fd);
}
`;

const cacheAccess = `
const [npm, cache, locator, mode] = process.argv.slice(1);
const requireNpm = require('node:module').createRequire(npm);
const cacache = requireNpm('cacache');
const pipeline = require('node:stream/promises').pipeline;
const key = 'fixture:' + locator;
const access = async () => {
  if (mode === 'put') {
    await pipeline(process.stdin, cacache.put.stream(cache, key, { algorithms: ['sha512'] }));
  } else {
    const entry = await cacache.get.info(cache, key);
    if (!entry || !/^sha512-/.test(entry.integrity) || entry.size > Number(mode)) throw new Error();
    // npm reifies by content digest. Read that actual content via the exact locator's index.
    await pipeline(cacache.get.stream.byDigest(cache, entry.integrity), process.stdout);
  }
};
access().catch(() => { process.exitCode = 1; });
`;

const fetchArchive = `
const request = require('node:http').get(process.argv[1], { agent: false }, (response) => {
  if (response.statusCode !== 200) {
    process.exitCode = 1;
    response.destroy();
    return;
  }
  let size = 0;
  response.on('data', (chunk) => {
    size += chunk.length;
    if (size > Math.min(1024 * 1024, Number(process.argv[2]))) {
      process.exitCode = 1;
      response.destroy();
    } else process.stdout.write(chunk);
  });
  response.on('error', () => { process.exitCode = 1; });
});
request.on('error', () => { process.exitCode = 1; });
`;

const probeFilePolicy = `
const { readFileSync, writeFileSync, renameSync, symlinkSync, unlinkSync, mkdirSync, rmdirSync } = require('node:fs');
const { join, dirname } = require('node:path');
const assert = require('node:assert/strict');
const [mode, checkoutFile, witness, stage] = process.argv.slice(1);
const denied = (fn) => assert.throws(fn, (error) => ['EPERM', 'EACCES'].includes(error.code));
denied(() => readFileSync(checkoutFile));
denied(() => writeFileSync(checkoutFile, 'witness'));
if (mode === 'fetch') {
  denied(() => writeFileSync(witness, 'witness'));
  denied(() => writeFileSync(join(process.cwd(), 'fetch-output'), 'witness'));
  denied(() => mkdirSync(join(process.cwd(), 'fetch-dir')));
  denied(() => writeFileSync(join(stage, 'fetch-output'), 'witness'));
} else if (mode === 'discovery') {
  denied(() => writeFileSync(witness, 'witness'));
  denied(() => writeFileSync(join(dirname(process.cwd()), 'outside-project'), 'witness'));
} else {
  assert.equal(mode, 'offline');
  const install = join(process.cwd(), 'node_modules');
  const cache = join(dirname(process.cwd()), 'cache');
  const tmp = process.env.TMPDIR;
  mkdirSync(install);
  for (const dir of [install, cache, tmp]) writeFileSync(join(dir, 'allowed'), 'witness');
  const replacement = join(tmp, 'replacement');
  for (const name of ['package.json', 'package-lock.json']) {
    const bytes = readFileSync(name);
    writeFileSync(replacement, bytes);
    denied(() => writeFileSync(name, bytes));
    denied(() => renameSync(replacement, name));
    denied(() => unlinkSync(name));
    const alias = join(tmp, 'alias');
    symlinkSync(join(process.cwd(), name), alias);
    denied(() => writeFileSync(alias, bytes));
    unlinkSync(alias);
    assert.deepEqual(readFileSync(name), bytes);
  }
  denied(() => writeFileSync(join(process.cwd(), 'extra'), 'witness'));
  denied(() => writeFileSync(join(process.env.HOME, 'extra'), 'witness'));
  denied(() => renameSync(process.cwd(), join(tmp, 'project')));
  denied(() => renameSync(install, join(process.cwd(), 'relocated-install')));
  for (const dir of [install, cache, tmp]) unlinkSync(join(dir, 'allowed'));
  unlinkSync(replacement);
  rmdirSync(install);
}
`;

const probe = `
const socket = require('node:net').connect(Number(process.argv[1]), '127.0.0.1');
socket.once('connect', () => socket.end());
socket.once('error', (error) => { process.exitCode = ['EPERM', 'EACCES'].includes(error.code) ? 71 : 72; });
`;

test("inspection retains admitted addresses and drains bounded cache reads before removing scratch", {
  timeout: 15000,
}, async (t) => {
  const parent = await mkdtemp(join(await realpath(tmpdir()), "test-registry-inspection-"));
  t.after(() => rm(parent, { recursive: true, force: true }));
  const checkout = join(parent, "checkout");
  const scratchParent = join(parent, "scratch");
  await mkdir(checkout);
  await mkdir(scratchParent);
  const registry = "http://127.0.0.1:1/";
  const bytes = Buffer.from("verified same-archive fixture");
  const fact = reviewed("fixture-root", "1.0.0", `${registry}root.tgz`, bytes);
  const rootPath = "node_modules/fixture-root";
  const repeatedPath = `${rootPath}/${rootPath}`;
  const bundlePath = "node_modules/fixture-bundle";
  const bundledAddress = `${rootPath}/${bundlePath}`;
  const input = {
    checkout,
    scratchParent,
    registry,
    roots: { "fixture-root": "1.0.0" },
    archives: [fact],
    bundles: [{ owner: fact, path: bundlePath, version: "2.0.0" }],
  };
  const addresses = [
    { kind: "external", path: rootPath, archive: fact },
    { kind: "external", path: repeatedPath, archive: fact },
    {
      kind: "bundled",
      path: bundledAddress,
      name: "fixture-bundle",
      version: "2.0.0",
      ownerAddress: rootPath,
      bundlePath,
    },
  ];
  const { version, locator: resolved, integrity } = fact;
  const lock = JSON.stringify({
    lockfileVersion: 3,
    packages: {
      "": { dependencies: input.roots },
      [rootPath]: { version, resolved, integrity, ignoredMetadata: "not admitted" },
      [repeatedPath]: { version, resolved, integrity },
      [bundledAddress]: { version: "2.0.0", inBundle: true },
    },
  });

  function fixture() {
    let discoverReads = 0;
    let cacheReads = 0;
    let cached: Uint8Array | undefined;
    let cacheDirectory: string | undefined;
    const discovery: NpmLockDiscoveryScope = {
      async runLockOnly({ cwd }) {
        await writeFile(join(cwd, "package-lock.json"), lock);
      },
      async readArchive(target) {
        assert.equal(target, resolved);
        assert.equal(discoverReads++, 0);
        return bytes;
      },
    };
    const offline: NpmOfflineReifyScope = {
      async seedVerifiedArchive(cache, archive) {
        assert.equal(archive.locator, resolved);
        cached = Buffer.from(archive.bytes);
        cacheDirectory = cache;
      },
      async readCachedArchive(_cache, archive) {
        assert.equal(archive.locator, resolved);
        assert.ok(cached);
        cacheReads++;
        return cached;
      },
      async runOfflineCi() {},
    };
    return {
      discovery,
      offline,
      cacheReads: () => cacheReads,
      cachedBacking: () => cached?.buffer,
      cacheDirectory: () => {
        assert.ok(cacheDirectory);
        return cacheDirectory;
      },
    };
  }

  await t.test("preflight sees only the admitted selection and closes before ci", async () => {
    const { discovery, offline, cacheReads, cacheDirectory } = fixture();
    const events: string[] = [];
    let preflightView: RegistryNpmPreflight | undefined;
    offline.runOfflineCi = async ({ cwd }) => {
      assert.deepEqual(events, ["preflight"]);
      assert.ok(preflightView);
      const { readArchive } = preflightView;
      assert.throws(() => readArchive(rootPath), { message: "npm_inspection_closed" });
      assert.equal(cwd, join(dirname(cacheDirectory()), "project"));
      await absent(join(cwd, "node_modules"));
      events.push("ci");
    };
    const result = await withRegistryNpmTree(
      input,
      discovery,
      offline,
      async ({ directory, ...view }) => {
        events.push("inspection");
        assert.ok(preflightView);
        const { readArchive, ...admitted } = preflightView;
        assert.throws(() => readArchive(rootPath), { message: "npm_inspection_closed" });
        assert.notEqual(view.readArchive, readArchive);
        assert.deepEqual(view, { ...admitted, readArchive: view.readArchive });
        assert.deepEqual(Buffer.from(await view.readArchive(rootPath)), bytes);
        assert.equal(await readFile(join(directory, "package-lock.json"), "utf8"), lock);
        return view.readArchive;
      },
      async (view) => {
        assert.equal(cacheReads(), 1);
        assert.deepEqual(view, {
          lockSha256: createHash("sha256").update(lock).digest("hex"),
          roots: input.roots,
          addresses,
          readArchive: view.readArchive,
        });
        assert.equal("directory" in view, false);
        assert.ok(Object.isFrozen(view) && Object.isFrozen(view.roots));
        assert.ok(Object.isFrozen(view.addresses) && view.addresses.every(Object.isFrozen));
        assert.ok(
          view.addresses.every((row) => row.kind === "bundled" || Object.isFrozen(row.archive)),
        );
        assert.throws(() => view.readArchive(bundledAddress), {
          message: "npm_inspection_address_unreviewed",
        });
        const first = await view.readArchive(repeatedPath);
        assert.deepEqual(Buffer.from(first), bytes);
        assert.equal(first.buffer.byteLength, bytes.length);
        first.fill(0);
        preflightView = view;
        events.push("preflight");
      },
    );
    assert.deepEqual(events, ["preflight", "ci", "inspection"]);
    assert.equal(cacheReads(), 3);
    assert.throws(() => result(rootPath), { message: "npm_inspection_closed" });
    assert.deepEqual(await readdir(scratchParent), []);
  });

  for (const [failure, message, expected] of [
    ["cache admission", "npm_cache_sha256_mismatch", []],
    ["preflight", "fixture preflight rejected", ["preflight"]],
    ["ci", "npm_offline_ci_failed", ["preflight", "ci"]],
  ] as const) {
    await t.test(`${failure} failure stops at its own boundary`, async () => {
      const { discovery, offline } = fixture();
      const events: string[] = [];
      const rejection = new Error("fixture preflight rejected");
      if (failure === "cache admission")
        offline.readCachedArchive = async () => Buffer.from("wrong bytes");
      offline.runOfflineCi = async () => {
        events.push("ci");
        throw new Error("fixture ci failed");
      };
      await assert.rejects(
        withRegistryNpmTree(
          input,
          discovery,
          offline,
          async () => {
            events.push("inspection");
          },
          async () => {
            events.push("preflight");
            if (failure === "preflight") throw rejection;
          },
        ),
        failure === "preflight" ? (error: unknown) => error === rejection : { message },
      );
      assert.deepEqual(events, expected);
      assert.deepEqual(await readdir(scratchParent), []);
    });
  }

  for (const [disturbance, message] of [
    ["lock rewrite", "npm_lock_changed"],
    ["cache replacement", "npm_phase_directory_invalid"],
    ["caught archive failure", "npm_inspection_archive_unavailable"],
  ] as const) {
    await t.test(`preflight does not admit a ${disturbance}`, async () => {
      const { discovery, offline, cacheDirectory, cacheReads } = fixture();
      const readCachedArchive = offline.readCachedArchive;
      offline.readCachedArchive = async (...args) =>
        disturbance === "caught archive failure" && cacheReads() === 1
          ? Buffer.from("wrong bytes")
          : readCachedArchive(...args);
      offline.runOfflineCi = async () => assert.fail("disturbed preflight reached ci");
      await assert.rejects(
        withRegistryNpmTree(
          input,
          discovery,
          offline,
          async () => assert.fail("disturbed preflight reached inspection"),
          async ({ readArchive }) => {
            const cache = cacheDirectory();
            if (disturbance === "lock rewrite") {
              await writeFile(join(dirname(cache), "project", "package-lock.json"), lock);
            } else if (disturbance === "cache replacement") {
              await rename(cache, `${cache}-original`);
              await mkdir(cache, { mode: 0o700 });
            } else {
              await assert.rejects(readArchive(rootPath), { message: "npm_cache_sha256_mismatch" });
            }
          },
        ),
        { message },
      );
      assert.deepEqual(await readdir(scratchParent), []);
    });
  }

  await t.test("repeated addresses share one archive admission but retain exact rows", async () => {
    const { discovery, offline, cacheReads, cachedBacking } = fixture();
    const callerInput = { ...input, roots: { ...input.roots } };
    await withRegistryNpmTree(callerInput, discovery, offline, async (tree) => {
      assert.equal(cacheReads(), 1);
      callerInput.roots["fixture-root"] = "2.0.0";
      assert.deepEqual(tree.roots, input.roots);
      assert.ok(Object.isFrozen(tree.roots));
      assert.deepEqual(tree.addresses, addresses);
      const retained = await tree.readArchive(repeatedPath);
      assert.deepEqual(Buffer.from(retained), bytes);
      assert.equal(retained.byteOffset, 0);
      assert.equal(retained.buffer.byteLength, bytes.byteLength);
      assert.notEqual(retained.buffer, cachedBacking());
      retained.fill(0);
      assert.deepEqual(Buffer.from(await tree.readArchive(rootPath)), bytes);
    });
    assert.deepEqual(await readdir(scratchParent), []);
  });

  await t.test("a later cache failure cannot be masked by the callback", async () => {
    const { discovery, offline } = fixture();
    const readCachedArchive = offline.readCachedArchive;
    let reified = false;
    offline.runOfflineCi = async () => {
      reified = true;
    };
    offline.readCachedArchive = async (...args) =>
      reified ? Buffer.from("different bytes") : readCachedArchive(...args);
    await assert.rejects(
      withRegistryNpmTree(input, discovery, offline, async (tree) => {
        await assert.rejects(tree.readArchive(rootPath), { message: "npm_cache_sha256_mismatch" });
        assert.throws(() => tree.readArchive(repeatedPath), {
          message: "npm_inspection_archive_unavailable",
        });
        return "not admitted";
      }),
      { message: "npm_inspection_archive_unavailable" },
    );
    assert.deepEqual(await readdir(scratchParent), []);
  });

  await t.test(
    "rewriting the same lock bytes during inspection invalidates the pinned result",
    async () => {
      const { discovery, offline } = fixture();
      await assert.rejects(
        withRegistryNpmTree(input, discovery, offline, async (tree) => {
          await writeFile(join(tree.directory, "package-lock.json"), lock);
          return "not admitted";
        }),
        { message: "npm_lock_changed" },
      );
      assert.deepEqual(await readdir(scratchParent), []);
    },
  );

  await t.test(
    "no cache port can start after the callback closes during initial pin checks",
    async () => {
      const { discovery, offline, cacheReads } = fixture();
      let pending: Promise<Uint8Array> | undefined;
      await assert.rejects(
        withRegistryNpmTree(input, discovery, offline, async (tree) => {
          pending = tree.readArchive(rootPath);
          return "not admitted";
        }),
        { message: "npm_inspection_closed" },
      );
      assert.ok(pending);
      await assert.rejects(pending, { message: "npm_inspection_closed" });
      assert.equal(cacheReads(), 1);
      assert.deepEqual(await readdir(scratchParent), []);
    },
  );

  for (const [phase, finish] of [
    ["preflight", "return"],
    ["preflight", "reject"],
    ["inspection", "reject"],
  ] as const) {
    await t.test(`${phase} must drain an outstanding read on ${finish}`, async () => {
      const { discovery, offline, cacheReads, cacheDirectory } = fixture();
      const openedRead = Promise.withResolvers<void>();
      const releaseRead = Promise.withResolvers<void>();
      const callbackExited = Promise.withResolvers<RegistryNpmPreflight>();
      let lateRead: Promise<Uint8Array> | undefined;
      const readCachedArchive = offline.readCachedArchive;
      let ciRuns = 0;
      offline.runOfflineCi = async () => {
        ciRuns++;
      };
      offline.readCachedArchive = async (...args) => {
        if (cacheReads() > 0) {
          openedRead.resolve();
          await releaseRead.promise;
        }
        return readCachedArchive(...args);
      };
      async function leaveReadPending(view: RegistryNpmPreflight) {
        try {
          const pending = view.readArchive(rootPath);
          lateRead = pending;
          assert.throws(() => view.readArchive(repeatedPath), {
            message: "npm_inspection_archive_unavailable",
          });
          await Promise.race([
            openedRead.promise,
            pending.then(() => assert.fail("fixture read bypassed latch")),
          ]);
          if (finish === "reject") throw new Error("fixture inspector stopped");
        } finally {
          callbackExited.resolve(view);
        }
      }
      const run = withRegistryNpmTree(
        input,
        discovery,
        offline,
        phase === "inspection"
          ? leaveReadPending
          : async () => assert.fail("interrupted preflight reached inspection"),
        phase === "preflight" ? leaveReadPending : undefined,
      );
      const result = assert.rejects(run, {
        message: finish === "reject" ? "fixture inspector stopped" : "npm_inspection_closed",
      });
      try {
        const view = await Promise.race([
          callbackExited.promise,
          result.then(() => assert.fail("fixture callback did not run")),
        ]);
        // Keep the port blocked while checking that the invocation cannot settle early.
        const blocked = Symbol();
        assert.equal(await Promise.race([result, delay(100, blocked)]), blocked);
        assert.throws(() => view.readArchive(rootPath), { message: "npm_inspection_closed" });
        const project = join(dirname(cacheDirectory()), "project");
        assert.equal(await readFile(join(project, "package-lock.json"), "utf8"), lock);
      } finally {
        releaseRead.resolve();
        await result;
      }
      assert.ok(lateRead);
      await assert.rejects(lateRead, { message: "npm_inspection_closed" });
      assert.equal(ciRuns, phase === "preflight" ? 0 : 1);
      assert.deepEqual(await readdir(scratchParent), []);
    });
  }
});

test("stock npm discovery and ci under distinct physical registry scopes", {
  skip:
    process.platform !== "darwin" && "fixture requires macOS sandbox-exec; no unconfined fallback",
}, async (t) => {
  assert.equal(process.versions.node, "26.15.1");
  const node = await realpath(process.execPath);
  const npmHome = join(dirname(node), "../lib/node_modules/npm");
  const npm = join(npmHome, "bin/npm-cli.js");
  const npmMode = "--import=data:text/javascript,process.umask(0o022)";
  const base = await mkdtemp(join(await realpath(tmpdir()), "test-registry-npm-lock-"));
  const scratchParent = join(base, "scratch");
  const checkout = join(base, "checkout");
  const requests: string[] = [];
  const checkoutFile = join(checkout, "checkout-witness");
  const witness = join(base, "controller-witness");
  const root = {
    name: "@fixture/fortipi-cli",
    version: "1.0.0",
    dependencies: { "fixture-leaf": "^1.0.0", "fixture-inside": "1.0.0" },
    bundleDependencies: ["fixture-inside"],
    optionalDependencies: { "fixture-optional": "1.0.0" },
    scripts: { postinstall: "printf ran > lifecycle-marker" },
    bin: { "fixture-bin": "fixture-bin" },
  };
  const inside = { name: "fixture-inside", version: "1.0.0" };
  const leaf = { name: "fixture-leaf", version: "1.0.0" };
  const newer = { ...leaf, version: "1.1.0" };
  const optional = { name: "fixture-optional", version: "1.0.0", os: ["freebsd"] };
  const tarballs = new Map<string, Buffer>();
  const packuments = new Map<string, object>();
  const server = createServer((request, response) => {
    const path = decodeURIComponent(request.url ?? "");
    requests.push(path);
    const bytes = tarballs.get(path);
    const packument = packuments.get(path);
    if (request.method !== "GET" || (!bytes && !packument)) response.writeHead(404).end();
    else if (bytes)
      response.writeHead(200, { "Content-Type": "application/octet-stream" }).end(bytes);
    else
      response
        .writeHead(200, { "Content-Type": "application/json" })
        .end(JSON.stringify(packument));
  });
  const sockets = new Map<Socket, Promise<void>>();
  server.on("connection", (socket) => {
    sockets.set(
      socket,
      new Promise((closed) => {
        socket.once("close", () => {
          sockets.delete(socket);
          closed();
        });
      }),
    );
  });
  const excluded = createServer((_request, response) => response.end());
  try {
    await mkdir(scratchParent);
    await mkdir(checkout);
    await writeFile(witness, "witness");
    await writeFile(checkoutFile, "witness");
    const port = await start(server);
    const excludedPort = await start(excluded);
    const registry = `http://127.0.0.1:${port}/`;
    async function registryExec(
      cwd: string,
      argv: readonly string[],
      scope: Parameters<typeof confinedExec>[3] = {},
    ) {
      try {
        return await confinedExec(cwd, node, argv, { ...scope, port });
      } finally {
        const closing = [...sockets];
        for (const [socket] of closing) socket.destroy();
        await Promise.all(closing.map(([, closed]) => closed));
      }
    }
    const connect = (target: number, allowed?: number) =>
      confinedExec(
        base,
        node,
        ["-e", probe, String(target)],
        allowed === undefined ? {} : { port: allowed },
      );
    // Both endpoints are reachable under their own scope; a refusal must be a sandbox denial.
    await connect(port, port);
    await connect(excludedPort, excludedPort);
    await assert.rejects(connect(excludedPort, port), /\(71\)/);
    await assert.rejects(connect(port), /\(71\)/);
    const npmVersion = await confinedExec(
      base,
      node,
      [npm, "--version", "--logs-max=0", "--loglevel=silent"],
      { readable: [npmHome] },
    );
    assert.equal(npmVersion.toString().trim(), "11.21.3");

    const rootBytes = await archive(base, "root", root, inside);
    const leafBytes = await archive(base, "leaf", leaf);
    const newerBytes = await archive(base, "newer", newer);
    const optionalBytes = await archive(base, "optional", optional);
    function registerArchive(
      identity: { name: string; version: string },
      path: string,
      bytes: Buffer,
    ) {
      tarballs.set(`/${path}`, bytes);
      return reviewed(identity.name, identity.version, registry + path, bytes);
    }
    const owner = registerArchive(root, "objects/root-original.tgz", rootBytes);
    const approvedLeaf = registerArchive(leaf, "objects/leaf-original.tgz", leafBytes);
    const unreviewedLeaf = registerArchive(newer, "objects/leaf-newer.tgz", newerBytes);
    const rebound = registerArchive(leaf, "objects/leaf-rebound.tgz", leafBytes);
    const optionalArchive = registerArchive(optional, "objects/optional.tgz", optionalBytes);
    const packument = (name: string, manifests: object[], facts: ReviewedNpmArchive[]) => ({
      name,
      "dist-tags": { latest: facts.at(-1)?.version },
      versions: Object.fromEntries(
        facts.map((fact, index) => [
          fact.version,
          {
            ...manifests[index],
            dist: { tarball: fact.locator, integrity: fact.integrity },
          },
        ]),
      ),
    });
    packuments.set(`/${root.name}`, packument(root.name, [root], [owner]));
    packuments.set(`/${optional.name}`, packument(optional.name, [optional], [optionalArchive]));
    const leafMetadata = (facts: ReviewedNpmArchive[]) =>
      packuments.set(`/${leaf.name}`, packument(leaf.name, [leaf, newer], facts));
    const input = {
      checkout,
      scratchParent,
      registry,
      roots: { [root.name]: root.version },
      archives: [owner, approvedLeaf, optionalArchive],
      bundles: [{ owner, path: "node_modules/fixture-inside", version: inside.version }],
    };

    async function runFixtureCi({ cwd, args, env }: Command, probeScopes = false) {
      const count = requests.length;
      const phase = dirname(cwd);
      const scope = {
        env,
        readable: [npmHome, phase],
        writable: [join(cwd, "node_modules"), join(phase, "cache"), join(phase, "tmp")],
      };
      if (probeScopes) {
        await confinedExec(
          cwd,
          node,
          ["-e", probeFilePolicy, "offline", checkoutFile, witness],
          scope,
        );
        await assert.rejects(confinedExec(cwd, node, ["-e", probe, String(port)], scope), /\(71\)/);
      }
      try {
        await confinedExec(cwd, node, [npmMode, npm, ...args], scope);
      } finally {
        assert.equal(requests.length, count);
      }
    }

    type Fault =
      | "wrong"
      | "empty"
      | "wrong-locator"
      | "missing-optional"
      | "rewrite-lock"
      | "symlink-lock"
      | "oversize-lock"
      | "replace-project"
      | "changed-stage"
      | "symlink-stage";
    function ports(
      fault?: Fault,
      probeScopes = false,
      expectedRoots: RegistryNpmInspection["roots"] = input.roots,
    ) {
      const observations: {
        archives: string[];
        seeds: number;
        cacheReads: string[];
        ci: number;
        lock: Buffer;
      } = { archives: [], seeds: 0, cacheReads: [], ci: 0, lock: Buffer.alloc(0) };
      let stage: string;
      const discovery: NpmLockDiscoveryScope = {
        async runLockOnly({ cwd, args, env }) {
          const phase = dirname(cwd);
          const scope = {
            env,
            readable: [npmHome, phase],
            writable: [cwd, join(phase, "cache"), join(phase, "tmp")],
          };
          if (probeScopes)
            await registryExec(
              cwd,
              ["-e", probeFilePolicy, "discovery", checkoutFile, witness],
              scope,
            );
          await registryExec(cwd, [npm, ...args], scope);
          stage = join(dirname(phase), "stage");
          const lock = join(cwd, "package-lock.json");
          // Leave malformed discovery output for the controller's own descriptor checks.
          if (fault === "symlink-lock") {
            const target = join(cwd, "lock-copy");
            await rename(lock, target);
            await symlink(target, lock);
            return;
          }
          if (fault === "oversize-lock") {
            await truncate(lock, 16 * 1024 * 1024 + 1);
            return;
          }
          const observe = (file: string) =>
            confinedExec(cwd, node, ["-e", readObservation, file], { readable: [cwd] });
          observations.lock = await observe(lock);
          const manifest = await observe(join(cwd, "package.json"));
          assert.deepEqual(JSON.parse(manifest.toString("utf8")), {
            private: true,
            dependencies: expectedRoots,
          });
          await absent(join(cwd, "node_modules"));
          if (fault === "replace-project") {
            await rename(cwd, `${cwd}-original`);
            await mkdir(cwd, { mode: 0o700 });
            await writeFile(lock, observations.lock);
            await writeFile(join(cwd, "package.json"), manifest);
          }
        },
        async readArchive(locator, maxBytes) {
          if (probeScopes && observations.archives.length === 0)
            await registryExec(base, [
              "-e",
              probeFilePolicy,
              "fetch",
              checkoutFile,
              witness,
              stage,
            ]);
          if (observations.archives.length === 1) {
            const first = join(stage, "0");
            if (fault === "changed-stage") await writeFile(first, "not an admitted archive");
            if (fault === "symlink-stage") {
              await rename(first, `${first}-original`);
              await symlink(`${first}-original`, first);
            }
          }
          observations.archives.push(locator);
          return await registryExec(base, ["-e", fetchArchive, locator, String(maxBytes)]);
        },
      };
      const offline: NpmOfflineReifyScope = {
        async seedVerifiedArchive(cache, { locator, bytes }) {
          if (observations.seeds++ === 0) assert.deepEqual(await readdir(cache), []);
          if (
            fault === "empty" ||
            (fault === "missing-optional" && locator === optionalArchive.locator)
          )
            return;
          const content = join(cache, "_cacache");
          const key =
            fault === "wrong-locator" && locator === approvedLeaf.locator
              ? rebound.locator
              : locator;
          await confinedExec(cache, node, ["-e", cacheAccess, npm, content, key, "put"], {
            readable: [npmHome, cache],
            writable: [content],
            input: fault === "wrong" && locator === optionalArchive.locator ? newerBytes : bytes,
          });
        },
        async readCachedArchive(cache, { locator }, maxBytes) {
          assert.equal(observations.seeds, input.archives.length);
          observations.cacheReads.push(locator);
          return await confinedExec(
            cache,
            node,
            ["-e", cacheAccess, npm, join(cache, "_cacache"), locator, String(maxBytes)],
            { readable: [npmHome, cache] },
          );
        },
        async runOfflineCi({ cwd, args, env }) {
          observations.ci++;
          const actual = await confinedExec(
            cwd,
            node,
            ["-e", readObservation, join(cwd, "package-lock.json")],
            { readable: [cwd] },
          );
          assert.deepEqual(actual, observations.lock);
          await runFixtureCi({ cwd, args, env }, probeScopes);
          // Not a sandbox check: simulate a broken port that rewrites the same bytes after exit.
          if (fault === "rewrite-lock")
            await writeFile(join(cwd, "package-lock.json"), observations.lock);
        },
      };
      return { discovery, offline, observations };
    }

    async function refuses(
      expected: string,
      args: typeof input,
      mode?: Parameters<typeof ports>[0],
    ) {
      const { discovery, offline, observations } = ports(mode);
      await assert.rejects(
        withRegistryNpmTree(args, discovery, offline, async () => {
          assert.fail("refused tree reached the inspector");
        }),
        { message: expected },
      );
      assert.deepEqual(await readdir(scratchParent), []);
      return observations;
    }

    await t.test(
      "the unfiltered packument can select a newer unreviewed transitive version",
      async () => {
        leafMetadata([approvedLeaf, unreviewedLeaf]);
        const observed = await refuses("npm_lock_selection_unreviewed", input);
        assert.equal(
          JSON.parse(observed.lock.toString()).packages["node_modules/fixture-leaf"].version,
          "1.1.0",
        );
        assert.ok(requests.includes(`/${leaf.name}`));
        assert.deepEqual([observed.archives.length, observed.seeds, observed.ci], [0, 0, 0]);
      },
    );

    await t.test(
      "exact reviewed roots and outside-checkout scratch are required before npm",
      async () => {
        assert.equal(
          (
            await refuses("npm_reviewed_roots_invalid", {
              ...input,
              roots: { [root.name]: "^1.0.0" },
            })
          ).lock.length,
          0,
        );
        assert.equal(
          (await refuses("npm_scratch_inside_checkout", { ...input, scratchParent: checkout })).lock
            .length,
          0,
        );
      },
    );

    await t.test(
      "same archive bytes at a different original locator are not interchangeable",
      async () => {
        leafMetadata([rebound]);
        const observed = await refuses("npm_lock_locator_mismatch", input);
        assert.equal(
          JSON.parse(observed.lock.toString()).packages["node_modules/fixture-leaf"].resolved,
          rebound.locator,
        );
        assert.deepEqual([observed.archives.length, observed.seeds, observed.ci], [0, 0, 0]);
      },
    );

    await t.test(
      "lock integrity and both independently read archive digests must match",
      async () => {
        leafMetadata([{ ...approvedLeaf, integrity: unreviewedLeaf.integrity }]);
        const lockMismatch = await refuses("npm_lock_integrity_mismatch", input);
        assert.deepEqual(
          [lockMismatch.archives.length, lockMismatch.seeds, lockMismatch.ci],
          [0, 0, 0],
        );
        leafMetadata([approvedLeaf]);
        tarballs.set("/objects/leaf-original.tgz", newerBytes);
        try {
          const shaMismatch = await refuses("npm_archive_sha256_mismatch", input);
          assert.ok(shaMismatch.archives.includes(approvedLeaf.locator));
          assert.deepEqual([shaMismatch.seeds, shaMismatch.ci], [0, 0]);
          const sriMismatch = await refuses("npm_archive_integrity_mismatch", {
            ...input,
            archives: [owner, { ...approvedLeaf, sha256: unreviewedLeaf.sha256 }, optionalArchive],
          });
          assert.deepEqual([sriMismatch.seeds, sriMismatch.ci], [0, 0]);
        } finally {
          tarballs.set("/objects/leaf-original.tgz", leafBytes);
        }
      },
    );

    await t.test("the real bundle row requires review under its archive owner", async () => {
      const observed = await refuses("npm_lock_bundle_unreviewed", {
        ...input,
        bundles: [
          { owner: approvedLeaf, path: "node_modules/fixture-inside", version: inside.version },
        ],
      });
      const packages = JSON.parse(observed.lock.toString()).packages;
      assert.equal(
        packages[`node_modules/${root.name}/node_modules/${inside.name}`].inBundle,
        true,
      );
      assert.ok(requests.includes(new URL(owner.locator).pathname));
      assert.deepEqual([observed.archives.length, observed.seeds, observed.ci], [0, 0, 0]);
    });

    await t.test(
      "independently read bytes reify the exact lock without network, scripts or bin links",
      async () => {
        const { discovery, offline, observations } = ports(undefined, true);
        let expiredRead: RegistryNpmInspection["readArchive"] | undefined;
        let preflightRead: RegistryNpmPreflight["readArchive"] | undefined;
        let admitted:
          | {
              plan: RegistryCliPhysicalPlan;
              expected: ReturnType<typeof projectRegistryCliExpectedMembers>;
            }
          | undefined;
        const ownerAddress = `node_modules/${root.name}`;
        const leafAddress = `node_modules/${leaf.name}`;
        const optionalAddress = `node_modules/${optional.name}`;
        const bundlePath = `node_modules/${inside.name}`;
        const bundleAddress = `${ownerAddress}/${bundlePath}`;
        const fixtureAddresses = [
          { kind: "external", path: ownerAddress, archive: owner },
          { kind: "external", path: leafAddress, archive: approvedLeaf },
          { kind: "external", path: optionalAddress, archive: optionalArchive },
          { kind: "bundled", path: bundleAddress, ...inside, ownerAddress, bundlePath },
        ] as const;
        const directory = await withRegistryNpmTree(
          input,
          discovery,
          offline,
          async (tree) => {
            const { directory, lockSha256, addresses, readArchive } = tree;
            assert.equal(lockSha256, sha256(observations.lock));
            assert.deepEqual(addresses, fixtureAddresses);
            assert.ok(admitted && preflightRead);
            assert.throws(() => preflightRead?.(ownerAddress), {
              message: "npm_inspection_closed",
            });
            const installed = await verifyRegistryCliInstalledBytes({
              ...admitted,
              inspection: tree,
            });
            assert.deepEqual(
              Object.keys(installed.members).sort(),
              [
                `${ownerAddress}/package.json`,
                `${ownerAddress}/fixture-bin`,
                `${bundleAddress}/package.json`,
                `${leafAddress}/package.json`,
              ].sort(),
            );
            assert.equal(installed.lockSha256, lockSha256);
            assert.equal(installed.retainedCount, 3);
            assert.equal(installed.lockOnlyCount, 1);
            assert.equal(
              installed.members[`${bundleAddress}/package.json`]?.archiveAddress,
              ownerAddress,
            );
            for (const [path, member] of Object.entries(installed.members))
              assert.equal(
                member.observedMode,
                path === `${ownerAddress}/fixture-bin` ? 0o755 : 0o644,
              );
            assert.ok(Object.isFrozen(addresses) && addresses.every(Object.isFrozen));
            assert.throws(() => readArchive(`${ownerAddress}/${bundlePath}`), {
              message: "npm_inspection_address_unreviewed",
            });
            const beforeRead = requests.length;
            const first = await readArchive(ownerAddress);
            assert.deepEqual(Buffer.from(first), rootBytes);
            first.fill(0);
            assert.deepEqual(Buffer.from(await readArchive(ownerAddress)), rootBytes);
            assert.deepEqual(
              Buffer.from(await readArchive(`node_modules/${optional.name}`)),
              optionalBytes,
            );
            assert.equal(requests.length, beforeRead);
            expiredRead = readArchive;
            assert.deepEqual(
              await readFile(join(directory, "package-lock.json")),
              observations.lock,
            );
            const rootDir = join(directory, "node_modules", root.name);
            for (const [prefix, manifest] of [
              [rootDir, root],
              [join(rootDir, "node_modules", inside.name), inside],
              [join(directory, "node_modules", leaf.name), leaf],
            ] as const) {
              assert.deepEqual(
                JSON.parse(await readFile(join(prefix, "package.json"), "utf8")),
                manifest,
              );
            }
            const locked = JSON.parse(observations.lock.toString()).packages;
            assert.equal(locked[`node_modules/${optional.name}`].resolved, optionalArchive.locator);
            assert.equal(locked[`node_modules/${optional.name}`].optional, true);
            await absent(join(directory, "node_modules", optional.name, "package.json"));
            await absent(join(rootDir, "lifecycle-marker"));
            await absent(join(directory, "node_modules/.bin/fixture-bin"));
            return directory;
          },
          async (view) => {
            assert.equal(observations.ci, 0);
            assert.deepEqual(view.addresses, fixtureAddresses);
            assert.equal(view.lockSha256, sha256(observations.lock));
            const beforeRead = requests.length;
            const beforeCacheReads = observations.cacheReads.length;
            assert.deepEqual(Buffer.from(await view.readArchive(ownerAddress)), rootBytes);
            assert.deepEqual(Buffer.from(await view.readArchive(leafAddress)), leafBytes);
            assert.deepEqual(observations.cacheReads.slice(beforeCacheReads), [
              owner.locator,
              approvedLeaf.locator,
            ]);
            assert.equal(requests.length, beforeRead);
            preflightRead = view.readArchive;

            const file = (path: string, content: string, mode = 0o644) => ({
              path,
              size: Buffer.byteLength(content),
              sha256: sha256(content),
              mode,
            });
            const rootManifest = file("package.json", JSON.stringify(root));
            const leafManifest = file("package.json", JSON.stringify(leaf));
            const bundleManifest = file(`${bundlePath}/package.json`, JSON.stringify(inside));
            const optionalManifest = file("package.json", JSON.stringify(optional));
            const context = (
              archive: Pick<ReviewedNpmArchive, "name" | "version" | "sha256" | "integrity">,
              manifestSha256: string,
            ) => {
              const id = `${archive.name}@${archive.version}`;
              return {
                kind: "context",
                context: id,
                archive: {
                  name: archive.name,
                  version: archive.version,
                  id,
                  integrity: archive.integrity,
                  archiveSha256: archive.sha256,
                  manifestSha256,
                  externalNative: false,
                },
              } as const;
            };
            const leafBinding = context(approvedLeaf, leafManifest.sha256);
            const bundleBinding = context({ ...owner, ...inside }, bundleManifest.sha256);
            const optionalBinding = context(optionalArchive, optionalManifest.sha256);
            const custody = {
              candidateSha256: sha256("stock npm fixture candidate"),
              closureSha256: sha256("stock npm fixture closure"),
              sourceCommit: "a".repeat(40),
              lockSha256: view.lockSha256,
            };
            const expected = {
              ...custody,
              runtimeLockSha256: sha256("stock npm fixture runtime lock"),
              runtimeReviewSha256: sha256("stock npm fixture runtime review"),
            };
            // The independently authored placement is fixture-only, not a Linux host witness.
            const plan: RegistryCliPhysicalPlan = {
              ...custody,
              rootAddress: ownerAddress,
              profile: { os: "linux", cpu: "x64", libc: "glibc" },
              retained: [
                {
                  address: fixtureAddresses[0],
                  binding: { kind: "owned", sourceName: "fortipi-cli" },
                },
                { address: fixtureAddresses[1], binding: leafBinding },
                { address: fixtureAddresses[3], binding: bundleBinding },
              ],
              lockOnly: [{ address: fixtureAddresses[2], binding: optionalBinding }],
              cuts: [
                {
                  parent: "fortipi-cli",
                  dependency: optional.name,
                  target: optionalBinding.context,
                  mismatches: ["os"],
                  parentAddress: ownerAddress,
                  targetAddress: optionalAddress,
                },
              ],
            };
            admitted = {
              plan,
              expected: projectRegistryCliExpectedMembers({
                plan,
                expected,
                inventories: [
                  {
                    kind: "owned",
                    address: ownerAddress,
                    custody,
                    archive: {
                      ...owner,
                      sourceName: "fortipi-cli",
                      manifestSha256: rootManifest.sha256,
                      entries: [
                        rootManifest,
                        file("fixture-bin", fixtureBin, 0o755),
                        bundleManifest,
                      ],
                    },
                  },
                  {
                    kind: "upstream",
                    address: leafAddress,
                    custody,
                    archive: {
                      ...approvedLeaf,
                      sourceName: "fortipi-cli",
                      context: leafBinding.context,
                      sourceCommit: custody.sourceCommit,
                      lockSha256: expected.runtimeLockSha256,
                      reviewSha256: expected.runtimeReviewSha256,
                      archiveId: leafBinding.archive.id,
                      archiveSha256: approvedLeaf.sha256,
                      manifestSha256: leafManifest.sha256,
                      files: [leafManifest],
                    },
                  },
                ],
              }),
            };
          },
        );
        const locators = new Set([owner.locator, approvedLeaf.locator, optionalArchive.locator]);
        assert.deepEqual(new Set(observations.archives), locators);
        assert.deepEqual(new Set(observations.cacheReads), locators);
        assert.deepEqual([observations.seeds, observations.ci], [3, 1]);
        assert.ok(expiredRead);
        assert.throws(() => expiredRead?.(`node_modules/${root.name}`), {
          message: "npm_inspection_closed",
        });
        await absent(join(directory, "package.json"));
        assert.deepEqual(await readdir(scratchParent), []);
      },
    );

    await t.test("hoisting does not turn a transitive lock row into an admitted root", async () => {
      async function inspect(roots: RegistryNpmInspection["roots"]) {
        const { discovery, offline, observations } = ports(undefined, false, roots);
        const inspection = await withRegistryNpmTree(
          { ...input, roots },
          discovery,
          offline,
          async (tree) => {
            assert.deepEqual(tree.roots, roots);
            assert.ok(Object.isFrozen(tree.roots));
            assert.equal(
              tree.lockSha256,
              createHash("sha256").update(observations.lock).digest("hex"),
            );
            return tree;
          },
        );
        assert.deepEqual(await readdir(scratchParent), []);
        return inspection;
      }
      const single = await inspect(input.roots);
      const explicit = await inspect({ ...input.roots, [leaf.name]: leaf.version });
      assert.deepEqual(single.addresses, explicit.addresses);
      assert.ok(single.addresses.some(({ path }) => path === `node_modules/${leaf.name}`));
      assert.notEqual(single.lockSha256, explicit.lockSha256);
      assert.equal(Object.hasOwn(single.roots, leaf.name), false);
      assert.equal(explicit.roots[leaf.name], leaf.version);
    });

    for (const [fault, message, locator] of [
      ["empty", "npm_cache_read_failed", owner.locator],
      ["wrong-locator", "npm_cache_read_failed", approvedLeaf.locator],
      ["missing-optional", "npm_cache_read_failed", optionalArchive.locator],
      ["wrong", "npm_cache_sha256_mismatch", optionalArchive.locator],
    ] as const) {
      await t.test(`${fault} cache fails admission before npm ci`, async () => {
        const observed = await refuses(message, input, fault);
        assert.equal(observed.cacheReads.at(-1), locator);
        assert.deepEqual([observed.seeds, observed.ci], [3, 0]);
      });
    }

    await t.test(
      "stock ci alone rejects wrong required content but tolerates a missing optional archive",
      async () => {
        const { lock } = await refuses("npm_cache_read_failed", input, "missing-optional");
        for (const mode of ["empty", "wrong-required", "missing-optional"] as const) {
          const phase = await mkdtemp(join(base, "plain-ci-"));
          try {
            const cwd = join(phase, "project");
            const cache = join(phase, "cache");
            const home = join(phase, "home");
            const tmp = join(phase, "tmp");
            for (const path of [cwd, cache, home, tmp]) await mkdir(path);
            await writeFile(join(cwd, "package-lock.json"), lock);
            await writeFile(
              join(cwd, "package.json"),
              JSON.stringify({ private: true, dependencies: input.roots }),
            );
            const { offline } = ports();
            if (mode !== "empty") {
              await offline.seedVerifiedArchive(cache, { ...owner, bytes: rootBytes });
              await offline.seedVerifiedArchive(cache, {
                ...approvedLeaf,
                bytes: mode === "wrong-required" ? newerBytes : leafBytes,
              });
            }
            const ci = runFixtureCi({
              cwd,
              args: [
                "ci",
                "--offline",
                `--prefix=${cwd}`,
                `--cache=${cache}`,
                `--registry=${registry}`,
                "--ignore-scripts",
                "--no-bin-links",
                "--no-audit",
                "--no-fund",
                "--logs-max=0",
                "--loglevel=silent",
              ],
              env: { HOME: home, PATH: home, TMPDIR: tmp, LANG: "C" },
            });
            if (mode === "missing-optional") {
              await ci;
              assert.deepEqual(await readFile(join(cwd, "package-lock.json")), lock);
              await readFile(join(cwd, "node_modules", leaf.name, "package.json"));
              await absent(join(cwd, "node_modules", optional.name, "package.json"));
            } else {
              await assert.rejects(ci, /\(1\)/);
            }
          } finally {
            await rm(phase, { recursive: true, force: true });
          }
        }
      },
    );

    for (const [fault, message] of [
      ["replace-project", "npm_phase_directory_invalid"],
      ["symlink-lock", "npm_lock_file_invalid"],
      ["oversize-lock", "npm_lock_file_invalid"],
      ["changed-stage", "npm_archive_sha256_mismatch"],
      ["symlink-stage", "npm_staged_archive_invalid"],
    ] as const) {
      await t.test(`${fault} is refused before cache transfer`, async () => {
        const observed = await refuses(message, input, fault);
        assert.deepEqual([observed.seeds, observed.ci], [0, 0]);
      });
    }

    await t.test("even a same-byte rewrite by a broken port forbids inspection", async () => {
      const observed = await refuses("npm_lock_changed", input, "rewrite-lock");
      assert.equal(observed.ci, 1);
    });
  } finally {
    await Promise.all([stop(server), stop(excluded)]);
    await rm(base, { recursive: true, force: true });
  }
});
