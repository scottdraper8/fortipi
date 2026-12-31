import assert from "node:assert/strict";
import { execFile, type SpawnSyncReturns } from "node:child_process";
import { createHash } from "node:crypto";
import { chmod, copyFile, mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { dirname, resolve } from "node:path";
import { test } from "node:test";
import { promisify } from "node:util";
import { gzipSync } from "node:zlib";
import { stringify } from "yaml";
import { repository } from "../../scripts/build-workspaces.ts";
import { checkLicenses } from "../../scripts/check-licenses.ts";
import type { Manifest, SupplyChain } from "../../scripts/check-pins.ts";
import { checkPins, json, manifestPaths, yaml } from "../../scripts/check-pins.ts";
import {
  advisoryRangeAllows,
  checkGovernedFindings,
  checkSecurityLock,
  githubRequestHeaders,
  loadSecurityPolicy,
  parseSecurityPolicy,
  parseSupplyChainFindings,
  probeStaleReleaseAgeExemption,
} from "../../scripts/check-security-overrides.ts";
import type { DependencyPatch } from "../../scripts/dependency-patches.ts";
import { pnpmExecutable, verifyPnpmExecutable } from "../../scripts/pnpm-executable.ts";
import {
  governedUnstaleFindings,
  governedUnstaleSummary,
  readAdvisoryAuthority,
  rejectedZodFindingShape,
  unstaleEnvironment,
  validateRejectedZodAuthorities,
} from "../../scripts/run-unstale.ts";
import {
  createPtyProbeResponder,
  macosNetworkExtensionActive,
} from "../../scripts/verify-foundation.ts";

test("macOS egress requires the exact vendor extension to be active and enabled", () => {
  const active =
    "* * D63S9HLM4L io.stepsecurity.harden-runner.ext (0.0.15/15) HardenRunner [activated enabled]";
  assert.equal(macosNetworkExtensionActive(active), true);
  for (const invalid of [
    active.replace("D63S9HLM4L", "OTHERTEAM"),
    active.replace("runner.ext", "runner.ext.unrelated"),
    active.replace("[activated enabled]", "[activated waiting for user]"),
    active.replace("* *", "* -"),
    "Agent already installed; skipping installation",
  ])
    assert.equal(macosNetworkExtensionActive(invalid), false);
});

test("PTY probe sends one challenge despite echoed input before its reply", () => {
  const inputs: string[] = [];
  const respond = createPtyProbeResponder((input) => inputs.push(input));
  for (const output of [
    "PTY_RE",
    "PTY_READY\r\n",
    "PTY_READY\r\ninput\r\n",
    "PTY_READY\r\ninput\r\ninput\r\n",
    "PTY_READY\r\ninput\r\nPTY_NATIVE_OK\r\n",
  ])
    respond(output);
  assert.deepEqual(inputs, ["input\r"]);
});

test("Windows package-manager locator resolves the installed native binary without a shell", async () => {
  await mkdir(resolve(repository, "dist/foundation-fixtures"), { recursive: true });
  const root = await mkdtemp(resolve(repository, "dist/foundation-fixtures/manager-"));
  try {
    const bin = resolve(root, "node_modules/.bin");
    const packageDirectory = resolve(root, "node_modules/pnpm");
    await mkdir(bin, { recursive: true });
    await mkdir(packageDirectory, { recursive: true });
    await writeFile(resolve(bin, "pnpm.cmd"), "Fixture shim: never executed");
    await writeFile(
      resolve(packageDirectory, "package.json"),
      JSON.stringify({ name: "pnpm", version: "12.25.1" }),
    );
    const native = resolve(packageDirectory, "pnpm.exe");
    await writeFile(native, "Fixture binary: path resolution only, never executed");
    assert.equal(await pnpmExecutable("win32", [bin]), native);
    await rm(native);
    const optionalName = `@pnpm/exe.win32-${process.arch}`;
    const optionalDirectory = resolve(packageDirectory, "node_modules", optionalName);
    await mkdir(optionalDirectory, { recursive: true });
    await writeFile(
      resolve(optionalDirectory, "package.json"),
      JSON.stringify({ name: optionalName, version: "12.25.1" }),
    );
    const optional = resolve(optionalDirectory, "pnpm.exe");
    await writeFile(optional, "Fixture optional binary: never executed");
    assert.equal(await pnpmExecutable("win32", [bin]), optional);
    await writeFile(
      resolve(packageDirectory, "package.json"),
      JSON.stringify({ name: "pnpm", version: "11.0.0" }),
    );
    await assert.rejects(() => pnpmExecutable("win32", [bin]), /reviewed pnpm 12.25.1/);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test("package-manager verification rejects a real executable with the wrong version", async (t) => {
  await assert.rejects(
    () => verifyPnpmExecutable(process.execPath),
    /reviewed pnpm 12.25.1 native installation/,
  );
  const urlCollision = await managerSafetyOracle(await pnpmExecutable());
  t.diagnostic(
    `native-manager-safety: contiguous=exact multi-gzip=exact url-collision=${urlCollision}`,
  );
  if (process.platform === "win32") await windowsCrossSpawnOracle();
});

/** Installed MCP dependency and real Windows children; no remote MCP/provider execution. */
async function windowsCrossSpawnOracle(): Promise<void> {
  const worker = createRequire(resolve(repository, "apps/worker/package.json")),
    mcp = createRequire(worker.resolve("@modelcontextprotocol/client")),
    spawn = mcp("cross-spawn") as {
      sync(
        command: string,
        args: string[],
        options: {
          cwd: string;
          env: NodeJS.ProcessEnv;
          encoding: "utf8";
          timeout: number;
          maxBuffer: number;
        },
      ): SpawnSyncReturns<string>;
    },
    root = await mkdtemp(resolve(tmpdir(), "fortipi-windows-batch-"));
  try {
    const tools = resolve(root, "owned tools with spaces"),
      cwd = resolve(root, "different cwd"),
      marker = resolve(root, "injected-marker"),
      echo = resolve(root, "echo-args.cjs");
    await Promise.all([tools, cwd].map((p) => mkdir(p)));
    await writeFile(echo, "process.stdout.write(JSON.stringify(process.argv.slice(2)));\n");
    await writeFile(
      resolve(tools, "echo-owned.cmd"),
      `@echo off\r\n@"${process.execPath}" "${echo}" %*\r\n`,
    );
    await writeFile(resolve(tools, "print-own-dir.cmd"), "@echo off\r\n@echo %~dp0\r\n");
    const env: NodeJS.ProcessEnv = {
        PATH: `${tools};${process.env.PATH ?? ""}`,
        ...(process.env.SystemRoot ? { SystemRoot: process.env.SystemRoot } : {}),
        PATHEXT: ".COM;.EXE;.BAT;.CMD",
        FORTIPI_BATCH_VALUE: "owned-value",
        "FORTIPI_BATCH_VALUE^": "owned-caret-value",
      },
      options = { cwd, env, encoding: "utf8" as const, timeout: 10000, maxBuffer: 32768 };
    const own = spawn.sync("print-own-dir", [], options);
    assert.ifError(own.error);
    assert.equal(own.status, 0);
    assert.equal(
      own.stdout.trim().toLowerCase(),
      `${tools}\\`.toLowerCase(),
      "A PATH-resolved batch must see its own directory, not the current directory",
    );
    const slashes = "\\".repeat(2),
      args = [
        "ordinary",
        "two words",
        'inner"quote',
        `two${slashes}"quote${slashes}`,
        "%FORTIPI_BATCH_VALUE% !FORTIPI_BATCH_VALUE!",
        `" & echo injected > "${marker}" & "`,
      ];
    for (const command of ["echo-owned", '"echo-owned.cmd"']) {
      const child = spawn.sync(command, args, options);
      assert.ifError(child.error);
      assert.equal(child.status, 0, "The actual batch must run before argument assertions");
      assert.deepEqual(JSON.parse(child.stdout), args, "Arguments must remain exact data");
      await assert.rejects(readFile(marker), { code: "ENOENT" });
    }
    assert.throws(() => spawn.sync("echo-owned", ["line\nbreak"], options), TypeError);
    await assert.rejects(readFile(marker), { code: "ENOENT" });
  } finally {
    await rm(root, { recursive: true, force: true });
  }
}

/** Actual native extractor, owned offline archives/config/store; no registry or package execution. */
async function managerSafetyOracle(executable: string): Promise<"refused" | "distinct"> {
  const root = await mkdtemp(resolve(tmpdir(), "fortipi-manager-safety-"));
  try {
    const user = resolve(root, "empty-user-config"),
      global = resolve(root, "empty-global-config"),
      config = resolve(root, "config");
    await mkdir(config);
    await Promise.all([user, global].map((path) => writeFile(path, "", { mode: 0o600 })));
    const env: NodeJS.ProcessEnv = {
      PATH: process.env.PATH,
      ...(process.env.SystemRoot ? { SystemRoot: process.env.SystemRoot } : {}),
      ...(process.env.TEMP ? { TEMP: process.env.TEMP } : {}),
      ...(process.env.TMP ? { TMP: process.env.TMP } : {}),
      ...(process.env.TMPDIR ? { TMPDIR: process.env.TMPDIR } : {}),
      npm_config_userconfig: user,
      npm_config_globalconfig: global,
      XDG_CONFIG_HOME: config,
      PNPM_HOME: resolve(root, "pnpm-home"),
    };
    const tar = (name: string, bytes: Buffer, type = "0") => {
      const head = Buffer.alloc(512);
      head.write(name, 0, 100);
      head.write("0000644\0", 100);
      head.write("0000000\0", 108);
      head.write("0000000\0", 116);
      head.write(`${bytes.length.toString(8).padStart(11, "0")}\0`, 124);
      head.write("00000000000\0", 136);
      head.fill(32, 148, 156);
      head.write(type, 156);
      head.write("ustar\0", 257);
      head.write("00", 263);
      const checksum = head.reduce((total, b) => total + b, 0);
      head.write(`${checksum.toString(8).padStart(6, "0")}\0 `, 148);
      return Buffer.concat([head, bytes, Buffer.alloc((512 - (bytes.length % 512)) % 512)]);
    };
    const pax = (value: string) => {
      let length = Buffer.byteLength(value) + 3;
      while (length !== Buffer.byteLength(`${length} ${value}\n`))
        length = Buffer.byteLength(`${length} ${value}\n`);
      return `${length} ${value}\n`;
    };
    const configure = async (caseName: string) => {
      const cwd = resolve(root, caseName);
      await mkdir(cwd);
      // No packageManager field: the target executable cannot switch away to hide a control.
      await writeFile(
        resolve(cwd, "package.json"),
        JSON.stringify({ name: "safety-host", version: "1.0.0", private: true }),
      );
      return cwd;
    };
    const install = async (
      caseName: string,
      packageName: string,
      members: Buffer[],
      splitGzip = false,
    ) => {
      const cwd = await configure(caseName);
      await writeFile(
        resolve(cwd, "pnpm-workspace.yaml"),
        stringify({
          packages: [],
          minimumReleaseAge: 1440,
          minimumReleaseAgeStrict: true,
          trustPolicy: "no-downgrade",
          trustLockfile: false,
          strictDepBuilds: true,
          dangerouslyAllowAllBuilds: false,
          skills: { dirs: [] },
          allowBuilds: {},
        }),
      );
      const archive = resolve(cwd, "owned.tgz"),
        manifest = Buffer.from(
          JSON.stringify({
            name: packageName,
            version: "1.0.0",
            scripts: {
              preinstall: "node -e \"require('node:fs').writeFileSync('unexpected-script','ran')\"",
            },
          }),
        );
      const metadata = tar("package/package.json", manifest),
        payload = Buffer.concat([...members, Buffer.alloc(1024)]);
      await writeFile(
        archive,
        splitGzip
          ? Buffer.concat([gzipSync(metadata), gzipSync(payload)])
          : gzipSync(Buffer.concat([metadata, payload])),
      );
      let code = 0,
        stdout = "",
        stderr = "";
      try {
        ({ stdout, stderr } = await promisify(execFile)(
          executable,
          ["add", "--offline", "--ignore-scripts", "--store-dir", resolve(root, "store"), archive],
          { cwd, env, timeout: 30000, maxBuffer: 32768, encoding: "utf8" },
        ));
      } catch (error) {
        const result = error as { code?: unknown; stdout?: unknown; stderr?: unknown };
        assert.equal(
          typeof result.code,
          "number",
          "The actual child must exit, not time out or fail to spawn",
        );
        code = result.code as number;
        assert.equal(typeof result.stdout, "string");
        assert.equal(typeof result.stderr, "string");
        stdout = result.stdout as string;
        stderr = result.stderr as string;
      }
      await assert.rejects(readFile(resolve(cwd, "unexpected-script")), { code: "ENOENT" });
      return { cwd, code, stdout, stderr };
    };
    const expected = Buffer.from("owned expected bytes\n"),
      ordinary = await install("ordinary", "fixture-safe", [tar("package/value.txt", expected)]);
    assert.equal(
      ordinary.code,
      0,
      "The offline real-manager setup must work before safety assertions",
    );
    assert.deepEqual(
      await readFile(resolve(ordinary.cwd, "node_modules/fixture-safe/value.txt")),
      expected,
    );
    const ambiguous = await install("pax", "fixture-pax", [
      tar(
        "package/extended",
        Buffer.from(pax("path=package/first.txt") + pax("path=package/value.txt")),
        "x",
      ),
      tar("package/ignored.txt", expected),
    ]);
    if (ambiguous.code === 0) {
      assert.deepEqual(
        await readFile(resolve(ambiguous.cwd, "node_modules/fixture-pax/value.txt")),
        expected,
      );
      await assert.rejects(readFile(resolve(ambiguous.cwd, "node_modules/fixture-pax/first.txt")), {
        code: "ENOENT",
      });
      await assert.rejects(
        readFile(resolve(ambiguous.cwd, "node_modules/fixture-pax/ignored.txt")),
        { code: "ENOENT" },
      );
    } else
      assert.match(
        ambiguous.stdout + ambiguous.stderr,
        /(?:tar|pax|archive)/i,
        "Ambiguity must be rejected by the archive boundary, not an unrelated setup failure",
      );
    for (const [caseName, type, splitGzip] of [
      ["contiguous", "7", false],
      ["multi-gzip", "0", true],
    ] as const) {
      const name = `fixture-${caseName}`,
        installed = await install(
          caseName,
          name,
          [tar("package/value.txt", expected, type)],
          splitGzip,
        );
      assert.equal(installed.code, 0, `${caseName} is a supported npm-readable archive`);
      assert.deepEqual(
        await readFile(resolve(installed.cwd, `node_modules/${name}/value.txt`)),
        expected,
      );
    }
    let urlCollision: "refused" | "distinct" = "distinct";
    const remote = new Map([
      ["/plain.tgz", { name: "fixture-url-plain", value: "owned-plain" }],
      ["/fixture(1).tgz", { name: "fixture-url-one", value: "owned-one" }],
      ["/fixture_1_.tgz", { name: "fixture-url-two", value: "owned-two" }],
    ]);
    const requests = new Set<string>();
    const server = createServer((request, response) => {
      const path = decodeURIComponent(request.url ?? ""),
        fixture = remote.get(path);
      if (!fixture || request.method !== "GET") {
        response.writeHead(404).end();
        return;
      }
      requests.add(path);
      const manifest = Buffer.from(JSON.stringify({ name: fixture.name, version: "1.0.0" })),
        bytes = gzipSync(
          Buffer.concat([
            tar("package/package.json", manifest),
            tar("package/value.txt", Buffer.from(fixture.value)),
            Buffer.alloc(1024),
          ]),
        );
      response
        .writeHead(200, {
          "Content-Type": "application/octet-stream",
          "Content-Length": bytes.length,
        })
        .end(bytes);
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    try {
      const address = server.address();
      assert(address && typeof address === "object");
      const origin = `http://127.0.0.1:${address.port}`,
        cwd = await configure("url-collision"),
        plain = await configure("url-ordinary"),
        urlEnv = { ...env, npm_config_registry: `${origin}/registry/` };
      await promisify(execFile)(
        executable,
        [
          "add",
          "--ignore-scripts",
          "--store-dir",
          resolve(root, "store"),
          `url-plain@${origin}/plain.tgz`,
        ],
        { cwd: plain, env: urlEnv, timeout: 30000, maxBuffer: 32768 },
      );
      assert.equal(
        await readFile(resolve(plain, "node_modules/url-plain/value.txt"), "utf8"),
        "owned-plain",
      );
      let rejected = false;
      try {
        await promisify(execFile)(
          executable,
          [
            "add",
            "--ignore-scripts",
            "--store-dir",
            resolve(root, "store"),
            `url-one@${origin}/fixture(1).tgz`,
            `url-two@${origin}/fixture_1_.tgz`,
          ],
          {
            cwd,
            env: urlEnv,
            timeout: 30000,
            maxBuffer: 32768,
          },
        );
      } catch (error) {
        const failure = error as {
          code?: unknown;
          killed?: unknown;
          signal?: unknown;
          stderr?: unknown;
        };
        assert.equal(typeof failure.code, "number");
        assert.equal(failure.killed, false);
        assert.equal(failure.signal, null);
        assert.equal(typeof failure.stderr, "string");
        assert.match(failure.stderr as string, /Resolved dependency path/);
        assert.match(failure.stderr as string, /(?:parse suffix|collision|lockfile)/);
        assert.equal(
          JSON.parse(await readFile(resolve(cwd, "package.json"), "utf8")).dependencies,
          undefined,
        );
        await assert.rejects(readFile(resolve(cwd, "node_modules/url-one/value.txt")), {
          code: "ENOENT",
        });
        await assert.rejects(readFile(resolve(cwd, "node_modules/url-two/value.txt")), {
          code: "ENOENT",
        });
        rejected = true;
        urlCollision = "refused";
      }
      if (!rejected) {
        assert.deepEqual([...requests].sort(), [...remote.keys()].sort());
        assert.equal(
          await readFile(resolve(cwd, "node_modules/url-one/value.txt"), "utf8"),
          "owned-one",
        );
        assert.equal(
          await readFile(resolve(cwd, "node_modules/url-two/value.txt"), "utf8"),
          "owned-two",
        );
      }
      await assert.rejects(readFile(resolve(cwd, "unexpected-script")), { code: "ENOENT" });
    } finally {
      await new Promise<void>((resolve, reject) =>
        server.close((error) => (error ? reject(error) : resolve())),
      );
    }
    const invalid = await install("invalid-name", "fixture-safe@1.0.0(", []);
    assert.notEqual(invalid.code, 0);
    assert.match(invalid.stdout + invalid.stderr, /ERR_PNPM_INVALID_DEPENDENCY_NAME/);
    const saved = JSON.parse(await readFile(resolve(invalid.cwd, "package.json"), "utf8"));
    assert.equal(
      saved.dependencies,
      undefined,
      "An invalid identity cannot be recorded as an approved dependency",
    );
    return urlCollision;
  } finally {
    await rm(root, { recursive: true, force: true });
  }
}

test("Windows self-update shim selects the pinned engine instead of its older bootstrap", async () => {
  await mkdir(resolve(repository, "dist/foundation-fixtures"), { recursive: true });
  const root = await mkdtemp(resolve(repository, "dist/foundation-fixtures/self-update-"));
  try {
    const bin = resolve(root, "node_modules/.bin/bin");
    const bootstrap = resolve(root, "node_modules/pnpm");
    const engine = resolve(root, "active engine $literal/node_modules/pnpm");
    await Promise.all([bin, bootstrap, engine].map((path) => mkdir(path, { recursive: true })));
    await writeFile(
      resolve(bootstrap, "package.json"),
      JSON.stringify({ name: "pnpm", version: "12.17.0" }),
    );
    const manifest = resolve(engine, "package.json");
    await writeFile(manifest, JSON.stringify({ name: "pnpm", version: "12.25.1" }));
    const native = resolve(engine, "pnpm.exe");
    await writeFile(native, "Fixture binary: never executed");
    // Pinned pnpm's generated shim ends in this raw data marker; no shell is evaluated.
    await writeFile(resolve(bin, "pnpm"), `#!/bin/sh\n# cmd-shim-target=${native}\r\n`);
    assert.equal(await pnpmExecutable("win32", [bin]), native);
    await writeFile(manifest, JSON.stringify({ name: "pnpm", version: "12.17.0" }));
    await assert.rejects(() => pnpmExecutable("win32", [bin]), /reviewed pnpm 12.25.1/);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

async function copyReviewedPatchInputs(root: string, installed: boolean): Promise<void> {
  await mkdir(resolve(root, "patches"), { recursive: true });
  await copyFile(resolve(repository, "patches/review.json"), resolve(root, "patches/review.json"));
  const patches = await json<Record<string, DependencyPatch>>(repository, "patches/review.json");
  for (const [id, patch] of Object.entries(patches)) {
    const target = resolve(root, patch.path);
    await mkdir(dirname(target), { recursive: true });
    await copyFile(resolve(repository, patch.path), target);
    if (!installed) continue;
    const name = id.slice(0, id.lastIndexOf("@"));
    for (const file of Object.keys(patch.files)) {
      const local = `apps/worker/node_modules/${name}/${file}`;
      await mkdir(dirname(resolve(root, local)), { recursive: true });
      await copyFile(resolve(repository, local), resolve(root, local));
    }
  }
}

async function fixture(change: (root: string) => Promise<void>, rejection?: RegExp): Promise<void> {
  await mkdir(resolve(repository, "dist/foundation-fixtures"), { recursive: true });
  const root = await mkdtemp(resolve(repository, "dist/foundation-fixtures/case-"));
  try {
    const files = [
      ...manifestPaths,
      "pnpm-workspace.yaml",
      "pnpm-lock.yaml",
      "tools/unstale/pnpm-workspace.yaml",
      "tools/unstale/pnpm-lock.yaml",
      "tools/unstale/supply-chain.json",
      "tools/unstale/security-overrides.json",
      "tools/unstale/license-policy.json",
      ".pre-commit-config.yaml",
      ".github/workflows/access-preflight.yml",
      ".github/workflows/ci.yml",
    ];
    for (const path of files) {
      await mkdir(dirname(resolve(root, path)), { recursive: true });
      await copyFile(resolve(repository, path), resolve(root, path));
    }
    await copyReviewedPatchInputs(root, true);
    // These are disposable mutation fixtures, not new advisory receipts. Use
    // the actual current parent review's observation while keeping its input
    // files unchanged; each case must still reach its own intended result.
    const policy = await json<SupplyChain>(root, "tools/unstale/supply-chain.json");
    try {
      const current = await json<{ advisory: SupplyChain["advisory"] }>(
        repository,
        "dist/supply-chain/advisory-review.json",
      );
      policy.advisory = current.advisory;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
    }
    await writeFile(resolve(root, "tools/unstale/supply-chain.json"), JSON.stringify(policy));
    await checkPins(root);
    await change(root);
    if (rejection) await assert.rejects(() => checkPins(root), rejection);
    else await assert.doesNotReject(() => checkPins(root));
  } finally {
    await rm(root, { recursive: true, force: true });
  }
}

test("security policy rejects unknown fields and ungoverned findings", async () => {
  const raw = JSON.parse(
    await readFile(resolve(repository, "tools/unstale/security-overrides.json"), "utf8"),
  ) as unknown;
  const policyTime = new Date("2026-12-31T12:00:00Z");
  const policy = parseSecurityPolicy(raw, policyTime);
  assert.throws(() => parseSecurityPolicy(raw, new Date("2026-12-09T12:00:00Z")), /not active yet/);
  const unknownTopField = structuredClone(raw) as Record<string, unknown>;
  unknownTopField.unreviewed = true;
  assert.throws(() => parseSecurityPolicy(unknownTopField, policyTime), /unknown fields/);
  const syntheticOverride = structuredClone(raw) as { overrides: Array<Record<string, unknown>> };
  syntheticOverride.overrides.push({
    selector: "miniflare@5.20261123.1-beta>ws",
    target: "8.23.1",
    affectedIdentities: ["ws@8.21.0"],
    advisories: ["GHSA-37g9-w4hg-h9qr"],
    reason: "Synthetic exact override used only to exercise strict policy parsing.",
    upstreamTracking: ["https://github.com/cloudflare/workers-sdk/issues/17340"],
    localTracking: "https://github.com/scottdraper8/fortipi/issues/38",
    created: "2026-12-03",
    expires: "2027-03-03",
    verification: ["node scripts/check-security-overrides.ts --check"],
    unreviewed: true,
  });
  assert.throws(() => parseSecurityPolicy(syntheticOverride, policyTime), /unknown fields/);
  const parsedFindings = parseSupplyChainFindings({ advisory: { findings: [] } });
  assert.deepEqual(parsedFindings, {});
  checkGovernedFindings(policy, parsedFindings);
  assert.throws(
    () => checkGovernedFindings(policy, { "ws@8.21.0": ["GHSA-37g9-w4hg-h9qr"] }),
    /not exactly governed/,
  );
  const lock = await readFile(resolve(repository, "pnpm-lock.yaml"), "utf8");
  checkSecurityLock(policy, lock);
  assert.deepEqual(await loadSecurityPolicy(repository, policyTime), policy);
  assert.deepEqual(githubRequestHeaders(undefined), {
    accept: "application/vnd.github+json",
    "user-agent": "fortipi-security-policy",
  });
  assert.deepEqual(githubRequestHeaders("synthetic-token"), {
    accept: "application/vnd.github+json",
    "user-agent": "fortipi-security-policy",
    authorization: "Bearer synthetic-token",
  });
  assert.equal(advisoryRangeAllows("7.30.2", ">= 7.0.0, < 7.30.4"), true);
  assert.equal(advisoryRangeAllows("7.30.5", ">= 7.0.0, < 7.30.4"), false);
  assert.throws(() => advisoryRangeAllows("7.30.2", "workspace:*"), /Unsupported advisory/);
});

test("published advisory interval lists distinguish affected versions from fixed releases", () => {
  const ranges = ">= 2.0.0 < 5.2.10, >= 6.0.0 < 6.2.9, >= 7.0.0 < 7.5.16, >= 8.0.0 < 8.23.4";
  for (const [version, affected] of [
    ["1.9.9", false],
    ["2.0.0", true],
    ["5.2.9", true],
    ["5.2.10", false],
    ["5.9.0", false],
    ["6.0.0", true],
    ["6.2.9", false],
    ["7.0.0", true],
    ["7.5.16", false],
    ["8.0.0", true],
    ["8.23.1", true],
    ["8.23.3", true],
    ["8.23.4", false],
    ["9.0.0", false],
  ] as const) {
    assert.equal(advisoryRangeAllows(version, ranges), affected, version);
  }
  const open = "< 5.2.9, >= 6.0.0 < 6.2.8, >= 7.0.0 < 7.5.15, >= 8.0.0 < 8.23.2";
  assert.equal(advisoryRangeAllows("0.0.0", open), true);
  assert.equal(advisoryRangeAllows("5.2.9", open), false);
  assert.equal(advisoryRangeAllows("8.23.1", open), true);
  assert.equal(advisoryRangeAllows("8.23.2", open), false);
  const lower = ">= 5.0.0 < 5.2.9, >= 6.0.0 < 6.2.8, >= 7.0.0 < 7.5.15, >= 8.0.0 < 8.23.2";
  assert.equal(advisoryRangeAllows("4.9.0", lower), false);
  assert.equal(advisoryRangeAllows("5.0.0", lower), true);
  assert.equal(advisoryRangeAllows("8.23.1", lower), true);
  assert.equal(advisoryRangeAllows("8.23.2", lower), false);
  const legacy = ">= 7.0.0, < 7.30.4 || 8.0.1";
  assert.equal(advisoryRangeAllows("7.30.2", legacy), true);
  assert.equal(advisoryRangeAllows("8.0.1", legacy), true);
  assert.equal(advisoryRangeAllows("7.30.5", legacy), false);
});

test("advisory matching validates every branch before deciding range membership", () => {
  for (const range of [
    "8.23.1 || workspace:*",
    ">= 9.0.0, invalid",
    ">= 8.0.0 < 8.23.4,",
    ">= 8.0.0 < 8.23.4, < 9.0.0",
    ">= 8.0.0 < 8.23.4, >= 8.22.0 < 9.0.0",
    ">= 8.0.0 < 9.0.0, >= 7.0.0 < 8.0.0",
    ">= 8.0.0 < 8.0.0, >= 9.0.0 < 10.0.0",
    ">= 8.0.0 <= 8.23.4, >= 9.0.0 < 10.0.0",
    ">= 08.0.0 < 8.23.4, >= 9.0.0 < 10.0.0",
    "< 0.0.0, >= 2.0.0 < 3.0.0",
  ]) {
    assert.throws(() => advisoryRangeAllows("8.23.1", range), /Unsupported advisory/);
  }
  const prerelease = "1.2.3-rc.1";
  const stableInterval = ">= 2.0.0 < 3.0.0";
  for (const range of [
    stableInterval,
    `${prerelease} || ${stableInterval}`,
    `${stableInterval} || ${prerelease}`,
  ]) {
    assert.throws(() => advisoryRangeAllows(prerelease, range), /Unsupported advisory/);
  }
  assert.equal(advisoryRangeAllows(prerelease, prerelease), true);
  for (const bound of [`> ${prerelease}`, ">= 01.2.3", "< 9007199254740992.0.0"]) {
    for (const range of [`${bound} || ${stableInterval}`, `${stableInterval} || ${bound}`]) {
      assert.throws(() => advisoryRangeAllows("1.2.3", range), /Unsupported advisory/);
    }
  }
  const mixed = `1.2.3 || ${stableInterval}`;
  assert.equal(advisoryRangeAllows("1.2.3", mixed), true);
  assert.equal(advisoryRangeAllows("2.0.0", mixed), true);
  assert.equal(advisoryRangeAllows("3.0.0", mixed), false);
});

test("release-age stale probe distinguishes required and unnecessary exemptions", async () => {
  const identity = "node-gyp@13.2.0";
  await mkdir(resolve(repository, "dist/foundation-fixtures"), { recursive: true });
  const root = await mkdtemp(resolve(repository, "dist/foundation-fixtures/fake-pnpm-"));
  const invocations = resolve(root, "invocations.jsonl");
  const fixtureRoot = resolve(root, "source");
  await Promise.all([
    mkdir(resolve(fixtureRoot, "apps"), { recursive: true }),
    mkdir(resolve(fixtureRoot, "packages"), { recursive: true }),
    mkdir(resolve(fixtureRoot, "patches"), { recursive: true }),
  ]);
  await writeFile(
    resolve(fixtureRoot, "package.json"),
    '{"name":"release-age-fixture","private":true}\n',
  );
  await writeFile(
    resolve(fixtureRoot, "pnpm-workspace.yaml"),
    stringify({ packages: [], minimumReleaseAgeExclude: [identity] }, { lineWidth: 100 }),
  );
  await writeFile(resolve(fixtureRoot, "pnpm-lock.yaml"), "lockfileVersion: '9.0'\n");
  const fake = async (
    name: string,
    failure: "required" | "unrelated" | undefined,
  ): Promise<string> => {
    const path = resolve(root, `${name}.mjs`);
    await writeFile(
      path,
      `#!${process.execPath}
import assert from "node:assert/strict";
import { appendFile, readFile } from "node:fs/promises";
import { resolve } from "node:path";
const args = process.argv.slice(2);
await appendFile(${JSON.stringify(invocations)}, JSON.stringify([${JSON.stringify(name)}, ...args]) + "\\n");
if (args.length === 1 && args[0] === "--version") {
  process.stdout.write("12.25.1\\n");
} else {
  assert.deepEqual(args, ["install", "--lockfile-only", "--ignore-scripts"]);
  const workspace = await readFile(resolve(process.cwd(), "pnpm-workspace.yaml"), "utf8");
  assert.ok(!workspace.includes(${JSON.stringify(identity)}));
  await assert.rejects(() => readFile(resolve(process.cwd(), "pnpm-lock.yaml"), "utf8"), { code: "ENOENT" });
  ${failure === "required" ? `process.stderr.write("Error: ERR_PNPM_NO_MATURE_MATCHING_VERSION\\n\\n  × installing dependencies\\n  ╰─▶ 1 version does not meet the minimumReleaseAge constraint:\\n        ${identity} was published at 2026-12-09T06:56:18.131Z, within the minimumReleaseAge cutoff (2026-12-08T17:01:11.621Z)\\n"); process.exitCode = 1;` : failure === "unrelated" ? `process.stderr.write("Error: ERR_PNPM_NO_MATURE_MATCHING_VERSION\\n\\n  × installing dependencies while resolving ${identity}\\n  ╰─▶ 1 version does not meet the minimumReleaseAge constraint:\\n        unrelated@1.0.0 was published at 2026-12-09T06:56:18.131Z, within the minimumReleaseAge cutoff (2026-12-08T17:01:11.621Z)\\n"); process.exitCode = 1;` : ""}
}
`,
    );
    await chmod(path, 0o700);
    return path;
  };
  const immature = await fake("immature", "required");
  const unrelated = await fake("unrelated", "unrelated");
  const mature = await fake("mature", undefined);
  const command = (path: string): [string, string[]] =>
    process.platform === "win32" ? [process.execPath, [path]] : [path, []];
  try {
    const [immatureExecutable, immaturePrefix] = command(immature);
    await assert.doesNotReject(() =>
      probeStaleReleaseAgeExemption(fixtureRoot, identity, immatureExecutable, immaturePrefix),
    );
    const [unrelatedExecutable, unrelatedPrefix] = command(unrelated);
    await assert.rejects(
      () =>
        probeStaleReleaseAgeExemption(fixtureRoot, identity, unrelatedExecutable, unrelatedPrefix),
      /ERR_PNPM_NO_MATURE_MATCHING_VERSION/,
    );
    const [matureExecutable, maturePrefix] = command(mature);
    await assert.rejects(
      () => probeStaleReleaseAgeExemption(fixtureRoot, identity, matureExecutable, maturePrefix),
      new RegExp(`Release-age exemption is stale: ${identity.replaceAll(".", "\\.")}`),
    );
    assert.deepEqual(
      (await readFile(invocations, "utf8"))
        .trim()
        .split("\n")
        .map((line) => JSON.parse(line) as string[]),
      [
        ["immature", "--version"],
        ["immature", "install", "--lockfile-only", "--ignore-scripts"],
        ["unrelated", "--version"],
        ["unrelated", "install", "--lockfile-only", "--ignore-scripts"],
        ["mature", "--version"],
        ["mature", "install", "--lockfile-only", "--ignore-scripts"],
      ],
    );
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test("reject direct version range while the real root remains exact", async () => {
  await fixture(async (root) => {
    const m = await json<Manifest>(root, "package.json");
    assert.ok(m.devDependencies);
    m.devDependencies.ajv = "^8.20.0";
    await writeFile(resolve(root, "package.json"), JSON.stringify(m));
  }, /must be an exact registry pin/);
});

test("reject a corrupt archive identity in either lock document", async () => {
  await fixture(async (root) => {
    const path = resolve(root, "pnpm-lock.yaml");
    const text = await readFile(path, "utf8");
    await writeFile(path, text.replace(/sha512-[A-Za-z0-9+/]+==/, `sha512-${"A".repeat(86)}==`));
  }, /Lock archive corruption/);
});

test("reject manager resolution drift in the first pnpm lock document", async () => {
  await fixture(async (root) => {
    const path = resolve(root, "pnpm-lock.yaml");
    const text = await readFile(path, "utf8");
    assert.ok(text.includes("version: 12.25.1"));
    await writeFile(path, text.replace("version: 12.25.1", "version: 12.17.0"));
  }, /12\.17\.0/);
});

test("reject a permissions.build override of denied dependency scripts", async () => {
  await fixture(async (root) => {
    const policy = await yaml<Record<string, unknown>>(root, "pnpm-workspace.yaml");
    policy.permissions = { "workerd@1.20261110.1": { build: true } };
    await writeFile(resolve(root, "pnpm-workspace.yaml"), stringify(policy));
  }, /Forbidden policy override: permissions/);
});

test("reject an extra or changed runtime dependency override", async () => {
  for (const overrides of [
    { "workerd@1.20261113.1": "1.20261118.1" },
    { "workerd@1.20261113.1": "1.20261119.1", undici: "7.30.1" },
  ])
    await fixture(async (root) => {
      const policy = await yaml<Record<string, unknown>>(root, "pnpm-workspace.yaml");
      policy.overrides = overrides;
      await writeFile(resolve(root, "pnpm-workspace.yaml"), stringify(policy));
    }, /Unreviewed runtime override/);
});

test("reject stale graph advisory evidence", async () => {
  await fixture(async (root) => {
    const state = await json<SupplyChain>(root, "tools/unstale/supply-chain.json");
    state.advisory.checkedAt = new Date(Date.now() - 86_400_001).toISOString();
    await writeFile(resolve(root, "tools/unstale/supply-chain.json"), JSON.stringify(state));
  }, /Advisory graph review is stale\/invalid/);
});

test("reject fresh advisory evidence rebound to changed lock bytes", async () => {
  await fixture(async (root) => {
    await mkdir(resolve(root, "dist/supply-chain"), { recursive: true });
    const digest = async (path: string): Promise<string> =>
      createHash("sha256")
        .update(await readFile(resolve(root, path)))
        .digest("hex");
    const state = await json<SupplyChain>(root, "tools/unstale/supply-chain.json");
    await writeFile(
      resolve(root, "dist/supply-chain/advisory-review.json"),
      JSON.stringify({
        format: 1,
        reviewSha256: await digest("tools/unstale/supply-chain.json"),
        locks: {
          "pnpm-lock.yaml": await digest("pnpm-lock.yaml"),
          "tools/unstale/pnpm-lock.yaml": await digest("tools/unstale/pnpm-lock.yaml"),
        },
        advisory: state.advisory,
      }),
    );
    await checkPins(root);
    const path = resolve(root, "pnpm-lock.yaml");
    await writeFile(path, `${await readFile(path, "utf8")}\n# changed since advisory review\n`);
  }, /Fresh advisory review input changed: pnpm-lock.yaml/);
});

test("reject absent verified registry signature evidence", async () => {
  await fixture(async (root) => {
    const state = await json<SupplyChain>(root, "tools/unstale/supply-chain.json");
    const record = state.packages["ajv@8.20.0"];
    assert.ok(record);
    record.signature = "not published";
    await writeFile(resolve(root, "tools/unstale/supply-chain.json"), JSON.stringify(state));
  }, /Missing verified registry signature/);
});

test("reject a workspace link redirected to a different owned package", async () => {
  await fixture(async (root) => {
    const path = resolve(root, "pnpm-lock.yaml");
    const text = await readFile(path, "utf8");
    assert.ok(text.includes("link:../fortipi-contract"));
    await writeFile(path, text.replace("link:../fortipi-contract", "link:../fortipi-executor"));
  }, /workspace link points to wrong package/);
});

test("reject literal harden-runner endpoints that reproduced blocked bootstrap", async () => {
  await fixture(async (root) => {
    const path = resolve(root, ".github/workflows/ci.yml");
    const text = await readFile(path, "utf8");
    assert.ok(text.includes("allowed-endpoints: >-"));
    await writeFile(path, text.replace("allowed-endpoints: >-", "allowed-endpoints: |"));
  }, /allowed-endpoints contains an internal newline/);
});

test("reject an action-success job that omits its early Linux service check", async () => {
  await fixture(async (root) => {
    const path = resolve(root, ".github/workflows/ci.yml");
    const workflow = await yaml<{ jobs: Record<string, { steps: { run?: string }[] }> }>(
      root,
      ".github/workflows/ci.yml",
    );
    const job = workflow.jobs["policy-and-integration"];
    assert.ok(job);
    assert.equal(job.steps[1]?.run, "/usr/bin/systemctl is-active --quiet agent.service");
    job.steps.splice(1, 1);
    await writeFile(path, stringify(workflow));
  }, /Linux hardener health gate must precede checkout and network steps/);
});

test("keep ordinary YAML single-document when relaxing only pnpm lock validation", async () => {
  await fixture(async (root) => {
    const path = resolve(root, ".pre-commit-config.yaml");
    const text = await readFile(path, "utf8");
    await writeFile(
      path,
      text.replace("exclude: '(^|/)pnpm-lock\\.yaml$'", "args: [--allow-multiple-documents]"),
    );
  }, /pnpm-lock/);
});

test("advisory authentication stays on its fixed endpoint and unavailable authorities block", async () => {
  const token = "fixture-only-advisory-credential";
  const github = "https://api.github.com/advisories/GHSA-mrhx-c7xc-m3w5";
  const cve =
    "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/2023/54xxx/CVE-2023-54404.json";
  const calls: {
    url: string;
    authorization: string | null;
    redirect: RequestRedirect | undefined;
  }[] = [];
  const transport: typeof fetch = async (input, init) => {
    const headers = new Headers(init?.headers);
    calls.push({
      url: String(input),
      authorization: headers.get("authorization"),
      redirect: init?.redirect,
    });
    return new Response("{}", { status: 200 });
  };
  await readAdvisoryAuthority(cve, token, transport);
  await readAdvisoryAuthority(github, token, transport);
  await readAdvisoryAuthority(github, undefined, transport);
  assert.deepEqual(calls, [
    { url: cve, authorization: null, redirect: "error" },
    { url: github, authorization: `Bearer ${token}`, redirect: "error" },
    { url: github, authorization: null, redirect: "error" },
  ]);
  for (const url of [
    "https://api.github.com/advisories/other",
    `${github}?other`,
    "https://example.com/",
  ])
    await assert.rejects(
      () => readAdvisoryAuthority(url, token, transport),
      /Unknown advisory authority/,
    );
  assert.equal(calls.length, 3);
  await assert.rejects(
    () =>
      readAdvisoryAuthority(
        github,
        token,
        async () =>
          new Response(token, {
            status: 403,
            headers: { "x-ratelimit-remaining": "0" },
          }),
      ),
    (error: Error) => {
      assert.match(
        error.message,
        /GitHub advisory authority unavailable: HTTP 403; quota exhausted/,
      );
      assert.ok(!error.message.includes(token));
      return true;
    },
  );
});

test("changed or ambiguous GHSA assessments never inherit the exact Zod disposition", () => {
  const cve = { cveMetadata: { cveId: "CVE-2023-54404", state: "REJECTED" } };
  const github = {
    ghsa_id: "GHSA-mrhx-c7xc-m3w5",
    cve_id: "CVE-2023-54404",
    withdrawn_at: null,
    vulnerabilities: [
      {
        package: { ecosystem: "npm", name: "zod" },
        vulnerable_version_range: "< 4.6.6",
        first_patched_version: "4.6.6",
      },
    ],
  };
  validateRejectedZodAuthorities(cve, github);
  assert.throws(
    () =>
      validateRejectedZodAuthorities(
        { cveMetadata: { ...cve.cveMetadata, state: "PUBLISHED" } },
        github,
      ),
    /CVE status changed/,
  );
  assert.throws(
    () =>
      validateRejectedZodAuthorities(cve, {
        ...github,
        vulnerabilities: [
          ...github.vulnerabilities,
          { ...github.vulnerabilities[0], vulnerable_version_range: "<= 4.6.7" },
        ],
      }),
    /GHSA affected-version assessment changed/,
  );
  assert.throws(
    () => validateRejectedZodAuthorities(cve, { ...github, ghsa_id: "GHSA-xxxx-xxxx-xxxx" }),
    /GHSA/,
  );
  assert.throws(() => validateRejectedZodAuthorities(cve, {}));
});

test("only exact recurring Zod finding shapes qualify for live authority validation", () => {
  const report = (version: string, ids: string[]) =>
    [
      `Lockfile advisories: ${ids.length} of ${ids.length} ${ids.length === 1 ? "advisory" : "advisories"} on 381 locked package versions call for action`,
      `  zod ${version} (direct):`,
      ...ids.map((id) => `  ${id}`),
    ].join("\n");
  const cveOnly = report("4.6.7", ["CVE-2023-54404"]);
  assert.equal(rejectedZodFindingShape(cveOnly), true);
  assert.equal(
    rejectedZodFindingShape(report("4.6.7", ["CVE-2023-54404", "GHSA-mrhx-c7xc-m3w5"])),
    true,
  );
  for (const output of [
    report("4.6.7", ["GHSA-mrhx-c7xc-m3w5"]),
    report("4.6.7", ["CVE-2023-54405"]),
    report("4.6.7", ["CVE-2023-54404", "GHSA-xxxx-xxxx-xxxx"]),
    report("4.6.6", ["CVE-2023-54404"]),
    `${cveOnly}\n  zod 4.6.7 (transitive):\n  CVE-2023-54404`,
    `${cveOnly}\n  ajv 8.20.0 (direct):\n  GHSA-aaaa-bbbb-cccc`,
  ])
    assert.equal(rejectedZodFindingShape(output), false);
});

test("unstale summaries require exact checked governed finding evidence", async () => {
  const raw = JSON.parse(
    await readFile(resolve(repository, "tools/unstale/security-overrides.json"), "utf8"),
  ) as { exceptions: unknown[] };
  raw.exceptions.push({
    identity: "tar@7.5.23",
    allowedEdges: ["node-gyp@13.1.0>tar@7.5.23"],
    advisories: ["GHSA-25mm-r35j-6hgm"],
    reason: "Synthetic exact exception used only to exercise governed Unstale summaries.",
    upstreamTracking: ["https://github.com/nodejs/node-gyp/issues/3395"],
    localTracking: "https://github.com/scottdraper8/fortipi/issues/37",
    created: "2026-12-03",
    expires: "2027-01-31",
    replacement: {
      package: "node-gyp",
      current: "13.1.0",
      dependency: "tar",
      safeVersion: "8.1.0",
    },
    verification: ["node scripts/check-security-overrides.ts --check"],
  });
  const policy = parseSecurityPolicy(raw, new Date("2026-12-09T12:00:00Z"));
  const exception = policy.exceptions[0];
  assert.ok(exception);
  const evidence = Object.fromEntries(
    policy.exceptions.map(({ identity, advisories }) => [identity, [...advisories]]),
  );
  const exact = [
    "Lockfile advisories: governed findings",
    `  ${exception.identity.slice(0, exception.identity.lastIndexOf("@"))} ${exception.identity.slice(exception.identity.lastIndexOf("@") + 1)} (transitive):`,
    ...exception.advisories.map((id) => `  ${id}`),
  ].join("\n");
  assert.equal(governedUnstaleFindings(exact, policy, evidence), true);
  const zodCveOnly = "  zod 4.6.7 (direct):\n  CVE-2023-54404";
  const governedTarAndZod = `${exact}\n${zodCveOnly}`;
  assert.equal(governedUnstaleFindings(governedTarAndZod, policy, evidence), true);
  assert.equal(rejectedZodFindingShape(governedTarAndZod, [exception.identity]), true);
  for (const unparsed of ["MAL-2024-9999", "unparsed advisory prose"]) {
    const mutated = `${governedTarAndZod}\n  ${unparsed}`;
    assert.equal(governedUnstaleFindings(mutated, policy, evidence), false);
    assert.equal(rejectedZodFindingShape(mutated, [exception.identity]), false);
  }
  for (const output of [
    governedTarAndZod.replace("CVE-2023-54404", "GHSA-mrhx-c7xc-m3w5"),
    governedTarAndZod.replace("CVE-2023-54404", "CVE-2023-54405"),
    governedTarAndZod.replace("zod 4.6.7", "zod 4.6.6"),
    `${governedTarAndZod}\n${zodCveOnly}`,
  ])
    assert.equal(governedUnstaleFindings(output, policy, evidence), false);
  const firstAdvisory = exception.advisories[0];
  assert.ok(firstAdvisory);
  assert.equal(
    governedUnstaleFindings(exact.replace(firstAdvisory, "GHSA-aaaa-bbbb-cccc"), policy, evidence),
    false,
  );
  assert.equal(
    governedUnstaleFindings(
      `${exact}\n  ajv 8.20.0 (direct):\n  GHSA-aaaa-bbbb-cccc`,
      policy,
      evidence,
    ),
    false,
  );
  assert.equal(
    governedUnstaleFindings("Lockfile advisories: no findings", policy, evidence),
    false,
  );
  const advisoryNoun = exception.advisories.length === 1 ? "advisory" : "advisories";
  const summary = `Lockfile advisories: 0 of ${exception.advisories.length} ${advisoryNoun} on 408 locked package versions call for action (critical or high at runtime or on a potentially active Cargo dependency, moderate at runtime with a blocked fix, or on a direct dependency when new or when no release fixes it, or critical outside proven runtime with no fix the ranges admit); the rest are counted, not shown.`;
  assert.equal(governedUnstaleSummary(summary, policy, evidence), true);
  assert.equal(governedUnstaleSummary(`\n${summary}\n`, policy, evidence), true);
  assert.equal(
    governedUnstaleSummary(
      summary.replace("Lockfile advisories:", "Lockfile advisories (unrecognized):"),
      policy,
      evidence,
    ),
    false,
  );
  for (const output of [
    `Unrecognized leading text\n${summary}`,
    `${summary}\nUnrecognized trailing text`,
    `${summary} (unrecognized trailing text)`,
  ])
    assert.equal(governedUnstaleSummary(output, policy, evidence), false);
  assert.equal(
    governedUnstaleSummary(
      summary.replace(
        `0 of ${exception.advisories.length}`,
        `0 of ${exception.advisories.length + 1}`,
      ),
      policy,
      evidence,
    ),
    false,
  );
  const changedIds = structuredClone(evidence);
  changedIds[exception.identity] = exception.advisories.map((id, index) =>
    index === 0 ? "GHSA-aaaa-bbbb-cccc" : id,
  );
  assert.equal(governedUnstaleSummary(summary, policy, changedIds), false);
  assert.equal(
    governedUnstaleSummary(summary, policy, { "unrelated@1.0.0": [...exception.advisories] }),
    false,
  );
});

test("reject a newly introduced dependency install script", async () => {
  await fixture(async (root) => {
    const s = await json<SupplyChain>(root, "tools/unstale/supply-chain.json");
    const record = s.packages["ajv@8.20.0"];
    assert.ok(record);
    record.lifecycle.postinstall = "node surprise.js";
    await writeFile(resolve(root, "tools/unstale/supply-chain.json"), JSON.stringify(s));
  }, /Unreviewed lifecycle script ajv/);
});

async function matureAgeExemption(root: string): Promise<void> {
  const s = await json<SupplyChain>(root, "tools/unstale/supply-chain.json");
  const id = "ajv@8.20.0";
  const r = s.packages[id];
  assert.ok(r);
  r.published = new Date(Date.now() - 172_800_000).toISOString();
  s.exemptions[id] = {
    reason: "Disposable mature-history fixture",
    integrity: r.integrity,
    expires: new Date(Date.parse(r.published) + 86_400_000).toISOString(),
  };
  const policy = await yaml<{ minimumReleaseAgeExclude: string[] }>(root, "pnpm-workspace.yaml");
  if (!policy.minimumReleaseAgeExclude.includes(id)) policy.minimumReleaseAgeExclude.push(id);
  await writeFile(resolve(root, "pnpm-workspace.yaml"), stringify(policy));
  await writeFile(resolve(root, "tools/unstale/supply-chain.json"), JSON.stringify(s));
}

test("accept valid historical exact release-age exemption after maturity", async () => {
  await fixture(matureAgeExemption);
});

test("reject a young archive without its exact reviewed release-age exemption", async () => {
  await fixture(async (root) => {
    const s = await json<SupplyChain>(root, "tools/unstale/supply-chain.json");
    const id = "ajv@8.20.0";
    const r = s.packages[id];
    assert.ok(r);
    r.published = new Date(Date.now() - 3_600_000).toISOString();
    delete s.exemptions[id];
    const policy = await yaml<{ minimumReleaseAgeExclude: string[] }>(root, "pnpm-workspace.yaml");
    policy.minimumReleaseAgeExclude = policy.minimumReleaseAgeExclude.filter(
      (value) => value !== id,
    );
    await writeFile(resolve(root, "pnpm-workspace.yaml"), stringify(policy));
    await writeFile(resolve(root, "tools/unstale/supply-chain.json"), JSON.stringify(s));
  }, /Missing exact release-age exemption ajv@8\.20\.0/);
});

test("reject a mature age exemption with an expiry not derived from publication", async () => {
  await fixture(async (root) => {
    await matureAgeExemption(root);
    const s = await json<SupplyChain>(root, "tools/unstale/supply-chain.json");
    const r = s.packages["ajv@8.20.0"];
    const exemption = s.exemptions["ajv@8.20.0"];
    assert.ok(r && exemption);
    // A future expiry still cannot replace the exact publication-plus-24h date.
    exemption.expires = new Date(Date.parse(r.published) + 259_200_000).toISOString();
    await writeFile(resolve(root, "tools/unstale/supply-chain.json"), JSON.stringify(s));
  }, /Expected values to be strictly equal/);
});

test("reject a mature age exemption with a different reviewed archive SRI", async () => {
  await fixture(async (root) => {
    await matureAgeExemption(root);
    const s = await json<SupplyChain>(root, "tools/unstale/supply-chain.json");
    const exemption = s.exemptions["ajv@8.20.0"];
    assert.ok(exemption);
    exemption.integrity = `sha512-${"A".repeat(86)}==`;
    await writeFile(resolve(root, "tools/unstale/supply-chain.json"), JSON.stringify(s));
  }, /Expected values to be strictly equal/);
});

test("reject removed protected integrity hook", async () => {
  await fixture(async (root) => {
    const h = await yaml<{ repos: { hooks: { id: string }[] }[] }>(root, ".pre-commit-config.yaml");
    for (const repo of h.repos)
      repo.hooks = repo.hooks.filter((x) => x.id !== "fortipi-source-integrity");
    await writeFile(resolve(root, ".pre-commit-config.yaml"), stringify(h));
  }, /Missing\/duplicate protected hook fortipi-source-integrity/);
});

test("reject disallowed license before copying any archive", async () => {
  // License checker has its own CLI --root fixture interface; no real policy mutation.
  await mkdir(resolve(repository, "dist/foundation-fixtures"), { recursive: true });
  const root = await mkdtemp(resolve(repository, "dist/foundation-fixtures/license-"));
  try {
    for (const path of [
      "pnpm-lock.yaml",
      "pnpm-workspace.yaml",
      "tools/unstale/supply-chain.json",
      "tools/unstale/license-policy.json",
    ]) {
      await mkdir(dirname(resolve(root, path)), { recursive: true });
      await copyFile(resolve(repository, path), resolve(root, path));
    }
    await copyReviewedPatchInputs(root, false);
    const state = await json<SupplyChain>(root, "tools/unstale/supply-chain.json");
    for (const r of Object.values(state.packages)) r.license = "GPL-3.0-only";
    await writeFile(resolve(root, "tools/unstale/supply-chain.json"), JSON.stringify(state));
    await assert.rejects(() => checkLicenses(root, true), /Disallowed or unknown license/);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
  await checkPins();
});

test("public Unstale coverage cannot inherit model setup, credentials or a re-enabled inference switch", () => {
  const env = unstaleEnvironment({
    PATH: "/public/bin",
    HOME: "/synthetic-home",
    TMPDIR: "/synthetic-tmp",
    CI: "true",
    UNSTALE_EDGE_INFERENCE: "1",
    UNSTALE_CONFIG_DIR: "/foreign-config",
    OPENAI_API_KEY: "synthetic-not-a-key",
    GITHUB_TOKEN: "synthetic-not-a-token",
    NODE_AUTH_TOKEN: "synthetic-not-a-token",
    CODEX_HOME: "/foreign-codex",
    HTTP_PROXY: "http://ambient.invalid:8080",
    HTTPS_PROXY: "http://ambient.invalid:8080",
    ALL_PROXY: "http://ambient.invalid:8080",
    NO_PROXY: "*",
  });
  assert.equal(env.HOME, "/synthetic-home", "Do not repurpose the caller's home");
  assert.equal(env.PATH, "/public/bin");
  assert.equal(env.TMPDIR, "/synthetic-tmp");
  assert.equal(env.CI, "true");
  assert.equal(env.UNSTALE_EDGE_INFERENCE, "0");
  assert.equal(env.UNSTALE_CONFIG_DIR, resolve(repository, ".unstale/tool-config"));
  for (const key of [
    "OPENAI_API_KEY",
    "GITHUB_TOKEN",
    "NODE_AUTH_TOKEN",
    "CODEX_HOME",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
  ])
    assert.equal(env[key], undefined);
});

test("public Unstale coverage accepts only an explicit canonical loopback CONNECT proxy", () => {
  const proxy = "http://127.0.0.1:49173";
  const input = {
    PATH: "/public/bin",
    FORTIPI_UNSTALE_COVERAGE_PROXY: proxy,
    HTTPS_PROXY: "http://ambient.invalid:8888",
    NO_PROXY: "*",
  };
  assert.deepEqual(unstaleEnvironment(input), {
    ...unstaleEnvironment({ PATH: input.PATH }),
    HTTPS_PROXY: proxy,
  });
  assert.equal(
    unstaleEnvironment({ FORTIPI_UNSTALE_COVERAGE_PROXY: "http://127.0.0.1:65535" }).HTTPS_PROXY,
    "http://127.0.0.1:65535",
  );
  for (const invalid of [
    "",
    "http://localhost:49173",
    "http://127.0.0.2:49173",
    "http://127.0.0.1:80",
    "http://127.0.0.1:65536",
    "http://127.0.0.1:049173",
    "https://127.0.0.1:49173",
    "http://127.0.0.1:49173/",
    "http://127.0.0.1:49173?no=1",
    "http://127.0.0.1:49173#section",
    "http://synthetic:only@127.0.0.1:49173",
    "http://127.0.0.1:49173@foreign.invalid",
    ` ${proxy}`,
    `${proxy}\n`,
  ]) {
    assert.throws(() => unstaleEnvironment({ FORTIPI_UNSTALE_COVERAGE_PROXY: invalid }), {
      message: "Expected a canonical private loopback CONNECT proxy for public Unstale coverage",
    });
  }
});
