import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { chmod, lstat, readFile, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import test from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import { promisify } from "node:util";
import { AdminClient } from "../dist/admin.js";
import type { PrepareReceipt } from "../dist/assets.js";
import { verifyAssets } from "../dist/assets.js";
import { commandFailureRecord, deploymentReceipt } from "../dist/deployment.js";
import {
  attachWranglerCommandFailure,
  attachWranglerFailure,
  attachWranglerStartupCandidate,
  CliError,
  errorDiagnostic,
  wranglerDeploymentFailure,
  wranglerFailureMetadata,
} from "../dist/errors.js";
import { runCommand } from "../dist/index.js";
import { writeProtected } from "../dist/profiles.js";
import {
  assertWranglerCommand,
  collectWranglerStartupHelper,
  wranglerBin,
} from "../dist/wrangler.js";
import { config, json, server, temp } from "./fixtures.ts";

test("validated infrastructure errors expose actionable measurements without remote strings or invented reset", async (t) => {
  const canary = "synthetic-remote-secret-canary";
  let daily = false;
  let invalid = false;
  const { api } = await server(t, (_req, res) =>
    json(
      res,
      {
        error: {
          code: "quota_exceeded",
          message: canary,
          requestId: "request-pressure",
          retryable: false,
          details: {
            retryAfterMs: 1000,
            setup: canary,
            supportedContinuations: [canary],
            pressure: {
              resource: invalid ? canary : daily ? "requests" : "storage",
              scope: { kind: "install", id: canary },
              source: "policy",
              measurement: daily ? "observed" : "unknown",
              limit: daily ? 100 : 1024,
              remaining: 0,
              reason: canary,
              action: daily ? "retry-later" : "reclaim-storage",
              ...(daily ? { resetAt: 1731456000000, retryAt: 1731456001000 } : {}),
            },
          },
        },
      },
      429,
    ),
  );
  const failure = async () => {
    try {
      await api.call("getUsage", { path: {}, query: {}, body: undefined });
    } catch (error) {
      assert.ok(error instanceof CliError);
      return error;
    }
    assert.fail("expected infrastructure pressure");
  };
  const storage = await failure();
  assert.deepEqual(storage.pressure, {
    resource: "storage",
    source: "policy",
    measurement: "unknown",
    limit: 1024,
    remaining: 0,
    action: "reclaim-storage",
  });
  assert.equal(storage.pressure?.resetAt, undefined);
  assert.equal(storage.pressure?.retryAt, undefined);
  assert.ok(Object.isFrozen(storage.pressure));
  assert.equal(errorDiagnostic(storage).includes(canary), false);
  assert.deepEqual(JSON.parse(errorDiagnostic(storage)), {
    error: { code: "http_429", pressure: storage.pressure },
  });
  daily = true;
  const requests = await failure();
  assert.deepEqual(requests.pressure, {
    resource: "requests",
    source: "policy",
    measurement: "observed",
    limit: 100,
    remaining: 0,
    action: "retry-later",
    resetAt: 1731456000000,
    retryAt: 1731456001000,
  });
  assert.equal(errorDiagnostic(requests).includes(canary), false);
  invalid = true;
  const rejected = await failure();
  assert.equal(rejected.code, "invalid_error_response");
  assert.equal(rejected.pressure, undefined);
  assert.equal(errorDiagnostic(rejected).includes(canary), false);
});

test("authenticated origin and identity remain bound when the caller changes its profile", async (t) => {
  let intendedRequests = 0;
  let otherRequests = 0;
  const intended = await server(t, (req, res) => {
    intendedRequests++;
    assert.equal(req.headers.authorization, "Bearer synthetic-bound-admin");
    json(res, { state: "healthy", pressure: [] });
  });
  const other = await server(t, (_req, res) => {
    otherRequests++;
    json(res, { state: "healthy", pressure: [] });
  });
  const profile = {
    version: 1 as const,
    endpoint: intended.endpoint,
    role: "admin" as const,
    token: "synthetic-bound-admin",
  };
  const api = new AdminClient(profile, { allowLoopback: true });
  profile.endpoint = other.endpoint;
  profile.token = "synthetic-replaced-admin";
  await api.call("getAdminHealth", { path: {}, query: {}, body: undefined });
  assert.equal(otherRequests, 0, "a changed profile must never redirect the bound identity");
  assert.equal(intendedRequests, 1);
});

test("public management uses canonical CAS DTOs and reports durable pending revocation truthfully", async (t) => {
  const root = await temp(t);
  const requests: { url: string; method: string }[] = [];
  const { endpoint } = await server(t, (req, res) => {
    requests.push({ url: req.url ?? "", method: req.method ?? "" });
    if (req.url === "/v1/admin/credentials/credential-A/revoke") {
      let body = "";
      req.on("data", (chunk: Buffer) => {
        body += chunk.toString();
      });
      req.on("end", () => {
        assert.deepEqual(JSON.parse(body), { requestId: "request-A", expectedGeneration: 2 });
        json(
          res,
          {
            state: "pending",
            operationId: "operation-A",
            revocationId: "revocation-A",
            pendingRecipients: [{ kind: "agent", id: "agent-A" }],
          },
          202,
        );
      });
    } else if (req.url === "/v1/admin/operations/operation-A")
      json(res, {
        operationId: "operation-A",
        kind: "revocation",
        state: "pending",
        artifacts: [],
      });
    else json(res, { state: "healthy", pressure: [] });
  });
  await writeProtected(join(root, "default.json"), {
    version: 1,
    endpoint,
    role: "admin",
    token: "synthetic-admin",
  });
  const input = join(root, "revoke.json");
  await writeFile(input, JSON.stringify({ requestId: "request-A", expectedGeneration: 2 }));
  const context = {
    signal: new AbortController().signal,
    profileDirectory: root,
    allowLoopback: true,
  };
  const receipt = (await runCommand(
    ["credentials", "revoke", "--id", "credential-A", "--input", input, "--json"],
    context,
  )) as { state: string };
  assert.equal(receipt.state, "pending");
  const observation = (await runCommand(["export", "status", "--id", "operation-A"], context)) as {
    state: string;
  };
  assert.equal(observation.state, "pending");
  await runCommand(["status"], context);
  assert.equal(requests.length, 3);
  await writeFile(
    input,
    JSON.stringify({ requestId: "request-B", expectedGeneration: 2, token: "synthetic-canary" }),
  );
  await assert.rejects(
    runCommand(["credentials", "revoke", "--id", "credential-A", "--input", input], context),
    /invalid_contract_input/,
  );
  assert.equal(requests.length, 3);
});

test("schema-valid conflict and redirect/oversize failures remain bounded and never leak server messages", async (t) => {
  let mode = "conflict";
  let requests = 0;
  const { api, endpoint } = await server(t, (_req, res) => {
    requests++;
    if (mode === "redirect") {
      res.writeHead(302, { location: "http://127.0.0.1:1/secret" });
      res.end();
    } else if (mode === "oversize") {
      res.end("x".repeat(1048577));
    } else
      json(
        res,
        {
          error: {
            code: "conflict",
            message: "synthetic-canary",
            requestId: "request-A",
            retryable: false,
            details: { reason: "version_mismatch" },
          },
        },
        409,
      );
  });
  await assert.rejects(
    api.call("patchConfiguration", {
      path: {},
      query: {},
      body: { requestId: "request-A", expectedVersion: 0, configuration: (await config()).runtime },
    }),
    (e) =>
      e instanceof Error && e.message === "version_conflict" && "exitCode" in e && e.exitCode === 4,
  );
  mode = "redirect";
  await assert.rejects(
    api.call("getConfiguration", { path: {}, query: {}, body: undefined }),
    /transport_failed/,
  );
  mode = "oversize";
  await assert.rejects(
    api.call("getConfiguration", { path: {}, query: {}, body: undefined }),
    /invalid_response/,
  );
  assert.equal(requests, 3);
  assert.throws(
    () => new AdminClient({ version: 1, endpoint, token: "synthetic", role: "admin" }),
    /invalid_origin/,
  );
});

test("real artifact streaming checks descriptor hash/length and clears interrupted protected output", async (t) => {
  const root = await temp(t);
  const bytes = Buffer.from("synthetic nonsecret export");
  let broken = false;
  const { api } = await server(t, (_req, res) => {
    res.writeHead(200, { "content-length": bytes.length });
    res.end(broken ? Buffer.alloc(bytes.length, 120) : bytes);
  });
  const artifact = {
    artifactId: "artifact-A",
    endpoint: "/v1/admin/artifacts/artifact-A",
    sha256: createHash("sha256").update(bytes).digest("hex"),
    size: bytes.length,
    scope: { kind: "agent" as const, agentId: "agent-A", conversationIds: ["conversation-A"] },
  };
  const good = join(root, "good.bin");
  assert.equal((await api.download(artifact, good, 1024)).bytes, bytes.length);
  assert.deepEqual(await readFile(good), bytes);
  assert.equal((await lstat(good)).mode & 0o777, 0o600);
  broken = true;
  const bad = join(root, "bad.bin");
  await assert.rejects(api.download(artifact, bad, 1024), /artifact_download_incomplete/);
  assert.equal((await lstat(bad)).size, 0);
});

test("artifact delivery rechecks protection after the remote wait and clears failed output", async (t) => {
  const root = await temp(t);
  const output = join(root, "changed.bin");
  const bytes = Buffer.from("synthetic private export canary");
  const { api } = await server(t, (_req, res) => {
    void chmod(output, 0o644).then(() => {
      res.writeHead(200, { "content-length": bytes.length });
      res.end(bytes);
    });
  });
  await assert.rejects(
    api.download(
      {
        artifactId: "artifact-A",
        endpoint: "/v1/admin/artifacts/artifact-A",
        sha256: createHash("sha256").update(bytes).digest("hex"),
        size: bytes.length,
        scope: { kind: "workspace", workspaceId: "workspace-A", revision: "revision-A" },
      },
      output,
      1024,
    ),
    /artifact_download_incomplete/,
  );
  assert.equal((await lstat(output)).size, 0);
});

test("artifact identity, full-response bounds and cancellation fail without leaving partial exports", {
  timeout: 5000,
}, async (t) => {
  const root = await temp(t);
  const bytes = Buffer.from("synthetic bounded artifact");
  const artifact = {
    artifactId: "artifact-A",
    endpoint: "/v1/admin/artifacts/artifact-A",
    sha256: createHash("sha256").update(bytes).digest("hex"),
    size: bytes.length,
    scope: { kind: "agent" as const, agentId: "agent-A", conversationIds: ["conversation-A"] },
  };
  let mode = "range";
  let requests = 0;
  let closed = Promise.withResolvers<void>();
  let partialObserved: Promise<boolean> | undefined;
  const controller = new AbortController();
  const { endpoint } = await server(t, (req, res) => {
    requests++;
    assert.equal(req.url, artifact.endpoint);
    assert.equal(req.headers.range, undefined, "full downloads must not request a partial body");
    res.once("close", () => closed.resolve());
    res.writeHead(mode === "range" ? 206 : 200, {
      "content-length": mode === "length" ? bytes.length + 1 : bytes.length,
      ...(mode === "range" ? { "content-range": `bytes 0-0/${bytes.length}` } : {}),
    });
    res.write(bytes.subarray(0, 1));
    if (mode === "abort")
      partialObserved = (async () => {
        let observed = false;
        for (let attempt = 0; attempt < 200; attempt++) {
          if ((await lstat(join(root, "abort.bin"))).size === 1) {
            observed = true;
            break;
          }
          await delay(5);
        }
        controller.abort();
        return observed;
      })();
    // A rejected header or cancellation must close this unfinished server response promptly.
  });
  const api = new AdminClient(
    { version: 1, endpoint, role: "admin", token: "synthetic-admin" },
    { allowLoopback: true, signal: controller.signal, timeoutMs: 3000 },
  );
  await assert.rejects(
    api.download(
      { ...artifact, endpoint: "/v1/admin/artifacts/other" },
      join(root, "wrong.bin"),
      1024,
    ),
    /artifact_endpoint_mismatch/,
  );
  await assert.rejects(
    api.download(artifact, join(root, "bound.bin"), 1),
    /artifact_exceeds_bound/,
  );
  assert.equal(requests, 0);
  for (mode of ["range", "length", "abort"]) {
    closed = Promise.withResolvers<void>();
    const path = join(root, `${mode}.bin`);
    await assert.rejects(api.download(artifact, path, 1024), /artifact_download_incomplete/);
    await closed.promise;
    assert.equal((await lstat(path)).size, 0);
  }
  assert.equal(requests, 3);
  assert.equal(await partialObserved, true, "cancellation must clear bytes already written");
});

test("missing asset input is explicit and deployment receipts reject ambiguous or changed targets", async (t) => {
  const root = await temp(t);
  await assert.rejects(
    verifyAssets(join(root, "missing-assets")),
    /actual_service5_worker_assets_required/,
  );
  const c = await config();
  const prepared: PrepareReceipt = {
    schemaVersion: 1,
    operator: c,
    packageVersion: "0.1.0",
    sourceCommit: "a".repeat(40),
    assetManifestSha256: "b".repeat(64),
    configSha256: "c".repeat(64),
  };
  const record = {
    type: "deploy",
    version: 1,
    worker_name: c.deployment.name,
    version_id: "12345678-1234-4234-8234-123456789abc",
    targets: [c.deployment.origin],
  };
  assert.ok(deploymentReceipt(`${JSON.stringify(record)}\n`, prepared));
  assert.throws(
    () => deploymentReceipt(`${JSON.stringify(record)}\n${JSON.stringify(record)}\n`, prepared),
    /ambiguous_deployment_record/,
  );
  assert.throws(
    () =>
      deploymentReceipt(
        JSON.stringify({ ...record, targets: ["https://other.example"] }),
        prepared,
      ),
    /deployment_target_mismatch/,
  );
});

test("Wrangler process boundary excludes local runtime commands", () => {
  const config = resolve("fortipi", "wrangler.json");
  const out = resolve("fortipi", "build");
  for (const args of [
    ["login"],
    ["deploy", "--config", config],
    ["deploy", "--config", config, "--dry-run", "--outdir", out],
    ["secret", "put", "FORTIPI_ADMIN_TOKEN", "--config", config],
    ["secret", "list", "--format", "json", "--config", config],
  ])
    assert.doesNotThrow(() => assertWranglerCommand(args));
  for (const args of [
    ["dev"],
    ["deploy", "--config", "relative.json"],
    ["secret", "put", "invalid", "--config", config],
    ["secret", "list", "--config", config],
    ["unstable", "start-worker"],
  ])
    assert.throws(() => assertWranglerCommand(args), /unsupported_wrangler_operation/);
});

test("actual pinned Wrangler is externally resolved; child role environments exclude application/provider identities", async (t) => {
  const manifest = JSON.parse(await readFile(new URL("../package.json", import.meta.url), "utf8"));
  assert.equal(manifest.engines.node, "26.13.1");
  const root = await temp(t);
  assert.match(await wranglerBin(), /wrangler[/\\]bin[/\\]wrangler\.js$/);
  // Bin resolution verifies the installed exact package version without executing
  // Wrangler against this user's legacy OS-home store. Real execution belongs to
  // the separately isolated installed offline-consumer harness.
  // An explicit child environment makes this a sentinel check, even on hosts without secrets.
  // Only synthetic identities are provided; no ambient credentials need to be inspected.
  const { stdout } = await promisify(execFile)(
    process.execPath,
    [
      "--input-type=module",
      "-e",
      `import assert from 'node:assert/strict';
       import { wranglerEnvironment } from ${JSON.stringify(new URL("../dist/wrangler.js", import.meta.url).href)};
       import { tuiEnvironment } from ${JSON.stringify(new URL("../dist/tui.js", import.meta.url).href)};
       const request = { args: [], cwd: ${JSON.stringify(root)} };
       const offline = wranglerEnvironment(request);
       const deployment = wranglerEnvironment({ ...request, deploymentAuth: true });
       const tui = tuiEnvironment();
       for (const env of [offline, deployment, tui]) {
         for (const key of ['FORTIPI_ADMIN_TOKEN', 'FORTIPI_MODEL_AUTH_KEY', 'OPENAI_API_KEY',
                            'ANTHROPIC_API_KEY', 'NPM_TOKEN', 'GITHUB_TOKEN', 'NODE_OPTIONS'])
           assert.equal(env[key], undefined, key);
       }
       for (const env of [offline, tui]) {
         assert.equal(env.CLOUDFLARE_API_TOKEN, undefined);
         assert.equal(env.CLOUDFLARE_ACCOUNT_ID, undefined);
       }
       assert.equal(deployment.CLOUDFLARE_API_TOKEN, 'synthetic-cf-role');
       assert.equal(deployment.CLOUDFLARE_ACCOUNT_ID, 'synthetic-cf-account');
       console.log('role sentinels passed');`,
    ],
    {
      env: {
        PATH: "/synthetic-no-tools",
        FORTIPI_ADMIN_TOKEN: "synthetic-admin-role",
        FORTIPI_MODEL_AUTH_KEY: "synthetic-encryption-role",
        OPENAI_API_KEY: "synthetic-openai-role",
        ANTHROPIC_API_KEY: "synthetic-anthropic-role",
        NPM_TOKEN: "synthetic-npm-role",
        GITHUB_TOKEN: "synthetic-github-role",
        NODE_OPTIONS: "--no-warnings",
        CLOUDFLARE_API_TOKEN: "synthetic-cf-role",
        CLOUDFLARE_ACCOUNT_ID: "synthetic-cf-account",
      },
      timeout: 10000,
    },
  );
  assert.equal(stdout.trim(), "role sentinels passed");
  // Exercise the real adapter and pinned resolver, substituting only spawn.
  // Fixed local Node children omit Wrangler/provider/auth semantics entirely.
  const boundary = await promisify(execFile)(
    process.execPath,
    [
      "--input-type=module",
      "-e",
      `import assert from 'node:assert/strict';
       import childProcess from 'node:child_process';
       import { syncBuiltinESMExports } from 'node:module';
       import { mock } from 'node:test';
       import { CliError, errorDiagnostic } from ${JSON.stringify(new URL("../dist/errors.js", import.meta.url).href)};
       const cwd = ${JSON.stringify(root)};
       const originalSpawn = childProcess.spawn;
       const exits = [7, 9], closed = [], errors = [];
       let launched = 0;
       let activeArgs;
       mock.method(childProcess, 'spawn', (command, args, options) => {
         const index = launched++;
         assert.ok(index < exits.length);
         assert.equal(command, process.execPath);
         assert.ok(typeof args[0] === 'string' &&
           args[0].replaceAll(String.fromCharCode(92), '/').endsWith('/wrangler/bin/wrangler.js'));
         assert.equal(args[1], index === 0 ? 'secret' : 'deploy');
         if (index === 0) assert.deepEqual(args.slice(1, 4), ['secret', 'put', 'FORTIPI_ADMIN_TOKEN']);
         assert.equal(options.cwd, cwd);
         assert.equal(options.shell, false);
         assert.deepEqual(options.stdio, ['pipe', 'pipe', 'pipe']);
         for (const key of ['FORTIPI_ADMIN_TOKEN', 'OPENAI_API_KEY', 'GITHUB_TOKEN', 'NODE_OPTIONS'])
           assert.equal(options.env[key], undefined);
         assert.equal(options.env.CLOUDFLARE_API_TOKEN, 'synthetic-cf-role');
         assert.equal(options.env.WRANGLER_OUTPUT_FILE_PATH, undefined);
         // Mutating the caller after invocation capture cannot relabel that child.
         activeArgs.splice(0, activeArgs.length, index === 0 ? 'deploy' : 'secret', 'put');
         const program = "let input=''; process.stdin.on('data', value => { input += value; }); process.stdin.on('end', () => { if (" + index + " === 0 && input !== 'private-stdin-canary') process.exitCode = 99; else process.exitCode = " + exits[index] + "; process.stdout.write('private-stdout-canary'); process.stderr.write('private-stderr-canary'); }); process.stdin.resume();";
         const child = originalSpawn(command, ['--input-type=module', '-e', program], options);
         child.once('close', (code, signal) => closed.push([code, signal]));
         return child;
       });
       syncBuiltinESMExports();
       try {
         // Import only after substitution, so no default adapter spawn can run Wrangler.
         const { wrangler } = await import(${JSON.stringify(new URL("../dist/wrangler.js", import.meta.url).href)});
         const config = cwd + '/private-argv-canary.json';
         const cancelledInput = Buffer.from('private-cancelled-stdin-canary');
         const nativeBufferFrom = Buffer.from;
         let ownedInput, cancelledFailure;
         Buffer.from = function(value, ...rest) {
           const copy = Reflect.apply(nativeBufferFrom, Buffer, [value, ...rest]);
           if (value === cancelledInput) ownedInput = copy;
           return copy;
         };
         try {
           await wrangler.run({ args: ['secret', 'put', 'FORTIPI_ADMIN_TOKEN', '--config', config],
             cwd, deploymentAuth: true, input: cancelledInput, signal: AbortSignal.abort() });
         } catch (error) { cancelledFailure = error; }
         finally { Buffer.from = nativeBufferFrom; }
         assert.ok(cancelledFailure instanceof CliError);
         assert.equal(cancelledFailure.code, 'wrangler_cancelled_or_timed_out');
         assert.equal(launched, 0);
         assert.ok(Buffer.isBuffer(ownedInput) && ownedInput.every(value => value === 0));
         cancelledInput.fill(0);
         const requests = [
           { args: ['secret', 'put', 'FORTIPI_ADMIN_TOKEN', '--config', config],
             cwd, deploymentAuth: true, input: Buffer.from('private-stdin-canary'), timeoutMs: 10000 },
           { args: ['deploy', '--config', config], cwd, deploymentAuth: true,
             timeoutMs: 10000 },
         ];
         for (const request of requests) {
           activeArgs = request.args;
           let failure;
           const pending = wrangler.run(request);
           queueMicrotask(() => {
             activeArgs.splice(0, activeArgs.length, 'dev');
             request.cwd = '/synthetic-mutated-cwd';
             request.outputFile = '/synthetic-mutated-output';
             request.deploymentAuth = false;
             request.terminal = true;
             if (Buffer.isBuffer(request.input)) request.input.fill(0);
             request.input = 'mutated-input';
             request.timeoutMs = 1;
             request.signal = AbortSignal.abort();
           });
           try { await pending; }
           catch (error) { failure = error; }
           assert.ok(failure instanceof CliError);
           assert.equal(failure.code, 'wrangler_failed_or_uncertain');
           assert.equal(failure.exitCode, 1);
           const wire = errorDiagnostic(failure, true);
           let value;
           try { value = JSON.parse(wire); }
           catch { value = { error: { code: wire } }; }
           errors.push({ code: value.error.code, exitCode: failure.exitCode,
             defaultText: errorDiagnostic(failure), wrangler: value.error.wrangler });
         }
       } finally {
         mock.restoreAll();
         syncBuiltinESMExports();
       }
       assert.equal(launched, 2);
       assert.deepEqual(closed, [[7, null], [9, null]]);
       console.log(JSON.stringify({ launched, closed, errors }));`,
    ],
    {
      env: {
        PATH: "/synthetic-no-tools",
        FORTIPI_ADMIN_TOKEN: "synthetic-admin-role",
        OPENAI_API_KEY: "synthetic-provider-role",
        GITHUB_TOKEN: "synthetic-github-role",
        CLOUDFLARE_API_TOKEN: "synthetic-cf-role",
        CLOUDFLARE_ACCOUNT_ID: "synthetic-cf-account",
      },
      timeout: 10000,
    },
  );
  for (const canary of [
    "private-stdin-canary",
    "private-argv-canary",
    "private-stdout-canary",
    "private-stderr-canary",
    "synthetic-admin-role",
    "synthetic-provider-role",
    "synthetic-github-role",
    "synthetic-cf-role",
  ]) {
    assert.equal(boundary.stdout.includes(canary), false);
    assert.equal(boundary.stderr.includes(canary), false);
  }
  const observed = JSON.parse(boundary.stdout) as {
    launched: number;
    closed: [number | null, string | null][];
    errors: {
      code: string;
      exitCode: number;
      defaultText: string;
      wrangler?: {
        operation: string;
        boundary: string;
        exitCode: number | null;
        signal: string | null;
        aborted: boolean | null;
        outputLimit: boolean | null;
        inputFailed: boolean | null;
        commandFailed: true | null;
        commandCode: number | null;
      };
    }[];
  };
  assert.equal(observed.launched, 2);
  assert.deepEqual(
    observed.closed,
    [
      [7, null],
      [9, null],
    ],
    "Both real local children reached nonzero close",
  );
  assert.equal(observed.errors.length, 2);
  for (const [index, operation] of ["secret-put", "deploy"].entries()) {
    const error = observed.errors[index];
    assert.ok(error);
    assert.equal(error.code, "wrangler_failed_or_uncertain");
    assert.equal(error.exitCode, 1);
    assert.equal(error.defaultText, "wrangler_failed_or_uncertain");
    assert.equal(
      error.wrangler?.operation,
      operation,
      "The same child error identifies its Wrangler operation",
    );
    assert.equal(error.wrangler?.boundary, "close");
    assert.equal(error.wrangler?.exitCode, index === 0 ? 7 : 9);
    assert.equal(error.wrangler?.signal, null);
    assert.equal(error.wrangler?.aborted, false);
    assert.equal(error.wrangler?.outputLimit, false);
    assert.equal(error.wrangler?.inputFailed, false);
    assert.equal(error.wrangler?.commandFailed, null);
    assert.equal(error.wrangler?.commandCode, null);
  }
  const metadata = {
    operation: "deploy",
    boundary: "close",
    exitCode: 9,
    signal: null,
    aborted: false,
    outputLimit: false,
    inputFailed: false,
    commandFailed: null,
    commandCode: null,
    startupHelper: null,
  } as const;
  const code = "wrangler_failed_or_uncertain";
  const original = new CliError(code);
  const keys = Reflect.ownKeys(original);
  const mutable: Record<string, unknown> = { ...metadata };
  attachWranglerFailure(original, mutable);
  mutable.operation = "private-mutated-operation";
  assert.deepEqual(
    Reflect.ownKeys(original),
    keys,
    "Attachment does not mutate the original error",
  );
  assert.equal(original.code, code);
  assert.equal(original.exitCode, 1);
  assert.equal(errorDiagnostic(original), code);
  assert.deepEqual(JSON.parse(errorDiagnostic(original, true)), {
    error: { code, wrangler: metadata },
  });
  assert.ok(Object.isFrozen(wranglerFailureMetadata(code, metadata)));
  const pressure = {
    resource: "storage",
    source: "policy",
    measurement: "unknown",
    limit: 1024,
    remaining: 0,
    action: "reclaim-storage",
  } as const;
  const pressured = new CliError(code, 1, pressure);
  attachWranglerFailure(pressured, metadata);
  const pressureWire = JSON.stringify({ error: { code, pressure: pressured.pressure } });
  assert.equal(errorDiagnostic(pressured), pressureWire);
  assert.equal(
    errorDiagnostic(pressured, true),
    pressureWire,
    "Pressure retains its original priority and bytes",
  );
  let accessed = 0;
  const accessor = { ...metadata };
  Object.defineProperty(accessor, "operation", {
    get() {
      accessed++;
      throw new Error("private-accessor");
    },
  });
  const proxy = new Proxy(
    {},
    {
      ownKeys() {
        accessed++;
        throw new Error("private-proxy");
      },
      getPrototypeOf() {
        accessed++;
        throw new Error("private-proxy");
      },
    },
  );
  const revoked = Proxy.revocable({}, {});
  revoked.revoke();
  for (const invalid of [
    undefined,
    null,
    [],
    proxy,
    revoked.proxy,
    accessor,
    Object.create(metadata),
    { ...metadata, private: "private-extra" },
    { ...metadata, [Symbol("private")]: true },
    { ...metadata, operation: "private" },
    { ...metadata, boundary: "private" },
    { ...metadata, exitCode: -1 },
    { ...metadata, exitCode: 256 },
    { ...metadata, exitCode: NaN },
    { ...metadata, exitCode: Infinity },
    { ...metadata, exitCode: "9" },
    { ...metadata, signal: "SIGUSR1" },
    { ...metadata, aborted: null },
    { ...metadata, outputLimit: "false" },
    {
      ...metadata,
      inputFailed: {
        valueOf() {
          accessed++;
          return false;
        },
      },
    },
  ]) {
    assert.equal(wranglerFailureMetadata(code, invalid), null);
    const failure = new CliError(code);
    attachWranglerFailure(failure, metadata);
    attachWranglerFailure(failure, invalid);
    assert.equal(
      errorDiagnostic(failure, true),
      code,
      "Invalid reattachment cannot retain stale metadata",
    );
  }
  const targetProxy = new Proxy(original, {
    getPrototypeOf() {
      accessed++;
      throw new Error("private-target");
    },
    getOwnPropertyDescriptor() {
      accessed++;
      throw new Error("private-target");
    },
  });
  attachWranglerFailure(targetProxy, metadata);
  const target = Object.create(CliError.prototype);
  Object.defineProperty(target, "code", {
    get() {
      accessed++;
      throw new Error("private-target");
    },
  });
  attachWranglerFailure(target, metadata);
  assert.equal(accessed, 0, "Metadata and attachment targets cannot invoke user code");
  const forged = new CliError(code);
  Object.defineProperty(forged, "wrangler", { value: metadata });
  assert.equal(errorDiagnostic(forged, true), code, "Only owned attachment data may be rendered");
  const incompatible = new CliError("command_failed");
  attachWranglerFailure(incompatible, metadata);
  assert.equal(errorDiagnostic(incompatible, true), "command_failed");
  const setup = {
    ...metadata,
    boundary: "setup",
    exitCode: null,
    aborted: null,
    outputLimit: null,
    inputFailed: null,
  };
  assert.ok(wranglerFailureMetadata(code, setup));
  assert.equal(wranglerFailureMetadata("wrangler_spawn_failed", setup), null);
  const spawn = { ...metadata, boundary: "spawn", exitCode: null };
  assert.ok(wranglerFailureMetadata("wrangler_spawn_failed", spawn));
  assert.equal(wranglerFailureMetadata(code, spawn), null);
  const cancelled = { ...metadata, aborted: true, signal: "SIGKILL" };
  assert.ok(wranglerFailureMetadata("wrangler_cancelled_or_timed_out", cancelled));
  assert.equal(wranglerFailureMetadata(code, cancelled), null);
  const commandCodes = [
    10000, 10006, 10007, 10015, 10016, 10021, 10026, 10027, 10035, 10037, 10052, 10054, 10055,
    10056, 10057, 10068, 10069, 100120, 100342, 100413,
  ];
  const stamp = "2026-11-30T12:00:00.000Z",
    privateRecord = "private-record-canary";
  const session = {
    type: "wrangler-session",
    version: 1,
    wrangler_version: "4.172.1",
    command_line_args: [privateRecord],
    log_file_path: privateRecord,
    timestamp: stamp,
  };
  const failure = {
    type: "command-failed",
    version: 1,
    code: 10021,
    message: privateRecord,
    timestamp: stamp,
  };
  const deployment = {
    type: "deploy",
    version: 1,
    worker_name: privateRecord,
    worker_tag: privateRecord,
    version_id: privateRecord,
    targets: [privateRecord],
    wrangler_environment: privateRecord,
    worker_name_overridden: false,
    bundle_size: { raw_bytes: 1, gzip_bytes: 1 },
    timestamp: stamp,
  };
  const jsonl = (...rows: unknown[]) =>
    Buffer.from(rows.map((row) => JSON.stringify(row)).join("\n") + "\n");
  for (const value of commandCodes) {
    const summary = commandFailureRecord(jsonl(session, { ...failure, code: value }, deployment));
    assert.deepEqual(summary, { commandFailed: true, commandCode: value });
    assert.equal(JSON.stringify(summary).includes(privateRecord), false);
  }
  for (const value of [undefined, null, "10021", 999999, 10021.5, { private: privateRecord }])
    assert.deepEqual(commandFailureRecord(jsonl({ ...failure, code: value })), {
      commandFailed: true,
      commandCode: null,
    });
  assert.deepEqual(commandFailureRecord(jsonl(...Array(63).fill(session), failure)), {
    commandFailed: true,
    commandCode: 10021,
  });
  for (const invalid of [
    Buffer.from(""),
    Buffer.from([0xff, 0x0a]),
    Buffer.from("\ufeff" + jsonl(failure).toString()),
    Buffer.from(JSON.stringify(failure)),
    Buffer.from(jsonl(failure).toString() + "\n"),
    Buffer.from("{}\n" + jsonl(failure).toString()),
    Buffer.from("prefix\n" + jsonl(failure).toString()),
    Buffer.from(JSON.stringify(failure, null, 2) + "\n"),
    jsonl(session),
    jsonl(failure, failure),
    jsonl(failure, { ...failure, code: 10000 }),
    jsonl({ ...failure, version: 2 }),
    jsonl({ ...failure, extra: privateRecord }),
    jsonl({ ...failure, message: undefined }),
    jsonl({ ...failure, timestamp: "unknown" }),
    jsonl(failure, { type: "unknown", version: 1, timestamp: stamp }),
    jsonl({ ...session, extra: privateRecord }, failure),
    jsonl(...Array(64).fill(session), failure),
    jsonl({ ...failure, message: "x".repeat(1048576) }),
  ])
    assert.equal(
      commandFailureRecord(invalid),
      null,
      "The whole complete bounded file is required; no suffix salvage",
    );
  const observedFailure = new CliError(code),
    observedKeys = Reflect.ownKeys(observedFailure);
  attachWranglerFailure(observedFailure, metadata);
  attachWranglerCommandFailure(observedFailure, { commandFailed: true, commandCode: 10021 });
  const enriched = { ...metadata, commandFailed: true, commandCode: 10021 };
  assert.deepEqual(wranglerDeploymentFailure(observedFailure), enriched);
  assert.deepEqual(Reflect.ownKeys(observedFailure), observedKeys);
  assert.equal(observedFailure.code, code);
  assert.equal(observedFailure.exitCode, 1);
  assert.equal(errorDiagnostic(observedFailure), code);
  const observedWire = errorDiagnostic(observedFailure, true);
  const summaryAccessor = { commandFailed: true, commandCode: 10021 };
  Object.defineProperty(summaryAccessor, "commandCode", {
    get() {
      accessed++;
      throw Error("private-summary");
    },
  });
  for (const invalid of [
    proxy,
    revoked.proxy,
    summaryAccessor,
    Object.create({ commandFailed: true, commandCode: 10021 }),
    { commandFailed: true, commandCode: 10021, extra: privateRecord },
    { commandFailed: false, commandCode: 10021 },
    { commandFailed: null, commandCode: 10021 },
    { commandFailed: true, commandCode: "10021" },
    { commandFailed: true, commandCode: 999999 },
  ]) {
    attachWranglerCommandFailure(observedFailure, invalid);
    assert.equal(
      errorDiagnostic(observedFailure, true),
      observedWire,
      "Invalid observation preserves owned metadata",
    );
  }
  attachWranglerCommandFailure(targetProxy, { commandFailed: true, commandCode: 10021 });
  attachWranglerCommandFailure(target, { commandFailed: true, commandCode: 10021 });
  assert.equal(commandFailureRecord(Object.create(proxy)), null);
  assert.equal(commandFailureRecord(proxy), null);
  assert.equal(commandFailureRecord(revoked.proxy), null);
  assert.equal(accessed, 0);
  for (const other of [
    { ...metadata, operation: "secret-put" },
    { ...metadata, outputLimit: true },
    { ...metadata, inputFailed: true },
    { ...metadata, signal: "SIGTERM" },
  ]) {
    const error = new CliError(code);
    attachWranglerFailure(error, other);
    const before = errorDiagnostic(error, true);
    attachWranglerCommandFailure(error, { commandFailed: true, commandCode: 10021 });
    assert.equal(errorDiagnostic(error, true), before);
    assert.equal(wranglerDeploymentFailure(error), null);
    assert.equal(
      wranglerFailureMetadata(code, { ...other, commandFailed: true, commandCode: 10021 }),
      null,
    );
  }
  const helperHeadline =
    "✘ [ERROR] Your Worker failed validation because it exceeded startup limits.";
  const apiHeadline =
    "✘ [ERROR] A request to the Cloudflare API (/accounts/synthetic/workers/scripts/fortipi/versions) failed.";
  const framed =
    helperHeadline +
    "\n\n  private-note-canary\n  " +
    helperHeadline +
    "\n\n" +
    apiHeadline +
    "\n\n  private-note-canary\n";
  for (const ending of ["\n", "\r\n"]) {
    const collector = collectWranglerStartupHelper();
    const encoded = Buffer.from(framed.replaceAll("\n", ending));
    for (const byte of encoded) {
      const chunk = Buffer.from([byte]);
      collector.observe(chunk);
      chunk.fill(0);
    }
    assert.equal(collector.finish(), true);
    collector.observe(Buffer.from(framed));
    assert.equal(collector.finish(), null);
  }
  const colored = collectWranglerStartupHelper();
  colored.observe(Buffer.from("\x1b[31m" + framed + "\x1b[0m\n"));
  assert.equal(colored.finish(), true);
  for (const invalid of [
    Buffer.from(""),
    Buffer.from(framed.slice(0, -1)),
    Buffer.from("\uFEFF" + framed),
    Buffer.from([0xff, 0x0a]),
    Buffer.from("private-prefix\n" + framed),
    Buffer.from(framed + "private-suffix\n"),
    Buffer.from(helperHeadline + "\n" + framed),
    Buffer.from(framed + apiHeadline + "\n"),
    Buffer.from(apiHeadline + "\n" + framed),
    Buffer.from("  " + helperHeadline + "\n" + apiHeadline + "\n"),
    Buffer.from(framed.replace("private-note-canary", "\0")),
    Buffer.from(framed.replace("private-note-canary", "before\rafter")),
    Buffer.from("\x1b[2K" + framed),
    Buffer.from(framed + "\x1b[31"),
    Buffer.from(helperHeadline + "\n  " + "x".repeat(65536) + "\n" + apiHeadline + "\n"),
  ]) {
    const collector = collectWranglerStartupHelper();
    collector.observe(invalid);
    assert.equal(collector.finish(), null, "Require one whole bounded framed stream");
    collector.observe(Buffer.from(framed));
    assert.equal(collector.finish(), null, "No later valid suffix after failure or finish");
  }
  const getterChunk = Buffer.from(framed);
  Object.defineProperty(getterChunk, "length", {
    get() {
      accessed++;
      throw new Error(privateRecord);
    },
  });
  for (const invalid of [proxy, revoked.proxy, Object.create(proxy), getterChunk, {}, []]) {
    const collector = collectWranglerStartupHelper();
    collector.observe(invalid);
    assert.equal(collector.finish(), null);
  }
  assert.equal(accessed, 0, "Collector input must not invoke proxy or accessor code");
  const candidateError = new CliError(code);
  attachWranglerFailure(candidateError, metadata);
  attachWranglerStartupCandidate(candidateError, true);
  assert.equal(
    JSON.parse(errorDiagnostic(candidateError, true)).error.wrangler.startupHelper,
    null,
  );
  attachWranglerCommandFailure(candidateError, { commandFailed: true, commandCode: 10021 });
  const joined = JSON.parse(errorDiagnostic(candidateError, true));
  assert.deepEqual(joined, {
    error: {
      code,
      wrangler: { ...metadata, commandFailed: true, commandCode: 10021, startupHelper: true },
    },
  });
  assert.equal(errorDiagnostic(candidateError), code);
  for (const invalid of [
    proxy,
    revoked.proxy,
    Object.create(proxy),
    {
      valueOf() {
        accessed++;
      },
    },
  ]) {
    attachWranglerStartupCandidate(candidateError, invalid);
    attachWranglerCommandFailure(candidateError, invalid);
    assert.deepEqual(JSON.parse(errorDiagnostic(candidateError, true)), joined);
  }
  attachWranglerStartupCandidate(targetProxy, true);
  attachWranglerStartupCandidate(target, true);
  assert.equal(accessed, 0);
  for (const other of [
    { ...metadata, exitCode: 0 },
    { ...metadata, operation: "secret-put" },
    { ...metadata, boundary: "spawn", exitCode: null },
    { ...metadata, outputLimit: true },
  ]) {
    const error = new CliError(code);
    attachWranglerFailure(error, other);
    attachWranglerStartupCandidate(error, true);
    attachWranglerCommandFailure(error, { commandFailed: true, commandCode: 10021 });
    const wire = errorDiagnostic(error, true);
    assert.notEqual(wire.includes('"startupHelper":true'), true);
  }
  for (const value of [null, 10000]) {
    const error = new CliError(code);
    attachWranglerFailure(error, metadata);
    attachWranglerStartupCandidate(error, true);
    attachWranglerCommandFailure(error, { commandFailed: true, commandCode: value });
    assert.equal(JSON.parse(errorDiagnostic(error, true)).error.wrangler.startupHelper, null);
  }
  for (const invalid of [
    { ...metadata, startupHelper: false },
    { ...metadata, startupHelper: "true" },
    { ...metadata, startupHelper: { private: privateRecord } },
    { ...metadata, startupHelper: true },
    { ...metadata, commandFailed: true, commandCode: 10000, startupHelper: true },
    { ...metadata, commandFailed: true, commandCode: 10021, exitCode: 0, startupHelper: true },
  ])
    assert.equal(wranglerFailureMetadata(code, invalid), null);
  const limits = await promisify(execFile)(
    process.execPath,
    [
      "--input-type=module",
      "-e",
      `import assert from 'node:assert/strict';
     import childProcess from 'node:child_process';
     import { syncBuiltinESMExports } from 'node:module';
     import { mock } from 'node:test';
     import { CliError, errorDiagnostic } from ${JSON.stringify(new URL("../dist/errors.js", import.meta.url).href)};
     const originalSpawn = childProcess.spawn, outcomes = [], closes = [], inputErrors = [false, false];
     let launched = 0, activeController;
     mock.method(childProcess, 'spawn', (command, args, options) => {
       const index = launched++;
       assert.ok(index < 2);
       assert.equal(command, process.execPath);
       assert.ok(args[0].replaceAll(String.fromCharCode(92), '/').endsWith('/wrangler/bin/wrangler.js'));
       assert.equal(args[1], 'deploy');
       const program = index === 0
         ? "process.stdout.write(Buffer.alloc(1048577, 120)); setInterval(() => {}, 1000);"
         : "setInterval(() => {}, 1000);";
       const child = originalSpawn(command, ['--input-type=module', '-e', program], options);
       child.stdin.once('error', () => { inputErrors[index] = true; });
       child.once('close', (code, signal) => closes.push([code, signal]));
       if (index === 1) queueMicrotask(() => activeController.abort());
       return child;
     });
     syncBuiltinESMExports();
     try {
       const { wrangler } = await import(${JSON.stringify(new URL("../dist/wrangler.js", import.meta.url).href)});
       for (const index of [0, 1]) {
         let failure;
         const controller = index === 1 ? new AbortController() : undefined;
         activeController = controller;
         try { await wrangler.run({ args: ['deploy', '--config', ${JSON.stringify(join(root, "wrangler.json"))}], cwd: ${JSON.stringify(root)}, ...(controller ? { signal: controller.signal } : {}) }); }
         catch (error) { failure = error; }
         assert.ok(failure instanceof CliError);
         assert.equal(failure.exitCode, index === 1 ? 130 : 1);
         assert.equal(errorDiagnostic(failure), failure.code);
         outcomes.push(JSON.parse(errorDiagnostic(failure, true)).error);
       }
     } finally { mock.restoreAll(); syncBuiltinESMExports(); }
     assert.equal(launched, 2);
     assert.equal(closes.length, 2);
     console.log(JSON.stringify({ outcomes, closes, inputErrors }));`,
    ],
    { env: { PATH: "/synthetic-no-tools" }, timeout: 10000 },
  );
  const limited = JSON.parse(limits.stdout) as {
    outcomes: {
      code: string;
      wrangler?: {
        operation: string;
        boundary: string;
        exitCode: number | null;
        signal: string | null;
        aborted: boolean;
        outputLimit: boolean;
        inputFailed: boolean;
      };
    }[];
    closes: [number | null, string | null][];
    inputErrors: boolean[];
  };
  assert.equal(limits.stderr, "");
  assert.equal(limited.outcomes.length, 2);
  assert.equal(limited.closes.length, 2);
  for (const [index, error] of limited.outcomes.entries()) {
    assert.ok(error.wrangler);
    assert.equal(error.code, index === 0 ? code : "wrangler_cancelled_or_timed_out");
    assert.equal(error.wrangler.operation, "deploy");
    assert.equal(error.wrangler.boundary, "close");
    assert.equal(error.wrangler.exitCode, limited.closes[index]?.[0]);
    assert.equal(error.wrangler.signal, limited.closes[index]?.[1]);
    assert.equal(error.wrangler.aborted, index === 1);
    assert.equal(error.wrangler.outputLimit, index === 0);
    assert.equal(error.wrangler.inputFailed, limited.inputErrors[index]);
  }
});
