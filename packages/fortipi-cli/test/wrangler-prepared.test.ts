import assert from "node:assert/strict";
import childProcess, { type ChildProcess, type SpawnOptions } from "node:child_process";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { createRequire, syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import test from "node:test";
import { CliError, errorDiagnostic } from "../dist/errors.js";
import { prepareWranglerDeploy } from "../dist/wrangler.js";

test("prepared Wrangler deploy reaches the supervised spawn once with a fixed request", {
  timeout: 15000,
}, async (t) => {
  const cwd = await mkdtemp(join(tmpdir(), "fortipi-prepared-wrangler-"));
  const effectiveConfig = join(cwd, "effective config.json");
  const outputFile = join(cwd, "reserved-output.jsonl");
  await writeFile(effectiveConfig, "{}", { flag: "wx", mode: 0o600 });
  await writeFile(outputFile, "", { flag: "wx", mode: 0o600 });
  const request = { cwd, effectiveConfig, outputFile };
  const lookup = createRequire(new URL("../dist/wrangler.js", import.meta.url));
  const bin = join(dirname(lookup.resolve("wrangler/package.json")), "bin", "wrangler.js");
  const node = process.execPath;
  const originalSpawn = childProcess.spawn;
  const originalEnv = process.env;
  const children = new Set<ChildProcess>();
  const calls: unknown[] = [];
  const setFixtureEnv = () => {
    process.env = {
      PATH: join(cwd, "unused-tools"),
      HOME: cwd,
      CLOUDFLARE_API_TOKEN: "synthetic-provider-role",
      CLOUDFLARE_ACCOUNT_ID: "synthetic-provider-account",
      FORTIPI_ADMIN_TOKEN: "synthetic-application-role",
      GITHUB_TOKEN: "synthetic-github-role",
      OPENAI_API_KEY: "synthetic-model-role",
      NODE_OPTIONS: "--no-warnings",
      WRANGLER_OUTPUT_FILE_PATH: join(cwd, "untrusted-output.jsonl"),
    };
  };
  let program = "process.stdout.write('controlled result'); process.stderr.write('discarded');";
  const intercepted = t.mock.method(
    childProcess,
    "spawn",
    (command: string, args: readonly string[], options: SpawnOptions) => {
      calls.push({
        command,
        args,
        cwd: options.cwd,
        envKeys: Object.keys(options.env ?? {}).sort(),
        outputFile: options.env?.WRANGLER_OUTPUT_FILE_PATH,
        shell: options.shell,
        stdio: options.stdio,
        windowsHide: options.windowsHide,
      });
      // The intercepted command, arguments and authorization never reach a real child.
      const child = originalSpawn(node, ["-e", program], {
        cwd,
        env: {},
        stdio: ["pipe", "pipe", "pipe"],
        windowsHide: true,
      });
      children.add(child);
      child.once("close", () => children.delete(child));
      return child;
    },
  );
  syncBuiltinESMExports();
  const timeout = t.mock.method(AbortSignal, "timeout");
  t.after(async () => {
    intercepted.mock.restore();
    syncBuiltinESMExports();
    process.env = originalEnv;
    for (const child of children) child.kill("SIGKILL");
    await rm(cwd, { recursive: true, force: true });
  });
  setFixtureEnv();

  await t.test(
    "preparation binds only the fixed deploy without spawning or starting the timeout",
    async () => {
      const mutable = { ...request, args: ["login"], timeoutMs: 1, deploymentAuth: false };
      const launch = await prepareWranglerDeploy(mutable);
      assert.equal(launch.length, 0);
      assert.equal(calls.length, 0);
      assert.equal(timeout.mock.callCount(), 0);
      mutable.effectiveConfig = join(cwd, "changed.json");
      mutable.cwd = join(cwd, "changed-cwd");
      mutable.outputFile = join(cwd, "changed-output.jsonl");
      process.env = {};
      process.execPath = join(cwd, "changed-node");
      try {
        const pending = launch();
        assert.deepEqual(
          calls,
          [
            {
              command: node,
              args: [bin, "deploy", "--config", effectiveConfig],
              cwd,
              envKeys: [
                "CLOUDFLARE_ACCOUNT_ID",
                "CLOUDFLARE_API_TOKEN",
                "CLOUDFLARE_LOAD_DEV_VARS_FROM_DOT_ENV",
                "HOME",
                "PATH",
                "WRANGLER_LOG_LEVEL",
                "WRANGLER_LOG_SANITIZE",
                "WRANGLER_OUTPUT_FILE_PATH",
                "WRANGLER_SEND_METRICS",
              ],
              outputFile,
              shell: false,
              stdio: ["pipe", "pipe", "pipe"],
              windowsHide: true,
            },
          ],
          "spawn must already have happened in the caller's turn",
        );
        assert.deepEqual(
          timeout.mock.calls.map((call) => call.arguments),
          [[180_000]],
        );
        await assert.rejects(launch(), { code: "wrangler_launch_already_used" });
        assert.equal(await pending, "controlled result");
        assert.equal(calls.length, 1);
      } finally {
        process.execPath = node;
        setFixtureEnv();
      }
    },
  );

  await t.test("relative paths and cancellation before spawn do not launch", async () => {
    for (const key of ["cwd", "effectiveConfig", "outputFile"]) {
      await assert.rejects(prepareWranglerDeploy({ ...request, [key]: "relative" }), {
        code: "explicit_wrangler_paths_required",
      });
    }
    const cancelled = { code: "wrangler_cancelled_or_timed_out", exitCode: 130 };
    await assert.rejects(
      prepareWranglerDeploy({ ...request, signal: AbortSignal.abort() }),
      cancelled,
    );
    const controller = new AbortController();
    const launch = await prepareWranglerDeploy({ ...request, signal: controller.signal });
    controller.abort();
    await assert.rejects(launch(), cancelled);
    await assert.rejects(launch(), { code: "wrangler_launch_already_used" });
    assert.equal(calls.length, 1);
  });

  await t.test("cancellation after spawn terminates the supervised child", async () => {
    program = "setInterval(() => {}, 1000);";
    const controller = new AbortController();
    const launch = await prepareWranglerDeploy({ ...request, signal: controller.signal });
    const pending = launch();
    controller.abort();
    await assert.rejects(pending, (error: unknown) => {
      assert.ok(error instanceof CliError);
      assert.equal(error.code, "wrangler_cancelled_or_timed_out");
      assert.equal(error.exitCode, 130);
      const failure = JSON.parse(errorDiagnostic(error, true)).error.wrangler;
      assert.equal(failure.boundary, "close");
      assert.equal(failure.aborted, true);
      assert.equal(failure.signal, "SIGKILL");
      return true;
    });
    assert.equal(calls.length, 2);
  });

  await t.test(
    "aggregate overflow is redacted and the uncertain attempt cannot retry",
    async () => {
      program =
        "process.stdout.write(Buffer.alloc(600_000, 120)); process.stderr.write(Buffer.alloc(600_000, 121));";
      const launch = await prepareWranglerDeploy(request);
      await assert.rejects(launch(), (error: unknown) => {
        assert.ok(error instanceof CliError);
        assert.equal(error.code, "wrangler_failed_or_uncertain");
        const diagnostic = errorDiagnostic(error, true);
        const failure = JSON.parse(diagnostic).error.wrangler;
        assert.equal(failure.operation, "deploy");
        assert.equal(failure.boundary, "close");
        assert.equal(failure.outputLimit, true);
        assert.equal(diagnostic.includes("xxxx"), false);
        assert.equal(diagnostic.includes("yyyy"), false);
        return true;
      });
      await assert.rejects(launch(), { code: "wrangler_launch_already_used" });
      assert.equal(calls.length, 3);
    },
  );
});
