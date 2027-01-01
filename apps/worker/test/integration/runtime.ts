import assert from "node:assert/strict";
import { type ChildProcess, execFile } from "node:child_process";
import { randomUUID } from "node:crypto";
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { StringDecoder } from "node:string_decoder";
import { promisify } from "node:util";
import { freeInfrastructurePolicy } from "fortipi-contract";
import {
  sourceRecoveryPath,
  sourceTestDiagnostic,
} from "../../../../scripts/source-test-processes.ts";
import {
  assertIsolatedSyntheticOrigin,
  isolatedOriginEnvironment,
} from "../../../../scripts/test/release/synthetic-workers-origin-linux.ts";
import { syntheticWorkersHostname } from "../../../../tests/clients/fixture-tls.ts";
import {
  offlineWranglerEnvironment,
  verifyOfflineWranglerAuth,
} from "../../../../tests/clients/offline-wrangler.ts";
import { canonicalWorkerCompatibility } from "../../scripts/compatibility.ts";
import { startupMarker } from "../agent/owned-process-group.ts";
import {
  armProcessBarrier,
  type ProcessArm,
  processCueMatches,
  readProcessWitness,
} from "../agent/process-observation.ts";
import { type OwnedRuntime, spawnOwnedRuntime } from "../owned-runtime.ts";

const repository = resolve(import.meta.dirname, "../../../..");
let runtimeOrdinal = 0;
export async function poll<T>(
  read: () => Promise<T>,
  ready: (value: T) => boolean,
  timeout = 20000,
): Promise<T> {
  const end = Date.now() + timeout;
  while (Date.now() < end) {
    const value = await read();
    if (ready(value)) return value;
    await new Promise<void>((accept) => setTimeout(accept, 25));
  }
  throw new Error("Expected durable boundary did not become observable before its deadline");
}
async function port(): Promise<number> {
  const server = createServer();
  await new Promise<void>((accept) => server.listen(0, "127.0.0.1", accept));
  const address = server.address();
  assert.ok(address && typeof address !== "string");
  await new Promise<void>((accept, reject) =>
    server.close((error) => (error ? reject(error) : accept())),
  );
  return address.port;
}
export interface RuntimeOptions {
  directory?: string;
  main?: string;
  allowedOrigin?: string;
  wranglerBin?: string;
  events?: number;
  tls?: { key: string; cert: string; ca: string };
  testBounds?: Partial<typeof freeInfrastructurePolicy.bounds>;
  traffic?: "free";
  /** Existing synthetic-model lifecycle profile, never a default/Free capacity claim. */
  lifecycleAdmissions?: 8;
  /** Test-only real local Loader; requires an explicit source fixture main.
   * Never inferred from Free traffic or advertised as a paid account proof. */
  sourceLoader?: true;
}
/** Real TCP/workerd/SQLite, one immutable config and storage directory across kills. */
export function start(options: RuntimeOptions = {}) {
  return startRuntime(options);
}

/** Fixed fixture origin only, with no policy, fixture-main, or binary overrides. */
export async function startIsolatedSyntheticOrigin(root: string) {
  await assertIsolatedSyntheticOrigin(root);
  const directory = await mkdtemp(join(root, "workerd-"));
  const tls = {
    key: join(root, "leaf.key"),
    cert: join(root, "leaf.pem"),
    ca: join(root, "ca.pem"),
  };
  return startRuntime({ directory, tls, traffic: "free" }, true);
}

/** Escalation never signals a numeric group after its supervisor exits. */
export async function stopOperatedProcess(runtime: OwnedRuntime) {
  let escalated = false;
  const timer = setTimeout(() => {
    const root = runtime.root;
    if (root.pid && root.exitCode === null && root.signalCode === null) {
      escalated = true;
      try {
        process.kill(-root.pid, "SIGKILL");
      } catch {
        // The stop operation still has to confirm close and group absence.
      }
    }
  }, 7_000);
  try {
    await runtime.stop("SIGTERM", { closeTimeoutMs: 10_000 });
    assert.ok(!escalated, "Operated process did not close gracefully");
  } finally {
    clearTimeout(timer);
  }
}

async function startRuntime(options: RuntimeOptions, isolatedOrigin = false) {
  const sourcePath = sourceRecoveryPath();
  const harnessOrdinal = ++runtimeOrdinal;
  if (options.lifecycleAdmissions !== undefined) {
    assert.equal(
      options.lifecycleAdmissions,
      8,
      "Lifecycle admission profile must be exactly eight",
    );
    assert.equal(
      resolve(options.main ?? join(repository, "apps/worker/test/integration/fixture-worker.ts")),
      join(repository, "apps/worker/test/integration/fixture-worker.ts"),
      "Lifecycle profile requires the source fixture only",
    );
    assert.ok(
      !options.sourceLoader && options.traffic !== "free",
      "Lifecycle profile cannot qualify Loader or Free traffic",
    );
    assert.ok(
      !options.testBounds || !Object.hasOwn(options.testBounds, "activeMutatingJobs"),
      "Lifecycle profile cannot overlap an active admission override",
    );
  }
  if (options.sourceLoader)
    assert.equal(
      options.main && resolve(options.main),
      join(repository, "apps/worker/test/integration/cloud-tool-worker.ts"),
      "Local Loader binding requires the explicit source-only cloud tool fixture; default Free composition must omit it",
    );
  const directory =
    options.directory ?? (await mkdtemp(join(tmpdir(), "fortipi-evidence-runtime-")));
  await mkdir(directory, { recursive: true, mode: 0o700 });
  const number = isolatedOrigin ? 443 : await port();
  const endpoint = isolatedOrigin
    ? `https://${syntheticWorkersHostname}`
    : `${options.tls ? "https" : "http"}://127.0.0.1:${number}`;
  const admin = `local-${randomUUID()}-${randomUUID()}`;
  const configPath = join(directory, "wrangler.json");
  const storage = join(directory, "state");
  const compatibility = await canonicalWorkerCompatibility();
  const policy = structuredClone(freeInfrastructurePolicy);
  if (options.testBounds)
    for (const [name, value] of Object.entries(options.testBounds)) {
      const key = name as keyof typeof policy.bounds;
      assert.ok(
        Number.isSafeInteger(value) && value > 0 && value <= policy.bounds[key],
        "Fixture can only lower declared allocation bounds",
      );
      policy.bounds[key] = value;
    }
  if (options.lifecycleAdmissions === 8) policy.bounds.activeMutatingJobs = 8;
  // Isolate durable semantics from request cadence. This is explicitly NOT a
  // test of actual Free account ceilings or configured Free traffic defaults.
  if (options.traffic !== "free") {
    policy.bounds.requestsPerPrincipalMinute = 10000;
    policy.bounds.requestsPerInstallMinute = 10000;
  }
  if (options.events !== undefined) {
    assert.ok(
      Number.isSafeInteger(options.events) &&
        options.events > 0 &&
        options.events <= policy.bounds.conversationEvents,
    );
    policy.bounds.conversationEvents = options.events;
  }
  await writeFile(
    configPath,
    JSON.stringify({
      name: "fortipi-evidence-local",
      main: options.main ?? join(repository, "apps/worker/test/integration/fixture-worker.ts"),
      compatibility_date: compatibility.date,
      compatibility_flags: compatibility.flags,
      ...(options.sourceLoader ? { worker_loaders: [{ binding: "LOADER" }] } : {}),
      vars: {
        FORTIPI_EVIDENCE_SOURCE_TIME: Date.now(),
        FORTIPI_ADMIN_TOKEN: admin,
        FORTIPI_CONFIG: { version: 1, infrastructure: policy },
        ...(options.lifecycleAdmissions === 8 ? { FORTIPI_TEST_LIFECYCLE_STORAGE: true } : {}),
        ...(options.allowedOrigin ? { FORTIPI_ALLOWED_ORIGINS: [options.allowedOrigin] } : {}),
      },
      durable_objects: {
        bindings: [
          { name: "CONTROL_PLANE", class_name: "ControlPlane" },
          { name: "AGENT_SESSIONS", class_name: "TestAgentSession" },
          { name: "WORKSPACES", class_name: "WorkspaceObject" },
        ],
      },
      migrations: [
        { tag: "v1", new_sqlite_classes: ["ControlPlane", "TestAgentSession", "WorkspaceObject"] },
      ],
    }),
    { mode: 0o600, flag: "wx" },
  );
  const require = createRequire(join(repository, "apps/worker/package.json"));
  const manifestPath = require.resolve("wrangler/package.json");
  const wrangler = options.wranglerBin ?? join(dirname(manifestPath), "bin/wrangler.js");
  let isolatedEnv: NodeJS.ProcessEnv | undefined;
  if (isolatedOrigin) {
    assert.ok(options.tls);
    isolatedEnv = await isolatedOriginEnvironment(join(directory, "process"), options.tls.ca);
  }
  const runId = randomUUID();
  const armLaunches = new WeakMap<ProcessArm, number>();
  let child: ChildProcess | undefined;
  let owned: OwnedRuntime | undefined;
  let invocation = 0,
    expectedArm: ProcessArm | undefined,
    cueSeen = false;
  async function launch() {
    assert.ok(!child, "Stop the previous runtime before reopening identical storage");
    invocation++;
    expectedArm = undefined;
    cueSeen = false;
    const runtime = spawnOwnedRuntime(
      [
        wrangler,
        "dev",
        "--local",
        // Consumed by the bounded private startup classifier below, not emitted as raw logs.
        "--log-level",
        "debug",
        "--config",
        configPath,
        "--persist-to",
        storage,
        "--port",
        String(number),
        ...(isolatedOrigin ? ["--ip", "127.0.0.1"] : []),
        "--inspector-port",
        // Let workerd select its ephemeral inspector socket when it binds.
        "0",
        ...(options.tls
          ? [
              "--local-protocol",
              "https",
              "--https-key-path",
              options.tls.key,
              "--https-cert-path",
              options.tls.cert,
            ]
          : []),
      ],
      {
        cwd: directory,
        env: {
          ...offlineWranglerEnvironment(directory),
          ...(options.tls ? { NODE_EXTRA_CA_CERTS: options.tls.ca } : {}),
          ...isolatedEnv,
        },
      },
    );
    owned = runtime;
    child = runtime.root;
    const current = child,
      launched = invocation;
    // Retain only a bounded startup tail for the existing closed classifier.
    // Captured bytes never enter observations or assertion/error messages.
    let startupOutput = "";
    const retainStartup = (data: Buffer) => {
      if (child === current && invocation === launched)
        startupOutput = (startupOutput + data.toString("utf8")).slice(-12000);
    };
    current.stdout?.on("data", retainStartup);
    current.stderr?.on("data", retainStartup);
    // Parse bounded private cue lines only; retain a match boolean, never logs.
    for (const stream of [child.stdout, child.stderr]) {
      const decoder = new StringDecoder("utf8");
      const prefix = "FORTIPI_PROCESS_CUE ";
      let partial = "",
        dropping = false;
      let lineArm: ProcessArm | undefined;
      stream?.on("data", (data: Buffer) => {
        if (child !== current || invocation !== launched) return;
        for (const character of decoder.write(data)) {
          if (character === "\n") {
            if (
              lineArm &&
              lineArm === expectedArm &&
              !dropping &&
              processCueMatches(partial.replace(/\r$/, ""), lineArm)
            )
              cueSeen = true;
            partial = "";
            dropping = false;
            lineArm = undefined;
          } else if (!dropping) {
            if (!partial) lineArm = expectedArm;
            if (!lineArm || lineArm !== expectedArm || partial.length + character.length > 512) {
              partial = "";
              dropping = true;
            } else {
              partial += character;
              if (partial.length <= prefix.length && !prefix.startsWith(partial)) {
                partial = "";
                dropping = true;
              }
            }
          }
        }
      });
    }
    let spawnError = false;
    child.once("error", () => {
      spawnError = true;
    });
    const began = performance.now();
    let attempts = 0,
      fetchFailures = 0,
      lastStatus: number | null = null;
    const observe = (event: "enter" | "ready" | "failed") => {
      try {
        console.error(
          JSON.stringify({
            diagnostic: "admission-runtime-readiness",
            event,
            invocation,
            elapsedMs: Math.min(1_000_000, Math.round(performance.now() - began)),
            attempts,
            fetchFailures,
            lastStatus,
            spawnError,
            childAlive: !runtime.exited && child?.exitCode === null && child.signalCode === null,
          }),
        );
      } catch {
        /* Preserve the original readiness result. */
      }
    };
    observe("enter");
    try {
      await poll(
        async () => {
          attempts++;
          assert.ok(
            !spawnError &&
              !runtime.spawnError &&
              !runtime.exited &&
              child?.exitCode === null &&
              child.signalCode === null,
            "Local runtime did not stay running",
          );
          try {
            const response = await fetch(`${endpoint}/health`, {
              signal: AbortSignal.timeout(300),
              ...(isolatedOrigin ? { redirect: "error" } : {}),
            });
            lastStatus = response.status;
            if (isolatedOrigin) await response.body?.cancel();
            return response.ok;
          } catch {
            fetchFailures++;
            return false;
          }
        },
        Boolean,
        30000,
      );
      if (isolatedEnv) {
        const { stdout } = await promisify(execFile)("/usr/bin/ps", ["-eo", "pgid=,comm="], {
          env: isolatedEnv,
          timeout: 5_000,
          maxBuffer: 1_048_576,
        });
        assert.ok(
          !runtime.exited &&
            stdout.split("\n").some((row) => {
              const [pgid, name] = row.trim().split(/\s+/);
              return Number(pgid) === current.pid && name === "workerd";
            }),
          "No live Workerd observed in the owned process group",
        );
      }
      observe("ready");
    } catch (error) {
      observe("failed");
      try {
        const code = runtime.exitCode;
        const signal = runtime.signalCode;
        const line = JSON.stringify({
          diagnostic: "source-recovery-start-failure",
          sourcePath,
          harnessOrdinal,
          invocation: launched,
          marker: startupMarker(startupOutput),
          exitCode:
            typeof code === "number" && Number.isInteger(code) && Math.abs(code) <= 255
              ? code
              : null,
          signal: signal === null ? null : /^SIG[A-Z0-9]{1,8}$/.test(signal) ? signal : "other",
        });
        if (sourceTestDiagnostic(`# ${line}`)) console.error(line);
      } catch {
        /* Preserve the original readiness result. */
      }
      throw error;
    } finally {
      current.stdout?.off("data", retainStartup);
      current.stderr?.off("data", retainStartup);
      startupOutput = "";
    }
  }
  async function stop(abrupt: boolean) {
    if (!child) return;
    const current = child,
      runtime = owned;
    assert.ok(runtime && runtime.root === current);
    if (isolatedOrigin && !abrupt) await stopOperatedProcess(runtime);
    else
      await runtime.stop(abrupt ? "SIGKILL" : "SIGTERM", {
        requireWorkerd: "Abrupt recovery must kill an actual workerd in the managed process group",
        closeTimeoutMs: 10000,
      });
    child = undefined;
    owned = undefined;
  }
  const api = async <T>(
    path: string,
    body?: unknown,
    method = body === undefined ? "GET" : "POST",
    token = admin,
  ) => {
    assert.ok(path.startsWith("/") && !path.startsWith("//"));
    const response = await fetch(`${endpoint}${path}`, {
      method,
      redirect: "error",
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      signal: AbortSignal.timeout(30000),
    });
    return { status: response.status, body: (await response.json()) as T };
  };
  try {
    await verifyOfflineWranglerAuth(wrangler);
    await launch();
  } catch (error) {
    await stop(false);
    if (options.directory === undefined) await rm(directory, { recursive: true, force: true });
    throw error;
  }
  return {
    endpoint,
    directory,
    configPath,
    storage,
    admin,
    api,
    stopAbruptly: () => stop(true),
    reopenSameStorage: launch,
    async armBarrier(agentId: string, point: ProcessArm["point"], fault?: "hold" | "reject") {
      const current = child,
        launched = invocation;
      assert.ok(current);
      expectedArm = undefined;
      cueSeen = false;
      const arm = await armProcessBarrier(api, runId, agentId, point, fault);
      assert.equal(child, current);
      assert.equal(invocation, launched);
      expectedArm = arm;
      armLaunches.set(arm, launched);
      let consumed = false;
      return {
        arm,
        cue: () => {
          if (
            consumed ||
            child !== current ||
            invocation !== launched ||
            expectedArm !== arm ||
            !cueSeen
          )
            return false;
          consumed = true;
          cueSeen = false;
          return true;
        },
      };
    },
    async readWitness(arm: ProcessArm) {
      const current = child,
        launched = invocation,
        armed = armLaunches.get(arm);
      assert.ok(
        current && armed !== undefined && launched > armed,
        "Historical proof requires reopening the runtime that armed the boundary",
      );
      const witness = await readProcessWitness(api, arm);
      assert.equal(child, current);
      assert.equal(invocation, launched);
      return witness;
    },
    barrier: async (agentId: string, name: string) =>
      poll(
        async () =>
          (await api<{ barrier: string | null }>(`/__test/agents/${agentId}/barrier`)).body,
        (state) => state.barrier === name,
      ),
    dispose: async () => {
      await stop(false);
      await rm(directory, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
    },
  };
}
export type Runtime = Awaited<ReturnType<typeof start>>;
