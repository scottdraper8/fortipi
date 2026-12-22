import assert from "node:assert/strict";
import { type ChildProcess, execFile } from "node:child_process";
import { randomUUID } from "node:crypto";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { createServer, type Server } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { freeInfrastructurePolicy } from "fortipi-contract";
import {
  type KernelObservation,
  observeOwnedRuntimeRoles,
} from "../../../../scripts/owned-runtime-roles.ts";
import {
  sourceKernelLine,
  sourceRecoveryPath,
  sourceTestDiagnostic,
} from "../../../../scripts/source-test-processes.ts";
import { type OwnedRuntime, spawnOwnedRuntime } from "../owned-runtime.ts";
import { startupMarker } from "./owned-process-group.ts";
import {
  armProcessBarrier,
  type ProcessArm,
  type ProcessWitness,
  processCueMatches,
  readProcessWitness,
} from "./process-observation.ts";
import { processProfile, processProfileLines } from "./process-profile.ts";

const pause = (ms: number) => new Promise<void>((accept) => setTimeout(accept, ms));
function exitFacts(runtime: OwnedRuntime) {
  const code = runtime.exitCode;
  const signal = runtime.signalCode;
  return {
    exitCode:
      typeof code === "number" && Number.isInteger(code) && Math.abs(code) <= 255 ? code : null,
    signal: signal === null ? null : /^SIG[A-Z0-9]{1,8}$/.test(signal) ? signal : "other",
  };
}
export const processBootstrap = "synthetic-process-thread5-bootstrap-000000000000";
export { processCueMatches } from "./process-observation.ts";

let harnessOrdinal = 0;

interface RequestFailure {
  operation: "state" | "barrier" | "submission" | "other";
  stage: "response" | "body";
  reason: "deadline" | "transport" | "body";
  code: string | null;
  childExitCode: number | null;
  childSignal: "SIGKILL" | "SIGTERM" | null;
}
const requestFailures = new WeakMap<object, RequestFailure>();
export function processRequestFailure(error: unknown): RequestFailure | undefined {
  return error !== null && typeof error === "object" ? requestFailures.get(error) : undefined;
}
async function runtimePorts(): Promise<readonly [number, number]> {
  const http = createServer(),
    inspector = createServer();
  const listen = (server: Server) =>
    new Promise<void>((accept, reject) => {
      server.once("error", reject);
      server.listen(0, "127.0.0.1", () => {
        server.off("error", reject);
        accept();
      });
    });
  let ports: readonly [number, number] | undefined;
  let allocationError: unknown;
  try {
    // Hold the first reservation while allocating the second. Releasing it
    // first permits the OS to return the same number for both listeners.
    await listen(http);
    await listen(inspector);
    const first = http.address(),
      second = inspector.address();
    assert.ok(first && typeof first !== "string");
    assert.ok(second && typeof second !== "string");
    assert.notEqual(first.port, second.port);
    ports = [first.port, second.port];
  } catch (error) {
    allocationError = error;
  }
  const closed = await Promise.allSettled(
    [http, inspector].map((server) =>
      server.listening
        ? new Promise<void>((accept, reject) =>
            server.close((error) => (error ? reject(error) : accept())),
          )
        : Promise.resolve(),
    ),
  );
  // Join both closes. An allocation failure remains the primary error;
  // successful allocation cannot return ports after a failed close.
  if (!ports) throw allocationError;
  for (const result of closed) if (result.status === "rejected") throw result.reason;
  // Wrangler still binds these fixed ports after this handoff; another
  // process can acquire them in that interval. This is not an atomic handoff.
  return ports;
}
/** A real standalone Wrangler/workerd process. createTestHarness cannot persist. */
export async function processHarness(
  main = resolve("apps/worker/test/agent/runtime-worker.ts"),
  options: {
    holdAfterSubmit?: true;
    lifecycleAdmissions?: 8;
    initialPortCollision?: true;
  } = {},
) {
  const sourcePath = sourceRecoveryPath();
  const currentHarness = ++harnessOrdinal;
  const runId = randomUUID();
  const directory = await mkdtemp(join(tmpdir(), "fortipi-process-"));
  let [port, inspector] = await runtimePorts();
  let initialCollision: Server | undefined;
  const openInitialCollision = async () => {
    if (!options.initialPortCollision) return;
    const server = createServer((socket) => socket.destroy());
    initialCollision = server;
    await new Promise<void>((accept, reject) => {
      server.once("error", reject);
      server.listen(port, "127.0.0.1", () => {
        server.off("error", reject);
        accept();
      });
    });
  };
  const closeInitialCollision = async () => {
    const server = initialCollision;
    if (!server) return;
    initialCollision = undefined;
    await new Promise<void>((accept, reject) =>
      server.close((error) => (error ? reject(error) : accept())),
    );
  };
  const configPath = join(directory, "wrangler.json");
  const policy = structuredClone(freeInfrastructurePolicy);
  // Explicit lifecycle/recovery headroom; default and Free quota vehicles stay1.
  if (options.lifecycleAdmissions === 8) policy.bounds.activeMutatingJobs = 8;
  // This isolates storage/recovery semantics. The separate Free tests retain30.
  policy.bounds.requestsPerPrincipalMinute = 10000;
  policy.bounds.requestsPerInstallMinute = 10000;
  await writeFile(
    configPath,
    JSON.stringify({
      name: "fortipi-process",
      main,
      compatibility_date: "2026-11-10",
      compatibility_flags: ["nodejs_compat", "enable_request_signal", "request_signal_passthrough"],
      vars: {
        ...(options.holdAfterSubmit ? { FORTIPI_TEST_HOLD_AFTER_SUBMIT: true } : {}),
        ...(options.lifecycleAdmissions === 8 ? { FORTIPI_TEST_LIFECYCLE_STORAGE: true } : {}),
        FORTIPI_ADMIN_TOKEN: processBootstrap,
        FORTIPI_CONFIG: { version: 1, infrastructure: policy },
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
  );
  const wrangler = join(
    dirname(fileURLToPath(import.meta.resolve("wrangler"))),
    "../bin/wrangler.js",
  );
  let child: ChildProcess | undefined,
    output = "";
  let owned: OwnedRuntime | undefined;
  let childInvocation = 0;
  let stopJoin: Promise<void> | undefined;
  const origin = () => `http://127.0.0.1:${port}`;
  const api = async <T>(
    path: string,
    body?: unknown,
    method = body === undefined ? "GET" : "POST",
    token = processBootstrap,
  ) => {
    const signal = AbortSignal.timeout(20000);
    let stage: RequestFailure["stage"] = "response";
    try {
      const response = await fetch(`${origin()}${path}`, {
        method,
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" },
        ...(body === undefined ? {} : { body: JSON.stringify(body) }),
        signal,
      });
      stage = "body";
      return { status: response.status, body: (await response.json()) as T };
    } catch (error) {
      try {
        if (error !== null && typeof error === "object") {
          const cause = Object.getOwnPropertyDescriptor(error, "cause")?.value;
          const code = Object.getOwnPropertyDescriptor(
            cause !== null && typeof cause === "object" ? cause : error,
            "code",
          )?.value;
          requestFailures.set(error, {
            operation: /^\/__test\/agents\/[A-Za-z0-9_-]+\/state$/.test(path)
              ? "state"
              : /^\/__test\/agents\/[A-Za-z0-9_-]+\/barrier$/.test(path)
                ? "barrier"
                : /^\/v1\/conversations\/[A-Za-z0-9_-]+\/messages$/.test(path)
                  ? "submission"
                  : "other",
            stage,
            reason: signal.aborted ? "deadline" : stage === "body" ? "body" : "transport",
            code:
              typeof code === "string" &&
              [
                "ECONNRESET",
                "ECONNREFUSED",
                "ETIMEDOUT",
                "UND_ERR_SOCKET",
                "UND_ERR_CONNECT_TIMEOUT",
                "UND_ERR_HEADERS_TIMEOUT",
                "UND_ERR_BODY_TIMEOUT",
              ].includes(code)
                ? code
                : null,
            childExitCode: child?.exitCode ?? null,
            childSignal:
              child?.signalCode === "SIGKILL" || child?.signalCode === "SIGTERM"
                ? child.signalCode
                : null,
          });
        }
      } catch {
        /* Diagnostics must not replace the original request failure. */
      }
      throw error;
    }
  };
  async function start() {
    assert.ok(!child, "Previous process must be stopped");
    stopJoin = undefined;
    childInvocation++;
    output = "";
    const runtime = spawnOwnedRuntime(
      [
        wrangler,
        "dev",
        "--local",
        "--config",
        configPath,
        "--persist-to",
        join(directory, "state"),
        "--port",
        String(port),
        "--inspector-port",
        String(inspector),
      ],
      {
        cwd: directory,
        env: {
          PATH: process.env.PATH,
          WRANGLER_SEND_METRICS: "false",
          XDG_CONFIG_HOME: join(directory, "xdg"),
          XDG_CACHE_HOME: join(directory, "cache"),
        },
      },
    );
    owned = runtime;
    child = runtime.root;
    const current = child;
    const invocation = childInvocation;
    let announcedPort: number | undefined;
    const announcementMatches = () => (announcedPort === undefined ? null : announcedPort === port);
    const retain = (data: Buffer) => {
      if (child !== current) return;
      output = (output + String(data)).slice(-12000);
      if (announcedPort === undefined) {
        const announced =
          /\bReady on\s+http:\/\/(?:127\.0\.0\.1|localhost|\[::1\]):(\d{1,5})(?=\s)/.exec(output);
        if (announced) announcedPort = Number(announced[1]);
      }
    };
    child.stdout?.on("data", retain);
    child.stderr?.on("data", retain);
    const began = performance.now();
    let attempts = 0,
      deadlines = 0,
      transports = 0,
      status: number | null = null,
      ready = false;
    const observe = (event: "spawned" | "probe" | "ready" | "end") => {
      try {
        const code = runtime.exitCode,
          signal = runtime.signalCode;
        const line = JSON.stringify({
          diagnostic: "source-recovery-start",
          event,
          invocation: childInvocation,
          elapsedMs: Math.round(performance.now() - began),
          attempts,
          deadlines,
          transports,
          status,
          exitCode:
            typeof code === "number" && Number.isInteger(code) && Math.abs(code) <= 255
              ? code
              : null,
          signal:
            signal === null || signal === undefined
              ? null
              : /^SIG[A-Z0-9]{1,8}$/.test(signal)
                ? signal
                : "other",
          logStage: output.includes("Ready on")
            ? "ready-log"
            : output.includes("Starting local server")
              ? "starting-log"
              : "unobserved",
          sourcePath,
          harnessOrdinal: currentHarness,
          announcedPortMatches: announcementMatches(),
        });
        if (sourceTestDiagnostic(`# ${line}`)) console.log(line);
      } catch {
        /* Never replace the original readiness result. */
      }
    };
    observe("spawned");
    try {
      for (let i = 0; i < 300; i++) {
        assert.equal(runtime.exitCode, null, "Wrangler exited before readiness");
        assert.equal(runtime.signalCode, null, "Wrangler terminated by signal");
        assert.ok(
          !runtime.exited &&
            !runtime.spawnError &&
            current.exitCode === null &&
            current.signalCode === null,
          "Wrangler exited before readiness",
        );
        assert.notEqual(
          announcementMatches(),
          false,
          "Owned Wrangler announced a different readiness endpoint",
        );
        const signal = AbortSignal.timeout(300);
        attempts++;
        try {
          const response = await fetch(`${origin()}/__test/ping`, { signal });
          status = response.status;
          if (response.ok && announcementMatches() === true) {
            ready = true;
            return;
          }
        } catch {
          status = null;
          if (signal.aborted) deadlines++;
          else transports++;
        }
        if (attempts % 25 === 0) observe("probe");
        await pause(50);
      }
      assert.fail("Wrangler not ready");
    } finally {
      observe(ready ? "ready" : "end");
      if (!ready) {
        try {
          console.log(
            JSON.stringify({
              diagnostic: "source-recovery-start-failure",
              sourcePath,
              harnessOrdinal: currentHarness,
              invocation,
              marker: startupMarker(output),
              ...exitFacts(runtime),
            }),
          );
        } catch {
          /* Preserve the original readiness failure. */
        }
        // Observe only after the original readiness decision. Never print process
        // arguments, identifiers, environment, paths or captured child output.
        let runtimeCount: number | null = null,
          runnableCount: number | null = null,
          rssKiB: number | null = null,
          cpuMs: number | null = null;
        try {
          assert.ok(current.pid);
          const table = await promisify(execFile)("ps", ["-eo", "pgid=,stat=,time=,rss=,comm="], {
            timeout: 1000,
            maxBuffer: 262144,
          });
          const runtimes = table.stdout
            .split("\n")
            .map((row) => row.trim().split(/\s+/))
            .filter(
              (row) => Number(row[0]) === current.pid && row.slice(4).join(" ").includes("workerd"),
            );
          runtimeCount = runtimes.length;
          runnableCount = runtimes.filter((row) => row[1]?.startsWith("R")).length;
          const resident = runtimes.map((row) => Number(row[3]));
          if (resident.every((value) => Number.isSafeInteger(value) && value >= 0))
            rssKiB = resident.reduce((sum, value) => sum + value, 0);
          const times = runtimes.map((row) => {
            const match = /^(?:(\d{1,4})-)?(\d{1,4}):(\d{2})(?::(\d{2}))?(?:\.(\d{1,3}))?$/.exec(
              row[2] ?? "",
            );
            if (!match) return null;
            const hours = match[4] === undefined ? 0 : Number(match[2]);
            const minutes = Number(match[4] === undefined ? match[2] : match[3]);
            const seconds = Number(match[4] === undefined ? match[3] : match[4]);
            return (
              ((Number(match[1] ?? 0) * 24 + hours) * 3600 + minutes * 60 + seconds) * 1000 +
              Number((match[5] ?? "0").padEnd(3, "0"))
            );
          });
          if (times.every((value) => value !== null))
            cpuMs = times.reduce<number>((sum, value) => sum + (value ?? 0), 0);
        } catch {
          // Unavailable observation is not a runtime or readiness conclusion.
        }
        try {
          const line = JSON.stringify({
            diagnostic: "source-recovery-process",
            sourcePath,
            harnessOrdinal: currentHarness,
            invocation: childInvocation,
            runtimeCount,
            runnableCount,
            rssKiB,
            cpuMs,
          });
          if (sourceTestDiagnostic(`# ${line}`)) console.log(line);
        } catch {
          /* Preserve the original failure. */
        }
        if (
          announcementMatches() === true &&
          child === current &&
          !runtime.exited &&
          current.exitCode === null &&
          current.signalCode === null
        ) {
          try {
            let kernel: KernelObservation | undefined;
            const role = await observeOwnedRuntimeRoles(
              current,
              port,
              "baseline",
              undefined,
              (data) => {
                kernel = data;
              },
            );
            const line = JSON.stringify({
              diagnostic: "source-recovery-role",
              sourcePath: sourcePath !== null && sourcePath.length <= 64 ? sourcePath : null,
              harnessOrdinal: currentHarness,
              invocation,
              status: role.status,
              stage: role.stage,
              elapsedMs: role.elapsedMs,
              roles: role.roles,
            });
            if (sourceTestDiagnostic(`# ${line}`)) console.log(line);
            if (kernel) {
              const line = sourceKernelLine(kernel, sourcePath, currentHarness, invocation);
              if (sourceTestDiagnostic(`# ${line}`)) console.log(line);
            }
          } catch {
            /* Never replace the already-decided startup error. */
          }
          try {
            const profile = await processProfile(inspector);
            for (const line of processProfileLines(
              profile,
              sourcePath,
              currentHarness,
              childInvocation,
            )) {
              if (sourceTestDiagnostic(`# ${line}`)) console.log(line);
            }
          } catch {
            /* Never replace the already-decided startup error. */
          }
        }
      }
    }
  }
  function stop(signal: "SIGKILL" | "SIGTERM"): Promise<void> {
    if (stopJoin) return stopJoin;
    if (!child) return Promise.resolve();
    const current = child,
      runtime = owned;
    stopJoin = (async () => {
      assert.ok(current.pid);
      assert.ok(runtime && runtime.root === current);
      await runtime.stop(signal, {
        requireWorkerd: "Must kill the actual workerd process, not only a wrapper",
      });
      if (signal === "SIGKILL") assert.equal(current.signalCode, signal);
      // A rejected join keeps both the child and this invocation's stop promise.
      child = undefined;
      owned = undefined;
    })();
    return stopJoin;
  }
  try {
    await openInitialCollision();
    for (let collisionRetries = 0; ; collisionRetries++) {
      try {
        await start();
        break;
      } catch (error) {
        if (startupMarker(output) !== "address-in-use" || collisionRetries >= 2) throw error;
        await stop("SIGTERM");
        await closeInitialCollision();
        [port, inspector] = await runtimePorts();
      }
    }
    await closeInitialCollision();
  } catch (error) {
    try {
      await stop("SIGTERM");
      await closeInitialCollision();
      await rm(directory, { recursive: true, force: true });
    } catch {
      /* Preserve startup's original error; an unconfirmed join retains its block. */
    }
    throw error;
  }
  return {
    origin: origin(),
    inspectorPort: inspector,
    api,
    async armBarrier(agentId: string, point: ProcessArm["point"], fault?: "hold" | "reject") {
      const current = child,
        invocation = childInvocation;
      assert.ok(current);
      const arm = await armProcessBarrier(api, runId, agentId, point, fault);
      assert.equal(child, current);
      assert.equal(childInvocation, invocation);
      let consumed = false;
      return {
        arm,
        cue: () => {
          if (consumed || child !== current || childInvocation !== invocation) return false;
          consumed = output.split(/\r?\n/).some((line) => processCueMatches(line, arm));
          return consumed;
        },
      };
    },
    async readWitness(arm: ProcessArm): Promise<ProcessWitness> {
      return readProcessWitness(api, arm);
    },
    crash: () => stop("SIGKILL"),
    start,
    close: async () => {
      await stop("SIGTERM");
      await rm(directory, { recursive: true, force: true });
    },
  };
}
