import { spawn } from "node:child_process";
import { readFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { dirname, isAbsolute, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { TextDecoder, types } from "node:util";
import {
  attachWranglerFailure,
  attachWranglerStartupCandidate,
  CliError,
  check,
} from "./errors.js";
import { helperEnvironment } from "./profiles.js";

export interface WranglerRequest {
  args: string[];
  cwd: string;
  signal?: AbortSignal;
  timeoutMs?: number;
  input?: string | Buffer;
  terminal?: boolean;
  deploymentAuth?: boolean;
  outputFile?: string;
}
export interface WranglerPort {
  run(request: WranglerRequest): Promise<string>;
}
export function assertWranglerCommand(args: readonly string[]): void {
  const login = args.length === 1 && args[0] === "login";
  const deploy =
    (args.length === 3 || args.length === 6) &&
    args[0] === "deploy" &&
    args[1] === "--config" &&
    typeof args[2] === "string" &&
    isAbsolute(args[2]) &&
    (args.length === 3 ||
      (args[3] === "--dry-run" &&
        args[4] === "--outdir" &&
        typeof args[5] === "string" &&
        isAbsolute(args[5])));
  const secretPut =
    args.length === 5 &&
    args[0] === "secret" &&
    args[1] === "put" &&
    typeof args[2] === "string" &&
    /^[A-Z][A-Z0-9_]{0,127}$/.test(args[2]) &&
    args[3] === "--config" &&
    typeof args[4] === "string" &&
    isAbsolute(args[4]);
  const secretList =
    args.length === 6 &&
    args[0] === "secret" &&
    args[1] === "list" &&
    args[2] === "--format" &&
    args[3] === "json" &&
    args[4] === "--config" &&
    typeof args[5] === "string" &&
    isAbsolute(args[5]);
  check(login || deploy || secretPut || secretList, "unsupported_wrangler_operation", 3);
}
/** Internal module helper only: one complete same-child stderr stream, no retained prose. */
export function collectWranglerStartupHelper() {
  const bytes = Buffer.alloc(65536);
  let length = 0;
  let closed = false;
  const clear = () => {
    bytes.fill(0);
    length = 0;
    closed = true;
  };
  return {
    observe(chunk: unknown): void {
      if (closed) return;
      try {
        if (
          !chunk ||
          typeof chunk !== "object" ||
          types.isProxy(chunk) ||
          !types.isUint8Array(chunk) ||
          Object.getPrototypeOf(chunk) !== Buffer.prototype ||
          Object.hasOwn(chunk, "length")
        ) {
          clear();
          return;
        }
        const size = chunk.length;
        if (size > bytes.length - length) {
          clear();
          return;
        }
        for (let index = 0; index < size; index++) bytes[length + index] = chunk[index] ?? 0;
        length += size;
      } catch {
        clear();
      }
    },
    finish(): true | null {
      if (closed) return null;
      try {
        const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(
          bytes.subarray(0, length),
        );
        if (!text.endsWith("\n") || text.startsWith("\uFEFF")) return null;
        let normalized = "";
        for (let index = 0; index < text.length; index++) {
          const code = text.charCodeAt(index);
          if (code === 27) {
            if (text[index + 1] !== "[") return null;
            let end = index + 2;
            while (
              end < text.length &&
              end - index < 32 &&
              ((text.charCodeAt(end) >= 48 && text.charCodeAt(end) <= 57) || text[end] === ";")
            )
              end++;
            if (end - index >= 32 || text[end] !== "m") return null;
            index = end;
          } else if (code === 13) {
            if (text[index + 1] !== "\n") return null;
          } else {
            if (
              (code < 32 && code !== 10) ||
              (code >= 127 && code <= 159) ||
              code === 0x2028 ||
              code === 0x2029
            )
              return null;
            normalized += text[index];
          }
        }
        const helper =
          "✘ [ERROR] Your Worker failed validation because it exceeded startup limits.";
        const api = /^✘ \[ERROR\] A request to the Cloudflare API \([^\r\n]{1,2048}\) failed\.$/;
        let phase = 0;
        for (const line of normalized.split("\n")) {
          if (line === "") continue;
          if (line === helper) {
            if (phase !== 0) return null;
            phase = 1;
          } else if (api.test(line)) {
            if (phase !== 1) return null;
            phase = 2;
          } else if (phase === 0 || !line.startsWith("  ")) return null;
        }
        return phase === 2 ? true : null;
      } catch {
        return null;
      } finally {
        clear();
      }
    },
  };
}
export async function wranglerBin(): Promise<string> {
  check(process.versions.node === "26.15.1", "verified_node_26_15_required", 3);
  const path = createRequire(import.meta.url).resolve("wrangler/package.json");
  const manifest = JSON.parse(await readFile(path, "utf8")) as {
    version: string;
    bin: Record<string, string>;
  };
  check(
    manifest.version === "4.172.1" && typeof manifest.bin.wrangler === "string",
    "pinned_wrangler_required",
    3,
  );
  const bin = resolve(dirname(path), manifest.bin.wrangler);
  check(
    bin.startsWith(`${dirname(path)}/`) || bin.startsWith(`${dirname(path)}\\`),
    "invalid_wrangler_bin",
    3,
  );
  return bin;
}
export function wranglerEnvironment(request: WranglerRequest): NodeJS.ProcessEnv {
  const env = helperEnvironment();
  // This filters inherited credentials, not filesystem access: Wrangler checks the OS home for legacy config.
  // Wrangler owns supported CF login storage. Provider and application credentials are excluded.
  if (request.deploymentAuth)
    for (const key of [
      "HOME",
      "USERPROFILE",
      "APPDATA",
      "XDG_CONFIG_HOME",
      "CLOUDFLARE_API_TOKEN",
      "CLOUDFLARE_ACCOUNT_ID",
    ])
      if (process.env[key]) env[key] = process.env[key];
  Object.assign(env, {
    WRANGLER_SEND_METRICS: "false",
    WRANGLER_LOG_SANITIZE: "true",
    WRANGLER_LOG_LEVEL: "error",
    CLOUDFLARE_LOAD_DEV_VARS_FROM_DOT_ENV: "false",
  });
  if (request.outputFile) env.WRANGLER_OUTPUT_FILE_PATH = request.outputFile;
  return env;
}
type WranglerOperation = "secret-put" | "deploy" | null;
type WranglerInvocation = Pick<
  WranglerRequest,
  "cwd" | "signal" | "timeoutMs" | "input" | "terminal"
> & {
  executable: string;
  args: readonly string[];
  env: NodeJS.ProcessEnv;
};

function wranglerSetupFailure(cause: unknown, operation: WranglerOperation = null): CliError {
  if (cause instanceof CliError) return cause;
  const error = new CliError("wrangler_failed_or_uncertain");
  try {
    attachWranglerFailure(error, {
      operation,
      boundary: "setup",
      exitCode: null,
      signal: null,
      aborted: null,
      outputLimit: null,
      inputFailed: null,
      commandFailed: null,
      commandCode: null,
      startupHelper: null,
    });
  } catch {}
  return error;
}

async function superviseWrangler(invocation: WranglerInvocation): Promise<string> {
  let operation: WranglerOperation = null;
  try {
    const signal = AbortSignal.any([
      AbortSignal.timeout(invocation.timeoutMs ?? 120000),
      ...(invocation.signal ? [invocation.signal] : []),
    ]);
    check(!signal.aborted, "wrangler_cancelled_or_timed_out", 130);
    const { args } = invocation;
    operation =
      args[1] === "deploy"
        ? "deploy"
        : args[1] === "secret" && args[2] === "put"
          ? "secret-put"
          : null;
    // Keep spawn on the launcher's calling stack; only the child result is awaited.
    return await new Promise<string>((accept, reject) => {
      const child = spawn(invocation.executable, args, {
        cwd: invocation.cwd,
        shell: false,
        windowsHide: true,
        env: invocation.env,
        stdio: invocation.terminal
          ? ["inherit", process.stderr, process.stderr]
          : ["pipe", "pipe", "pipe"],
      });
      let startup: ReturnType<typeof collectWranglerStartupHelper> | undefined;
      try {
        if (operation === "deploy") startup = collectWranglerStartupHelper();
      } catch {}
      let output = "";
      let total = 0;
      let oversized = false;
      let inputFailed = false;
      const abort = () => {
        child.kill("SIGKILL");
      };
      signal.addEventListener("abort", abort, { once: true });
      if (signal.aborted) abort();
      child.stdout?.on("data", (data: Buffer) => {
        total += data.length;
        if (total > 1048576) {
          oversized = true;
          abort();
        } else output += data.toString("utf8");
      });
      child.stderr?.on("data", (data: Buffer) => {
        // Captured diagnostic bytes are discarded; even secret-put errors may contain input.
        total += data.length;
        if (total > 1048576) {
          oversized = true;
          abort();
        }
        try {
          startup?.observe(data);
        } catch {
          try {
            startup?.finish();
          } catch {}
          startup = undefined;
        }
      });
      child.stdin?.on("error", () => {
        inputFailed = true;
        abort();
      });
      child.once("error", () => {
        signal.removeEventListener("abort", abort);
        try {
          startup?.finish();
        } catch {}
        startup = undefined;
        const error = new CliError("wrangler_spawn_failed", 3);
        try {
          attachWranglerFailure(error, {
            operation,
            boundary: "spawn",
            exitCode: null,
            signal: null,
            aborted: signal.aborted,
            outputLimit: oversized,
            inputFailed,
            commandFailed: null,
            commandCode: null,
            startupHelper: null,
          });
        } catch {}
        reject(error);
      });
      child.once("close", (code, childSignal) => {
        signal.removeEventListener("abort", abort);
        let startupHelper: true | null = null;
        try {
          startupHelper = startup?.finish() ?? null;
        } catch {}
        startup = undefined;
        if (code === 0 && !signal.aborted && !oversized && !inputFailed) accept(output);
        else {
          const error = new CliError(
            signal.aborted ? "wrangler_cancelled_or_timed_out" : "wrangler_failed_or_uncertain",
            signal.aborted ? 130 : 1,
          );
          try {
            attachWranglerFailure(error, {
              operation,
              boundary: "close",
              exitCode:
                typeof code === "number" && Number.isSafeInteger(code) && code >= 0 && code <= 255
                  ? code
                  : null,
              signal:
                childSignal === null
                  ? null
                  : childSignal === "SIGINT" ||
                      childSignal === "SIGTERM" ||
                      childSignal === "SIGKILL"
                    ? childSignal
                    : "other",
              aborted: signal.aborted,
              outputLimit: oversized,
              inputFailed,
              commandFailed: null,
              commandCode: null,
              startupHelper: null,
            });
            attachWranglerStartupCandidate(error, startupHelper);
          } catch {}
          reject(error);
        }
        output = "";
      });
      child.stdin?.end(invocation.input);
    });
  } catch (cause) {
    throw wranglerSetupFailure(cause, operation);
  }
}

/** Private installed boundary. The caller verifies installed bytes, config, output reservation and provider authority. */
export async function prepareWranglerDeploy({
  effectiveConfig,
  cwd,
  outputFile,
  signal,
}: {
  effectiveConfig: string;
  cwd: string;
  outputFile: string;
  signal?: AbortSignal;
}): Promise<() => Promise<string>> {
  try {
    check(
      isAbsolute(effectiveConfig) && isAbsolute(cwd) && isAbsolute(outputFile),
      "explicit_wrangler_paths_required",
    );
    check(!signal?.aborted, "wrangler_cancelled_or_timed_out", 130);
    const bin = await wranglerBin();
    check(!signal?.aborted, "wrangler_cancelled_or_timed_out", 130);
    const args = ["deploy", "--config", effectiveConfig];
    const invocation: WranglerInvocation = {
      executable: process.execPath,
      args: [bin, ...args],
      cwd,
      env: wranglerEnvironment({ args, cwd, deploymentAuth: true, outputFile }),
      timeoutMs: 180000,
      ...(signal ? { signal } : {}),
    };
    let consumed = false;
    return async () => {
      check(!consumed, "wrangler_launch_already_used", 3);
      consumed = true;
      return superviseWrangler(invocation);
    };
  } catch (cause) {
    throw wranglerSetupFailure(cause);
  }
}

export const wrangler: WranglerPort = {
  async run(request) {
    const callerInput = request.input;
    check(
      callerInput === undefined || typeof callerInput === "string" || Buffer.isBuffer(callerInput),
      "invalid_secret_input",
    );
    const invocation: WranglerRequest = {
      ...request,
      args: [...request.args],
      ...(Buffer.isBuffer(callerInput) ? { input: Buffer.from(callerInput) } : {}),
    };
    try {
      check(
        isAbsolute(invocation.cwd) && (!invocation.outputFile || isAbsolute(invocation.outputFile)),
        "explicit_wrangler_paths_required",
      );
      assertWranglerCommand(invocation.args);
      check(!(invocation.input !== undefined && invocation.terminal), "invalid_secret_input_mode");
      check(!invocation.signal?.aborted, "wrangler_cancelled_or_timed_out", 130);
      const bin = await wranglerBin();
      return await superviseWrangler({
        ...invocation,
        executable: process.execPath,
        args: [bin, ...invocation.args],
        env: wranglerEnvironment(invocation),
      });
    } catch (cause) {
      throw wranglerSetupFailure(cause);
    } finally {
      if (Buffer.isBuffer(invocation.input)) invocation.input.fill(0);
    }
  },
};
export async function secretPut(
  port: WranglerPort,
  directory: string,
  name: string,
  options: { input?: string; signal?: AbortSignal; nonInteractive?: boolean } = {},
): Promise<void> {
  check(/^[A-Z][A-Z0-9_]{0,127}$/.test(name), "invalid_secret_name");
  check(
    options.input !== undefined ||
      (!options.nonInteractive &&
        process.stdin.isTTY &&
        process.stdout.isTTY &&
        process.stderr.isTTY),
    "wrangler_secret_prompt_requires_terminal",
    3,
  );
  await port.run({
    args: ["secret", "put", name, "--config", resolve(directory, "wrangler.json")],
    cwd: directory,
    deploymentAuth: true,
    ...(options.signal ? { signal: options.signal } : {}),
    ...(options.input === undefined ? { terminal: true } : { input: options.input }),
  });
}
export async function secretNames(
  port: WranglerPort,
  directory: string,
  signal?: AbortSignal,
): Promise<string[]> {
  const output = await port.run({
    args: ["secret", "list", "--format", "json", "--config", resolve(directory, "wrangler.json")],
    cwd: directory,
    deploymentAuth: true,
    ...(signal ? { signal } : {}),
  });
  let list: unknown;
  try {
    list = JSON.parse(output);
  } catch {
    throw new CliError("invalid_secret_name_list");
  }
  check(
    Array.isArray(list) &&
      list.length <= 1024 &&
      list.every(
        (item) =>
          item && typeof item.name === "string" && /^[A-Z][A-Z0-9_]{0,127}$/.test(item.name),
      ),
    "invalid_secret_name_list",
    1,
  );
  return list.map((item: { name: string }) => item.name);
}
export const cliPackageRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
