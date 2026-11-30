import { types } from "node:util";
import type { InfrastructurePressure } from "fortipi-contract";

/** Only contract enums and numbers survive error projection. No server text or resource identifiers. */
export type SafePressure = Pick<
  InfrastructurePressure,
  "resource" | "source" | "measurement" | "limit" | "remaining" | "resetAt" | "retryAt" | "action"
>;

export class CliError extends Error {
  readonly exitCode: number;
  readonly code: string;
  readonly pressure: Readonly<SafePressure> | undefined;
  constructor(code: string, exitCode = 1, pressure?: SafePressure) {
    super(code);
    this.code = code;
    this.exitCode = exitCode;
    this.pressure = pressure ? Object.freeze({ ...pressure }) : undefined;
  }
}
export interface WranglerFailure {
  operation: "secret-put" | "deploy";
  boundary: "setup" | "spawn" | "close";
  exitCode: number | null;
  signal: "SIGINT" | "SIGTERM" | "SIGKILL" | "other" | null;
  aborted: boolean | null;
  outputLimit: boolean | null;
  inputFailed: boolean | null;
  commandFailed: true | null;
  commandCode: number | null;
  startupHelper: true | null;
}
const commandCodes = new Set([
  10000, 10006, 10007, 10015, 10016, 10021, 10026, 10027, 10035, 10037, 10052, 10054, 10055, 10056,
  10057, 10068, 10069, 100120, 100342, 100413,
]);
export function wranglerCommandCode(value: unknown): number | null {
  return typeof value === "number" && Number.isSafeInteger(value) && commandCodes.has(value)
    ? value
    : null;
}
const wranglerFailures = new WeakMap<CliError, Readonly<WranglerFailure>>();
const wranglerStartupCandidates = new WeakMap<CliError, true>();
const wranglerCodes = new Set([
  "wrangler_spawn_failed",
  "wrangler_cancelled_or_timed_out",
  "wrangler_failed_or_uncertain",
]);
const wranglerKeys = [
  "operation",
  "boundary",
  "exitCode",
  "signal",
  "aborted",
  "outputLimit",
  "inputFailed",
  "commandFailed",
  "commandCode",
  "startupHelper",
];

/** Only own scalar data from the existing adapter branches; no error/response text. */
export function wranglerFailureMetadata(
  code: unknown,
  value: unknown,
): Readonly<WranglerFailure> | null {
  if (
    typeof code !== "string" ||
    !wranglerCodes.has(code) ||
    !value ||
    typeof value !== "object" ||
    types.isProxy(value) ||
    Array.isArray(value)
  )
    return null;
  const prototype = Object.getPrototypeOf(value);
  if (prototype !== Object.prototype && prototype !== null) return null;
  const descriptors = Object.getOwnPropertyDescriptors(value);
  const keys = Reflect.ownKeys(descriptors);
  if (
    keys.length !== wranglerKeys.length ||
    keys.some((key) => typeof key !== "string" || !wranglerKeys.includes(key))
  )
    return null;
  const v: Record<string, unknown> = Object.create(null);
  for (const key of wranglerKeys) {
    const descriptor = descriptors[key];
    if (!descriptor || !Object.hasOwn(descriptor, "value")) return null;
    v[key] = descriptor.value;
  }
  if (v.operation !== "secret-put" && v.operation !== "deploy") return null;
  if (v.boundary !== "setup" && v.boundary !== "spawn" && v.boundary !== "close") return null;
  if (
    v.exitCode !== null &&
    !(
      typeof v.exitCode === "number" &&
      Number.isSafeInteger(v.exitCode) &&
      v.exitCode >= 0 &&
      v.exitCode <= 255
    )
  )
    return null;
  if (
    v.signal !== null &&
    v.signal !== "SIGINT" &&
    v.signal !== "SIGTERM" &&
    v.signal !== "SIGKILL" &&
    v.signal !== "other"
  )
    return null;
  for (const key of ["aborted", "outputLimit", "inputFailed"])
    if (v[key] !== null && typeof v[key] !== "boolean") return null;
  if (v.commandFailed !== null && v.commandFailed !== true) return null;
  if (v.commandCode !== null && wranglerCommandCode(v.commandCode) === null) return null;
  if (v.commandCode !== null && v.commandFailed !== true) return null;
  if (v.startupHelper !== null && v.startupHelper !== true) return null;
  if (
    v.startupHelper === true &&
    !(
      code === "wrangler_failed_or_uncertain" &&
      v.operation === "deploy" &&
      v.boundary === "close" &&
      typeof v.exitCode === "number" &&
      v.exitCode > 0 &&
      v.signal === null &&
      v.aborted === false &&
      v.outputLimit === false &&
      v.inputFailed === false &&
      v.commandFailed === true &&
      v.commandCode === 10021
    )
  )
    return null;
  if (
    (v.commandFailed !== null || v.commandCode !== null) &&
    !(
      code === "wrangler_failed_or_uncertain" &&
      v.operation === "deploy" &&
      v.boundary === "close" &&
      v.signal === null &&
      v.aborted === false &&
      v.outputLimit === false &&
      v.inputFailed === false
    )
  )
    return null;
  if (v.boundary === "setup") {
    if (
      code !== "wrangler_failed_or_uncertain" ||
      [v.exitCode, v.signal, v.aborted, v.outputLimit, v.inputFailed].some(
        (field) => field !== null,
      )
    )
      return null;
  } else {
    if (
      typeof v.aborted !== "boolean" ||
      typeof v.outputLimit !== "boolean" ||
      typeof v.inputFailed !== "boolean"
    )
      return null;
    if (v.boundary === "spawn") {
      if (code !== "wrangler_spawn_failed" || v.exitCode !== null || v.signal !== null) return null;
    } else if (
      code === "wrangler_spawn_failed" ||
      v.aborted !== (code === "wrangler_cancelled_or_timed_out")
    )
      return null;
  }
  return Object.freeze({
    operation: v.operation,
    boundary: v.boundary,
    exitCode: v.exitCode,
    signal: v.signal,
    aborted: v.aborted,
    outputLimit: v.outputLimit,
    inputFailed: v.inputFailed,
    commandFailed: v.commandFailed,
    commandCode: v.commandCode,
    startupHelper: v.startupHelper,
  } as WranglerFailure);
}
/** Associate safe data without changing the original error, message, code or exit. */
export function attachWranglerFailure(error: unknown, value: unknown): void {
  try {
    if (
      !error ||
      typeof error !== "object" ||
      types.isProxy(error) ||
      Object.getPrototypeOf(error) !== CliError.prototype
    )
      return;
    wranglerFailures.delete(error as CliError);
    wranglerStartupCandidates.delete(error as CliError);
    const code = Object.getOwnPropertyDescriptor(error, "code");
    if (!code || !Object.hasOwn(code, "value")) return;
    const metadata = wranglerFailureMetadata(code.value, value);
    if (metadata) wranglerFailures.set(error as CliError, metadata);
  } catch {}
}
/** Only the existing owned, completed deploy-error boundary may read its failure file. */
export function wranglerDeploymentFailure(error: unknown): Readonly<WranglerFailure> | null {
  try {
    if (
      !error ||
      typeof error !== "object" ||
      types.isProxy(error) ||
      Object.getPrototypeOf(error) !== CliError.prototype
    )
      return null;
    const code = Object.getOwnPropertyDescriptor(error, "code");
    if (!code || !Object.hasOwn(code, "value") || code.value !== "wrangler_failed_or_uncertain")
      return null;
    const value = wranglerFailureMetadata(code.value, wranglerFailures.get(error as CliError));
    return value?.operation === "deploy" &&
      value.boundary === "close" &&
      value.signal === null &&
      value.aborted === false &&
      value.outputLimit === false &&
      value.inputFailed === false
      ? value
      : null;
  } catch {
    return null;
  }
}
/** A private same-child candidate; the owned JSONL observation must still confirm 10021. */
export function attachWranglerStartupCandidate(error: unknown, value: unknown): void {
  try {
    if (value !== true) return;
    const current = wranglerDeploymentFailure(error);
    if (!current || current.exitCode === null || current.exitCode <= 0) return;
    wranglerStartupCandidates.set(error as CliError, true);
  } catch {}
}
/** Invalid observation never removes or replaces existing owned metadata. */
export function attachWranglerCommandFailure(error: unknown, summary: unknown): void {
  try {
    const current = wranglerDeploymentFailure(error);
    if (
      !current ||
      !summary ||
      typeof summary !== "object" ||
      types.isProxy(summary) ||
      Array.isArray(summary)
    )
      return;
    const prototype = Object.getPrototypeOf(summary);
    if (prototype !== Object.prototype && prototype !== null) return;
    const fields = Object.getOwnPropertyDescriptors(summary),
      keys = Reflect.ownKeys(fields);
    if (keys.length !== 2 || keys.some((key) => key !== "commandFailed" && key !== "commandCode"))
      return;
    const failed = fields.commandFailed,
      code = fields.commandCode;
    if (!failed || !code || !Object.hasOwn(failed, "value") || !Object.hasOwn(code, "value"))
      return;
    const next = wranglerFailureMetadata("wrangler_failed_or_uncertain", {
      ...current,
      commandFailed: failed.value,
      commandCode: code.value,
      startupHelper:
        failed.value === true &&
        code.value === 10021 &&
        (current.startupHelper === true ||
          wranglerStartupCandidates.get(error as CliError) === true)
          ? true
          : null,
    });
    if (next) {
      wranglerFailures.set(error as CliError, next);
      wranglerStartupCandidates.delete(error as CliError);
    }
  } catch {}
}
export function errorDiagnostic(error: CliError, json = false): string {
  if (error.pressure)
    return JSON.stringify({ error: { code: error.code, pressure: error.pressure } });
  if (json) {
    try {
      if (!types.isProxy(error) && Object.getPrototypeOf(error) === CliError.prototype) {
        const code = Object.getOwnPropertyDescriptor(error, "code");
        const metadata =
          code && Object.hasOwn(code, "value")
            ? wranglerFailureMetadata(code.value, wranglerFailures.get(error))
            : null;
        if (metadata) return JSON.stringify({ error: { code: code?.value, wrangler: metadata } });
      }
    } catch {}
  }
  return error.code;
}
export function check(value: unknown, code: string, exitCode = 2): asserts value {
  if (!value) throw new CliError(code, exitCode);
}
