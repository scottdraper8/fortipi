import { randomUUID } from "node:crypto";
import { constants } from "node:fs";
import { lstat, open, readFile, realpath, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { TextDecoder, types } from "node:util";
import { boundedBytes } from "./admin.js";
import type { PrepareReceipt } from "./assets.js";
import { sha256, verifyAssets, verifyPrepared } from "./assets.js";
import {
  attachWranglerCommandFailure,
  CliError,
  check,
  wranglerCommandCode,
  wranglerDeploymentFailure,
} from "./errors.js";
import { profileRoot, protectDirectory, reserveProtected, verifyReserved } from "./profiles.js";
import type { CommandResult, DeploymentReceipt } from "./results.js";
import { localBootstrap } from "./setup.js";
import type { WranglerPort } from "./wrangler.js";
import { secretPut, wrangler } from "./wrangler.js";

export function deploymentReceipt(jsonl: string, prepared: PrepareReceipt): DeploymentReceipt {
  check(Buffer.byteLength(jsonl) <= 1048576, "deployment_output_too_large", 1);
  let records: Record<string, unknown>[];
  try {
    records = jsonl
      .split(/\r?\n/)
      .filter(Boolean)
      .map((line) => JSON.parse(line) as Record<string, unknown>);
  } catch {
    throw new CliError("invalid_deployment_record");
  }
  const deployments = records.filter((r) => r.type === "deploy");
  const d = deployments[0];
  check(
    deployments.length === 1 &&
      d &&
      d.version === 1 &&
      d.worker_name === prepared.operator.deployment.name &&
      typeof d.version_id === "string" &&
      /^[a-f0-9-]{36}$/.test(d.version_id) &&
      Array.isArray(d.targets) &&
      d.targets.length === 1 &&
      typeof d.targets[0] === "string",
    "ambiguous_deployment_record",
    1,
  );
  const target = d.targets[0] as string;
  check(
    target === prepared.operator.deployment.origin ||
      `https://${target}` === prepared.operator.deployment.origin,
    "deployment_target_mismatch",
    1,
  );
  return {
    workerName: d.worker_name,
    origin: prepared.operator.deployment.origin,
    targets: d.targets,
    workerVersionId: d.version_id,
    sourceCommit: prepared.sourceCommit,
    packageVersion: prepared.packageVersion,
    assetManifestSha256: prepared.assetManifestSha256,
    configSha256: prepared.configSha256,
  };
}
/** Curated scalars from one complete pinned-format file; private record values never escape. */
export function commandFailureRecord(
  input: unknown,
): { commandFailed: true; commandCode: number | null } | null {
  let owned: Buffer | undefined;
  try {
    if (
      !input ||
      typeof input !== "object" ||
      types.isProxy(input) ||
      !types.isUint8Array(input) ||
      Object.getPrototypeOf(input) !== Buffer.prototype
    )
      return null;
    const byteLength = Object.getOwnPropertyDescriptor(
      Object.getPrototypeOf(Uint8Array.prototype),
      "byteLength",
    )?.get;
    if (!byteLength) return null;
    const size: unknown = byteLength.call(input);
    if (typeof size !== "number" || !Number.isSafeInteger(size) || size < 1 || size > 1048576)
      return null;
    owned = Buffer.alloc(size);
    Uint8Array.prototype.set.call(owned, input);
    const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(owned);
    if (!text.endsWith("\n")) return null;
    const lines = text.slice(0, -1).split("\n");
    if (lines.length > 64) return null;
    let failure: Record<string, unknown> | undefined;
    const ordered = (row: Record<string, unknown>, order: string[], required: string[]) =>
      required.every((key) => Object.hasOwn(row, key)) &&
      JSON.stringify(Object.keys(row)) ===
        JSON.stringify(order.filter((key) => Object.hasOwn(row, key)));
    for (const line of lines) {
      const row: unknown = JSON.parse(line);
      if (!row || typeof row !== "object" || Array.isArray(row) || JSON.stringify(row) !== line)
        return null;
      const r = row as Record<string, unknown>;
      if (
        r.version !== 1 ||
        typeof r.timestamp !== "string" ||
        !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(r.timestamp) ||
        !Number.isFinite(Date.parse(r.timestamp)) ||
        new Date(r.timestamp).toISOString() !== r.timestamp
      )
        return null;
      if (r.type === "command-failed") {
        if (
          failure ||
          !ordered(
            r,
            ["type", "version", "code", "message", "retry_after_ms", "timestamp"],
            ["type", "version", "message", "timestamp"],
          ) ||
          typeof r.message !== "string"
        )
          return null;
        if (
          Object.hasOwn(r, "retry_after_ms") &&
          !(
            typeof r.retry_after_ms === "number" &&
            Number.isFinite(r.retry_after_ms) &&
            r.retry_after_ms >= 0
          )
        )
          return null;
        failure = r;
      } else if (r.type === "wrangler-session") {
        if (
          !ordered(
            r,
            [
              "type",
              "version",
              "wrangler_version",
              "command_line_args",
              "log_file_path",
              "timestamp",
            ],
            ["type", "version", "wrangler_version", "command_line_args", "timestamp"],
          ) ||
          r.wrangler_version !== "4.172.1" ||
          !r.command_line_args ||
          typeof r.command_line_args !== "object" ||
          (Object.hasOwn(r, "log_file_path") &&
            r.log_file_path !== null &&
            typeof r.log_file_path !== "string")
        )
          return null;
      } else if (r.type === "deploy") {
        if (
          !ordered(
            r,
            [
              "type",
              "version",
              "worker_name",
              "worker_tag",
              "version_id",
              "targets",
              "wrangler_environment",
              "worker_name_overridden",
              "bundle_size",
              "timestamp",
            ],
            ["type", "version", "worker_name", "worker_name_overridden", "timestamp"],
          ) ||
          (r.worker_name !== null && typeof r.worker_name !== "string") ||
          typeof r.worker_name_overridden !== "boolean"
        )
          return null;
        for (const key of ["worker_tag", "version_id", "wrangler_environment"])
          if (Object.hasOwn(r, key) && r[key] !== null && typeof r[key] !== "string") return null;
        if (
          Object.hasOwn(r, "targets") &&
          (!Array.isArray(r.targets) || !r.targets.every((value) => typeof value === "string"))
        )
          return null;
        if (Object.hasOwn(r, "bundle_size")) {
          const size = r.bundle_size;
          if (
            !size ||
            typeof size !== "object" ||
            Array.isArray(size) ||
            JSON.stringify(Object.keys(size)) !== JSON.stringify(["raw_bytes", "gzip_bytes"]) ||
            !Object.values(size).every(
              (value) => typeof value === "number" && Number.isSafeInteger(value) && value >= 0,
            )
          )
            return null;
        }
      } else return null;
    }
    return failure ? { commandFailed: true, commandCode: wranglerCommandCode(failure.code) } : null;
  } catch {
    return null;
  } finally {
    owned?.fill(0);
  }
}
async function readCommandFailure(path: string, reservation: { dev: number; ino: number }) {
  const file = await open(path, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
  let bytes: Buffer | undefined;
  try {
    await verifyReserved(path, file);
    const before = await file.stat();
    if (
      before.dev !== reservation.dev ||
      before.ino !== reservation.ino ||
      !before.isFile() ||
      before.nlink !== 1 ||
      before.size < 1 ||
      before.size > 1048576
    )
      return null;
    bytes = Buffer.alloc(before.size);
    let offset = 0;
    while (offset < bytes.length) {
      const result = await file.read(bytes, offset, bytes.length - offset, offset);
      if (result.bytesRead === 0) return null;
      offset += result.bytesRead;
    }
    if ((await file.read(Buffer.alloc(1), 0, 1, offset)).bytesRead !== 0) return null;
    await verifyReserved(path, file);
    const after = await file.stat();
    if (
      after.dev !== before.dev ||
      after.ino !== before.ino ||
      after.size !== before.size ||
      after.mtimeMs !== before.mtimeMs ||
      after.ctimeMs !== before.ctimeMs ||
      after.nlink !== 1
    )
      return null;
    return commandFailureRecord(bytes);
  } finally {
    bytes?.fill(0);
    await file.close();
  }
}
export interface DeployOptions {
  dryRun?: boolean;
  bootstrap?: "local" | "existing";
  nonInteractive?: boolean;
  signal?: AbortSignal;
  timeoutMs?: number;
  profileName?: string;
  profileDirectory?: string;
  transport?: typeof fetch;
}
export async function deploy(
  directory: string,
  options: DeployOptions = {},
  port: WranglerPort = wrangler,
): Promise<CommandResult> {
  directory = resolve(directory);
  const prepared = await verifyPrepared(directory);
  const scratch = join(await realpath(tmpdir()), `fortipi-deploy-${randomUUID()}`);
  await protectDirectory(scratch);
  try {
    const args = ["deploy", "--config", join(directory, "wrangler.json")];
    if (options.dryRun) {
      await port.run({
        cwd: directory,
        args: [...args, "--dry-run", "--outdir", join(scratch, "build")],
        ...(options.signal ? { signal: options.signal } : {}),
        timeoutMs: options.timeoutMs ?? 120000,
      });
      // The prepared template uses no_bundle: true. Verify actual emitted bytes,
      // rather than interpreting a zero exit status as complete module output.
      const assets = await verifyAssets(join(directory, "assets"));
      for (const record of assets.manifest.files.filter((file) => file.kind === "worker")) {
        const emitted = join(scratch, "build", record.path.slice("worker/".length));
        let valid = false;
        try {
          const stat = await lstat(emitted);
          valid =
            stat.isFile() &&
            !stat.isSymbolicLink() &&
            stat.size === record.size &&
            sha256(await readFile(emitted)) === record.sha256;
        } catch {}
        check(valid, "wrangler_dry_build_module_identity_failed", 1);
      }
      return {
        state: "dry-build-completed",
        sourceCommit: prepared.sourceCommit,
        assetManifestSha256: prepared.assetManifestSha256,
        workerBytesVerified: true,
      };
    }
    // Check the existing logical service before reading credentials or making account writes.
    // Protocol discovery establishes identity only, never account entitlement.
    if (prepared.operator.runtime.execution.kind !== "native") {
      let identity: unknown;
      try {
        const response = await (options.transport ?? fetch)(
          `${prepared.operator.deployment.origin}/v1/protocol`,
          {
            method: "GET",
            redirect: "error",
            credentials: "omit",
            headers: { accept: "application/json" },
            signal: AbortSignal.any([
              AbortSignal.timeout(Math.min(options.timeoutMs ?? 30000, 30000)),
              ...(options.signal ? [options.signal] : []),
            ]),
          },
        );
        if (response.status !== 200 || response.redirected) {
          await response.body?.cancel();
          throw new Error("unavailable protocol");
        }
        const protocol: unknown = JSON.parse(
          new TextDecoder("utf-8", { fatal: true }).decode(await boundedBytes(response, 1048576)),
        );
        check(
          protocol &&
            typeof protocol === "object" &&
            !Array.isArray(protocol) &&
            "protocolVersion" in protocol &&
            protocol.protocolVersion === "1.0" &&
            "deploymentId" in protocol &&
            typeof protocol.deploymentId === "string" &&
            /^[a-f0-9]{64}$/.test(protocol.deploymentId),
          "invalid_protocol_identity",
        );
        identity = protocol.deploymentId;
      } catch {
        throw new CliError(
          "paid_identity_unavailable_restore_existing_origin_or_bootstrap_native",
          3,
        );
      }
      check(
        identity === prepared.operator.deployment.deploymentId,
        "paid_identity_mismatch_check_origin_and_explicitly_reprepare",
        3,
      );
    }
    let token: string | undefined;
    if (options.bootstrap === "existing") {
      // Trusted CI supplies exactly this value. It never goes to disk, child env, argv, or results.
      token = process.env.FORTIPI_ADMIN_TOKEN;
      check(
        typeof token === "string" &&
          Buffer.byteLength(token) >= 32 &&
          token.length <= 16384 &&
          !/[\r\n]/.test(token),
        "existing_bootstrap_required",
        3,
      );
    } else {
      const root = options.profileDirectory ?? profileRoot();
      await protectDirectory(root);
      token = (
        await localBootstrap(
          root,
          prepared.operator.deployment.origin,
          options.profileName ?? "default",
        )
      ).token;
    }
    try {
      await secretPut(port, directory, "FORTIPI_ADMIN_TOKEN", {
        input: token,
        ...(options.signal ? { signal: options.signal } : {}),
      });
    } finally {
      token = undefined;
    }
    const outputFile = join(scratch, "wrangler-output.jsonl");
    const reserved = await reserveProtected(outputFile);
    let reservation: { dev: number; ino: number } | undefined;
    try {
      const stat = await reserved.stat();
      if (
        stat.isFile() &&
        stat.nlink === 1 &&
        stat.size === 0 &&
        Number.isSafeInteger(stat.dev) &&
        Number.isSafeInteger(stat.ino)
      )
        reservation = { dev: stat.dev, ino: stat.ino };
    } catch {}
    await reserved.close();
    try {
      await port.run({
        args,
        cwd: directory,
        deploymentAuth: true,
        outputFile,
        ...(options.signal ? { signal: options.signal } : {}),
        timeoutMs: options.timeoutMs ?? 120000,
      });
    } catch (error) {
      try {
        if (reservation && wranglerDeploymentFailure(error)) {
          const summary = await readCommandFailure(outputFile, reservation);
          if (summary) attachWranglerCommandFailure(error, summary);
        }
      } catch {}
      throw error;
    }
    const receipt = deploymentReceipt(await readFile(outputFile, "utf8"), prepared);
    try {
      const signal = AbortSignal.any([
        AbortSignal.timeout(options.timeoutMs ?? 30000),
        ...(options.signal ? [options.signal] : []),
      ]);
      const response = await (options.transport ?? fetch)(
        `${prepared.operator.deployment.origin}/health`,
        {
          redirect: "error",
          signal,
        },
      );
      check(response.status === 200, "deployed_health_failed", 1);
      const health = JSON.parse(new TextDecoder().decode(await boundedBytes(response, 4096))) as {
        status?: unknown;
        protocolVersion?: unknown;
      };
      check(
        health.status === "ok" && health.protocolVersion === "1.0",
        "deployed_protocol_mismatch",
        1,
      );
    } catch {
      throw new CliError("deployment_health_uncertain");
    }
    return receipt;
  } finally {
    await rm(scratch, { recursive: true, force: true });
  }
}
