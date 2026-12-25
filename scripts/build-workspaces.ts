import { execFile, spawn } from "node:child_process";
import { chmod, copyFile, mkdir, readdir, readFile, realpath, writeFile } from "node:fs/promises";
import { availableParallelism } from "node:os";
import {
  delimiter,
  dirname,
  isAbsolute,
  join,
  posix,
  relative,
  resolve,
  sep,
  win32,
} from "node:path";
import type { Readable } from "node:stream";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { observeDiagnosticLines } from "./bounded-diagnostic-lines.ts";
import { pnpmExecutable, verifyPnpmExecutable } from "./pnpm-executable.ts";
import { sourceFailureLines, sourceTestDiagnostic } from "./source-test-processes.ts";

export const repository = resolve(dirname(fileURLToPath(import.meta.url)), "..");
export const publicPackages = ["contract", "client", "tui", "executor", "cli"] as const;
export const packagePaths = publicPackages.map((name) => `packages/fortipi-${name}`);
export const projects = [...packagePaths, "apps/worker"];
export const FULL_SOURCE_TEST_ROOTS = [
  ...packagePaths.map((path) => `${path}/test`),
  "apps/worker/test",
  "scripts/test/release",
  "tests/clients",
] as const;
export const FULL_SOURCE_TEST_PRIORITY = [
  "scripts/test/release/live-recovery-evidence.test.ts",
  "scripts/test/release/application-recovery-coordinator.test.ts",
  "scripts/test/release/platform-recovery.test.ts",
  "scripts/test/release/distribution.test.ts",
  "scripts/test/release/application-recovery-existing.test.ts",
] as const;
export const FULL_SOURCE_TEST_TIMEOUT_MS = 40 * 60_000;
// Source files can each own multiple Wrangler, Miniflare and packager children.
// Preserve hosted-runner concurrency while bounding larger local hosts.
export const SOURCE_TEST_CONCURRENCY = Math.min(4, availableParallelism());
// Local acceptance includes serial durability/infrastructure scenarios and
// installed clients; Chromium runs alongside them. Bound the complete run and
// leave its caller time for candidate validation and final payload checks.
export const LOCAL_EVIDENCE_TIMEOUT_MS = 30 * 60_000;
export const LOCAL_EVIDENCE_COMMAND_TIMEOUT_MS = LOCAL_EVIDENCE_TIMEOUT_MS + 5 * 60_000;

/** Observe only complete closed stderr records; leave execFile's capture/error handling alone. */
export function observeCandidateDiagnostics(
  stderr: Readable,
  emit: (line: string) => void = (line) => {
    process.stderr.write(line);
  },
): void {
  observeDiagnosticLines(stderr, (line) => {
    if (sourceTestDiagnostic(line)) emit(`${line}\n`);
  });
}

/** Classify private TAP at its existing capture boundary, before wrapper truncation. */
export function observeSourceTestFailures(stdout: Readable, emit: (line: string) => void): void {
  observeDiagnosticLines(stdout, sourceFailureLines(emit));
}

/** Argument arrays only. A timeout terminates the child and remains a failure. */
export async function run(
  command: string,
  args: string[],
  cwd = repository,
  timeout = 300_000,
  env: NodeJS.ProcessEnv = process.env,
): Promise<void> {
  const executable =
    command === "pnpm"
      ? await pnpmExecutable(process.platform, (env.PATH ?? env.Path ?? "").split(delimiter))
      : command;
  if (command === "pnpm") await verifyPnpmExecutable(executable, env);
  await new Promise<void>((accept, reject) => {
    const child = spawn(executable, args, { cwd, env, stdio: "inherit", windowsHide: true });
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill("SIGKILL");
    }, timeout);
    child.once("error", (error) => {
      clearTimeout(timer);
      reject(error);
    });
    child.once("exit", (code, signal) => {
      clearTimeout(timer);
      if (code === 0 && !timedOut) accept();
      else
        reject(
          new Error(
            `${command} ${args.join(" ")} failed (${timedOut ? "timeout" : (signal ?? code)})`,
          ),
        );
    });
  });
}

export async function filesBelow(path: string): Promise<string[]> {
  const result: string[] = [];
  for (const item of await readdir(path, { withFileTypes: true })) {
    if (
      ["node_modules", "dist", ".git", ".agent-docs", ".unstale", ".wrangler"].includes(item.name)
    )
      continue;
    const name = join(path, item.name);
    if (item.isDirectory()) result.push(...(await filesBelow(name)));
    else if (item.isFile()) result.push(name);
  }
  return result.sort();
}

export function fullSourceTestPriorityPositions(totalFiles: number): number[] {
  const start = Math.floor((2 * totalFiles) / 3);
  const end = Math.floor((7 * totalFiles) / 8);
  const positions = FULL_SOURCE_TEST_PRIORITY.map((_, index) =>
    Math.floor(start + (index * (end - start)) / (FULL_SOURCE_TEST_PRIORITY.length - 1)),
  );
  return new Set(positions).size === positions.length ? positions : [];
}

export function fullSourceTestAdmission(
  files: readonly string[],
  directory: string,
  platform: NodeJS.Platform = process.platform,
): string[] {
  const path = platform === "win32" ? win32 : posix;
  const identities = files.map((file) => path.resolve(file));
  if (new Set(identities).size !== files.length) return [...files];
  const priority = FULL_SOURCE_TEST_PRIORITY.map((file) => path.resolve(directory, file));
  const selected = new Set(identities);
  if (!priority.every((file) => selected.has(file))) return [...files];
  const prioritySet = new Set(priority);
  const remaining = files.filter((_, index) => !prioritySet.has(identities[index] as string));
  if (remaining.length !== files.length - priority.length) return [...files];
  const priorityPositions = fullSourceTestPriorityPositions(files.length);
  if (priorityPositions.length !== priority.length) return [...files];
  const positions = new Map(priority.map((file, index) => [priorityPositions[index], file]));
  const byIdentity = new Map(
    identities.map((identity, index) => [identity, files[index] as string]),
  );
  const ordered: string[] = [];
  let remainingIndex = 0;
  for (let index = 0; index < files.length; index += 1) {
    const priorityIdentity = positions.get(index);
    if (priorityIdentity !== undefined) ordered.push(byIdentity.get(priorityIdentity) as string);
    else ordered.push(remaining[remainingIndex++] as string);
  }
  return ordered;
}

export async function tests(
  roots: string[],
  observeProcesses = false,
  totalTimeout?: number,
  {
    directory = repository,
    execute = run,
    now = () => performance.now(),
    windowsMetrics = false,
  }: {
    directory?: string;
    execute?: typeof run;
    now?: () => number;
    windowsMetrics?: boolean;
  } = {},
): Promise<void> {
  const deadline = totalTimeout === undefined ? undefined : now() + totalTimeout;
  const remainingTimeout = (): number => {
    if (deadline === undefined) return 900_000;
    const remaining = deadline - now();
    if (remaining <= 0) throw new Error("Full source test deadline exhausted");
    return remaining;
  };
  const paths = new Set<string>();
  for (const root of roots) {
    // Missing required suites fail. Never turn a partial checkout into green CI.
    const found = (await filesBelow(join(directory, root))).filter((p) =>
      /(?:\.test|\.spec)\.ts$/.test(p),
    );
    if (found.length === 0) throw new Error(`Required test suite has no tests: ${root}`);
    for (const path of found) paths.add(path);
  }
  // This fixture mutates the canonical AD context and replaces shared CLI assets.
  // Finish readers from every selected root before running it in its own process.
  const provenance = join(
    directory,
    "packages/fortipi-cli/test/enforcer-context-provenance.test.ts",
  );
  const gates = join(directory, "scripts/test/release/gates.test.ts");
  // This renderer suite owns live fixture services and state deadlines. Run it
  // without competing Wrangler/Miniflare source children on hosted runners.
  const renderer = join(directory, "packages/fortipi-tui/test/views.test.ts");
  // This suite profiles an owned Wrangler process. Run it without competing
  // source-test children so profiler availability remains an asserted fact.
  const profiler = join(directory, "scripts/test/release/source-failure-diagnostics.test.ts");
  // These suites own provider transition and reconciliation deadlines while staging actual packages.
  const liveRecovery = join(directory, "scripts/test/release/live-recovery-evidence.test.ts");
  const platformRecovery = join(directory, "scripts/test/release/platform-recovery.test.ts");
  // This suite measures cold module evaluation. Isolate it from source-test CPU contention.
  const startup = join(directory, "apps/worker/test/validation/startup.test.ts");
  const windowsDeadlineOwners = new Set([
    join(directory, "packages/fortipi-executor/test/preclaim.test.ts"),
    join(directory, "packages/fortipi-executor/test/provision.test.ts"),
    join(directory, "packages/fortipi-executor/test/transport.test.ts"),
  ]);
  const parallel = [...paths].filter(
    (path) =>
      path !== gates &&
      path !== provenance &&
      path !== renderer &&
      path !== profiler &&
      path !== startup &&
      !(windowsMetrics && windowsDeadlineOwners.has(path)),
  );
  // These files assert wall-clock approval, child-process or transfer-lease deadlines.
  // Keep them free from unrelated instrumented Windows I/O without changing a deadline.
  const fullCorpus =
    observeProcesses &&
    roots.length === FULL_SOURCE_TEST_ROOTS.length &&
    roots.every((root, index) => root === FULL_SOURCE_TEST_ROOTS[index]);
  const admitted = fullCorpus ? fullSourceTestAdmission(parallel, directory) : parallel;
  const isolatedDeadlineOwners = fullCorpus
    ? new Set([liveRecovery, platformRecovery])
    : new Set<string>();
  const primary: string[][] = [];
  let concurrent: string[] = [];
  for (const path of admitted) {
    if (isolatedDeadlineOwners.has(path)) {
      if (concurrent.length > 0) primary.push(concurrent);
      primary.push([path]);
      concurrent = [];
    } else concurrent.push(path);
  }
  if (concurrent.length > 0) primary.push(concurrent);
  if (windowsMetrics)
    primary.push(
      ...[...windowsDeadlineOwners].filter((path) => paths.has(path)).map((path) => [path]),
    );
  const diagnostics = observeProcesses
    ? ["--require", join(directory, "scripts/source-test-processes.ts")]
    : windowsMetrics
      ? ["--require", join(directory, "scripts/windows-executor-metrics.ts")]
      : [];
  // Emit each assertion immediately, even if another file outlives the aggregate runner.
  // Keep renderer/profiler ownership and the complete native aggregation file
  // separate; shared-context mutation stays last.
  for (const selected of [
    ...primary,
    paths.has(renderer) ? [renderer] : [],
    paths.has(profiler) ? [profiler] : [],
    paths.has(startup) ? [startup] : [],
    paths.has(gates) ? [gates] : [],
    paths.has(provenance) ? [provenance] : [],
  ])
    if (selected.length) {
      const arguments_ =
        observeProcesses && selected.length > 1
          ? [
              join(directory, "scripts/source-test-runner.ts"),
              `--concurrency=${SOURCE_TEST_CONCURRENCY}`,
              ...selected,
            ]
          : [...diagnostics, "--test", "--test-reporter=tap", ...selected];
      await execute(process.execPath, arguments_, directory, remainingTimeout());
    }
}

async function assertWorkerBuildInputsClean(): Promise<void> {
  const { stdout } = await promisify(execFile)(
    "git",
    [
      "status",
      "--porcelain=v1",
      "--untracked-files=all",
      "--",
      "apps/worker/scripts",
      "apps/worker/src/validation/custom-schemas.ts",
      "apps/worker/container/rootfs.ts",
      "apps/worker/package.json",
      "packages/fortipi-contract",
      "packages/fortipi-cli/scripts/package-worker-assets.ts",
      "packages/fortipi-cli/src/asset-manifest.ts",
      "scripts/dependency-patches.ts",
      "scripts/image-source-distribution.ts",
      "scripts/pnpm-executable.ts",
      "patches",
      "package.json",
      "pnpm-lock.yaml",
      "pnpm-workspace.yaml",
    ],
    { cwd: repository, timeout: 15_000 },
  );
  if (stdout.trim()) throw new Error("Worker build inputs must be tracked and clean");
}

async function generateWorkerValidators(): Promise<void> {
  await run(process.execPath, ["apps/worker/scripts/generate-validators.ts", "generate"]);
}

async function compile(path: string): Promise<void> {
  await run(process.execPath, ["node_modules/typescript/bin/tsc", "-p", `${path}/tsconfig.json`]);
  const manifest = JSON.parse(await readFile(join(repository, path, "package.json"), "utf8")) as {
    bin?: Record<string, string>;
  };
  for (const bin of Object.values(manifest.bin ?? {})) {
    const target = join(repository, path, bin);
    if (!(await readFile(target, "utf8")).startsWith("#!/usr/bin/env node\n")) {
      throw new Error(`Executable lacks Node shebang: ${target}`);
    }
    await chmod(target, 0o755);
  }
  await copyFile(join(repository, "LICENSE"), join(repository, path, "LICENSE"));
}

export async function main(command: string | undefined): Promise<void> {
  switch (command) {
    case "candidate": {
      const commit = (
        await promisify(execFile)("git", ["rev-parse", "HEAD"], {
          cwd: repository,
          timeout: 15_000,
        })
      ).stdout.trim();
      const manifest = JSON.parse(await readFile(join(repository, "package.json"), "utf8")) as {
        version: string;
      };
      const pending = promisify(execFile)(
        process.execPath,
        [
          "scripts/prepare-release.ts",
          "candidate",
          "--version",
          manifest.version,
          "--commit-sha",
          commit,
          "--scope",
          "fortipi-ci-test",
        ],
        // Allow a finite 40-minute aggregate budget for all 265 source-test files.
        // The 50-minute candidate ceiling leaves margin for build, checks and packing;
        // individual test deadlines and failure conditions remain unchanged.
        { cwd: repository, timeout: 50 * 60_000, maxBuffer: 8_000_000 },
      );
      if (pending.child.stderr) observeCandidateDiagnostics(pending.child.stderr);
      const output = await pending.catch((error: unknown) => {
        // Node may truncate a large captured test log while printing an error.
        // Surface only the fixed failure record; raw tail/argv/env stay private.
        try {
          const stderr =
            error !== null && typeof error === "object"
              ? Object.getOwnPropertyDescriptor(error, "stderr")?.value
              : undefined;
          if (typeof stderr === "string") {
            for (const line of stderr.split("\n").filter(sourceTestDiagnostic).slice(-1028))
              process.stderr.write(`${line}\n`);
            const records = stderr
              .slice(-8192)
              .split("\n")
              .filter((line) =>
                /^\{"diagnostic":"required-command-failure","exitCode":(?:null|-?\d{1,10}),"limitHit":(?:true|false)\}$/.test(
                  line,
                ),
              )
              .slice(-4);
            for (const record of records) process.stderr.write(`${record}\n`);
          }
        } catch {
          /* Preserve the original failure even if diagnostics cannot be read. */
        }
        throw error;
      });
      const receipt = JSON.parse(output.stdout.trim()) as {
        schemaVersion: number;
        candidateManifestPath: string;
        candidateSha256: string;
      };
      if (
        receipt.schemaVersion !== 1 ||
        typeof receipt.candidateManifestPath !== "string" ||
        !/^[a-f0-9]{64}$/.test(receipt.candidateSha256)
      )
        throw new Error("Invalid candidate path/hash receipt");
      const path = await realpath(resolve(repository, receipt.candidateManifestPath));
      const within = relative(repository, path);
      if (isAbsolute(within) || within === ".." || within.startsWith(`..${sep}`))
        throw new Error("Candidate receipt points outside repository");
      const { createHash } = await import("node:crypto");
      if (
        createHash("sha256")
          .update(await readFile(path))
          .digest("hex") !== receipt.candidateSha256
      )
        throw new Error("Candidate receipt hash mismatch");
      await mkdir(join(repository, "dist/supply-chain"), { recursive: true });
      await writeFile(
        join(repository, "dist/supply-chain/candidate-receipt.json"),
        `${JSON.stringify({ ...receipt, candidateManifestPath: path }, null, 2)}\n`,
      );
      if (process.env.GITHUB_ENV)
        await writeFile(process.env.GITHUB_ENV, `FORTIPI_CANDIDATE_MANIFEST=${path}\n`, {
          flag: "a",
        });
      console.log(`Synthetic candidate validated: ${receipt.candidateSha256}`);
      return;
    }
    case "build:executor":
      await run(process.execPath, ["packages/fortipi-contract/scripts/generate.ts"]);
      await compile("packages/fortipi-contract");
      await compile("packages/fortipi-executor");
      return;
    case "build:evidence":
      // Retained-candidate evidence needs source-side TS ports and validator modules,
      // never a new Worker/image/pack.
      await run(process.execPath, ["packages/fortipi-contract/scripts/generate.ts"]);
      await generateWorkerValidators();
      for (const path of packagePaths) await compile(path);
      return;
    case "build": {
      await assertWorkerBuildInputsClean();
      await run(process.execPath, ["packages/fortipi-contract/scripts/generate.ts"]);
      await generateWorkerValidators();
      for (const path of packagePaths.filter((p) => !p.endsWith("-cli"))) await compile(path);
      await mkdir(join(repository, "apps/worker/dist/worker"), { recursive: true });
      await run(
        process.execPath,
        [
          "node_modules/wrangler/bin/wrangler.js",
          "deploy",
          "--dry-run",
          "--outdir",
          "dist/worker",
          "--metafile",
          "dist/worker/metafile.json",
        ],
        join(repository, "apps/worker"),
      );
      const commit = (
        await promisify(execFile)("git", ["rev-parse", "HEAD"], {
          cwd: repository,
          timeout: 15_000,
        })
      ).stdout.trim();
      const rootManifest = JSON.parse(await readFile(join(repository, "package.json"), "utf8")) as {
        version: string;
      };
      await run(process.execPath, [
        "packages/fortipi-cli/scripts/package-worker-assets.ts",
        "--worker-build",
        "apps/worker/dist/worker",
        "--commit-sha",
        commit,
        "--version",
        rootManifest.version,
      ]);
      await compile("packages/fortipi-cli");
      return;
    }
    case "typecheck":
      await run(process.execPath, ["packages/fortipi-contract/scripts/generate.ts", "--check"]);
      await generateWorkerValidators();
      await run(process.execPath, ["node_modules/typescript/bin/tsc", "-p", "tsconfig.tools.json"]);
      await typecheck(projects);
      return;
    case "typecheck:executor":
      await typecheck(["packages/fortipi-contract", "packages/fortipi-executor"]);
      return;
    case "test":
      await run(process.execPath, ["packages/fortipi-contract/scripts/generate.ts", "--check"]);
      await generateWorkerValidators();
      await tests([...FULL_SOURCE_TEST_ROOTS], true, FULL_SOURCE_TEST_TIMEOUT_MS);
      return;
    case "test:executor": {
      const windowsCi = process.platform === "win32" && process.env.GITHUB_ACTIONS === "true";
      // Isolated Windows deadline owners extend wall time without extending any
      // authority or child-process oracle. Bound the complete native suite separately.
      await tests(["packages/fortipi-executor/test"], false, windowsCi ? 35 * 60_000 : undefined, {
        windowsMetrics: windowsCi,
      });
      return;
    }
    case "test:browser":
    case "test:pty":
      {
        const extra = process.argv.slice(3).filter((arg) => arg !== "--");
        if (!extra.length) {
          const receipt = JSON.parse(
            await readFile(join(repository, "dist/supply-chain/candidate-receipt.json"), "utf8"),
          ) as { candidateManifestPath: string };
          extra.push(
            "--candidate",
            process.env.FORTIPI_CANDIDATE_MANIFEST ?? receipt.candidateManifestPath,
            "--fixture",
            process.env.FORTIPI_EVIDENCE_FIXTURE ?? "tests/clients/fixtures/local.json",
            "--out",
            "dist/evidence/local",
          );
        }
        await run(
          process.execPath,
          ["scripts/prepare-release.ts", "evidence", "--mode", "local", ...extra],
          repository,
          LOCAL_EVIDENCE_COMMAND_TIMEOUT_MS,
        );
      }
      return;
    default:
      throw new Error(
        "Expected build, build:evidence, typecheck, test, test:executor, test:browser or test:pty",
      );
  }
}

async function typecheck(paths: readonly string[]): Promise<void> {
  for (const path of paths) {
    const sources = await filesBelow(join(repository, path, "src"));
    if (!sources.some((file) => file.endsWith(".ts")))
      throw new Error(`Required project has no TypeScript sources: ${path}`);
    await run(process.execPath, [
      "node_modules/typescript/bin/tsc",
      "-p",
      `${path}/tsconfig.json`,
      "--noEmit",
    ]);
  }
}

if (import.meta.main) await main(process.argv[2]);
