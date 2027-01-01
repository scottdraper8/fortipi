import { spawn } from "node:child_process";
import { readFile, readlink, realpath, stat } from "node:fs/promises";
import { dirname, join, resolve } from "node:path";

const base = "fd6cb7668cbb2155fed31c9bcb493b45d7184efe";
const repository = resolve(import.meta.dirname, "../../..");
const paths = [
  ".github/workflows/registry-linux-rootless-admission.yml",
  "scripts/test/release/registry-linux-rootless-admission.ts",
];
const controllerEnv = {
  GITHUB_ACTIONS: "true",
  GITHUB_EVENT_NAME: "push",
  GITHUB_REPOSITORY: "scottdraper8/fortipi",
  GITHUB_REF: "refs/heads/ci/fortipi-npm-rootless-admission",
  GITHUB_JOB: "rootless-admission",
  GITHUB_RUN_ATTEMPT: "1",
};
const systemEnv = { PATH: "/usr/bin:/bin", LC_ALL: "C" };
const nodeVersion = "26.15.1";
const npmVersion = "11.21.3";
const namespaces = ["user", "mnt", "net", "pid"] as const;
const unshare = "/usr/bin/unshare";
const getcap = "/usr/sbin/getcap";
const childMode = "namespace-child";
const childPass = "rootless-child-pass\n";
const childStages = ["child-identity", "child-map", "child-proc", "child-mount", "child-network"];
const refusal = (label: string) => `Rootless launcher admission refused: ${label}\n`;
let stage = "controller-identity";

class Refusal extends Error {}

function requireProof(condition: unknown, label = stage): asserts condition {
  if (!condition) throw new Refusal(label);
}

function exactEnvironment(actual: NodeJS.ProcessEnv, expected: Record<string, string>) {
  return (
    Object.keys(actual).length === Object.keys(expected).length &&
    Object.entries(expected).every(([key, value]) => actual[key] === value)
  );
}

function command(bin: string, args: string[], cwd = "/", env: NodeJS.ProcessEnv = systemEnv) {
  return new Promise<{ code: number; stdout: string; stderr: string }>((accept, reject) => {
    const task = spawn("/usr/bin/timeout", ["--kill-after=1s", "8s", bin, ...args], {
      cwd,
      env,
      detached: true,
      stdio: ["ignore", "pipe", "pipe"],
    });
    const pipes = [task.stdout, task.stderr];
    const chunks: [Buffer[], Buffer[]] = [[], []];
    let bytes = 0;
    let settled = false;
    const watchdog = setTimeout(() => abort("command-deadline"), 10_000);

    // The outer deadline also covers pipe drain after the timeout process exits.
    function abort(label: string) {
      if (settled) return;
      settled = true;
      clearTimeout(watchdog);
      try {
        if (task.pid !== undefined) process.kill(-task.pid, "SIGKILL");
      } catch {
        // The process group may already have exited.
      }
      for (const pipe of pipes) pipe.destroy();
      task.unref();
      reject(new Refusal(label));
    }

    for (const [pipe, output] of [
      [task.stdout, chunks[0]],
      [task.stderr, chunks[1]],
    ] as const) {
      pipe.on("data", (chunk: Buffer) => {
        bytes += chunk.length;
        if (bytes > 16_384) abort("command-output-limit");
        else output.push(chunk);
      });
      pipe.on("error", () => abort("command-pipe"));
    }
    task.on("error", () => abort("command-start"));
    task.once("close", (code, signal) => {
      if (settled) return;
      settled = true;
      clearTimeout(watchdog);
      if (code === 124 || code === 137 || signal === "SIGKILL")
        reject(new Refusal("command-deadline"));
      else if (code === null || signal !== null || pipes.some((pipe) => !pipe.readableEnded))
        reject(new Refusal("command-close"));
      else
        accept({
          code,
          stdout: Buffer.concat(chunks[0]).toString(),
          stderr: Buffer.concat(chunks[1]).toString(),
        });
    });
  });
}

export function namespaceFailure(code: number, stdout: string, stderr: string) {
  if (stdout !== "") return "namespace-launch-unknown";
  const childStage = childStages.find((label) => stderr === refusal(label));
  if (code === 1 && childStage) return childStage;
  if (
    code === 1 &&
    /^unshare: (?:unshare failed|mount \/proc failed|failed to mount \/proc|write failed \/proc\/self\/(?:uid_map|gid_map|setgroups)): (?:Operation not permitted|Permission denied)\n$/.test(
      stderr,
    )
  ) {
    return "namespace-launch-permission";
  }
  if (
    [1, 126, 127].includes(code) &&
    /^unshare: (?:failed to execute [^:\n]+: [^\n]+|unrecognized option '[^'\n]+'|(?:invalid option|option requires an argument) -- '[^'\n]'|option '[^'\n]+' requires an argument)\n(?:Try 'unshare --help' for more information\.\n)?$/.test(
      stderr,
    )
  ) {
    return "namespace-launch-implementation";
  }
  return "namespace-launch-unknown";
}

export function isProofDelta(delta: string) {
  const entries = delta.split("\0");
  return (
    entries.length === 2 * paths.length + 1 &&
    entries.at(-1) === "" &&
    paths.every(
      (path, i) =>
        /^:000000 100644 0{40} [a-f0-9]{40} A$/.test(entries[i * 2] ?? "") &&
        entries[i * 2 + 1] === path,
    )
  );
}

async function checkSource(sha: string) {
  requireProof((await realpath(process.cwd())) === repository);
  const git = async (...args: string[]) => {
    const { code, stdout, stderr } = await command(
      "/usr/bin/git",
      ["--no-optional-locks", "-c", "core.fsmonitor=false", ...args],
      repository,
      {
        ...systemEnv,
        GIT_CONFIG_GLOBAL: "/dev/null",
        GIT_CONFIG_NOSYSTEM: "1",
        GIT_NO_REPLACE_OBJECTS: "1",
      },
    );
    requireProof(code === 0 && stderr === "");
    return stdout;
  };
  requireProof((await git("rev-list", "--parents", "-1", "HEAD")) === `${sha} ${base}\n`);
  requireProof(
    (await git("status", "--porcelain=v1", "--untracked-files=all", "--ignored")) === "",
  );
  requireProof(
    isProofDelta(
      await git(
        "diff-tree",
        "--no-commit-id",
        "--no-renames",
        "--raw",
        "--no-abbrev",
        "-r",
        "-z",
        base,
        "HEAD",
      ),
    ),
  );
}

const read = (path: string) => readFile(path, "utf8");
const statusField = (status: string, field: string) =>
  status
    .split("\n")
    .find((line) => line.startsWith(`${field}:`))
    ?.slice(field.length + 1)
    .trim();
const statusId = (status: string, field: string, id: number) =>
  statusField(status, field)?.split(/\s+/).join(" ") === `${id} ${id} ${id} ${id}`;
const noCapabilities = (status: string, fields: string[]) =>
  fields.every((name) => statusField(status, name) === "0000000000000000");
const namespaceLinks = () =>
  Promise.all(namespaces.map((name) => readlink(`/proc/self/ns/${name}`)));

export function isCallerMap(text: string, id: string) {
  const [row, end, ...rest] = text.split("\n");
  return (
    end === "" &&
    rest.length === 0 &&
    /^[1-9][0-9]*$/.test(id) &&
    row
      ?.trim()
      .split(/[ \t]+/)
      .join(" ") === `0 ${id} 1`
  );
}

export function isPrivateMountView(text: string) {
  const records = text
    .trimEnd()
    .split("\n")
    .map((line) => line.split(" "));
  return (
    records.every((fields) => {
      const separator = fields.indexOf("-", 6);
      return (
        separator >= 6 &&
        fields.length === separator + 4 &&
        !fields
          .slice(6, separator)
          .some((field) => /^(?:shared:|master:|propagate_from:|unbindable$)/.test(field))
      );
    }) &&
    records.some((fields) => fields[4] === "/") &&
    records.some(
      (fields) =>
        fields[3] === "/" && fields[4] === "/proc" && fields[fields.indexOf("-", 6) + 1] === "proc",
    )
  );
}

export function isLoopbackWithoutRoutes(devices: string, ipv4: string, fib: string, ipv6: string) {
  const [header, columns, device, end, ...rest] = devices.split("\n");
  // IPv6 may expose its kernel null route as an unreachable sentinel, not a usable route.
  const nullRoute = /^0{32} 00 0{32} 00 0{32} ffffffff [a-f0-9]{8} [a-f0-9]{8} 00200200 lo$/;
  return (
    header?.startsWith("Inter-|") &&
    /^ *face *\|/.test(columns ?? "") &&
    /^ *lo:(?: +\d+){16} *$/.test(device ?? "") &&
    end === "" &&
    rest.length === 0 &&
    ipv4.trim().replace(/[ \t]+/g, " ") ===
      "Iface Destination Gateway Flags RefCnt Use Metric Mask MTU Window IRTT" &&
    fib
      .trimEnd()
      .split("\n")
      .every((line) => line === "" || line === "Main:" || line === "Local:") &&
    (ipv6 === "" ||
      ipv6
        .trimEnd()
        .split("\n")
        .every((row) => nullRoute.test(row.trim().replace(/[ \t]+/g, " "))))
  );
}

async function probeChild(args: string[]) {
  stage = "child-identity";
  const [uid, gid, ...outside] = args;
  requireProof(uid && gid && outside.length === namespaces.length);
  requireProof(process.versions.node === nodeVersion && exactEnvironment(process.env, systemEnv));
  const inside = await namespaceLinks();
  requireProof(
    namespaces.every((name, i) => {
      const shape = new RegExp(`^${name}:\\[[1-9][0-9]*\\]$`);
      return (
        shape.test(outside[i] ?? "") && shape.test(inside[i] ?? "") && inside[i] !== outside[i]
      );
    }),
  );

  stage = "child-map";
  const status = await read("/proc/self/status");
  requireProof(statusId(status, "Uid", 0) && statusId(status, "Gid", 0));
  requireProof(noCapabilities(status, ["CapInh", "CapAmb"]));
  requireProof(isCallerMap(await read("/proc/self/uid_map"), uid));
  requireProof(isCallerMap(await read("/proc/self/gid_map"), gid));
  requireProof((await read("/proc/self/setgroups")) === "deny\n");

  stage = "child-proc";
  requireProof(process.pid === 1 && process.ppid === 0 && statusField(status, "NSpid") === "1");
  requireProof(
    (await readlink("/proc/self")) === "1" && (await readlink("/proc/1/ns/pid")) === inside[3],
  );
  stage = "child-mount";
  requireProof(isPrivateMountView(await read("/proc/self/mountinfo")));
  stage = "child-network";
  const [devices, ipv4, fib, ipv6] = await Promise.all(
    ["dev", "route", "fib_trie", "ipv6_route"].map((file) => read(`/proc/self/net/${file}`)),
  );
  requireProof(
    devices !== undefined && ipv4 !== undefined && fib !== undefined && ipv6 !== undefined,
  );
  requireProof(isLoopbackWithoutRoutes(devices, ipv4, fib, ipv6));
  process.stdout.write(childPass);
}

async function main() {
  const [mode, ...args] = process.argv.slice(2);
  if (mode === childMode) return probeChild(args);
  requireProof(mode === undefined);
  const { GITHUB_SHA: sha, ...identity } = process.env;
  requireProof(sha && /^[a-f0-9]{40}$/.test(sha) && exactEnvironment(identity, controllerEnv));
  requireProof(process.platform === "linux" && process.arch === "x64");
  const uid = process.getuid?.();
  const gid = process.getgid?.();
  requireProof(uid && gid && uid > 0 && gid > 0);
  const status = await read("/proc/self/status");
  requireProof(statusId(status, "Uid", uid) && statusId(status, "Gid", gid));
  requireProof(noCapabilities(status, ["CapInh", "CapPrm", "CapEff", "CapAmb"]));

  stage = "source";
  await checkSource(sha);
  stage = "runtime-identity";
  const os = (await read("/etc/os-release")).split("\n");
  requireProof(
    ["ID=ubuntu", 'VERSION_ID="24.04"', "VERSION_CODENAME=noble"].every((line) =>
      os.includes(line),
    ),
  );
  const report = process.report;
  requireProof(process.versions.node === nodeVersion && report && "excludeNetwork" in report);
  report.excludeEnv = true;
  report.excludeNetwork = true;
  const { header } = report.getReport() as { header?: { glibcVersionRuntime?: unknown } };
  const glibc = header?.glibcVersionRuntime;
  requireProof(typeof glibc === "string" && /^[1-9]\d*\.\d+(?:\.\d+)?$/.test(glibc));
  const node = await realpath(process.execPath);
  // Identify the bundled npm distribution without executing its CLI or loading npm config.
  const npm = JSON.parse(await read(join(dirname(node), "../lib/node_modules/npm/package.json")));
  requireProof(npm?.name === "npm" && npm.version === npmVersion);

  stage = "launcher-identity";
  const launcher = await stat(unshare);
  requireProof(
    (await realpath(unshare)) === unshare &&
      launcher.isFile() &&
      launcher.uid === 0 &&
      (launcher.mode & 0o7022) === 0,
  );
  stage = "launcher-file-capabilities";
  const capabilityReader = await stat(getcap);
  requireProof(
    (await realpath(getcap)) === getcap &&
      capabilityReader.isFile() &&
      capabilityReader.uid === 0 &&
      (capabilityReader.mode & 0o7022) === 0,
  );
  const capability = await command(getcap, ["-n", unshare]);
  requireProof(capability.code === 0 && capability.stdout === "" && capability.stderr === "");
  const outside = await namespaceLinks();
  stage = "namespace-launch";
  const { code, stdout, stderr } = await command(unshare, [
    "--user",
    "--map-root-user",
    "--mount",
    "--propagation",
    "private",
    "--net",
    "--pid",
    "--fork",
    "--kill-child",
    "--mount-proc",
    "--",
    node,
    import.meta.filename,
    childMode,
    String(uid),
    String(gid),
    ...outside,
  ]);
  if (code !== 0) throw new Refusal(namespaceFailure(code, stdout, stderr));
  stage = "child-receipt";
  requireProof(stdout === childPass && stderr === "");

  process.stdout.write(
    `${JSON.stringify({
      schemaVersion: 1,
      outcome: "pass",
      launcherAdmissionOnly: true,
      sourceSha: sha,
      runner: "ubuntu-24.04",
      arch: "x64",
      node: nodeVersion,
      npm: npmVersion,
      glibc,
      unprivilegedCaller: true,
      exactCallerUserNamespaceMaps: true,
      distinctPrivateMountNamespace: true,
      distinctPidNamespaceWithLocalProc: true,
      distinctNetworkNamespaceWithLoopbackOnlyAndNoRoutes: true,
      launcherExitedAndPipesDrained: true,
    })}\n`,
  );
}

if (import.meta.main) {
  try {
    await main();
  } catch (error) {
    process.stderr.write(refusal(error instanceof Refusal ? error.message : stage));
    process.exitCode = 1;
  }
}
