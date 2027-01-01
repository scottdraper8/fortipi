import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import {
  lstat,
  mkdir,
  mkdtemp,
  readFile,
  readlink,
  realpath,
  rm,
  writeFile,
} from "node:fs/promises";
import { join, resolve } from "node:path";
import { promisify } from "node:util";

const run = promisify(execFile);
const base = "d4cfa82d1201c14ce10573a17afa772a300a529d";
const repository = resolve(import.meta.dirname, "../../..");
const fixture = join(import.meta.dirname, "pref-operated-real-origin-linux.ts");
const wrapperPaths = [
  ".github/workflows/pref-operated-real-origin-proof.yml",
  "scripts/test/release/pref-operated-real-origin-ci.ts",
];
const controllerIdentity = {
  GITHUB_ACTIONS: "true",
  GITHUB_EVENT_NAME: "push",
  GITHUB_REPOSITORY: "scottdraper8/fortipi",
  GITHUB_REF: "refs/heads/ci/fortipi-origin-proof-reaper",
  GITHUB_JOB: "synthetic-origin-reaper",
  GITHUB_RUN_ATTEMPT: "1",
};
const systemEnv = { PATH: "/usr/bin:/bin:/usr/sbin:/sbin", LC_ALL: "C" };
const version = "0.19.0-1";
const architecture = "amd64";
const packageQuery = `tini:${architecture}`;
const debName = `tini_${version}_${architecture}.deb`;
const installedTini = "/usr/bin/tini";
const packageLimit = 1_048_576;
const privateInstallMode = "install-tini-in-private-mount";
const stagingMount = "/tmp";
const stagingSource = "fortipi-tini-staging";
let stage = "source";

async function command(
  bin: string,
  args: string[],
  {
    input,
    ...options
  }: {
    cwd: string;
    env: NodeJS.ProcessEnv;
    timeout: number;
    maxBuffer?: number;
    input?: Buffer;
  },
) {
  const pending = run(bin, args, { maxBuffer: 32_768, ...options, encoding: "utf8" });
  const stdin = pending.child.stdin;
  if (!stdin) return pending;
  const write = new Promise<void>((accept, reject) => {
    stdin.once("error", reject);
    stdin.end(input, accept);
  });
  const [result, written] = await Promise.allSettled([pending, write]);
  if (result.status === "rejected") throw result.reason;
  if (written.status === "rejected") throw written.reason;
  return result.value;
}

function privileged(
  bin: string,
  args: string[],
  seconds: number,
  { maxBuffer = 32_768, input }: { maxBuffer?: number; input?: Buffer } = {},
) {
  // Keep the deadline on the privileged side of sudo, independent of the Node caller's deadline.
  return command(
    "/usr/bin/sudo",
    [
      "-n",
      "--",
      "/usr/bin/env",
      "-i",
      `PATH=${systemEnv.PATH}`,
      `LC_ALL=${systemEnv.LC_ALL}`,
      "/usr/bin/timeout",
      "--kill-after=10s",
      `${seconds}s`,
      bin,
      ...args,
    ],
    {
      cwd: "/",
      env: systemEnv,
      timeout: (seconds + 20) * 1_000,
      maxBuffer,
      ...(input ? { input } : {}),
    },
  );
}

async function checkSource() {
  assert.equal(process.platform, "linux");
  assert.equal(process.arch, "x64");
  assert.equal(process.versions.node, "26.15.1");
  assert.ok((process.getuid?.() ?? 0) > 0 && (process.getgid?.() ?? 0) > 0);
  assert.equal(process.geteuid?.(), process.getuid?.());
  assert.equal(process.getegid?.(), process.getgid?.());
  const { GITHUB_SHA: sha, ...identity } = process.env;
  assert.deepEqual(identity, controllerIdentity);
  assert.match(sha ?? "", /^[a-f0-9]{40}$/);
  assert.equal(await realpath(process.cwd()), repository);
  const git = async (...args: string[]) =>
    (
      await command("/usr/bin/git", args, {
        cwd: repository,
        env: {
          ...systemEnv,
          GIT_CONFIG_GLOBAL: "/dev/null",
          GIT_CONFIG_NOSYSTEM: "1",
          GIT_NO_REPLACE_OBJECTS: "1",
        },
        timeout: 10_000,
      })
    ).stdout;
  assert.equal(await git("rev-list", "--parents", "-1", "HEAD"), `${sha} ${base}\n`);
  assert.equal(await git("status", "--porcelain=v1", "--untracked-files=all"), "");
  const delta = await git(
    "diff-tree",
    "--no-commit-id",
    "--no-renames",
    "--raw",
    "--no-abbrev",
    "-r",
    "-z",
    base,
    "HEAD",
  );
  const entries = delta.split("\0");
  assert.equal(entries.length, 2 * wrapperPaths.length + 1);
  for (const [i, path] of wrapperPaths.entries()) {
    assert.match(entries[i * 2] ?? "", /^:000000 100644 0{40} [a-f0-9]{40} A$/);
    assert.equal(entries[i * 2 + 1], path);
  }
  assert.equal(entries.at(-1), "");
}

function field(record: string, name: string) {
  const matches = record.split("\n").filter((line) => line.startsWith(`${name}:`));
  const [line] = matches;
  assert.ok(matches.length === 1 && line && line.startsWith(`${name}: `));
  return line.slice(name.length + 2);
}

export function readTiniIndex(output: string) {
  const [record, ...extra] = output.trimEnd().split("\n\n");
  assert.ok(record && extra.length === 0);
  assert.equal(field(record, "Package"), "tini");
  assert.equal(field(record, "Version"), version);
  assert.equal(field(record, "Architecture"), architecture);
  assert.equal(field(record, "Filename"), `pool/universe/t/tini/${debName}`);
  const size = field(record, "Size");
  assert.match(size, /^[1-9][0-9]{0,6}$/);
  assert.ok(Number(size) <= packageLimit);
  const archiveSha256 = field(record, "SHA256");
  assert.match(archiveSha256, /^[a-f0-9]{64}$/);
  return { size: Number(size), archiveSha256 };
}

function sha256(bytes: Buffer) {
  return createHash("sha256").update(bytes).digest("hex");
}

function dpkgFormat(...extra: string[]) {
  const fields = ["Package", "Version", "Architecture", ...extra];
  return `--showformat=${fields.map((name) => `\${${name}}`).join("\\t")}\\n`;
}

async function packageBytes(path: string, kind: "archive" | "member" | "installed") {
  const status = await lstat(path);
  assert.ok(status.isFile() && status.size > 0 && status.size <= packageLimit);
  assert.equal(await realpath(path), path);
  if (kind !== "archive") assert.ok((status.mode & 0o100) !== 0 && (status.mode & 0o7022) === 0);
  if (kind === "installed") assert.ok(status.uid === 0 && status.gid === 0);
  const bytes = await readFile(path);
  assert.equal(bytes.length, status.size);
  return bytes;
}

export function parsePrivateMountInfo(text: string) {
  const records = text
    .trimEnd()
    .split("\n")
    .map((line) => {
      const fields = line.split(" ");
      const separator = fields.indexOf("-");
      assert.ok(separator >= 6 && fields.length === separator + 4);
      assert.ok(
        !fields
          .slice(6, separator)
          .some((field) => /^(?:shared|master|propagate_from):/.test(field)),
        "Mount propagation is not private",
      );
      return { path: fields[4], type: fields[separator + 1], source: fields[separator + 2] };
    });
  assert.ok(records.some(({ path }) => path === "/"));
  return records;
}

async function privateMountRecords() {
  return parsePrivateMountInfo(await readFile("/proc/self/mountinfo", "utf8"));
}

async function requirePrivateInstaller(controller: string) {
  assert.equal(process.platform, "linux");
  assert.equal(process.arch, "x64");
  assert.equal(process.getuid?.(), 0);
  assert.equal(process.geteuid?.(), 0);
  assert.deepEqual({ ...process.env }, systemEnv);
  assert.match(controller, /^[1-9]\d{0,8}$/);
  let pid = process.ppid;
  for (let depth = 0; depth < 32 && pid > 1; depth++) {
    const path = `/proc/${pid}`;
    const status = await readFile(`${path}/status`, "utf8");
    if (String(pid) === controller) {
      assert.match(status, /^Uid:[ \t]+([1-9]\d{0,8})[ \t]+\1[ \t]+\1[ \t]+\1$/m);
      assert.notEqual(await readlink(`${path}/ns/mnt`), await readlink("/proc/self/ns/mnt"));
      await privateMountRecords();
      const tmp = await lstat(stagingMount);
      assert.ok(tmp.isDirectory() && tmp.uid === 0);
      assert.equal(await realpath(stagingMount), stagingMount);
      return;
    }
    const parent = /^PPid:[ \t]+([1-9]\d{0,8})$/m.exec(status)?.[1];
    assert.ok(parent);
    pid = Number(parent);
  }
  throw new Error("Installer controller not present");
}

async function runPrivateInstall(controller: string, archiveSha256: string, size: string) {
  await requirePrivateInstaller(controller);
  assert.match(archiveSha256, /^[a-f0-9]{64}$/);
  assert.match(size, /^[1-9]\d{0,6}$/);
  const expectedSize = Number(size);
  assert.ok(expectedSize <= packageLimit);
  const chunks: Buffer[] = [];
  let received = 0;
  for await (const chunk of process.stdin) {
    assert.ok(Buffer.isBuffer(chunk));
    received += chunk.length;
    assert.ok(received <= expectedSize);
    chunks.push(chunk);
  }
  assert.equal(received, expectedSize);
  const archive = Buffer.concat(chunks, received);
  assert.equal(sha256(archive), archiveSha256);
  const rootCommand = (bin: string, args: string[], timeout: number) =>
    command(bin, args, { cwd: "/", env: systemEnv, timeout });
  // The host has no staging path to clean up if the controller is cancelled.
  await rootCommand(
    "/usr/bin/mount",
    [
      "-n",
      "--internal-only",
      "-t",
      "tmpfs",
      "-o",
      "nodev,nosuid,noexec,size=8m,mode=0700",
      stagingSource,
      stagingMount,
    ],
    10_000,
  );
  const deb = join(stagingMount, debName);
  try {
    assert.equal(
      (await privateMountRecords()).filter(
        (record) =>
          record.path === stagingMount &&
          record.type === "tmpfs" &&
          record.source === stagingSource,
      ).length,
      1,
    );
    const tmp = await lstat(stagingMount);
    assert.ok(tmp.isDirectory() && tmp.uid === 0 && tmp.gid === 0 && (tmp.mode & 0o7777) === 0o700);
    await writeFile(deb, archive, { flag: "wx", mode: 0o400 });
    const file = await lstat(deb);
    assert.ok(file.uid === 0 && file.gid === 0 && (file.mode & 0o7777) === 0o400);
    const retained = await packageBytes(deb, "archive");
    assert.equal(retained.length, expectedSize);
    assert.equal(sha256(retained), archiveSha256);
    await rootCommand("/usr/bin/dpkg", ["--install", "--", deb], 60_000);
  } finally {
    await rootCommand("/usr/bin/umount", ["-n", "--", stagingMount], 10_000);
  }
}

async function installVerifiedArchive(archive: Buffer, archiveSha256: string) {
  await privileged(
    "/usr/bin/unshare",
    [
      "--mount",
      "--propagation",
      "private",
      "--fork",
      "--kill-child",
      process.execPath,
      import.meta.filename,
      privateInstallMode,
      String(process.pid),
      archiveSha256,
      String(archive.length),
    ],
    100,
    { input: archive },
  );
}

async function installTini() {
  stage = "ubuntu-index";
  const os = await readFile("/etc/os-release", "utf8");
  for (const line of ["ID=ubuntu", 'VERSION_ID="24.04"', "VERSION_CODENAME=noble"])
    assert.ok(os.split("\n").includes(line));
  const scratch = await mkdtemp("/tmp/fortipi-tini-");
  try {
    const source = join(scratch, "noble.list");
    const config = join(scratch, "apt.conf");
    const lists = join(scratch, "lists");
    const archives = join(scratch, "archives");
    const extract = join(scratch, "extracted");
    await Promise.all([lists, archives, extract].map((path) => mkdir(path)));
    await writeFile(
      source,
      "deb [arch=amd64 signed-by=/usr/share/keyrings/ubuntu-archive-keyring.gpg] https://archive.ubuntu.com/ubuntu noble universe\n",
      { flag: "wx" },
    );
    // APT authenticates a fresh index without runner sources, hooks, dpkg status or package caches.
    await writeFile(
      config,
      `Dir::Etc::main "/dev/null";
Dir::Etc::parts "-";
Dir::Etc::sourcelist "${source}";
Dir::Etc::sourceparts "-";
Dir::Etc::preferences "/dev/null";
Dir::Etc::preferencesparts "-";
Dir::State::lists "${lists}";
Dir::State::status "/dev/null";
Dir::Cache::archives "${archives}";
Dir::Cache::pkgcache "";
Dir::Cache::srcpkgcache "";
APT::Architecture "amd64";
APT::Get::AllowUnauthenticated "false";
APT::Update::Error-Mode "any";
Acquire::AllowInsecureRepositories "false";
Acquire::AllowWeakRepositories "false";
Acquire::AllowDowngradeToInsecureRepositories "false";
Acquire::Check-Valid-Until "true";
Acquire::Languages "none";
Acquire::https::AllowRedirect "false";
Acquire::https::Timeout "30";
`,
      { flag: "wx" },
    );
    const apt = (bin: "apt-get" | "apt-cache", ...args: string[]) =>
      command(`/usr/bin/${bin}`, args, {
        cwd: scratch,
        env: { ...systemEnv, APT_CONFIG: config },
        timeout: 120_000,
      });
    await apt("apt-get", "update");
    const release = await readFile(
      join(lists, "archive.ubuntu.com_ubuntu_dists_noble_InRelease"),
      "utf8",
    );
    assert.equal(field(release, "Origin"), "Ubuntu");
    assert.equal(field(release, "Suite"), "noble");
    assert.equal(field(release, "Codename"), "noble");
    const { size, archiveSha256 } = readTiniIndex(
      (await apt("apt-cache", "show", packageQuery)).stdout,
    );

    stage = "tini-archive";
    await apt("apt-get", "download", `${packageQuery}=${version}`);
    const deb = join(scratch, debName);
    const archive = await packageBytes(deb, "archive");
    assert.equal(archive.length, size);
    assert.equal(sha256(archive), archiveSha256);
    const dpkgOptions = { cwd: scratch, env: systemEnv, timeout: 15_000 };
    const identity = `tini\t${version}\t${architecture}`;
    assert.equal(
      (await command("/usr/bin/dpkg-deb", ["--show", dpkgFormat(), deb], dpkgOptions)).stdout,
      `${identity}\n`,
    );
    await command("/usr/bin/dpkg-deb", ["--extract", deb, extract], dpkgOptions);
    const member = await packageBytes(`${extract}${installedTini}`, "member");

    stage = "tini-install";
    await installVerifiedArchive(archive, archiveSha256);
    assert.equal(
      (
        await command(
          "/usr/bin/dpkg-query",
          ["--show", dpkgFormat("Status"), packageQuery],
          dpkgOptions,
        )
      ).stdout,
      `${identity}\tinstall ok installed\n`,
    );
    const { stdout: owner } = await command(
      "/usr/bin/dpkg-query",
      ["--search", "--", installedTini],
      dpkgOptions,
    );
    assert.ok(
      owner === `tini: ${installedTini}\n` || owner === `${packageQuery}: ${installedTini}\n`,
    );
    const executable = await packageBytes(installedTini, "installed");
    assert.ok(executable.equals(member));
    return { version, architecture, archiveSha256, executableSha256: sha256(executable) };
  } finally {
    await rm(scratch, { recursive: true, force: true });
  }
}

const fixtureReceipt = {
  schemaVersion: 1,
  outcome: "pass",
  componentOnly: true,
  distinctNetworkAndMountNamespaces: true,
  adoptedChildReapedWhileProbeLive: true,
  defaultHttpsPort: true,
  actualOwnedWorkerd: true,
  untrustedCaRefused: true,
  exactFixtureLeaf: true,
  configuredFreePolicy: true,
  sdkHttpsAndWssSameLogicalDeployment: true,
  scopedClientOutsideConversationDenied: true,
  computerGenesisReadBack: true,
  nativeScopedRegistrationAndIdleLedger: true,
  toolJobs: 0,
  reapedDisposablePidNamespace: true,
} as const;

export function readFixtureReceipt(stdout: string, stderr: string) {
  // The pinned fixture emits this one canonical line only after its namespace cleanup.
  // Byte equality also rejects duplicate keys and extra records.
  assert.equal(stderr, "");
  assert.equal(stdout, `${JSON.stringify(fixtureReceipt)}\n`);
  return JSON.parse(stdout) as typeof fixtureReceipt;
}

async function main() {
  const args = process.argv.slice(2);
  if (args[0] === privateInstallMode) {
    stage = "private-tini-install";
    const [, controller, archiveSha256, size] = args;
    assert.ok(args.length === 4 && controller && archiveSha256 && size);
    await runPrivateInstall(controller, archiveSha256, size);
    return;
  }
  assert.ok(args.length === 0 || (args.length === 1 && args[0] === "check-source"));
  await checkSource();
  if (args.length === 1) return;
  process.umask(0o077);
  const tini = await installTini();
  stage = "namespace";
  // The live nonroot controller remains outside both namespaces. The reviewed fixture owns
  // the inner PID namespace, drops privileges below Tini and joins before reporting success.
  const { stdout, stderr } = await privileged(
    "/usr/bin/unshare",
    [
      "--net",
      "--mount",
      "--fork",
      "--kill-child",
      process.execPath,
      fixture,
      "namespace",
      String(process.pid),
    ],
    300,
    { maxBuffer: 2_048 },
  );
  stage = "receipt";
  const result = readFixtureReceipt(stdout, stderr);
  process.stdout.write(`${JSON.stringify({ ...result, tini })}\n`);
}

if (import.meta.main) {
  try {
    await main();
  } catch {
    process.stderr.write(`Hosted operated origin proof refused: ${stage}\n`);
    process.exitCode = 1;
  }
}
