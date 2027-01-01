import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  chmod,
  link,
  lstat,
  mkdir,
  mkdtemp,
  realpath,
  rename,
  rm,
  symlink,
  truncate,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { type TestContext, test } from "node:test";
import { verifyRegistryCliInstalledBytes } from "../../registry-cli-installed-bytes.ts";

const root = "node_modules/@fixture/fortipi-cli";
const bundle = `${root}/node_modules/embedded`;
const cut = "node_modules/omitted";
const upstream = "node_modules/@fixture/platform-x64";
const upstreamManifest = `${upstream}/package.json`;
const manifest = `${root}/package.json`;
const nestedManifest = `${bundle}/package.json`;
const data = `${root}/data/record.txt`;
const empty = `${bundle}/empty.txt`;
const discoveryPath = "package-lock.json";
const hiddenPath = "node_modules/.package-lock.json";
const version = "1.0.0";
const sha256 = (value: string) => createHash("sha256").update(value).digest("hex");
const encode = (value: unknown) => `${JSON.stringify(value)}\n`;
const text = `${"a".repeat(64 * 1024)}z`;
const files = [
  [manifest, '{"name":"@fixture/fortipi-cli","version":"1.0.0"}', root, 0o644],
  [nestedManifest, '{"name":"embedded","version":"1.0.0"}', bundle, 0o644],
  [data, text, root, 0o640],
  [empty, "", bundle, 0o600],
] as const;

type Input = Parameters<typeof verifyRegistryCliInstalledBytes>[0];

async function fixture(t: TestContext, includeUpstream = false) {
  const scratch = await mkdtemp(join(await realpath(tmpdir()), "fortipi-installed-bytes-"));
  t.after(() => rm(scratch, { recursive: true, force: true }));
  const directory = join(scratch, "project");
  await mkdir(directory, { mode: 0o700 });
  const at = (path: string) => join(directory, path);
  const archive = (name: string) => ({
    name,
    version,
    locator: `https://example.invalid/${name}.tgz`,
    sha256: sha256(name),
    integrity: `sha512-${createHash("sha512").update(name).digest("base64")}`,
  });
  const cliArchive = archive("@fixture/fortipi-cli");
  const omittedArchive = archive("omitted");
  const platformArchive = archive("@fixture/platform-x64");
  const platformRecord = { kind: "external", path: upstream, archive: platformArchive } as const;
  const platformManifest = '{"name":"@fixture/platform-x64","version":"1.0.0"}';
  const treeFiles = includeUpstream
    ? [...files, [upstreamManifest, platformManifest, upstream, 0o644] as const]
    : files;
  const dependency = (original: ReturnType<typeof archive>) => ({
    resolved: original.locator,
    integrity: original.integrity,
    version,
  });
  const external = { kind: "external", path: root, archive: cliArchive } as const;
  const embedded = {
    kind: "bundled",
    path: bundle,
    name: "embedded",
    version,
    ownerAddress: root,
    bundlePath: "node_modules/embedded",
  } as const;
  const omitted = { kind: "external", path: cut, archive: omittedArchive } as const;
  const retainedPackages = {
    [root]: dependency(cliArchive),
    [bundle]: { version, inBundle: true },
    ...(includeUpstream ? { [upstream]: dependency(platformArchive) } : {}),
  };
  const roots = { [cliArchive.name]: version };
  const top = { lockfileVersion: 3, name: "project", requires: true };
  const discovery = encode({
    ...top,
    packages: {
      "": { dependencies: roots },
      ...retainedPackages,
      [cut]: { ...dependency(omittedArchive), optional: true, os: ["freebsd"] },
    },
  });
  const hidden = { ...top, packages: retainedPackages };
  const lockSha256 = sha256(discovery);
  const custody = {
    candidateSha256: sha256("candidate"),
    closureSha256: sha256("closure"),
    sourceCommit: "a".repeat(40),
    lockSha256,
    rootAddress: root,
  };
  const context = (original: ReturnType<typeof archive>, manifestSha256?: string) => {
    const { name, integrity } = original;
    const id = `${name}@${version}`;
    return {
      kind: "context",
      context: id,
      archive: {
        id,
        name,
        version,
        integrity,
        archiveSha256: original.sha256,
        manifestSha256: manifestSha256 ?? sha256(id),
        externalNative: false,
      },
    } as const;
  };
  const platformBinding = context(platformArchive, sha256(platformManifest));
  // Closed original projection and admitted lock view are synthetic inputs, not built from disk.
  const input: Input = {
    plan: {
      ...custody,
      profile: { os: "linux", cpu: "x64", libc: "glibc" },
      retained: [
        { address: external, binding: { kind: "owned", sourceName: "fortipi-cli" } },
        { address: embedded, binding: context(archive("embedded")) },
        ...(includeUpstream ? [{ address: platformRecord, binding: platformBinding }] : []),
      ],
      lockOnly: [{ address: omitted, binding: context(omittedArchive) }],
      cuts: [],
    },
    expected: Object.freeze({
      ...custody,
      runtimeLockSha256: sha256("source lock"),
      runtimeReviewSha256: sha256("review"),
      archives: Object.freeze({
        [root]: Object.freeze({
          name: cliArchive.name,
          version,
          sha256: cliArchive.sha256,
          integrity: cliArchive.integrity,
          kind: "owned" as const,
          sourceName: "fortipi-cli",
          manifestSha256: sha256(files[0][1]),
        }),
        ...(includeUpstream
          ? {
              [upstream]: Object.freeze({
                name: platformArchive.name,
                version,
                sha256: platformArchive.sha256,
                integrity: platformArchive.integrity,
                kind: "upstream" as const,
                sourceName: "fortipi-cli",
                manifestSha256: platformBinding.archive.manifestSha256,
                context: platformBinding.context,
                archiveId: platformBinding.archive.id,
              }),
            }
          : {}),
      }),
      members: Object.freeze(
        Object.fromEntries(
          treeFiles.map(([path, value, packageAddress]) => [
            path,
            Object.freeze({
              path,
              packageAddress,
              archiveAddress: path === upstreamManifest ? upstream : root,
              archivePath: path.slice((path === upstreamManifest ? upstream : root).length + 1),
              size: Buffer.byteLength(value),
              sha256: sha256(value),
              mode: 0o644,
            }),
          ]),
        ),
      ),
    }),
    inspection: {
      directory,
      lockSha256,
      addresses: [omitted, embedded, external, ...(includeUpstream ? [platformRecord] : [])],
      roots,
      readArchive: async () => {
        throw new Error("No archive reads during installed verification");
      },
    },
  };
  for (const [path, value, , mode] of treeFiles) {
    await mkdir(dirname(at(path)), { recursive: true, mode: 0o755 });
    await writeFile(at(path), value);
    await chmod(at(path), mode);
  }
  await writeFile(at("package.json"), encode({ dependencies: roots }), { mode: 0o600 });
  await writeFile(at(discoveryPath), discovery);
  await writeFile(at(hiddenPath), encode(hidden));
  await chmod(at(discoveryPath), 0o600);
  await chmod(at(hiddenPath), 0o644);
  return {
    at,
    scratch,
    input,
    verify: () => verifyRegistryCliInstalledBytes(input),
    discovery,
    hidden,
    omittedArchive,
  };
}

test("reports only the closed installed file set, preserving original attribution and unnormalized modes", async (t) => {
  const { verify, discovery, hidden, input } = await fixture(t);
  const result = await verify();
  assert.deepEqual(
    Object.keys(result.members).sort(),
    [manifest, nestedManifest, data, empty].sort(),
  );
  for (const [path, contents, packageAddress, observedMode] of files) {
    const member = result.members[path];
    assert.deepEqual(member, {
      path,
      size: Buffer.byteLength(contents),
      sha256: sha256(contents),
      mode: 0o644,
      observedMode,
      archiveAddress: root,
      packageAddress,
      archivePath: path.slice(root.length + 1),
    });
    assert.notEqual(member, input.expected.members[path]);
    assert.ok(Object.isFrozen(member));
  }
  assert.equal(result.candidateSha256, input.plan.candidateSha256);
  assert.equal(result.lockSha256, sha256(discovery));
  assert.equal(result.hiddenLockSha256, sha256(encode(hidden)));
  assert.deepEqual(result.discoveryLock, {
    size: Buffer.byteLength(discovery),
    observedMode: 0o600,
  });
  assert.deepEqual(result.hiddenLock, {
    size: Buffer.byteLength(encode(hidden)),
    observedMode: 0o644,
  });
  assert.equal(result.retainedCount, 2);
  assert.equal(result.lockOnlyCount, 1);
  assert.ok(Object.isFrozen(result) && Object.isFrozen(result.members));
  const serialized = JSON.stringify(result);
  assert.ok(
    !serialized.includes(input.inspection.directory) && !serialized.includes("a".repeat(128)),
  );
});

test("requires the original physical root lock and the exact hidden placement under node_modules", async (t) => {
  await t.test(
    "rejects a semantically identical replacement for the discovery bytes",
    async (t) => {
      const { at, verify, discovery } = await fixture(t);
      await writeFile(at(discoveryPath), `${discovery}\n`);
      await assert.rejects(verify, /Discovery npm lock digest differs/);
    },
  );
  await t.test("rejects a retained record replacement and a lock-only row", async (t) => {
    const { at, verify, hidden, omittedArchive } = await fixture(t);
    await writeFile(
      at(hiddenPath),
      encode({
        ...hidden,
        packages: {
          ...hidden.packages,
          [bundle]: { version, inBundle: false },
        },
      }),
    );
    await assert.rejects(verify, /Retained hidden npm record differs/);
    await writeFile(
      at(hiddenPath),
      encode({
        ...hidden,
        packages: {
          ...hidden.packages,
          [cut]: { version, resolved: omittedArchive.locator, integrity: omittedArchive.integrity },
        },
      }),
    );
    await assert.rejects(verify, /Unexpected lock-only hidden npm record/);
  });
  await t.test("refuses an absent discovery lock or a relocated hidden lock", async (t) => {
    const { at, verify } = await fixture(t);
    await rename(at(hiddenPath), at(`${root}/.package-lock.json`));
    await assert.rejects(verify, /Missing registry CLI installed entry/);
    await rm(at(discoveryPath));
    await assert.rejects(verify, /Missing registry CLI installed entry/);
  });
  await t.test("refuses excessive lock bytes before parsing", async (t) => {
    const { at, verify } = await fixture(t);
    await truncate(at(hiddenPath), 16 * 1024 * 1024 + 1);
    await assert.rejects(verify, /file size differs or exceeds bound/);
  });
});

test("joins the independent plan, expected projection and actual inspection view", async (t) => {
  const { input } = await fixture(t);
  const { expected, inspection, plan } = input;
  const [first, ...rest] = inspection.addresses;
  assert.ok(first?.kind === "external");
  for (const [change, error] of [
    [
      { expected: { ...expected, candidateSha256: sha256("different candidate") } },
      /plan identity/,
    ],
    [{ plan: { ...plan, rootAddress: bundle } }, /plan identity/],
    [{ inspection: { ...inspection, lockSha256: sha256("other lock") } }, /plan identity/],
    [{ inspection: { ...inspection, roots: {} } }, /inspection root/],
    [{ inspection: { ...inspection, addresses: rest } }, /address coverage/],
    [
      {
        inspection: {
          ...inspection,
          addresses: [
            { ...first, archive: { ...first.archive, sha256: sha256("other archive") } },
            ...rest,
          ],
        },
      },
      /inspection address differs/,
    ],
    [{ expected: { ...expected, archives: {} } }, /archive attribution/],
  ] as const) {
    await assert.rejects(() => verifyRegistryCliInstalledBytes({ ...input, ...change }), error);
  }
});

test("requires the original runtime context for a retained upstream archive", async (t) => {
  const { input, verify } = await fixture(t, true);
  const result = await verify();
  assert.equal(result.members[upstreamManifest]?.archiveAddress, upstream);
  const original = input.expected.archives[upstream];
  assert.ok(original?.kind === "upstream");
  const expected = {
    ...input.expected,
    archives: { ...input.expected.archives, [upstream]: { ...original, context: "foreign" } },
  };
  await assert.rejects(
    () => verifyRegistryCliInstalledBytes({ ...input, expected }),
    /expected archive attribution differs/,
  );
});

test("rejects file size and full-stream digest divergence, including zero-length expectations", async (t) => {
  const { at, verify } = await fixture(t);
  await writeFile(at(data), `${text.slice(0, -1)}y`);
  await assert.rejects(verify, /file digest differs/);
  await truncate(at(data), text.length - 1);
  await assert.rejects(verify, /file size differs/);
  await writeFile(at(data), text);
  await writeFile(at(empty), "x");
  await assert.rejects(verify, /file size differs/);
});

test("rejects unexpected or missing names without reporting claimant data", async (t) => {
  const missing = /Missing registry CLI installed entry/;
  const extra = /Unexpected registry CLI installed entry/;
  for (const [description, path, mutate, error] of [
    [
      "extra file",
      `${root}/unrecognized-canary.txt`,
      (path: string) => writeFile(path, "CANARY CONTENT"),
      extra,
    ],
    ["extra empty directory", `${bundle}/unrecognized-canary`, mkdir, extra],
    ["extra project root directory", "unrecognized-canary", mkdir, extra],
    ["lock-only directory", cut, mkdir, extra],
    ["root bin directory", "node_modules/.bin", mkdir, extra],
    ["nested bin directory", `${bundle}/.bin`, mkdir, extra],
    [
      "second hidden lock",
      `${bundle}/.package-lock.json`,
      (path: string) => writeFile(path, "CANARY CONTENT"),
      extra,
    ],
    ["omitted file", empty, rm, missing],
    ["omitted directory", `${root}/data`, (path: string) => rm(path, { recursive: true }), missing],
  ] as const) {
    await t.test(description, async (t) => {
      const { at, verify } = await fixture(t);
      await mutate(at(path));
      await assert.rejects(
        verify,
        (failure: unknown) =>
          failure instanceof Error &&
          error.test(failure.message) &&
          !/canary/i.test(failure.message),
      );
    });
  }
  await t.test("refuses case drift even on a case-insensitive volume", async (t) => {
    const { at, verify } = await fixture(t);
    await rename(at(discoveryPath), at("rename-tmp"));
    await rename(at("rename-tmp"), at("PACKAGE-LOCK.JSON"));
    await assert.rejects(verify, extra);
  });
});

test("refuses unsafe physical modes for members, locks and traversed directories", async (t) => {
  const { at, verify } = await fixture(t);
  for (const [path, mode, reset, error] of [
    [data, 0o664, 0o640, /unsafe.*file mode/i],
    [manifest, 0o1644, 0o644, /unsafe.*file mode/i],
    [hiddenPath, 0o646, 0o644, /unsafe.*file mode/i],
    [discoveryPath, 0o660, 0o600, /unsafe.*file mode/i],
    [dirname(data), 0o775, 0o755, /directory type, device or mode/],
    ["", 0o750, 0o700, /not private and canonical/],
  ] as const) {
    await chmod(at(path), mode);
    assert.equal((await lstat(at(path))).mode & 0o7777, mode, "Expected observed fixture mode");
    await assert.rejects(verify, error);
    await chmod(at(path), reset);
  }
  await verify();
});

test("refuses links, special entries and parent aliases in the synthetic hierarchy", async (t) => {
  const invalidFile = /file type, link count or device/;
  await t.test("same-byte symlink and hardlink", async (t) => {
    const { at, scratch, verify } = await fixture(t);
    const target = join(scratch, "outside.txt");
    await rename(at(data), target);
    await symlink(target, at(data));
    await assert.rejects(verify, invalidFile);
    await rm(at(data));
    await link(target, at(data));
    await assert.rejects(verify, invalidFile);
  });
  await t.test("symlinked discovery and hidden locks", async (t) => {
    const { at, scratch, verify } = await fixture(t);
    for (const path of [discoveryPath, hiddenPath]) {
      const target = join(scratch, "outside-lock");
      await rename(at(path), target);
      await symlink(target, at(path));
      await assert.rejects(verify, invalidFile);
      await rm(at(path));
      await rename(target, at(path));
    }
  });
  await t.test("FIFO at an expected zero-byte file never blocks on a read", async (t) => {
    const { at, verify } = await fixture(t);
    await rm(at(empty));
    execFileSync("/usr/bin/mkfifo", [at(empty)]);
    await assert.rejects(verify, invalidFile);
  });
  await t.test("moved package directory cannot be read through an alias", async (t) => {
    const { at, scratch, verify } = await fixture(t);
    const target = join(scratch, "moved-package");
    await rename(at(root), target);
    await symlink(target, at(root));
    await assert.rejects(verify, /directory type, device or mode/);
  });
  await t.test("alias in an inspection path ancestor", async (t) => {
    const { scratch, input } = await fixture(t);
    const alias = join(scratch, "alias");
    await symlink(scratch, alias);
    await assert.rejects(
      () =>
        verifyRegistryCliInstalledBytes({
          ...input,
          inspection: {
            ...input.inspection,
            directory: join(alias, "project"),
          },
        }),
      /inspection directory alias/,
    );
  });
});
