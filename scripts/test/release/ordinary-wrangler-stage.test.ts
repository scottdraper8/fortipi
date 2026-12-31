import assert from "node:assert/strict";
import {
  chmod,
  lstat,
  mkdir,
  mkdtemp,
  readdir,
  readFile,
  realpath,
  rename,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { type TestContext, test } from "node:test";
import {
  type PreparedVerifier,
  stageInstalledOrdinaryProviderConfig,
} from "../../live-device-installation.ts";
import { stageOrdinaryWranglerConfig } from "../../ordinary-wrangler-stage.ts";
import { canonicalJson, sha256 } from "../../verify-release-gates.ts";

const version = "11111111-2222-3333-4444-555555555555";
const originalNames = ["assets", "prepare-receipt.json", "wrangler.json"];
const refused = { message: "Ordinary Worker effective input staging refused" };
const posix = { skip: process.getuid === undefined && "requires POSIX private staging" };

async function fixture(t: TestContext) {
  const temp = await mkdtemp(join(await realpath(tmpdir()), "fortipi-ordinary-stage-"));
  t.after(() => rm(temp, { recursive: true, force: true }));
  const preparedDirectory = join(temp, "prepared");
  await mkdir(preparedDirectory, { mode: 0o700 });
  const entry = join(preparedDirectory, "assets/worker/index.js");
  await mkdir(dirname(entry), { recursive: true, mode: 0o700 });
  const entryText = "export default { fetch: () => new Response('fixture') };\n";
  await writeFile(entry, entryText, { mode: 0o600 });
  const receipt = join(preparedDirectory, "prepare-receipt.json");
  const receiptText = `${canonicalJson({ schemaVersion: 1, sourceCommit: "f".repeat(40) })}\n`;
  await writeFile(receipt, receiptText, { mode: 0o600 });
  const config = join(preparedDirectory, "wrangler.json");
  const configObject = {
    name: "fixture-worker",
    main: "./assets/worker/index.js",
    workers_dev: true,
    migrations: [{ tag: "v1", new_sqlite_classes: ["ControlPlane"] }],
    durable_objects: { bindings: [{ name: "CONTROL_PLANE", class_name: "ControlPlane" }] },
    vars: { FORTIPI_CONFIG: { version: 1 } },
  };
  const configText = `${canonicalJson(configObject)}\n`;
  await writeFile(config, configText, { mode: 0o600 });
  const input = {
    preparedDirectory,
    preparedSha256: sha256(configText),
    prepareReceiptSha256: sha256(receiptText),
    workerEntrySha256: sha256(entryText),
    priorVersionId: version,
    workerName: configObject.name,
    priorVersion: {
      id: version,
      resources: { bindings: [{ name: "FORTIPI_ADMIN_TOKEN", type: "secret_text" }] },
    },
    requireModelOAuthKey: false,
  };
  const effective = join(preparedDirectory, "wrangler.ordinary.json");
  return { temp, input, entry, receipt, config, effective, configObject };
}

test("an arbitrary verifier cannot mint an installed staging capability", async () => {
  let callbacks = 0;
  const fail = async () => {
    callbacks++;
    throw new Error("Untrusted callback entered");
  };
  const impostor: PreparedVerifier = {
    candidateSha256: "a".repeat(64),
    preparedDirectory: "/synthetic-prepared",
    targetSha256: "b".repeat(64),
    read: fail,
    readWorkerFiles: fail,
  };
  await assert.rejects(stageInstalledOrdinaryProviderConfig(impostor, version, {}), {
    message: "Verified installed preparation required",
  });
  assert.equal(callbacks, 0);
});

test(
  "stage preserves exact ordinary files and keeps the relative main beside the effective config",
  posix,
  async (t) => {
    const f = await fixture(t);
    const paths = [f.config, f.receipt, f.entry];
    const originals = await Promise.all(paths.map((path) => readFile(path)));
    const before = await Promise.all(paths.map((path) => lstat(path)));
    const staged = await stageOrdinaryWranglerConfig(f.input);
    assert.equal(staged.effectiveConfig, f.effective);
    assert.equal(staged.preparedSha256, f.input.preparedSha256);
    const bytes = await readFile(staged.effectiveConfig);
    assert.equal(sha256(bytes), staged.effectiveSha256);
    assert.equal(
      bytes.toString(),
      `${canonicalJson({ ...f.configObject, secrets: { required: ["FORTIPI_ADMIN_TOKEN"] } })}\n`,
    );
    assert.equal(resolve(dirname(staged.effectiveConfig), f.configObject.main), f.entry);
    const stat = await lstat(staged.effectiveConfig);
    assert.equal(stat.mode & 0o7777, 0o600);
    assert.equal(stat.nlink, 1);
    assert.equal(stat.uid, process.getuid?.());
    await staged.verifyStaged();
    assert.deepEqual(await Promise.all(paths.map((path) => readFile(path))), originals);
    const after = await Promise.all(paths.map((path) => lstat(path)));
    assert.deepEqual(
      after.map(({ ino, mode, mtimeMs }) => [ino, mode, mtimeMs]),
      before.map(({ ino, mode, mtimeMs }) => [ino, mode, mtimeMs]),
    );
  },
);

test(
  "bad pins, unsafe location and incompatible ordinary inputs refuse before staging",
  posix,
  async (t) => {
    const f = await fixture(t);
    for (const changed of [
      { preparedSha256: "b".repeat(64) },
      { prepareReceiptSha256: "b".repeat(64) },
      { workerEntrySha256: "b".repeat(64) },
      { workerName: "different-worker" },
      { requireModelOAuthKey: true },
      { preparedDirectory: join(f.input.preparedDirectory, "assets") },
    ]) {
      await assert.rejects(stageOrdinaryWranglerConfig({ ...f.input, ...changed }), refused);
      assert.deepEqual((await readdir(f.input.preparedDirectory)).sort(), originalNames);
    }
    const linked = join(f.temp, "alias");
    await symlink(f.input.preparedDirectory, linked);
    await assert.rejects(
      stageOrdinaryWranglerConfig({ ...f.input, preparedDirectory: linked }),
      refused,
    );
    await chmod(dirname(f.entry), 0o772);
    await assert.rejects(stageOrdinaryWranglerConfig(f.input), refused);
    assert.deepEqual((await readdir(f.input.preparedDirectory)).sort(), originalNames);
  },
);

test("exclusive staging admits one writer and does not reopen the output", posix, async (t) => {
  const f = await fixture(t);
  const results = await Promise.allSettled([
    stageOrdinaryWranglerConfig(f.input),
    stageOrdinaryWranglerConfig(f.input),
  ]);
  const successes = results.filter((result) => result.status === "fulfilled");
  assert.equal(successes.length, 1);
  await successes[0]?.value.verifyStaged();
  const before = await lstat(f.effective);
  const bytes = await readFile(f.effective);
  await assert.rejects(stageOrdinaryWranglerConfig(f.input), refused);
  assert.equal((await lstat(f.effective)).ino, before.ino);
  assert.deepEqual(await readFile(f.effective), bytes);
});

test(
  "readback rejects tampered, linked, or replaced files including identical bytes",
  posix,
  async (t) => {
    for (const affected of ["config", "receipt", "entry", "effective", "mode", "root"] as const) {
      const f = await fixture(t);
      const staged = await stageOrdinaryWranglerConfig(f.input);
      if (affected === "root") {
        await rename(f.input.preparedDirectory, join(f.temp, "moved"));
      } else if (affected === "mode") {
        await chmod(f.effective, 0o644);
      } else if (affected === "effective") {
        const original = await readFile(f.effective);
        await rename(f.effective, join(f.temp, "renamed"));
        await writeFile(f.effective, original, { mode: 0o600 });
      } else if (affected === "entry") {
        await rename(f.entry, join(f.temp, "entry"));
        await symlink(join(f.temp, "entry"), f.entry);
      } else {
        await writeFile(f[affected], "synthetic changed bytes");
      }
      await assert.rejects(staged.verifyStaged(), refused);
    }
  },
);
