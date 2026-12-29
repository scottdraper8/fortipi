import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { chmod, lstat, mkdir, readdir, symlink, writeFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { create } from "tar";
import { repository } from "../../build-workspaces.ts";
import type { CurrentDeviceJobContext } from "../../device-phase-artifacts.ts";
import * as release from "../../prepare-release.ts";
import { releaseOperationConfirmation } from "../../release-operation-confirmation.ts";
import * as gates from "../../verify-release-gates.ts";
import { discard, fixtureEnvironment, temporary } from "./fixtures.ts";
import { fixturePreparation } from "./prepared-fixture.ts";

const { canonicalJson, inventory, object, readJson, regularBytes, saveJson, sha256, sha512 } =
  gates;
const controlled = "--controlled-ordinary-phase-install";
const witness = "ordinary provider A then B prepare from the validated install";
const checkoutCli = resolve(repository, "packages/fortipi-cli");
const fileLimit = 1024 * 1024;
const missing = { code: "ENOENT" };

async function seal(directory: string) {
  for (const entry of await readdir(directory, { withFileTypes: true })) {
    const path = resolve(directory, entry.name);
    if (entry.isDirectory()) await seal(path);
    else await chmod(path, entry.name === "bin.js" ? 0o500 : 0o400);
  }
  await chmod(directory, 0o500);
}

async function phaseFixture(scratch: string, account: string) {
  const directory = resolve(scratch, "installation");
  const consumer = resolve(directory, "consumer");
  const modules = resolve(consumer, "node_modules");
  const cliRoot = resolve(modules, "@release-fixture/fortipi-cli");
  const cliBin = resolve(cliRoot, "dist/bin.js");
  await mkdir(cliRoot, { recursive: true, mode: 0o700 });

  // Resolve only the compiled CLI's fixed bare imports and runtime probe tooling
  // from the frozen checkout dependencies, outside the private install inventory.
  for (const name of ["ajv", "fortipi-contract", "@earendil-works/pi-ai", "wrangler"]) {
    const link = resolve(scratch, "node_modules", name);
    await mkdir(dirname(link), { recursive: true, mode: 0o700 });
    await symlink(resolve(checkoutCli, "node_modules", name), link, "dir");
  }
  const { c, target, mod, operatorPath } = await fixturePreparation(cliRoot, directory, account);
  // Add the fixed command-entry closure to the shared bounded asset-verifier fixture.
  for (const name of [
    "admin",
    "argv",
    "bin",
    "credentials",
    "deployment",
    "index",
    "initialization",
    "interaction",
    "model-auth",
    "models",
    "secret-input",
    "setup",
    "tui",
  ]) {
    const member = `dist/${name}.js`;
    const bytes = await regularBytes(resolve(checkoutCli, member), fileLimit);
    await writeFile(resolve(cliRoot, member), bytes, { flag: "wx", mode: 0o600 });
  }
  const prepared = resolve(directory, "target-prepared");
  await mod.prepare(operatorPath, prepared);

  const payload = resolve(scratch, "candidate");
  const wrangler = object(await readJson(resolve(checkoutCli, "package.json"))).dependencies;
  for (const pkg of c.packages) {
    const root = resolve(modules, pkg.name);
    const cli = root === cliRoot;
    if (!cli) {
      await mkdir(root, { mode: 0o700 });
      await writeFile(resolve(root, "index.js"), "export const fixture = true;\n");
    }
    await saveJson(resolve(root, "package.json"), {
      name: pkg.name,
      version: pkg.version,
      type: "module",
      ...(cli
        ? {
            main: "./dist/index.js",
            bin: { fortipi: "dist/bin.js" },
            dependencies: { wrangler: object(wrangler).wrangler },
          }
        : { exports: { ".": "./index.js", "./browser": "./index.js", "./node": "./index.js" } }),
    });
    await seal(root);
    pkg.entries = await inventory(root);
    const archive = resolve(payload, pkg.tarball);
    await mkdir(dirname(archive), { recursive: true, mode: 0o700 });
    await create(
      { cwd: root, file: archive, prefix: "package", gzip: true },
      pkg.entries.map(({ path }) => path),
    );
    const bytes = await regularBytes(archive, fileLimit);
    pkg.sha256 = sha256(bytes);
    pkg.integrity = sha512(bytes);
  }
  await chmod(dirname(cliRoot), 0o500);
  await chmod(modules, 0o500);
  await saveJson(resolve(payload, "sbom.json"), {});
  await mkdir(resolve(payload, "image"));
  await writeFile(resolve(payload, "image/sources-and-notices.tar"), "synthetic source delivery\n");
  c.files = await inventory(payload);
  const candidatePath = resolve(payload, "candidate.json");
  const candidateSha256 = await saveJson(candidatePath, c);
  const descriptor = {
    schemaVersion: 1,
    candidatePath,
    candidateSha256,
    cliBin,
    directory,
    consumer,
    prepared,
    target,
  };
  const installationPath = resolve(directory, "installation.json");
  await saveJson(installationPath, descriptor);
  return { c, descriptor, installationPath, mod };
}

if (!process.argv.includes(controlled)) {
  test(witness, {
    skip: process.platform === "win32" ? "requires Unix install custody" : false,
  }, async () => {
    const { stdout } = await promisify(execFile)(
      process.execPath,
      [
        "--experimental-test-module-mocks",
        "--test-reporter=tap",
        fileURLToPath(import.meta.url),
        controlled,
      ],
      { cwd: repository, env: release.childEnvironment(), timeout: 45_000, maxBuffer: 32_768 },
    );
    assert.ok(stdout.split("\n").includes(`ok 1 - ${witness}`));
  });
} else {
  test(witness, async (t) => {
    const scratch = await temporary("fortipi-ordinary-phase-");
    t.after(() => discard(scratch));
    const account = "1".repeat(32);
    const currentJob = resolve(scratch, "current-job.json");
    fixtureEnvironment(t, {
      FORTIPI_CURRENT_DEVICE_JOB_PATH: currentJob,
      GITHUB_RUN_ID: "21",
      GITHUB_RUN_ATTEMPT: "1",
      CLOUDFLARE_ACCOUNT_ID: account,
      CLOUDFLARE_API_TOKEN: "synthetic-phase-provider-token",
    });
    const { c, descriptor, installationPath, mod } = await phaseFixture(scratch, account);
    const { directory, consumer, cliBin, candidatePath, candidateSha256 } = descriptor;
    const context: CurrentDeviceJobContext = {
      job: "initial",
      runId: 21,
      runAttempt: 1,
      repository: gates.REPOSITORY,
      repositoryId: gates.REPOSITORY_ID,
      sourceCommit: c.sourceCommit,
      ref: "refs/heads/main",
      event: "workflow_dispatch",
      workflowRef: `${gates.REPOSITORY}/.github/workflows/deploy.yml@refs/heads/main`,
      runnerName: "fixture-runner",
      runnerEnvironment: "github-hosted",
      runnerOs: "Linux",
      operation: "deploy",
    };
    const now = new Date().toISOString();
    const job = {
      producer: {
        ...c.producer,
        runId: context.runId,
        runAttempt: context.runAttempt,
        workflowPath: ".github/workflows/deploy.yml",
      },
      job: {
        id: 22,
        name: "initial-installed-deployment",
        runnerId: 23,
        runnerName: context.runnerName,
        labels: ["ubuntu-24.04"],
        startedAt: now,
        completedAt: null,
      },
      checkedAt: now,
    };
    const phases = await import("../../device-phase-artifacts.ts");
    const cutover = await import("../../live-infrastructure-identity.ts");
    // Substitute upstream runner/source and provider observations, not either local descriptor reader.
    t.mock.method(globalThis, "fetch", () => {
      throw new Error("Unexpected network request");
    });
    t.mock.module(new URL("../../device-phase-artifacts.ts", import.meta.url), {
      exports: { ...phases, currentDeviceJobContext: () => context },
    });
    const assertSource = (candidate: gates.CandidateManifest) => assert.deepEqual(candidate, c);
    t.mock.module(new URL("../../verify-release-gates.ts", import.meta.url), {
      exports: { ...gates, privilegedCheckout: assertSource, trustedMain: assertSource },
    });
    const selection = resolve(scratch, "selection");
    const proofsPath = resolve(scratch, "proofs.json");
    let phase: "a" | "b" = "a";
    const effects: string[] = [];
    const stop = new Error("Controlled installed deploy boundary");
    const preparedPath = () => resolve(directory, `selection-${phase}-prepared`);
    t.mock.module(new URL("../../live-infrastructure-identity.ts", import.meta.url), {
      exports: {
        ...cutover,
        async authorizeCutoverBeforeEffects(
          input: Parameters<typeof cutover.authorizeCutoverBeforeEffects>[0],
        ) {
          assert.equal(input.mode, phase === "a" ? "perform" : "forbid");
          assert.equal(input.binding.candidateSha256, candidateSha256);
          assert.equal(input.binding.sourceCommit, c.sourceCommit);
        },
      },
    });
    t.mock.module(new URL("../../prepare-release.ts", import.meta.url), {
      exports: {
        ...release,
        async execute(...input: Parameters<typeof release.execute>) {
          const [command, args, cwd, env] = input;
          assert.equal(command, process.execPath);
          assert.equal(Object.hasOwn(env ?? {}, "FORTIPI_ADMIN_TOKEN"), false);
          if (args[0] === "scripts/verify-release-gates.ts") {
            assert.deepEqual(args, [
              args[0],
              "deployment",
              "--candidate",
              candidatePath,
              "--proofs",
              proofsPath,
              "--account-binding-sha256",
              sha256(account),
            ]);
            assert.equal(cwd, repository);
            effects.push(`gate-${phase}`);
            return { code: 0, firstLimit: null, stdout: "", timedOut: false };
          }
          assert.equal(cwd, consumer);
          if (args[1] === "prepare") {
            assert.deepEqual(args, [
              cliBin,
              "prepare",
              "--config",
              resolve(selection, `${phase}-operator.json`),
              "--directory",
              preparedPath(),
              "--non-interactive",
              "--json",
            ]);
            assert.equal(Object.hasOwn(env ?? {}, "CLOUDFLARE_API_TOKEN"), false);
            effects.push(`prepare-${phase}`);
            return release.execute(...input);
          }
          assert.deepEqual(args, [
            cliBin,
            "deploy",
            "--directory",
            preparedPath(),
            "--bootstrap",
            "existing",
            "--non-interactive",
            "--json",
          ]);
          assert.equal(Object.hasOwn(env ?? {}, "CLOUDFLARE_API_TOKEN"), true);
          effects.push(`deploy-${phase}`);
          throw stop;
        },
      },
    });
    const { operateSelectionProvider } = await import("../../live-selection-evidence.ts");
    const { loadLiveDeviceInstallation } = await import("../../live-device-installation.ts");
    const original = await regularBytes(installationPath, fileLimit);
    const candidateBefore = await inventory(dirname(candidatePath));
    const installEntries = (await readdir(directory)).sort();
    const packageScope = resolve(consumer, "node_modules", `@${c.scope}`);
    const packagesBefore = await inventory(packageScope);
    const preparedBefore = await inventory(descriptor.prepared);
    const operatorBefore = await regularBytes(resolve(directory, "operator.json"), fileLimit);
    const operate = () =>
      operateSelectionProvider({
        installationPath,
        directory: selection,
        phase,
        proofsPath,
        out: resolve(scratch, "deployment.json"),
        confirmation: releaseOperationConfirmation("deploy", c.tag, c.sourceCommit, c.scope),
      });

    await saveJson(currentJob, { ...job, producer: { ...job.producer, runAttempt: 2 } });
    await assert.rejects(
      operate(),
      (error) =>
        error instanceof assert.AssertionError && error.actual === 2 && error.expected === 1,
    );
    assert.deepEqual(effects, []);
    await assert.rejects(lstat(selection), missing);
    await assert.rejects(lstat(preparedPath()), missing);
    await saveJson(currentJob, job, false);

    await assert.rejects(operate(), (error) => error === stop);
    const planPath = resolve(selection, "provider-plan.json");
    const planBytes = await regularBytes(planPath, fileLimit);
    const plan = object(await readJson(planPath));
    assert.equal(plan.schemaVersion, 1);
    assert.equal(plan.sourceCommit, c.sourceCommit);
    assert.equal(plan.candidateSha256, candidateSha256);
    const ranked = object(plan.identities).executorIds;
    assert.ok(Array.isArray(ranked) && ranked.length === 2 && new Set(ranked).size === 2);
    const mirror = resolve(selection, "original-installation.json");
    await assert.rejects(lstat(mirror), missing);
    async function checkDescriptor(ids: unknown[]) {
      const path = resolve(selection, `${phase}-installation.json`);
      const target = structuredClone(descriptor.target);
      object(object(target.operator).runtime).routing = { kind: "prefer-local", targetIds: ids };
      const expected = { ...descriptor, prepared: preparedPath(), target };
      assert.equal(
        (await regularBytes(path, fileLimit)).toString("utf8"),
        `${canonicalJson(expected)}\n`,
      );
      const receipt = await mod.verifyPrepared(expected.prepared);
      assert.deepEqual(receipt.operator, target.operator);
      assert.equal(receipt.sourceCommit, c.sourceCommit);
      assert.equal(receipt.assetManifestSha256, c.assetManifestSha256);
      return path;
    }
    const a = await checkDescriptor(ranked);
    const aBytes = await regularBytes(a, fileLimit);
    // The same descriptor accepted by the deploy reader is not an ordinary device install.
    await assert.rejects(
      loadLiveDeviceInstallation(a),
      (error) =>
        error instanceof assert.AssertionError &&
        error.actual === preparedPath() &&
        error.expected === descriptor.prepared,
    );
    phase = "b";
    await assert.rejects(lstat(preparedPath()), missing);
    await assert.rejects(operate(), (error) => error === stop);
    await checkDescriptor([ranked[1], ranked[0]]);
    assert.deepEqual(await regularBytes(a, fileLimit), aBytes);
    assert.deepEqual(await regularBytes(planPath, fileLimit), planBytes);
    assert.deepEqual(effects, [
      "prepare-a",
      "gate-a",
      "deploy-a",
      "prepare-b",
      "gate-b",
      "deploy-b",
    ]);
    await assert.rejects(lstat(mirror), missing);
    assert.deepEqual(await regularBytes(installationPath, fileLimit), original);
    assert.deepEqual(await inventory(dirname(candidatePath)), candidateBefore);
    assert.deepEqual(await inventory(packageScope), packagesBefore);
    assert.deepEqual(await inventory(descriptor.prepared), preparedBefore);
    assert.deepEqual(
      await regularBytes(resolve(directory, "operator.json"), fileLimit),
      operatorBefore,
    );
    assert.deepEqual(
      (await readdir(directory)).sort(),
      [...installEntries, "selection-a-prepared", "selection-b-prepared"].sort(),
    );
    assert.deepEqual(await readdir(consumer), ["node_modules"]);
    assert.deepEqual(await readdir(resolve(consumer, "node_modules")), [`@${c.scope}`]);
    assert.deepEqual((await readdir(selection)).sort(), [
      "a-installation.json",
      "a-operator.json",
      "b-installation.json",
      "b-operator.json",
      "provider-plan.json",
    ]);
  });
}
