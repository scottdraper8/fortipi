import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import {
  chmod,
  lstat,
  mkdir,
  mkdtemp,
  readdir,
  realpath,
  rename,
  symlink,
  writeFile,
} from "node:fs/promises";
import { registerHooks } from "node:module";
import { dirname, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import { promisify } from "node:util";
import { repository } from "../../build-workspaces.ts";
import type { CurrentDeviceJobContext } from "../../device-phase-artifacts.ts";
import type { RecoveryPorts } from "../../platform-recovery.ts";
import * as release from "../../prepare-release.ts";
import * as gates from "../../verify-release-gates.ts";
import { discard, fixtureEnvironment, httpFixture, temporary } from "./fixtures.ts";
import { fixturePreparation, stageFixtureVerifier } from "./prepared-fixture.ts";

const { canonicalJson, inventory, object, readJson, regularBytes, saveJson, sha256 } = gates;
const checkoutCli = resolve(repository, "packages/fortipi-cli");
const checkoutVerifierUrl = pathToFileURL(resolve(checkoutCli, "dist/assets.js")).href;
const checkoutSourceUrl = pathToFileURL(resolve(checkoutCli, "src/assets.ts")).href;
const checkoutAssetsUrl = pathToFileURL(resolve(checkoutCli, "worker-assets")).href;
const missing = (error: unknown) => (error as NodeJS.ErrnoException).code === "ENOENT";
const v0 = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const v1 = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
const d0 = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
const d1 = "dddddddd-dddd-4ddd-8ddd-dddddddddddd";
const platformUnavailable = /Platform recovery unavailable or inconsistent/;
const witness = "evidence-only preparation uses the authenticated installed verifier";
const stickyWitness = "trusted root-owned sticky parent qualifies";
const stickyUnavailable = "requires a usable root-owned sticky writable /tmp and a Unix uid";
const controlled = "--controlled-prepared-witness";
const prefix = "fortipi-prepared-witness-";

async function runControlled(mode: string): Promise<string> {
  const { stdout } = await promisify(execFile)(
    process.execPath,
    [
      "--experimental-test-module-mocks",
      "--test-reporter=tap",
      fileURLToPath(import.meta.url),
      controlled,
      mode,
    ],
    { cwd: repository, env: release.childEnvironment(), timeout: 45_000 },
  );
  return stdout;
}

async function stickyScratch(): Promise<string | undefined> {
  if (process.getuid?.() === undefined) return;
  try {
    const parent = await realpath("/tmp");
    const stat = await lstat(parent);
    if (!stat.isDirectory() || stat.uid !== 0 || !(stat.mode & 0o1000) || !(stat.mode & 0o022))
      return;
    return await mkdtemp(resolve(parent, prefix));
  } catch (error) {
    if (
      !["EACCES", "ENOENT", "ENOTDIR", "EPERM", "EROFS"].includes(
        (error as NodeJS.ErrnoException).code ?? "",
      )
    )
      throw error;
  }
}

if (!process.argv.includes(controlled)) {
  test(witness, async (t) => {
    for (const assets of ["absent", "synthetic-present"]) {
      const stdout = await runControlled(assets);
      assert.match(
        stdout,
        /^ok 1 - evidence-only preparation uses the authenticated installed verifier$/m,
      );
      const total = stdout.match(/^# tests (\d+)$/m)?.[1];
      assert.ok(total);
      assert.equal(stdout.match(/^# pass (\d+)$/m)?.[1], total);
      t.diagnostic(`Relocated checkout assets ${assets}: ${total} witness tests passed`);
    }
  });
  test(stickyWitness, async (t) => {
    const stdout = await runControlled("sticky-parent");
    if (stdout.split("\n").includes(`ok 1 - ${stickyWitness} # SKIP ${stickyUnavailable}`)) {
      t.skip(stickyUnavailable);
      return;
    }
    assert.ok(stdout.split("\n").includes(`ok 1 - ${stickyWitness}`));
  });
} else {
  const mode = process.argv[process.argv.indexOf(controlled) + 1];
  assert.ok(mode === "absent" || mode === "synthetic-present" || mode === "sticky-parent");
  const sticky = mode === "sticky-parent";
  test(sticky ? stickyWitness : witness, async (t) => {
    const scratch = sticky ? await stickyScratch() : await temporary(prefix);
    if (sticky && !scratch) {
      t.skip(stickyUnavailable);
      return;
    }
    assert.ok(scratch);
    t.after(() => discard(scratch));
    const enclosing = resolve(scratch, "enclosing");
    const root = resolve(enclosing, "installation");
    const intermediate = resolve(root, "together");
    const consumer = resolve(intermediate, "consumer");
    const modules = resolve(consumer, "node_modules");
    const cliRoot = resolve(modules, "@release-fixture/fortipi-cli");
    const cliBin = resolve(cliRoot, "dist/bin.js");
    await mkdir(cliRoot, { recursive: true, mode: 0o700 });

    const relocated = resolve(scratch, "checkout-cli");
    await saveJson(resolve(relocated, "package.json"), { type: "module" });
    const relocatedUrl = pathToFileURL(resolve(relocated, "dist/assets.js")).href;
    const externalModule = resolve(cliRoot, "dist/assets.js");
    const externalUrl = pathToFileURL(externalModule).href;
    const fixtureDistUrls = [new URL(".", externalUrl).href, new URL(".", relocatedUrl).href];
    let checkingPriorMode = true;
    let verifierResolutions = 0;
    const hooks = registerHooks({
      resolve(specifier, context, nextResolve) {
        // Resolve only the fixture's two bare imports with the checkout's frozen dependencies.
        const parentURL = context.parentURL;
        const result = nextResolve(
          specifier,
          parentURL &&
            fixtureDistUrls.some((url) => parentURL.startsWith(url)) &&
            (specifier === "fortipi-contract" || specifier === "ajv/dist/2020.js")
            ? { ...context, parentURL: checkoutVerifierUrl }
            : context,
        );
        const url = result.url.split(/[?#]/, 1)[0];
        assert.ok(
          url !== checkoutVerifierUrl &&
            url !== checkoutSourceUrl &&
            url !== checkoutAssetsUrl &&
            !url?.startsWith(`${checkoutAssetsUrl}/`),
          "Witness must not resolve the actual checkout verifier or assets",
        );
        if (!checkingPriorMode) {
          assert.notEqual(
            url,
            relocatedUrl,
            "Installation must not use the checkout-side verifier",
          );
          if (url === externalUrl) verifierResolutions++;
        }
        return result;
      },
    });
    t.after(() => hooks.deregister());

    const account = "fixture-account";
    const { c, target, mod, operatorPath } = await fixturePreparation(cliRoot, root, account);
    const prepared = resolve(root, "target-prepared");
    const receipt = await mod.prepare(operatorPath, prepared);
    // The real CLI derives its default assets from its own relocated package root.
    // The positive control supplies synthetic source assets there, never in the real checkout.
    if (mode === "absent") {
      const checkout = (await import(await stageFixtureVerifier(relocated))) as typeof mod;
      await assert.rejects(lstat(resolve(relocated, "worker-assets")), missing);
      await assert.rejects(
        checkout.verifyPrepared(prepared),
        /actual_service5_worker_assets_required/,
      );
    } else if (!sticky) {
      const { mod: checkout } = await fixturePreparation(relocated, relocated, account);
      assert.deepEqual(await checkout.verifyPrepared(prepared), receipt);
    }
    if (!sticky)
      assert.deepEqual(
        await regularBytes(externalModule, 1024 * 1024),
        await regularBytes(fileURLToPath(relocatedUrl), 1024 * 1024),
      );
    checkingPriorMode = false;

    async function seal(directory: string) {
      for (const entry of await readdir(directory, { withFileTypes: true })) {
        const path = resolve(directory, entry.name);
        if (entry.isDirectory()) await seal(path);
        else await chmod(path, 0o400);
      }
      await chmod(directory, 0o500);
    }
    for (const pkg of c.packages) {
      const packageRoot = resolve(modules, pkg.name);
      if (packageRoot !== cliRoot) await mkdir(packageRoot);
      await saveJson(resolve(packageRoot, "package.json"), {
        name: pkg.name,
        version: pkg.version,
        type: "module",
      });
      await seal(packageRoot);
      pkg.entries = await inventory(packageRoot);
    }
    await chmod(dirname(cliRoot), 0o500);
    await chmod(modules, 0o500);

    const candidatePath = resolve(root, "candidate.json");
    const candidateSha256 = await saveJson(candidatePath, c);
    const otherPath = resolve(root, "other-candidate.json");
    const otherSha256 = await saveJson(otherPath, {
      ...c,
      producer: { ...c.producer, runAttempt: 3 },
    });
    const pinned = new Map([
      [candidatePath, candidateSha256],
      [otherPath, otherSha256],
    ]);
    const currentJob = resolve(root, "current-device-job.json");
    fixtureEnvironment(t, { FORTIPI_CURRENT_DEVICE_JOB_PATH: currentJob });
    const now = new Date().toISOString();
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
      operation: "verify",
    };
    await saveJson(currentJob, {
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
    });
    const phases = await import("../../device-phase-artifacts.ts");
    // Synthetic upstream job/producer and checkout authority; the descriptor,
    // job observation, candidate metadata and installed inventories are read by production code.
    t.mock.module(new URL("../../device-phase-artifacts.ts", import.meta.url), {
      exports: { ...phases, currentDeviceJobContext: () => context },
    });
    const candidateRead = async (path: string) => {
      const loaded = await release.candidateMetadata(path);
      assert.equal(loaded.hash, pinned.get(path));
      return loaded;
    };
    t.mock.module(new URL("../../prepare-release.ts", import.meta.url), {
      exports: {
        ...release,
        loadWorkflowCandidate: candidateRead,
        async loadCandidateFromAuthenticatedDigest(path: string, hash: string) {
          const loaded = await candidateRead(path);
          assert.equal(loaded.hash, hash);
          return loaded;
        },
      },
    });
    t.mock.module(new URL("../../verify-release-gates.ts", import.meta.url), {
      exports: {
        ...gates,
        async privilegedCheckout(candidate: gates.CandidateManifest) {
          gates.assertCandidate(candidate);
          assert.equal(candidate.sourceCommit, c.sourceCommit);
        },
      },
    });
    const consumerRuntime = await import("../../../tests/distribution/consumer-runtime.ts");
    let runtimeProbes = 0;
    t.mock.module(new URL("../../../tests/distribution/consumer-runtime.ts", import.meta.url), {
      exports: {
        ...consumerRuntime,
        async runtimeImports(candidate: gates.CandidateManifest, directory: string) {
          assert.equal(candidate.scope, c.scope);
          assert.equal(directory, consumer);
          runtimeProbes++;
          return { cliRoot, exports: [] };
        },
      },
    });
    const { loadLiveDeviceInstallation } = await import("../../live-device-installation.ts");
    const { initializeLiveDevices } = await import("../../live-device-evidence.ts");
    const { prepareLiveRecoveryApplication } = await import("../../live-recovery-evidence.ts");
    const { recoverProvider } = await import("../../platform-recovery.ts");
    const { observeDeployment } = await import("../../deploy-smoke.ts");
    const descriptor = resolve(root, "installation.json");
    const installation = {
      schemaVersion: 1,
      directory: root,
      consumer,
      cliBin,
      candidatePath,
      candidateSha256,
      target,
      prepared,
    };
    await saveJson(descriptor, installation);
    if (sticky) {
      assert.equal((await lstat(scratch)).uid, process.getuid?.());
      const { preparedVerifier } = await loadLiveDeviceInstallation(descriptor);
      assert.deepEqual(await preparedVerifier.read(), receipt);
      assert.deepEqual(
        (await preparedVerifier.readWorkerFiles()).map(({ path }) => path),
        ["worker/index.js"],
      );
      return;
    }
    const unsafeAncestor =
      /Installation ancestor is group\/other writable without sticky protection/;
    await t.test("private install still requires custody of its enclosing entries", async () => {
      const stat = await lstat(root);
      assert.equal(stat.uid, process.getuid?.());
      assert.equal(stat.mode & 0o777, 0o700);
      for (const parent of [enclosing, scratch]) {
        const mode = (await lstat(parent)).mode & 0o7777;
        await chmod(parent, 0o777);
        try {
          await assert.rejects(loadLiveDeviceInstallation(descriptor), unsafeAncestor);
        } finally {
          await chmod(parent, mode);
        }
      }
      assert.equal(runtimeProbes, 0);
      assert.equal(verifierResolutions, 0);
    });
    await t.test(
      "unprotected installation ancestry is refused before runtime or verifier resolution",
      async () => {
        const unprotected = /Installation directory is group\/other writable/;
        for (const path of [root, intermediate, consumer, prepared]) {
          const mode = (await lstat(path)).mode & 0o777;
          for (const write of [0o020, 0o002]) {
            await chmod(path, mode | write);
            try {
              await assert.rejects(loadLiveDeviceInstallation(descriptor), unprotected);
            } finally {
              await chmod(path, mode);
            }
          }
        }
        const retained = resolve(root, "retained-parent");
        await rename(intermediate, retained);
        await symlink(retained, intermediate);
        try {
          await assert.rejects(
            loadLiveDeviceInstallation(descriptor),
            /Invalid installation directory/,
          );
        } finally {
          await rename(intermediate, resolve(root, "retained-link"));
          await rename(retained, intermediate);
        }
        assert.equal(runtimeProbes, 0);
        assert.equal(verifierResolutions, 0);
      },
    );
    const loaded = await loadLiveDeviceInstallation(descriptor);
    assert.equal(runtimeProbes, 1);
    assert.ok(verifierResolutions > 0);
    const verifier = loaded.preparedVerifier;
    assert.deepEqual(await verifier.read(), receipt);
    const workerFiles = await verifier.readWorkerFiles();
    await t.test("both reads recheck custody after load without prepared byte drift", async () => {
      const preparedBefore = await inventory(prepared);
      const unprotected = /Installation directory is group\/other writable/;
      const writablePackage = /Installed package directory must remain read-only/;
      for (const [path, write, error] of [
        [enclosing, 0o020, unsafeAncestor],
        [root, 0o020, unprotected],
        [intermediate, 0o020, unprotected],
        [consumer, 0o002, unprotected],
        [modules, 0o200, writablePackage],
        [dirname(cliRoot), 0o200, writablePackage],
        [cliRoot, 0o200, writablePackage],
        [prepared, 0o020, unprotected],
        [resolve(prepared, "assets"), 0o020, unprotected],
      ] as const) {
        const originalMode = (await lstat(path)).mode & 0o7777;
        await chmod(path, originalMode | write);
        try {
          await assert.rejects(verifier.read(), error);
          await assert.rejects(verifier.readWorkerFiles(), error);
        } finally {
          await chmod(path, originalMode);
        }
      }
      const installedAssets = resolve(cliRoot, "worker-assets");
      const originalMode = (await lstat(installedAssets)).mode & 0o7777;
      await chmod(installedAssets, originalMode | 0o200);
      try {
        await assert.rejects(verifier.read(), writablePackage);
        assert.deepEqual(await verifier.readWorkerFiles(), workerFiles);
      } finally {
        await chmod(installedAssets, originalMode);
      }
      assert.deepEqual(await inventory(prepared), preparedBefore);
      assert.deepEqual(await verifier.read(), receipt);
      assert.deepEqual(await verifier.readWorkerFiles(), workerFiles);
    });
    const asset = resolve(prepared, "assets/worker/index.js");
    const bytes = await regularBytes(asset);
    const drift = Buffer.from(bytes);
    drift.writeUInt8(bytes.readUInt8(0) ^ 1, 0);
    assert.equal(drift.length, bytes.length);
    assert.deepEqual(workerFiles, [
      { path: "worker/index.js", kind: "worker", size: bytes.length, sha256: sha256(bytes) },
    ]);

    const unused = resolve(root, "unused.json");
    const device = () =>
      initializeLiveDevices({
        installationPath: descriptor,
        deploymentPath: unused,
        proofsPath: unused,
        out: unused,
      });
    const app = () =>
      prepareLiveRecoveryApplication({
        installationPath: descriptor,
        deploymentPath: unused,
        devicesPath: unused,
        directory: unused,
      });
    await t.test(
      "device and application reach the next gate only after a live prepared read",
      async () => {
        await assert.rejects(device, /Application admin authority required/);
        await assert.rejects(app, missing);
        await writeFile(asset, drift);
        try {
          for (const run of [device, app, () => verifier.read()])
            await assert.rejects(run, /asset_integrity_failed/);
        } finally {
          await writeFile(asset, bytes);
        }
        await assert.rejects(lstat(unused), missing);
      },
    );

    const alternative = resolve(root, "also-valid");
    const alternativeOperator = structuredClone(receipt.operator);
    alternativeOperator.deployment.name = "fortipi-other";
    alternativeOperator.deployment.origin = "https://fortipi-other.example.workers.dev";
    const otherOperatorPath = resolve(root, "other-operator.json");
    await saveJson(otherOperatorPath, alternativeOperator);
    await mod.prepare(otherOperatorPath, alternative);
    assert.deepEqual((await mod.verifyPrepared(alternative)).operator, alternativeOperator);
    await t.test(
      "a valid alternate operator or descriptor path does not authorize ordinary setup",
      async () => {
        await saveJson(descriptor, { ...installation, prepared: alternative }, false);
        try {
          await assert.rejects(loadLiveDeviceInstallation(descriptor), { code: "ERR_ASSERTION" });
        } finally {
          await saveJson(descriptor, installation, false);
        }
        const retained = resolve(root, "retained");
        await rename(prepared, retained);
        await rename(alternative, prepared);
        try {
          await assert.rejects(verifier.read(), /Prepared operator differs/);
        } finally {
          await rename(prepared, alternative);
          await rename(retained, prepared);
        }
        const original = await regularBytes(externalModule);
        await chmod(externalModule, 0o600);
        await writeFile(externalModule, Buffer.alloc(original.length, 0x20));
        await chmod(externalModule, 0o400);
        const probes = runtimeProbes;
        try {
          await assert.rejects(
            loadLiveDeviceInstallation(descriptor),
            /Installed package bytes changed/,
          );
          assert.equal(runtimeProbes, probes);
        } finally {
          await chmod(externalModule, 0o600);
          await writeFile(externalModule, original);
          await chmod(externalModule, 0o400);
        }
      },
    );

    const wrangler = object(await readJson(resolve(prepared, "wrangler.json")));
    const { name, origin } = receipt.operator.deployment;
    const runtime = receipt.operator.runtime;
    const deployed: gates.DeploymentIdentity = {
      schemaVersion: 1,
      candidateSha256,
      sourceCommit: c.sourceCommit,
      assetManifestSha256: c.assetManifestSha256,
      accountBindingSha256: target.accountBindingSha256,
      slot: "production",
      workerName: name,
      origin,
      workerVersionId: v0,
      deploymentId: d0,
      versions: [{ versionId: v0, percentage: 100 }],
      configSha256: sha256(await regularBytes(resolve(prepared, "wrangler.json"))),
      runtimeConfigSha256: receipt.configSha256,
      publicConfigurationVersion: runtime.version,
      capabilities: { plan: "unknown", loaders: false, containers: false },
      backend: "free",
      imageDigest: null,
      checkedAt: now,
    };
    await t.test(
      "canary refuses candidate, source, asset or device drift before application access",
      async (appTest) => {
        fixtureEnvironment(appTest, {
          FORTIPI_CURRENT_DEVICE_JOB_PATH: currentJob,
          FORTIPI_ADMIN_TOKEN: "synthetic-canary-application-authority",
        });
        const env = process.env;
        let adminReads = 0;
        process.env = new Proxy(env, {
          get(value, key) {
            if (key === "FORTIPI_ADMIN_TOKEN") adminReads++;
            return Reflect.get(value, key);
          },
        });
        const requests: string[] = [];
        const server = await httpFixture((request, response) => {
          requests.push(`${request.method} ${request.url}`);
          response.setHeader("content-type", "application/json");
          response.end(canonicalJson(runtime));
        });
        appTest.after(server.close);
        appTest.mock.method(globalThis, "fetch", (input: URL | string, options?: RequestInit) => {
          assert.equal(new URL(input).origin, origin);
          return server.transport(input, options);
        });
        const deploymentPath = resolve(root, "application-deployment.json");
        const devicesPath = resolve(root, "devices.json");
        for (const [deployment, initial, error] of [
          [
            { ...deployed, candidateSha256: otherSha256 },
            undefined,
            /Deployment candidate differs/,
          ],
          [{ ...deployed, sourceCommit: "8".repeat(40) }, undefined, /Deployment source differs/],
          [
            { ...deployed, assetManifestSha256: sha256("different assets") },
            undefined,
            /Deployment asset manifest differs/,
          ],
          [
            deployed,
            { ...deployed, candidateSha256: otherSha256 },
            /Current target changed immutable candidateSha256/,
          ],
        ] as const) {
          // Keep each self-consistent drift independent of the device/deployment join.
          // The device refusal only exercises that join, not the subsequent continuity checks.
          await saveJson(deploymentPath, deployment, false);
          await saveJson(
            devicesPath,
            {
              schemaVersion: 1,
              initial: { deployment: initial ?? deployment, seed: {} },
              a: {},
              b: {},
              cleanup: [],
              references: { initial: null, a: null, b: null, cleanup: null },
            },
            false,
          );
          await assert.rejects(
            prepareLiveRecoveryApplication({
              installationPath: descriptor,
              deploymentPath,
              devicesPath,
              directory: unused,
            }),
            error,
          );
          assert.equal(adminReads, 0);
          assert.deepEqual(requests, []);
          await assert.rejects(lstat(unused), missing);
        }
        assert.deepEqual(await (await fetch(`${origin}/v1/admin/configuration`)).json(), runtime);
        assert.deepEqual(requests, ["GET /v1/admin/configuration"]);
      },
    );
    const durable = object(wrangler.durable_objects).bindings as {
      class_name: string;
      name: string;
    }[];
    const migrations = wrangler.migrations as { tag: string }[];
    for (const driftAfterUpload of [false, true]) {
      await t.test(
        driftAfterUpload
          ? "a fresh recheck refuses deployment after same-size post-upload drift"
          : "platform accepts the bound preparation but not another candidate, target or path",
        async () => {
          const effects: string[] = [];
          let reads = 0;
          let uploaded = false;
          let active = v0;
          const operationId = sha256(`fixture-${driftAfterUpload}`).slice(0, 32);
          const journalDirectory = resolve(root, operationId);
          const ports: RecoveryPorts = {
            preparedVerifier: verifier,
            publicTransport: async (path, init) => {
              assert.equal(String(path), `${origin}/health`);
              assert.equal(init?.method, undefined);
              return Response.json({ status: "ok", protocolVersion: "1.0" });
            },
            async read(path) {
              reads++;
              if (path === "/workers/subdomain") return { subdomain: "example" };
              if (path.endsWith("/subdomain")) return { enabled: true };
              if (path.endsWith("/deployments"))
                return {
                  deployments: [
                    {
                      id: active === v0 ? d0 : d1,
                      strategy: "percentage",
                      versions: [{ version_id: active, percentage: 100 }],
                    },
                  ],
                };
              if (path.endsWith("/versions?per_page=100"))
                return { items: (uploaded ? [v1, v0] : [v0]).map((id) => ({ id })) };
              if (path.startsWith("/workers/durable_objects/namespaces?"))
                return durable.map(({ class_name }, i) => ({
                  class: class_name,
                  script: name,
                  id: String(i + 1).repeat(32),
                  use_sqlite: true,
                }));
              const id = path.split("/").at(-1);
              assert.ok(id === v0 || (id === v1 && uploaded));
              return {
                id,
                annotations: { "workers/tag": `fortipi-recovery-${operationId}` },
                resources: {
                  script: {
                    etag: "same bytes in controlled provider",
                    named_handlers: [
                      "ControlPlane",
                      "AgentSession",
                      "WorkspaceObject",
                      "WorkspaceProxy",
                    ].map((name) => ({ name })),
                  },
                  script_runtime: {
                    compatibility_date: wrangler.compatibility_date,
                    compatibility_flags: wrangler.compatibility_flags,
                    migration_tag: migrations.at(-1)?.tag,
                    exports: Object.fromEntries(
                      durable.map(({ class_name }) => [
                        class_name,
                        { type: "durable-object", storage: "sqlite" },
                      ]),
                    ),
                  },
                  bindings: [
                    ...durable.map((binding) => ({ ...binding, type: "durable_object_namespace" })),
                    { type: "ai", name: "AI" },
                    { type: "secret_text", name: "FORTIPI_ADMIN_TOKEN" },
                    { type: "json", name: "FORTIPI_CONFIG", json: receipt.operator.runtime },
                  ],
                },
              };
            },
            wrangler: {
              async run({ args }) {
                effects.push(String(args[1]));
                if (args[1] === "upload") {
                  uploaded = true;
                  if (driftAfterUpload) await writeFile(asset, drift);
                } else {
                  assert.equal(args[1], "deploy");
                  active = v1;
                }
                return "";
              },
            },
          };
          const before = await observeDeployment(
            c,
            candidateSha256,
            target,
            prepared,
            {
              workerName: name,
              origin,
              targets: [origin],
              workerVersionId: v0,
              sourceCommit: receipt.sourceCommit,
              packageVersion: receipt.packageVersion,
              assetManifestSha256: receipt.assetManifestSha256,
              configSha256: receipt.configSha256,
            },
            ports.read,
            ports.publicTransport,
          );
          const checkpointDirectory = resolve(root, `checkpoint-${operationId}`);
          const checkpoint = async (directory: string, identity: gates.DeploymentIdentity) => {
            const path = resolve(directory, "application-before.json");
            const sha256 = await saveJson(path, { ...identity, capturedAt: identity.checkedAt });
            return { path, size: (await regularBytes(path)).length, mode: 0o600, sha256 };
          };
          const input = {
            candidatePath,
            candidateSha256,
            sourceCommit: c.sourceCommit,
            preparedDirectory: prepared,
            target,
            before,
            operationId,
            journalDirectory,
            checkpointDirectory,
            beforeCheckpoint: await checkpoint(checkpointDirectory, before),
            mode: "perform" as const,
          };
          if (driftAfterUpload) {
            try {
              await assert.rejects(recoverProvider(input, ports), platformUnavailable);
              assert.deepEqual(effects, ["upload"]);
              assert.equal(active, v0);
              await assert.rejects(
                lstat(resolve(journalDirectory, "deployment-attempt.json")),
                missing,
              );
              await assert.rejects(lstat(resolve(journalDirectory, "transition.json")), missing);
            } finally {
              await writeFile(asset, bytes);
            }
            return;
          }
          const secondPath = resolve(root, "independently-prepared");
          assert.deepEqual(await mod.prepare(operatorPath, secondPath), receipt);
          assert.deepEqual(await mod.verifyPrepared(secondPath), receipt);
          const otherDescriptor = resolve(root, "other-installation.json");
          await saveJson(otherDescriptor, {
            ...installation,
            candidatePath: otherPath,
            candidateSha256: otherSha256,
          });
          const other = await loadLiveDeviceInstallation(otherDescriptor);
          assert.notEqual(other.preparedVerifier.candidateSha256, verifier.candidateSha256);
          assert.deepEqual(await other.preparedVerifier.read(), receipt);
          const otherBefore = { ...before, candidateSha256: otherSha256 };
          const otherCheckpointDirectory = resolve(root, "other-checkpoint");
          const otherTarget = {
            ...target,
            accountBindingSha256: sha256("another fixture account"),
          };
          const firstRead = reads;
          for (const request of [
            {
              ...input,
              candidatePath: otherPath,
              candidateSha256: otherSha256,
              before: otherBefore,
              checkpointDirectory: otherCheckpointDirectory,
              beforeCheckpoint: await checkpoint(otherCheckpointDirectory, otherBefore),
            },
            { ...input, preparedDirectory: secondPath },
            { ...input, target: otherTarget },
          ])
            await assert.rejects(recoverProvider(request, ports), platformUnavailable);
          assert.equal(reads, firstRead);
          assert.deepEqual(effects, []);
          await assert.rejects(lstat(journalDirectory), missing);
          const result = await recoverProvider(input, ports);
          assert.deepEqual(effects, ["upload", "deploy"]);
          assert.equal(result.current.workerVersionId, v1);
          const saved = object(await readJson(resolve(journalDirectory, "intent.json")));
          assert.equal(saved.modulesSha256, sha256(canonicalJson(workerFiles)));
          const retained = await inventory(journalDirectory);
          const verified = await recoverProvider(
            {
              ...input,
              mode: "verify-existing",
              retainedTransitionSha256: result.transitionSha256,
            },
            {
              read: ports.read,
              publicTransport: ports.publicTransport,
              preparedVerifier: verifier,
            },
          );
          assert.deepEqual(verified.transition, result.transition);
          assert.deepEqual(await inventory(journalDirectory), retained);
          assert.deepEqual(effects, ["upload", "deploy"]);
        },
      );
    }
  });
}
