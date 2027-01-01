import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { copyFile, mkdir, mkdtemp, readFile, rename, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, resolve } from "node:path";
import test, { type TestContext } from "node:test";
import { entries } from "tar";
import { archive, archiveEntries } from "../../../tools/unstale/review-supply-chain.ts";
import { repository } from "../../build-workspaces.ts";
import { dependencyPatches } from "../../dependency-patches.ts";
import {
  assertTrustedRuntimeClosure,
  assertTrustedRuntimePlan,
  collectRuntimeClosure,
  createRuntimeBundle,
  createRuntimeLayout,
  reverifyRuntimeLayout,
  runtimeClosureDigest,
  runtimeFileTotal,
} from "../../runtime-closure.ts";
import { verifyWorkerdSecurity } from "../../workerd-security.ts";

const hash = (bytes: Uint8Array) => createHash("sha256").update(bytes).digest("hex");
const manifestChanges = {
  "@cloudflare/workers-utils@0.63.0": { undici: "7.30.5" },
  "miniflare@5.20261207.1": { undici: "7.30.5", ws: "8.23.4" },
  "wrangler@4.172.1": { undici: "7.30.5" },
};

async function workerdPatchFixture(t: TestContext) {
  const root = await mkdtemp(resolve(tmpdir(), "fortipi-patched-workerd-cohort-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  const patches = await dependencyPatches(repository);
  for (const path of [
    "apps/worker/workerd-security.json",
    "pnpm-workspace.yaml",
    "patches/review.json",
    ...Object.values(patches).map(({ path }) => path),
  ]) {
    const destination = resolve(root, path);
    await mkdir(dirname(destination), { recursive: true });
    await copyFile(resolve(repository, path), destination);
  }
  return { root, patches, lock: await readFile(resolve(repository, "pnpm-lock.yaml"), "utf8") };
}

test("the Workerd security gate requires the exact reviewed Miniflare patch edge", async (t) => {
  const { root, patches, lock } = await workerdPatchFixture(t);
  const miniflare = patches["miniflare@5.20261207.1"];
  assert.ok(miniflare);
  const exact = `\n      miniflare: 5.20261207.1(patch_hash=${miniflare.sha256})(@types/node@26.6.7)\n`;
  assert.equal(lock.split(exact).length, 2);
  await writeFile(
    resolve(root, "pnpm-lock.yaml"),
    lock.replace(exact, "\n      miniflare: 5.20261207.1(@types/node@26.6.7)\n"),
  );
  await assert.rejects(
    verifyWorkerdSecurity(root),
    /Wrangler does not resolve the reviewed Miniflare cohort/,
  );
});

for (const id of ["wrangler@4.172.1", "miniflare@5.20261207.1"]) {
  test(`the Workerd security gate refuses a missing required review: ${id}`, async (t) => {
    const { root, patches, lock } = await workerdPatchFixture(t);
    const patch = patches[id];
    assert.ok(patch);
    delete patches[id];
    const workspacePath = resolve(root, "pnpm-workspace.yaml");
    const workspace = await readFile(workspacePath, "utf8");
    const declared = `  ${id}: ${patch.path}\n`;
    const locked = `  ${id}: ${patch.sha256}\n`;
    assert.equal(workspace.split(declared).length, 2);
    assert.equal(lock.split(locked).length, 2);
    await writeFile(workspacePath, workspace.replace(declared, ""));
    await writeFile(resolve(root, "patches/review.json"), JSON.stringify(patches));
    await writeFile(
      resolve(root, "pnpm-lock.yaml"),
      lock.replace(locked, "").replaceAll(`(patch_hash=${patch.sha256})`, ""),
    );
    assert.deepEqual(await dependencyPatches(root), patches);
    await assert.rejects(verifyWorkerdSecurity(root), {
      message: `Required workerd cohort manifest patch missing: ${id}`,
    });
  });
}

test("real frozen archives/patches and supported deploy preserve all owners and five separate version addresses", {
  timeout: 180_000,
}, async () => {
  const closure = await collectRuntimeClosure(repository);
  assertTrustedRuntimeClosure(closure);
  assert.deepEqual(closure.owners.map(({ sourceName }) => sourceName).sort(), [
    "fortipi-cli",
    "fortipi-client",
    "fortipi-contract",
    "fortipi-executor",
    "fortipi-tui",
  ]);
  assert.equal(
    closure.inputs.lockSha256,
    hash(await readFile(resolve(repository, "pnpm-lock.yaml"))),
  );
  assert.equal(
    closure.inputs.reviewSha256,
    hash(await readFile(resolve(repository, "tools/unstale/supply-chain.json"))),
  );
  assert.throws(
    () => assertTrustedRuntimeClosure(JSON.parse(JSON.stringify(closure))),
    /trusted checkout/,
  );
  assert.ok(Object.isFrozen(closure) && Object.isFrozen(closure.archives));
  const patches = await dependencyPatches(repository, true);
  assert.deepEqual(Object.keys(patches).sort(), Object.keys(manifestChanges).sort());
  for (const [id, changes] of Object.entries(manifestChanges)) {
    const source = closure.archives.find((value) => value.id === id);
    const patch = patches[id];
    assert.ok(source && patch);
    assert.deepEqual(
      Object.keys(patch.files).sort(),
      id === "wrangler@4.172.1" ? ["package.json", "wrangler-dist/cli.js"] : ["package.json"],
    );
    const raw = await archive(source.name, source.version, source.integrity, repository);
    assert.equal(hash(raw), source.archiveSha256);
    const members = archiveEntries(raw);
    for (const [path, identity] of Object.entries(patch.files)) {
      const member = members.get(`package/${path}`);
      assert.ok(member);
      assert.equal(hash(member), identity.originalSha256);
      assert.equal(source.files.find((file) => file.path === path)?.sha256, identity.patchedSha256);
    }
    const original = members.get("package/package.json");
    assert.ok(original);
    assert.equal(hash(original), source.manifestSha256, "Keep the upstream manifest identity");
    const manifest = JSON.parse(original.toString("utf8"));
    for (const [name, version] of Object.entries(changes)) {
      assert.notEqual(manifest.dependencies[name], version);
      manifest.dependencies[name] = version;
    }
    assert.deepEqual(source.manifest, manifest, `Unexpected effective manifest changes: ${id}`);
  }
  const tui = closure.archives.find((value) => value.id === "@earendil-works/pi-tui@1.6.0");
  assert.ok(
    tui?.externalNative && tui.nativeFiles.length > 0,
    "Mixed native packages cannot become bundled JS",
  );
  const sharpWasm = closure.archives.find((value) => value.id === "@img/sharp-wasm32@0.35.5");
  assert.ok(sharpWasm);
  assert.equal(
    sharpWasm.externalNative,
    true,
    "Exact LGPL policy identity must remain external without OS tags",
  );
  const sharpBinary = sharpWasm.files.find(
    (file) => file.path === "lib/sharp-wasm32-0.35.5.node.wasm",
  );
  assert.ok(sharpBinary);
  assert.equal(sharpBinary.size, 9_150_351);
  assert.equal(
    sharpBinary.sha256,
    "22f22b41516f08077500b3472fc1c4ee55f9686cbb90cef361b71f0bee94a440",
  );
  assert.ok(sharpWasm.nativeFiles.includes(sharpBinary.path));
  const miniflare = closure.archives.find((value) => value.id === "miniflare@5.20261207.1");
  assert.ok(
    miniflare && !miniflare.externalNative,
    "Reviewed MIT WASM remains independently conveyable",
  );
  const alias = closure.archives.find((value) => value.id === "agent-base@7.1.4");
  assert.ok(alias);
  assert.ok(alias.sourceAliases.some((value) => value.path === "dist/index.js"));
  assert.equal(alias.files.filter((file) => file.path === "dist/index.js").length, 1);
  assert.throws(
    () =>
      runtimeFileTotal([
        { path: "x", size: Number.MAX_SAFE_INTEGER, mode: 0o644, sha256: "a".repeat(64) },
        { path: "y", size: 1, mode: 0o644, sha256: "b".repeat(64) },
      ]),
    /overflow/,
  );
  const directory = await mkdtemp(resolve(tmpdir(), "fortipi-real-runtime-layout-"));
  try {
    let cli: Awaited<ReturnType<typeof createRuntimeLayout>> | undefined;
    for (const owner of closure.owners) {
      const layout = await createRuntimeLayout(
        closure,
        owner.sourceName,
        resolve(directory, owner.sourceName),
      );
      assert.equal(layout.closureSha256, runtimeClosureDigest(closure));
      assert.equal(
        layout.publicationReady,
        false,
        "A source layout is not retained archive authority",
      );
      if (owner.sourceName === "fortipi-cli") cli = layout;
    }
    assert.ok(cli);
    const actualCli = cli;
    // Independent exact-version oracle from the approved distribution review.
    for (const [name, versions] of [
      ["@smithy/node-http-handler", ["4.12.1", "4.14.2"]],
      ["@aws-sdk/token-providers", ["3.1127.0", "3.1166.0"]],
      ["https-proxy-agent", ["7.0.6", "9.1.0"]],
      ["agent-base", ["7.1.4", "9.0.0"]],
      ["undici", ["7.30.5", "8.14.1"]],
    ] as const) {
      const instances: ((typeof actualCli.instances)[number] | undefined)[] = versions.map(
        (version) =>
          actualCli.instances.find(
            (instance) => instance.context.split("(")[0] === `${name}@${version}`,
          ),
      );
      assert.ok(instances.every(Boolean), `Missing actual duplicate-version instance: ${name}`);
      assert.notEqual(
        instances[0]?.directory,
        instances[1]?.directory,
        `Conflated actual addresses: ${name}`,
      );
    }
    assert.ok(
      actualCli.instances.some((instance) => instance.context.split("(")[0] === "ws@8.23.4"),
    );
    const patched = closure.archives.find((value) => value.name === "@earendil-works/pi-ai");
    assert.ok(patched);
    assert.equal(patched.id, "@earendil-works/pi-ai@1.6.0");
    assert.equal(patched.patch, null, "The upstream schema fix needs no local transformation");
    const patchedPath = "dist/api/anthropic-messages.js";
    const patchedInstance = cli.instances.find(
      (instance) => instance.context.split("(")[0] === patched.id,
    );
    assert.ok(patchedInstance);
    const raw = await archive(patched.name, patched.version, patched.integrity, repository);
    assert.equal(hash(raw), patched.archiveSha256);
    let originalPatchInput: Buffer | undefined;
    for await (const entry of entries(raw))
      if (entry.path.split("/").slice(1).join("/") === patchedPath)
        originalPatchInput = Buffer.from(await entry.bytes());
    assert.ok(originalPatchInput);
    assert.equal(
      hash(originalPatchInput),
      patched.files.find((file) => file.path === patchedPath)?.sha256,
    );
    const patchedFile = resolve(cli.directory, patchedInstance.directory, patchedPath);
    const actualPatched = await readFile(patchedFile);
    assert.deepEqual(
      actualPatched,
      originalPatchInput,
      "Retired patch output must equal the authenticated upstream member",
    );
    const changedUpstream = Buffer.from(originalPatchInput);
    changedUpstream[0] = changedUpstream[0]! ^ 1;
    await writeFile(`${patchedFile}.missing-patch`, changedUpstream, {
      flag: "wx",
      mode: 0o644,
    });
    await rename(`${patchedFile}.missing-patch`, patchedFile);
    await assert.rejects(reverifyRuntimeLayout(cli), /Producer bytes differ/);
    await writeFile(`${patchedFile}.restore`, actualPatched, { flag: "wx", mode: 0o644 });
    await rename(`${patchedFile}.restore`, patchedFile);
    const target = cli.instances.find((instance) => instance.context === "agent-base@7.1.4");
    assert.ok(target);
    const path = resolve(cli.directory, target.directory, "dist/index.js");
    const original = await readFile(path);
    const changed = Buffer.from(original);
    changed[0] = changed[0]! ^ 1;
    // Replace the controlled file inode: never mutate a content-store hardlink.
    await writeFile(`${path}.changed`, changed, { flag: "wx", mode: 0o644 });
    await rename(`${path}.changed`, path);
    await assert.rejects(reverifyRuntimeLayout(cli), /Producer bytes differ/);
  } finally {
    await rm(directory, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  }
});

test("supported ordinary packs authenticate final dependency paths and preserve five duplicate-version groups", {
  timeout: 240_000,
}, async (t) => {
  const closure = await collectRuntimeClosure(repository);
  const directory = await mkdtemp(resolve(tmpdir(), "fortipi-real-runtime-packs-"));
  try {
    for (const owner of closure.owners) {
      const bundle = await createRuntimeBundle(
        closure,
        owner.sourceName,
        resolve(directory, owner.sourceName),
      );
      const plan = bundle.plan;
      assertTrustedRuntimePlan(plan);
      assert.throws(
        () => assertTrustedRuntimePlan(JSON.parse(JSON.stringify(plan))),
        /authenticated source/,
      );
      assert.equal(plan.publicationReady, false);
      assert.equal(
        plan.totalBytes,
        plan.files.reduce((sum, file) => sum + file.size, 0),
      );
      assert.ok(
        !plan.files.some((file) =>
          /\.(?:node(?:\.wasm)?|dylib|dll|so(?:\.\d+)*|exe)$/i.test(file.path),
        ),
      );
      assert.ok(
        !plan.files.some(
          (file) =>
            file.path.includes("/fortipi-contract/") || file.path.includes("/fortipi-client/"),
        ),
        "Owned Contract/Client dependencies stay external and shared",
      );
      assert.ok(
        plan.files.every(
          (file) => file.path.startsWith("node_modules/") && !file.path.includes("/.pnpm/"),
        ),
      );
      for (const [name, version] of Object.entries(plan.externalNative))
        assert.ok(
          closure.archives.some(
            (source) => source.name === name && source.version === version && source.externalNative,
          ),
        );
      if (owner.sourceName === "fortipi-cli") {
        for (const id of Object.keys(manifestChanges)) {
          const address = plan.addresses.find(({ context }) => context.split("(")[0] === id);
          const source = closure.archives.find((archive) => archive.id === id);
          const review = source?.patch?.files["package.json"];
          assert.ok(address && source && review);
          const packed = plan.files.find(({ path }) => path === `${address.path}/package.json`);
          assert.equal(packed?.sha256, review.patchedSha256, `Packed patched manifest: ${id}`);
          assert.notEqual(packed?.sha256, source.manifestSha256);
        }
        assert.equal(plan.externalNative["@img/sharp-wasm32"], "0.35.5");
        assert.ok(
          !plan.addresses.some((item) => item.context.split("(")[0] === "@img/sharp-wasm32@0.35.5"),
        );
        assert.ok(
          !plan.files.some(
            (file) =>
              file.path.includes("/@img/sharp-wasm32/") ||
              file.sha256 === "22f22b41516f08077500b3472fc1c4ee55f9686cbb90cef361b71f0bee94a440",
          ),
        );
        const miniflare = closure.archives.find((value) => value.id === "miniflare@5.20261207.1");
        assert.ok(miniflare);
        const allowedWasm = miniflare.files.filter((file) => file.path.endsWith(".wasm"));
        assert.equal(allowedWasm.length, 1);
        for (const file of allowedWasm)
          assert.ok(
            plan.files.some(
              (actual) =>
                actual.path.endsWith(`/miniflare/${file.path}`) &&
                actual.size === file.size &&
                actual.sha256 === file.sha256,
            ),
            "Keep the independently reviewed MIT Markdown WASM member",
          );
        const manifest = JSON.parse(
          await readFile(resolve(bundle.directory, "package.json"), "utf8"),
        );
        assert.equal(manifest.optionalDependencies["@img/sharp-wasm32"], "0.35.5");
        assert.equal(
          manifest.dependencies["@img/sharp-wasm32"],
          undefined,
          "An optional foreign-platform native branch must not become a mandatory Darwin install",
        );
        for (const [name, versions] of [
          ["@smithy/node-http-handler", ["4.12.1", "4.14.2"]],
          ["@aws-sdk/token-providers", ["3.1127.0", "3.1166.0"]],
          ["https-proxy-agent", ["7.0.6", "9.1.0"]],
          ["agent-base", ["7.1.4", "9.0.0"]],
          ["undici", ["7.30.5", "8.14.1"]],
        ] as const) {
          const paths = versions.map(
            (version) =>
              plan.addresses.find((item) => item.context.split("(")[0] === `${name}@${version}`)
                ?.path,
          );
          assert.ok(paths.every(Boolean), `Missing published exact-version address: ${name}`);
          assert.notEqual(paths[0], paths[1]);
        }
        assert.ok(
          plan.addresses.some((address) => address.context.split("(")[0] === "ws@8.23.4"),
          "The ordinary CLI plan must retain the reviewed ws resolution",
        );
        assert.ok(
          plan.blockedConveyancePaths.some((path) =>
            path.includes("/@anthropic-ai/sdk/lib/credentials/"),
          ),
          "Existing path policy remains explicitly unresolved; the source plan is not a waiver",
        );
      }
      t.diagnostic(
        JSON.stringify({
          sourceName: owner.sourceName,
          files: plan.files.length,
          bytes: plan.totalBytes,
          addresses: plan.addresses.length,
          producerPack: bundle.producerPack,
        }),
      );
    }
  } finally {
    await rm(directory, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
  }
});
