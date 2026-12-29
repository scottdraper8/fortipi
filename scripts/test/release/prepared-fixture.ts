import { mkdir, writeFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { repository } from "../../build-workspaces.ts";
import type { TargetDescriptor } from "../../deploy-smoke.ts";
import type { PreparedVerifier } from "../../live-device-installation.ts";
import {
  canonicalJson,
  inventory,
  object,
  regularBytes,
  saveJson,
  sha256,
} from "../../verify-release-gates.ts";
import { candidate } from "./fixtures.ts";

type AssetModule = typeof import("../../../packages/fortipi-cli/dist/assets.js");

/** Fixtures that already prepare with real assets retain their original verifier source. */
export function fixturePreparedVerifier(
  {
    candidateSha256,
    preparedDirectory,
    target,
  }: {
    candidateSha256: string;
    preparedDirectory: string;
    target: TargetDescriptor;
  },
  assets?: AssetModule,
): PreparedVerifier {
  const load = async () => assets ?? import("../../../packages/fortipi-cli/dist/assets.js");
  return {
    candidateSha256,
    preparedDirectory,
    targetSha256: sha256(canonicalJson(target)),
    async read() {
      const mod = await load();
      return mod.verifyPrepared(preparedDirectory);
    },
    async readWorkerFiles() {
      const mod = await load();
      const { manifest } = await mod.verifyAssets(resolve(preparedDirectory, "assets"));
      return manifest.files.filter(({ kind }) => kind === "worker");
    },
  };
}

const fixtureFileLimit = 1024 * 1024;

/** Local compiled module closure of assets.js; bare dependencies resolve normally. */
export async function stageFixtureVerifier(isolated: string): Promise<string> {
  const dist = resolve(isolated, "dist");
  await mkdir(dist);
  for (const name of [
    "assets.js",
    "asset-manifest.js",
    "config.js",
    "errors.js",
    "profiles.js",
    "validation.js",
    "windows-helper.js",
    "wrangler.js",
  ]) {
    const bytes = await regularBytes(
      resolve(repository, "packages/fortipi-cli/dist", name),
      fixtureFileLimit,
    );
    await writeFile(resolve(dist, name), bytes, { flag: "wx", mode: 0o600 });
  }
  return pathToFileURL(resolve(dist, "assets.js")).href;
}

/** Real compiled prepare/verify over closed synthetic assets, not a built Worker or Linux image. */
export async function fixturePreparation(isolated: string, root: string, account: string) {
  const verifierUrl = await stageFixtureVerifier(isolated);
  const assets = resolve(isolated, "worker-assets");
  const c = candidate();
  const base = object(
    JSON.parse(
      (
        await regularBytes(resolve(repository, "apps/worker/wrangler.jsonc"), fixtureFileLimit)
      ).toString("utf8"),
    ),
  );
  for (const key of ["$schema", "name", "vars"]) delete base[key];
  await saveJson(resolve(assets, "templates/wrangler.base.json"), base);
  for (const path of [
    "templates/wrangler.container.json",
    "contracts/openapi.json",
    "contracts/schemas/synthetic.json",
    "linux/container/Dockerfile",
    "licenses/synthetic.txt",
    "worker/index.js",
  ]) {
    const file = resolve(assets, path);
    await mkdir(dirname(file), { recursive: true });
    await writeFile(file, "fixture bytes\n");
  }
  const image = {
    sourceCommit: c.sourceCommit,
    imageId: c.image.imageId,
    builtManifestDigest: c.image.builtManifestDigest,
    registryDigest: null,
    platform: "linux/amd64",
  };
  const metadataSha256 = await saveJson(resolve(assets, "linux/image-metadata.json"), image);
  const kinds: Record<string, string> = {
    worker: "worker",
    contracts: "contract",
    templates: "template",
    linux: "linux",
    licenses: "license",
  };
  const files = (await inventory(assets)).map(({ path, sha256, size }) => ({
    path,
    sha256,
    size,
    kind: kinds[path.split("/")[0] ?? ""],
  }));
  c.assetManifestSha256 = await saveJson(resolve(assets, "asset-manifest.json"), {
    schemaVersion: 1,
    packageVersion: c.version,
    sourceCommit: c.sourceCommit,
    lockSha256: c.hashes.lock,
    entry: "worker/index.js",
    files,
    toolchain: { node: "26.15.1", pnpm: "12.25.1", wrangler: "4.172.1", compiler: "7.0.2" },
    image: {
      ...image,
      metadataSha256,
      contextInventorySha256: sha256(
        canonicalJson(files.filter(({ path }) => path.startsWith("linux/container/"))),
      ),
    },
  });
  const target: TargetDescriptor = {
    schemaVersion: 1,
    backend: "free",
    accountBindingSha256: sha256(account),
    operator: JSON.parse(
      (
        await regularBytes(
          resolve(repository, "packages/fortipi-cli/templates/operator-config.example.json"),
          fixtureFileLimit,
        )
      ).toString("utf8"),
    ),
  };
  const operatorPath = resolve(root, "operator.json");
  await saveJson(operatorPath, target.operator);
  const mod = (await import(verifierUrl)) as AssetModule;
  return { c, target, mod, operatorPath };
}
