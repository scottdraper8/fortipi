// Build-time producer only; never execute a Worker, contact an account or collect credentials.

import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { createReadStream } from "node:fs";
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
  writeFile,
} from "node:fs/promises";
import { basename, dirname, relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { parse } from "@babel/parser";
import { type Node, VISITOR_KEYS } from "@babel/types";
import { canonicalJson } from "fortipi-contract";
import { version as compilerVersion } from "typescript";
import { scanRootfs } from "../../../apps/worker/container/rootfs.ts";
import { dependencyPatches, patchStatus } from "../../../scripts/dependency-patches.ts";
import { hashFile, verifyKitInventory } from "../../../scripts/image-source-distribution.ts";
import {
  assertWorkerdCompatibilityFlags,
  verifyWorkerdSecurity,
} from "../../../scripts/workerd-security.ts";
import type { AssetManifest } from "../src/asset-manifest.ts";
import { assetPath } from "../src/asset-manifest.ts";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "../../..");
const workerRoot = resolve(root, "apps/worker");
const generatedValidatorDirectory = resolve(workerRoot, ".generated");
const sha256 = (data: Uint8Array | string) => createHash("sha256").update(data).digest("hex");
const json = async (path: string) => JSON.parse(await readFile(path, "utf8"));
const git = async (...args: string[]) =>
  (await promisify(execFile)("git", args, { cwd: root, timeout: 15_000 })).stdout.trim();
const inside = (parent: string, path: string) => path.startsWith(`${parent}${sep}`);
const safe = assetPath;
const workerExternals = new Set([
  "cloudflare:workers",
  "node:async_hooks",
  "node:crypto",
  "node:diagnostics_channel",
  "node:events",
  "node:fs",
]);

function visitSyntax(node: Node, visitor: (node: Node) => void): void {
  visitor(node);
  const record = node as unknown as Record<string, unknown>;
  for (const key of VISITOR_KEYS[node.type] ?? []) {
    const value = record[key];
    if (Array.isArray(value))
      for (const child of value) {
        if (child) visitSyntax(child as Node, visitor);
      }
    else if (value && typeof value === "object") visitSyntax(value as Node, visitor);
  }
}

function staticString(node: Node): string | undefined {
  if (node.type === "StringLiteral") return node.value;
  if (node.type === "TemplateLiteral") {
    let value = node.quasis[0]?.value.cooked ?? "";
    for (let index = 0; index < node.expressions.length; index += 1) {
      const expression = staticString(node.expressions[index] as Node);
      if (expression === undefined) return undefined;
      value += expression + (node.quasis[index + 1]?.value.cooked ?? "");
    }
    return value;
  }
  if (node.type === "BinaryExpression" && node.operator === "+") {
    const left = staticString(node.left);
    const right = staticString(node.right);
    return left === undefined || right === undefined ? undefined : left + right;
  }
  return undefined;
}

export function assertNoExecutableRequire(source: string, name: string): void {
  const parsed = parse(source, { sourceType: "module", createImportExpressions: true });
  const aliases = new Set<string>();
  visitSyntax(parsed, (node) => {
    if (
      node.type === "VariableDeclarator" &&
      node.id.type === "Identifier" &&
      node.init &&
      (staticString(node.init) === "require" ||
        (node.init.type === "Identifier" && aliases.has(node.init.name)))
    )
      aliases.add(node.id.name);
  });
  const resolvedString = (node: Node): string | undefined =>
    node.type === "Identifier" && aliases.has(node.name) ? "require" : staticString(node);
  visitSyntax(parsed, (node) => {
    const reflectedRequire =
      node.type === "CallExpression" &&
      node.callee.type === "MemberExpression" &&
      !node.callee.computed &&
      node.callee.object.type === "Identifier" &&
      (node.callee.object.name === "Reflect" || node.callee.object.name === "Object") &&
      node.callee.property.type === "Identifier" &&
      ["get", "getOwnPropertyDescriptor"].includes(node.callee.property.name) &&
      node.arguments[1] !== undefined &&
      node.arguments[1].type !== "SpreadElement" &&
      resolvedString(node.arguments[1]) === "require";
    const requireSurface =
      (node.type === "Identifier" && node.name === "require") ||
      ((node.type === "MemberExpression" || node.type === "OptionalMemberExpression") &&
        node.computed &&
        resolvedString(node.property) === "require") ||
      ((node.type === "ObjectProperty" || node.type === "ObjectMethod") &&
        node.computed &&
        resolvedString(node.key) === "require") ||
      reflectedRequire;
    assert.ok(!requireSurface, `Worker retains an executable CommonJS require surface: ${name}`);
  });
}

export async function regularFiles(directory: string, prefix = ""): Promise<string[]> {
  const stat = await lstat(directory);
  assert.ok(stat.isDirectory() && !stat.isSymbolicLink(), "Asset directory must be real");
  const result: string[] = [];
  for (const name of (await readdir(directory)).sort()) {
    const path = resolve(directory, name);
    const local = prefix ? `${prefix}/${name}` : name;
    assert.ok(safe(local), "Unsafe asset path");
    const child = await lstat(path);
    assert.ok(!child.isSymbolicLink(), "Linked asset input");
    if (child.isDirectory()) result.push(...(await regularFiles(path, local)));
    else {
      assert.ok(child.isFile() && child.nlink === 1, "Special or hard-linked asset input");
      result.push(local);
    }
  }
  return result;
}

/** Inspect real emitted syntax, independently of the producer's module inventory. */
function emittedWorkerClosure(files: ReadonlyMap<string, Uint8Array>, entry: string): string[] {
  assert.ok(safe(entry), "Unsafe Worker entry");
  const all = new Set(files.keys());
  const reached = new Set<string>();
  const required = [entry];
  const exports = new Set<string>();
  const virtualRoot = resolve(sep, "worker");
  while (required.length) {
    const name = required.pop();
    assert.ok(name && all.has(name), "Missing emitted Worker dependency");
    if (reached.has(name)) continue;
    reached.add(name);
    if (!/\.(?:m?js)$/.test(name)) continue;
    const bytes = files.get(name);
    assert.ok(bytes, "Missing emitted Worker bytes");
    const source = parse(new TextDecoder().decode(bytes), {
      sourceType: "module",
      createImportExpressions: true,
    });
    const dependency = (value: unknown) => {
      assert.ok(value && typeof value === "object", "Unbounded Worker module import");
      const literal = value as { type?: string; value?: unknown };
      assert.ok(
        literal.type === "StringLiteral" && typeof literal.value === "string",
        "Unbounded Worker module import",
      );
      const specifier = literal.value;
      if (/^(?:node:|cloudflare:|cloudflare-internal:)/.test(specifier)) {
        assert.ok(
          workerExternals.has(specifier),
          `Unexpected external Worker import: ${specifier}`,
        );
        return;
      }
      assert.ok(
        specifier.startsWith("./") || specifier.startsWith("../"),
        "Bare or remote Worker import",
      );
      const path = resolve(virtualRoot, dirname(name), specifier);
      assert.ok(inside(virtualRoot, path), "Worker import escapes bundle");
      required.push(relative(virtualRoot, path).split(sep).join("/"));
    };
    visitSyntax(source, (node) => {
      if (node.type === "ImportDeclaration") dependency(node.source);
      if (node.type === "ExportNamedDeclaration") {
        if (node.source) dependency(node.source);
        if (name === entry)
          for (const item of node.specifiers) {
            if (item.type === "ExportSpecifier")
              exports.add(
                item.exported.type === "Identifier" ? item.exported.name : item.exported.value,
              );
          }
      }
      if (node.type === "ExportDefaultDeclaration" && name === entry) exports.add("default");
      // Runtime-selected loaders are service/runtime behavior. Statically reducible
      // expressions remain part of the emitted dependency closure and allowlist.
      if (node.type === "ImportExpression") {
        const specifier = staticString(node.source);
        if (specifier !== undefined) dependency({ type: "StringLiteral", value: specifier });
      }
    });
  }
  for (const name of [
    "default",
    "ControlPlane",
    "RetiredControlPlane",
    "RetiredControlPlanePreview",
    "AgentSession",
    "WorkspaceObject",
    "WorkspaceProxy",
    "LinuxContainerHost",
  ])
    assert.ok(exports.has(name), `Missing actual Worker export: ${name}`);
  for (const name of all)
    assert.ok(
      reached.has(name) ||
        name === "metafile.json" ||
        name === "README.md" ||
        name.endsWith(".map"),
      "Unexpected Worker output",
    );
  return [...reached].sort();
}

export async function workerClosure(directory: string, entry: string): Promise<string[]> {
  const files = new Map<string, Uint8Array>();
  for (const name of await regularFiles(directory))
    files.set(name, await readFile(resolve(directory, name)));
  return emittedWorkerClosure(files, entry);
}

interface Meta {
  inputs: Record<
    string,
    {
      bytes: number;
      imports?: { path: string; external?: boolean }[];
    }
  >;
  outputs: Record<string, { entryPoint?: string; exports: string[] }>;
}

async function independentlyRebuildWorker(
  workerRoot: string,
  build: string,
  generatedHashes: ReadonlyMap<string, string>,
): Promise<{ metadata: Meta; files: ReadonlyMap<string, Uint8Array> }> {
  const stage = await mkdtemp(resolve(workerRoot, "dist/.worker-verification-"));
  try {
    await promisify(execFile)(
      process.execPath,
      [
        "node_modules/wrangler/bin/wrangler.js",
        "deploy",
        "--dry-run",
        "--outdir",
        stage,
        "--metafile",
        resolve(stage, "metafile.json"),
      ],
      { cwd: workerRoot, timeout: 120_000, maxBuffer: 1024 * 1024 },
    );
    const metadata = (await json(resolve(stage, "metafile.json"))) as Meta;
    const sourceMap = (await json(resolve(stage, "index.js.map"))) as {
      sources?: unknown;
      sourcesContent?: unknown;
    };
    assert.ok(Array.isArray(sourceMap.sources) && Array.isArray(sourceMap.sourcesContent));
    assert.equal(sourceMap.sources.length, sourceMap.sourcesContent.length);
    const observedGenerated = new Map<string, string>();
    for (let index = 0; index < sourceMap.sources.length; index += 1) {
      const source: unknown = sourceMap.sources[index];
      const content: unknown = sourceMap.sourcesContent[index];
      assert.equal(typeof source, "string");
      if (!inside(generatedValidatorDirectory, resolve(stage, source as string))) continue;
      assert.equal(typeof content, "string");
      observedGenerated.set(
        relative(generatedValidatorDirectory, resolve(stage, source as string))
          .split(sep)
          .join("/"),
        sha256(content as string),
      );
    }
    assert.deepEqual(
      [...observedGenerated].sort(([left], [right]) => left.localeCompare(right)),
      [...generatedHashes].sort(([left], [right]) => left.localeCompare(right)),
      "Bundled generated validator sources differ",
    );
    const files = new Map<string, Uint8Array>();
    for (const name of await regularFiles(stage))
      files.set(name, await readFile(resolve(stage, name)));
    const uploadable = (names: string[]) =>
      names.filter(
        (name) => name !== "README.md" && name !== "metafile.json" && !name.endsWith(".map"),
      );
    const expected = uploadable([...files.keys()]);
    const actual = uploadable(await regularFiles(build));
    assert.deepEqual(actual, expected, "Independent Worker output inventory differs");
    for (const name of expected)
      assert.deepEqual(
        await readFile(resolve(build, name)),
        files.get(name),
        `Independent Worker output differs: ${name}`,
      );
    return { metadata, files };
  } finally {
    await rm(stage, { recursive: true, force: true });
  }
}

export function verifyGeneratedValidatorClosure(metadata: Meta, workerRoot: string): void {
  const inputs = new Map<string, Meta["inputs"][string]>();
  for (const [name, input] of Object.entries(metadata.inputs)) {
    const normalized = name.replaceAll("\\", "/");
    assert.ok(!inputs.has(normalized), `Colliding Worker metadata input: ${normalized}`);
    inputs.set(normalized, input);
  }
  const names = new Set(inputs.keys());
  const roots = [...names].filter((name) =>
    inside(generatedValidatorDirectory, resolve(workerRoot, name)),
  );
  assert.deepEqual(
    roots.map((name) => relative(generatedValidatorDirectory, resolve(workerRoot, name))).sort(),
    ["registry.js", "standalone-contract.js", "standalone-execution.js", "standalone-tree.js"],
  );
  for (const name of names)
    if (/\/node_modules\/ajv\/dist\//.test(`/${name}`))
      assert.match(
        name,
        /\/node_modules\/ajv\/dist\/runtime\/(?:equal|ucs2length)\.js$/,
        "Ajv compiler or unsupported runtime helper reached the Worker",
      );
  const reached = new Set<string>();
  const pending = [...roots];
  while (pending.length) {
    const name = pending.pop();
    assert.ok(name && names.has(name), "Generated validator dependency is missing");
    if (reached.has(name)) continue;
    reached.add(name);
    const imports = inputs.get(name)?.imports;
    assert.ok(Array.isArray(imports), `Generated validator metadata imports missing: ${name}`);
    for (const item of imports) {
      const direct: string = item.path.replaceAll("\\", "/");
      if (item.external) {
        assert.equal(direct, "<runtime>", "Unexpected external generated validator dependency");
        continue;
      }
      const relativeImport: string = relative(
        workerRoot,
        resolve(workerRoot, dirname(name), direct),
      ).replaceAll("\\", "/");
      const dependency: string = names.has(direct) ? direct : relativeImport;
      assert.ok(names.has(dependency), `Unknown generated validator dependency: ${direct}`);
      pending.push(dependency);
    }
  }
  for (const name of reached) {
    const path = resolve(workerRoot, name);
    if (inside(generatedValidatorDirectory, path)) continue;
    assert.match(
      name,
      /\/node_modules\/(?:ajv\/dist\/runtime\/(?:equal|ucs2length)\.js|fast-deep-equal\/index\.js)$/,
      "Unexpected generated validator dependency",
    );
  }
}
interface Inventory {
  packages: {
    id: string;
    license: string;
    archiveSha256: string;
    manifestSha256: string;
    distribution: string;
  }[];
}

export async function packageWorkerAssets(options: {
  workerBuild: string;
  commit: string;
  version: string;
  /** Private test output only; the stable CLI always emits the canonical package tree. */
  outputDirectory?: string;
}): Promise<AssetManifest> {
  const patches = await dependencyPatches(root, true);
  assert.equal(process.versions.node, "26.15.1", "Pinned Node required");
  await verifyWorkerdSecurity(root);
  assert.match(options.commit, /^[a-f0-9]{40}$/);
  assert.equal(await git("rev-parse", "HEAD"), options.commit, "Checkout commit differs");
  assert.equal(
    await git(
      "status",
      "--porcelain=v1",
      "--untracked-files=all",
      "--",
      "apps/worker/src",
      "apps/worker/scripts",
      "apps/worker/wrangler.jsonc",
      "apps/worker/wrangler.container.template.json",
      "apps/worker/workerd-security.json",
      "apps/worker/container/rootfs.ts",
      "packages/fortipi-contract",
      "packages/fortipi-cli/scripts/package-worker-assets.ts",
      "packages/fortipi-cli/src/asset-manifest.ts",
      "scripts/dependency-patches.ts",
      "scripts/image-source-distribution.ts",
      "scripts/pnpm-executable.ts",
      "scripts/workerd-security.ts",
      "package.json",
      "pnpm-lock.yaml",
      "pnpm-workspace.yaml",
      "patches",
    ),
    "",
    "Worker packaging inputs must be tracked and clean",
  );
  const build = resolve(root, options.workerBuild);
  assert.equal(await realpath(build), build, "Worker build must be canonical");
  assert.equal(
    build,
    resolve(root, "apps/worker/dist/worker"),
    "Canonical Worker producer required",
  );
  const manifest = await json(resolve(root, "package.json"));
  const cli = await json(resolve(root, "packages/fortipi-cli/package.json"));
  const wranglerPackage = await json(
    resolve(root, "apps/worker/node_modules/wrangler/package.json"),
  );
  assert.equal(options.version, manifest.version);
  assert.equal(options.version, cli.version);
  assert.equal(wranglerPackage.version, "4.172.1");
  assert.equal(compilerVersion, manifest.devDependencies.typescript);
  const { verifyPnpmExecutable, pnpmExecutable } = await import(
    "../../../scripts/pnpm-executable.ts"
  );
  await verifyPnpmExecutable(await pnpmExecutable());
  const { verifyGeneratedValidators } = await import(
    "../../../apps/worker/scripts/generate-validators.ts"
  );
  await verifyGeneratedValidators();
  const generatedManifest = (await json(resolve(generatedValidatorDirectory, "manifest.json"))) as {
    sourceInputs: { path: string; sha256: string }[];
    files: { path: string; size: number; sha256: string }[];
  };
  assert.ok(
    Array.isArray(generatedManifest.sourceInputs) && generatedManifest.sourceInputs.length > 2,
    "Missing generated validator source inventory",
  );
  assert.ok(Array.isArray(generatedManifest.files), "Missing generated validator file inventory");
  const generatedHashes = new Map<string, string>();
  for (const record of generatedManifest.files) {
    assert.ok(safe(record.path));
    assert.match(record.sha256, /^[a-f0-9]{64}$/);
    const bytes = await readFile(resolve(generatedValidatorDirectory, record.path));
    assert.equal(bytes.byteLength, record.size, `Generated validator size differs: ${record.path}`);
    assert.equal(sha256(bytes), record.sha256, `Generated validator hash differs: ${record.path}`);
    if (record.path.endsWith(".js")) generatedHashes.set(record.path, record.sha256);
  }
  assert.deepEqual([...generatedHashes.keys()].sort(), [
    "registry.js",
    "standalone-contract.js",
    "standalone-execution.js",
    "standalone-tree.js",
  ]);
  const verified = await independentlyRebuildWorker(workerRoot, build, generatedHashes);
  const metadata = verified.metadata;
  assert.ok(Object.keys(metadata.inputs).length > 0, "Real Worker metafile required");
  const outputs = Object.entries(metadata.outputs).filter(([, value]) =>
    value.entryPoint?.replaceAll("\\", "/").endsWith("src/index.ts"),
  );
  assert.equal(outputs.length, 1, "Actual Worker entry must be unambiguous");
  verifyGeneratedValidatorClosure(metadata, workerRoot);
  const output = outputs[0];
  assert.ok(output && basename(output[0]) === "index.js", "Canonical Worker entry required");
  const entry = "index.js";
  const closure = emittedWorkerClosure(verified.files, entry);
  let closureBytes = 0;
  for (const name of closure) {
    const bytes = verified.files.get(name);
    assert.ok(bytes, `Missing verified Worker bytes: ${name}`);
    closureBytes += bytes.byteLength;
    if (/\.m?js$/.test(name)) assertNoExecutableRequire(new TextDecoder().decode(bytes), name);
  }
  assert.ok(closureBytes <= 64 * 1024 * 1024, "Worker closure exceeds internal 64 MiB limit");
  const inventory = (await json(resolve(root, "dist/supply-chain/inventory.json"))) as Inventory;
  const packages = new Set<string>();
  const ownedInputs: string[] = generatedManifest.sourceInputs.map((input) => {
    assert.match(input.path, /^(?:apps\/worker|packages\/fortipi-contract)\//);
    assert.match(input.sha256, /^[a-f0-9]{64}$/);
    return input.path;
  });
  const generatedInputs = new Set<string>();
  assert.ok(
    Object.keys(metadata.inputs).some(
      (name) => resolve(workerRoot, name) === resolve(workerRoot, "src/index.ts"),
    ),
    "Actual Worker entry source is missing from producer metadata",
  );
  for (const name of Object.keys(metadata.inputs)) {
    if (
      name.startsWith("\0") ||
      /^(?:node:|cloudflare:|cloudflare-internal:|node-built-in-modules:)/.test(name)
    )
      continue; // Known Wrangler host virtual modules have no package bytes.
    const path = resolve(workerRoot, name);
    assert.ok(inside(root, path), "Worker input escaped repository");
    assert.ok(inside(root, await realpath(path)), "Worker input resolved outside checkout");
    const stat = await lstat(path);
    assert.ok(
      stat.isFile() && !stat.isSymbolicLink() && stat.size === metadata.inputs[name]?.bytes,
      "Worker input differs from producer metadata",
    );
    // The root build compiles contract/dist with the pinned compiler before bundling.
    // Its tracked sources/schemas are covered by the whole-contract clean-tree check.
    if (inside(generatedValidatorDirectory, path))
      generatedInputs.add(relative(generatedValidatorDirectory, path).split(sep).join("/"));
    else if (
      !path.includes(`${sep}node_modules${sep}`) &&
      !inside(resolve(root, "packages/fortipi-contract/dist"), path)
    )
      ownedInputs.push(relative(root, path));
    let parent = dirname(path);
    while (inside(root, parent)) {
      try {
        const pkg = await json(resolve(parent, "package.json"));
        if (!String(pkg.name).startsWith("fortipi") && pkg.name !== "@fortipi/worker") {
          const id = `${pkg.name}@${pkg.version}`;
          const reviewed = inventory.packages.find((p) => p.id === id);
          assert.ok(
            reviewed && !/external deployment tool/.test(reviewed.distribution),
            "Unreviewed or deployment-tool Worker input",
          );
          packages.add(id);
        }
        break;
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
      }
      parent = dirname(parent);
    }
  }
  assert.deepEqual([...generatedInputs].sort(), [
    "registry.js",
    "standalone-contract.js",
    "standalone-execution.js",
    "standalone-tree.js",
  ]);
  const trackedInputs = [...new Set(ownedInputs)].sort();
  assert.ok(trackedInputs.length > 0);
  await git("ls-files", "--error-unmatch", "--", ...trackedInputs);
  await git("diff", "--exit-code", "HEAD", "--", ...trackedInputs);
  const destination = options.outputDirectory
    ? resolve(options.outputDirectory)
    : resolve(root, "packages/fortipi-cli/worker-assets");
  assert.ok(
    !options.outputDirectory || inside(resolve(root, "dist"), destination),
    "Test output must remain in ignored build storage",
  );
  const stage = await mkdtemp(resolve(root, "packages/fortipi-cli/.worker-assets-"));
  const records: AssetManifest["files"] = [];
  let imageRecord: AssetManifest["image"];
  const put = async (
    path: string,
    bytes: Uint8Array | string,
    kind: AssetManifest["files"][number]["kind"],
  ) => {
    assert.ok(safe(path) && !records.some((r) => r.path === path), "Unsafe or duplicate asset");
    assert.ok(
      !/(?:^|\/)(?:\.env|auth\.json|node_modules|\.wrangler)(?:\/|$)/.test(path),
      "Forbidden asset",
    );
    if (typeof bytes === "string") assert.ok(!bytes.includes(root), "Machine path in asset");
    await mkdir(dirname(resolve(stage, path)), { recursive: true, mode: 0o755 });
    await writeFile(resolve(stage, path), bytes, { flag: "wx", mode: 0o644 });
    records.push({ path, kind, size: Buffer.byteLength(bytes), sha256: sha256(bytes) });
  };
  try {
    for (const name of closure) {
      const bytes = verified.files.get(name);
      assert.ok(bytes, `Missing verified Worker bytes: ${name}`);
      await put(
        `worker/${name}`,
        /\.m?js$/.test(name)
          ? new TextDecoder().decode(bytes).replace(/^\/\/# sourceMappingURL=.*(?:\r?\n|$)/gm, "")
          : bytes,
        "worker",
      );
    }
    const { unstable_readConfig } = await import("wrangler");
    const config = unstable_readConfig(
      { config: resolve(workerRoot, "wrangler.jsonc") },
      { preserveOriginalMain: true },
    );
    assertWorkerdCompatibilityFlags(config.compatibility_flags);
    const fields = [
      "compatibility_date",
      "compatibility_flags",
      "workers_dev",
      "durable_objects",
      "migrations",
      "ai",
      "rules",
      "find_additional_modules",
      "observability",
      "limits",
    ] as const;
    const base: Record<string, unknown> = {};
    for (const key of fields) if (config[key] !== undefined) base[key] = config[key];
    base.main = `./assets/worker/${entry}`;
    base.no_bundle = true;
    base.find_additional_modules = true;
    await put("templates/wrangler.base.json", `${canonicalJson(base)}\n`, "template");
    const overlay = await json(resolve(workerRoot, "wrangler.container.template.json"));
    assert.ok(
      Object.keys(overlay).every((k) =>
        ["compatibility_flags", "durable_objects", "migrations", "containers"].includes(k),
      ),
      "Unexpected Linux template field",
    );
    assertWorkerdCompatibilityFlags(overlay.compatibility_flags);
    assert.deepEqual(overlay.compatibility_flags, config.compatibility_flags);
    for (const container of overlay.containers) {
      assert.equal(container.images.computerd.dockerfile, "./container/Dockerfile");
      assert.equal(container.images.computerd.build_context, "./container");
      container.images.computerd = {
        dockerfile: "./assets/linux/container/Dockerfile",
        build_context: "./assets/linux/container",
      };
    }
    await put("templates/wrangler.container.json", `${canonicalJson(overlay)}\n`, "template");
    const schemas = resolve(root, "packages/fortipi-contract/schemas");
    for (const name of await regularFiles(schemas))
      await put(`contracts/schemas/${name}`, await readFile(resolve(schemas, name)), "contract");
    const openapi = await readFile(resolve(root, "packages/fortipi-contract/openapi.yaml"));
    JSON.parse(openapi.toString());
    await put("contracts/openapi.json", openapi, "contract");
    // Missing canonical image/context blocks a complete package; no substitute is emitted.
    const imagePath = resolve(workerRoot, "dist/container/image-metadata.json");
    try {
      const image = await json(imagePath);
      assert.equal(image.schemaVersion, 1);
      assert.match(image.imageId, /^sha256:[a-f0-9]{64}$/);
      assert.match(image.builtManifestDigest, /^sha256:[a-f0-9]{64}$/);
      assert.equal(image.builtManifestSource, "docker-save-oci");
      assert.equal(image.platform, "linux/amd64");
      assert.equal(image.registryDigest, null, "Registry image handoff needs separate review");
      assert.match(image.sourceCommit, /^[a-f0-9]{40}$/);
      await git("diff", "--exit-code", image.sourceCommit, "HEAD", "--", "apps/worker/container");
      assert.equal(
        image.freezeSha256,
        sha256(await readFile(resolve(workerRoot, "container/debian-freeze.json"))),
      );
      const context = resolve(workerRoot, "dist/container/context");
      // A fresh asset inventory cannot bind changed inputs to an already-built
      // image. Use the exact source kit recorded by that image, not today's kit.
      const kit = resolve(workerRoot, "dist/container/sources-and-notices.tar");
      assert.match(image.sourceKitSha256, /^[a-f0-9]{64}$/);
      assert.equal(await hashFile(kit), image.sourceKitSha256, "Image source-kit changed");
      const conveyed = await scanRootfs(
        createReadStream(kit),
        undefined,
        new Set(["source-kit-inventory.json", "source-revision.json"]),
      );
      const inventoryBytes = conveyed.get("source-kit-inventory.json")?.data;
      const revisionBytes = conveyed.get("source-revision.json")?.data;
      assert.ok(inventoryBytes && revisionBytes, "Image source-kit records missing");
      verifyKitInventory(conveyed, JSON.parse(inventoryBytes.toString()));
      const revision = JSON.parse(revisionBytes.toString());
      assert.equal(revision.sourceCommit, image.sourceCommit, "Image source-kit revision differs");
      assert.equal(revision.recipeMatchesCommit, true, "Image source-kit is construction-only");
      assert.equal(
        conveyed.get("fortipi-source.tar")?.sha256,
        revision.sourceArchiveSha256,
        "Image source-kit source archive changed",
      );
      assert.equal(
        conveyed.get("source-kit-recipe/debian-freeze.json")?.sha256,
        image.freezeSha256,
        "Image source-kit package freeze differs",
      );
      assert.deepEqual(
        await readFile(resolve(context, "Dockerfile")),
        await readFile(resolve(workerRoot, "container/Dockerfile")),
        "Image context recipe changed",
      );
      const freeze = (await json(resolve(workerRoot, "container/debian-freeze.json"))) as {
        packages: { name: string; sha256: string }[];
      };
      const recipeHash = conveyed.get("source-kit-recipe/Dockerfile")?.sha256;
      assert.ok(recipeHash, "Image source-kit recipe missing");
      const embeddedBytes = await readFile(resolve(workerRoot, "container/embedded-freeze.json"));
      assert.equal(sha256(embeddedBytes), image.embeddedInventorySha256);
      assert.equal(
        conveyed.get("source-kit-recipe/embedded-freeze.json")?.sha256,
        image.embeddedInventorySha256,
        "Image source-kit daemon freeze differs",
      );
      const embedded = JSON.parse(embeddedBytes.toString()) as { binarySha256: string };
      assert.match(embedded.binarySha256, /^[a-f0-9]{64}$/);
      const expectedContext = new Map<string, string>([
        ["Dockerfile", recipeHash],
        ["computerd", embedded.binarySha256],
        ...freeze.packages.map((p): [string, string] => [`packages/${p.name}.deb`, p.sha256]),
        ...[...conveyed].flatMap(([path, entry]): [string, string][] =>
          path.startsWith("context/notices/") && entry.type === "File" && entry.sha256
            ? [[path.slice("context/".length), entry.sha256]]
            : [],
        ),
      ]);
      const contextFiles = await regularFiles(context);
      assert.deepEqual(
        [...contextFiles].sort(),
        [...expectedContext.keys()].sort(),
        "Image context/source-kit member closure changed",
      );
      for (const name of contextFiles) {
        const bytes = await readFile(resolve(context, name));
        assert.equal(sha256(bytes), expectedContext.get(name), `Image context changed: ${name}`);
        await put(`linux/container/${name}`, bytes, "linux");
      }
      const imageBytes = `${canonicalJson(image)}\n`;
      await put("linux/image-metadata.json", imageBytes, "linux");
      imageRecord = {
        sourceCommit: image.sourceCommit,
        imageId: image.imageId,
        builtManifestDigest: image.builtManifestDigest,
        registryDigest: null,
        platform: "linux/amd64",
        metadataSha256: sha256(imageBytes),
        contextInventorySha256: "",
      };
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT")
        throw new Error("Actual Linux image metadata/context producer handoff required");
      throw error;
    }
    const notices: string[] = [
      "# Bundled Worker notices",
      "",
      "Original license texts accompany the exact inputs listed below.",
      "",
    ];
    for (const id of [...packages].sort()) {
      const reviewed = inventory.packages.find((p) => p.id === id);
      assert.ok(reviewed);
      const source = resolve(root, "dist/supply-chain/licenses", id.replaceAll("/", "__"));
      const texts = await regularFiles(source);
      assert.ok(texts.length, "Missing reviewed bundled license text");
      const patch = patches[id];
      if (patch)
        assert.ok(texts.includes(patch.path), `Missing reviewed bundled dependency patch: ${id}`);
      const component = id.replace(/[^A-Za-z0-9_.-]/g, "_");
      for (const name of texts) {
        const bytes = await readFile(resolve(source, name));
        if (name === patch?.path)
          assert.equal(sha256(bytes), patch.sha256, `Bundled dependency patch changed: ${id}`);
        await put(`licenses/${component}/${name}`, bytes, "license");
      }
      notices.push(
        `- ${id}: ${reviewed.license}; original archive SHA256 ${reviewed.archiveSha256}; ${patchStatus(patches[id])}`,
      );
    }
    await put("licenses/THIRD_PARTY_NOTICES.md", `${notices.join("\n")}\n`, "license");
    await put("licenses/FortiPi-LICENSE", await readFile(resolve(root, "LICENSE")), "license");
    const result: AssetManifest = {
      schemaVersion: 1,
      packageVersion: options.version,
      sourceCommit: options.commit,
      toolchain: {
        node: manifest.fortipi.toolchain.node,
        pnpm: manifest.fortipi.toolchain.pnpm,
        wrangler: wranglerPackage.version,
        compiler: compilerVersion,
      },
      lockSha256: sha256(await readFile(resolve(root, "pnpm-lock.yaml"))),
      entry: `worker/${entry}`,
      ...(imageRecord ? { image: imageRecord } : {}),
      files: records.sort((a, b) => a.path.localeCompare(b.path, "en")),
    };
    // The consumer uses bytewise POSIX ordering rather than locale collation.
    result.files.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
    assert.equal(
      new Set(result.files.map((r) => r.path.toLowerCase())).size,
      result.files.length,
      "Case-colliding asset paths",
    );
    if (result.image)
      result.image.contextInventorySha256 = sha256(
        canonicalJson(result.files.filter((r) => r.path.startsWith("linux/container/"))),
      );
    await writeFile(resolve(stage, "asset-manifest.json"), `${canonicalJson(result)}\n`, {
      flag: "wx",
      mode: 0o644,
    });
    await chmod(stage, 0o755);
    await rm(destination, { recursive: true, force: true });
    await rename(stage, destination);
    return result;
  } catch (error) {
    await rm(stage, { recursive: true, force: true });
    throw error;
  }
}

if (import.meta.main) {
  const args = process.argv.slice(2);
  assert.equal(args.length, 6);
  assert.deepEqual([args[0], args[2], args[4]], ["--worker-build", "--commit-sha", "--version"]);
  const [workerBuild, commit, version] = [args[1], args[3], args[5]];
  assert.ok(workerBuild && commit && version);
  const manifest = await packageWorkerAssets({ workerBuild, commit, version });
  console.log(
    JSON.stringify({
      entry: manifest.entry,
      files: manifest.files.length,
      sourceCommit: manifest.sourceCommit,
    }),
  );
}
