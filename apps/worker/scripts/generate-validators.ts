import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { access, mkdir, mkdtemp, readdir, readFile, rename, rm, writeFile } from "node:fs/promises";
import { dirname, relative, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import type { Options } from "ajv";
import { Ajv2020 } from "ajv/dist/2020.js";
import standaloneCodeImport from "ajv/dist/standalone/index.js";
import {
  customSchemaIds,
  executorWorkspaceAccessSchema,
  toolContextParameters,
  toolParameters,
  treeParameters,
} from "../src/validation/custom-schemas.ts";

assert.equal(process.versions.node, "26.13.1", "Pinned Node required");

const repository = resolve(dirname(fileURLToPath(import.meta.url)), "../../..");
const worker = resolve(repository, "apps/worker");
export const generatedValidatorDirectory = resolve(worker, ".generated");
const schemaDirectory = resolve(repository, "packages/fortipi-contract/schemas");
const ajvPackage = JSON.parse(
  await readFile(resolve(worker, "node_modules/ajv/package.json"), "utf8"),
) as { version?: string };
assert.equal(ajvPackage.version, "8.20.0", "Pinned Ajv required");
const generatedFiles = [
  "standalone-contract.js",
  "standalone-execution.js",
  "standalone-tree.js",
  "registry.js",
  "registry.d.ts",
  "manifest.json",
] as const;
const totalSourceLimit = 8 * 1024 * 1024;
const fileSourceLimit = 6 * 1024 * 1024;

type JsonSchema = Record<string, unknown> & {
  $id: string;
  $defs: Record<string, unknown>;
};
type Generated = ReadonlyMap<(typeof generatedFiles)[number], string>;
type StandaloneCode = (
  ajv: InstanceType<typeof Ajv2020>,
  definitions: Record<string, string>,
) => string;

function callable(value: unknown): StandaloneCode | undefined {
  if (typeof value === "function") return value as StandaloneCode;
  if (value === null || typeof value !== "object") return undefined;
  const nested = Object.getOwnPropertyDescriptor(value, "default")?.value;
  return typeof nested === "function" ? (nested as StandaloneCode) : undefined;
}

function requireStandaloneCode(value: unknown): StandaloneCode {
  const found = callable(value);
  if (!found) throw new Error("Invalid Ajv standalone module");
  return found;
}

const standaloneCode = requireStandaloneCode(standaloneCodeImport);

function sha256(value: string | Uint8Array): string {
  return createHash("sha256").update(value).digest("hex");
}

function identifier(value: string): string {
  const cleaned = value.replace(/[^A-Za-z0-9_$]/g, "_");
  return /^[A-Za-z_$]/.test(cleaned) ? cleaned : `_${cleaned}`;
}

async function schemas(): Promise<{ file: string; name: string; schema: JsonSchema }[]> {
  const files = (await readdir(schemaDirectory))
    .filter((file) => file.endsWith(".schema.json"))
    .sort();
  const result = [];
  for (const file of files) {
    const schema = JSON.parse(await readFile(resolve(schemaDirectory, file), "utf8")) as JsonSchema;
    if (
      typeof schema.$id !== "string" ||
      schema.$id.length === 0 ||
      schema.$defs === null ||
      typeof schema.$defs !== "object"
    )
      throw new Error(`Invalid canonical schema: ${file}`);
    result.push({ file, name: file.replace(/\.schema\.json$/, ""), schema });
  }
  if (result.length === 0) throw new Error("No canonical contract schemas");
  return result;
}

function rewriteStandalone(source: string): string {
  const frames = new Map<string, string>();
  const withoutRequires = source.replace(
    /const ([A-Za-z_$][A-Za-z0-9_$]*) = require\("ajv\/dist\/runtime\/(ucs2length|equal)"\)\.default;/g,
    (_frame, local: string, helper: string) => {
      if (frames.has(local)) throw new Error(`Duplicate standalone helper identifier: ${local}`);
      frames.set(local, helper);
      return "";
    },
  );
  if (/\brequire\s*\(/.test(withoutRequires))
    throw new Error("Unsupported executable require in standalone validators");
  if (frames.size === 0) return withoutRequires;
  const prelude = [...frames]
    .map(([local, helper], index) => {
      const namespace = `__fortipi_${helper}_${index}`;
      const imported = `${local}Imported`;
      return `import * as ${namespace} from ${JSON.stringify(`ajv/dist/runtime/${helper}.js`)};\nconst ${imported} = ${namespace}.default;\nconst ${local} = typeof ${imported} === "function" ? ${imported} : ${imported}?.default;\nif (typeof ${local} !== "function") throw new Error(${JSON.stringify(`Invalid Ajv standalone helper: ${helper}`)});`;
    })
    .join("\n");
  const directive = '"use strict";';
  if (!withoutRequires.startsWith(directive)) throw new Error("Unexpected standalone prologue");
  return `${directive}\n${prelude}${withoutRequires.slice(directive.length)}`;
}

function standalone(
  options: Options,
  definitions: { id: string; exportName: string; schema?: Record<string, unknown> }[],
  contractSchemas: JsonSchema[] = [],
): string {
  const ajv = new Ajv2020({ ...options, code: { source: true, esm: true } });
  for (const schema of contractSchemas) ajv.addSchema(schema);
  const exports: Record<string, string> = {};
  for (const definition of definitions) {
    if (exports[definition.exportName])
      throw new Error(`Duplicate validator export: ${definition.exportName}`);
    if (definition.schema) ajv.addSchema(definition.schema, definition.id);
    exports[definition.exportName] = definition.id;
  }
  return rewriteStandalone(standaloneCode(ajv, exports));
}

async function sourceInputs(): Promise<{ path: string; sha256: string }[]> {
  const paths = [
    "apps/worker/scripts/generate-validators.ts",
    "apps/worker/src/validation/custom-schemas.ts",
    ...(await readdir(schemaDirectory))
      .filter((file) => file.endsWith(".schema.json"))
      .sort()
      .map((file) => `packages/fortipi-contract/schemas/${file}`),
  ];
  return Promise.all(
    paths.map(async (path) => ({
      path,
      sha256: sha256(await readFile(resolve(repository, path))),
    })),
  );
}

export async function generateValidatorFiles(): Promise<Generated> {
  const contractSchemas = await schemas();
  const contractDefinitions: { id: string; exportName: string }[] = [];
  const byName = new Map<string, string>();
  const byQualified = new Map<string, string>();
  for (const { name, schema } of contractSchemas) {
    for (const definition of Object.keys(schema.$defs)) {
      const exportName = identifier(`${name}__${definition}`);
      const id = `${schema.$id}#/$defs/${definition}`;
      contractDefinitions.push({ id, exportName });
      if (!byName.has(definition)) byName.set(definition, exportName);
      const qualified = `${name}/${definition}`;
      if (byQualified.has(qualified))
        throw new Error(`Duplicate qualified validator: ${qualified}`);
      byQualified.set(qualified, exportName);
    }
  }
  const contract = standalone(
    { strict: true, allErrors: false, validateFormats: false },
    [
      ...contractDefinitions,
      {
        id: customSchemaIds.executorWorkspaceAccess,
        exportName: "custom__executorWorkspaceAccess",
        schema: executorWorkspaceAccessSchema,
      },
    ],
    contractSchemas.map(({ schema }) => schema),
  );
  const execution = standalone({ strict: true }, [
    { id: customSchemaIds.toolInput, exportName: "toolInput", schema: toolParameters },
    { id: customSchemaIds.toolContext, exportName: "toolContext", schema: toolContextParameters },
  ]);
  const tree = standalone({ strict: false }, [
    { id: customSchemaIds.treeInput, exportName: "treeInput", schema: treeParameters },
  ]);
  const nameEntries = [...byName]
    .map(([name, exportName]) => `${JSON.stringify(name)}: contract.${exportName}`)
    .join(",\n  ");
  const qualifiedEntries = [...byQualified]
    .map(([name, exportName]) => `${JSON.stringify(name)}: contract.${exportName}`)
    .join(",\n  ");
  const registry = `import * as contract from "./standalone-contract.js";\nimport * as execution from "./standalone-execution.js";\nimport * as tree from "./standalone-tree.js";\n\nexport const contractByName = Object.freeze({\n  ${nameEntries}\n});\nexport const contractByQualifiedName = Object.freeze({\n  ${qualifiedEntries}\n});\nexport const customValidators = Object.freeze({\n  executorWorkspaceAccess: contract.custom__executorWorkspaceAccess,\n  toolInput: execution.toolInput,\n  toolContext: execution.toolContext,\n  treeInput: tree.treeInput,\n});\n`;
  const declarations = `export type GeneratedValidator = ((value: unknown) => boolean) & { errors?: unknown };\nexport const contractByName: Readonly<Record<string, GeneratedValidator>>;\nexport const contractByQualifiedName: Readonly<Record<string, GeneratedValidator>>;\nexport const customValidators: Readonly<{\n  executorWorkspaceAccess: GeneratedValidator;\n  toolInput: GeneratedValidator;\n  toolContext: GeneratedValidator;\n  treeInput: GeneratedValidator;\n}>;\n`;
  const outputs = new Map<(typeof generatedFiles)[number], string>([
    ["standalone-contract.js", contract],
    ["standalone-execution.js", execution],
    ["standalone-tree.js", tree],
    ["registry.js", registry],
    ["registry.d.ts", declarations],
  ]);
  const records = [...outputs].map(([path, value]) => ({
    path,
    size: Buffer.byteLength(value),
    sha256: sha256(value),
  }));
  const total = records.reduce((sum, record) => sum + record.size, 0);
  if (total > totalSourceLimit) throw new Error("Generated validator source exceeds total limit");
  if (records.some((record) => record.size > fileSourceLimit))
    throw new Error("Generated validator source exceeds file limit");
  const manifest = `${JSON.stringify(
    {
      schemaVersion: 1,
      generator: "ajv-8.20.0-standalone",
      contractDefinitions: byQualified.size,
      customDefinitions: 4,
      firstNameDefinitions: byName.size,
      helpers: ["ajv/dist/runtime/equal", "ajv/dist/runtime/ucs2length", "fast-deep-equal"],
      sourceInputs: await sourceInputs(),
      files: records,
    },
    null,
    2,
  )}\n`;
  outputs.set("manifest.json", manifest);
  return outputs;
}

async function existing(path: string): Promise<boolean> {
  try {
    await access(path);
    return true;
  } catch {
    return false;
  }
}

export async function verifyGeneratedValidators(): Promise<void> {
  const first = await generateValidatorFiles();
  const second = await generateValidatorFiles();
  for (const name of generatedFiles) {
    if (first.get(name) !== second.get(name))
      throw new Error(`Nondeterministic validator output: ${name}`);
    const path = resolve(generatedValidatorDirectory, name);
    if (!(await existing(path))) throw new Error(`Missing generated validator output: ${name}`);
    if ((await readFile(path, "utf8")) !== first.get(name))
      throw new Error(`Stale generated validator output: ${name}`);
  }
  const actual = (await readdir(generatedValidatorDirectory)).sort();
  if (JSON.stringify(actual) !== JSON.stringify([...generatedFiles].sort()))
    throw new Error("Unexpected generated validator output");
}

export async function writeGeneratedValidators(): Promise<void> {
  const outputs = await generateValidatorFiles();
  await mkdir(dirname(generatedValidatorDirectory), { recursive: true });
  const temporary = await mkdtemp(`${generatedValidatorDirectory}-`);
  try {
    for (const name of generatedFiles) {
      const value = outputs.get(name);
      if (value === undefined) throw new Error(`Missing generated value: ${name}`);
      await writeFile(resolve(temporary, name), value, { flag: "wx", mode: 0o644 });
    }
    await rm(generatedValidatorDirectory, { recursive: true, force: true });
    await rename(temporary, generatedValidatorDirectory);
  } catch (error) {
    await rm(temporary, { recursive: true, force: true });
    throw error;
  }
  await verifyGeneratedValidators();
}

if (import.meta.main) {
  const command = process.argv[2] ?? "generate";
  if (command === "generate") await writeGeneratedValidators();
  else if (command === "check") await verifyGeneratedValidators();
  else throw new Error("Expected generate or check");
  console.log(
    `${command === "generate" ? "Generated" : "Verified"} Worker validators at ${relative(repository, generatedValidatorDirectory)}`,
  );
}

export const generatedValidatorModuleUrl = pathToFileURL(
  resolve(generatedValidatorDirectory, "registry.js"),
).href;
