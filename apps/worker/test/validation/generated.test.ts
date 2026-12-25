import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { readdir, readFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { Ajv2020 } from "ajv/dist/2020.js";
import {
  generatedValidatorDirectory,
  generateValidatorFiles,
  verifyGeneratedValidators,
} from "../../scripts/generate-validators.ts";
import {
  executorWorkspaceAccessSchema,
  toolContextParameters,
  toolParameters,
  treeParameters,
} from "../../src/validation/custom-schemas.ts";
import {
  contractValidator,
  generatedValidators,
  qualifiedContractValidator,
} from "../../src/validation/generated.ts";

const repository = resolve(dirname(fileURLToPath(import.meta.url)), "../../../..");
const schemaDirectory = resolve(repository, "packages/fortipi-contract/schemas");
const samples: unknown[] = [
  null,
  true,
  false,
  -1,
  0,
  1,
  1.5,
  Number.MAX_SAFE_INTEGER,
  "",
  "a",
  "😀",
  [],
  ["a"],
  ["a", "a"],
  [0],
  {},
  { extra: true },
  { id: "a" },
  { kind: "executor", executorId: "a", generation: 1 },
];

type Schema = Record<string, unknown>;
type ContractSchema = Schema & { $id: string; $defs: Record<string, Schema> };

async function contractSchemas(): Promise<
  { file: string; name: string; schema: ContractSchema }[]
> {
  const result = [];
  for (const file of (await readdir(schemaDirectory))
    .filter((name) => name.endsWith(".schema.json"))
    .sort())
    result.push({
      file,
      name: file.replace(/\.schema\.json$/, ""),
      schema: JSON.parse(await readFile(resolve(schemaDirectory, file), "utf8")) as ContractSchema,
    });
  return result;
}

function referenced(
  reference: string,
  document: ContractSchema,
  documents: ReadonlyMap<string, ContractSchema>,
): { schema: Schema; document: ContractSchema } {
  const [id, fragment = ""] = reference.split("#", 2);
  const target = id ? documents.get(id) : document;
  assert.ok(target, `Unknown schema reference: ${reference}`);
  let schema: unknown = target;
  if (fragment)
    for (const part of fragment.replace(/^\//, "").split("/")) {
      assert.ok(schema !== null && typeof schema === "object");
      schema = (schema as Record<string, unknown>)[
        decodeURIComponent(part).replaceAll("~1", "/").replaceAll("~0", "~")
      ];
    }
  assert.ok(schema !== null && typeof schema === "object");
  return { schema: schema as Schema, document: target };
}

function patternValue(pattern: string): string {
  if (pattern === "^[a-f0-9]{64}$") return "a".repeat(64);
  if (pattern === "^sha256:[a-f0-9]{64}$") return `sha256:${"a".repeat(64)}`;
  if (pattern === "^[1-9][0-9]*$") return "1";
  if (pattern === "^[A-Z][A-Z0-9_]*$") return "A";
  if (pattern === "^create:[A-Za-z0-9_-]{1,128}:[A-Za-z0-9_-]{1,128}$")
    return "create:principal:request";
  if (pattern.startsWith("^https?://")) return "https://example.com";
  if (pattern === "^/v1/") return "/v1/resource";
  if (pattern === "^/v1/schemas/") return "/v1/schemas/schema";
  if (pattern.startsWith("^/v1/admin/artifacts/")) return "/v1/admin/artifacts/a";
  if (pattern.startsWith("^(?!/)")) return "file.txt";
  return "a";
}

function schemaValue(
  schema: Schema,
  document: ContractSchema,
  documents: ReadonlyMap<string, ContractSchema>,
  depth = 0,
  active = new Set<string>(),
): unknown {
  if (depth > 20) return null;
  if (typeof schema.$ref === "string") {
    if (active.has(schema.$ref)) return null;
    const target = referenced(schema.$ref, document, documents);
    const next = new Set(active).add(schema.$ref);
    return schemaValue(target.schema, target.document, documents, depth + 1, next);
  }
  if (Object.hasOwn(schema, "const")) return structuredClone(schema.const);
  if (Array.isArray(schema.enum) && schema.enum.length > 0) return structuredClone(schema.enum[0]);
  const union = Array.isArray(schema.oneOf)
    ? schema.oneOf
    : Array.isArray(schema.anyOf)
      ? schema.anyOf
      : undefined;
  if (union) {
    for (const branch of union) {
      if (branch && typeof branch === "object")
        return schemaValue(branch as Schema, document, documents, depth + 1, active);
    }
  }
  if (Array.isArray(schema.allOf)) {
    let value: unknown = {};
    for (const branch of schema.allOf) {
      if (!branch || typeof branch !== "object") continue;
      const part = schemaValue(branch as Schema, document, documents, depth + 1, active);
      if (
        value !== null &&
        typeof value === "object" &&
        !Array.isArray(value) &&
        part !== null &&
        typeof part === "object" &&
        !Array.isArray(part)
      )
        value = { ...value, ...part };
      else value = part;
    }
    return value;
  }
  const type = Array.isArray(schema.type)
    ? (schema.type.find((value) => value !== "null") ?? schema.type[0])
    : schema.type;
  if (type === "null") return null;
  if (type === "boolean") return false;
  if (type === "integer" || type === "number") {
    const minimum = typeof schema.minimum === "number" ? schema.minimum : 0;
    const maximum = typeof schema.maximum === "number" ? schema.maximum : Number.MAX_SAFE_INTEGER;
    const exclusiveMaximum =
      typeof schema.exclusiveMaximum === "number"
        ? schema.exclusiveMaximum
        : Number.POSITIVE_INFINITY;
    let value = Math.min(minimum, maximum);
    if (value >= exclusiveMaximum)
      value = type === "integer" ? exclusiveMaximum - 1 : (minimum + exclusiveMaximum) / 2;
    return type === "integer" ? Math.ceil(value) : value;
  }
  if (type === "string") {
    const minimum = typeof schema.minLength === "number" ? schema.minLength : 1;
    const maximum =
      typeof schema.maxLength === "number" ? schema.maxLength : Number.MAX_SAFE_INTEGER;
    let value = typeof schema.pattern === "string" ? patternValue(schema.pattern) : "a";
    if (value.length < minimum) value += "a".repeat(minimum - value.length);
    if (value.length > maximum) value = value.slice(0, maximum);
    return value;
  }
  if (type === "array") {
    const count = typeof schema.minItems === "number" ? schema.minItems : 0;
    const item =
      schema.items && typeof schema.items === "object"
        ? schemaValue(schema.items as Schema, document, documents, depth + 1, active)
        : null;
    return Array.from({ length: count }, () => structuredClone(item));
  }
  if (type === "object" || schema.properties) {
    const value: Record<string, unknown> = {};
    const properties =
      schema.properties && typeof schema.properties === "object"
        ? (schema.properties as Record<string, Schema>)
        : {};
    for (const name of Array.isArray(schema.required) ? schema.required : [])
      value[String(name)] = properties[String(name)]
        ? schemaValue(properties[String(name)] as Schema, document, documents, depth + 1, active)
        : null;
    if (schema.dependentSchemas && typeof schema.dependentSchemas === "object")
      for (const [name, dependent] of Object.entries(schema.dependentSchemas))
        if (Object.hasOwn(value, name) && dependent && typeof dependent === "object") {
          const extra = schemaValue(dependent as Schema, document, documents, depth + 1, active);
          if (extra && typeof extra === "object" && !Array.isArray(extra))
            Object.assign(value, extra);
        }
    return value;
  }
  return null;
}

function mutationCorpus(value: unknown): unknown[] {
  const mutations: unknown[] = [null, true, false, "", 1.5, Number.MAX_SAFE_INTEGER + 1];
  if (value !== null && typeof value === "object" && !Array.isArray(value)) {
    const object = value as Record<string, unknown>;
    mutations.push({ ...object, unexpectedProperty: true });
    for (const key of Object.keys(object)) {
      const copy = { ...object };
      delete copy[key];
      mutations.push(
        copy,
        { ...object, [key]: null },
        { ...object, [key]: Number.MAX_SAFE_INTEGER + 1 },
      );
    }
  } else if (Array.isArray(value)) mutations.push([...value, ...value], [...value, null]);
  else if (typeof value === "string") mutations.push(`${value}a`, `${value}${"a".repeat(1024)}`);
  return mutations;
}

void test("standalone contract validators preserve pinned Ajv results and lookup order", async () => {
  const schemas = await contractSchemas();
  const reference = new Ajv2020({ strict: true, allErrors: false, validateFormats: false });
  for (const { schema } of schemas) reference.addSchema(schema);
  const documents = new Map(schemas.map(({ schema }) => [schema.$id, schema]));
  const first = new Map<string, (value: unknown) => boolean>();
  let definitions = 0;
  for (const { name, schema } of schemas)
    for (const definition of Object.keys(schema.$defs)) {
      definitions += 1;
      const expected = reference.getSchema(`${schema.$id}#/$defs/${definition}`);
      const actual = qualifiedContractValidator(name, definition);
      assert.ok(expected && actual, `Missing validator ${name}/${definition}`);
      if (!first.has(definition)) first.set(definition, expected);
      const accepted = schemaValue(schema.$defs[definition] as Schema, schema, documents);
      assert.equal(
        expected(structuredClone(accepted)),
        true,
        `Reference fixture rejected for ${name}/${definition}: ${JSON.stringify({ accepted, errors: expected.errors })}`,
      );
      assert.equal(
        actual(structuredClone(accepted)),
        true,
        `${name}/${definition} accepted fixture`,
      );
      for (const sample of [...samples, ...mutationCorpus(accepted)])
        assert.equal(
          actual(structuredClone(sample)),
          expected(structuredClone(sample)),
          `${name}/${definition}`,
        );
    }
  assert.equal(definitions, 199);
  for (const [name, expected] of first) {
    const actual = contractValidator(name);
    assert.ok(actual, `Missing first-name validator ${name}`);
    for (const sample of samples)
      assert.equal(actual(structuredClone(sample)), expected(structuredClone(sample)), name);
  }
  for (const name of ["MissingValidator", "__proto__", "constructor", "toString"])
    assert.equal(contractValidator(name), undefined);
  for (const name of ["MissingValidator", "__proto__", "constructor", "toString"])
    assert.equal(qualifiedContractValidator("common", name), undefined);
});

void test("standalone custom validators preserve exact option sets and helpers", async () => {
  const schemas = await contractSchemas();
  const contract = new Ajv2020({ strict: true, allErrors: false, validateFormats: false });
  for (const { schema } of schemas) contract.addSchema(schema);
  const workspace = contract.compile(executorWorkspaceAccessSchema);
  const execution = new Ajv2020({ strict: true });
  const tool = execution.compile(toolParameters);
  const context = execution.compile(toolContextParameters);
  const tree = new Ajv2020({ strict: false }).compile(treeParameters);
  const documents = new Map(schemas.map(({ schema }) => [schema.$id, schema]));
  const document = schemas[0]?.schema;
  assert.ok(document);
  const customCases = [
    [
      generatedValidators.executorWorkspaceAccess,
      workspace,
      schemaValue(executorWorkspaceAccessSchema, document, documents),
    ],
    [
      generatedValidators.toolInput,
      tool,
      {
        tool: "shell",
        arguments: { command: "printf validation" },
        workspaceId: "workspace",
        baseRevision: "revision",
        capabilities: [],
      },
    ],
    [generatedValidators.toolContext, context, { tool: "shell", capabilities: [] }],
    [generatedValidators.treeInput, tree, { action: "status" }],
  ] as const;
  for (const [actual, expected, accepted] of customCases) {
    assert.equal(expected(structuredClone(accepted)), true);
    assert.equal(actual(structuredClone(accepted)), true);
    for (const sample of [...samples, ...mutationCorpus(accepted)])
      assert.equal(actual(structuredClone(sample)), expected(structuredClone(sample)));
  }

  const toolInput = {
    tool: "javascript",
    arguments: { source: "😀".repeat(65536) },
    workspaceId: "workspace",
    baseRevision: "revision",
    capabilities: [],
  };
  assert.equal(generatedValidators.toolInput(toolInput), true);
  assert.equal(
    generatedValidators.toolInput({ ...toolInput, arguments: { source: "😀".repeat(65537) } }),
    false,
  );
  const artifact = {
    artifactId: "artifact",
    sha256: "a".repeat(64),
    size: 1,
    endpoint: "/v1/admin/artifacts/artifact",
    scope: { kind: "agent", agentId: "agent", conversationIds: ["same", "same"] },
  };
  assert.equal(
    qualifiedContractValidator("administration", "AdminArtifactReference")?.(artifact),
    false,
  );
});

void test("generation is deterministic, current and free of runtime compiler paths", async () => {
  const first = await generateValidatorFiles();
  const second = await generateValidatorFiles();
  assert.deepEqual([...first], [...second]);
  const digests = [...first].map(([name, source]) => [
    name,
    createHash("sha256").update(source).digest("hex"),
  ]);
  const generator = new URL("../../scripts/generate-validators.ts", import.meta.url).href;
  const { stdout } = await promisify(execFile)(
    process.execPath,
    [
      "--input-type=module",
      "--eval",
      `import { createHash } from "node:crypto"; import { generateValidatorFiles } from ${JSON.stringify(
        generator,
      )}; const files = await generateValidatorFiles(); console.log(JSON.stringify([...files].map(([name, source]) => [name, createHash("sha256").update(source).digest("hex")])));`,
    ],
    { timeout: 30_000, maxBuffer: 1024 * 1024 },
  );
  assert.deepEqual(JSON.parse(stdout), digests);
  await verifyGeneratedValidators();
  const manifest = JSON.parse(
    await readFile(resolve(generatedValidatorDirectory, "manifest.json"), "utf8"),
  ) as { contractDefinitions: number; customDefinitions: number; files: { path: string }[] };
  assert.equal(manifest.contractDefinitions, 199);
  assert.equal(manifest.customDefinitions, 4);
  assert.deepEqual(manifest.files.map(({ path }) => path).sort(), [
    "registry.d.ts",
    "registry.js",
    "standalone-contract.js",
    "standalone-execution.js",
    "standalone-tree.js",
  ]);
  for (const [name, source] of first) {
    if (!name.endsWith(".js")) continue;
    assert.doesNotMatch(source, /\brequire\s*\(/, name);
  }
  const workerSource = resolve(repository, "apps/worker/src");
  for (const path of (await readdir(workerSource, { recursive: true })).filter((name) =>
    name.endsWith(".ts"),
  )) {
    const source = await readFile(resolve(workerSource, path), "utf8");
    assert.doesNotMatch(source, /from "ajv\//, path);
    assert.doesNotMatch(source, /\b(?:new Ajv|\.addSchema\(|\.getSchema\(|\.compile\()/, path);
  }
});
