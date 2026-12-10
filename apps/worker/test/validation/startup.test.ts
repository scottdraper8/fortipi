import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdtemp, readFile, rm, stat, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { resolve } from "node:path";
import test from "node:test";
import { pathToFileURL } from "node:url";
import { promisify } from "node:util";

const repository = resolve(import.meta.dirname, "../../../..");
const bundle = resolve(repository, "apps/worker/dist/worker/index.js");

void test("emitted Worker module starts with bounded local headroom", async (t) => {
  assert.equal(process.versions.node, "26.13.1");
  assert.ok((await stat(bundle)).size <= 64 * 1024 * 1024);
  const source = await readFile(bundle, "utf8");
  assert.doesNotMatch(source, /ajv\/dist\/(?:compile\/|core(?:\.js|\/)|vocabularies\/)/);

  const directory = await mkdtemp(resolve(tmpdir(), "fortipi-worker-startup-"));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const stub = resolve(directory, "cloudflare-workers.mjs");
  const loader = resolve(directory, "loader.mjs");
  await writeFile(
    stub,
    `export class DurableObject { constructor(state, env) { this.ctx = state; this.env = env; } }\nexport class RpcTarget {}\nexport class WorkerEntrypoint { constructor(ctx, env) { this.ctx = ctx; this.env = env; } }\n`,
  );
  await writeFile(
    loader,
    `const stub = ${JSON.stringify(pathToFileURL(stub).href)};\nexport async function resolve(specifier, context, nextResolve) {\n  if (specifier === "cloudflare:workers") return { url: stub, shortCircuit: true };\n  return nextResolve(specifier, context);\n}\n`,
  );
  const directoryValidators = [
    ["agents", "AgentCreate"],
    ["agents", "AgentPatch"],
    ["configuration", "ConfigurationPatch"],
    ["administration", "TicketInput"],
    ["administration", "TicketQuery"],
    ["administration", "ExecutorTransferLimits"],
    ["administration", "CredentialMint"],
    ["executor-messages", "ExecutorFrame"],
    ["executor-messages", "Assignment"],
    ["executor-messages", "ExecutorJobQuery"],
    ["executor-messages", "ExecutorJobChunkQuery"],
    ["workspaces", "LocalWorkspaceRequest"],
    ["workspaces", "LocalWorkspaceResponse"],
    ["workspaces", "WorkspaceBindingCreate"],
    ["workspaces", "WorkspaceBindingPatch"],
    ["workspaces", "WorkspaceLeaseAcquire"],
    ["workspaces", "WorkspaceLeaseRenew"],
    ["workspaces", "WorkspaceLeaseRelease"],
    ["workspaces", "Lease"],
    ["workspaces", "ManifestResponse"],
    ["workspaces", "UploadBegin"],
    ["workspaces", "UploadStatus"],
    ["workspaces", "UploadValidation"],
    ["common", "ProtocolError"],
    ["common", "Id"],
    ["conversations", "ReplayPage"],
    ["transfers", "TransferDescriptor"],
  ] as const;
  const controlSource = `
const { Ajv2020 } = await import(${JSON.stringify(
    pathToFileURL(resolve(repository, "apps/worker/node_modules/ajv/dist/2020.js")).href,
  )});
const { schemaRegistry } = await import(${JSON.stringify(
    pathToFileURL(resolve(repository, "packages/fortipi-contract/dist/index.js")).href,
  )});
const custom = await import(${JSON.stringify(
    pathToFileURL(resolve(repository, "apps/worker/src/validation/custom-schemas.ts")).href,
  )});
const schemas = Object.values(schemaRegistry);
const addSchemas = (ajv) => { for (const schema of schemas) ajv.addSchema(schema); };
let compiled = 0;
const api = new Ajv2020({ strict: true, allErrors: false, validateFormats: false });
addSchemas(api);
for (const schema of schemas) for (const name of Object.keys(schema.$defs)) {
  api.compile({ $ref: schema.$id + "#/$defs/" + name });
  compiled += 1;
}
for (const [options, definitions] of [
  [{ strict: true, allErrors: false, validateFormats: false }, ${JSON.stringify(directoryValidators)}],
  [{ strict: true, validateFormats: false }, [["administration", "ExportInput"], ["administration", "AdminArtifactReference"], ["common", "ByteReference"], ["common", "ProtocolError"]]],
]) {
  const ajv = new Ajv2020(options);
  addSchemas(ajv);
  for (const [schema, name] of definitions) {
    if (!ajv.getSchema("https://fortipi.dev/schemas/1.0.0/" + schema + ".schema.json#/$defs/" + name)) throw new Error("Missing control schema");
    compiled += 1;
  }
}
const snapshot = new Ajv2020({ strict: true, allErrors: false, validateFormats: false });
addSchemas(snapshot);
snapshot.compile(custom.executorWorkspaceAccessSchema);
compiled += 1;
const terminal = new Ajv2020({ strict: true, allErrors: false, validateFormats: false });
addSchemas(terminal);
terminal.compile({ $ref: "https://fortipi.dev/schemas/1.0.0/executor-messages.schema.json#/$defs/JobCommitted" });
compiled += 1;
const execution = new Ajv2020({ strict: true });
execution.compile(custom.toolParameters);
execution.compile(custom.toolContextParameters);
compiled += 2;
new Ajv2020({ strict: false }).compile(custom.treeParameters);
compiled += 1;
if (compiled !== 232) throw new Error("Invalid startup control count: " + compiled);
`;
  const measure = async (control: boolean): Promise<number> => {
    const script = `const start = performance.now(); await import(${JSON.stringify(
      pathToFileURL(bundle).href,
    )}); ${control ? controlSource : ""} console.log(performance.now() - start);`;
    const { stdout } = await promisify(execFile)(
      process.execPath,
      [
        "--disable-warning=ExperimentalWarning",
        `--experimental-loader=${loader}`,
        "--input-type=module",
        "--eval",
        script,
      ],
      { timeout: 15_000, maxBuffer: 1024 },
    );
    const elapsed = Number(stdout.trim());
    assert.ok(Number.isFinite(elapsed) && elapsed > 0, "Invalid startup measurement");
    return elapsed;
  };
  const measurements: number[] = [];
  const controls: number[] = [];
  for (let index = 0; index < 5; index += 1) measurements.push(await measure(false));
  for (let index = 0; index < 5; index += 1) controls.push(await measure(true));
  const median = [...measurements].sort((left, right) => left - right)[2];
  const controlMedian = [...controls].sort((left, right) => left - right)[2];
  assert.ok(median !== undefined && median <= 500, `Worker startup median ${median}ms`);
  assert.ok(
    Math.max(...measurements) <= 750,
    `Worker startup maximum ${Math.max(...measurements)}ms`,
  );
  assert.ok(
    controlMedian !== undefined && controlMedian > 750,
    `Control median ${controlMedian}ms`,
  );
  assert.ok(
    median !== undefined && controlMedian !== undefined && median <= controlMedian * 0.6,
    `Worker startup median ${median}ms is not <=60% of control ${controlMedian}ms`,
  );
});
