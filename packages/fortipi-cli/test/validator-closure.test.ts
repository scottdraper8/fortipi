import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  assertNoExecutableRequire,
  verifyGeneratedValidatorClosure,
  workerClosure,
} from "../scripts/package-worker-assets.ts";

const workerRoot = resolve(fileURLToPath(new URL("../../../apps/worker", import.meta.url)));
type Metadata = Parameters<typeof verifyGeneratedValidatorClosure>[0];

function metadata(): Metadata {
  return {
    inputs: {
      ".generated/registry.js": {
        bytes: 1,
        imports: [
          { path: ".generated/standalone-contract.js" },
          { path: ".generated/standalone-execution.js" },
          { path: ".generated/standalone-tree.js" },
        ],
      },
      ".generated/standalone-contract.js": {
        bytes: 1,
        imports: [
          { path: "../../node_modules/.pnpm/ajv@8.20.0/node_modules/ajv/dist/runtime/equal.js" },
          {
            path: "../../node_modules/.pnpm/ajv@8.20.0/node_modules/ajv/dist/runtime/ucs2length.js",
          },
        ],
      },
      ".generated/standalone-execution.js": {
        bytes: 1,
        imports: [
          {
            path: "../../node_modules/.pnpm/ajv@8.20.0/node_modules/ajv/dist/runtime/ucs2length.js",
          },
        ],
      },
      ".generated/standalone-tree.js": {
        bytes: 1,
        imports: [
          {
            path: "../../node_modules/.pnpm/ajv@8.20.0/node_modules/ajv/dist/runtime/ucs2length.js",
          },
        ],
      },
      "../../node_modules/.pnpm/ajv@8.20.0/node_modules/ajv/dist/runtime/equal.js": {
        bytes: 1,
        imports: [
          {
            path: "../../node_modules/.pnpm/fast-deep-equal@3.1.3/node_modules/fast-deep-equal/index.js",
          },
        ],
      },
      "../../node_modules/.pnpm/ajv@8.20.0/node_modules/ajv/dist/runtime/ucs2length.js": {
        bytes: 1,
        imports: [],
      },
      "../../node_modules/.pnpm/fast-deep-equal@3.1.3/node_modules/fast-deep-equal/index.js": {
        bytes: 1,
        imports: [],
      },
    },
    outputs: {},
  };
}

void test("generated validator closure admits only standalone helpers", () => {
  verifyGeneratedValidatorClosure(metadata(), workerRoot);

  const compiler = metadata();
  compiler.inputs["../../node_modules/.pnpm/ajv@8.20.0/node_modules/ajv/dist/compile/index.js"] = {
    bytes: 1,
  };
  assert.throws(
    () => verifyGeneratedValidatorClosure(compiler, workerRoot),
    /Ajv compiler or unsupported runtime helper reached the Worker/,
  );

  const unsupported = metadata();
  unsupported.inputs[".generated/standalone-execution.js"]?.imports?.push({
    path: "../../node_modules/.pnpm/example@1.0.0/node_modules/example/index.js",
  });
  unsupported.inputs["../../node_modules/.pnpm/example@1.0.0/node_modules/example/index.js"] = {
    bytes: 1,
    imports: [],
  };
  assert.throws(
    () => verifyGeneratedValidatorClosure(unsupported, workerRoot),
    /Unexpected generated validator dependency/,
  );

  const windows = metadata();
  windows.inputs = Object.fromEntries(
    Object.entries(windows.inputs).map(([name, input]) => [
      name.replaceAll("/", "\\"),
      input.imports
        ? {
            ...input,
            imports: input.imports.map((item) => ({
              ...item,
              path: item.path.replaceAll("/", "\\"),
            })),
          }
        : input,
    ]),
  );
  verifyGeneratedValidatorClosure(windows, workerRoot);

  const external = metadata();
  external.inputs[".generated/standalone-tree.js"]?.imports?.push({
    path: "node:fs",
    external: true,
  });
  assert.throws(
    () => verifyGeneratedValidatorClosure(external, workerRoot),
    /Unexpected external generated validator dependency/,
  );

  const absentImports = metadata();
  delete absentImports.inputs[".generated/standalone-tree.js"]?.imports;
  assert.throws(
    () => verifyGeneratedValidatorClosure(absentImports, workerRoot),
    /metadata imports missing/,
  );

  const missing = metadata();
  delete missing.inputs[".generated/standalone-tree.js"];
  assert.throws(() => verifyGeneratedValidatorClosure(missing, workerRoot), /standalone-tree\.js/);
});

void test("emitted Worker externals use the fixed compatibility allowlist", async (t) => {
  const directory = await mkdtemp(join(tmpdir(), "fortipi-worker-externals-"));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const exports =
    "class ControlPlane {} class RetiredControlPlane {} class RetiredControlPlanePreview {} class AgentSession {} class WorkspaceObject {} class WorkspaceProxy {} class LinuxContainerHost {} export default {}; export { ControlPlane, RetiredControlPlane, RetiredControlPlanePreview, AgentSession, WorkspaceObject, WorkspaceProxy, LinuxContainerHost };";
  await writeFile(join(directory, "index.js"), `import "node:crypto"; ${exports}`);
  assert.deepEqual(await workerClosure(directory, "index.js"), ["index.js"]);
  for (const dependency of [`import "node:child_process";`, `import("node:" + "child_process");`]) {
    await writeFile(join(directory, "index.js"), `${dependency} ${exports}`);
    await assert.rejects(workerClosure(directory, "index.js"), /Unexpected external Worker import/);
  }
});

void test("executable require detection ignores inert helper metadata", () => {
  assertNoExecutableRequire(`const code = 'require("ajv/dist/runtime/equal").default';`, "safe.js");
  for (const source of [
    `require("unexpected-runtime");`,
    `(0, require)("unexpected-runtime");`,
    `require?.("unexpected-runtime");`,
    `require.call(null, "unexpected-runtime");`,
    `globalThis.require("unexpected-runtime");`,
    `globalThis["require"]("unexpected-runtime");`,
    `const load = globalThis[\`require\`]; load("unexpected-runtime");`,
    `const load = globalThis["req" + "uire"]; load("unexpected-runtime");`,
    `const load = globalThis?.["req" + "uire"]; load("unexpected-runtime");`,
    `const { ["req" + "uire"]: load } = globalThis; load("unexpected-runtime");`,
    `const load = globalThis[\`req\${"uire"}\`]; load("unexpected-runtime");`,
    `const key = "require"; const load = globalThis[key]; load("unexpected-runtime");`,
    `const key = "require"; const load = Reflect.get(globalThis, key); load("unexpected-runtime");`,
    `Object.getOwnPropertyDescriptor(globalThis, "require").value("unexpected-runtime");`,
  ])
    assert.throws(
      () => assertNoExecutableRequire(source, "unsafe.js"),
      /executable CommonJS require surface/,
    );
});
