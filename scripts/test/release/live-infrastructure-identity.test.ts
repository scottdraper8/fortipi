import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";
import { cloudflareRequest } from "../../deploy-smoke.ts";
import {
  assertCutoverIntent,
  authorizeCutoverBeforeEffects,
  cutoverReceiptFromCustody,
  cutoverRecoveryRequired,
  readControlCutoverCustody,
  readInfrastructureNamespaces,
  releaseOperationConfirmation,
} from "../../live-infrastructure-identity.ts";
import { postCutoverRecoveryConfirmation } from "../../release-operation-confirmation.ts";
import { canonicalJson, type DeploymentIdentity } from "../../verify-release-gates.ts";
import { httpFixture } from "./fixtures.ts";

const digest = (value: string) => createHash("sha256").update(value).digest("hex");
const account = "a".repeat(32);
const deployment: DeploymentIdentity = {
  schemaVersion: 1,
  candidateSha256: digest("candidate"),
  sourceCommit: "a".repeat(40),
  accountBindingSha256: digest(account),
  slot: "production",
  workerName: "infrastructure-fixture",
  origin: "https://infrastructure-fixture.example.workers.dev",
  workerVersionId: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
  deploymentId: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
  versions: [{ versionId: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", percentage: 100 }],
  configSha256: digest("config"),
  runtimeConfigSha256: digest("runtime"),
  assetManifestSha256: digest("assets"),
  publicConfigurationVersion: 1,
  capabilities: { plan: "free", loaders: false, containers: false },
  backend: "free",
  imageDigest: null,
  checkedAt: new Date().toISOString(),
};
const expected = [
  { binding: "CONTROL_PLANE", className: "ControlPlane", namespaceId: "1".repeat(32) },
  { binding: "AGENT_SESSIONS", className: "AgentSession", namespaceId: "2".repeat(32) },
  { binding: "WORKSPACES", className: "WorkspaceObject", namespaceId: "3".repeat(32) },
];
function first<T>(values: T[]): T {
  const value = values[0];
  assert.ok(value !== undefined);
  return value;
}
function fixture() {
  const exports = Object.fromEntries(
    expected.map((row) => [row.className, { type: "durable-object", storage: "sqlite" }]),
  );
  return {
    version: {
      id: deployment.workerVersionId,
      resources: {
        script: {
          named_handlers: expected.map((row) => ({ name: row.className, handlers: ["fetch"] })),
        },
        script_runtime: { exports } as { exports?: typeof exports },
        bindings: expected.map((row) => ({
          name: row.binding,
          type: "durable_object_namespace",
          class_name: row.className,
          namespace_id: row.namespaceId,
        })),
      },
    },
    inventory: expected.map((row) => ({
      id: row.namespaceId,
      script: deployment.workerName,
      class: row.className,
      use_sqlite: true,
    })),
  };
}

test("namespace attribution uses the actual version and account-bound GETs, including control-plane storage", async () => {
  const data = fixture();
  const seen: string[] = [];
  const versionPath = `/workers/scripts/${deployment.workerName}/versions/${deployment.workerVersionId}`;
  const inventoryPath = "/workers/durable_objects/namespaces?page=1&per_page=1000";
  const server = await httpFixture((request, response) => {
    assert.equal(request.method, "GET");
    assert.equal(request.headers.authorization, "Bearer synthetic-namespace-read-only");
    seen.push(request.url ?? "");
    response.setHeader("content-type", "application/json");
    assert.ok(
      [versionPath, inventoryPath].some(
        (path) => request.url === `/client/v4/accounts/${account}${path}`,
      ),
    );
    response.end(
      JSON.stringify({
        success: true,
        result: request.url?.endsWith(versionPath) ? data.version : data.inventory,
      }),
    );
  });
  try {
    const read = cloudflareRequest(
      account,
      digest(account),
      "synthetic-namespace-read-only",
      server.transport,
    );
    const result = await readInfrastructureNamespaces(deployment, read);
    assert.deepEqual(result.namespaces, expected);
    assert.deepEqual(Object.keys(result).sort(), ["metadataSha256", "namespaces"]);
    assert.match(result.metadataSha256, /^[a-f0-9]{64}$/);
    assert.deepEqual(
      seen,
      [versionPath, inventoryPath].map((path) => `/client/v4/accounts/${account}${path}`),
    );
    Reflect.deleteProperty(data.version.resources.script_runtime, "exports");
    const legacy = await readInfrastructureNamespaces(deployment, read);
    assert.deepEqual(legacy.namespaces, expected);
    assert.notEqual(legacy.metadataSha256, result.metadataSha256);
    // A supplied binding ID disambiguates an older namespace of the same class.
    data.inventory.push({ ...first(data.inventory), id: "4".repeat(32) });
    const changed = await readInfrastructureNamespaces(deployment, read);
    assert.deepEqual(changed.namespaces, expected);
    assert.notEqual(changed.metadataSha256, result.metadataSha256);
    data.inventory.pop(); // The full first page has only one apparent match per class.
    for (const binding of data.version.resources.bindings)
      Reflect.deleteProperty(binding, "namespace_id");
    while (data.inventory.length < 1000)
      data.inventory.push({
        id: data.inventory.length.toString(16).padStart(32, "0"),
        script: "unrelated-worker",
        class: "Other",
        use_sqlite: true,
      });
    await assert.rejects(
      readInfrastructureNamespaces(deployment, read),
      /inventory/,
      "A full result-only page cannot establish a unique namespace join",
    );
    data.inventory.pop();
    assert.deepEqual((await readInfrastructureNamespaces(deployment, read)).namespaces, expected);
  } finally {
    await server.close();
  }
});

test("missing, foreign, ambiguous or non-SQLite provider identities cannot become namespace or object attribution", async () => {
  type Data = ReturnType<typeof fixture>;
  const faults: ((data: Data) => void)[] = [
    (data) => {
      data.version.id = deployment.deploymentId;
    },
    (data) => {
      data.version.resources.script.named_handlers.pop();
    },
    (data) => {
      data.version.resources.bindings.pop();
    },
    (data) => {
      data.version.resources.bindings.push({ ...first(data.version.resources.bindings) });
    },
    (data) => {
      data.version.resources.bindings.push({
        name: "FOREIGN",
        type: "durable_object_namespace",
        class_name: "ForeignObject",
        namespace_id: "f".repeat(32),
      });
    },
    (data) => {
      first(data.version.resources.bindings).class_name = "WorkspaceObject";
    },
    (data) => {
      first(data.version.resources.bindings).namespace_id = "4".repeat(32);
    },
    (data) => {
      first(data.inventory).script = "foreign-worker";
    },
    (data) => {
      first(data.inventory).class = "WorkspaceObject";
    },
    (data) => {
      first(data.inventory).use_sqlite = false;
    },
    (data) => {
      Object.assign(first(data.inventory), {
        preview: { id: "preview-id", slug: "preview", name: "preview" },
      });
    },
    (data) => {
      Object.assign(first(data.inventory), { dispatch_namespace: "user-workers" });
    },
    (data) => {
      data.inventory.pop();
    },
    (data) => {
      const declarations = data.version.resources.script_runtime.exports;
      assert.ok(declarations);
      const definition = declarations.ControlPlane;
      assert.ok(definition);
      definition.storage = "kv";
    },
  ];
  for (const fault of faults) {
    const data = fixture();
    fault(data);
    await assert.rejects(
      readInfrastructureNamespaces(deployment, async (path) =>
        path.includes("/versions/") ? data.version : data.inventory,
      ),
    );
  }
  const data = fixture();
  for (const binding of data.version.resources.bindings)
    Reflect.deleteProperty(binding, "namespace_id");
  const read = async (path: string) =>
    path.includes("/versions/") ? data.version : data.inventory;
  assert.deepEqual((await readInfrastructureNamespaces(deployment, read)).namespaces, expected);
  data.inventory.push({ ...first(data.inventory), id: "4".repeat(32) });
  await assert.rejects(readInfrastructureNamespaces(deployment, read), /ambiguous/);
  let reads = 0;
  await assert.rejects(
    readInfrastructureNamespaces({ ...deployment, sourceCommit: "invalid" }, async () => {
      reads++;
    }),
  );
  assert.equal(reads, 0, "Invalid deployment data must fail before any metadata request");
});

const source = "b".repeat(40);
const candidateHash = digest("cutover-candidate");
const scope = "release-fixture";
const confirmation = releaseOperationConfirmation("deploy", "v0.1.0", source, scope);
const binding = {
  sourceCommit: source,
  candidateSha256: candidateHash,
  scope,
  runId: 91,
  runAttempt: 1,
  confirmation,
  backend: "free" as const,
  workerName: "infrastructure-fixture",
};
const migrations = [
  { tag: "v1", new_sqlite_classes: ["ControlPlane"] },
  { tag: "v2-retain-pre-v0.1-control" },
  { tag: "v3-v0.1-control", new_sqlite_classes: ["ControlPlane"] },
  {
    tag: "v4-retain-v0.1-preview-control",
    renamed_classes: [{ from: "ControlPlane", to: "RetiredControlPlanePreview" }],
  },
  { tag: "v5-v0.1-release-control", new_sqlite_classes: ["ControlPlane"] },
];
function row(id: string, className: string) {
  return {
    id,
    script: binding.workerName,
    class: className,
    use_sqlite: true,
  };
}
function provider(tag: string, active: string, extra: ReturnType<typeof row>[] = []) {
  return {
    deployments: {
      deployments: [
        {
          id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
          strategy: "percentage",
          versions: [{ version_id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", percentage: 100 }],
        },
      ],
    },
    version: {
      id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
      resources: {
        script_runtime: { migration_tag: tag },
        bindings: [
          {
            name: "CONTROL_PLANE",
            type: "durable_object_namespace",
            class_name: "ControlPlane",
            namespace_id: active,
          },
        ],
      },
    },
    inventory: [row(active, "ControlPlane"), row("2".repeat(32), "RetiredControlPlane"), ...extra],
  };
}
function readOf(data: ReturnType<typeof provider>, seen: string[] = []) {
  return async (path: string) => {
    seen.push(path);
    if (path.endsWith("/deployments")) return data.deployments;
    if (path.includes("/versions/")) return data.version;
    return data.inventory;
  };
}

test("deploy, recover, and verify confirmations are exact and non-interchangeable", () => {
  assert.equal(confirmation, `deploy v0.1.0 ${source} ${scope} final-v0.1-control-cutover`);
  assert.equal(
    releaseOperationConfirmation("verify", "v0.1.0", source, scope),
    `verify v0.1.0 ${source} ${scope}`,
  );
  const recovery = `recover deploy v0.1.0 ${source} ${scope} from 51269222042 1 5ea96b8034aeb44c344f8aaf7dc2b4d331ccfef007f3159fdcfe97a4136035b0`;
  assert.equal(
    postCutoverRecoveryConfirmation("v0.1.0", source, scope, {
      runId: 51_269_222_042,
      runAttempt: 1,
      failedCandidateSha256: "5ea96b8034aeb44c344f8aaf7dc2b4d331ccfef007f3159fdcfe97a4136035b0",
    }),
    recovery,
  );
  assert.notEqual(`${recovery} `, recovery);
});

test("phase A persists a token-free intent before effects and receipt proves namespace custody", async () => {
  const seen: string[] = [];
  const before = provider("v3-v0.1-control", "1".repeat(32));
  let persisted: unknown;
  let effects = 0;
  const authorized = await authorizeCutoverBeforeEffects({
    mode: "perform",
    binding,
    read: readOf(before, seen),
    migrations,
    recordedAt: "2026-12-21T00:00:00.000Z",
    persistIntent: async (intent) => {
      persisted = intent;
      assert.equal(effects, 0);
    },
  });
  assert.equal(effects, 0);
  effects++;
  assert.equal(seen.length, 6);
  assert.equal(canonicalJson(persisted).includes("Bearer "), false);
  assert.equal(JSON.stringify(persisted).includes(account), false);
  assertCutoverIntent(persisted, binding);
  const after = provider("v5-v0.1-release-control", "3".repeat(32), [
    row("1".repeat(32), "RetiredControlPlanePreview"),
  ]);
  const custody = await readControlCutoverCustody(binding.workerName, readOf(after));
  assert.ok(authorized.intent);
  const receipt = cutoverReceiptFromCustody(
    binding,
    authorized.intent.before,
    custody,
    "2026-12-21T00:00:00.000Z",
  );
  assert.equal(receipt.after.retiredControlPlaneId, "2".repeat(32));
  assert.equal(receipt.after.retiredPreviewId, "1".repeat(32));
  assert.equal(receipt.after.activeControlPlaneId, "3".repeat(32));
  assert.equal(receipt.after.migrationTag, "v5-v0.1-release-control");
  let reads = 0;
  await assert.rejects(
    authorizeCutoverBeforeEffects({
      mode: "perform",
      binding,
      read: async (path) => {
        reads++;
        return readOf(after)(path);
      },
      migrations,
      recordedAt: "2026-12-21T00:00:00.000Z",
      persistIntent: async () => {
        throw new Error("intent must not be rewritten after cutover");
      },
    }),
    new RegExp(cutoverRecoveryRequired),
  );
  assert.equal(reads, 3);
  let forbidReads = 0;
  await assert.rejects(
    authorizeCutoverBeforeEffects({
      mode: "forbid",
      binding,
      read: async () => {
        forbidReads++;
        throw new Error("provider read before receipt");
      },
      migrations,
      recordedAt: "2026-12-21T00:00:00.000Z",
      loadReceipt: async () => {
        throw new Error("missing cutover receipt");
      },
    }),
    /missing cutover receipt/,
  );
  assert.equal(forbidReads, 0, "Phase B/f must fail before provider or CLI effects");
  const continued = await authorizeCutoverBeforeEffects({
    mode: "forbid",
    binding,
    read: readOf(after),
    migrations,
    recordedAt: "2026-12-21T00:00:00.000Z",
    loadReceipt: async () => receipt,
  });
  assert.deepEqual(continued.receipt, receipt);
  let verifyReads = 0;
  await assert.rejects(
    authorizeCutoverBeforeEffects({
      mode: "verify",
      binding: {
        ...binding,
        confirmation: releaseOperationConfirmation("verify", "v0.1.0", source, scope),
        runId: 92,
      },
      read: async () => {
        verifyReads++;
        throw new Error("provider read before receipt");
      },
      migrations,
      recordedAt: "2026-12-21T00:00:00.000Z",
    }),
    /forbidden before deployment effects/,
  );
  assert.equal(verifyReads, 0);
  const afterWithUnrelatedNamespace = structuredClone(after);
  afterWithUnrelatedNamespace.inventory.push({
    id: "4".repeat(32),
    script: "unrelated-worker",
    class: "UnrelatedClass",
    use_sqlite: true,
  });
  const verified = await authorizeCutoverBeforeEffects({
    mode: "verify",
    binding: {
      ...binding,
      confirmation: releaseOperationConfirmation("verify", "v0.1.0", source, scope),
      runId: 92,
    },
    read: readOf(afterWithUnrelatedNamespace),
    migrations,
    recordedAt: "2026-12-21T00:00:00.000Z",
    loadReceipt: async () => receipt,
  });
  assert.deepEqual(verified.receipt, receipt);
});

test("cutover authorization reauthenticates custody and proves the final namespace was absent", async () => {
  const before = provider("v3-v0.1-control", "1".repeat(32));
  const changed = provider("v3-v0.1-control", "4".repeat(32));
  let reads = 0;
  let persisted = 0;
  await assert.rejects(
    authorizeCutoverBeforeEffects({
      mode: "perform",
      binding,
      read: async (path) => {
        reads++;
        return readOf(reads <= 3 ? before : changed)(path);
      },
      migrations,
      recordedAt: "2026-12-21T00:00:00.000Z",
      persistIntent: async () => {
        persisted++;
      },
    }),
    /changed after intent persistence/,
  );
  assert.equal(persisted, 1);
  assert.equal(reads, 6);

  const reusedBefore = provider("v3-v0.1-control", "1".repeat(32), [
    {
      id: "3".repeat(32),
      script: "unrelated-worker",
      class: "UnrelatedClass",
      use_sqlite: true,
    },
  ]);
  const authorized = await authorizeCutoverBeforeEffects({
    mode: "perform",
    binding,
    read: readOf(reusedBefore),
    migrations,
    recordedAt: "2026-12-21T00:00:00.000Z",
    persistIntent: async () => {},
  });
  const after = provider("v5-v0.1-release-control", "3".repeat(32), [
    row("1".repeat(32), "RetiredControlPlanePreview"),
  ]);
  const custody = await readControlCutoverCustody(binding.workerName, readOf(after));
  const intent = authorized.intent;
  assert.ok(intent);
  assert.throws(
    () => cutoverReceiptFromCustody(binding, intent.before, custody, "2026-12-21T00:00:00.000Z"),
    /must be fresh/,
  );
});
