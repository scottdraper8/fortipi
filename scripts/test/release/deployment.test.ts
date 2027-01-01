import assert from "node:assert/strict";
import { readFile, writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import test from "node:test";
import type { PrepareReceipt } from "../../../packages/fortipi-cli/dist/assets.js";
import { deploymentReceipt } from "../../../packages/fortipi-cli/dist/deployment.js";
import { repository } from "../../build-workspaces.ts";
import {
  assertObservedDeployment,
  assertTarget,
  authenticateApplicationDeployment,
  cloudflareRequest,
  observeDeployment,
  type TargetDescriptor,
} from "../../deploy-smoke.ts";
import { operatorFreeDecision } from "../../operator-free-plan.ts";
import { childEnvironment, execute } from "../../prepare-release.ts";
import {
  assertActualFreeDeployment,
  object,
  readJson,
  sha256,
} from "../../verify-release-gates.ts";
import { candidate, discard, httpFixture, temporary } from "./fixtures.ts";

test("target slot must match its backend before provider or application reads", async () => {
  const account = "a".repeat(32);
  const accountBindingSha256 = sha256(account);
  const operator = object(
    await readJson(
      resolve(repository, "packages/fortipi-cli/templates/operator-config.example.json"),
    ),
  );
  const free = { schemaVersion: 1, backend: "free", accountBindingSha256, operator } as const;
  assertTarget(free);
  assertTarget({ ...free, slot: "production" });

  function paidOperator(capability: "loader" | "containers", execution: Record<string, unknown>) {
    const paid = structuredClone(operator);
    const deploymentId = "d".repeat(64);
    object(paid.deployment).deploymentId = deploymentId;
    const runtime = object(paid.runtime);
    Object.assign(object(runtime.infrastructure), {
      profile: "verified",
      accountPlan: "paid",
      capabilities: [
        { capability, state: "available", accountPlan: "paid", deploymentId, observedAt: 1 },
      ],
    });
    runtime.execution = execution;
    return paid;
  }
  const paid = {
    ...free,
    backend: "cloud-js",
    operator: paidOperator("loader", {
      kind: "cloud-js",
      backendId: "js",
      modules: [],
      egress: [],
      onInterrupt: "fail",
    }),
    paidAuthorized: true,
  } as const;
  assertTarget({ ...paid, slot: "paid-validation" });

  const linux = {
    ...paid,
    backend: "linux",
    operator: paidOperator("containers", {
      kind: "linux",
      backendId: "linux",
      host: "container",
      imageDigest: `sha256:${"f".repeat(64)}`,
      runtime: { cpuMs: 1, memoryBytes: 1, timeoutMs: 1 },
    }),
    containerApplicationId: "c".repeat(32),
    containerApplicationName: "fixture-container",
  } as const;
  assertTarget({ ...linux, slot: "paid-validation" });

  let requests = 0;
  const server = await httpFixture((_request, response) => {
    requests++;
    response.writeHead(500).end();
  });
  try {
    const read = cloudflareRequest(
      account,
      accountBindingSha256,
      "synthetic-slot-reader",
      server.transport,
    );
    const c = candidate();
    for (const [target, error] of [
      [{ ...free, slot: "paid-validation" }, /Free target must use the production slot/],
      [paid, /Paid target requires the paid-validation slot/],
      [{ ...paid, slot: "production" }, /Paid target requires the paid-validation slot/],
      [linux, /Paid target requires the paid-validation slot/],
      [{ ...linux, slot: "production" }, /Paid target requires the paid-validation slot/],
    ] as const) {
      await assert.rejects(
        observeDeployment(c, sha256("slot-candidate"), target, "", {}, read, server.transport),
        error,
      );
    }
    assert.equal(requests, 0);
  } finally {
    await server.close();
  }
});

test("protected metadata reader admits only the exact recovery namespace inventory and retains its request bound", async () => {
  const account = "a".repeat(32);
  const path = "/workers/durable_objects/namespaces?page=1&per_page=1000";
  const seen: string[] = [];
  const rows = [{ id: "namespace-fixture", class: "AgentSession", use_sqlite: true }];
  const server = await httpFixture((request, response) => {
    assert.equal(request.method, "GET");
    assert.equal(request.headers.authorization, "Bearer synthetic-cloud-read-only");
    seen.push(request.url ?? "");
    response.setHeader("content-type", "application/json");
    response.end(JSON.stringify({ success: true, result: rows }));
  });
  try {
    const read = cloudflareRequest(
      account,
      sha256(account),
      "synthetic-cloud-read-only",
      server.transport,
    );
    assert.deepEqual(await read(path), rows);
    assert.deepEqual(seen, [`/client/v4/accounts/${account}${path}`]);
    for (const rejected of [
      "/workers/durable_objects/namespaces",
      path.replace("page=1", "page=2"),
      path.replace("1000", "1001"),
      `${path}&other=true`,
      "/workers/durable_objects/namespaces/fixture/objects",
      "/workers/scripts/../secrets",
    ])
      await assert.rejects(read(rejected));
    assert.equal(seen.length, 1, "Rejected routes must never reach credentialed transport");
    for (let count = 1; count < 32; count++) await read(path);
    await assert.rejects(read(path));
    assert.equal(seen.length, 32, "Recovery must not broaden the existing request budget");
  } finally {
    await server.close();
  }
});

test("protected container metadata binds the exact application and image", async () => {
  const account = "a".repeat(32);
  const applicationId = "c".repeat(32);
  const namespaceId = "d".repeat(32);
  let returnedId = applicationId;
  const server = await httpFixture((request, response) => {
    assert.equal(request.method, "GET");
    assert.equal(request.headers.authorization, "Bearer synthetic-cloud-read-only");
    assert.equal(
      request.url,
      `/client/v4/accounts/${account}/containers/applications/${applicationId}`,
    );
    response.setHeader("content-type", "application/json");
    response.end(
      JSON.stringify({
        success: true,
        result: {
          id: returnedId,
          account_id: account,
          name: "fortipi-computerd",
          scheduling_policy: "durable_object",
          durable_objects: { namespace_id: namespaceId },
          configuration: { image: `registry.example/fortipi@sha256:${"b".repeat(64)}` },
        },
      }),
    );
  });
  try {
    const read = cloudflareRequest(
      account,
      sha256(account),
      "synthetic-cloud-read-only",
      server.transport,
    );
    assert.deepEqual(await read(`/containers/applications/${applicationId}`), {
      accountBindingSha256: sha256(account),
      applicationId,
      namespaceId,
      name: "fortipi-computerd",
      imageDigest: `sha256:${"b".repeat(64)}`,
    });
    returnedId = "different-application";
    await assert.rejects(
      read(`/containers/applications/${applicationId}`),
      /Container application identity mismatch/,
    );
  } finally {
    await server.close();
  }
});

test("Linux observation binds runtime container, application, namespace and image", {
  timeout: 120000,
}, async () => {
  const root = await temporary("fortipi-linux-deployment-gate-");
  const accountId = "a".repeat(32);
  const operator = await readJson(
    resolve(repository, "packages/fortipi-cli/templates/operator-config.example.json"),
  );
  const deployment = object(object(operator).deployment);
  const runtime = object(object(operator).runtime);
  const infrastructure = object(runtime.infrastructure);
  const deploymentId = "d".repeat(64);
  deployment.deploymentId = deploymentId;
  deployment.allowedOrigins = ["https://127.0.0.1:10110"];
  infrastructure.profile = "verified";
  infrastructure.accountPlan = "paid";
  infrastructure.capabilities = [
    {
      capability: "containers",
      state: "available",
      accountPlan: "paid",
      deploymentId,
      observedAt: 1,
    },
  ];
  const manifest = object(
    await readJson(resolve(repository, "packages/fortipi-cli/worker-assets/asset-manifest.json")),
  );
  const image = object(manifest.image);
  assert.equal(typeof image.builtManifestDigest, "string");
  const builtManifestDigest = image.builtManifestDigest as string;
  runtime.execution = {
    kind: "linux",
    backendId: "linux",
    host: "container",
    imageDigest: builtManifestDigest,
    runtime: { cpuMs: 1, memoryBytes: 1, timeoutMs: 1 },
  };
  const operatorPath = resolve(root, "operator.json");
  await writeFile(operatorPath, JSON.stringify(operator));
  const prepared = resolve(root, "prepared");
  const preparedResult = await execute(
    process.execPath,
    [
      resolve(repository, "packages/fortipi-cli/dist/bin.js"),
      "prepare",
      "--config",
      operatorPath,
      "--directory",
      prepared,
      "--non-interactive",
      "--json",
    ],
    root,
    childEnvironment(),
    120000,
  );
  assert.equal(preparedResult.code, 0, preparedResult.stdout);
  const receipt = JSON.parse(preparedResult.stdout) as PrepareReceipt;
  const wrangler = object(await readJson(resolve(prepared, "wrangler.json")));
  const c = candidate();
  c.sourceCommit = receipt.sourceCommit;
  c.assetManifestSha256 = receipt.assetManifestSha256;
  c.image.builtManifestDigest = builtManifestDigest;
  const versionId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
  const applicationId = "c".repeat(32);
  const containerNamespaceId = "e".repeat(32);
  const containerName = "fortipi-computerd";
  let linuxFault = "";
  const cli = deploymentReceipt(
    JSON.stringify({
      type: "deploy",
      version: 1,
      worker_name: deployment.name,
      version_id: versionId,
      targets: [deployment.origin],
    }),
    receipt,
  );
  const server = await httpFixture((request, response) => {
    const path = request.url ?? "";
    let value: unknown;
    if (path.endsWith(`/containers/applications/${applicationId}`))
      value = {
        id: applicationId,
        account_id: linuxFault === "account" ? "f".repeat(32) : accountId,
        name: linuxFault === "name" ? "other-container" : containerName,
        scheduling_policy: "durable_object",
        durable_objects: {
          namespace_id: linuxFault === "namespace" ? "f".repeat(32) : containerNamespaceId,
        },
        configuration: {
          image: `registry.example/fortipi@${
            linuxFault === "image" ? `sha256:${"f".repeat(64)}` : builtManifestDigest
          }`,
        },
      };
    else if (path.endsWith("/workers/durable_objects/namespaces?page=1&per_page=1000")) {
      const durable = object(wrangler.durable_objects).bindings;
      assert.ok(Array.isArray(durable));
      const inventory = durable.map((binding, index) => {
        const className = String(object(binding).class_name);
        const linux = className === "LinuxContainerHost";
        return {
          id: linux ? containerNamespaceId : String(index + 1).repeat(32),
          script:
            linux && (linuxFault === "fallback-foreign" || linuxFault === "inventory-foreign")
              ? "foreign-worker"
              : String(deployment.name),
          class: className,
          use_sqlite:
            !linux ||
            (linuxFault !== "fallback-non-sqlite" && linuxFault !== "inventory-non-sqlite"),
          ...(linux && linuxFault === "inventory-preview"
            ? { preview: { id: "preview-id", slug: "preview", name: "preview" } }
            : {}),
          ...(linux && linuxFault === "inventory-dispatch"
            ? { dispatch_namespace: "user-workers" }
            : {}),
        };
      });
      const containerNamespace = inventory.find((row) => row.class === "LinuxContainerHost");
      assert.ok(containerNamespace);
      if (linuxFault === "fallback-ambiguous")
        inventory.push({ ...containerNamespace, id: "f".repeat(32) });
      while (linuxFault === "fallback-truncated" && inventory.length < 1000)
        inventory.push({
          id: inventory.length.toString(16).padStart(32, "0"),
          script: "unrelated-worker",
          class: "ForeignObject",
          use_sqlite: true,
        });
      value = inventory;
    } else if (path.endsWith("/workers/subdomain")) value = { subdomain: "example" };
    else if (path.endsWith("/subdomain")) value = { enabled: true };
    else if (path.endsWith("/deployments"))
      value = {
        deployments: [
          {
            id: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
            strategy: "percentage",
            versions: [{ version_id: versionId, percentage: 100 }],
          },
        ],
      };
    else if (path.endsWith(`/versions/${versionId}`)) {
      const migrations = wrangler.migrations;
      const durable = object(wrangler.durable_objects).bindings;
      assert.ok(Array.isArray(migrations));
      assert.ok(Array.isArray(durable));
      value = {
        id: versionId,
        resources: {
          script: {
            named_handlers: [
              "ControlPlane",
              "AgentSession",
              "WorkspaceObject",
              "WorkspaceProxy",
              "LinuxContainerHost",
            ].map((name) => ({ name, handlers: ["fetch"] })),
          },
          script_runtime: {
            compatibility_date: wrangler.compatibility_date,
            compatibility_flags: wrangler.compatibility_flags,
            migration_tag: object(migrations.at(-1)).tag,
            containers: [
              {
                ...(linuxFault === "runtime-name-absent" ? {} : { name: containerName }),
                class_name:
                  linuxFault === "runtime-class" ? "ForeignContainerHost" : "LinuxContainerHost",
                images:
                  linuxFault === "runtime-image-missing"
                    ? {}
                    : {
                        computerd: `registry.example/fortipi@${
                          linuxFault === "runtime-image"
                            ? `sha256:${"f".repeat(64)}`
                            : builtManifestDigest
                        }`,
                      },
              },
              ...(linuxFault === "runtime-extra"
                ? [{ name: "foreign-container", class_name: "ForeignContainerHost" }]
                : []),
            ],
          },
          bindings: [
            ...durable.map((binding, index) => ({
              type: "durable_object_namespace",
              ...object(binding),
              ...(object(binding).class_name === "LinuxContainerHost" &&
              linuxFault.startsWith("fallback")
                ? {}
                : {
                    namespace_id:
                      object(binding).class_name === "LinuxContainerHost"
                        ? containerNamespaceId
                        : String(index + 1).repeat(32),
                  }),
              ...(linuxFault === "foreign-binding" &&
              object(binding).class_name === "LinuxContainerHost"
                ? { script_name: "foreign-worker" }
                : {}),
            })),
            { type: "ai", name: "AI" },
            { type: "json", name: "FORTIPI_CONFIG", json: runtime },
            {
              type: "json",
              name: "FORTIPI_ALLOWED_ORIGINS",
              json: deployment.allowedOrigins,
            },
          ],
        },
      };
    } else if (path === "/health") value = { status: "ok", protocolVersion: "1.0" };
    else if (path === "/v1/admin/configuration") value = runtime;
    else throw new Error(`Unexpected fixture route: ${path}`);
    response.setHeader("content-type", "application/json");
    response.end(
      path.startsWith("/client/v4/")
        ? JSON.stringify({ success: true, result: value })
        : JSON.stringify(value),
    );
  });
  try {
    const target: TargetDescriptor = {
      schemaVersion: 1,
      accountBindingSha256: sha256(accountId),
      backend: "linux",
      slot: "paid-validation",
      operator,
      containerApplicationId: applicationId,
      containerApplicationName: containerName,
      paidAuthorized: true,
    };
    const observe = () =>
      observeDeployment(
        c,
        sha256("linux-candidate"),
        target,
        prepared,
        cli,
        cloudflareRequest(accountId, sha256(accountId), "synthetic-cloud-role", server.transport),
        server.transport,
      );
    const identity = await observe();
    assert.equal(identity.backend, "linux");
    assert.equal(identity.imageDigest, builtManifestDigest);
    linuxFault = "fallback";
    assert.equal((await observe()).workerVersionId, versionId);
    for (const [fault, pattern] of [
      ["name", /Container application name mismatch/],
      ["namespace", /Container namespace mismatch/],
      ["image", /selected image/],
      ["account", /Container account binding mismatch/],
      ["runtime-class", /LinuxContainerHost/],
      ["runtime-name-absent", /Invalid string/],
      ["runtime-extra", /Unexpected container runtime metadata/],
      ["runtime-image", /Runtime container image mismatch/],
      ["runtime-image-missing", /deep-equal/],
      ["foreign-binding", /binding owner mismatch/],
      ["inventory-foreign", /Namespace owner mismatch/],
      ["inventory-non-sqlite", /Namespace storage mismatch/],
      ["inventory-preview", /Preview namespace/],
      ["inventory-dispatch", /Dispatch namespace/],
      ["fallback-foreign", /Namespace attribution/],
      ["fallback-ambiguous", /Namespace attribution/],
      ["fallback-non-sqlite", /Namespace storage mismatch/],
      ["fallback-truncated", /Namespace inventory unavailable/],
    ] as const) {
      linuxFault = fault;
      await assert.rejects(observe(), pattern);
    }
    assert.throws(
      () => assertTarget({ ...target, containerApplicationId: "invalid-application" }),
      /input.*match|regular expression/i,
    );
    assert.throws(
      () => assertTarget({ ...target, containerApplicationName: "" }),
      /Invalid string|input.*match|regular expression/i,
    );
  } finally {
    await server.close();
    await discard(root);
  }
});

test("actual CLI prepare plus HTTP reads bind metadata while config-only Free stays unknown and paid/split drift fails", {
  timeout: 120000,
}, async () => {
  const root = await temporary("fortipi-deployment-gate-");
  let fault = "";
  let configurationReads = 0;
  const cloudRole = "synthetic-cloud-metadata-role";
  const adminRole = "synthetic-application-admin-role";
  const observed: { path: string; role: string | undefined }[] = [];
  const operator = await readJson(
    resolve(repository, "packages/fortipi-cli/templates/operator-config.example.json"),
  );
  object(object(object(operator).runtime).infrastructure).accountPlan = "free";
  object(object(operator).deployment).allowedOrigins = ["https://127.0.0.1:10110"];
  const operatorPath = resolve(root, "operator.json");
  await writeFile(operatorPath, JSON.stringify(operator));
  const target: TargetDescriptor = {
    schemaVersion: 1,
    accountBindingSha256: sha256("a".repeat(32)),
    backend: "free",
    operator,
  };
  assertTarget(target);
  const prepared = resolve(root, "prepared");
  const result = await execute(
    process.execPath,
    [
      resolve(repository, "packages/fortipi-cli/dist/bin.js"),
      "prepare",
      "--config",
      operatorPath,
      "--directory",
      prepared,
      "--non-interactive",
      "--json",
    ],
    root,
    childEnvironment(),
    120000,
  );
  assert.equal(result.code, 0);
  const receipt = JSON.parse(result.stdout) as PrepareReceipt;
  const wrangler = object(await readJson(resolve(prepared, "wrangler.json")));
  const runtime = object(object(operator).runtime);
  const c = candidate();
  c.sourceCommit = receipt.sourceCommit;
  c.assetManifestSha256 = receipt.assetManifestSha256;
  const version = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa";
  // External deployment output is explicitly synthetic; the actual prepared bytes are not substituted.
  const cli = deploymentReceipt(
    JSON.stringify({
      type: "deploy",
      version: 1,
      worker_name: object(object(operator).deployment).name,
      version_id: version,
      targets: [object(object(operator).deployment).origin],
    }),
    receipt,
  );
  const server = await httpFixture((request, response) => {
    const path = request.url ?? "";
    observed.push({ path, role: request.headers.authorization });
    let value: unknown;
    if (path.startsWith("/client/v4/")) {
      assert.equal(request.headers.authorization, `Bearer ${cloudRole}`);
      if (path.endsWith("/workers/durable_objects/namespaces?page=1&per_page=1000")) {
        const durable = object(wrangler.durable_objects).bindings;
        assert.ok(Array.isArray(durable));
        value = durable.map((binding, index) => ({
          id: String(index + 1).repeat(32),
          script: object(object(operator).deployment).name,
          class: object(binding).class_name,
          use_sqlite: true,
        }));
      } else if (path.endsWith("/workers/subdomain"))
        value = {
          subdomain:
            fault === "origin"
              ? "other-account"
              : new URL(String(object(object(operator).deployment).origin)).hostname.split(".")[1],
        };
      else if (path.endsWith("/subdomain")) value = { enabled: true, previews_enabled: false };
      else if (path.endsWith("/deployments"))
        value = {
          deployments: [
            {
              id: "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
              strategy: "percentage",
              versions: [{ version_id: version, percentage: fault === "split" ? 99 : 100 }],
            },
          ],
        };
      else if (path.endsWith(`/versions/${version}`)) {
        const migrations = wrangler.migrations;
        assert.ok(Array.isArray(migrations));
        const durable = object(wrangler.durable_objects).bindings;
        assert.ok(Array.isArray(durable));
        value = {
          id: version,
          resources: {
            script: {
              named_handlers: [
                "ControlPlane",
                "AgentSession",
                "WorkspaceObject",
                "WorkspaceProxy",
              ].map((name) => ({ name, handlers: ["fetch"] })),
            },
            script_runtime: {
              compatibility_date: wrangler.compatibility_date,
              compatibility_flags: wrangler.compatibility_flags,
              migration_tag: object(migrations.at(-1)).tag,
              ...(fault === "declared" || fault === "transfer" || fault === "inert-linux"
                ? {
                    exports: {
                      ...Object.fromEntries(
                        ["ControlPlane", "AgentSession", "WorkspaceObject"].map((name) => [
                          name,
                          {
                            type: "durable-object",
                            storage: "sqlite",
                            ...(fault === "transfer" ? { state: "expecting-transfer" } : {}),
                          },
                        ]),
                      ),
                      ...(fault === "inert-linux"
                        ? {
                            LinuxContainerHost: {
                              type: "durable-object",
                              storage: "sqlite",
                            },
                          }
                        : {}),
                    },
                  }
                : {}),
            },
            bindings: [
              ...durable.map((v, index) => ({
                type: "durable_object_namespace",
                ...object(v),
                ...(fault === "foreign-do" && index === 0 ? { script_name: "foreign-worker" } : {}),
              })),
              ...(fault === "extra-do"
                ? [
                    {
                      type: "durable_object_namespace",
                      name: "FOREIGN",
                      class_name: "ForeignObject",
                    },
                  ]
                : []),
              { type: "ai", name: "AI" },
              { type: "json", name: "FORTIPI_CONFIG", json: runtime },
              ...(fault === "origins-missing"
                ? []
                : [
                    {
                      type: fault === "origins-type" ? "plain_text" : "json",
                      name: "FORTIPI_ALLOWED_ORIGINS",
                      json:
                        fault === "origins-foreign"
                          ? ["https://foreign.example"]
                          : JSON.stringify(object(wrangler.vars).FORTIPI_ALLOWED_ORIGINS),
                    },
                    ...(fault === "origins-duplicate"
                      ? [{ type: "json", name: "FORTIPI_ALLOWED_ORIGINS", json: [] }]
                      : []),
                  ]),
              ...(fault === "loader" ? [{ type: "worker_loader", name: "LOADER" }] : []),
            ],
          },
        };
      } else throw new Error("Unexpected metadata route");
      response.setHeader("content-type", "application/json");
      response.end(JSON.stringify({ success: true, result: value }));
      return;
    }
    if (path === "/health") {
      assert.equal(request.headers.authorization, undefined);
      value = { status: "ok", protocolVersion: "1.0" };
    } else if (path === "/v1/admin/configuration") {
      assert.equal(request.headers.authorization, `Bearer ${adminRole}`);
      configurationReads++;
      value =
        fault === "configuration-propagation" && configurationReads < 3
          ? { ...runtime, version: 999 }
          : runtime;
    } else throw new Error("Unexpected application route");
    response.setHeader("content-type", "application/json");
    response.end(JSON.stringify(value));
  });
  try {
    const observe = () =>
      observeDeployment(
        c,
        sha256("candidate-fixture"),
        target,
        prepared,
        cli,
        cloudflareRequest("a".repeat(32), target.accountBindingSha256, cloudRole, server.transport),
        server.transport,
      );
    const authenticate = (
      identity: Awaited<ReturnType<typeof observe>>,
      options?: { attempts: number; intervalMs: number },
    ) => authenticateApplicationDeployment(identity, target, adminRole, server.transport, options);
    const identity = await observe();
    assert.equal(identity.workerVersionId, version);
    assert.deepEqual(identity.versions, [{ versionId: version, percentage: 100 }]);
    assert.equal(identity.publicConfigurationVersion, 0);
    assert.equal(identity.capabilities.loaders, false);
    assert.equal(identity.capabilities.containers, false);
    assert.equal(
      identity.capabilities.plan,
      "unknown",
      "A Free configuration is not plan provenance",
    );
    assert.equal(identity.planProvenance, undefined);
    assert.throws(() => assertActualFreeDeployment(identity), /Actual Free target proof/);
    assert.equal(identity.assetManifestSha256, receipt.assetManifestSha256);
    assert.equal(JSON.stringify(identity).includes("synthetic-"), false);
    assert.equal(JSON.stringify(identity).includes("a".repeat(32)), false);
    assert.equal(identity.accountBindingSha256, target.accountBindingSha256);
    configurationReads = 0;
    fault = "configuration-propagation";
    await authenticate(identity, { attempts: 3, intervalMs: 0 });
    assert.equal(configurationReads, 3, "Only the exact propagated configuration can qualify");
    configurationReads = 0;
    await assert.rejects(
      authenticate(identity, { attempts: 2, intervalMs: 0 }),
      /Current public configuration differs/,
    );
    assert.equal(configurationReads, 2, "Configuration retries must stay bounded");
    fault = "";
    for (const current of [
      "origins-missing",
      "origins-type",
      "origins-foreign",
      "origins-duplicate",
    ]) {
      fault = current;
      const beforeOrigins = observed.filter((row) => row.path === "/v1/admin/configuration").length;
      await assert.rejects(observe(), /browser Origin/);
      assert.equal(
        observed.filter((row) => row.path === "/v1/admin/configuration").length,
        beforeOrigins,
        "Provider origin drift must refuse before application credential use",
      );
    }
    fault = "";
    object(object(target.operator).deployment).allowedOrigins = ["https://foreign.example"];
    await assert.rejects(observe());
    object(object(target.operator).deployment).allowedOrigins = ["https://127.0.0.1:10110"];
    assertObservedDeployment([identity], {
      ...identity,
      checkedAt: new Date(Date.now() + 1).toISOString(),
    });
    const unrelatedVersion = "cccccccc-cccc-cccc-cccc-cccccccccccc";
    assert.throws(
      () =>
        assertObservedDeployment([identity], {
          ...identity,
          workerVersionId: unrelatedVersion,
          versions: [{ versionId: unrelatedVersion, percentage: 100 }],
        }),
      /target changed without authenticated recovery/,
    );
    assert.throws(() => assertObservedDeployment([], identity), /One actual application target/);
    const before = observed.length;
    assert.throws(
      () =>
        cloudflareRequest("a".repeat(32), sha256("different account"), cloudRole, server.transport),
      /hash binding mismatch/,
    );
    assert.equal(observed.length, before);
    const unsafe = structuredClone(target);
    object(object(unsafe.operator).deployment).accountId = "a".repeat(32);
    assert.throws(() => assertTarget(unsafe), /omit the secret/);
    fault = "split";
    await assert.rejects(observe(), /Split or stale/);
    fault = "loader";
    await assert.rejects(observe());
    fault = "extra-do";
    await assert.rejects(observe(), /Unexpected Durable Object binding/);
    fault = "foreign-do";
    await assert.rejects(observe(), /binding owner mismatch/);
    fault = "declared";
    assert.equal((await observe()).deploymentId, identity.deploymentId);
    fault = "inert-linux";
    assert.equal((await observe()).deploymentId, identity.deploymentId);
    fault = "transfer";
    await assert.rejects(observe());
    fault = "origin";
    const beforeOrigin = observed.filter(
      (value) => value.path === "/v1/admin/configuration",
    ).length;
    await assert.rejects(observe(), /not this account/);
    assert.equal(
      observed.filter((value) => value.path === "/v1/admin/configuration").length,
      beforeOrigin,
      "Account origin mismatch must precede app-role transport",
    );
    fault = "";
    assert.equal((await observe()).deploymentId, identity.deploymentId);
    const decision = operatorFreeDecision();
    assert.ok(decision);
    // This branch supplies a controlled account-bound metadata port. It omits
    // real account authentication, while retaining actual HTTP bodies/observer.
    // The genuine hash-bound transport controls above remain unchanged.
    const confirmed = await observeDeployment(
      c,
      sha256("candidate-fixture"),
      { ...target, accountBindingSha256: decision.accountBindingSha256 },
      prepared,
      cli,
      async (path) => {
        const response = await server.transport(
          `https://api.cloudflare.com/client/v4/accounts/controlled-account${path}`,
          { headers: { Authorization: `Bearer ${cloudRole}` } },
        );
        assert.equal(response.status, 200);
        const value = object(await response.json());
        assert.equal(value.success, true);
        return value.result;
      },
      server.transport,
    );
    assertActualFreeDeployment(confirmed);
    assert.deepEqual(confirmed.planProvenance, decision);
    assert.equal(confirmed.capabilities.plan, "free");
    assert.equal(confirmed.workerVersionId, identity.workerVersionId);
    assert.equal(confirmed.runtimeConfigSha256, identity.runtimeConfigSha256);
    assert.equal(confirmed.planProvenance?.statementAt, null);
    assert.ok(observed.some((o) => o.path === "/v1/admin/configuration"));
    const saved = await readFile(resolve(prepared, "prepare-receipt.json"), "utf8");
    assert.equal(saved.includes(cloudRole), false);
    assert.equal(saved.includes("a".repeat(32)), false);
  } finally {
    await server.close();
    await discard(root);
  }
});
