import assert from "node:assert/strict";
import type { CloudflareRead } from "./deploy-smoke.ts";
import { projectCutoverProvider } from "./deployment-observation.ts";
import {
  finalCutoverConfirmationSuffix,
  postCutoverRecoveryConfirmation,
  releaseOperationConfirmation,
} from "./release-operation-confirmation.ts";
import {
  assertDeployment,
  canonicalJson,
  type DeploymentIdentity,
  integer,
  object,
  sha256,
  string,
} from "./verify-release-gates.ts";

export {
  finalCutoverConfirmationSuffix,
  postCutoverRecoveryConfirmation,
  releaseOperationConfirmation,
};

const bindings = [
  ["CONTROL_PLANE", "ControlPlane"],
  ["AGENT_SESSIONS", "AgentSession"],
  ["WORKSPACES", "WorkspaceObject"],
] as const;

export interface InfrastructureNamespace {
  binding: (typeof bindings)[number][0];
  className: (typeof bindings)[number][1];
  namespaceId: string;
}

/** Provider metadata only. The caller authenticates the deployment and supplies
 * its account-bound, read-only client. Logical agent/workspace names are never
 * treated as physical object IDs. No per-object attribution is inferred here. */
export async function readInfrastructureNamespaces(
  deployment: DeploymentIdentity,
  read: CloudflareRead,
): Promise<{ namespaces: InfrastructureNamespace[]; metadataSha256: string }> {
  assertDeployment(deployment);
  assert.equal(deployment.backend, "free", "Selected Free-mode target required");
  const version = object(
    await read(
      `/workers/scripts/${encodeURIComponent(deployment.workerName)}/versions/${encodeURIComponent(deployment.workerVersionId)}`,
    ),
  );
  assert.ok(version.id === deployment.workerVersionId, "Provider version mismatch");
  const resources = object(version.resources);
  const script = object(resources.script);
  assert.ok(Array.isArray(script.named_handlers), "Provider handlers unavailable");
  const handlers = script.named_handlers.map((value) => object(value).name);
  for (const [, className] of bindings)
    assert.ok(handlers.includes(className), "Required provider handler unavailable");
  const runtime = object(resources.script_runtime);
  const declared = runtime.exports === undefined ? undefined : object(runtime.exports);
  assert.ok(Array.isArray(resources.bindings), "Provider bindings unavailable");
  assert.ok(resources.bindings.length <= 1000, "Provider binding bound exceeded");
  const actual = resources.bindings.map(object);
  const durableBindings = actual.filter((row) => row.type === "durable_object_namespace");
  assert.equal(durableBindings.length, bindings.length, "Unexpected Durable Object binding");
  const selectedBindings = bindings.map(([binding, className]) => {
    if (declared) {
      const definition = object(declared[className]);
      assert.ok(
        definition.type === "durable-object" &&
          definition.storage === "sqlite" &&
          (definition.state === undefined || definition.state === "created"),
        "SQLite export identity unavailable",
      );
    }
    const matches = durableBindings.filter((row) => row.name === binding);
    assert.ok(matches.length === 1, "Required binding unavailable or duplicated");
    const selected = matches[0];
    assert.ok(selected);
    assert.ok(
      selected.type === "durable_object_namespace" &&
        selected.class_name === className &&
        (selected.script_name === undefined || selected.script_name === deployment.workerName),
      "Binding owner/class mismatch",
    );
    if (selected.namespace_id !== undefined)
      assert.ok(
        typeof selected.namespace_id === "string" &&
          /^(?:[a-f0-9]{32}|[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12})$/i.test(
            selected.namespace_id,
          ),
        "Provider namespace identity unavailable",
      );
    return { binding, className, selected };
  });
  const listed = await read("/workers/durable_objects/namespaces?page=1&per_page=1000");
  assert.ok(Array.isArray(listed) && listed.length < 1000, "Namespace inventory unavailable");
  const inventory = listed.map(object);
  const namespaces = selectedBindings.map(
    ({ binding, className, selected }): InfrastructureNamespace => {
      const candidates = inventory.filter((row) =>
        selected.namespace_id === undefined
          ? row.script === deployment.workerName && row.class === className
          : row.id === selected.namespace_id,
      );
      // An omitted binding ID is usable only with one unambiguous provider join.
      // Missing/truncated/ambiguous inventories never produce a guessed ID.
      assert.ok(candidates.length === 1, "Namespace attribution unavailable or ambiguous");
      const namespace = candidates[0];
      assert.ok(namespace);
      assert.ok(
        typeof namespace.id === "string" &&
          /^(?:[a-f0-9]{32}|[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12})$/i.test(
            namespace.id,
          ) &&
          namespace.script === deployment.workerName &&
          namespace.class === className &&
          namespace.use_sqlite === true &&
          namespace.preview === undefined &&
          namespace.dispatch_namespace === undefined,
        "Namespace owner/class/backend mismatch",
      );
      return { binding, className, namespaceId: namespace.id };
    },
  );
  assert.equal(new Set(namespaces.map((row) => row.namespaceId)).size, bindings.length);
  return { namespaces, metadataSha256: sha256(canonicalJson({ version, inventory: listed })) };
}

export const cutoverPreviewTag = "v4-retain-v0.1-preview-control";
export const cutoverReleaseTag = "v5-v0.1-release-control";
export const retiredControlClass = "RetiredControlPlane";
export const retiredPreviewClass = "RetiredControlPlanePreview";
export const activeControlClass = "ControlPlane";
export const preCutoverMigrationTag = {
  free: "v3-v0.1-control",
  "cloud-js": "v3-v0.1-control",
  linux: "v2-linux",
} as const;
export const cutoverRecoveryRequired =
  "Cutover already completed; explicit recovery planning required";
const inventoryPath = "/workers/durable_objects/namespaces?page=1&per_page=1000";

export interface CutoverInventoryEntry {
  id: string;
  script: string;
  className: string;
  useSqlite: boolean;
  qualifying: boolean;
}
export interface CutoverBeforeState {
  workerVersionId: string;
  deploymentId: string;
  migrationTag: string;
  activeControlPlaneId: string;
  retiredControlPlaneId: string;
  inventory: CutoverInventoryEntry[];
  inventorySha256: string;
}
export interface CutoverBinding {
  sourceCommit: string;
  candidateSha256: string;
  scope: string;
  runId: number;
  runAttempt: number;
  confirmation: string;
  backend: "free" | "cloud-js" | "linux";
  workerName: string;
}
export interface CutoverIntent {
  schemaVersion: 1;
  kind: "final-v0.1-control-cutover-intent";
  sourceCommit: string;
  candidateSha256: string;
  scope: string;
  runId: number;
  runAttempt: number;
  confirmation: string;
  backend: CutoverBinding["backend"];
  workerName: string;
  before: CutoverBeforeState;
  recordedAt: string;
}
export interface CutoverReceipt {
  schemaVersion: 1;
  kind: "final-v0.1-control-cutover-receipt";
  sourceCommit: string;
  candidateSha256: string;
  scope: string;
  runId: number;
  runAttempt: number;
  confirmation: string;
  backend: CutoverBinding["backend"];
  workerName: string;
  recordedAt: string;
  intentSha256: string;
  before: CutoverBeforeState;
  after: {
    workerVersionId: string;
    deploymentId: string;
    migrationTag: typeof cutoverReleaseTag;
    activeControlPlaneId: string;
    retiredControlPlaneId: string;
    retiredPreviewId: string;
    inventory: CutoverInventoryEntry[];
    inventorySha256: string;
  };
}
export type CutoverDeployPhase = "a" | "b" | "f" | "sole";

function closed(value: object, keys: readonly string[]) {
  assert.deepEqual(Object.keys(value).sort(), [...keys].sort());
}
function timestamp(value: unknown) {
  const text = string(value, 40);
  assert.match(text, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/);
  assert.equal(
    new Date(text).toISOString(),
    text.includes(".") ? text : text.replace(/Z$/, ".000Z"),
  );
  return text;
}
function namespaceId(value: string) {
  assert.match(
    value,
    /^(?:[a-f0-9]{32}|[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12})$/i,
  );
  return value;
}
function inventorySha256(inventory: CutoverInventoryEntry[]) {
  return sha256(canonicalJson(inventory));
}
function qualifying(inventory: CutoverInventoryEntry[], script: string, className: string) {
  return inventory.filter(
    (row) => row.script === script && row.className === className && row.qualifying,
  );
}
function assertInventory(value: unknown, script: string): asserts value is CutoverInventoryEntry[] {
  assert.ok(Array.isArray(value) && value.length < 1000);
  for (const row of value) {
    const item = object(row);
    closed(item, ["id", "script", "className", "useSqlite", "qualifying"]);
    namespaceId(string(item.id));
    string(item.script, 128);
    string(item.className, 128);
    assert.equal(typeof item.useSqlite, "boolean");
    assert.equal(typeof item.qualifying, "boolean");
    if (item.qualifying === true) assert.equal(item.useSqlite, true);
  }
  const inventory = value as CutoverInventoryEntry[];
  assert.equal(new Set(inventory.map((row) => row.id)).size, inventory.length);
  assert.equal(qualifying(inventory, script, retiredControlClass).length, 1);
  assert.ok(qualifying(inventory, script, activeControlClass).length <= 1);
  assert.ok(qualifying(inventory, script, retiredPreviewClass).length <= 1);
}
export function assertCutoverBinding(value: CutoverBinding): void {
  closed(value, [
    "sourceCommit",
    "candidateSha256",
    "scope",
    "runId",
    "runAttempt",
    "confirmation",
    "backend",
    "workerName",
  ]);
  assert.match(value.sourceCommit, /^[a-f0-9]{40}$/);
  assert.match(value.candidateSha256, /^[a-f0-9]{64}$/);
  assert.match(value.scope, /^[a-z0-9][a-z0-9._-]*$/);
  integer(value.runId);
  integer(value.runAttempt);
  string(value.confirmation, 512);
  assert.ok(value.backend === "free" || value.backend === "cloud-js" || value.backend === "linux");
  assert.match(value.workerName, /^[a-z0-9][a-z0-9-]{0,62}$/);
}
export function assertPreparedCutoverMigrations(
  migrations: unknown,
  currentTag: string,
  mode: "perform" | "forbid",
): void {
  assert.ok(Array.isArray(migrations) && migrations.length >= 3 && migrations.length <= 32);
  const rows = migrations.map(object);
  const tags = rows.map((row) => string(row.tag, 128));
  assert.equal(new Set(tags).size, tags.length);
  const preview = rows.at(-2);
  const release = rows.at(-1);
  assert.ok(preview && release);
  assert.equal(string(preview.tag, 128), cutoverPreviewTag);
  assert.equal(string(release.tag, 128), cutoverReleaseTag);
  const renamed = preview.renamed_classes;
  assert.ok(Array.isArray(renamed) && renamed.length === 1);
  const rename = object(renamed[0]);
  closed(rename, ["from", "to"]);
  assert.equal(rename.from, activeControlClass);
  assert.equal(rename.to, retiredPreviewClass);
  const created = release.new_sqlite_classes;
  assert.ok(Array.isArray(created) && created.length >= 1);
  assert.ok(created.includes(activeControlClass));
  assert.equal(created.includes(retiredPreviewClass), false);
  assert.equal(created.includes(retiredControlClass), false);
  if (mode === "perform") assert.equal(tags.at(-3), currentTag);
  else assert.equal(currentTag, cutoverReleaseTag);
}
export async function readControlCutoverCustody(
  workerName: string,
  read: CloudflareRead,
): Promise<CutoverBeforeState & { retiredPreviewId?: string }> {
  assert.match(workerName, /^[a-z0-9][a-z0-9-]{0,62}$/);
  const encoded = encodeURIComponent(workerName);
  const deployments = await read(`/workers/scripts/${encoded}/deployments`);
  const rollout = object(deployments);
  assert.ok(Array.isArray(rollout.deployments) && rollout.deployments.length > 0);
  const rolloutActive = object(rollout.deployments[0]);
  assert.equal(rolloutActive.strategy, "percentage");
  assert.ok(Array.isArray(rolloutActive.versions) && rolloutActive.versions.length === 1);
  const versionId = string(object(rolloutActive.versions[0]).version_id);
  const version = await read(
    `/workers/scripts/${encoded}/versions/${encodeURIComponent(versionId)}`,
  );
  const inventory = await read(inventoryPath);
  const projected = projectCutoverProvider(workerName, deployments, version, inventory);
  assert.ok(projected, "Cutover provider custody unavailable");
  assertInventory(projected.inventory, workerName);
  const retired = qualifying(projected.inventory, workerName, retiredControlClass);
  const preview = qualifying(projected.inventory, workerName, retiredPreviewClass);
  const activeNamespaces = qualifying(projected.inventory, workerName, activeControlClass);
  assert.equal(activeNamespaces.length, 1);
  const activeNamespace = activeNamespaces[0];
  const retiredNamespace = retired[0];
  const previewNamespace = preview[0];
  assert.ok(activeNamespace && retiredNamespace);
  assert.equal(activeNamespace.id, projected.activeControlPlaneId);
  assert.notEqual(projected.activeControlPlaneId, retiredNamespace.id);
  const state: CutoverBeforeState & { retiredPreviewId?: string } = {
    workerVersionId: projected.workerVersionId,
    deploymentId: projected.deploymentId,
    migrationTag: projected.migrationTag,
    activeControlPlaneId: projected.activeControlPlaneId,
    retiredControlPlaneId: retiredNamespace.id,
    inventory: projected.inventory,
    inventorySha256: inventorySha256(projected.inventory),
    ...(preview.length === 1 && previewNamespace ? { retiredPreviewId: previewNamespace.id } : {}),
  };
  assert.equal(state.inventorySha256, inventorySha256(state.inventory));
  return state;
}
function intentOf(
  binding: CutoverBinding,
  before: CutoverBeforeState,
  recordedAt: string,
): CutoverIntent {
  assertCutoverBinding(binding);
  assert.equal(binding.confirmation.endsWith(` ${finalCutoverConfirmationSuffix}`), true);
  assertInventory(before.inventory, binding.workerName);
  assert.equal(before.inventorySha256, inventorySha256(before.inventory));
  assert.equal(before.migrationTag, preCutoverMigrationTag[binding.backend]);
  assert.equal(qualifying(before.inventory, binding.workerName, retiredPreviewClass).length, 0);
  namespaceId(before.activeControlPlaneId);
  namespaceId(before.retiredControlPlaneId);
  assert.notEqual(before.activeControlPlaneId, before.retiredControlPlaneId);
  return {
    schemaVersion: 1,
    kind: "final-v0.1-control-cutover-intent",
    ...binding,
    before,
    recordedAt: timestamp(recordedAt),
  };
}
export function assertCutoverIntent(
  value: unknown,
  binding?: CutoverBinding,
): asserts value is CutoverIntent {
  const row = object(value);
  closed(row, [
    "schemaVersion",
    "kind",
    "sourceCommit",
    "candidateSha256",
    "scope",
    "runId",
    "runAttempt",
    "confirmation",
    "backend",
    "workerName",
    "before",
    "recordedAt",
  ]);
  assert.equal(row.schemaVersion, 1);
  assert.equal(row.kind, "final-v0.1-control-cutover-intent");
  const bound: CutoverBinding = {
    sourceCommit: string(row.sourceCommit),
    candidateSha256: string(row.candidateSha256),
    scope: string(row.scope),
    runId: integer(row.runId),
    runAttempt: integer(row.runAttempt),
    confirmation: string(row.confirmation),
    backend: row.backend as CutoverBinding["backend"],
    workerName: string(row.workerName),
  };
  assertCutoverBinding(bound);
  if (binding) assert.deepEqual(bound, binding);
  const before = object(row.before) as unknown as CutoverBeforeState;
  closed(before, [
    "workerVersionId",
    "deploymentId",
    "migrationTag",
    "activeControlPlaneId",
    "retiredControlPlaneId",
    "inventory",
    "inventorySha256",
  ]);
  assert.deepEqual(row, intentOf(bound, before, string(row.recordedAt, 40)));
}
export function assertCutoverReceipt(
  value: unknown,
  binding?: Partial<CutoverBinding>,
): asserts value is CutoverReceipt {
  const row = object(value);
  closed(row, [
    "schemaVersion",
    "kind",
    "sourceCommit",
    "candidateSha256",
    "scope",
    "runId",
    "runAttempt",
    "confirmation",
    "backend",
    "workerName",
    "recordedAt",
    "intentSha256",
    "before",
    "after",
  ]);
  assert.equal(row.schemaVersion, 1);
  assert.equal(row.kind, "final-v0.1-control-cutover-receipt");
  const receipt = row as unknown as CutoverReceipt;
  const bound: CutoverBinding = {
    sourceCommit: receipt.sourceCommit,
    candidateSha256: receipt.candidateSha256,
    scope: receipt.scope,
    runId: receipt.runId,
    runAttempt: receipt.runAttempt,
    confirmation: receipt.confirmation,
    backend: receipt.backend,
    workerName: receipt.workerName,
  };
  const intent = intentOf(bound, receipt.before, receipt.recordedAt);
  assert.equal(receipt.intentSha256, sha256(canonicalJson(intent)));
  const after = object(receipt.after);
  closed(after, [
    "workerVersionId",
    "deploymentId",
    "migrationTag",
    "activeControlPlaneId",
    "retiredControlPlaneId",
    "retiredPreviewId",
    "inventory",
    "inventorySha256",
  ]);
  assert.equal(after.migrationTag, cutoverReleaseTag);
  assert.match(string(after.workerVersionId), /^[a-f0-9-]{36}$/);
  assert.match(string(after.deploymentId), /^[a-f0-9-]{36}$/);
  namespaceId(string(after.activeControlPlaneId));
  assert.equal(after.retiredControlPlaneId, receipt.before.retiredControlPlaneId);
  assert.equal(after.retiredPreviewId, receipt.before.activeControlPlaneId);
  assert.notEqual(after.activeControlPlaneId, receipt.before.activeControlPlaneId);
  assert.notEqual(after.activeControlPlaneId, receipt.before.retiredControlPlaneId);
  assert.equal(
    receipt.before.inventory.some((row) => row.id === after.activeControlPlaneId),
    false,
    "Final active ControlPlane namespace must be fresh",
  );
  assertInventory(after.inventory, receipt.workerName);
  assert.equal(after.inventorySha256, inventorySha256(after.inventory as CutoverInventoryEntry[]));
  const preview = qualifying(
    after.inventory as CutoverInventoryEntry[],
    receipt.workerName,
    retiredPreviewClass,
  );
  const active = qualifying(
    after.inventory as CutoverInventoryEntry[],
    receipt.workerName,
    activeControlClass,
  );
  assert.equal(preview.length, 1);
  assert.equal(preview[0]?.id, receipt.before.activeControlPlaneId);
  assert.equal(active.length, 1);
  assert.equal(active[0]?.id, after.activeControlPlaneId);
  assert.equal(
    qualifying(
      after.inventory as CutoverInventoryEntry[],
      receipt.workerName,
      retiredControlClass,
    )[0]?.id,
    receipt.before.retiredControlPlaneId,
  );
  if (binding) {
    for (const [key, expected] of Object.entries(binding))
      assert.equal(receipt[key as keyof CutoverReceipt], expected);
  }
  assert.equal(canonicalJson(receipt).includes("Bearer "), false);
  assert.equal(Object.hasOwn(receipt, "token"), false);
}
export function cutoverReceiptFromCustody(
  binding: CutoverBinding,
  before: CutoverBeforeState,
  after: CutoverBeforeState & { retiredPreviewId?: string },
  recordedAt: string,
): CutoverReceipt {
  const intent = intentOf(binding, before, recordedAt);
  assert.equal(after.migrationTag, cutoverReleaseTag);
  assert.equal(after.retiredPreviewId, before.activeControlPlaneId);
  assert.equal(after.retiredControlPlaneId, before.retiredControlPlaneId);
  const receipt: CutoverReceipt = {
    schemaVersion: 1,
    kind: "final-v0.1-control-cutover-receipt",
    ...binding,
    recordedAt: intent.recordedAt,
    intentSha256: sha256(canonicalJson(intent)),
    before,
    after: {
      workerVersionId: after.workerVersionId,
      deploymentId: after.deploymentId,
      migrationTag: cutoverReleaseTag,
      activeControlPlaneId: after.activeControlPlaneId,
      retiredControlPlaneId: after.retiredControlPlaneId,
      retiredPreviewId: before.activeControlPlaneId,
      inventory: after.inventory,
      inventorySha256: after.inventorySha256,
    },
  };
  assertCutoverReceipt(receipt, binding);
  return receipt;
}
export function assertReceiptMatchesCustody(
  receipt: CutoverReceipt,
  custody: CutoverBeforeState & { retiredPreviewId?: string },
  versionBound = false,
): void {
  assertCutoverReceipt(receipt);
  assert.equal(custody.migrationTag, cutoverReleaseTag);
  assert.equal(custody.retiredControlPlaneId, receipt.after.retiredControlPlaneId);
  assert.equal(custody.retiredPreviewId, receipt.after.retiredPreviewId);
  assert.equal(custody.activeControlPlaneId, receipt.after.activeControlPlaneId);
  const relevantIds = new Set([
    receipt.after.activeControlPlaneId,
    receipt.after.retiredControlPlaneId,
    receipt.after.retiredPreviewId,
  ]);
  const expected = receipt.after.inventory.filter((row) => relevantIds.has(row.id));
  const current = custody.inventory.filter((row) => relevantIds.has(row.id));
  assert.equal(expected.length, 3);
  assert.deepEqual(current, expected);
  if (versionBound) {
    assert.equal(custody.workerVersionId, receipt.after.workerVersionId);
    assert.equal(custody.deploymentId, receipt.after.deploymentId);
  }
}
export async function authorizePostCutoverDeploymentBeforeEffects(input: {
  binding: CutoverBinding;
  historicalReceipt: CutoverReceipt;
  read: CloudflareRead;
  migrations: unknown;
}): Promise<CutoverBeforeState & { retiredPreviewId?: string }> {
  assertCutoverBinding(input.binding);
  assertCutoverReceipt(input.historicalReceipt, {
    workerName: input.binding.workerName,
    backend: input.binding.backend,
  });
  const confirmationParts = input.binding.confirmation.split(" ");
  assert.equal(confirmationParts.length, 9);
  assert.equal(
    input.binding.confirmation,
    postCutoverRecoveryConfirmation(
      string(confirmationParts[2]),
      input.binding.sourceCommit,
      input.binding.scope,
      {
        runId: input.historicalReceipt.runId,
        runAttempt: input.historicalReceipt.runAttempt,
        failedCandidateSha256: input.historicalReceipt.candidateSha256,
      },
    ),
  );
  const custody = await readControlCutoverCustody(input.binding.workerName, input.read);
  assertReceiptMatchesCustody(input.historicalReceipt, custody);
  assertPreparedCutoverMigrations(input.migrations, custody.migrationTag, "forbid");
  return custody;
}

export async function authorizeCutoverBeforeEffects(input: {
  mode: "perform" | "forbid" | "verify";
  binding: CutoverBinding;
  read: CloudflareRead;
  migrations: unknown;
  recordedAt: string;
  loadReceipt?: () => Promise<unknown>;
  persistIntent?: (intent: CutoverIntent) => Promise<void>;
}): Promise<{ intent?: CutoverIntent; receipt?: CutoverReceipt }> {
  assertCutoverBinding(input.binding);
  if (input.mode === "verify")
    assert.equal(
      input.binding.confirmation.includes(finalCutoverConfirmationSuffix),
      false,
      "Verify cannot authorize a control cutover",
    );
  else
    assert.equal(
      input.binding.confirmation.endsWith(` ${finalCutoverConfirmationSuffix}`),
      true,
      "Deploy confirmation does not authorize the final control cutover",
    );
  if (input.mode !== "perform") {
    const loadReceipt = input.loadReceipt;
    if (typeof loadReceipt !== "function")
      throw new Error("Another cutover is forbidden before deployment effects");
    const loaded = await loadReceipt();
    const expected =
      input.mode === "verify"
        ? {
            sourceCommit: input.binding.sourceCommit,
            candidateSha256: input.binding.candidateSha256,
            scope: input.binding.scope,
            workerName: input.binding.workerName,
            backend: input.binding.backend,
          }
        : input.binding;
    assertCutoverReceipt(loaded, expected);
    const receipt = loaded;
    if (input.mode === "forbid") {
      assert.equal(receipt.runId, input.binding.runId);
      assert.equal(receipt.runAttempt, input.binding.runAttempt);
      assert.equal(receipt.confirmation, input.binding.confirmation);
    }
    const custody = await readControlCutoverCustody(input.binding.workerName, input.read);
    assertReceiptMatchesCustody(receipt, custody);
    if (input.mode === "forbid")
      assertPreparedCutoverMigrations(input.migrations, custody.migrationTag, "forbid");
    return { receipt };
  }
  const custody = await readControlCutoverCustody(input.binding.workerName, input.read);
  if (
    custody.migrationTag === cutoverReleaseTag ||
    custody.migrationTag === cutoverPreviewTag ||
    custody.retiredPreviewId !== undefined
  )
    throw new Error(cutoverRecoveryRequired);
  assert.equal(custody.migrationTag, preCutoverMigrationTag[input.binding.backend]);
  assertPreparedCutoverMigrations(input.migrations, custody.migrationTag, "perform");
  const intent = intentOf(input.binding, custody, input.recordedAt);
  const persistIntent = input.persistIntent;
  if (typeof persistIntent !== "function")
    throw new Error("Cutover intent must be persisted before deployment effects");
  await persistIntent(intent);
  const reauthenticated = await readControlCutoverCustody(input.binding.workerName, input.read);
  assert.deepEqual(
    reauthenticated,
    custody,
    "Cutover provider custody changed after intent persistence",
  );
  return { intent };
}
