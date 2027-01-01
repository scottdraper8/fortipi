import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdir, writeFile } from "node:fs/promises";
import { dirname, resolve, sep } from "node:path";
import { fileURLToPath, URL } from "node:url";
import { promisify, TextDecoder, types } from "node:util";
import {
  type WranglerFailure,
  wranglerFailureMetadata,
} from "../packages/fortipi-cli/src/errors.ts";
import { operatorConfirmedFreePlan } from "./operator-free-plan.ts";

const phases = [
  "load",
  "gate",
  "cli",
  "cli-receipt",
  "provider-observation",
  "identity-save",
] as const;
export type DeploymentPhase = (typeof phases)[number];
const providerObservationCheckpoints = [
  "receipt",
  "prepared",
  "route",
  "rollout",
  "version",
  "runtime",
  "bindings",
  "backend",
  "health",
  "configuration",
  "identity",
] as const;
export type ProviderObservationCheckpoint = (typeof providerObservationCheckpoints)[number];
const uuid = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/;
const namespaceId =
  /^(?:[a-f0-9]{32}|[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12})$/i;
const repository = "scottdraper8/fortipi";
const repositoryId = 1453249080;
const prefix = "/workers/scripts/fortipi";
const byteLimit = 1048576;

// Never invoke accessors, proxy traps or coercion on diagnostic inputs.
function data(value: unknown): Record<string, unknown> | undefined {
  if (!value || typeof value !== "object" || types.isProxy(value) || Array.isArray(value)) return;
  const prototype = Object.getPrototypeOf(value);
  if (prototype !== Object.prototype && prototype !== null) return;
  const descriptors = Object.getOwnPropertyDescriptors(value);
  const keys = Reflect.ownKeys(descriptors);
  if (keys.length > 128 || keys.some((key) => typeof key !== "string")) return;
  const result: Record<string, unknown> = Object.create(null);
  for (const key of keys as string[]) {
    const descriptor = descriptors[key];
    if (!descriptor || !("value" in descriptor)) return;
    result[key] = descriptor.value;
  }
  return result;
}
function list(value: unknown, max = 1000): unknown[] | undefined {
  if (!value || typeof value !== "object" || types.isProxy(value) || !Array.isArray(value)) return;
  const descriptors: Record<string, PropertyDescriptor> = Object.getOwnPropertyDescriptors(value);
  const length: unknown = descriptors.length?.value;
  if (typeof length !== "number") return;
  if (!Number.isSafeInteger(length) || length < 0 || length > max) return;
  if (Reflect.ownKeys(descriptors).length !== length + 1) return;
  const result: unknown[] = [];
  for (let index = 0; index < length; index++) {
    const descriptor = descriptors[String(index)];
    if (!descriptor || !("value" in descriptor)) return;
    result.push(descriptor.value);
  }
  return result;
}
function bounded(value: unknown, min: number, max: number): number | null {
  return typeof value === "number" && Number.isSafeInteger(value) && value >= min && value <= max
    ? value
    : null;
}
const deploymentCliErrorCodes = new Set([
  "command_failed",
  "cancelled",
  "existing_bootstrap_required",
  "invalid_secret_name",
  "wrangler_secret_prompt_requires_terminal",
  "verified_node_26_15_required",
  "pinned_wrangler_required",
  "invalid_wrangler_bin",
  "explicit_wrangler_paths_required",
  "invalid_secret_input_mode",
  "wrangler_spawn_failed",
  "wrangler_cancelled_or_timed_out",
  "wrangler_failed_or_uncertain",
  "deployment_output_too_large",
  "invalid_deployment_record",
  "ambiguous_deployment_record",
  "deployment_target_mismatch",
  "deployment_health_uncertain",
]);
function deploymentCliCode(value: unknown): string | null {
  return typeof value === "string" && deploymentCliErrorCodes.has(value) ? value : null;
}
export interface DeploymentCliFailure {
  code: string;
  wrangler: Readonly<WranglerFailure> | null;
}
/** One child only; copy at most 288 transient bytes, never retain caller buffers. */
export function collectDeploymentCliErrorCode() {
  const bytes = Buffer.alloc(288);
  let length = 0;
  let closed = false;
  const clear = () => {
    bytes.fill(0);
    length = 0;
    closed = true;
  };
  const consume = (): DeploymentCliFailure | null => {
    if (closed) return null;
    try {
      const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(
        bytes.subarray(0, length),
      );
      const ending = text.endsWith("\r\n") ? 2 : text.endsWith("\n") ? 1 : 0;
      if (!ending) return null;
      const line = text.slice(0, -ending);
      const legacy = deploymentCliCode(line);
      if (legacy) return { code: legacy, wrangler: null };
      const value = data(JSON.parse(line));
      const error = data(value?.error);
      if (!value || Object.keys(value).length !== 1 || !error || Object.keys(error).length !== 2)
        return null;
      const code = deploymentCliCode(error.code);
      const wrangler = wranglerFailureMetadata(code, error.wrangler);
      if (!code || !wrangler || JSON.stringify({ error: { code, wrangler } }) !== line) return null;
      return { code, wrangler };
    } catch {
      return null;
    } finally {
      clear();
    }
  };
  return {
    observe(chunk: unknown): void {
      if (closed) return;
      if (
        !chunk ||
        typeof chunk !== "object" ||
        types.isProxy(chunk) ||
        !types.isUint8Array(chunk) ||
        Object.getPrototypeOf(chunk) !== Buffer.prototype ||
        Object.hasOwn(chunk, "length") ||
        !Buffer.isBuffer(chunk)
      ) {
        clear();
        return;
      }
      const size = chunk.length;
      if (size > bytes.length - length) {
        clear();
        return;
      }
      // Integer-indexed Buffer elements cannot be accessor properties.
      for (let index = 0; index < size; index++) bytes[length + index] = chunk[index] ?? 0;
      length += size;
    },
    finish(): string | null {
      return consume()?.code ?? null;
    },
    finishObservation: consume,
  };
}
export function deploymentFailureLine(
  phase: unknown,
  value: unknown,
  cliErrorCode?: unknown,
  wrangler?: unknown,
  providerObservationCheckpoint?: unknown,
): string | null {
  if (!phases.some((known) => known === phase)) return null;
  const child = phase === "gate" || phase === "cli" ? data(value) : undefined;
  const checkpoint = providerObservationCheckpoints.some(
    (known) => known === providerObservationCheckpoint,
  )
    ? providerObservationCheckpoint
    : null;
  return JSON.stringify({
    diagnostic: "deployment-operation-failure",
    phase,
    code: bounded(child?.code, 0, 255),
    timedOut: typeof child?.timedOut === "boolean" ? child.timedOut : null,
    firstLimit:
      child?.firstLimit === "deadline" || child?.firstLimit === "stdout" ? child.firstLimit : null,
    cliErrorCode: phase === "cli" ? deploymentCliCode(cliErrorCode) : null,
    wrangler: phase === "cli" ? wranglerFailureMetadata(cliErrorCode, wrangler) : null,
    ...(phase === "provider-observation" && checkpoint ? { checkpoint } : {}),
  });
}

export interface CutoverInventoryProjection {
  id: string;
  script: string;
  className: string;
  useSqlite: boolean;
  qualifying: boolean;
}
export interface CutoverProviderProjection {
  deploymentId: string;
  workerVersionId: string;
  migrationTag: string;
  activeControlPlaneId: string;
  inventory: CutoverInventoryProjection[];
}
function projectedText(value: unknown, max: number): string | undefined {
  return typeof value === "string" &&
    value.length > 0 &&
    value.length <= max &&
    [...value].every((character) => character.charCodeAt(0) >= 32)
    ? value
    : undefined;
}
/** Project only the IDs of the current one-version, 100% rollout. */
export function projectUnsplitRollout(deploymentsBody: unknown) {
  return projectUnwrappedUnsplitRollout(resultOf(deploymentsBody) ?? deploymentsBody);
}

/** Project the current rollout from an unwrapped provider result only. */
export function projectUnwrappedUnsplitRollout(deploymentsBody: unknown) {
  const rollouts = data(deploymentsBody);
  const deployments = list(rollouts?.deployments, 999);
  const active = data(deployments?.[0]);
  const versions = list(active?.versions, 8)?.map(data);
  const selected = versions?.[0];
  const deploymentId = projectedText(active?.id, 36);
  const workerVersionId = projectedText(selected?.version_id, 36);
  if (
    !deployments ||
    deployments.length === 0 ||
    active?.strategy !== "percentage" ||
    !versions ||
    versions.length !== 1 ||
    selected?.percentage !== 100 ||
    !deploymentId ||
    !uuid.test(deploymentId) ||
    !workerVersionId ||
    !uuid.test(workerVersionId)
  )
    return;
  return { deploymentId, workerVersionId };
}

type OrdinarySecretBinding = Readonly<{ name: string; type: "secret_text" }>;
const ordinaryBindingLimit = 999;

function versionMetadataRecord(value: unknown): value is object {
  if (!value || typeof value !== "object" || types.isProxy(value) || Array.isArray(value))
    return false;
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

function ownMetadataValue(value: object, key: string): unknown {
  const descriptor = Object.getOwnPropertyDescriptor(value, key);
  return descriptor && Object.hasOwn(descriptor, "value") ? descriptor.value : undefined;
}

function isVersionId(value: unknown): value is string {
  return typeof value === "string" && value.length === 36 && uuid.test(value);
}

/** Project name/type metadata from an unwrapped exact-version GET result, not an upload. */
export function projectOrdinarySecretMetadata(
  version: unknown,
  expectedVersionId: unknown,
  requireModelOAuthKey: unknown,
): readonly OrdinarySecretBinding[] | undefined {
  if (
    !isVersionId(expectedVersionId) ||
    typeof requireModelOAuthKey !== "boolean" ||
    !versionMetadataRecord(version) ||
    ownMetadataValue(version, "id") !== expectedVersionId
  )
    return;
  const resources = ownMetadataValue(version, "resources");
  if (!versionMetadataRecord(resources)) return;
  const bindings = ownMetadataValue(resources, "bindings");
  if (types.isProxy(bindings) || !Array.isArray(bindings)) return;
  const length = bindings.length;
  if (length > ordinaryBindingLimit || Reflect.ownKeys(bindings).length !== length + 1) return;

  const kinds = new Map<string, string>();
  const secrets: OrdinarySecretBinding[] = [];
  for (let index = 0; index < length; index++) {
    const row = ownMetadataValue(bindings, String(index));
    if (!versionMetadataRecord(row)) return;
    const name = projectedText(ownMetadataValue(row, "name"), 128);
    const type = projectedText(ownMetadataValue(row, "type"), 128);
    if (
      !name ||
      name.trim() !== name ||
      !type ||
      !/^[a-z][a-z0-9_]*$/.test(type) ||
      kinds.has(name)
    )
      return;
    kinds.set(name, type);
    if (type === "secret_text") {
      // The two own data fields already checked must be the only keys, regardless of values.
      if (Reflect.ownKeys(row).length !== 2) return;
      secrets.push({ name, type });
    } else if (type.includes("secret")) return;
  }
  if (
    kinds.get("FORTIPI_ADMIN_TOKEN") !== "secret_text" ||
    (requireModelOAuthKey && kinds.get("FORTIPI_MODEL_AUTH_KEY") !== "secret_text")
  )
    return;
  return secrets.sort((left, right) =>
    left.name < right.name ? -1 : left.name > right.name ? 1 : 0,
  );
}

type OrdinarySecretMetadataComparison =
  | { matches: true }
  | {
      matches: false;
      code:
        | "invalid_version_pair"
        | "invalid_before_metadata"
        | "invalid_after_metadata"
        | "binding_set_changed";
    };

/** The caller owns authorization, Worker scope and rollout checks. A match says nothing about values. */
export function compareOrdinarySecretMetadata(
  before: unknown,
  after: unknown,
  expectedBeforeVersionId: unknown,
  expectedAfterVersionId: unknown,
  requireModelOAuthKey: unknown,
): OrdinarySecretMetadataComparison {
  if (
    !isVersionId(expectedBeforeVersionId) ||
    !isVersionId(expectedAfterVersionId) ||
    expectedBeforeVersionId === expectedAfterVersionId
  )
    return { matches: false, code: "invalid_version_pair" };
  const prior = projectOrdinarySecretMetadata(
    before,
    expectedBeforeVersionId,
    requireModelOAuthKey,
  );
  if (!prior) return { matches: false, code: "invalid_before_metadata" };
  const next = projectOrdinarySecretMetadata(after, expectedAfterVersionId, requireModelOAuthKey);
  if (!next) return { matches: false, code: "invalid_after_metadata" };
  if (
    prior.length !== next.length ||
    prior.some((row, index) => {
      const other = next[index];
      return !other || row.name !== other.name || row.type !== other.type;
    })
  )
    return { matches: false, code: "binding_set_changed" };
  return { matches: true };
}

/** Closed provider projection. Unknown fields, preview objects and credentials are dropped. */
export function projectCutoverProvider(
  workerName: string,
  deploymentsBody: unknown,
  versionBody: unknown,
  inventoryBody: unknown,
): CutoverProviderProjection | undefined {
  const name = projectedText(workerName, 63);
  if (!name || !/^[a-z0-9][a-z0-9-]{0,62}$/.test(name)) return;
  const rollout = projectUnsplitRollout(deploymentsBody);
  if (!rollout) return;
  const { deploymentId, workerVersionId } = rollout;
  const version = data(resultOf(versionBody) ?? data(versionBody));
  const resources = data(version?.resources);
  const runtime = data(resources?.script_runtime);
  const migrationTag = projectedText(runtime?.migration_tag, 128);
  const bindings = list(resources?.bindings, 999)?.map(data);
  const control = bindings?.filter(
    (row) => row?.name === "CONTROL_PLANE" && row.type === "durable_object_namespace",
  );
  const bound = control?.length === 1 ? control[0] : undefined;
  const activeControlPlaneId = projectedText(bound?.namespace_id, 36);
  if (
    version?.id !== workerVersionId ||
    !migrationTag ||
    !bindings ||
    !activeControlPlaneId ||
    !namespaceId.test(activeControlPlaneId) ||
    bound?.class_name !== "ControlPlane" ||
    (bound.script_name !== undefined && bound.script_name !== name)
  )
    return;
  const listed = list(resultOf(inventoryBody) ?? inventoryBody, 999);
  if (!listed) return;
  const inventory: CutoverInventoryProjection[] = [];
  for (const row of listed) {
    const item = data(row);
    const id = projectedText(item?.id, 36);
    const script = projectedText(item?.script, 128);
    const className = projectedText(item?.class, 128);
    if (
      !item ||
      !id ||
      !namespaceId.test(id) ||
      !script ||
      !className ||
      typeof item.use_sqlite !== "boolean"
    )
      return;
    inventory.push({
      id,
      script,
      className,
      useSqlite: item.use_sqlite,
      qualifying:
        item.use_sqlite === true &&
        item.preview === undefined &&
        item.dispatch_namespace === undefined,
    });
  }
  return { deploymentId, workerVersionId, migrationTag, activeControlPlaneId, inventory };
}

type Endpoint = "subdomain" | "deployments" | "version";
type Window = { startedAt: string; completedAt: string };
interface EndpointObservation {
  endpoint: Endpoint;
  status: number | null;
  envelopeKnown: boolean;
  success: boolean | null;
  errorCodes: number[];
  resultKnown: boolean;
  enabled?: boolean | null;
  returnedCount?: number | null;
  single100Percent?: boolean | null;
  bindingsKnown?: boolean;
  bindings?: Record<string, { present: boolean | null; shapeKnown: boolean | null }>;
  handlers?: Record<string, boolean | null>;
  runtime?: {
    compatibilityDateKnown: boolean;
    compatibilityFlagsKnown: boolean;
    migrationTagKnown: boolean;
    exports: Record<string, { durableObject: boolean | null; sqlite: boolean | null }>;
  };
  createdDuringReferenceWindow?: boolean | null;
}
const bindingTypes = {
  CONTROL_PLANE: "durable_object_namespace",
  AGENT_SESSIONS: "durable_object_namespace",
  WORKSPACES: "durable_object_namespace",
  AI: "ai",
  FORTIPI_CONFIG: "json",
  FORTIPI_ALLOWED_ORIGINS: "json",
  FORTIPI_ADMIN_TOKEN: "secret_text",
} as const;
function resultOf(value: unknown): Record<string, unknown> | undefined {
  const envelope = data(value);
  return envelope?.success === true ? data(envelope.result) : undefined;
}
function selectedVersion(value: unknown): string | undefined {
  const deployments = list(resultOf(value)?.deployments);
  const current = data(deployments?.[0]);
  const versions = list(current?.versions);
  const version = data(versions?.[0]);
  if (
    current?.strategy === "percentage" &&
    versions?.length === 1 &&
    version?.percentage === 100 &&
    typeof version.version_id === "string" &&
    uuid.test(version.version_id)
  )
    return version.version_id;
}
/** Closed metadata only. Provider identifiers and values never become output fields. */
export function deploymentEndpointObservation(
  endpoint: Endpoint,
  status: unknown,
  value: unknown,
  window: unknown,
): EndpointObservation {
  assert.ok(["subdomain", "deployments", "version"].includes(endpoint));
  const envelope = data(value);
  const result = resultOf(value);
  const errors = list(envelope?.errors, 10);
  const errorCodes = errors?.map((error) => bounded(data(error)?.code, 1000, 999999));
  const base = {
    endpoint,
    status: bounded(status, 100, 599),
    envelopeKnown: envelope !== undefined,
    success: typeof envelope?.success === "boolean" ? envelope.success : null,
    errorCodes: errorCodes?.every((code) => code !== null) ? errorCodes : [],
    resultKnown: result !== undefined,
  };
  if (endpoint === "subdomain")
    return { ...base, enabled: typeof result?.enabled === "boolean" ? result.enabled : null };
  if (endpoint === "deployments") {
    const deployments = list(result?.deployments);
    const current = data(deployments?.[0]);
    const versions = list(current?.versions);
    const versionRows = versions?.map(data);
    const rolloutKnown =
      current?.strategy === "percentage" &&
      versionRows !== undefined &&
      versionRows.length > 0 &&
      versionRows.every(
        (row) =>
          row !== undefined &&
          typeof row.version_id === "string" &&
          uuid.test(row.version_id) &&
          typeof row.percentage === "number" &&
          Number.isFinite(row.percentage) &&
          row.percentage >= 0 &&
          row.percentage <= 100,
      );
    return {
      ...base,
      returnedCount: deployments?.length ?? null,
      single100Percent: rolloutKnown ? selectedVersion(value) !== undefined : null,
    };
  }
  const resources = data(result?.resources);
  const script = data(resources?.script);
  const namedHandlers = list(script?.named_handlers, 100)?.map(data);
  const handlerNames = ["ControlPlane", "AgentSession", "WorkspaceObject", "WorkspaceProxy"];
  const handlers = Object.fromEntries(
    handlerNames.map((name) => [
      name,
      namedHandlers?.every((handler) => handler && typeof handler.name === "string")
        ? namedHandlers.some((handler) => handler?.name === name)
        : null,
    ]),
  );
  const scriptRuntime = data(resources?.script_runtime);
  const exportsValue = data(scriptRuntime?.exports);
  const runtimeExports = Object.fromEntries(
    ["ControlPlane", "AgentSession", "WorkspaceObject"].map((name) => {
      const definition = data(exportsValue?.[name]);
      return [
        name,
        {
          durableObject: definition ? definition.type === "durable-object" : null,
          sqlite: definition ? definition.storage === "sqlite" : null,
        },
      ];
    }),
  );
  const bindings = list(resources?.bindings);
  const rows = bindings?.map(data);
  const known =
    rows?.every(
      (row) => row !== undefined && typeof row.name === "string" && typeof row.type === "string",
    ) ?? false;
  const names = Object.fromEntries(
    Object.entries(bindingTypes).map(([name, type]) => {
      const matches = known && rows ? rows.filter((row) => row?.name === name) : undefined;
      return [
        name,
        {
          present: matches ? matches.length > 0 : null,
          shapeKnown: matches ? matches.length === 1 && matches[0]?.type === type : null,
        },
      ];
    }),
  );
  const created = data(result?.metadata)?.created_on;
  const at = typeof created === "string" && created.length <= 40 ? Date.parse(created) : NaN;
  const span = data(window);
  const start =
    typeof span?.startedAt === "string" && span.startedAt.length <= 40
      ? Date.parse(span.startedAt)
      : NaN;
  const end =
    typeof span?.completedAt === "string" && span.completedAt.length <= 40
      ? Date.parse(span.completedAt)
      : NaN;
  return {
    ...base,
    returnedCount: bindings?.length ?? null,
    bindingsKnown: known,
    bindings: names,
    handlers,
    runtime: {
      compatibilityDateKnown: typeof scriptRuntime?.compatibility_date === "string",
      compatibilityFlagsKnown: list(scriptRuntime?.compatibility_flags, 100) !== undefined,
      migrationTagKnown: typeof scriptRuntime?.migration_tag === "string",
      exports: runtimeExports,
    },
    createdDuringReferenceWindow:
      [at, start, end].every(Number.isFinite) && start <= end ? at >= start && at <= end : null,
  };
}

type Request = (path: string) => Promise<unknown>;
function object(value: unknown): Record<string, unknown> {
  const result = data(value);
  assert.ok(result, "Diagnostic metadata shape unavailable");
  return result;
}
function positive(value: unknown): number {
  assert.ok(typeof value === "string" && /^[1-9][0-9]{0,14}$/.test(value));
  const result = Number(value);
  assert.ok(Number.isSafeInteger(result) && result > 0);
  return result;
}
function source(value: unknown): string {
  assert.ok(typeof value === "string" && /^[a-f0-9]{40}$/.test(value));
  return value;
}
function sameRepository(value: unknown): void {
  const repo = object(value);
  assert.equal(repo.id, repositoryId);
  assert.equal(repo.full_name, repository);
}
async function authenticate(
  env: NodeJS.ProcessEnv,
  run: string,
  attempt: string,
  request: Request,
): Promise<Window & { referenceSource: string }> {
  assert.equal(env.GITHUB_ACTIONS, "true");
  assert.equal(env.GITHUB_REPOSITORY, repository);
  assert.equal(env.GITHUB_REPOSITORY_ID, String(repositoryId));
  assert.equal(env.GITHUB_REF, "refs/heads/main");
  assert.equal(env.GITHUB_EVENT_NAME, "workflow_dispatch");
  assert.equal(env.GITHUB_JOB, "diagnostic");
  const evaluatorSource = source(env.GITHUB_SHA);
  assert.equal(env.GITHUB_WORKFLOW_SHA, evaluatorSource);
  assert.equal(
    env.GITHUB_WORKFLOW_REF,
    `${repository}/.github/workflows/deployment-diagnostic.yml@refs/heads/main`,
  );
  const evaluator = positive(env.GITHUB_RUN_ID),
    evaluatorAttempt = positive(env.GITHUB_RUN_ATTEMPT);
  const reference = positive(run),
    referenceAttempt = positive(attempt);
  const root = `/repos/${repository}`;
  sameRepository(await request(root));
  assert.equal(
    object(object(await request(`${root}/git/ref/heads/main`)).object).sha,
    evaluatorSource,
  );
  for (const [name, id, number, sha, referenceRun] of [
    ["deployment-diagnostic.yml", evaluator, evaluatorAttempt, evaluatorSource, false],
    ["deploy.yml", reference, referenceAttempt, undefined, true],
  ] as const) {
    const workflow = object(await request(`${root}/actions/workflows/${name}`));
    assert.equal(workflow.path, `.github/workflows/${name}`);
    assert.equal(workflow.state, "active");
    assert.ok(bounded(workflow.id, 1, Number.MAX_SAFE_INTEGER));
    const current = object(await request(`${root}/actions/runs/${id}`));
    const exact = object(await request(`${root}/actions/runs/${id}/attempts/${number}`));
    for (const row of [current, exact]) {
      assert.equal(row.id, id);
      assert.equal(row.run_attempt, number);
      assert.equal(row.workflow_id, workflow.id);
      assert.equal(row.path, workflow.path);
      sameRepository(row.repository);
      sameRepository(row.head_repository);
      assert.equal(row.event, "workflow_dispatch");
      assert.equal(row.head_branch, "main");
      source(row.head_sha);
      if (sha) assert.equal(row.head_sha, sha);
      if (referenceRun) {
        assert.equal(row.status, "completed");
        assert.equal(row.conclusion, "failure");
      } else {
        assert.equal(row.status, "in_progress");
        assert.equal(row.conclusion, null);
      }
    }
    assert.equal(current.head_sha, exact.head_sha);
    if (referenceRun) {
      const compare = object(
        await request(`${root}/compare/${source(exact.head_sha)}...${evaluatorSource}`),
      );
      assert.ok(compare.status === "ahead" || compare.status === "identical");
      assert.equal(object(compare.base_commit).sha, exact.head_sha);
      assert.equal(object(compare.merge_base_commit).sha, exact.head_sha);
      assert.equal(current.run_started_at, exact.run_started_at);
      assert.equal(current.updated_at, exact.updated_at);
      assert.ok(typeof exact.run_started_at === "string" && typeof exact.updated_at === "string");
      assert.ok(
        Number.isFinite(Date.parse(exact.run_started_at)) &&
          Number.isFinite(Date.parse(exact.updated_at)) &&
          Date.parse(exact.run_started_at) <= Date.parse(exact.updated_at),
      );
      return {
        startedAt: exact.run_started_at,
        completedAt: exact.updated_at,
        referenceSource: source(exact.head_sha),
      };
    }
  }
  throw new Error("Reference Deploy unavailable");
}

async function boundedJson(response: Response): Promise<unknown> {
  assert.ok(response.body);
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let length = 0;
  try {
    for (;;) {
      const next = await reader.read();
      if (next.done) break;
      length += next.value.byteLength;
      assert.ok(length <= byteLimit, "Diagnostic body limit");
      chunks.push(next.value);
    }
    return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(Buffer.concat(chunks)));
  } finally {
    await reader.cancel().catch(() => {});
    reader.releaseLock();
  }
}
export async function inspectDeployment(
  env: NodeJS.ProcessEnv,
  referenceRun: string,
  referenceAttempt: string,
  transport: typeof fetch = fetch,
) {
  const token = env.GITHUB_TOKEN;
  assert.ok(typeof token === "string" && token.length > 0);
  const request: Request = async (path) => {
    assert.ok(path.startsWith(`/repos/${repository}`) && !path.split("/").includes(".."));
    const response = await transport(`https://api.github.com${path}`, {
      method: "GET",
      redirect: "error",
      signal: AbortSignal.timeout(20000),
      headers: {
        Authorization: `Bearer ${token}`,
        Accept: "application/vnd.github+json",
        "X-GitHub-Api-Version": "2026-03-10",
      },
    });
    assert.ok(response.ok, "Diagnostic GitHub metadata unavailable");
    return boundedJson(response);
  };
  const window = await authenticate(env, referenceRun, referenceAttempt, request);
  const account = env.CLOUDFLARE_ACCOUNT_ID,
    cfToken = env.CLOUDFLARE_API_TOKEN;
  assert.ok(typeof account === "string" && /^[a-f0-9]{32}$/.test(account));
  assert.ok(
    operatorConfirmedFreePlan(createHash("sha256").update(account).digest("hex")),
    "Account is not the trusted operator account",
  );
  assert.ok(typeof cfToken === "string" && cfToken.length > 0);
  const observations = await deploymentProviderObservations(account, cfToken, window, transport);
  assert.deepEqual(await authenticate(env, referenceRun, referenceAttempt, request), window);
  return {
    diagnostic: "deployment-provider-observation",
    diagnosticOnly: true,
    qualified: false,
    observations,
  };
}
/** GET protocol only; inspectDeployment authenticates context and account before entering it. */
export async function deploymentProviderObservations(
  account: string,
  cfToken: string,
  window: Window,
  transport: typeof fetch,
) {
  assert.match(account, /^[a-f0-9]{32}$/);
  assert.ok(cfToken.length > 0);
  const observations: ReturnType<typeof deploymentEndpointObservation>[] = [];
  let calls = 0;
  const read = async (endpoint: Endpoint, path: string) => {
    assert.ok(
      ++calls <= 3 &&
        (path === `${prefix}/subdomain` ||
          path === `${prefix}/deployments` ||
          (path.startsWith(`${prefix}/versions/`) &&
            uuid.test(path.slice(`${prefix}/versions/`.length)))),
    );
    let status: number | null = null,
      value: unknown;
    try {
      const response = await transport(
        `https://api.cloudflare.com/client/v4/accounts/${account}${path}`,
        {
          method: "GET",
          redirect: "error",
          signal: AbortSignal.timeout(20000),
          headers: { Authorization: `Bearer ${cfToken}` },
        },
      );
      status = response.status;
      value = await boundedJson(response);
    } catch {
      /* No raw transport errors or bodies enter the diagnostic. */
    }
    observations.push(deploymentEndpointObservation(endpoint, status, value, window));
    return {
      value,
      ok: status !== null && status >= 200 && status < 300 && data(value)?.success === true,
    };
  };
  const subdomain = await read("subdomain", `${prefix}/subdomain`);
  if (subdomain.ok) {
    const deployments = await read("deployments", `${prefix}/deployments`);
    const version = deployments.ok ? selectedVersion(deployments.value) : undefined;
    if (version) {
      const result = await read("version", `${prefix}/versions/${version}`);
      if (resultOf(result.value)?.id !== version)
        observations[observations.length - 1] = deploymentEndpointObservation(
          "version",
          observations.at(-1)?.status,
          undefined,
          window,
        );
    }
  }
  return observations;
}

async function checkout(sha: string): Promise<void> {
  const root = fileURLToPath(new URL("../", import.meta.url));
  // Neither API token nor credential-bearing ambient Git configuration reaches Git.
  const env = {
    PATH: "/usr/bin:/bin",
    GIT_CONFIG_NOSYSTEM: "1",
    GIT_CONFIG_GLOBAL: "/dev/null",
    GIT_TERMINAL_PROMPT: "0",
  };
  const result = await promisify(execFile)(
    "/usr/bin/git",
    ["-c", "core.fsmonitor=false", "rev-parse", "HEAD"],
    { cwd: root, env, timeout: 10000, maxBuffer: 4096 },
  );
  assert.equal(result.stdout.trim(), source(sha));
}
if (import.meta.main) {
  try {
    const args = process.argv.slice(2);
    assert.equal(args.length, 7);
    assert.equal(args[0], "inspect");
    assert.equal(args[1], "--reference-run");
    assert.equal(args[3], "--reference-attempt");
    assert.equal(args[5], "--out");
    const run = args[2],
      attempt = args[4],
      out = args[6];
    assert.ok(run && attempt && out);
    const temp = process.env.RUNNER_TEMP;
    assert.ok(temp);
    assert.equal(resolve(out), resolve(temp, "deployment-diagnostic/diagnostic.json"));
    assert.ok(resolve(out).startsWith(`${resolve(temp)}${sep}`));
    await checkout(source(process.env.GITHUB_SHA));
    const result = await inspectDeployment(process.env, run, attempt);
    await checkout(source(process.env.GITHUB_SHA));
    await mkdir(dirname(out), { recursive: true, mode: 0o700 });
    await writeFile(out, `${JSON.stringify(result)}\n`, { flag: "wx", mode: 0o600 });
  } catch {
    process.stderr.write("Deployment diagnostic unavailable; no authorization inferred.\n");
    process.exitCode = 1;
  }
}
