import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import { request as httpRequest, type IncomingMessage } from "node:http";
import { request as httpsRequest } from "node:https";
import { performance } from "node:perf_hooks";
import { URL as NodeURL, URLSearchParams as NodeURLSearchParams } from "node:url";
import { debuglog, types } from "node:util";
import { readBounded } from "../../packages/fortipi-client/dist/http.js";
import { Validation } from "../../packages/fortipi-client/dist/validation.js";
import type {
  CommitReceipt,
  CredentialMint,
  CredentialReceipt,
  ErrorBody,
  OperationId,
  OperationRequest,
  OperationResponse,
  OperationValue,
  ProtocolError,
  RevocationReceipt,
} from "../../packages/fortipi-contract/dist/index.js";
import { routeCatalog, wireLimits } from "../../packages/fortipi-contract/dist/index.js";

const receiptValidation = new Validation();
const transportDebuggers = ["http", "https", "net", "tls"].map((category) => debuglog(category));

function assertObservedTransportDiagnosticsDisabled(): void {
  // Node's startup config can enable TLS diagnostics without exposing effective flags in argv.
  const diagnosticOption =
    /^--(?:trace[-_]tls|tls[-_]keylog|(?:experimental[-_](?:default[-_])?)?config[-_]file)(?:=|$)/;
  const envOptions = (process.env.NODE_OPTIONS ?? "").split(/[\s"]+/);
  assert.ok(
    !transportDebuggers.some((debug) => debug.enabled) &&
      ![...process.execArgv, ...envOptions].some((flag) => diagnosticOption.test(flag)),
    "Observed coordinator transport diagnostics must be disabled",
  );
}

type CommitReceiptRequest = OperationRequest<"getCommitReceipt">;
declare const commitReceiptObservationBrand: unique symbol;
export type RoleCommitReceiptObservation = { readonly [commitReceiptObservationBrand]: true };

interface CommitReceiptObservationProjection {
  request: CommitReceiptRequest;
  response: CommitReceipt;
  startedAt: string;
  startedTick: number;
  checkedAt: string;
  checkedTick: number;
}

const commitReceiptObservationRefusal = "Trusted coordinator commit receipt observation refused";

type RevocationOperation = "revokeCredential" | "revokeExecutor";
type RevocationRequest = OperationRequest<RevocationOperation>;
type RevocationResponse = Extract<OperationResponse<RevocationOperation>, { status: 200 | 202 }>;
declare const observationBrand: unique symbol;
export type RoleRevocationObservation = { readonly [observationBrand]: true };
declare const collectorBrand: unique symbol;
export type RoleRevocationCollector = { readonly [collectorBrand]: true };
export interface RevocationObservationProjection {
  request: RevocationRequest;
  response: RevocationResponse;
}
type CapturedRevocation = {
  started: bigint;
  captured: bigint;
  projection: RevocationObservationProjection;
};
type CompletedRevocationProjection = RevocationObservationProjection & {
  response: Extract<RevocationResponse, { status: 200 }>;
};
type RevocationCollector = {
  request: RevocationRequest;
  observations: RoleRevocationObservation[];
  state: "ready" | "in-flight" | "failed" | "complete";
};
// One initial reply plus at most 15 seconds of 100 ms polls.
const maxRevocationObservations = 1 + 15000 / 100;
const maxRevocationCollectors = 32;
const maxPriorObservedRequests = 151;
const collectorUnavailable = "Observed revocation collector cannot accept this request";
const invalidSequence = "Invalid observed revocation sequence";

function requestFields(
  input: unknown,
  keys: readonly string[],
  invalid = "Invalid observed revocation request",
): Record<string, unknown> {
  assert.ok(input && typeof input === "object" && !types.isProxy(input), invalid);
  const prototype: unknown = Object.getPrototypeOf(input);
  assert.ok(prototype === Object.prototype || prototype === null, invalid);
  assert.ok(Reflect.ownKeys(input).length === keys.length, invalid);
  return Object.fromEntries(
    keys.map((key) => {
      const field = Object.getOwnPropertyDescriptor(input, key);
      assert.ok(field?.enumerable && Object.hasOwn(field, "value"), invalid);
      return [key, field.value as unknown];
    }),
  );
}

function snapshotRevocation(input: unknown): RevocationRequest {
  const { operationId, path, query, body } = requestFields(input, [
    "operationId",
    "path",
    "query",
    "body",
  ]);
  const { id } = requestFields(path, ["id"]);
  requestFields(query, []);
  const { requestId, expectedGeneration } = requestFields(body, [
    "requestId",
    "expectedGeneration",
  ]);
  assert.ok(
    (operationId === "revokeCredential" || operationId === "revokeExecutor") &&
      typeof id === "string" &&
      typeof requestId === "string" &&
      typeof expectedGeneration === "number",
    "Invalid observed revocation request",
  );
  return {
    operationId,
    path: { id },
    query: {},
    body: { requestId, expectedGeneration: expectedGeneration === 0 ? 0 : expectedGeneration },
  };
}

function snapshotCommitReceipt(input: unknown): CommitReceiptRequest {
  const invalid = commitReceiptObservationRefusal;
  const { operationId, path, query, body } = requestFields(
    input,
    ["operationId", "path", "query", "body"],
    invalid,
  );
  const { workspaceId, commitId } = requestFields(path, ["workspaceId", "commitId"], invalid);
  const { commitDigest } = requestFields(query, ["commitDigest"], invalid);
  assert.ok(
    operationId === "getCommitReceipt" &&
      body === undefined &&
      typeof workspaceId === "string" &&
      typeof commitId === "string" &&
      typeof commitDigest === "string",
    invalid,
  );
  return { operationId, path: { workspaceId, commitId }, query: { commitDigest }, body: undefined };
}

function matchRevocationRequest(left: RevocationRequest, right: RevocationRequest): boolean {
  // Both snapshots require an empty query and canonical request fields.
  return (
    left.operationId === right.operationId &&
    left.path.id === right.path.id &&
    left.body.requestId === right.body.requestId &&
    left.body.expectedGeneration === right.body.expectedGeneration
  );
}

function followsRevocation(prior: CapturedRevocation, next: CapturedRevocation): boolean {
  const previous = prior.projection.response;
  const response = next.projection.response;
  return (
    previous.status === 202 &&
    next.started > prior.captured &&
    response.body.operationId === previous.body.operationId &&
    response.body.revocationId === previous.body.revocationId
  );
}

function validatedRevocationRoute(input: RevocationRequest) {
  const route = routeCatalog.find((item) => item.operationId === input.operationId);
  assert.ok(route?.method === "POST");
  try {
    receiptValidation.request(route, input);
  } catch {
    throw new Error("Invalid observed revocation request");
  }
  return route;
}

export type IssuedRole = Extract<CredentialReceipt, { state: "issued" }>;
export interface CleanupObservation {
  credentialId: string;
  generation: number;
  state: "complete" | "pending" | "unknown";
  pendingRecipients: number | null;
}
const cleanupCategories = [
  "http-non-ok",
  "json-read-failure",
  "invalid-receipt",
  "pending",
  "unknown",
] as const;
export interface CleanupDiagnostic {
  category: (typeof cleanupCategories)[number];
  status: number | null;
  pendingRecipients: number | null;
}
export function projectCleanupDiagnostic(value: unknown): CleanupDiagnostic | null {
  try {
    if (!value || typeof value !== "object" || Array.isArray(value)) return null;
    const fields = Object.getOwnPropertyDescriptors(value);
    const keys = Reflect.ownKeys(fields);
    if (
      keys.length !== 3 ||
      !["category", "status", "pendingRecipients"].every(
        (key) => Object.hasOwn(fields, key) && Object.hasOwn(fields[key] ?? {}, "value"),
      )
    )
      return null;
    const category: unknown = fields.category?.value;
    const status: unknown = fields.status?.value;
    const pendingRecipients: unknown = fields.pendingRecipients?.value;
    if (
      !cleanupCategories.some((known) => known === category) ||
      (status !== null &&
        !(
          typeof status === "number" &&
          Number.isSafeInteger(status) &&
          status >= 100 &&
          status <= 599
        )) ||
      (pendingRecipients !== null &&
        !(
          typeof pendingRecipients === "number" &&
          Number.isSafeInteger(pendingRecipients) &&
          pendingRecipients >= 0 &&
          pendingRecipients <= 100
        ))
    )
      return null;
    return { category, status, pendingRecipients } as CleanupDiagnostic;
  } catch {
    return null;
  }
}
export class CoordinatorHttpFailure extends Error {
  readonly operationId: OperationId;
  readonly status: number;
  readonly code: ProtocolError["code"] | null;
  readonly retryable: boolean | null;
  readonly retryAfterMs: number | null;
  constructor(
    operationId: OperationId,
    status: number,
    details?: {
      code: ProtocolError["code"];
      retryable: boolean;
      retryAfterMs: number | null;
    },
  ) {
    super(`Trusted public coordinator operation failed: ${operationId} (${status})`);
    this.operationId = operationId;
    this.status = status;
    this.code = details?.code ?? null;
    this.retryable = details?.retryable ?? null;
    this.retryAfterMs = details?.retryAfterMs ?? null;
  }
}
export class CleanupFailure extends Error {
  readonly category: "http-non-ok" | "json-read-failure" | "invalid-receipt";
  readonly status: number;
  readonly retryAfterMs: number | undefined;
  constructor(
    category: "http-non-ok" | "json-read-failure" | "invalid-receipt",
    status: number,
    retryAfterMs?: number,
  ) {
    super("Trusted coordinator cleanup response failed");
    this.category = category;
    this.status = status;
    this.retryAfterMs = retryAfterMs;
  }
}
export function cleanupRetryDirective(
  error: unknown,
):
  | { category: "rate-limited" | "unavailable" | "ambiguous-response"; retryAfterMs: number }
  | undefined {
  if (!(error instanceof CleanupFailure)) return undefined;
  if (
    error.category === "http-non-ok" &&
    error.status === 429 &&
    error.retryAfterMs !== undefined &&
    error.retryAfterMs >= 1 &&
    error.retryAfterMs <= 60000
  )
    return { category: "rate-limited", retryAfterMs: error.retryAfterMs };
  if (error.category === "http-non-ok" && error.status === 503)
    return { category: "unavailable", retryAfterMs: 1000 };
  if (error.category === "json-read-failure" && (error.status === 200 || error.status === 202))
    return { category: "ambiguous-response", retryAfterMs: 1000 };
  return undefined;
}
function rateLimitWait(header: string | null, value: unknown): number | undefined {
  receiptValidation.assert("ErrorBody", value);
  const { error } = value as ErrorBody;
  const delay = error.details?.retryAfterMs;
  if (
    error.code !== "rate_limited" ||
    error.retryable !== true ||
    !Number.isSafeInteger(delay) ||
    delay === undefined ||
    delay <= 0 ||
    delay > 86400000 ||
    // Other action/capability/continuation instructions are not supported here.
    Object.keys(error.details ?? {}).length !== 1
  )
    return undefined;
  if (header === null) return delay;
  // Support delta-seconds only. Dates and combined/duplicate values are ambiguous.
  if (!/^\d+$/.test(header)) return undefined;
  const headerMs = Number(header) * 1000;
  if (!Number.isSafeInteger(headerMs) || headerMs > 86400000) return undefined;
  return Math.max(delay, headerMs);
}
function projectCoordinatorFailure(value: unknown) {
  receiptValidation.assert("ErrorBody", value);
  const { error } = value as ErrorBody;
  const retryAfterMs = error.details?.retryAfterMs;
  return {
    code: error.code,
    retryable: error.retryable,
    retryAfterMs:
      retryAfterMs !== undefined && Number.isSafeInteger(retryAfterMs) ? retryAfterMs : null,
  };
}
async function coordinatorFailureDetails(response: Response, signal: AbortSignal) {
  try {
    const bytes = await readBounded(response, wireLimits.jsonBytes, signal);
    return projectCoordinatorFailure(
      JSON.parse(new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(bytes)),
    );
  } catch {
    return null;
  }
}

function requestCoordinatorOnce(
  origin: NodeURL,
  path: string,
  admin: string,
  body: string | undefined,
  signal: AbortSignal,
): Promise<IncomingMessage> {
  const request = origin.protocol === "https:" ? httpsRequest : httpRequest;
  return new Promise((resolve, reject) => {
    // A private connection bypasses ambient agents without redirect or retry handling.
    const outgoing = request(
      origin,
      {
        path,
        method: body === undefined ? "GET" : "POST",
        agent: false,
        rejectUnauthorized: true,
        signal,
        maxHeaderSize: 16 * 1024,
        headers: {
          Authorization: `Bearer ${admin}`,
          Accept: "application/json",
          ...(body !== undefined && {
            "Content-Type": "application/json",
            "Content-Length": Buffer.byteLength(body),
          }),
        },
      },
      resolve,
    );
    // A complete byte-bounded header list preserves duplicate media declarations.
    outgoing.maxHeadersCount = 0;
    outgoing.once("error", reject);
    outgoing.once("close", () => reject(new Error("Trusted coordinator transport closed")));
    outgoing.end(body);
  });
}

function declaresJson(response: IncomingMessage): boolean {
  const media = response.headersDistinct["content-type"];
  return (
    media?.length === 1 &&
    /^application\/json(?:[ \t]*;[ \t]*charset=(?:utf-8|"utf-8"))?[ \t]*$/i.test(media[0] ?? "")
  );
}

async function readObservedJson(response: IncomingMessage, signal: AbortSignal): Promise<unknown> {
  const length = response.headers["content-length"];
  const encoding = response.headers["content-encoding"];
  const limit = wireLimits.jsonBytes;
  if (
    (encoding !== undefined && encoding.toLowerCase() !== "identity") ||
    (length !== undefined && (!/^\d+$/.test(length) || Number(length) > limit))
  )
    throw new Error("Invalid observed response framing");
  signal.throwIfAborted();
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of response) {
    const bytes = chunk as Buffer;
    total += bytes.byteLength;
    if (total > limit) throw new Error("Observed response exceeds JSON limit");
    chunks.push(bytes);
  }
  signal.throwIfAborted();
  if (!response.complete || (length !== undefined && Number(length) !== total))
    throw new Error("Incomplete observed response");
  return JSON.parse(
    new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(
      Buffer.concat(chunks, total),
    ),
  );
}

async function observedRefusal(
  operationId: RevocationOperation,
  status: number,
  response: IncomingMessage,
  signal: AbortSignal,
): Promise<Error> {
  if (operationId === "revokeCredential") {
    let delay: number | undefined;
    if (status === 429) {
      try {
        delay = rateLimitWait(
          response.headersDistinct["retry-after"]?.join(", ") ?? null,
          await readObservedJson(response, signal),
        );
      } catch {
        /* A malformed refusal does not carry a retry directive. */
      }
    }
    return new CleanupFailure("http-non-ok", status, delay);
  }
  try {
    const details = projectCoordinatorFailure(await readObservedJson(response, signal));
    return new CoordinatorHttpFailure(operationId, status, details);
  } catch {
    return new CoordinatorHttpFailure(operationId, status);
  }
}
/** Trusted coordinator only. Never pass this object/admin to a client child. */
export class RoleContext {
  readonly #endpoint: string;
  readonly #admin: string;
  readonly #commitReceiptObservations = new WeakMap<object, CommitReceiptObservationProjection>();
  readonly #revocationObservations = new WeakMap<object, CapturedRevocation>();
  readonly #revocationCollectorHandles = new WeakMap<object, RevocationCollector>();
  readonly #revocationCollectors = new Map<string, RevocationCollector>();
  readonly #priorObservedRequests = new Set<string>();
  #priorObservedRequestsOverflow = false;
  #revocationOrder = 0n;
  readonly #roles: {
    readonly receipt: IssuedRole;
    readonly revokeRequestId: string;
    completed?: Extract<RevocationReceipt, { state: "complete" }>;
  }[] = [];
  constructor(endpoint: string, admin: string) {
    const url = new URL(endpoint);
    assert.ok(
      url.protocol === "https:" ||
        (url.protocol === "http:" && ["127.0.0.1", "localhost", "[::1]"].includes(url.hostname)),
    );
    assert.equal(url.origin, endpoint);
    assert.ok(!url.username && !url.password);
    assert.ok(admin.length >= 32);
    this.#admin = admin;
    this.#endpoint = endpoint;
  }
  get endpoint(): string {
    return this.#endpoint;
  }
  async call<K extends OperationId>(
    input: OperationRequest<K>,
    deadline = Date.now() + 30000,
  ): Promise<OperationValue<K>> {
    const route = routeCatalog.find((r) => r.operationId === input.operationId);
    assert.ok(route);
    const path = route.path.replace(/\{([^}]+)\}/g, (_, key: string) => {
      const value = (input.path as Record<string, string>)[key];
      assert.ok(value);
      return encodeURIComponent(value);
    });
    const query = new URLSearchParams();
    for (const [key, value] of Object.entries(input.query))
      if (value !== undefined) query.set(key, String(value));
    const body = input.body === undefined ? undefined : JSON.stringify(input.body);
    const remaining = deadline - Date.now();
    assert.ok(Number.isSafeInteger(deadline) && remaining > 0, "Coordinator deadline expired");
    const signal = AbortSignal.timeout(Math.min(30000, remaining));
    const response = await fetch(`${this.#endpoint}${path}${query.size ? `?${query}` : ""}`, {
      method: route.method,
      redirect: "error",
      signal,
      headers: { Authorization: `Bearer ${this.#admin}`, "Content-Type": "application/json" },
      ...(body === undefined ? {} : { body }),
    });
    if (!response.ok && input.operationId === "revokeCredential") {
      let retryAfterMs: number | undefined;
      if (response.status === 429) {
        try {
          const bytes = await readBounded(response, wireLimits.jsonBytes, signal);
          retryAfterMs = rateLimitWait(
            response.headers.get("retry-after"),
            JSON.parse(new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(bytes)),
          );
        } catch {
          /* An unreadable or invalid refusal never authorizes another send. */
        }
      } else void response.body?.cancel().catch(() => {});
      throw new CleanupFailure("http-non-ok", response.status, retryAfterMs);
    }
    if (!response.ok)
      throw new CoordinatorHttpFailure(
        input.operationId,
        response.status,
        (await coordinatorFailureDetails(response, signal)) ?? undefined,
      );
    let value: unknown;
    try {
      value =
        input.operationId === "revokeCredential"
          ? JSON.parse(
              new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(
                await readBounded(response, wireLimits.jsonBytes, signal),
              ),
            )
          : await response.json();
    } catch (error) {
      if (input.operationId === "revokeCredential")
        throw new CleanupFailure("json-read-failure", response.status);
      throw error;
    }
    signal.throwIfAborted();
    assert.ok(Date.now() < deadline, "Coordinator deadline expired");
    if (input.operationId === "revokeCredential") {
      try {
        assert.ok(response.status === 200 || response.status === 202);
        receiptValidation.assert(
          response.status === 200 ? "RevocationComplete" : "RevocationPending",
          value,
        );
      } catch {
        throw new CleanupFailure("invalid-receipt", response.status);
      }
    }
    return value as OperationValue<K>;
  }
  assertRevocationOrigin(expected: string): void {
    assert.ok(this.#endpoint === expected, "Observed coordinator origin differs");
  }
  /** Capture one original read-only response from this context's coordinator. */
  async callObservedCommitReceipt(
    ...args: [input: CommitReceiptRequest, deadline?: number]
  ): Promise<RoleCommitReceiptObservation> {
    const refusal = commitReceiptObservationRefusal;
    let response: IncomingMessage | undefined;
    try {
      assert.ok(args.length === 1 || args.length === 2);
      const [input, deadline = Date.now() + 30000] = args;
      const request = snapshotCommitReceipt(input);
      const route = routeCatalog.find(({ operationId }) => operationId === "getCommitReceipt");
      assert.ok(route?.method === "GET");
      receiptValidation.request(route, request);
      this.#assertSanitized(request);
      assertObservedTransportDiagnosticsDisabled();
      assert.ok(/^[A-Za-z0-9._~+/-]+=*$/.test(this.#admin));
      const path = route.path
        .replace("{workspaceId}", encodeURIComponent(request.path.workspaceId))
        .replace("{commitId}", encodeURIComponent(request.path.commitId));
      const query = new NodeURLSearchParams({ commitDigest: request.query.commitDigest });
      const startedAt = Date.now();
      const remaining = deadline - startedAt;
      assert.ok(Number.isSafeInteger(deadline) && remaining > 0);
      const signal = AbortSignal.timeout(Math.min(30000, remaining));
      const startedTick = performance.now();
      response = await requestCoordinatorOnce(
        new NodeURL(this.#endpoint),
        `${path}?${query}`,
        this.#admin,
        undefined,
        signal,
      );
      assert.ok(response.statusCode === 200 && declaresJson(response));
      const value = await readObservedJson(response, signal);
      receiptValidation.assert("CommitReceipt", value);
      const receipt = value as CommitReceipt;
      assert.ok(
        receipt.workspaceId === request.path.workspaceId &&
          receipt.commitId === request.path.commitId &&
          receipt.commitDigest === request.query.commitDigest,
      );
      this.#assertSanitized({ request, response: receipt });
      signal.throwIfAborted();
      const checkedAt = Date.now();
      const checkedTick = performance.now();
      assert.ok(startedAt <= checkedAt && checkedAt < deadline && startedTick < checkedTick);
      const observation = Object.freeze(Object.create(null)) as RoleCommitReceiptObservation;
      this.#commitReceiptObservations.set(observation, {
        request,
        response: receipt,
        startedAt: new Date(startedAt).toISOString(),
        startedTick,
        checkedAt: new Date(checkedAt).toISOString(),
        checkedTick,
      });
      return observation;
    } catch {
      throw new Error(refusal);
    } finally {
      response?.destroy();
    }
  }
  readCommitReceiptObservation(
    ...args: [observation: unknown]
  ): CommitReceiptObservationProjection {
    const [observation] = args;
    const projection =
      args.length === 1 && observation !== null && typeof observation === "object"
        ? this.#commitReceiptObservations.get(observation)
        : undefined;
    assert.ok(projection, commitReceiptObservationRefusal);
    this.#assertSanitized(projection);
    return structuredClone(projection);
  }
  /** Reserve before the first observed call; this does not authorize any send. */
  reserveRevocationCollector(...args: [input: RevocationRequest]): RoleRevocationCollector {
    assert.ok(args.length === 1, collectorUnavailable);
    const request = snapshotRevocation(args[0]);
    validatedRevocationRoute(request);
    this.#assertSanitized(request);
    const id = request.body.requestId;
    assert.ok(
      !this.#priorObservedRequestsOverflow &&
        !this.#priorObservedRequests.has(id) &&
        !this.#revocationCollectors.has(id) &&
        this.#revocationCollectors.size < maxRevocationCollectors,
      collectorUnavailable,
    );
    const collector: RevocationCollector = { request, observations: [], state: "ready" };
    const handle = Object.freeze(Object.create(null)) as RoleRevocationCollector;
    this.#revocationCollectors.set(id, collector);
    this.#revocationCollectorHandles.set(handle, collector);
    return handle;
  }
  /** Complete observed history for this context only; legacy or external sends are not tracked. */
  readRevocationCollector(
    ...args: [handle: unknown]
  ): CompletedRevocationProjection & { observationCount: number } {
    const [handle] = args;
    const collector =
      args.length === 1 && handle !== null && typeof handle === "object"
        ? this.#revocationCollectorHandles.get(handle)
        : undefined;
    assert.ok(collector?.state === "complete", collectorUnavailable);
    return {
      ...this.#readCompletedRevocation(collector.request, collector.observations, true),
      observationCount: collector.observations.length,
    };
  }
  /** One existing authorized revoke call, with no polling or retention outside this context. */
  async callObservedRevocation(
    ...args: [input: RevocationRequest, deadline?: number]
  ): Promise<RoleRevocationObservation> {
    assert.ok(args.length === 1 || args.length === 2, "Invalid observed revocation request");
    const [input, deadline = Date.now() + 30000] = args;
    const request = snapshotRevocation(input);
    const id = request.body.requestId;
    const collector = this.#revocationCollectors.get(id);
    if (collector) {
      assert.ok(
        collector.state !== "complete" && collector.state !== "failed",
        collectorUnavailable,
      );
      if (
        collector.state !== "ready" ||
        !matchRevocationRequest(request, collector.request) ||
        collector.observations.length >= maxRevocationObservations
      ) {
        collector.state = "failed";
        throw new Error(collectorUnavailable);
      }
      collector.state = "in-flight";
    }
    try {
      assert.ok(Number.isSafeInteger(deadline), "Coordinator deadline expired");
      const route = validatedRevocationRoute(request);
      this.#assertSanitized(request);
      if (
        !collector &&
        !this.#priorObservedRequestsOverflow &&
        !this.#priorObservedRequests.has(id)
      ) {
        if (this.#priorObservedRequests.size === maxPriorObservedRequests) {
          this.#priorObservedRequestsOverflow = true;
          this.#priorObservedRequests.clear();
        } else this.#priorObservedRequests.add(id);
      }
      const started = ++this.#revocationOrder;
      const response = await this.#requestObservedRevocation(route, request, deadline);
      const projection = { request, response };
      this.#assertSanitized(projection);
      assert.ok(Date.now() < deadline, "Coordinator deadline expired");
      const capture = { started, captured: ++this.#revocationOrder, projection };
      const observation = Object.freeze(Object.create(null)) as RoleRevocationObservation;
      if (collector) {
        assert.ok(collector.state === "in-flight", collectorUnavailable);
        const previous = collector.observations.at(-1);
        if (previous) {
          const prior = this.#revocationObservations.get(previous);
          assert.ok(prior && followsRevocation(prior, capture), invalidSequence);
        }
        collector.observations.push(observation);
        collector.state = response.status === 200 ? "complete" : "ready";
      }
      this.#revocationObservations.set(observation, capture);
      return observation;
    } catch (error) {
      if (collector) collector.state = "failed";
      throw error;
    }
  }
  readRevocationObservation(...args: [observation: unknown]): RevocationObservationProjection {
    const [observation] = args;
    const projection =
      args.length === 1 && observation !== null && typeof observation === "object"
        ? this.#revocationObservations.get(observation)?.projection
        : undefined;
    assert.ok(projection, "Revocation observation is not owned by this context");
    return structuredClone(projection);
  }
  /** Read captured polls for the original request without issuing or authorizing any call. */
  readCompletedRevocation(
    ...args: [input: RevocationRequest, observations: readonly unknown[]]
  ): CompletedRevocationProjection {
    assert.ok(args.length === 2, invalidSequence);
    return this.#readCompletedRevocation(args[0], args[1], false);
  }
  #readCompletedRevocation(
    input: RevocationRequest,
    observations: readonly unknown[],
    sanitizeHistory: boolean,
  ): CompletedRevocationProjection {
    const invalid = invalidSequence;
    assert.ok(!types.isProxy(observations) && Array.isArray(observations), invalid);
    const length = observations.length;
    assert.ok(length > 0 && length <= maxRevocationObservations, invalid);
    const expected = snapshotRevocation(input);
    let previous: CapturedRevocation | undefined;
    for (let index = 0; index < length; index++) {
      const field = Object.getOwnPropertyDescriptor(observations, index);
      const observation: unknown = field && Object.hasOwn(field, "value") ? field.value : undefined;
      const entry =
        observation !== null && typeof observation === "object"
          ? this.#revocationObservations.get(observation)
          : undefined;
      assert.ok(entry, invalid);
      assert.ok(matchRevocationRequest(entry.projection.request, expected), invalid);
      if (previous) assert.ok(followsRevocation(previous, entry), invalid);
      if (sanitizeHistory) this.#assertSanitized(entry.projection);
      previous = entry;
    }
    assert.ok(previous?.projection.response.status === 200, invalid);
    const { request, response } = previous.projection;
    const completed = { request, response };
    this.#assertSanitized(completed);
    return structuredClone(completed);
  }
  async #requestObservedRevocation(
    route: ReturnType<typeof validatedRevocationRoute>,
    input: RevocationRequest,
    deadline: number,
  ): Promise<RevocationResponse> {
    assertObservedTransportDiagnosticsDisabled();
    assert.ok(/^[A-Za-z0-9._~+/-]+=*$/.test(this.#admin), "Invalid observed coordinator bearer");
    const origin = new NodeURL(this.#endpoint);
    const path = route.path.replace("{id}", encodeURIComponent(input.path.id));
    const body = JSON.stringify(input.body);
    const remaining = deadline - Date.now();
    assert.ok(remaining > 0, "Coordinator deadline expired");
    const signal = AbortSignal.timeout(Math.min(30000, remaining));
    let response: IncomingMessage;
    try {
      response = await requestCoordinatorOnce(origin, path, this.#admin, body, signal);
    } catch {
      if (signal.aborted) throw new Error("Coordinator deadline expired");
      throw new Error("Trusted coordinator revocation transport failed");
    }
    try {
      const status = response.statusCode;
      if (status === undefined || status < 200 || (status >= 300 && status < 400) || status > 599)
        throw new Error("Trusted coordinator revocation transport failed");
      if (status >= 400) throw await observedRefusal(input.operationId, status, response, signal);
      if ((status !== 200 && status !== 202) || !declaresJson(response))
        throw new CleanupFailure("invalid-receipt", status);
      let value: unknown;
      try {
        value = await readObservedJson(response, signal);
      } catch {
        if (input.operationId === "revokeCredential")
          throw new CleanupFailure("json-read-failure", status);
        throw new Error("Trusted coordinator revocation response unreadable");
      }
      assert.ok(!signal.aborted && Date.now() < deadline, "Coordinator deadline expired");
      try {
        receiptValidation.assert(
          status === 200 ? "RevocationComplete" : "RevocationPending",
          value,
        );
      } catch {
        throw new CleanupFailure("invalid-receipt", status);
      }
      return { status, body: value } as RevocationResponse;
    } finally {
      response.destroy();
    }
  }
  async readWorkspaceFile(
    workspaceId: string,
    revision: string,
    path: string,
    deadline = Date.now() + 30000,
  ): Promise<Uint8Array> {
    const route = routeCatalog.find((row) => row.operationId === "readWorkspaceFile");
    assert.ok(route && route.method === "GET");
    assert.ok(workspaceId.length > 0 && revision.length > 0);
    assert.ok(Buffer.byteLength(path) > 0 && Buffer.byteLength(path) <= wireLimits.pathBytes);
    const pathname = route.path.replace("{workspaceId}", encodeURIComponent(workspaceId));
    const query = new URLSearchParams({ revision, path });
    const remaining = deadline - Date.now();
    assert.ok(Number.isSafeInteger(deadline) && remaining > 0, "Coordinator deadline expired");
    const signal = AbortSignal.timeout(Math.min(30000, remaining));
    const response = await fetch(`${this.#endpoint}${pathname}?${query}`, {
      method: "GET",
      redirect: "error",
      signal,
      headers: { Authorization: `Bearer ${this.#admin}`, Accept: "application/octet-stream" },
    });
    if (!response.ok)
      throw new CoordinatorHttpFailure(
        "readWorkspaceFile",
        response.status,
        (await coordinatorFailureDetails(response, signal)) ?? undefined,
      );
    const bytes = await readBounded(response, wireLimits.fileBytes, signal);
    signal.throwIfAborted();
    assert.ok(Date.now() < deadline, "Coordinator deadline expired");
    return bytes;
  }
  async issue(input: CredentialMint): Promise<IssuedRole> {
    const result = await this.call({
      operationId: "mintCredential",
      path: {},
      query: {},
      body: input,
    });
    assert.equal(result.state, "issued");
    if (result.state !== "issued") throw new Error("Ephemeral role token was not issued");
    this.#roles.push({ receipt: structuredClone(result), revokeRequestId: randomUUID() });
    return result;
  }
  async issueBrowserRevocation(agentId: string, conversationId: string): Promise<IssuedRole> {
    assert.ok(
      typeof agentId === "string" &&
        agentId.length > 0 &&
        agentId !== "*" &&
        typeof conversationId === "string" &&
        conversationId.length > 0 &&
        conversationId !== "*",
      "Browser revocation requires one concrete agent and conversation",
    );
    return this.issue({
      requestId: randomUUID(),
      role: "client",
      expiresAt: Date.now() + 900000,
      grants: [
        {
          grantId: randomUUID(),
          version: 1,
          resources: {
            agentIds: [agentId],
            conversationIds: [conversationId],
            workspaceIds: [],
            executorIds: [],
            backendIds: [],
            tools: [],
            actions: ["conversations.read", "events.read", "tickets.mint"],
          },
        },
      ],
    });
  }
  assertSanitized(value: unknown, suppliedTokens: readonly string[] = []) {
    this.#assertSanitized(value, suppliedTokens);
  }
  #assertSanitized(value: unknown, suppliedTokens: readonly string[] = []) {
    const bytes = JSON.stringify(value);
    for (const token of [
      this.#admin,
      ...this.#roles.map((r) => r.receipt.token),
      ...suppliedTokens,
    ])
      assert.ok(
        !bytes.includes(token) && !bytes.includes(JSON.stringify(token).slice(1, -1)),
        "Credential appeared in evidence",
      );
  }
  async revoke(credentialId: string, deadline = Date.now() + 30000): Promise<RevocationReceipt> {
    const role = this.#roles.find((r) => r.receipt.credential.credentialId === credentialId);
    assert.ok(role, "Only coordinator-issued ephemeral roles may be revoked here");
    // Reuse this tuple's terminal receipt; this is not a fresh server observation.
    if (role.completed) return structuredClone(role.completed);
    const input = {
      operationId: "revokeCredential",
      path: { id: credentialId },
      query: {},
      body: {
        requestId: role.revokeRequestId,
        expectedGeneration: role.receipt.credential.generation,
      },
    } as const;
    while (true) {
      try {
        const receipt = await this.call(input, deadline);
        if (receipt.state === "complete") role.completed = structuredClone(receipt);
        return receipt;
      } catch (error) {
        if (
          !(error instanceof CleanupFailure) ||
          error.status !== 429 ||
          error.retryAfterMs === undefined ||
          error.retryAfterMs >= deadline - Date.now()
        )
          throw error;
        await new Promise<void>((accept) => setTimeout(accept, error.retryAfterMs));
        if (Date.now() >= deadline) throw error;
      }
    }
  }
  async revokeAndWait(
    credentialId: string,
    deadline = Date.now() + 15000,
  ): Promise<RevocationReceipt> {
    let receipt = await this.revoke(credentialId, deadline);
    while (receipt.state !== "complete" && deadline - Date.now() > 100) {
      await new Promise<void>((accept) => setTimeout(accept, 100));
      if (Date.now() >= deadline) break;
      receipt = await this.revoke(credentialId, deadline);
    }
    return receipt;
  }
  async cleanup(observer?: (diagnostic: CleanupDiagnostic) => void): Promise<CleanupObservation[]> {
    const deadline = Date.now() + 90000;
    const observations: CleanupObservation[] = [];
    const observe = (diagnostic: CleanupDiagnostic) => {
      try {
        observer?.(diagnostic);
      } catch {
        /* Diagnostics cannot interrupt cleanup. */
      }
    };
    for (const { receipt } of this.#roles) {
      let result: RevocationReceipt | undefined;
      try {
        result = await this.revokeAndWait(receipt.credential.credentialId, deadline);
      } catch (error) {
        /* Preserve uncertainty in the cleanup row; it blocks acceptance. */
        let diagnostic: CleanupDiagnostic = {
          category: "unknown",
          status: null,
          pendingRecipients: null,
        };
        try {
          if (error instanceof CleanupFailure)
            diagnostic =
              projectCleanupDiagnostic({
                category: Object.getOwnPropertyDescriptor(error, "category")?.value,
                status: Object.getOwnPropertyDescriptor(error, "status")?.value,
                pendingRecipients: null,
              }) ?? diagnostic;
        } catch {
          /* Unknown exceptions remain unclassified. */
        }
        observe(diagnostic);
      }
      if (result?.state === "pending")
        observe({
          category: "pending",
          status: null,
          pendingRecipients: result.pendingRecipients.length,
        });
      observations.push({
        credentialId: receipt.credential.credentialId,
        generation: receipt.credential.generation,
        state: result?.state ?? "unknown",
        pendingRecipients: result?.pendingRecipients.length ?? null,
      });
    }
    this.assertSanitized(observations);
    return observations;
  }
}
export function roleEnvironment(token: string): NodeJS.ProcessEnv {
  return {
    PATH: process.env.PATH,
    LANG: "C.UTF-8",
    FORTIPI_CLIENT_TOKEN: token,
    ...(process.platform === "win32" ? { SystemRoot: process.env.SystemRoot } : {}),
  };
}
