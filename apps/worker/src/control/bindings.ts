import {
  digestJson,
  failedWorkspaceReclaimDigest,
  incrementSafe,
  manifestDigest,
  validateExecutorTransferLimits,
} from "fortipi-contract";
import type * as D from "../boundary/dto.js";
import type { Env } from "../boundary/env.js";
import { failedWorkspaceReclaimAuthorizationMac } from "../reclaim-authority.js";
import { contains, emptyScope, permits, requireGrant, roleAllows } from "./authorization.js";
import { type Directory, valid } from "./directory.js";
import type { Identities } from "./identity.js";
import { postponeRepair, repairAccepted } from "./repair.js";
import type { WorkspaceInitializationAllocation } from "./storage-budget.js";
import { check, fail, hash, id, json, ref, type Store, same, within } from "./store.js";
import type { ExecutorState, Tickets } from "./tickets.js";

interface BindingRequest {
  key: string;
  digest: string;
  application: D.WorkspaceBindingApplication;
  ctx: D.ResourceAuthContext;
  ack?: D.WorkspaceBinding;
  attempts: number;
}
interface ReclaimIdentity {
  authorityDigest: string;
  body: D.FailedWorkspaceReclaimInput;
  createRequestDigest: string;
  principalId: string;
  requestKey: string;
  workspaceId?: string;
}
interface ReclaimIntent extends ReclaimIdentity {
  request?: BindingRequest;
  applicationDigest?: string;
  controlState?: "pending" | "published";
  allocation?: WorkspaceInitializationAllocation;
}
interface ReclaimRecord extends ReclaimIdentity {
  receipt: D.FailedWorkspaceReclaimReceipt;
}
interface RepairHold {
  kind: string;
  key: string;
  reason: "storage" | "configuration" | "retry";
  pressure: D.InfrastructurePressure;
  notBefore?: number;
  retryAfterMs: number;
}
const reclaimIntentKind = "workspace_reclaim_intent";
const reclaimReceiptKind = "workspace_reclaim_receipt";
const reclaimTombstoneKind = "workspace_reclaim_tombstone";
const repairHoldKey = (requestKey: string): string => json(["binding_request", requestKey]);
const record = (value: unknown): value is Record<string, unknown> =>
  value !== null && typeof value === "object" && !Array.isArray(value);
export class Bindings {
  readonly store: Store;
  readonly identities: Identities;
  readonly tickets: Tickets;
  readonly directory: Directory;
  readonly env: Env;
  constructor(
    store: Store,
    identities: Identities,
    tickets: Tickets,
    directory: Directory,
    env: Env,
  ) {
    this.store = store;
    this.identities = identities;
    this.tickets = tickets;
    this.directory = directory;
    this.env = env;
  }
  current(workspaceId: string): D.WorkspaceBinding | undefined {
    return this.store.get<D.WorkspaceBinding>("binding", workspaceId);
  }
  list(ctx: D.AuthContext, query: D.PageQuery): D.WorkspacePage {
    this.identities.current(ctx);
    const limit = Math.min(100, query.limit ?? 100);
    check(Number.isSafeInteger(limit) && limit > 0, "invalid_request", "Invalid page size");
    const rows = this.store.page<D.WorkspaceBinding>(
      "binding",
      this.directory.cursor(ctx, "workspaces", query.pageToken),
      limit,
    );
    return {
      items: rows
        .filter((row) =>
          permits(ctx.grants, { ...emptyScope(), workspaceIds: [row.key] }, "workspaces.list"),
        )
        .map((row) => row.value),
      ...(rows.length === limit
        ? { nextPageToken: this.directory.token(ctx, "workspaces", rows.at(-1)?.seq ?? 0) }
        : {}),
    };
  }
  private executor(
    ctx: D.AuthContext,
    executorId: string,
  ): { executorId: string; generation: number } {
    const row = this.store.get<ExecutorState>("executor", executorId);
    check(
      row && row.status !== "revoked",
      "unavailable_executor",
      "Executor identity is unknown or revoked",
    );
    check(
      ctx.grants.some(
        (g) =>
          (g.expiresAt === undefined || g.expiresAt > Date.now()) &&
          (g.resources.executorIds.includes(executorId) || g.resources.executorIds.includes("*")),
      ),
      "unauthorized",
      "Executor is outside grant scope",
    );
    return { executorId, generation: row.generation };
  }
  resolve(
    ctx: D.AuthContext,
    input: { workspaceId: string; bindingVersion: number; executorId: string },
  ): {
    executorId: string;
    executorGeneration: number;
    transferLimits: D.ExecutorTransferLimits | null;
  } {
    this.identities.current(ctx);
    const readScope = {
      ...emptyScope(),
      workspaceIds: [input.workspaceId],
      executorIds: [input.executorId],
    };
    const legacyRead =
      roleAllows(ctx, "workspace.read") && permits(ctx.grants, readScope, "workspace.read");
    const registration = this.directory.registeredAuthority(ctx);
    const resources = registration?.resources;
    const agentId = resources?.agentIds[0];
    const operational = !!(
      registration &&
      resources &&
      agentId &&
      resources.agentIds.length === 1 &&
      valid("common", "Id", agentId) &&
      this.store.get("agent", agentId) &&
      resources.conversationIds.length === 1 &&
      valid("common", "Id", resources.conversationIds[0]) &&
      resources.workspaceIds.length === 1 &&
      resources.workspaceIds[0] === input.workspaceId &&
      resources.executorIds.length === 1 &&
      resources.executorIds[0] === input.executorId &&
      resources.backendIds.length === 0 &&
      (registration.recipient.kind === "workspace"
        ? resources.tools.length <= 1 && resources.tools[0] !== "*"
        : resources.tools.length === 1 && resources.tools[0] && resources.tools[0] !== "*") &&
      resources.actions.every(
        (action) => action === "jobs.dispatch" || action === "workspace.write",
      ) &&
      (registration.recipient.kind === "agent"
        ? registration.recipient.id === agentId && resources.actions.includes("jobs.dispatch")
        : registration.recipient.id === input.workspaceId &&
          resources.actions.includes("workspace.write")) &&
      roleAllows(ctx, "jobs.dispatch") &&
      roleAllows(ctx, "workspace.write") &&
      ctx.grants.some(
        (grant) =>
          (grant.expiresAt === undefined || Date.now() < grant.expiresAt) &&
          contains(grant.resources, {
            ...resources,
            actions: ["jobs.dispatch", "workspace.write"],
          }),
      )
    );
    check(
      legacyRead || operational,
      "unauthorized",
      "Executor metadata requires its current registered write operation and one covering grant",
    );
    const current = this.current(input.workspaceId);
    const pending = this.store.get<BindingRequest>("binding_pending", input.workspaceId);
    const binding =
      current?.bindingVersion === input.bindingVersion
        ? current
        : !operational &&
            legacyRead &&
            pending &&
            same(ref(pending.ctx), ref(ctx)) &&
            pending.ctx.principalId === ctx.principalId &&
            pending.ctx.registrationId === ctx.registrationId &&
            pending.application.binding.bindingVersion === input.bindingVersion
          ? pending.application.binding
          : undefined;
    check(
      binding &&
        ((registration?.recipient.kind === "agent" && operational) ||
          (binding.config.kind === "local" && binding.config.executorId === input.executorId)),
      "conflict",
      "Binding generation resolution scope mismatch",
    );
    const executor = this.executor(ctx, input.executorId);
    check(
      Number.isSafeInteger(executor.generation) && executor.generation > 0,
      "unavailable_executor",
      "Executor generation is not current",
    );
    const observed = this.store.get<ExecutorState>("executor", executor.executorId)?.description;
    let transferLimits =
      observed?.generation === executor.generation &&
      observed.executorId === executor.executorId &&
      observed.transferLimits &&
      valid("administration", "ExecutorTransferLimits", observed.transferLimits)
        ? observed.transferLimits
        : null;
    if (transferLimits) {
      try {
        validateExecutorTransferLimits(transferLimits);
      } catch {
        transferLimits = null;
      }
    }
    return {
      executorId: executor.executorId,
      executorGeneration: executor.generation,
      transferLimits,
    };
  }
  validateLocalRead(ctx: D.AuthContext, input: D.LocalWorkspaceRequest): void {
    const executor = this.store.get<ExecutorState>("executor", input.executorId);
    check(
      executor && executor.status !== "revoked" && executor.generation === input.executorGeneration,
      "unavailable_executor",
      "Local request executor generation is no longer current",
    );
    const current = this.current(input.workspaceId);
    if (current?.bindingVersion === input.bindingVersion) {
      check(
        current.config.kind === "local" &&
          current.config.executorId === input.executorId &&
          current.config.rootBindingId === input.rootBindingId,
        "conflict",
        "Local binding scope mismatch",
      );
      return;
    }
    const pending = this.store.get<BindingRequest>("binding_pending", input.workspaceId);
    const app = pending?.application;
    check(
      pending &&
        app?.import &&
        input.kind === "snapshot" &&
        input.operationId === app.requestId &&
        app.binding.config.kind === "local" &&
        app.binding.bindingVersion === input.bindingVersion &&
        app.binding.config.rootBindingId === input.rootBindingId &&
        app.binding.config.executorId === input.executorId &&
        app.executor?.generation === input.executorGeneration &&
        input.revision === app.import.revision &&
        same(ref(pending.ctx), ref(ctx)) &&
        pending.ctx.principalId === ctx.principalId &&
        pending.ctx.registrationId === ctx.registrationId,
      "conflict",
      "No matching pending binding snapshot authority",
    );
  }
  private stage(ctx: D.AuthContext): "current" | "elapsed" {
    this.identities.credential(ctx);
    if (Date.now() < ctx.deadline && ctx.deadline <= Date.now() + 30000) return "current";
    check(
      Number.isSafeInteger(ctx.deadline) && ctx.deadline <= Date.now(),
      "unauthenticated",
      "RPC deadline expired or invalid",
    );
    return "elapsed";
  }
  async create(ctx: D.AuthContext, body: D.WorkspaceBindingCreate): Promise<D.WorkspaceBinding> {
    const stage = this.stage(ctx);
    requireGrant(ctx, "workspaces.create");
    check(
      valid("workspaces", "WorkspaceBindingCreate", body),
      "invalid_request",
      "Invalid workspace binding",
    );
    if (stage === "elapsed") fail("unavailable", "Binding deadline elapsed before persistence");
    return this.coordinate(ctx, `create:${ctx.principalId}:${body.requestId}`, body, () => ({
      requestId: body.requestId,
      binding: { workspaceId: id(), bindingVersion: 1, config: body.config },
      expectedVersion: null,
    }));
  }
  async reclaimFailedInitialization(
    ctx: D.AuthContext,
    body: D.FailedWorkspaceReclaimInput,
  ): Promise<D.FailedWorkspaceReclaimReceipt> {
    const bootstrap = this.identities.bootstrapAdministrator(ctx);
    requireGrant(ctx, "workspaces.reclaim-failed-initialization");
    check(
      valid("administration", "FailedWorkspaceReclaimInput", body) &&
        body.controlPlaneDeploymentId === this.identities.deploymentId &&
        body.createRequest.config.kind === "computer",
      "invalid_request",
      "Invalid failed Workspace reclaim request",
    );
    const authorityDigest = await failedWorkspaceReclaimDigest(body);
    check(
      this.env.FORTIPI_FAILED_WORKSPACE_RECLAIM_DIGEST === authorityDigest,
      "unauthorized",
      "Failed Workspace reclaim authority is not deployed",
    );
    const createRequestDigest = await hash(json(body.createRequest));
    const principalId = bootstrap.principalId;
    const requestKey = `create:${principalId}:${body.createRequest.requestId}`;
    const expected: ReclaimIdentity = {
      authorityDigest,
      body,
      createRequestDigest,
      principalId,
      requestKey,
    };
    const prior = this.reclaimRecord(body.reclaimRequestId, expected);
    if (prior) return prior.receipt;
    let intent = this.store.get<ReclaimIntent>(reclaimIntentKind, requestKey);
    if (intent) {
      this.sameReclaim(intent, expected);
      const loaded = intent;
      this.store.tx(() => {
        this.identities.bootstrapAdministrator(ctx);
        const retained = this.store.get<ReclaimIntent>(reclaimIntentKind, requestKey);
        check(retained && same(retained, loaded), "conflict", "Workspace reclaim intent changed");
        this.disableReclaimAlarm(requestKey);
      });
    }
    if (!intent) {
      const candidate = this.historicalRequest(
        requestKey,
        body.createRequest.requestId,
        createRequestDigest,
      );
      if (candidate) this.assertHistoricalRequest(candidate, expected, ctx);
      const applicationDigest = candidate ? await this.applicationDigest(candidate) : undefined;
      await this.store.arm();
      intent = this.store.tx(() => {
        this.identities.bootstrapAdministrator(ctx);
        check(
          this.env.FORTIPI_FAILED_WORKSPACE_RECLAIM_DIGEST === authorityDigest,
          "unauthorized",
          "Failed Workspace reclaim authority changed",
        );
        const repeated = this.reclaimRecord(body.reclaimRequestId, expected);
        if (repeated) return undefined;
        const tombstone = this.store.get<ReclaimRecord>(reclaimTombstoneKind, requestKey);
        if (tombstone) {
          this.sameReclaim(tombstone, expected);
          return undefined;
        }
        const existing = this.store.get<ReclaimIntent>(reclaimIntentKind, requestKey);
        if (existing) {
          this.sameReclaim(existing, expected);
          this.disableReclaimAlarm(requestKey);
          return existing;
        }
        const retained = this.historicalRequest(
          requestKey,
          body.createRequest.requestId,
          createRequestDigest,
        );
        check(
          (retained === undefined && candidate === undefined) || same(retained, candidate),
          "conflict",
          "Historical Workspace request changed during reclaim discovery",
        );
        if (!retained) {
          this.assertAbsentRequestRows(
            requestKey,
            body.createRequest.requestId,
            createRequestDigest,
          );
          const absent: ReclaimIntent = { ...expected };
          this.store.put(reclaimIntentKind, requestKey, absent);
          return absent;
        }
        check(applicationDigest, "conflict", "Historical Workspace digest is unavailable");
        this.assertHistoricalRequest(retained, expected, ctx);
        const controlState = this.controlObservation(retained);
        this.allowedRows(retained);
        const workspaceId = retained.application.binding.workspaceId;
        const allocation = this.directory.budget.workspaceInitializationAllocation(workspaceId);
        const discovered: ReclaimIntent = {
          ...expected,
          workspaceId,
          request: retained,
          applicationDigest,
          controlState,
          allocation,
        };
        this.store.put(reclaimIntentKind, requestKey, discovered);
        this.disableReclaimAlarm(requestKey);
        return discovered;
      });
    }
    const replay = this.reclaimRecord(body.reclaimRequestId, expected);
    if (replay) return replay.receipt;
    check(intent, "conflict", "Failed Workspace reclaim state changed");
    if (!intent.request) return this.finalizeAbsent(intent);
    const request = intent.request;
    const workspaceId = intent.workspaceId;
    const applicationDigest = intent.applicationDigest;
    check(
      workspaceId && applicationDigest && intent.controlState && intent.allocation,
      "conflict",
      "Failed Workspace reclaim intent is incomplete",
    );
    const historical = this.historicalRequest(
      intent.requestKey,
      intent.body.createRequest.requestId,
      intent.createRequestDigest,
    );
    if (historical) {
      check(same(historical, request), "conflict", "Historical Workspace request changed");
      this.assertHistoricalRequest(historical, intent, ctx);
    }
    const unsignedAuthority: Omit<D.FailedWorkspaceReclaimAuthority, "authorizationMac"> = {
      kind: "failed-workspace-reclaim",
      authorityDigest,
      deploymentId: this.identities.deploymentId,
      reclaimRequestId: body.reclaimRequestId,
      principalId: intent.principalId,
      workspaceId,
      requestKey: intent.requestKey,
      createRequestDigest,
      applicationDigest,
      deadline: Date.now() + 30_000,
    };
    const authority: D.FailedWorkspaceReclaimAuthority = {
      ...unsignedAuthority,
      authorizationMac: await failedWorkspaceReclaimAuthorizationMac(
        this.env.FORTIPI_ADMIN_TOKEN,
        unsignedAuthority,
      ),
    };
    const workspace = this.env.WORKSPACES.getByName(workspaceId);
    check(
      (await workspace.contractVersion) === "1.0",
      "unsupported",
      "Workspace contract mismatch",
    );
    const retainedTombstone = await workspace.observeFailedInitializationReclaim(authority);
    if (!retainedTombstone.ok)
      fail(
        retainedTombstone.code,
        "Workspace failed-initialization tombstone observation rejected",
        retainedTombstone.details,
      );
    let workspaceReceipt = retainedTombstone.value;
    let observation: Exclude<D.FailedWorkspaceReclaimReceipt["observation"], "absent">;
    const replayedTombstone = workspaceReceipt !== null;
    if (!workspaceReceipt) {
      const current = this.historicalRequest(
        intent.requestKey,
        intent.body.createRequest.requestId,
        intent.createRequestDigest,
      );
      check(
        current && same(current, request),
        "conflict",
        "Historical Workspace request disappeared before tombstoning",
      );
      this.assertHistoricalRequest(current, intent, ctx);
      const before = this.controlObservation(current);
      check(before === intent.controlState, "conflict", "ControlPlane binding state changed");
      this.allowedRows(current);
      check(
        same(
          this.directory.budget.workspaceInitializationAllocation(workspaceId),
          intent.allocation,
        ),
        "conflict",
        "Workspace allocation changed before tombstoning",
      );
      const observed = await this.observe(current);
      observation = this.classifyObservation(before, observed);
      const reclaimed = await workspace.reclaimFailedInitialization(
        authority,
        request.ctx,
        request.application,
      );
      if (!reclaimed.ok)
        fail(reclaimed.code, "Workspace failed-initialization reclaim rejected", reclaimed.details);
      workspaceReceipt = reclaimed.value;
      const durableObservation =
        before === "published"
          ? "published-empty"
          : workspaceReceipt.priorState === "applied-empty"
            ? "pending-applied"
            : "pending-absent";
      check(
        observation === durableObservation || (!observed && observation === "pending-absent"),
        "conflict",
        "Workspace reclaim observation changed",
      );
      observation = durableObservation;
    } else {
      observation =
        intent.controlState === "published"
          ? "published-empty"
          : workspaceReceipt.priorState === "applied-empty"
            ? "pending-applied"
            : "pending-absent";
    }
    this.assertWorkspaceReceipt(intent, workspaceReceipt);
    return this.finalizeReclaim(intent, observation, workspaceReceipt, replayedTombstone);
  }
  async rebind(
    ctx: D.AuthContext,
    workspaceId: string,
    body: D.WorkspaceBindingPatch,
  ): Promise<D.WorkspaceBinding> {
    const stage = this.stage(ctx);
    requireGrant(ctx, "workspaces.rebind", { ...emptyScope(), workspaceIds: [workspaceId] });
    check(
      valid("workspaces", "WorkspaceBindingPatch", body),
      "invalid_request",
      "Invalid binding import",
    );
    await manifestDigest(body.import.manifest);
    if (stage === "elapsed") fail("unavailable", "Binding deadline elapsed before persistence");
    return this.coordinate(
      ctx,
      `rebind:${ctx.principalId}:${workspaceId}:${body.requestId}`,
      body,
      () => {
        const current = this.current(workspaceId);
        check(
          current && current.bindingVersion === body.expectedVersion,
          "conflict",
          "Binding version changed",
        );
        check(
          body.newBindingVersion === incrementSafe(current.bindingVersion),
          "conflict",
          "Binding must advance exactly one version",
        );
        return {
          requestId: body.requestId,
          binding: { workspaceId, bindingVersion: body.newBindingVersion, config: body.config },
          expectedVersion: body.expectedVersion,
          import: body.import,
        };
      },
    );
  }
  private sameReclaim(actual: ReclaimIdentity, expected: ReclaimIdentity): void {
    check(
      actual.authorityDigest === expected.authorityDigest &&
        actual.createRequestDigest === expected.createRequestDigest &&
        actual.principalId === expected.principalId &&
        actual.requestKey === expected.requestKey &&
        same(actual.body, expected.body),
      "conflict",
      "Failed Workspace reclaim request changed",
    );
  }
  private reclaimRecord(
    reclaimRequestId: string,
    expected: ReclaimIdentity,
  ): ReclaimRecord | undefined {
    const record = this.store.get<ReclaimRecord>(reclaimReceiptKind, reclaimRequestId);
    if (record) {
      this.sameReclaim(record, expected);
      check(
        record.receipt.reclaimRequestId === reclaimRequestId &&
          record.receipt.authorityDigest === record.authorityDigest &&
          record.receipt.createRequestDigest === record.createRequestDigest &&
          record.receipt.historicalPrincipalId === record.principalId &&
          record.receipt.requestKey === record.requestKey &&
          record.receipt.workspaceId === record.workspaceId,
        "conflict",
        "Failed Workspace reclaim receipt identity changed",
      );
    }
    return record;
  }
  private applicationDigest(request: BindingRequest): Promise<string> {
    return digestJson("operation", {
      kind: "binding-application",
      application: request.application,
      credential: ref(request.ctx),
      principalId: request.ctx.principalId,
      registrationId: request.ctx.registrationId,
      deploymentId: request.ctx.deploymentId,
    });
  }
  private registration(request: BindingRequest): {
    key: string;
    record: D.AuthorityRegistration;
  } {
    const input: D.AuthorityRecipientRequest = {
      credential: ref(request.ctx),
      recipient: { kind: "workspace", id: request.application.binding.workspaceId },
      resources: {
        ...emptyScope(),
        workspaceIds: [request.application.binding.workspaceId],
        actions: ["workspaces.create", "workspace.read"],
      },
    };
    return {
      key: json(input),
      record: { ...input, registrationId: request.ctx.registrationId },
    };
  }
  private historicalRequest(
    requestKey: string,
    requestId: string,
    createRequestDigest: string,
  ): BindingRequest | undefined {
    const rows = this.store.storage.sql
      .exec<{ key: string; value: string }>(
        `SELECT key,value FROM cp_records
         WHERE kind='binding_request'
           AND (key=? OR json_extract(value,'$.application.requestId')=?
             OR json_extract(value,'$.digest')=?)
         ORDER BY key`,
        requestKey,
        requestId,
        createRequestDigest,
      )
      .toArray();
    check(rows.length <= 1, "conflict", "Historical Workspace request is ambiguous");
    const row = rows[0];
    if (!row) return undefined;
    check(row.key === requestKey, "conflict", "Historical Workspace request authority mismatch");
    return JSON.parse(row.value) as BindingRequest;
  }
  private assertHistoricalRequest(
    request: BindingRequest,
    expected: ReclaimIdentity,
    caller: D.AuthContext,
  ): void {
    this.sameCaller(caller, request);
    check(
      request.key === expected.requestKey &&
        request.digest === expected.createRequestDigest &&
        request.ctx.credentialId === caller.credentialId &&
        request.ctx.principalId === expected.principalId &&
        request.ctx.role === "admin" &&
        request.ctx.deploymentId === this.identities.deploymentId &&
        request.application.requestId === expected.body.createRequest.requestId &&
        request.application.expectedVersion === null &&
        request.application.import === undefined &&
        request.application.executor === undefined &&
        request.application.binding.bindingVersion === 1 &&
        same(request.application.binding.config, expected.body.createRequest.config),
      "conflict",
      "Historical Workspace request does not match server-derived recovery authority",
    );
  }
  private controlObservation(request: BindingRequest): "pending" | "published" {
    const workspaceId = request.application.binding.workspaceId;
    const pending = this.store.get<BindingRequest>("binding_pending", workspaceId);
    const binding = this.current(workspaceId);
    if (
      !binding &&
      pending?.key === request.key &&
      pending.digest === request.digest &&
      !request.ack
    )
      return "pending";
    if (binding && !pending && request.ack && same(binding, request.ack)) return "published";
    fail("conflict", "ControlPlane binding state is not reclaimable");
  }
  private classifyObservation(
    control: "pending" | "published",
    observed: D.WorkspaceBinding | undefined,
  ): Exclude<D.FailedWorkspaceReclaimReceipt["observation"], "absent"> {
    if (control === "pending") return observed ? "pending-applied" : "pending-absent";
    check(observed, "conflict", "Published binding lacks its exact Workspace acknowledgement");
    return "published-empty";
  }
  private assertAbsentRequestRows(
    requestKey: string,
    requestId: string,
    createRequestDigest: string,
  ): void {
    const rows = this.store.storage.sql
      .exec<{ kind: string; key: string }>(
        `SELECT kind,key FROM cp_records
         WHERE key=? OR instr(key,?)>0 OR subject=? OR recipient=? OR instr(value,?)>0
            OR instr(value,?)>0 OR instr(value,?)>0
         ORDER BY kind,key`,
        requestKey,
        requestKey,
        requestKey,
        requestKey,
        JSON.stringify(requestKey),
        JSON.stringify(requestId),
        JSON.stringify(createRequestDigest),
      )
      .toArray();
    for (const row of rows)
      check(
        `${row.kind}:${row.key}` === `${reclaimIntentKind}:${requestKey}`,
        "conflict",
        "Historical Workspace request has unknown ControlPlane state",
      );
  }
  private relatedRows(workspaceId: string, requestKey: string): { kind: string; key: string }[] {
    return this.store.storage.sql
      .exec<{ kind: string; key: string }>(
        `SELECT kind,key FROM cp_records
         WHERE subject=? OR recipient=? OR key=? OR instr(key,?)>0 OR subject=? OR recipient=?
            OR instr(value,?)>0 OR instr(value,?)>0
            OR (kind='storage_sample' AND key>=? AND key<?)
         ORDER BY kind,key`,
        `workspace:${workspaceId}`,
        `workspace:${workspaceId}`,
        requestKey,
        requestKey,
        requestKey,
        requestKey,
        JSON.stringify(workspaceId),
        JSON.stringify(requestKey),
        `workspace:${workspaceId}:`,
        `workspace:${workspaceId}:\uffff`,
      )
      .toArray();
  }
  private assertRelatedRows(workspaceId: string, requestKey: string, allowed: Set<string>): void {
    for (const row of this.relatedRows(workspaceId, requestKey))
      check(
        allowed.has(`${row.kind}:${row.key}`),
        "conflict",
        "Workspace has secondary or unknown ControlPlane state",
      );
  }
  private repairHold(request: BindingRequest): void {
    const value = this.store.get<unknown>("repair_hold", repairHoldKey(request.key));
    if (value === undefined) return;
    check(record(value), "conflict", "Workspace repair hold state is not exact");
    const hold = value as unknown as RepairHold;
    const keys = Object.keys(hold).sort();
    const expectedKeys = ["key", "kind", "pressure", "reason", "retryAfterMs"];
    if (hold.reason === "retry") expectedKeys.push("notBefore");
    const reason =
      hold.pressure?.resource === "storage" || hold.pressure?.action === "reclaim-storage"
        ? "storage"
        : hold.pressure?.action === "configure-capability"
          ? "configuration"
          : "retry";
    check(
      same(keys, expectedKeys.sort()) &&
        hold.kind === "binding_request" &&
        hold.key === request.key &&
        hold.reason === reason &&
        Number.isSafeInteger(hold.retryAfterMs) &&
        hold.retryAfterMs >= 0 &&
        valid("infrastructure", "InfrastructurePressure", hold.pressure) &&
        (hold.reason === "retry"
          ? Number.isSafeInteger(hold.notBefore) && (hold.notBefore ?? -1) >= 0
          : hold.notBefore === undefined),
      "conflict",
      "Workspace repair hold state is not exact",
    );
  }
  private allowedRows(request: BindingRequest): { registrationKey: string } {
    const workspaceId = request.application.binding.workspaceId;
    const registration = this.registration(request);
    const allowed = new Set([
      `binding_request:${request.key}`,
      `binding_pending:${workspaceId}`,
      `binding:${workspaceId}`,
      `storage_allocation:${this.directory.budget.key("workspace", workspaceId)}`,
      `recipient:${request.ctx.registrationId}`,
      `registration_key:${registration.key}`,
      `repair_hold:${repairHoldKey(request.key)}`,
      `${reclaimIntentKind}:${request.key}`,
    ]);
    const recipient = this.store.get("recipient", request.ctx.registrationId);
    const registrationKey = this.store.get("registration_key", registration.key);
    check(
      recipient !== undefined &&
        registrationKey !== undefined &&
        same(recipient, registration.record) &&
        same(registrationKey, registration.record) &&
        this.store.page("recipient", 0, 100, { recipient: `workspace:${workspaceId}` }).length ===
          1 &&
        this.store.page("executor_recipient", 0, 100, {
          recipient: `workspace:${workspaceId}`,
        }).length === 0,
      "conflict",
      "Workspace registration state is not exact",
    );
    this.repairHold(request);
    this.assertRelatedRows(workspaceId, request.key, allowed);
    return { registrationKey: registration.key };
  }
  private finalizeAbsent(intent: ReclaimIntent): D.FailedWorkspaceReclaimReceipt {
    return this.store.tx(() => {
      const prior = this.reclaimRecord(intent.body.reclaimRequestId, intent);
      if (prior) return prior.receipt;
      this.sameReclaim(
        this.store.get<ReclaimIntent>(reclaimIntentKind, intent.requestKey) ??
          ({} as ReclaimIntent),
        intent,
      );
      check(
        !this.store.get("binding_request", intent.requestKey),
        "conflict",
        "Historical Workspace request appeared during reclaim",
      );
      this.assertAbsentRequestRows(
        intent.requestKey,
        intent.body.createRequest.requestId,
        intent.createRequestDigest,
      );
      const receipt: D.FailedWorkspaceReclaimReceipt = {
        reclaimRequestId: intent.body.reclaimRequestId,
        authorityDigest: intent.authorityDigest,
        createRequestDigest: intent.createRequestDigest,
        historicalPrincipalId: intent.principalId,
        requestKey: intent.requestKey,
        observation: "absent",
        state: "absent",
        releasedBytes: 0,
        persisted: true,
      };
      const record: ReclaimRecord = { ...intent, receipt };
      this.store.put(reclaimTombstoneKind, intent.requestKey, record);
      this.store.put(reclaimReceiptKind, intent.body.reclaimRequestId, record);
      this.store.remove(reclaimIntentKind, intent.requestKey);
      return receipt;
    });
  }
  private assertWorkspaceReceipt(intent: ReclaimIntent, receipt: D.WorkspaceReclaimReceipt): void {
    check(
      receipt.authorityDigest === intent.authorityDigest &&
        receipt.reclaimRequestId === intent.body.reclaimRequestId &&
        receipt.principalId === intent.principalId &&
        receipt.workspaceId === intent.workspaceId &&
        receipt.requestKey === intent.requestKey &&
        receipt.createRequestDigest === intent.createRequestDigest &&
        receipt.applicationDigest === intent.applicationDigest &&
        receipt.persisted,
      "conflict",
      "Workspace reclaim receipt mismatch",
    );
  }
  private finalControlRows(
    intent: ReclaimIntent,
    replayedTombstone: boolean,
  ): { registrationKey: string } {
    const request = intent.request;
    const workspaceId = intent.workspaceId;
    check(request && workspaceId, "conflict", "Reclaim intent lacks Workspace state");
    const current = this.historicalRequest(
      request.key,
      intent.body.createRequest.requestId,
      intent.createRequestDigest,
    );
    const pending = this.store.get<BindingRequest>("binding_pending", workspaceId);
    const binding = this.current(workspaceId);
    const exactRequest = current !== undefined && same(current, request);
    const exactPendingTopology =
      exactRequest && pending !== undefined && same(pending, request) && binding === undefined;
    const exactPublishedBinding =
      binding !== undefined && request.ack !== undefined && same(binding, request.ack);
    const exactPublishedTopology =
      pending === undefined &&
      exactPublishedBinding &&
      (exactRequest || (current === undefined && replayedTombstone));
    check(
      intent.controlState === "pending" ? exactPendingTopology : exactPublishedTopology,
      "conflict",
      "ControlPlane binding state changed during reclaim",
    );
    return this.allowedRows(request);
  }
  private finalizeReclaim(
    intent: ReclaimIntent,
    observation: Exclude<D.FailedWorkspaceReclaimReceipt["observation"], "absent">,
    workspaceReceipt: D.WorkspaceReclaimReceipt,
    replayedTombstone: boolean,
  ): D.FailedWorkspaceReclaimReceipt {
    return this.store.tx(() => {
      const prior = this.reclaimRecord(intent.body.reclaimRequestId, intent);
      if (prior) return prior.receipt;
      const retained = this.store.get<ReclaimIntent>(reclaimIntentKind, intent.requestKey);
      check(retained && same(retained, intent), "conflict", "Workspace reclaim intent changed");
      this.assertWorkspaceReceipt(intent, workspaceReceipt);
      const workspaceId = intent.workspaceId;
      const request = intent.request;
      const allocation = intent.allocation;
      check(
        workspaceId && request && allocation,
        "conflict",
        "Workspace reclaim intent is incomplete",
      );
      const { registrationKey } = this.finalControlRows(intent, replayedTombstone);
      const releasedBytes = this.directory.budget.releaseWorkspaceInitialization(
        workspaceId,
        allocation,
      );
      const receipt: D.FailedWorkspaceReclaimReceipt = {
        reclaimRequestId: intent.body.reclaimRequestId,
        authorityDigest: intent.authorityDigest,
        createRequestDigest: intent.createRequestDigest,
        historicalPrincipalId: intent.principalId,
        requestKey: intent.requestKey,
        workspaceId,
        observation,
        state: "reclaimed",
        workspaceTombstoneId: workspaceReceipt.tombstoneId,
        releasedBytes,
        persisted: true,
      };
      const record: ReclaimRecord = { ...intent, receipt };
      this.store.put(reclaimTombstoneKind, request.key, record);
      this.store.put(reclaimReceiptKind, intent.body.reclaimRequestId, record);
      this.store.remove("binding", workspaceId);
      this.store.remove("binding_pending", workspaceId);
      this.store.remove("binding_request", request.key);
      this.store.remove("recipient", request.ctx.registrationId);
      this.store.remove("registration_key", registrationKey);
      this.store.remove("repair_hold", repairHoldKey(request.key));
      this.store.remove(reclaimIntentKind, request.key);
      return receipt;
    });
  }
  private disableReclaimAlarm(requestKey: string): void {
    this.store.reschedule("binding_request", requestKey, null);
    this.store.remove("repair_hold", repairHoldKey(requestKey));
  }
  private activeRequest(key: string): BindingRequest | undefined {
    if (this.store.get(reclaimIntentKind, key) || this.store.get(reclaimTombstoneKind, key))
      return undefined;
    return this.store.get<BindingRequest>("binding_request", key);
  }
  private exactActiveRequest(request: BindingRequest): BindingRequest | undefined {
    const saved = this.activeRequest(request.key);
    return saved && same(saved, request) ? saved : undefined;
  }
  private assertBindingActive(key: string, digest: string): void {
    const tombstone = this.store.get<ReclaimRecord>(reclaimTombstoneKind, key);
    if (tombstone) {
      check(tombstone.createRequestDigest === digest, "conflict", "Binding request changed");
      fail("conflict", "Binding request was permanently reclaimed");
    }
    check(
      !this.store.get(reclaimIntentKind, key),
      "unavailable",
      "Binding request is held by failed-initialization recovery",
    );
  }
  private async coordinate(
    ctx: D.AuthContext,
    key: string,
    body: unknown,
    application: () => D.WorkspaceBindingApplication,
  ): Promise<D.WorkspaceBinding> {
    const digest = await hash(json(body));
    await this.store.arm();
    const request = this.store.tx(() => {
      this.assertBindingActive(key, digest);
      const stage = this.stage(ctx);
      const old = this.store.get<BindingRequest>("binding_request", key);
      if (!old && stage === "elapsed")
        fail("unavailable", "Binding deadline elapsed before persistence");
      if (old) {
        check(old.digest === digest, "conflict", "Binding request changed");
        this.directory.budget.allocate("workspace", old.application.binding.workspaceId);
        return old;
      }
      this.identities.current(ctx);
      const app = application();
      this.directory.budget.allocate("workspace", app.binding.workspaceId);
      check(
        !this.store.get("binding_pending", app.binding.workspaceId),
        "conflict",
        "A binding operation is already pending",
      );
      if (app.binding.config.kind === "local")
        app.executor = this.executor(ctx, app.binding.config.executorId);
      const resources = {
        ...emptyScope(),
        workspaceIds: [app.binding.workspaceId],
        actions: [
          app.expectedVersion === null ? "workspaces.create" : "workspaces.rebind",
          "workspace.read",
        ],
        executorIds: app.executor ? [app.executor.executorId] : [],
      };
      const registration = this.tickets.register(ctx, {
        credential: ref(ctx),
        recipient: { kind: "workspace", id: app.binding.workspaceId },
        resources,
        ...(app.executor ? { executor: app.executor } : {}),
      });
      const record: BindingRequest = {
        key,
        digest,
        application: app,
        ctx: { ...ctx, registrationId: registration.registrationId },
        attempts: 0,
      };
      this.store.put("binding_request", key, record, app.binding.workspaceId, "", Date.now());
      this.store.put("binding_pending", app.binding.workspaceId, record);
      return record;
    });
    if (request.ack) return request.ack;
    if (!(Date.now() < request.ctx.deadline)) return this.reconcile(request, ctx);
    return this.execute(request);
  }
  private sameCaller(caller: D.AuthContext, request: BindingRequest): void {
    this.identities.current(caller);
    const stored = request.ctx;
    check(
      caller.credentialId === stored.credentialId &&
        caller.principalId === stored.principalId &&
        caller.role === stored.role &&
        caller.generation === stored.generation &&
        caller.grantVersion === stored.grantVersion &&
        caller.deploymentId === stored.deploymentId &&
        caller.credentialExpiresAt === stored.credentialExpiresAt &&
        json(caller.grants) === json(stored.grants),
      "unauthenticated",
      "Credential is no longer current",
    );
  }
  private async assertExact(
    ack: D.WorkspaceBinding,
    app: D.WorkspaceBindingApplication,
  ): Promise<void> {
    check(
      ack.workspaceId === app.binding.workspaceId &&
        ack.bindingVersion === app.binding.bindingVersion &&
        same(ack.config, app.binding.config),
      "conflict",
      "Binding acknowledgment scope mismatch",
    );
    if (app.import)
      check(
        ack.revision === app.import.revision &&
          ack.manifestHash === (await manifestDigest(app.import.manifest)),
        "conflict",
        "Binding import acknowledgment mismatch",
      );
  }
  private async observe(request: BindingRequest): Promise<D.WorkspaceBinding | undefined> {
    const app = request.application;
    const authority = this.env.WORKSPACES.getByName(app.binding.workspaceId);
    check(
      (await authority.contractVersion) === "1.0",
      "unsupported",
      "Workspace contract mismatch",
    );
    const result = await within<D.Outcome<D.WorkspaceBinding | null>>(
      authority.observeBinding(request.ctx, app),
      5000,
    );
    if (!result.ok) fail(result.code, "Binding observation rejected", result.details);
    if (!result.value) return undefined;
    await this.assertExact(result.value, app);
    return result.value;
  }
  private publish(request: BindingRequest, ack: D.WorkspaceBinding): D.WorkspaceBinding {
    return this.store.tx(() => {
      const saved = this.activeRequest(request.key);
      check(
        saved && same(saved, saved.ack ? { ...request, ack } : request),
        "conflict",
        "Binding request changed or entered reclaim",
      );
      this.identities.credential(request.ctx);
      const pending = this.store.get<BindingRequest>("binding_pending", ack.workspaceId);
      const current = this.current(ack.workspaceId);
      if (saved.ack) {
        // A concurrent publication may have added only this independently verified acknowledgement.
        check(!pending && same(current, saved.ack), "conflict", "Binding publication changed");
        if (request.application.expectedVersion === null)
          requireGrant(request.ctx, "workspaces.create");
        else
          requireGrant(request.ctx, "workspaces.rebind", {
            ...emptyScope(),
            workspaceIds: [ack.workspaceId],
          });
        return saved.ack;
      }
      check(same(pending, request), "conflict", "Binding pending identity changed");
      check(
        (current?.bindingVersion ?? null) === request.application.expectedVersion,
        "conflict",
        "Binding publication version changed",
      );
      this.store.put("binding", ack.workspaceId, ack);
      this.store.put("binding_request", request.key, { ...saved, ack });
      repairAccepted(this.store, "binding_request", request.key);
      this.store.remove("binding_pending", ack.workspaceId);
      return ack;
    });
  }
  private async execute(request: BindingRequest): Promise<D.WorkspaceBinding> {
    this.assertBindingActive(request.key, request.digest);
    const stored = this.store.get<BindingRequest>("binding_request", request.key);
    check(stored && same(stored, request), "conflict", "Binding request changed");
    if (!(Date.now() < request.ctx.deadline))
      fail("unavailable", "Binding deadline elapsed before Workspace effect");
    this.identities.current(request.ctx);
    const app = request.application;
    const authority = this.env.WORKSPACES.getByName(app.binding.workspaceId);
    check(
      (await authority.contractVersion) === "1.0",
      "unsupported",
      "Workspace contract mismatch",
    );
    const result = await within<D.Outcome<D.WorkspaceBinding>>(
      authority.applyBinding(request.ctx, app),
      Math.max(1, Math.min(30000, request.ctx.deadline - Date.now())),
    );
    if (!result.ok) fail(result.code, "Binding authority rejected the application", result.details);
    await this.assertExact(result.value, app);
    return this.publish(request, result.value);
  }
  private async reconcile(
    request: BindingRequest,
    caller?: D.AuthContext,
  ): Promise<D.WorkspaceBinding> {
    this.assertBindingActive(request.key, request.digest);
    if (caller) this.sameCaller(caller, request);
    this.identities.credential(request.ctx);
    const ack = await this.observe(request);
    if (!ack) fail("unavailable", "Binding deadline elapsed without an exact acknowledgement");
    return this.publish(request, ack);
  }
  async drain(key: string): Promise<void> {
    if (this.store.get(reclaimIntentKind, key) || this.store.get(reclaimTombstoneKind, key)) return;
    const request = this.store.get<BindingRequest>("binding_request", key);
    if (!request || request.ack) return;
    try {
      if (Date.now() < request.ctx.deadline) await this.execute(request);
      else await this.reconcile(request);
    } catch (error) {
      this.store.tx(() => {
        const saved = this.exactActiveRequest(request);
        if (!saved || saved.ack) return;
        const attempts = incrementSafe(saved.attempts);
        const due = Date.now() + Math.min(3600000, 1000 * 2 ** Math.min(12, attempts));
        this.store.put(
          "binding_request",
          key,
          { ...saved, attempts },
          saved.application.binding.workspaceId,
          "",
          due,
        );
        postponeRepair(this.store, "binding_request", key, error, due);
      });
    }
  }
}
