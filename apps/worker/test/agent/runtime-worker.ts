import { BACKGROUND_CONTEXT } from "@earendil-works/chord/context";
import { createModels } from "@earendil-works/pi-ai/models";
import {
  type FauxProviderHandle,
  fauxAssistantMessage,
  fauxProvider,
  fauxToolCall,
} from "@earendil-works/pi-ai/providers/faux";
import {
  type ConversationId,
  defineTask,
  type Extension,
  GenerationTask,
  hook,
  hookTask,
  LiveDoc,
  type Registry,
} from "@earendil-works/pi-durable";
import { commitDigest } from "fortipi-contract";
import { AgentSession } from "../../src/agent/agent-session.js";
import { Authority, type ControlPort } from "../../src/agent/authority.js";
import type { ConversationRow } from "../../src/agent/store.js";
import type { TreeRecord } from "../../src/agent/tree-state.js";
import { scope, unwrap } from "../../src/api/common.js";
import { routeRequest } from "../../src/api/router.js";
import { boundedJson } from "../../src/api/validation.js";
import type * as D from "../../src/boundary/dto.js";
import type { Env } from "../../src/boundary/env.js";
import { ControlPlane as RealControlPlane } from "../../src/control/control-plane.js";
import { Dispatch } from "../../src/execution/dispatch.js";
import { isTerminal, Jobs } from "../../src/execution/jobs.js";
import { nativeContext, nativeProof } from "../../src/execution/native-proof.js";
import { FreshJobDoc } from "../../src/execution/new-job.js";
import { defaultModel } from "../../src/models/factory.js";
import { configuredModel } from "../../src/models/selection.js";
import type { ProcessArm, ProcessWitness } from "./process-observation.ts";
import { samplingOracle } from "./sampling-oracle.js";

export { WorkspaceProxy } from "@cloudflare/computer";
export { LinuxContainerHost } from "../../src/container/linux-container-host.js";
export type { ProcessArm, ProcessWitness } from "./process-observation.ts";
export { StorageGuardProbe } from "./storage-guard-worker.js";

type ProcessFault = ProcessArm & { fault?: "hold" | "reject" };
interface TargetedToolArm {
  argumentsValue: D.JsonObject;
  expectedContent: string;
  invoked: boolean;
  calls: number;
  matched: boolean;
  lastUserContains: boolean;
  contextContains: boolean;
}
function containsString(
  value: unknown,
  expected: string,
  seen = new WeakSet<object>(),
  depth = 0,
): boolean {
  if (typeof value === "string") return value.includes(expected);
  if (value === null || typeof value !== "object" || depth >= 8 || seen.has(value)) return false;
  seen.add(value);
  return Object.values(value).some((child) => containsString(child, expected, seen, depth + 1));
}
// Only the native executor-first fixture build enables this startup ordering barrier.
const nativeExecutorFirstGate = false;
const lifecycleStorageBytes = 8 * 1024 * 1024;
interface NativeStartupArm {
  armId: string;
  entered: boolean;
  released: boolean;
  consumed: boolean;
}
interface NativeQueryArm extends NativeStartupArm {
  identity: D.ExecutionIdentity;
  armedBy: string;
  ledgerId: string;
  ledgerInstanceId: string;
  disconnected: boolean;
  healthyRelease: boolean;
  aborted: boolean;
}
export class ControlPlane extends RealControlPlane {
  private readonly queryIncarnation = crypto.randomUUID();
  private readonly nativeQueryEvents = new Map<
    string,
    {
      entered: ReturnType<typeof Promise.withResolvers<void>>;
      released: ReturnType<typeof Promise.withResolvers<void>>;
    }
  >();
  private queryEvents(armId: string) {
    let events = this.nativeQueryEvents.get(armId);
    if (!events) {
      events = { entered: Promise.withResolvers<void>(), released: Promise.withResolvers<void>() };
      this.nativeQueryEvents.set(armId, events);
    }
    return events;
  }
  private async nativeQueryGate(request: Request): Promise<Response> {
    if (request.headers.get("Authorization") !== `Bearer ${this.env.FORTIPI_ADMIN_TOKEN}`)
      return new Response(null, { status: 403 });
    if (!["PUT", "GET", "DELETE", "POST"].includes(request.method))
      return new Response(null, { status: 405 });
    const url = new URL(request.url);
    const body =
      request.method === "GET"
        ? { armId: url.searchParams.get("armId"), executionId: url.searchParams.get("executionId") }
        : await boundedJson(request, 512);
    if (!body || typeof body !== "object" || Array.isArray(body))
      return new Response(null, { status: 400 });
    const input = body as Record<string, unknown>;
    if (
      Object.keys(input).sort().join(",") !== "armId,executionId" ||
      ![input.armId, input.executionId].every(
        (v) => typeof v === "string" && /^[A-Za-z0-9_-]{1,128}$/.test(v),
      )
    )
      return new Response(null, { status: 400 });
    const executionId = input.executionId as string;
    let arm = this.store.get<NativeQueryArm>("fixture-native-query", executionId);
    if (request.method === "PUT") {
      const dispatch = this.store.get<{ attempted: boolean; intent: D.DispatchIntent }>(
        "dispatch",
        executionId,
      );
      const identity = dispatch?.intent.assignment.identity;
      if (arm || !dispatch?.attempted || identity?.target.kind !== "executor")
        return new Response(null, { status: 409 });
      const executor = this.store.get<import("../../src/control/tickets.js").ExecutorState>(
        "executor",
        identity.target.executorId,
      );
      if (executor?.ledger?.kind !== "bound") return new Response(null, { status: 409 });
      arm = {
        armId: input.armId as string,
        identity,
        armedBy: this.queryIncarnation,
        ledgerId: executor.ledger.ledgerId,
        ledgerInstanceId: executor.ledger.ledgerInstanceId,
        entered: false,
        released: false,
        consumed: false,
        disconnected: false,
        healthyRelease: false,
        aborted: false,
      };
      this.store.put("fixture-native-query", executionId, arm);
      return Response.json(arm);
    }
    if (!arm || arm.armId !== input.armId) return new Response(null, { status: 409 });
    if (arm.consumed) return Response.json(arm);
    const events = this.queryEvents(arm.armId);
    if (request.method === "GET") {
      if (url.searchParams.get("entered") === "1" && !arm.entered) await events.entered.promise;
      return Response.json(this.store.get("fixture-native-query", executionId));
    }
    if (request.method === "DELETE") {
      const target = arm.identity.target;
      if (!arm.entered || !arm.disconnected || target.kind !== "executor")
        return new Response(null, { status: 409 });
      const executor = this.store.get<import("../../src/control/tickets.js").ExecutorState>(
        "executor",
        target.executorId,
      );
      const lease =
        this.store.get<{ lease: D.Lease }>("lease", arm.identity.lease.leaseId)?.lease ??
        arm.identity.lease;
      if (
        executor?.generation !== target.generation ||
        executor.ledger?.kind !== "bound" ||
        executor.ledger.ledgerId !== arm.ledgerId ||
        executor.ledger.ledgerInstanceId !== arm.ledgerInstanceId ||
        Date.now() >= Math.min(lease.expiresAt, arm.identity.deadline)
      )
        return new Response(null, { status: 409 });
      this.executors.channel(target.executorId, target.generation);
      arm.healthyRelease = true;
    } else arm.aborted = true; // Cleanup releases both event waiters without granting production work.
    arm.released = true;
    this.store.put("fixture-native-query", executionId, arm);
    events.entered.resolve();
    events.released.resolve();
    return Response.json(arm);
  }
  private async waitNativeQuery(ctx: D.AuthContext, input: D.ExecutionIdentity) {
    const arm = this.store.get<NativeQueryArm>("fixture-native-query", input.executionId);
    // A pre-crash query cannot consume the gate reserved for the replacement service.
    if (!arm || arm.armedBy === this.queryIncarnation || arm.consumed) return;
    const dispatch = this.store.get<{ intent: D.DispatchIntent }>("dispatch", input.executionId);
    if (
      input.target.kind !== "executor" ||
      input.assignmentDigest !== arm.identity.assignmentDigest ||
      ctx.registrationId !== dispatch?.intent.reservation.registrationIds.agent
    )
      throw new Error("Native query gate changed its original Agent/execution");
    arm.entered = true;
    arm.disconnected = this.ctx.getWebSockets(input.target.executorId).length === 0;
    this.store.put("fixture-native-query", input.executionId, arm);
    const events = this.queryEvents(arm.armId);
    events.entered.resolve();
    // No SQL transaction, scheduler replacement or production query reply is held/fabricated.
    if (!arm.released) await events.released.promise;
    const current = this.store.get<NativeQueryArm>("fixture-native-query", input.executionId);
    if (!current?.healthyRelease || current.aborted || !current.disconnected)
      throw new Error("Native query gate aborted or lacks live registered authority");
    current.consumed = true;
    this.store.put("fixture-native-query", input.executionId, current);
    this.nativeQueryEvents.delete(arm.armId);
  }
  private readonly nativeStartupEvents = new Map<
    string,
    {
      entered: ReturnType<typeof Promise.withResolvers<void>>;
      released: ReturnType<typeof Promise.withResolvers<void>>;
    }
  >();
  private async nativeStartupGate(request: Request): Promise<Response> {
    if (request.headers.get("Authorization") !== `Bearer ${this.env.FORTIPI_ADMIN_TOKEN}`)
      return new Response(null, { status: 403 });
    if (!["GET", "PUT", "POST", "DELETE"].includes(request.method))
      return new Response(null, { status: 405 });
    const url = new URL(request.url);
    let body: unknown;
    try {
      body =
        request.method === "GET"
          ? { agentId: url.searchParams.get("agent"), armId: url.searchParams.get("arm") }
          : await boundedJson(request, 512);
    } catch {
      return new Response(null, { status: 400 });
    }
    if (!body || typeof body !== "object" || Array.isArray(body))
      return new Response(null, { status: 400 });
    const input = body as Record<string, unknown>;
    const waiting = request.method === "POST";
    if (
      Object.keys(input).sort().join(",") !== (waiting ? "agentId" : "agentId,armId") ||
      typeof input.agentId !== "string" ||
      !/^[A-Za-z0-9_-]{1,128}$/.test(input.agentId) ||
      (!waiting &&
        (typeof input.armId !== "string" ||
          !/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(
            input.armId,
          )))
    )
      return new Response(null, { status: 400 });
    const agentId = input.agentId;
    let arm = this.store.get<NativeStartupArm>("fixture-native-startup", agentId);
    if (request.method === "PUT") {
      if (!this.store.get("agent", agentId)) return new Response(null, { status: 404 });
      if (arm && (!arm.consumed || arm.armId === input.armId))
        return new Response(null, { status: 409 });
      arm = { armId: input.armId as string, entered: false, released: false, consumed: false };
      this.store.put("fixture-native-startup", agentId, arm);
      return Response.json(arm);
    }
    if (!arm) return waiting ? Response.json(null) : new Response(null, { status: 409 });
    if (!waiting && arm.armId !== input.armId) return new Response(null, { status: 409 });
    if (arm.consumed) return Response.json(arm);
    const key = `${agentId}:${arm.armId}`;
    let events = this.nativeStartupEvents.get(key);
    if (!events) {
      events = { entered: Promise.withResolvers<void>(), released: Promise.withResolvers<void>() };
      this.nativeStartupEvents.set(key, events);
    }
    if (request.method === "DELETE") {
      arm.released = true;
      this.store.put("fixture-native-startup", agentId, arm);
      events.released.resolve();
      return Response.json(arm);
    }
    if (waiting) {
      arm.entered = true;
      this.store.put("fixture-native-startup", agentId, arm);
      events.entered.resolve();
      // These event awaits hold no SQL transaction or ControlPlane input gate.
      if (!arm.released) await events.released.promise;
      const current = this.store.get<NativeStartupArm>("fixture-native-startup", agentId);
      if (!current || current.armId !== arm.armId || !current.released)
        return new Response(null, { status: 409 });
      current.consumed = true;
      this.store.put("fixture-native-startup", agentId, current);
      this.nativeStartupEvents.delete(key);
      return Response.json(current);
    }
    if (request.method === "GET") {
      if (url.searchParams.get("entered") === "1" && !arm.entered) await events.entered.promise;
      return Response.json(this.store.get("fixture-native-startup", agentId));
    }
    return new Response(null, { status: 405 });
  }
  private readonly calls: Record<string, number> = {};
  private count(name: string) {
    this.calls[name] = (this.calls[name] ?? 0) + 1;
  }
  override async authenticate(input: D.CredentialProof) {
    this.count("authenticate");
    const result = await super.authenticate(input);
    this.count(result.ok ? `authenticate.${result.value.role}` : "authenticate.denied");
    return result;
  }
  override authorize(input: D.AuthorizationRequest) {
    this.count("authorize");
    return super.authorize(input);
  }
  override registerAuthorityRecipient(ctx: D.AuthContext, input: D.AuthorityRecipientRequest) {
    this.count("registerAuthorityRecipient");
    return super.registerAuthorityRecipient(ctx, input);
  }
  override handleApi<K extends D.ControlOperationId>(
    ctx: D.AuthContext,
    input: D.OperationRequest<K>,
  ) {
    this.count("handleApi");
    this.count(`handleApi.${ctx.role}`);
    return super.handleApi(ctx, input);
  }
  override createAgent(ctx: D.AuthContext, input: D.OperationRequest<"createAgent">) {
    this.count("createAgent");
    return super.createAgent(ctx, input);
  }
  override reserveCapacity(
    ctx: D.AuthContext,
    input: {
      operationId: string;
      ownerId: string;
      policyVersion: number;
      bytes: number;
      admissionSlots: number;
    },
  ) {
    this.count("reserveCapacity");
    return super.reserveCapacity(ctx, input);
  }
  override settleCapacity(
    ctx: D.AuthContext,
    input: { reservationId: string; disposition: "consumed" | "unused"; observedBytes?: number },
  ) {
    this.count("settleCapacity");
    return super.settleCapacity(ctx, input);
  }
  override async queryExecution(ctx: D.AuthContext, input: D.ExecutionIdentity) {
    await this.waitNativeQuery(ctx, input);
    const startedAt = Date.now(),
      sockets =
        input.target.kind === "executor"
          ? this.ctx.getWebSockets(input.target.executorId).length
          : 0;
    const result = await super.queryExecution(ctx, input);
    if (!this.store.get("fixture", "trace-dispatch")) return result;
    const record = this.store.get<{ attempted: boolean; intent: D.DispatchIntent }>(
        "dispatch",
        input.executionId,
      ),
      registration = this.store.get<D.AuthorityRegistration>("recipient", ctx.registrationId ?? "");
    this.store.put("fixture-query", input.jobId, {
      startedAt,
      finishedAt: Date.now(),
      sockets,
      ...(result.ok
        ? { ok: true, state: result.value.state }
        : { ok: false, code: result.code, message: result.message }),
      attempted: record?.attempted ?? null,
      reservedAgentRegistration:
        ctx.registrationId === record?.intent.reservation.registrationIds.agent,
      registrationTools: registration?.resources.tools ?? null,
      grantActions: ctx.grants.map((grant) => grant.resources.actions),
      grantTools: ctx.grants.map((grant) => grant.resources.tools),
    });
    return result;
  }
  override async requestLocalWorkspace(ctx: D.AuthContext, input: D.LocalWorkspaceRequest) {
    const startedAt = Date.now(),
      sockets = this.ctx.getWebSockets(input.executorId).length;
    const result = await super.requestLocalWorkspace(ctx, input);
    if (this.store.get("fixture", "trace-dispatch")) {
      const old = this.store.get<unknown[]>("fixture-local", input.operationId) ?? [];
      this.store.put("fixture-local", input.operationId, [
        ...old.slice(-7),
        {
          kind: input.kind,
          startedAt,
          finishedAt: Date.now(),
          sockets,
          leaseExpiresAt: "lease" in input ? input.lease.expiresAt : null,
          ...(result.ok
            ? { ok: true }
            : {
                ok: false,
                code: result.code,
                retryable: result.retryable,
                retryAfterMs: result.details?.retryAfterMs ?? null,
                reason: result.details?.reason ?? null,
              }),
        },
      ]);
    }
    return result;
  }
  override async deliverExecutorFrame(ctx: D.AuthContext, input: D.ExecutorDelivery) {
    const result = await super.deliverExecutorFrame(ctx, input);
    if (!this.store.get("fixture", "trace-dispatch")) return result;
    const commandKey =
        input.frame.type === "job.committed"
          ? `${input.frame.payload.identity.executionId}:job.committed:${input.frame.payload.terminalVersion}`
          : null,
      command = commandKey
        ? this.store.get<{ delivery: { connectionEpoch: number } }>("command", commandKey)
        : undefined,
      executor = this.store.get<{ epoch: number; status: string }>("executor", input.executorId);
    this.store.put("fixture-delivery", input.frame.type, {
      ...(result.ok ? { ok: true } : { ok: false, code: result.code, message: result.message }),
      executorId: input.executorId,
      generation: input.generation,
      commandKey,
      commandEpoch: command?.delivery.connectionEpoch ?? null,
      executorEpochAtAck: executor?.epoch ?? null,
      executorStatusAtAck: executor?.status ?? null,
    });
    return result;
  }
  override async fetch(request: Request) {
    const path = new URL(request.url).pathname;
    if (path === "/__test/native-query-gate") return this.nativeQueryGate(request);
    if (path === "/__test/native-startup-gate") return this.nativeStartupGate(request);
    if (path === "/__test/dispatch-trace") {
      if (request.method === "PUT") this.store.put("fixture", "trace-dispatch", true);
      const jobId = new URL(request.url).searchParams.get("job") ?? "";
      const terminal = this.store.get<{
        executorId: string;
        generation: number;
        commandKey: string | null;
      }>("fixture-delivery", "job.committed");
      const executor = terminal
        ? this.store.get<{ epoch: number; status: string }>("executor", terminal.executorId)
        : undefined;
      const command = terminal?.commandKey
        ? this.store.get<{ peerApplied?: true; ack: D.DeliveryAck }>("command", terminal.commandKey)
        : undefined;
      const indexed = terminal
        ? this.store
            .page("command", 0, 4, {
              recipient: `terminal:${terminal.executorId}:${terminal.generation}`,
            })
            .some((row) => row.key === terminal.commandKey)
        : false;
      return Response.json({
        query: this.store.get("fixture-query", jobId) ?? null,
        local:
          this.store.get(
            "fixture-local",
            new URL(request.url).searchParams.get("operation") ?? "",
          ) ?? [],
        terminal: terminal
          ? {
              ...terminal,
              commandRetained: !!command,
              receiptRetained: command?.ack.persisted === true,
              peerApplied: command?.peerApplied === true,
              indexed,
            }
          : null,
        executor: executor ? { epoch: executor.epoch, status: executor.status } : null,
      });
    }
    if (path.match(/^\/internal\/agents\/[^/]+\/model$/)) this.count("configuredModel.fetch");
    if (path.startsWith("/v1/executor/jobs/")) {
      this.count("executorJob.fetch");
      if (path.endsWith("/manifest")) this.count("executorJob.manifest");
      if (/\/blobs\/[a-f0-9]{64}$/.test(path)) this.count("executorJob.blob");
    }
    return super.fetch(request);
  }
  ingressCounts() {
    return { ...this.calls };
  }
  queryLeaseTrace(identity: D.ExecutionIdentity) {
    const record = this.store.get<{
      intent: D.DispatchIntent;
      observation?: D.ExecutionObservation;
    }>("dispatch", identity.executionId);
    const known = this.store.get<{ lease: D.Lease }>("lease", identity.lease.leaseId);
    return {
      originalVersion: record?.intent.assignment.identity.lease.leaseVersion,
      knownVersion: known?.lease.leaseVersion,
      observedVersion: record?.observation?.identity.lease.leaseVersion,
      observedState: record?.observation?.state,
    };
  }
  reservationState(reservationId: string) {
    return (
      this.store.get<{ reservation: D.CapacityReservation }>("capacity_reservation", reservationId)
        ?.reservation.state ?? "missing"
    );
  }
  physicalAllocation(kind: "agent" | "workspace", objectId: string) {
    return {
      controlBytes: this.store.storage.sql.databaseSize,
      allocation: this.store.get<{
        estimate: number;
        pending: number;
        measured: number;
        sequence: number;
      }>("storage_allocation", `${kind}:${objectId}`),
    };
  }
  registrationDebug(auth: D.AuthContext, identity: D.ExecutionIdentity) {
    const registration = this.store.get<D.AuthorityRegistration>(
        "recipient",
        auth.registrationId ?? "",
      ),
      record = this.store.get<{ intent: D.DispatchIntent }>("dispatch", identity.executionId);
    if (!record) return JSON.stringify({ recordPresent: false });
    const reservation = record.intent.reservation,
      required: D.ResourceScope = {
        agentIds: [reservation.agentId],
        conversationIds: [reservation.conversationId],
        workspaceIds: [reservation.workspaceId],
        executorIds: identity.target.kind === "executor" ? [identity.target.executorId] : [],
        backendIds: identity.target.kind === "backend" ? [identity.target.backendId] : [],
        tools: [record.intent.assignment.tool],
        actions: [...new Set([...reservation.actions, "jobs.dispatch"])],
      };
    const includes = (parent: D.ResourceScope, child: D.ResourceScope) =>
      Object.keys(child).every((key) =>
        child[key as keyof D.ResourceScope].every(
          (value) =>
            parent[key as keyof D.ResourceScope].includes(value) ||
            parent[key as keyof D.ResourceScope].includes("*"),
        ),
      );
    return JSON.stringify({
      recordPresent: true,
      registrationPresent: !!registration,
      isReservationAgent: auth.registrationId === reservation.registrationIds.agent,
      recipient: registration?.recipient,
      expectedAgent: reservation.agentId,
      credentialMatches:
        registration?.credential.credentialId === auth.credentialId &&
        registration.credential.generation === auth.generation &&
        registration.credential.grantVersion === auth.grantVersion,
      registrationScope: registration?.resources,
      required,
      scopeCovers:
        !!registration &&
        includes(registration.resources, { ...required, actions: ["jobs.dispatch"] }),
      oneGrant:
        !!registration &&
        auth.grants.some(
          (grant) =>
            includes(grant.resources, required) &&
            includes(grant.resources, registration.resources),
        ),
      grantActions: auth.grants.map((grant) => grant.resources.actions),
    });
  }
}
export { WorkspaceObject } from "../../src/workspace/workspace-object.js";

export class TestAgentSession extends AgentSession {
  #closeReceiptHold:
    | {
        cid: string;
        requestId: string;
        key: string | null;
        release: ReturnType<typeof Promise.withResolvers<void>>;
      }
    | undefined;
  holdCloseReceipt(cid: string, requestId: string) {
    this.#closeReceiptHold = { cid, requestId, key: null, release: Promise.withResolvers<void>() };
  }
  releaseCloseReceipt() {
    this.#closeReceiptHold?.release.resolve();
    this.#closeReceiptHold = undefined;
  }
  async closeReceiptState() {
    const hold = this.#closeReceiptHold;
    const intent = hold?.key
      ? await this.store.get<{ receipt?: D.TreeReceipt; terminal?: string }>(
          "tree-intent",
          hold.key,
        )
      : undefined;
    const node = hold ? await this.store.get<TreeRecord>("tree-node", hold.cid) : undefined;
    return {
      entered: hold?.key !== null && hold?.key !== undefined,
      receipt: intent?.receipt ?? null,
      terminal: intent?.terminal ?? null,
      state: node?.node.state ?? null,
    };
  }
  #ownedControlHold:
    | {
        cid: string;
        operationId: string | null;
        release: ReturnType<typeof Promise.withResolvers<void>>;
      }
    | undefined;
  holdOwnedControl(cid: string) {
    this.#ownedControlHold = { cid, operationId: null, release: Promise.withResolvers<void>() };
  }
  releaseOwnedControl() {
    this.#ownedControlHold?.release.resolve();
    this.#ownedControlHold = undefined;
  }
  async ownedControlState() {
    const hold = this.#ownedControlHold;
    const work = hold?.operationId
      ? await this.store.get<{ auth: D.AuthContext; originAuth?: D.AuthContext }>(
          "control",
          hold.operationId,
        )
      : undefined;
    return {
      entered: !!hold?.operationId,
      operationId: hold?.operationId ?? null,
      actorCredentialId: work?.auth.credentialId ?? null,
      originCredentialId: work?.originAuth?.credentialId ?? null,
    };
  }
  #steerRace:
    | {
        cid: string;
        entered: boolean;
        operationId: string | null;
        expectedTaskId: number | null;
        oldReply: ReturnType<typeof Promise.withResolvers<void>>;
        newReply: ReturnType<typeof Promise.withResolvers<void>>;
        commit: ReturnType<typeof Promise.withResolvers<void>>;
      }
    | undefined;
  async armSteerRace(cid: string) {
    await this.lifecycle.start();
    await this.pi.pi();
    const race = {
      cid,
      entered: false,
      operationId: null,
      expectedTaskId: null,
      oldReply: Promise.withResolvers<void>(),
      newReply: Promise.withResolvers<void>(),
      commit: Promise.withResolvers<void>(),
    };
    this.#steerRace = race;
    this.faux!.setResponses([
      async () => {
        await race.oldReply.promise;
        return fauxAssistantMessage("race-old-answer");
      },
      async () => {
        await race.newReply.promise;
        return fauxAssistantMessage("race-new-answer");
      },
    ]);
  }
  releaseSteerRace(stage: "old" | "new" | "commit" | "all") {
    const race = this.#steerRace;
    if (!race) return;
    if (stage === "old" || stage === "all") race.oldReply.resolve();
    if (stage === "new" || stage === "all") race.newReply.resolve();
    if (stage === "commit" || stage === "all") race.commit.resolve();
    if (stage === "all") this.#steerRace = undefined;
  }
  async steerRaceState(cid: string) {
    return {
      ...(await this.afterRunState(cid)),
      entered: this.#steerRace?.entered ?? false,
      expectedTaskId: this.#steerRace?.expectedTaskId ?? null,
    };
  }
  async controlDeliveryPending(taskId: string): Promise<number> {
    const mapping = await this.store.get<{ key: string }>("task-admission", taskId);
    if (!mapping) throw new Error("Fixture task admission unavailable");
    const rows = await this.store.db.all<{ n: number }>(
      "SELECT COUNT(*) n FROM fp_records_v1 WHERE kind='control' AND json_extract(data,'$.admission')=?",
      mapping.key,
    );
    return rows[0]!.n;
  }
  async treeIntentSchedule(cid: string, requestId?: string) {
    const rows = await this.store.db.all<{ data: string; due: number | null }>(
      "SELECT data,due FROM fp_records_v1 WHERE kind='tree-intent' AND json_extract(data,'$.nodeId')=?",
      cid,
    );
    const selected = rows.filter(
      (r) =>
        requestId === undefined ||
        (JSON.parse(r.data) as { body: { requestId: string } }).body.requestId === requestId,
    );
    return {
      count: selected.length,
      scheduled: selected.filter((r) => r.due !== null).length,
      terminal: selected.map((r) => (JSON.parse(r.data) as { terminal?: string }).terminal ?? null),
    };
  }
  async treeIntentScheduleJson(cid: string, requestId?: string) {
    return JSON.stringify(await this.treeIntentSchedule(cid, requestId));
  }
  #afterRunConversation: ConversationId | undefined;
  #afterRunRelease = Promise.withResolvers<void>();
  #afterRunAnswer = Promise.withResolvers<void>();
  #afterRunExtension: Extension | undefined;
  protected override configureRegistry(registry: Registry): void {
    const held = defineTask<{ held: true }, { phase: "hold" }, null>({
      name: "fortipi.fixture.after-run-hold",
      version: 1,
      initial: () => ({ phase: "hold" }),
      phases: {
        hold: async (_task, runtime, context) => {
          await this.#afterRunRelease.promise;
          context.abortSignal?.throwIfAborted();
          await runtime.commit(
            () => ({ status: "terminal", outcome: { status: "completed", result: null } }),
            context,
          );
        },
      },
      abort: async (_task, runtime, context) => {
        await runtime.commit(
          () => ({ status: "terminal", outcome: { status: "aborted" } }),
          context,
        );
      },
    });
    this.#afterRunExtension = {
      name: "fortipi.fixture.after-run",
      tasks: [held],
      hooks: [
        hook(GenerationTask, {
          afterRun: (_run, api) =>
            api.conversationId === this.#afterRunConversation
              ? { tasks: [hookTask(held, { held: true })] }
              : undefined,
        }),
      ],
    };
    registry.install(this.#afterRunExtension);
  }
  async holdAfterRun(cid: string): Promise<void> {
    await this.lifecycle.start();
    const harness = await this.pi.pi();
    const row = (await this.store.get<ConversationRow>("conversation", cid))!;
    const conversation = await harness.conversation(
      Number(row.piId) as ConversationId,
      BACKGROUND_CONTEXT,
    );
    if (!conversation || !this.#afterRunExtension)
      throw new Error("Fixture conversation unavailable");
    if (
      (await harness.snapshot(LiveDoc, Number(row.piId) as ConversationId, BACKGROUND_CONTEXT))?.run
    )
      throw new Error("AfterRun fixture requires the actual native conversation to be idle");
    this.#afterRunConversation = Number(row.piId) as ConversationId;
    this.#afterRunRelease = Promise.withResolvers<void>();
    this.#afterRunAnswer = Promise.withResolvers<void>();
    this.faux!.setResponses(
      Array.from({ length: 8 }, () => async () => {
        await this.#afterRunAnswer.promise;
        return fauxAssistantMessage("real-after-run-answer");
      }),
    );
    await conversation.configure(
      { extensions: { add: [this.#afterRunExtension] } },
      BACKGROUND_CONTEXT,
    );
  }
  async afterRunState(cid: string) {
    const harness = await this.pi.pi();
    const row = (await this.store.get<ConversationRow>("conversation", cid))!;
    const live = await harness.snapshot(
      LiveDoc,
      Number(row.piId) as ConversationId,
      BACKGROUND_CONTEXT,
    );
    const tasks = await harness.commit(
      (tx) => tx.scanTasks({ conversationId: Number(row.piId) as ConversationId }, 100),
      BACKGROUND_CONTEXT,
    );
    return {
      taskId: live?.run?.taskId ?? null,
      inputs: live?.run?.inputs ?? [],
      afterRun: live?.run?.afterRun ?? null,
      hookTasks: tasks.items
        .filter((t) => t.kind === "fortipi.fixture.after-run-hold")
        .map((t) => ({ id: t.id, state: t.state.status })),
    };
  }
  releaseAfterRunAnswer() {
    this.#afterRunAnswer.resolve();
  }
  async releaseAfterRun(cid: string): Promise<void> {
    this.#afterRunConversation = undefined;
    this.#afterRunRelease.resolve();
    this.#afterRunAnswer.resolve();
    const harness = await this.pi.pi();
    const row = await this.store.get<ConversationRow>("conversation", cid);
    const conversation = row
      ? await harness.conversation(Number(row.piId) as ConversationId, BACKGROUND_CONTEXT)
      : undefined;
    if (conversation && this.#afterRunExtension)
      await conversation.configure(
        { extensions: { remove: [this.#afterRunExtension] } },
        BACKGROUND_CONTEXT,
      );
  }
  private readonly processGeneration = crypto.randomUUID();
  #resultDelivery: { accepted: boolean; code?: D.ErrorCode } | undefined;
  override async receiveExecutorResult(ctx: D.AuthContext, input: D.ResultDelivery) {
    const result = await super.receiveExecutorResult(ctx, input);
    this.#resultDelivery = result.ok ? { accepted: true } : { accepted: false, code: result.code };
    return result;
  }
  #nativeCommitRelease: (() => void) | undefined;
  async holdNativeCommit() {
    const commit = this.dispatch.commitResult.bind(this.dispatch);
    const held = new Promise<void>((resolve) => {
      this.#nativeCommitRelease = resolve;
    });
    this.dispatch.commitResult = async (state) => {
      await held;
      const current = await this.jobs.state(state.job.jobId);
      if (!isTerminal(current.job)) await commit(current);
    };
  }
  async releaseNativeCommit() {
    this.#nativeCommitRelease?.();
  }
  protected faux: FauxProviderHandle | undefined;
  private diagnostic = "";
  private readonly completion: ReturnType<typeof Promise.withResolvers<void>>;
  private readonly resetCompletionResponses: () => void;
  private readonly completionModels: { entered: number; waiting: number };
  private readonly completionGate: {
    enabled: boolean;
    entered: boolean;
    released: boolean;
    replyProduced: boolean;
  };
  private readonly oldRepair = Promise.withResolvers<void>();
  private readonly newRepair = Promise.withResolvers<void>();
  private repairCalls = 0;
  private readonly lifecycleStorageEnabled: boolean;
  private lifecycleStoragePeak = 0;
  #replayHold:
    | { cid: string; entered: boolean; gate: ReturnType<typeof Promise.withResolvers<void>> }
    | undefined;
  constructor(
    ctx: DurableObjectState,
    env: Env & {
      FORTIPI_TEST_MODEL_CHUNK_BYTES?: 256;
      FORTIPI_TEST_LARGE_MODEL_CONTEXT?: true;
      FORTIPI_TEST_HOLD_AFTER_SUBMIT?: true;
      FORTIPI_TEST_LIFECYCLE_STORAGE?: true;
    },
  ) {
    const completion = Promise.withResolvers<void>();
    const completionModels = { entered: 0, waiting: 0 };
    const completionGate = {
      enabled: env.FORTIPI_TEST_HOLD_AFTER_SUBMIT === true,
      entered: false,
      released: false,
      replyProduced: false,
    };
    const faux = fauxProvider({
      provider: "cloudflare",
      models: [
        {
          id: defaultModel.modelId,
          ...(env.FORTIPI_TEST_LARGE_MODEL_CONTEXT ? { contextWindow: 2000000 } : {}),
        },
        { id: "fixture-alternate" },
      ],
      tokensPerSecond: 100000,
      // Default remains the original pinned faux12–20B shape. A separate
      // qualification explicitly requests64 faux tokens = actual256B deltas.
      ...(env.FORTIPI_TEST_MODEL_CHUNK_BYTES === 256 ? { tokenSize: { min: 64, max: 64 } } : {}),
    });
    const resetCompletionResponses = () =>
      faux.setResponses(
        Array.from({ length: 100 }, () => async (context) => {
          const last = context.messages.filter((message) => message.role === "user").at(-1);
          const content = last && typeof last.content === "string" ? last.content : "input";
          if (content === "hold-completion") {
            completionModels.entered++;
            completionModels.waiting++;
            try {
              await completion.promise;
            } finally {
              completionModels.waiting--;
            }
          }
          if (completionGate.enabled && content === "after-submit") {
            completionGate.entered = true;
            await completion.promise;
            completionGate.replyProduced = true;
          }
          const targeted = await this.store.transaction(async (tx) => {
            const arm = await this.store.get<TargetedToolArm>(
              "fixture-targeted-tool",
              "current",
              tx,
            );
            if (!arm) return null;
            const contextContains = containsString(context, arm.expectedContent);
            const next: TargetedToolArm = {
              ...arm,
              calls: arm.calls + 1,
              matched: arm.matched || contextContains,
              lastUserContains: content.includes(arm.expectedContent),
              contextContains,
              ...(contextContains && !arm.invoked ? { invoked: true } : {}),
            };
            await this.store.put("fixture-targeted-tool", "current", next, tx);
            return contextContains
              ? { kind: arm.invoked ? ("settled" as const) : ("tool" as const), arm }
              : null;
          });
          if (targeted?.kind === "tool")
            return fauxAssistantMessage(
              fauxToolCall("fortipi_dispatch", targeted.arm.argumentsValue),
              { stopReason: "toolUse" },
            );
          if (targeted?.kind === "settled") return fauxAssistantMessage("tool-settled");
          return fauxAssistantMessage(
            content === "large-answer" ? "x".repeat(102400) : `answer:${content}`,
          );
        }),
      );
    resetCompletionResponses();
    super(ctx, env, async () => {
      const models = createModels();
      models.setProvider(faux.provider);
      return { ok: true, value: models };
    });
    this.lifecycleStorageEnabled = env.FORTIPI_TEST_LIFECYCLE_STORAGE === true;
    if (this.lifecycleStorageEnabled) {
      // This local faux profile substitutes whole-admission accounting, not model metadata.
      // Its entire observed database must fit one reservation base; production bounds stay intact.
      const physicalBytes = this.store.physicalBytes.bind(this.store);
      this.store.physicalBytes = () => {
        const current = physicalBytes();
        this.lifecycleStoragePeak = Math.max(this.lifecycleStoragePeak, current);
        if (current > lifecycleStorageBytes)
          throw new Error("Synthetic lifecycle database exceeds its storage cap");
        return current;
      };
      this.store.modelGrowth = (inputBytes = 0) => lifecycleStorageBytes + inputBytes + 8192;
    }
    if (nativeExecutorFirstGate) {
      const ungatedPiStart = this.pi.onStart.bind(this.pi);
      this.pi.onStart = async (...args) => {
        const gate = await env.CONTROL_PLANE.getByName("control").fetch(
          new Request("https://control.internal/__test/native-startup-gate", {
            method: "POST",
            headers: {
              Authorization: `Bearer ${env.FORTIPI_ADMIN_TOKEN}`,
              "Content-Type": "application/json",
            },
            body: JSON.stringify({ agentId: this.agentId }),
          }),
        );
        if (!gate.ok) throw new Error("Native fixture startup arm changed");
        return ungatedPiStart(...args);
      };
    }
    this.completion = completion;
    this.resetCompletionResponses = resetCompletionResponses;
    this.completionModels = completionModels;
    this.completionGate = completionGate;
    this.faux = faux;
    const performTree = this.subagents.perform.bind(this.subagents);
    this.subagents.perform = async (intent) => {
      const hold = this.#closeReceiptHold;
      if (
        hold &&
        intent.nodeId === hold.cid &&
        intent.body.requestId === hold.requestId &&
        intent.kind === "control" &&
        "action" in intent.body &&
        intent.body.action === "close"
      ) {
        hold.key = intent.key;
        // Only the foreground response is held; the real committed close work can drain.
        await hold.release.promise;
      }
      return performTree(intent);
    };
    const applyControl = this.controls.apply.bind(this.controls);
    this.controls.apply = async (operationId) => {
      const hold = this.#ownedControlHold;
      if (hold && (hold.operationId === null || hold.operationId === operationId)) {
        const work = await this.store.get<{ admission: string; input: { operationId: string } }>(
          "control",
          operationId,
        );
        const admission = work
          ? await this.store.get<{ conversationId: string }>("admission", work.admission)
          : undefined;
        if (work?.input.operationId === "resumeTask" && admission?.conversationId === hold.cid) {
          hold.operationId = operationId;
          await hold.release.promise;
        }
      }
      return applyControl(operationId);
    };
    const finishAdmission = this.conversations.finishAdmission.bind(this.conversations);
    this.conversations.finishAdmission = async (admission) => {
      const race = this.#steerRace;
      if (
        race?.cid === admission.conversationId &&
        admission.steerExpected &&
        (race.operationId === null || race.operationId === admission.operationId)
      ) {
        race.operationId = admission.operationId;
        race.expectedTaskId = admission.steerExpected.taskId;
        race.entered = true;
        // Admission and its expected private generation are already durable;
        // only the actual native conditional commit is delayed.
        await race.commit.promise;
      }
      return finishAdmission(admission);
    };
    const replay = this.store.replay.bind(this.store);
    this.store.replay = async (cid, query) => {
      const page = await replay(cid, query),
        hold = this.#replayHold;
      if (hold?.cid === cid && !hold.entered) {
        hold.entered = true;
        await hold.gate.promise;
      }
      return page;
    };
    // Test-only barriers wrap the supported API, after its actual durable commit.
    // The supervisor kills workerd; no product fault lane or private Pi SQL exists.
    const session = this.pi.session.bind(this.pi);
    this.pi.session = (...args) => {
      const current = session(...args);
      const submit = current.submit.bind(current);
      current.submit = async (...input) => {
        await this.barrier("before-submit");
        const receipt = await submit(...input);
        await this.barrier("after-submit");
        return receipt;
      };
      return current;
    };
    const allocate = this.pi.sessions.create.bind(this.pi.sessions);
    this.pi.sessions.create = async (...args) => {
      const created = await allocate(...args);
      await this.barrier("after-create");
      return created;
    };
    const seed = this.jobs.seed.bind(this.jobs);
    this.jobs.seed = async (...args) => {
      const created = await seed(...args);
      await this.barrier("after-seed");
      return created;
    };
    const closeTree = this.subagents.closeStep.bind(this.subagents);
    this.subagents.closeStep = async (...args) => {
      await this.barrier("before-tree-close");
      return closeTree(...args);
    };
    const create = this.conversations.create.bind(this.conversations);
    this.conversations.create = async (...args) => {
      try {
        return await create(...args);
      } catch (error) {
        this.diagnostic = error instanceof Error ? (error.stack ?? error.message) : "unknown";
        throw error;
      }
    };
  }
  diagnose() {
    return this.diagnostic;
  }
  holdReplay(cid: string) {
    this.#replayHold = { cid, entered: false, gate: Promise.withResolvers<void>() };
  }
  replayHeld() {
    return this.#replayHold?.entered ?? false;
  }
  releaseReplay() {
    this.#replayHold?.gate.resolve();
    this.#replayHold = undefined;
  }
  async seedExcludedExportRecords() {
    await this.lifecycle.start();
    for (const kind of ["credential", "model-auth", "socket-authority", "admission"])
      await this.store.put(kind, `excluded_${kind}`, {
        accessToken: "synthetic-excluded-access-sentinel",
        refreshToken: "synthetic-excluded-refresh-sentinel",
        providerKey: "synthetic-excluded-provider-sentinel",
      });
  }
  async exportDataJson(auth: D.AuthContext, input: D.ExportRequest) {
    return JSON.stringify(await this.exportData(auth, input));
  }
  async physicalCeilingReachability() {
    await this.lifecycle.start();
    const sql = this.ctx.storage.sql;
    let pragma = "allowed",
      nested = "committed";
    try {
      sql.exec("PRAGMA max_page_count=32768").toArray();
    } catch (error) {
      pragma = error instanceof Error ? error.message : "rejected";
    }
    try {
      await this.ctx.storage.transaction(async () => {
        await this.store.transaction(async (tx) => {
          await this.store.put("ceiling-probe", "rollback", { bytes: "x".repeat(102400) }, tx);
        });
        throw new Error("outer rollback canary");
      });
    } catch (error) {
      nested = error instanceof Error ? error.message : "rejected";
    }
    return JSON.stringify({
      pragma,
      nested,
      rolledBack: (await this.store.get("ceiling-probe", "rollback")) === undefined,
      totalSqlBytes: sql.databaseSize,
    });
  }
  private async barrier(point: string) {
    const fault = await this.store.get<string | ProcessFault>("fixture", "fault");
    if (typeof fault === "string") {
      if (fault !== point) return;
      await this.store.transaction(async (tx) => {
        await this.store.remove("fixture", "fault", tx);
        await this.store.put("fixture", "barrier", point, tx);
      });
      await new Promise<void>((accept) => setTimeout(accept, 300000));
      return;
    }
    if (
      !fault ||
      fault.point !== point ||
      fault.agentId !== this.agentId ||
      fault.generation !== this.processGeneration
    )
      return;
    let witness: ProcessWitness | undefined;
    await this.store.transaction(async (tx) => {
      const current = await this.store.get<string | ProcessFault>("fixture", "fault", tx);
      if (
        !current ||
        typeof current === "string" ||
        current.armId !== fault.armId ||
        current.runId !== fault.runId ||
        current.agentId !== this.agentId ||
        current.point !== point ||
        current.generation !== this.processGeneration
      )
        return;
      const old = await this.store.get<string | ProcessWitness>("fixture", "barrier", tx);
      if (typeof old === "object" && old.armId === current.armId)
        throw new Error("Fixture witness already consumed");
      const rows = await tx.all<{ data: string }>(
        "SELECT data FROM fp_records_v1 WHERE kind=? ORDER BY id LIMIT ?",
        "admission",
        101,
      );
      if (rows.length > 100) throw new Error("Fixture witness admission bound");
      witness = {
        runId: current.runId,
        agentId: current.agentId,
        point: current.point,
        armId: current.armId,
        generation: current.generation,
        admissions: rows.map(({ data }) => {
          const row = JSON.parse(data) as import("../../src/agent/conversations.js").Admission;
          return {
            operationId: row.operationId,
            messageId: row.messageId,
            taskId: row.taskId,
            receipt: row.receipt ?? null,
          };
        }),
      };
      await this.store.remove("fixture", "fault", tx);
      await this.store.put("fixture", "barrier", witness, tx);
      // Negative controls deliberately cue before this actual transaction settles.
      if (current.fault) {
        this.processCue(current);
        if (current.fault === "reject") throw new Error("Rejected fixture marker transaction");
        await new Promise<void>((accept) => setTimeout(accept, 300000));
      }
    });
    if (!witness) return;
    this.processCue(witness);
    await new Promise<void>((accept) => setTimeout(accept, 300000));
  }
  private processCue(arm: ProcessArm) {
    console.log(
      `FORTIPI_PROCESS_CUE ${JSON.stringify({ runId: arm.runId, agentId: arm.agentId, point: arm.point, armId: arm.armId, generation: arm.generation })}`,
    );
  }
  override async onRequest(request: Request): Promise<Response> {
    const url = new URL(request.url);
    if (url.pathname.startsWith("/__test/")) {
      if (request.headers.get("Authorization") !== `Bearer ${this.env.FORTIPI_ADMIN_TOKEN}`)
        return new Response(null, { status: 403 });
      const action = url.pathname.slice("/__test/".length);
      if (action === "completion") {
        if (!this.completionGate.enabled) return new Response(null, { status: 404 });
        if (request.method !== "GET" && request.method !== "POST")
          return new Response(null, { status: 405 });
        if (request.method === "POST") this.releaseCompletion();
        // Memory-only witness: do not join Pi's execution line or storage queue.
        return Response.json({ ...this.completionGate, generation: this.processGeneration });
      }
      if (action === "canary") {
        if (request.method === "PUT")
          await this.store.put("fixture", "canary", await request.json());
        return Response.json((await this.store.get("fixture", "canary")) ?? null);
      }
      if (action === "fault") {
        const input: unknown = await request.json();
        if (input && typeof input === "object" && !Array.isArray(input)) {
          const value = input as Record<string, unknown>;
          if (
            !["armId,point,runId", "armId,fault,point,runId"].includes(
              Object.keys(value).sort().join(","),
            ) ||
            (value.point !== "before-submit" && value.point !== "after-submit") ||
            ![value.armId, value.runId].every(
              (id) => typeof id === "string" && /^[a-f0-9-]{36}$/.test(id),
            ) ||
            (value.fault !== undefined && value.fault !== "hold" && value.fault !== "reject")
          )
            return Response.json(null, { status: 400 });
          const arm: ProcessArm = {
            runId: value.runId as string,
            agentId: this.agentId,
            point: value.point,
            armId: value.armId as string,
            generation: this.processGeneration,
          };
          const armed = await this.store.transaction(async (tx) => {
            const fault = await this.store.get<string | ProcessFault>("fixture", "fault", tx);
            const witness = await this.store.get<string | ProcessWitness>("fixture", "barrier", tx);
            if (
              (typeof fault === "object" && fault.armId === arm.armId) ||
              (typeof witness === "object" && witness.armId === arm.armId)
            )
              return false;
            await this.store.put(
              "fixture",
              "fault",
              { ...arm, ...(value.fault ? { fault: value.fault } : {}) },
              tx,
            );
            return true;
          });
          return armed ? Response.json(arm) : Response.json(null, { status: 409 });
        }
        if (typeof input !== "string") return new Response(null, { status: 400 });
        await this.store.remove("fixture", "barrier");
        await this.store.put("fixture", "fault", input);
        return Response.json({ armed: true });
      }
      if (action === "state" || action === "barrier") {
        if (action === "barrier" && url.searchParams.has("arm")) {
          const witness = await this.store.get<string | ProcessWitness>("fixture", "barrier");
          return Response.json({
            generation: this.processGeneration,
            witness:
              typeof witness === "object" &&
              witness.armId === url.searchParams.get("arm") &&
              witness.generation === url.searchParams.get("generation")
                ? witness
                : null,
          });
        }
        const admissions = await this.store.page<
          import("../../src/agent/conversations.js").Admission
        >("admission", 100);
        const observed = async () => ({
          lifecycleStorage: await this.lifecycleStorageReport(),
          scheduledTreeIntents:
            (
              await this.store.db.get<{ n: number }>(
                "SELECT count(*) n FROM fp_records_v1 WHERE kind='tree-intent' AND due IS NOT NULL",
              )
            )?.n ?? 0,
          barrier: await this.store
            .get<string | ProcessWitness>("fixture", "barrier")
            .then((marker) => (typeof marker === "string" ? marker : (marker?.point ?? null))),
          admissions: admissions.map((row) => ({
            operationId: row.value.operationId,
            messageId: row.value.messageId,
            taskId: row.value.taskId,
            receipt: row.value.receipt ?? null,
          })),
        });
        // Observe a committed fault boundary without joining Pi's execution line.
        if (action === "barrier") return Response.json(await observed());
        const creations = await this.store.page<
          import("../../src/agent/conversations.js").CreationIntent
        >("creation", 100);
        const admissionIntents = await this.store.page<
          import("../../src/agent/conversations.js").AdmissionIntent
        >("admission-intent", 100);
        const harness = await this.pi.pi();
        const conversations = await harness.commit(
          (tx) => tx.scanConversations({ order: "ascending" }, 100),
          BACKGROUND_CONTEXT,
        );
        return Response.json({
          ...(await observed()),
          admissionIntents: admissionIntents.map(({ value }) => ({
            operationId: value.operationId,
            messageId: value.messageId,
            taskId: value.taskId,
            hasModel: !!value.model,
          })),
          creations: await Promise.all(
            creations.map(async ({ value }) => {
              const piId = value.piId ?? value.closeFound;
              const live = piId
                ? await harness.snapshot(
                    LiveDoc,
                    Number(piId) as ConversationId,
                    BACKGROUND_CONTEXT,
                  )
                : undefined;
              const tasks = piId
                ? await harness.commit(
                    (tx) => tx.scanTasks({ conversationId: Number(piId) as ConversationId }, 100),
                    BACKGROUND_CONTEXT,
                  )
                : undefined;
              return {
                conversationId: value.conversationId,
                state: value.state,
                piId: piId ?? null,
                nativeRun: live?.run?.taskId ?? null,
                nonterminalTasks:
                  tasks?.items.filter((t) => t.state.status !== "terminal").length ?? null,
              };
            }),
          ),
          piIds: conversations.items.filter((c) => !c.owner).map((c) => String(c.id)),
        });
      }
      if (action === "inspect")
        return Response.json(await this.inspectConversation(url.searchParams.get("cid") ?? ""));
      if (action === "tool") {
        await this.queueTool(await request.text());
        return Response.json({ queued: true });
      }
      if (action === "targeted-tool") {
        const input = (await request.json()) as {
          dispatch: D.JsonObject;
          content: string;
        };
        await this.queueTargetedTool(input.dispatch, input.content);
        return Response.json({ queued: true });
      }
      if (action === "targeted-state") {
        const state = await this.store.get<TargetedToolArm>("fixture-targeted-tool", "current");
        return Response.json({
          calls: state?.calls ?? 0,
          invoked: state?.invoked ?? false,
          matched: state?.matched ?? false,
          lastUserContains: state?.lastUserContains ?? false,
          contextContains: state?.contextContains ?? false,
        });
      }
      if (action === "tool-state")
        return Response.json(await this.toolState(url.searchParams.get("cid") ?? ""));
      if (action === "job-diagnostics")
        return new Response(await this.jobDiagnosticsJson(url.searchParams.get("job") ?? ""), {
          headers: { "Content-Type": "application/json" },
        });
      if (action === "repair") return Response.json(await this.runRepair());
      if (action === "growth") return Response.json(await this.growthReport());
      return new Response(null, { status: 404 });
    }
    return super.onRequest(request);
  }
  async inspectConversation(cid: string) {
    await this.lifecycle.start();
    const row = await this.store.get<ConversationRow>("conversation", cid);
    if (!row) throw new Error("Unknown test conversation");
    const page = await this.pi
      .session(row.piId)
      .entries({ order: "ascending" }, 100, BACKGROUND_CONTEXT);
    const harness = await this.pi.pi();
    const inspection = await harness.inspect(BACKGROUND_CONTEXT);
    const live = await harness.snapshot(
      LiveDoc,
      Number(row.piId) as ConversationId,
      BACKGROUND_CONTEXT,
    );
    const wake = harness.wake();
    const admissions = await this.store.page<import("../../src/agent/conversations.js").Admission>(
      "admission",
      100,
    );
    return {
      piId: row.piId,
      runState: {
        taskId: live?.run?.taskId ?? null,
        failure: live?.runFailure?.reason ?? null,
        wakeActive: wake.active,
        wakeScheduled: wake.at !== undefined,
      },
      inputStates: inspection.submissions
        .filter(
          (submission) =>
            String(submission.conversationId) === row.piId && submission.type === "input",
        )
        .map((submission) => ({
          submissionId: submission.id,
          operationId: submission.requestId ?? null,
          messageId:
            admissions.find((item) => item.value.operationId === submission.requestId)?.value
              .messageId ?? null,
          state: submission.status,
          hasEntry: submission.entry !== undefined,
        })),
      entries: page.items.map((entry) => ({
        id: entry.id,
        kind: entry.kind,
        models: (entry.model ?? []).flatMap((message) =>
          message.role === "assistant" ? [message.model] : [],
        ),
        boundedModelFailure: (entry.model ?? []).some(
          (message) =>
            message.role === "assistant" &&
            message.stopReason === "error" &&
            message.errorMessage?.startsWith("Model response exceeded a bounded service limit") ===
              true,
        ),
        assistantBytes: Math.max(
          0,
          ...(entry.model ?? [])
            .filter((message) => message.role === "assistant")
            .map((message) => new TextEncoder().encode(JSON.stringify(message)).byteLength),
        ),
        toolArgumentBytes: Math.max(
          0,
          ...(entry.model ?? []).flatMap((message) =>
            message.role === "assistant"
              ? message.content
                  .filter((block) => block.type === "toolCall")
                  .map(
                    (block) => new TextEncoder().encode(JSON.stringify(block.arguments)).byteLength,
                  )
              : [],
          ),
        ),
        text: (entry.model ?? [])
          .flatMap((message) =>
            typeof message.content === "string"
              ? [message.content]
              : message.content.filter((part) => part.type === "text").map((part) => part.text),
          )
          .join("\n"),
      })),
      modelCalls: this.faux?.state.callCount ?? 0,
      inputSubmissions:
        page.items.filter((entry) => entry.kind === "pi.user").length +
        inspection.submissions.filter(
          (submission) =>
            String(submission.conversationId) === row.piId &&
            submission.type === "input" &&
            submission.status === "queued",
        ).length,
      jobs: this.lifecycle.jobs.list().map((job) => ({ id: job.id, fn: job.fn, time: job.time })),
    };
  }
  async disposePi() {
    await this.pi.dispose();
  }
  async queueTool(
    argumentsJson: string,
    name: "fortipi_dispatch" | "fortipi_subagent" = "fortipi_dispatch",
  ) {
    await this.lifecycle.start();
    await this.pi.pi();
    if (!this.faux) throw new Error("Faux provider unavailable");
    this.faux.setResponses([
      fauxAssistantMessage(fauxToolCall(name, JSON.parse(argumentsJson) as D.JsonObject), {
        stopReason: "toolUse",
      }),
      fauxAssistantMessage("tool-settled"),
    ]);
  }
  async queueTargetedTool(argumentsValue: D.JsonObject, expectedContent: string) {
    await this.lifecycle.start();
    await this.pi.pi();
    if (!this.faux) throw new Error("Faux provider unavailable");
    if (!expectedContent || expectedContent.length > 65536)
      throw new Error("Invalid targeted tool content");
    await this.store.put("fixture-targeted-tool", "current", {
      argumentsValue,
      expectedContent,
      invoked: false,
      calls: 0,
      matched: false,
      lastUserContains: false,
      contextContains: false,
    } satisfies TargetedToolArm);
    this.resetCompletionResponses();
  }
  async failNextModel() {
    await this.lifecycle.start();
    await this.pi.pi();
    if (!this.faux) throw new Error("Faux provider unavailable");
    this.faux.setResponses([
      () => {
        throw new Error("synthetic-kept-input");
      },
      fauxAssistantMessage("resumed-without-input"),
    ]);
  }
  async queueRepeatedInvalidTools() {
    await this.lifecycle.start();
    await this.pi.pi();
    if (!this.faux) throw new Error("Faux provider unavailable");
    this.faux.setResponses(
      Array.from({ length: 8 }, () =>
        fauxAssistantMessage(fauxToolCall("fortipi_dispatch", {}), { stopReason: "toolUse" }),
      ),
    );
  }
  async queueNearLimitRounds(input?: string) {
    await this.lifecycle.start();
    await this.pi.pi();
    if (!this.faux) throw new Error("Faux provider unavailable");
    this.faux.setResponses(
      Array.from({ length: input ? 1 : 4 }, () => async () => {
        await this.completion.promise;
        const argumentsValue: Record<string, D.JsonValue> = input
          ? JSON.parse(input)
          : { padding: "a".repeat(65000) };
        const message = fauxAssistantMessage(
          [{ type: "text", text: "" }, fauxToolCall("fortipi_dispatch", argumentsValue)],
          { stopReason: "toolUse" },
        );
        const text = message.content[0];
        if (text?.type !== "text") throw new Error("Expected synthetic text block");
        // toolcall_end includes both the partial message and authoritative
        // arguments. Keep that complete EVENT within the approved256KiB bound.
        let textBytes =
          262144 -
          (input ? new TextEncoder().encode(JSON.stringify(argumentsValue)).length : 65000) -
          1024 -
          new TextEncoder().encode(JSON.stringify(message)).byteLength;
        if (input) {
          // Pinned faux text_end carries the complete text twice, before the
          // tool block starts. It can dominate toolcall_end for smaller args.
          const textEndBase = new TextEncoder().encode(
            JSON.stringify({
              type: "text_end",
              contentIndex: 0,
              content: "",
              partial: { ...message, stopReason: "pending", content: [{ type: "text", text: "" }] },
            }),
          ).length;
          textBytes = Math.min(textBytes, Math.floor((262144 - 1024 - textEndBase) / 2));
        }
        text.text = "x".repeat(textBytes);
        return message;
      }),
    );
  }
  async runPolicy(cid: string) {
    const row = await this.store.get<ConversationRow>("conversation", cid);
    if (!row) throw new Error("Unknown conversation");
    const harness = await this.pi.pi(),
      conversation = await harness.conversation(
        Number(row.piId) as import("@earendil-works/pi-durable").ConversationId,
        BACKGROUND_CONTEXT,
      );
    if (!conversation) throw new Error("Unknown Pi conversation");
    const agent = await conversation.agent(BACKGROUND_CONTEXT);
    const admissions = await this.store.page<import("../../src/agent/conversations.js").Admission>(
      "admission",
      100,
    );
    const records = [];
    for (const item of admissions.filter((item) => item.value.conversationId === cid))
      records.push(
        await harness.commit(
          (tx) => tx.submissionByRequest(conversation.id, item.value.operationId),
          BACKGROUND_CONTEXT,
        ),
      );
    return JSON.stringify({ maxTurns: agent.maxTurns, records, calls: this.faux?.state.callCount });
  }
  async toolState(cid: string) {
    const mapped = await this.store.get<ConversationRow>("conversation", cid);
    if (!mapped) throw new Error("Unknown conversation");
    const pi = await this.pi.pi();
    const tasks = await pi.commit(
      (tx) =>
        tx.scanTasks(
          {
            conversationId: Number(
              mapped.piId,
            ) as import("@earendil-works/pi-durable").ConversationId,
          },
          100,
        ),
      BACKGROUND_CONTEXT,
    );
    const jobs = await this.store.page<import("../../src/execution/jobs.js").JobState>("job", 100);
    return {
      pressures: (
        await this.store.page<{ phase: D.JobState; code: string; message: string }>(
          "job-pressure",
          100,
        )
      ).map((row) => row.value),
      tasks: tasks.items.map((task) => ({
        id: task.id,
        kind: task.kind,
        owner: task.owner ?? null,
        status: task.state.status,
      })),
      jobs: jobs
        .filter((row) => row.value.job.conversationId === cid)
        .map((row) => ({
          jobId: row.value.job.jobId,
          state: row.value.job.state,
          approvalId: row.value.approvalId ?? null,
          hasExecution: !!row.value.job.execution,
          operationId: row.value.operation.operationId,
          operationDigest: row.value.job.operationDigest,
          rootBindingId: row.value.rootBindingId ?? null,
          baseManifestHash: row.value.baseManifestHash ?? null,
          executorTransferLimits: row.value.executorTransferLimits ?? null,
        })),
    };
  }
  async toolStateJson(cid: string) {
    return JSON.stringify(await this.toolState(cid));
  }
  async freshReferenceCount(cid: string): Promise<number> {
    const row = await this.store.get<ConversationRow>("conversation", cid);
    if (!row) throw new Error("Unknown test conversation");
    const harness = await this.pi.pi(),
      document = await harness.snapshot(
        FreshJobDoc,
        Number(row.piId) as import("@earendil-works/pi-durable").ConversationId,
        BACKGROUND_CONTEXT,
      );
    return Object.keys(document?.children ?? {}).length;
  }
  async activeJobPorts(jobId: string, preserveExpiry = false) {
    const state = await this.jobs.state(jobId);
    if (!state.assignment || !state.reservation)
      throw new Error("Actual admitted assignment required");
    const auth = this.dispatch.auth(state),
      workspace = this.env.WORKSPACES.getByName(state.job.workspaceId),
      wsAuth = { ...auth, registrationId: state.reservation.registrationIds.workspace };
    const query = await this.authority.control.queryExecution(
      auth,
      await this.jobs.observationIdentity(state),
    );
    const lease =
      (await this.store.get<D.Lease>("lease-observation", jobId)) ??
      state.assignment.identity.lease;
    const renewal = await workspace.renewLease(wsAuth, {
      requestId: `pressure_${jobId}_${lease.leaseVersion}`,
      lease,
      expectedLeaseVersion: lease.leaseVersion,
      expiresAt: preserveExpiry ? lease.expiresAt : Math.min(state.deadline, Date.now() + 30000),
    });
    let delivery = "not_renewed";
    if (renewal.ok && state.assignment.identity.target.kind === "executor") {
      await this.jobs.retainLease(auth, jobId, renewal.value);
      const target = state.assignment.identity.target;
      const delivered = await this.authority.control.deliverExecutorFrame(auth, {
        executorId: target.executorId,
        generation: target.generation,
        frame: {
          type: "job.lease_update",
          requestId: `pressure_delivery_${jobId}_${renewal.value.leaseVersion}`,
          payload: {
            identity: state.assignment.identity,
            leaseVersion: renewal.value.leaseVersion,
            expiresAt: renewal.value.expiresAt,
          },
        },
      });
      delivery = delivered.ok ? "delivered" : delivered.code;
    }
    const facts = await workspace.fetch(
      new Request("https://workspace.internal/__fortipi/facts", {
        method: "POST",
        headers: { "x-fortipi-workspace-context": JSON.stringify({ auth: wsAuth }) },
        body: JSON.stringify({ recipient: { kind: "agent", id: this.agentId }, limit: 100 }),
      }),
    );
    const factBody = await facts.json<D.Outcome<D.FactPage>>();
    return JSON.stringify({
      jobId,
      identity: state.assignment.identity,
      leaseExpiresAt: lease.expiresAt,
      beforeRenewalLease: lease,
      query: query.ok ? query.value.state : query.code,
      renewal: renewal.ok ? "renewed" : renewal.code,
      renewedLease: renewal.ok ? renewal.value : null,
      delivery,
      facts: factBody.ok ? "read" : factBody.code,
    });
  }
  async leaseProjectionFacts(jobId: string) {
    const state = await this.jobs.state(jobId),
      original = state.assignment!.identity,
      effective = await this.jobs.observationIdentity(state),
      history = await this.store.get<D.Lease>(
        "lease-history",
        `${jobId}:${original.lease.leaseVersion + 1}`,
      );
    if (!history) throw new Error("Real historical Workspace renewal required");
    for (const identity of [original, effective, { ...original, lease: history }])
      await this.jobs.requireObservationIdentity(state, identity);
    const candidates: Record<string, D.ExecutionIdentity> = {
      unknownVersion: {
        ...effective,
        lease: { ...effective.lease, leaseVersion: effective.lease.leaseVersion + 10 },
      },
      changedExpiry: {
        ...effective,
        lease: { ...effective.lease, expiresAt: effective.lease.expiresAt + 1 },
      },
      changedFence: {
        ...effective,
        lease: { ...effective.lease, fence: `${effective.lease.fence}1` },
      },
      changedGeneration: {
        ...effective,
        lease: { ...effective.lease, executorGeneration: effective.lease.executorGeneration + 1 },
      },
      changedDigest: { ...effective, assignmentDigest: "0".repeat(64) },
      changedTarget: {
        ...effective,
        target: { ...effective.target, generation: effective.target.generation + 1 },
      },
    };
    const rejected: string[] = [];
    for (const [label, candidate] of Object.entries(candidates)) {
      try {
        await this.jobs.requireObservationIdentity(state, candidate);
      } catch {
        rejected.push(label);
      }
    }
    return {
      originalVersion: original.lease.leaseVersion,
      effectiveVersion: effective.lease.leaseVersion,
      historicalVersion: history.leaseVersion,
      rejected,
    };
  }
  async retainRenewalBeforeDeliveryAck(jobId: string) {
    const state = await this.jobs.state(jobId);
    if (
      !state.assignment ||
      !state.reservation ||
      state.assignment.identity.target.kind !== "executor"
    )
      throw new Error("Real native assignment required");
    const auth = this.dispatch.auth(state),
      lease =
        (await this.store.get<D.Lease>("lease-observation", jobId)) ??
        state.assignment.identity.lease;
    state.renewal = {
      requestId: `lost_renewal_${lease.leaseId}_${lease.leaseVersion}`,
      lease,
      expectedLeaseVersion: lease.leaseVersion,
      expiresAt: Math.min(state.deadline, Date.now() + 30000),
    };
    await this.dispatch.save(state);
    const renewed = unwrap(
      await this.env.WORKSPACES.getByName(state.job.workspaceId).renewLease(
        { ...auth, registrationId: state.reservation.registrationIds.workspace },
        state.renewal,
      ),
    );
    await this.jobs.retainLease(auth, jobId, renewed);
    unwrap(
      await this.authority.control.deliverExecutorFrame(auth, {
        executorId: state.assignment.identity.target.executorId,
        generation: state.assignment.identity.target.generation,
        frame: {
          type: "job.lease_update",
          requestId: state.renewal.requestId,
          payload: {
            identity: state.assignment.identity,
            leaseVersion: renewed.leaseVersion,
            expiresAt: renewed.expiresAt,
          },
        },
      }),
    );
    // This fixture cut leaves the app's pre-ACK intent, after both real owners
    // committed. It does not simulate process death or refund any authority.
    return JSON.stringify({ retained: true });
  }
  async replayRenewalReceipt(jobId: string) {
    await this.dispatch.tick(jobId);
    const state = await this.jobs.state(jobId);
    return JSON.stringify({
      pending: !!state.renewal,
      original: state.assignment!.identity.lease.leaseVersion,
      observed: (await this.store.get<D.Lease>("lease-observation", jobId))?.leaseVersion,
    });
  }
  async jobDiagnosticsJson(jobId: string) {
    const state = await this.jobs.state(jobId);
    return JSON.stringify({
      phase: state.job.state,
      resultDelivery: this.#resultDelivery ?? null,
      hasReservation: !!state.reservation,
      hasLease: !!state.assignment,
      hasLocalPreparation: !!state.localPreparation,
      hasLocalIntent: !!state.localIntent,
      receiptRetained: !!(await this.store.get("receipt", jobId)),
      nativeReceiptAck:
        (await this.store.get<{ acknowledged: boolean }>("native-receipt-ack", jobId))
          ?.acknowledged ?? null,
      completeManifestRetained: !!(
        await this.store.get<Extract<D.LocalObservation, { state: "applied" }>>(
          "local-observation",
          jobId,
        )
      )?.postManifest,
      pressure: (await this.store.get("job-pressure", jobId)) ?? null,
      repairPressure:
        (await this.store.get("repair-pressure", `terminal-notification:${jobId}`)) ?? null,
      terminalNotificationPending: !!(await this.store.get("terminal-notification", jobId)),
      now: Date.now(),
      originalLease: state.assignment?.identity.lease ?? null,
      observedLease: (await this.store.get("lease-observation", jobId)) ?? null,
      renewal: state.renewal ?? null,
    });
  }
  async nativeObservationRequest(jobId: string) {
    const state = await this.jobs.state(jobId);
    if (state.localRequest?.kind !== "prepare" || !state.localPreparation)
      throw new Error("Actual preparation required");
    const { kind: _kind, mode: _mode, expectedManifestHash: _hash, ...scope } = state.localRequest;
    return JSON.stringify({
      ...scope,
      kind: "observe",
      preparationId: state.localPreparation.preparationId,
    });
  }
  async registrationDebugInput(jobId: string) {
    const state = await this.jobs.state(jobId);
    return JSON.stringify({ auth: state.auth, identity: state.assignment?.identity });
  }
  async nativeProofMatrix(jobId: string) {
    const state = await this.jobs.state(jobId),
      observation = await this.store.get<Extract<D.LocalObservation, { state: "applied" }>>(
        "local-observation",
        jobId,
      );
    if (!observation?.postManifest) throw new Error("Actual forwarded complete manifest required");
    await nativeProof(state, observation, this.store.policy);
    const { postManifest: _manifest, ...hashOnly } = observation;
    const cases: Record<string, D.LocalObservation> = {
      hashOnly,
      wrongExecution: { ...observation, executionId: "wrong_execution" },
      wrongHash: { ...observation, postManifestHash: "0".repeat(64) },
      wrongPreparation: { ...observation, preparationId: "wrong_preparation" },
      wrongDigest: { ...observation, operationDigest: "0".repeat(64) },
      wrongManifest: { ...observation, postManifest: { version: 1, entries: [] } },
    };
    const rejected: string[] = [];
    for (const [name, value] of Object.entries(cases)) {
      try {
        await nativeProof(state, value, this.store.policy);
      } catch {
        rejected.push(name);
      }
    }
    return JSON.stringify({
      positive: true,
      rejected,
      realManifestEntries: observation.postManifest.entries.length,
    });
  }
  async terminalProofMatrix(jobId: string) {
    const state = await this.jobs.state(jobId);
    if (state.job.state !== "completed" || !state.terminalSeq || !state.job.execution)
      throw new Error("Actual completed job/event required");
    const auth = this.dispatch.auth(state),
      proof: D.JobCommitted = {
        identity: state.job.execution,
        evidence: state.job.evidence,
        terminalVersion: state.job.version,
        eventSeq: state.terminalSeq,
      };
    await this.jobs.terminalProof(auth, jobId, proof);
    const rejected: string[] = [];
    const cases: Record<string, { auth: D.AuthContext; proof: D.JobCommitted }> = {
      missingTool: {
        auth: {
          ...auth,
          grants: auth.grants.map((grant) => ({
            ...grant,
            resources: { ...grant.resources, tools: [] },
          })),
        },
        proof,
      },
      expiredContext: { auth: { ...auth, deadline: Date.now() - 1 }, proof },
      differentEvent: { auth, proof: { ...proof, eventSeq: proof.eventSeq + 1 } },
    };
    for (const [label, input] of Object.entries(cases)) {
      try {
        await this.jobs.terminalProof(input.auth, jobId, input.proof);
      } catch {
        rejected.push(label);
      }
    }
    const exact = this.store.exactEvent.bind(this.store);
    this.store.exactEvent = async (...args) => {
      const event = await exact(...args);
      await this.store.put("credential-floor", auth.credentialId, auth.generation + 1);
      return event;
    };
    try {
      await this.jobs.terminalProof(auth, jobId, proof);
    } catch {
      rejected.push("floorAfterEventAwait");
    } finally {
      this.store.exactEvent = exact;
    }
    try {
      await this.jobs.terminalProof(auth, jobId, proof);
    } catch {
      rejected.push("currentFloor");
    }
    return { positive: true, rejected };
  }
  async completionGuardMatrix(jobId: string) {
    const state = await this.jobs.state(jobId),
      result = state.job.preparedResult,
      receipt = await this.store.get<D.CommitReceipt>("receipt", jobId);
    if (!result || state.job.state !== "completed")
      throw new Error("Real completed result required");
    if (!receipt) throw new Error("Actual retained commit receipt required");
    const auth = this.dispatch.auth(state),
      input: D.ResultDelivery = {
        identity: result.identity,
        result,
        sequence: result.sequence,
        deliveryId: `guard_${jobId}`,
      };
    const duplicate = await this.jobs.savePreparedResult(auth, input);
    const rejected: string[] = [];
    const checks: Record<string, D.AuthContext> = {
      wrongRegistration: { ...auth, registrationId: "another_registration" },
      missingTool: {
        ...auth,
        grants: auth.grants.map((g) => ({ ...g, resources: { ...g.resources, tools: [] } })),
      },
      splitActions: {
        ...auth,
        grants: auth.grants.flatMap((g) => [
          { ...g, resources: { ...g.resources, actions: ["jobs.dispatch"] } },
          {
            ...g,
            grantId: `${g.grantId}_write`,
            resources: { ...g.resources, actions: ["workspace.write"] },
          },
        ]),
      },
    };
    for (const [label, context] of Object.entries(checks))
      if (!(await this.jobs.savePreparedResult(context, input)).ok) rejected.push(label);
    const finalize: D.FinalizeJob = {
      jobId,
      expectedVersion: state.job.version,
      expectedState: "completed",
      state: "completed",
      evidence: { kind: "committed", receipt },
      event: this.jobs.event(state),
    };
    const finalDuplicate = await this.jobs.finalize(auth, finalize);
    for (const operation of ["result", "finalize"] as const) {
      const expiresAt = Date.now() + 100,
        expiring = { ...auth, grants: auth.grants.map((g) => ({ ...g, expiresAt })) },
        transaction = this.store.transaction.bind(this.store);
      let entered = false;
      this.store.transaction = async (fn) => {
        this.store.transaction = transaction;
        entered = true;
        await new Promise<void>((resolve) =>
          setTimeout(resolve, Math.max(0, expiresAt - Date.now() + 1)),
        );
        return transaction(fn);
      };
      try {
        const outcome =
          operation === "result"
            ? await this.jobs.savePreparedResult(expiring, input)
            : await this.jobs.finalize(expiring, finalize);
        if (entered && !outcome.ok && outcome.code === "unauthorized")
          rejected.push(`${operation}GrantExpiredAfterAwait`);
      } finally {
        this.store.transaction = transaction;
      }
    }
    // An actual owned SQL floor lands after the initial check, ahead of the
    // queued mutation. Restore this deliberate test fault after observing it.
    const floor = await this.store.get<number>("credential-floor", auth.credentialId),
      transaction = this.store.transaction.bind(this.store);
    this.store.transaction = async (fn) => {
      this.store.transaction = transaction;
      await this.store.put("credential-floor", auth.credentialId, auth.generation + 1);
      return transaction(fn);
    };
    try {
      const guarded = await this.jobs.savePreparedResult(auth, input);
      if (!guarded.ok && guarded.code === "unauthorized") rejected.push("floorAfterAwait");
    } finally {
      this.store.transaction = transaction;
      if (floor === undefined) await this.store.remove("credential-floor", auth.credentialId);
      else await this.store.put("credential-floor", auth.credentialId, floor);
    }
    return {
      duplicate: duplicate.ok,
      finalDuplicate: finalDuplicate.ok,
      rejected,
      versionUnchanged: (await this.jobs.state(jobId)).job.version === state.job.version,
    };
  }
  async commitNativeAndLoseReply(jobId: string, observationJson: string) {
    try {
      const state = await this.jobs.state(jobId),
        known = await nativeContext(state),
        verified = await nativeProof(state, JSON.parse(observationJson), this.store.policy);
      if (!verified.manifest || !state.reservation)
        throw new Error("Actual complete changed manifest required");
      const digest = await commitDigest({
        commitId: known.intent.commitId,
        operationId: state.operation.operationId,
        jobId,
        workspaceId: state.job.workspaceId,
        baseRevision: state.job.baseRevision,
        manifestHash: verified.observation.postManifestHash,
        leaseIdentity: known.identity.lease,
        storage: {
          kind: "local",
          preparationId: known.prepared.preparationId,
          observationSeq: verified.observation.observationSeq,
          preManifestHash: known.intent.preManifestHash,
          postManifestHash: verified.observation.postManifestHash,
        },
      });
      await this.store.put("native-commit-intent", jobId, {
        workspaceId: state.job.workspaceId,
        commitId: known.intent.commitId,
        commitDigest: digest,
      });
      const receipt = unwrap(
        await this.env.WORKSPACES.getByName(state.job.workspaceId).commitLocal(
          {
            ...this.dispatch.auth(state),
            registrationId: state.reservation.registrationIds.workspace,
          },
          { intent: known.intent, observation: verified.observation, manifest: verified.manifest },
        ),
      );
      if (await this.store.get("receipt", jobId))
        throw new Error("Lost-reply setup must not cache an Agent receipt");
      if (receipt.providerKind !== "local") throw new Error("Actual local receipt required");
      return JSON.stringify({
        commitId: receipt.commitId,
        commitDigest: receipt.commitDigest,
        manifestHash: receipt.manifestHash,
        observationSeq: receipt.observationSeq,
      });
    } catch (error) {
      return JSON.stringify({
        error: error instanceof Error ? error.message : "Native receipt setup failed",
      });
    }
  }
  async finishKnownReceiptWithoutObservation(jobId: string) {
    let observeCalls = 0;
    try {
      const original = this.authority.control;
      const control: ControlPort = {
        bindTreeNode: (ctx, input) => original.bindTreeNode(ctx, input),
        deriveTreeAuthority: (ctx, input) => original.deriveTreeAuthority(ctx, input),
        bindTreeOperation: (ctx, input) => original.bindTreeOperation(ctx, input),
        fetch: (request) => original.fetch(request),
        toolTopology: (ctx, input) => original.toolTopology(ctx, input),
        authorize: (input) => original.authorize(input),
        reserveCapacity: (ctx, input) => original.reserveCapacity(ctx, input),
        settleCapacity: (ctx, input) => original.settleCapacity(ctx, input),
        reserveTarget: (ctx, input) => original.reserveTarget(ctx, input),
        registerAuthorityRecipient: (ctx, input) => original.registerAuthorityRecipient(ctx, input),
        recordDispatchIntent: (ctx, input) => original.recordDispatchIntent(ctx, input),
        assignOnce: (ctx, input) => original.assignOnce(ctx, input),
        queryExecution: (ctx, input) => original.queryExecution(ctx, input),
        cancelExecution: (ctx, input) => original.cancelExecution(ctx, input),
        deliverExecutorFrame: (ctx, input) => original.deliverExecutorFrame(ctx, input),
        resolveExecutorGeneration: (ctx, input) => original.resolveExecutorGeneration(ctx, input),
        requestLocalWorkspace: async (ctx, input) => {
          if (input.kind === "observe") {
            observeCalls++;
            throw new Error("Fresh observation deliberately unavailable");
          }
          return original.requestLocalWorkspace(ctx, input);
        },
      };
      const jobs = new Jobs(this.store, new Authority(this.store, control, this.agentId));
      const dispatch = new Dispatch(jobs, this.env);
      await dispatch.commitResult(await jobs.state(jobId));
      const state = await jobs.state(jobId);
      return JSON.stringify({
        observeCalls,
        state: state.job.state,
        eventSeq: state.terminalSeq ?? null,
        receiptRetained: !!(await this.store.get("receipt", jobId)),
        notificationPending: !!(await this.store.get("terminal-notification", jobId)),
      });
    } catch (error) {
      const state = await this.jobs.state(jobId);
      return JSON.stringify({
        observeCalls,
        error: error instanceof Error ? error.message : "Known receipt closure failed",
        state: state.job.state,
        eventSeq: state.terminalSeq ?? null,
        receiptRetained: !!(await this.store.get("receipt", jobId)),
        notificationPending: !!(await this.store.get("terminal-notification", jobId)),
      });
    }
  }
  async interruptForReconciliation(jobId: string) {
    await this.jobs.interrupt(jobId, "Actual result committed after the Pi caller lost certainty");
    return this.jobs.public((await this.jobs.state(jobId)).job);
  }
  async reconciliationFacts(operationId: string) {
    const row = await this.store.get<{
      originalDisposition: string;
      piOutcomePreserved: boolean;
      verified?: unknown;
    }>("reconciled", operationId);
    return {
      applied: !!row,
      originalDisposition: row?.originalDisposition,
      piOutcomePreserved: row?.piOutcomePreserved,
      evidenceRetained: !!row?.verified,
    };
  }
  async inspectionJson(cid: string) {
    return JSON.stringify(await this.inspectConversation(cid));
  }
  async armCompletionModels() {
    await this.lifecycle.start();
    await this.pi.pi();
    if (this.completionGate.released || this.completionModels.waiting !== 0)
      throw new Error("Fixture completion gate cannot be rearmed");
    this.completionModels.entered = 0;
    this.resetCompletionResponses();
  }
  completionModelStateJson() {
    return JSON.stringify({
      ...this.completionModels,
      released: this.completionGate.released,
    });
  }
  releaseCompletion() {
    this.completionGate.released = true;
    this.completion.resolve();
  }
  async runRepair() {
    const tree = await this.subagents.drain({ maxItems: 4, deadline: Date.now() + 10000 });
    const projection = await this.projection.drain({
      maxItems: 16 - tree.processed,
      deadline: Date.now() + 10000,
    });
    return {
      processed: tree.processed + projection.processed,
      remaining: tree.remaining || projection.remaining,
    };
  }
  async storageReport() {
    await this.lifecycle.start();
    return JSON.stringify({
      bytes: this.store.physicalBytes(),
      objectBytes: this.store.policy.bounds.objectBytes,
      headroomFraction: this.store.policy.bounds.headroomFraction,
    });
  }
  async lifecycleStorageReport() {
    await this.lifecycle.start();
    const current = this.store.physicalBytes();
    return {
      enabled: this.lifecycleStorageEnabled,
      cap: this.lifecycleStorageEnabled ? lifecycleStorageBytes : null,
      peak: this.lifecycleStorageEnabled ? this.lifecycleStoragePeak : null,
      current,
      reservationBase: this.lifecycleStorageEnabled ? lifecycleStorageBytes : null,
    };
  }
  async sampleOracle(auth: D.AuthContext, completedReservationId: string) {
    await this.lifecycle.start();
    return JSON.stringify(
      await samplingOracle(
        this.store,
        this.authority,
        await this.pi.pi(),
        auth,
        completedReservationId,
      ),
    );
  }
  async physicalSample(auth: D.AuthContext, conversationId?: string, action?: string) {
    await this.lifecycle.start();
    await this.authority.physical.beforeGrowth(
      auth,
      scope({
        agentIds: [this.agentId],
        conversationIds: conversationId ? [conversationId] : [],
        actions: [action ?? (conversationId ? "messages.submit" : "conversations.create")],
      }),
    );
    return JSON.stringify(await this.store.get("meta", "storage-report"));
  }
  async lastPhysicalSample() {
    return JSON.stringify(await this.store.get("meta", "storage-report"));
  }
  async growthReport() {
    await this.lifecycle.start();
    return this.store.transaction(async (tx) => ({
      pending: await this.store.pendingGrowth(tx),
      claims: (
        await tx.all<{ data: string }>(
          "SELECT data FROM fp_records_v1 WHERE kind='growth-claim' ORDER BY id LIMIT 100",
        )
      ).map(
        (row) =>
          JSON.parse(row.data) as { operationId: string; bytes: number; reservationId?: string },
      ),
      rejections: (
        await tx.all<{ data: string }>(
          "SELECT data FROM fp_records_v1 WHERE kind='admission-rejected' ORDER BY id LIMIT 100",
        )
      ).map(
        (row) =>
          JSON.parse(row.data) as {
            operationId: string;
            acknowledged: boolean;
            reclaimed: boolean;
          },
      ),
    }));
  }
  socketReport() {
    return JSON.stringify(
      this.ctx.getWebSockets().map((socket) => {
        const attachment: unknown = socket.deserializeAttachment();
        const encoded = JSON.stringify(attachment);
        return {
          bytes: new TextEncoder().encode(encoded).length,
          containsGrants: encoded.includes('"grants"'),
          containsTicket: encoded.includes("ticket="),
          attachment,
        };
      }),
    );
  }
  async fillStorageHeadroom() {
    await this.lifecycle.start();
    const threshold = Math.floor(
      this.store.policy.bounds.objectBytes * (1 - this.store.policy.bounds.headroomFraction),
    );
    const padding = "x".repeat(1048576);
    let writes = 0;
    while (this.store.physicalBytes() < threshold && writes < 8) {
      await this.store.put("fixture-fill", crypto.randomUUID(), { padding });
      writes++;
    }
    return this.storageReport();
  }
  async admissionStatus() {
    const rows = await this.store.page<import("../../src/agent/conversations.js").Admission>(
      "admission",
      10,
    );
    return rows.map((row) => ({
      state: row.value.state,
      reservationId: row.value.capacity.reservationId,
      receipt: row.value.receipt ?? null,
    }));
  }
  private startupAdmissionArm: (() => Promise<void>) | undefined;
  async setAdmissionSchedulingUnavailable(unavailable: boolean) {
    if (unavailable) {
      if (this.startupAdmissionArm) throw new Error("Admission fixture already active");
      this.startupAdmissionArm = this.recovery.arm.bind(this.recovery);
      this.recovery.arm = async () => {
        throw new Error("Fixture scheduling unavailable");
      };
    } else if (this.startupAdmissionArm) {
      this.recovery.arm = this.startupAdmissionArm;
      this.startupAdmissionArm = undefined;
    }
  }
  async runAdmissionStartupDiscovery() {
    await this.onStart();
  }
  async admissionStartupSnapshotJson(cid: string) {
    return JSON.stringify(
      await this.store.transaction(async (tx) => {
        const rows = await tx.all<{ kind: string; id: string; data: string; due: number | null }>(
          "SELECT kind,id,data,due FROM fp_records_v1 WHERE kind IN ('admission-intent','admission','growth-claim') ORDER BY kind,id LIMIT 100",
        );
        const events = await tx.all<{ source: string; data: string }>(
          "SELECT source,data FROM fp_events_v1 WHERE conversation=? ORDER BY seq LIMIT 100",
          cid,
        );
        return {
          repair: (await this.store.get("meta", "repair", tx)) ?? null,
          jobs: this.lifecycle.jobs.list().map((job) => ({ id: job.id, fn: job.fn })),
          due: await tx.all(
            "SELECT kind,id FROM fp_records_v1 WHERE due<=? ORDER BY kind,id LIMIT 100",
            Date.now(),
          ),
          intents: rows
            .filter((row) => row.kind === "admission-intent")
            .map((row) => {
              const value = JSON.parse(row.data);
              return {
                key: row.id,
                operationId: value.operationId,
                messageId: value.messageId,
                taskId: value.taskId,
                growthBytes: value.growthBytes,
              };
            }),
          admissions: rows
            .filter((row) => row.kind === "admission")
            .map((row) => {
              const value = JSON.parse(row.data);
              return {
                operationId: value.operationId,
                messageId: value.messageId,
                taskId: value.taskId,
                receipt: value.receipt ?? null,
              };
            }),
          claims: rows
            .filter((row) => row.kind === "growth-claim")
            .map((row) => JSON.parse(row.data)),
          pendingGrowth: await this.store.pendingGrowth(tx),
          events: events.map((row) => ({ source: row.source, ...JSON.parse(row.data) })),
          modelCalls: this.faux?.state.callCount ?? 0,
        };
      }),
    );
  }
  async beginRepairProbe() {
    await this.lifecycle.start();
    this.projection.drain = async () => {
      this.repairCalls++;
      await (this.repairCalls === 1 ? this.oldRepair : this.newRepair).promise;
      return { processed: 1, remaining: true, nextWakeAt: Date.now() + 30000 };
    };
    await this.recovery.arm();
  }
  async driveRepairProbe() {
    await this.lifecycle.alarm();
  }
  async supersedeRepairProbe() {
    await this.recovery.arm();
  }
  releaseRepairProbe(which: "old" | "new") {
    (which === "old" ? this.oldRepair : this.newRepair).resolve();
  }
  async repairProbeJson() {
    return JSON.stringify({
      calls: this.repairCalls,
      state: await this.store.get("meta", "repair"),
      jobs: this.lifecycle.jobs
        .list()
        .filter((job) => job.fn === "fortipi.repair")
        .map((job) => ({ id: job.id, time: job.time })),
    });
  }
  async modelSelectionProbeJson(payload: string) {
    const input = JSON.parse(payload) as { auth: D.AuthContext; body: string; status: number };
    let calls = 0,
      canonical = false;
    const model = await configuredModel(
      {
        fetch: async (request) => {
          calls++;
          canonical =
            request.url === "https://control.internal/internal/agents/agent/model" &&
            request.method === "GET" &&
            request.headers.get("X-Fortipi-Context") === JSON.stringify(input.auth) &&
            !request.headers.has("Authorization");
          return new Response(input.body, {
            status: input.status,
            headers: { "Cache-Control": "no-store" },
          });
        },
      },
      "agent",
      input.auth,
    );
    return JSON.stringify({ model, calls, canonical });
  }
}
export default {
  fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === "/__test/ping") return new Response("ready");
    if (
      [
        "/__test/dispatch-trace",
        "/__test/native-startup-gate",
        "/__test/native-query-gate",
      ].includes(url.pathname)
    )
      return env.CONTROL_PLANE.getByName("control").fetch(request);
    const match =
      /^\/__test\/agents\/([A-Za-z0-9_-]+)\/(canary|fault|state|barrier|inspect|tool|targeted-tool|targeted-state|tool-state|job-diagnostics|repair|growth|completion)$/.exec(
        url.pathname,
      );
    if (match) {
      url.pathname = `/__test/${match[2]}`;
      return env.AGENT_SESSIONS.getByName(match[1]!).fetch(new Request(url, request));
    }
    return routeRequest(request, env);
  },
} satisfies ExportedHandler<Env>;
