import { validateBrowserOrigin } from "fortipi-contract";
import type * as D from "../boundary/dto.js";
import { contains, emptyScope, requireGrant } from "./authorization.js";
import { valid } from "./directory.js";
import type { Identities } from "./identity.js";
import { check, hash, id, json, next, ref, type Store, same } from "./store.js";
import { bindTreeProofRegistration, deriveTreeAuthority } from "./tree-authority.js";

interface Ticket {
  identity: D.SocketIdentity;
  audience: D.TicketInput["audience"];
  used: boolean;
  expiresAt: number;
}
export interface ExecutorState {
  generation: number;
  epoch: number;
  status: string;
  ledger?: { kind: "unbound" } | { kind: "bound"; ledgerId: string; ledgerInstanceId: string };
  description?: D.ExecutorDescription;
  credentialId?: string;
}
/** Missing enrollment metadata is legacy unknown, never evidence of a fresh generation. */
export function requireExecutorInstance(
  state: ExecutorState | undefined,
  executor: NonNullable<D.SocketIdentity["executor"]>,
  allowUnbound = false,
): asserts state is ExecutorState {
  check(
    state && state.status !== "revoked" && state.generation === executor.generation,
    "conflict",
    "Executor revoked or generation changed",
  );
  check(
    valid("common", "Id", executor.ledgerId) &&
      valid("common", "Id", executor.ledgerInstanceId) &&
      ((allowUnbound && state.ledger?.kind === "unbound") ||
        (state.ledger?.kind === "bound" &&
          state.ledger.ledgerId === executor.ledgerId &&
          state.ledger.ledgerInstanceId === executor.ledgerInstanceId)),
    "conflict",
    "Executor retained ledger instance mismatch; explicit recovery required",
  );
}
export function requireExecutorScope(
  ctx: D.AuthContext,
  resources: D.ResourceScope,
  executorId: string,
): void {
  requireGrant(ctx, "tickets.mint", resources);
  requireGrant(ctx, "executors.register", { ...emptyScope(), executorIds: [executorId] });
}
export class Tickets {
  readonly store: Store;
  readonly identities: Identities;
  constructor(store: Store, identities: Identities) {
    this.store = store;
    this.identities = identities;
  }
  private clientAgent(resources: D.ResourceScope): string {
    const agentId = resources.agentIds[0];
    check(
      resources.agentIds.length === 1 && agentId !== undefined && valid("common", "Id", agentId),
      "invalid_request",
      "Client stream requires one concrete agent",
    );
    return agentId;
  }
  register(ctx: D.AuthContext, input: D.AuthorityRecipientRequest): D.AuthorityRegistration {
    check(
      input.treeProofId === undefined || input.treeProofId === ctx.treeProofId,
      "unauthorized",
      "Registration tree proof changed",
    );
    if (ctx.treeProofId) input = { ...input, treeProofId: ctx.treeProofId };
    return this.store.tx(() => {
      this.identities.current(ctx);
      check(same(ref(ctx), input.credential), "unauthorized", "Authority credential mismatch");
      check(
        (input.recipient.kind === "agent"
          ? input.resources.agentIds
          : input.resources.workspaceIds
        ).includes(input.recipient.id),
        "unauthorized",
        "Recipient is outside registered resource scope",
      );
      check(
        ctx.grants.some(
          (g) =>
            (g.expiresAt === undefined || g.expiresAt > Date.now()) &&
            contains(g.resources, input.resources),
        ),
        "unauthorized",
        "Authority exceeds grant",
      );
      if (input.executor) {
        check(
          input.resources.executorIds.includes(input.executor.executorId),
          "unauthorized",
          "Executor is outside registered resource scope",
        );
        const e = this.store.get<ExecutorState>("executor", input.executor.executorId);
        check(
          e && e.status !== "revoked" && e.generation === input.executor.generation,
          "conflict",
          "Executor generation changed",
        );
      }
      const stableKey = json(input);
      const old = this.store.get<D.AuthorityRegistration>("registration_key", stableKey);
      if (old) return old;
      const registrationId = id();
      const record = { ...input, registrationId };
      this.store.put(
        "recipient",
        registrationId,
        record,
        `credential:${ctx.credentialId}`,
        `${input.recipient.kind}:${input.recipient.id}`,
      );
      if (input.executor)
        this.store.put(
          "executor_recipient",
          registrationId,
          record,
          `executor:${input.executor.executorId}`,
          `${input.recipient.kind}:${input.recipient.id}`,
        );
      this.store.put("registration_key", stableKey, record);
      return record;
    });
  }
  async mint(ctx: D.AuthContext, input: D.TicketInput, origin?: string): Promise<D.TicketReceipt> {
    this.identities.current(ctx);
    requireGrant(ctx, "tickets.mint");
    if (input.audience === "client-stream") ctx = this.treeContext(ctx, input.resources);
    check(
      ctx.grants.some(
        (g) =>
          (g.expiresAt === undefined || g.expiresAt > Date.now()) &&
          contains(g.resources, input.resources),
      ),
      "unauthorized",
      "Ticket scope exceeds grant",
    );
    if (input.originMode.kind === "browser") {
      validateBrowserOrigin(input.originMode.value);
      check(origin === input.originMode.value, "unauthorized", "Origin mismatch");
    } else check(origin === undefined, "unauthorized", "Native ticket must omit Origin");
    const ttl = input.ttlMs ?? 30000;
    check(
      Number.isSafeInteger(ttl) && ttl > 0 && ttl <= 60000,
      "invalid_request",
      "Invalid ticket TTL",
    );
    if (input.audience === "executor-session") {
      const c = this.identities.current(ctx);
      check(
        c.role === "executor" && c.executorId === input.executor.executorId,
        "unauthorized",
        "Executor ticket identity mismatch",
      );
      requireExecutorScope(ctx, input.resources, input.executor.executorId);
      requireExecutorInstance(
        this.store.get<ExecutorState>("executor", input.executor.executorId),
        input.executor,
        true,
      );
    } else {
      check(ctx.role !== "executor", "unauthorized", "Executor cannot acquire client stream");
      this.clientAgent(input.resources);
    }
    const token = Array.from(crypto.getRandomValues(new Uint8Array(32)), (x) =>
      x.toString(16).padStart(2, "0"),
    ).join("");
    const digest = await hash(token);
    const scopeGrant = ctx.grants.find(
      (g) =>
        (g.expiresAt === undefined || g.expiresAt > Date.now()) &&
        contains(g.resources, input.resources),
    );
    check(scopeGrant, "unauthorized", "Ticket scope expired");
    const authorityExpiresAt = Math.min(
      ctx.credentialExpiresAt ?? Number.MAX_SAFE_INTEGER,
      scopeGrant.expiresAt ?? Number.MAX_SAFE_INTEGER,
    );
    const expiresAt = Math.min(Date.now() + ttl, authorityExpiresAt);
    const identity: D.SocketIdentity = {
      ...ref(ctx),
      deploymentId: ctx.deploymentId,
      principalId: ctx.principalId,
      role: ctx.role,
      resources: input.resources,
      originMode: input.originMode,
      registrationId: "pending",
      expiresAt: authorityExpiresAt,
      ...(input.audience === "executor-session" ? { executor: input.executor } : {}),
    };
    await this.store.arm(expiresAt);
    this.store.tx(() => {
      const current = this.identities.current(ctx);
      if (input.audience === "executor-session") {
        check(
          current.role === "executor" && current.executorId === input.executor.executorId,
          "unauthorized",
          "Executor ticket identity mismatch",
        );
        requireExecutorScope(ctx, input.resources, input.executor.executorId);
        requireExecutorInstance(
          this.store.get<ExecutorState>("executor", input.executor.executorId),
          input.executor,
          true,
        );
      }
      check(Date.now() < expiresAt, "unauthenticated", "Ticket scope expired");
      this.store.put(
        "ticket",
        digest,
        { identity, audience: input.audience, used: false, expiresAt } satisfies Ticket,
        "",
        "",
        expiresAt,
      );
    });
    return {
      ticket: token,
      audience: input.audience,
      expiresAt,
      identity: {
        deploymentId: ctx.deploymentId,
        principalId: ctx.principalId,
        role: ctx.role,
        credential: ref(ctx),
        credentialExpiresAt: ctx.credentialExpiresAt,
      },
    };
  }
  async consume(input: D.TicketRedemption): Promise<D.SocketIdentity> {
    const [identity] = await this.redeem(input, input.destination);
    return identity;
  }
  async consumeStream(
    ticket: string,
    origin: D.TicketRedemption["origin"],
  ): Promise<[D.SocketIdentity, D.AuthContext]> {
    return this.redeem({
      ticket,
      deploymentId: this.identities.deploymentId,
      audience: "client-stream",
      origin,
    });
  }
  private async redeem(
    input: Omit<D.TicketRedemption, "destination">,
    destination?: D.TicketRedemption["destination"],
  ): Promise<[D.SocketIdentity, D.AuthContext]> {
    check(
      input.ticket.length === 64 && input.deploymentId === this.identities.deploymentId,
      "unauthenticated",
      "Invalid ticket",
    );
    const digest = await hash(input.ticket);
    return this.store.tx(() => {
      const t = this.store.get<Ticket>("ticket", digest);
      check(t && !t.used && Date.now() < t.expiresAt, "unauthenticated", "Ticket expired or spent");
      check(
        t.audience === input.audience && same(t.identity.originMode, input.origin),
        "unauthorized",
        "Ticket audience or origin mismatch",
      );
      const c = this.store.get<import("./identity.js").CredentialRecord>(
        "credential",
        t.identity.credentialId,
      );
      check(c, "unauthenticated", "Invalid credential");
      let ctx: D.AuthContext = {
        credentialId: t.identity.credentialId,
        generation: t.identity.generation,
        grantVersion: t.identity.grantVersion,
        deploymentId: t.identity.deploymentId,
        principalId: t.identity.principalId,
        role: t.identity.role,
        grants: c.grants,
        requestId: id(),
        authenticatedAt: Date.now(),
        credentialExpiresAt: c.expiresAt,
        deadline: Math.min(Date.now() + 30000, t.identity.expiresAt),
      };
      this.identities.current(ctx);
      let registrationId: string;
      if (input.audience === "client-stream") {
        check(ctx.role !== "executor", "unauthorized", "Executor cannot acquire client stream");
        const agentId = this.clientAgent(t.identity.resources);
        ctx = this.treeContext(ctx, t.identity.resources);
        check(
          destination === undefined || (destination.kind === "agent" && destination.id === agentId),
          "unauthorized",
          "Ticket destination mismatch",
        );
        registrationId = this.register(ctx, {
          credential: ref(ctx),
          recipient: { kind: "agent", id: agentId },
          resources: t.identity.resources,
        }).registrationId;
      } else {
        check(
          destination?.kind === "control" && t.identity.executor,
          "unauthorized",
          "Ticket destination mismatch",
        );
        check(
          c.role === "executor" && c.executorId === t.identity.executor.executorId,
          "unauthorized",
          "Executor ticket identity mismatch",
        );
        requireExecutorScope(ctx, t.identity.resources, t.identity.executor.executorId);
        requireExecutorInstance(
          this.store.get<ExecutorState>("executor", t.identity.executor.executorId),
          t.identity.executor,
          true,
        );
        registrationId = id();
      }
      const identity = { ...t.identity, registrationId };
      this.store.put("ticket", digest, { ...t, identity, used: true }, "", "", t.expiresAt);
      return [identity, { ...ctx, registrationId }];
    });
  }
  epoch(executorId: string): number {
    const e = this.store.get<ExecutorState>("executor", executorId);
    check(e, "not_found", "Executor not registered");
    return next(e.epoch);
  }
  private treeContext(ctx: D.AuthContext, resources: D.ResourceScope): D.AuthContext {
    if (resources.agentIds.length !== 1 || resources.conversationIds.length !== 1) return ctx;
    const agentId = resources.agentIds[0]!,
      nodeId = resources.conversationIds[0]!;
    const actions = resources.actions;
    const purpose: D.TreePurpose = actions.every((a) =>
      /^(events\.|trees\.read|conversations\.read|tasks\.read|jobs\.read|approvals\.read)/.test(a),
    )
      ? "read"
      : "input";
    const derived = deriveTreeAuthority(this.store, this.identities.current(ctx, true), ctx, {
      agentId,
      nodeId,
      resources,
      purpose,
    });
    if (!derived.treeProofId) return derived;
    const registration = this.register(derived, {
      credential: ref(ctx),
      recipient: { kind: "agent", id: agentId },
      resources,
    });
    return bindTreeProofRegistration(this.store, derived, registration.registrationId);
  }
}
