import { writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import type {
  ConnectionStatus,
  CursorScope,
  Subscription,
  TreeCommand,
  TreeIntent,
  TreeNode,
  TreePendingRequest,
  TreeReceipt,
  TreeReply,
  TreeSession,
  TreeSnapshot,
  TreeStreamAction,
} from "fortipi-client/node";
import {
  cursorScopeKey,
  type FortiPiClient,
  FortiPiError,
  TreeCommandError,
} from "fortipi-client/node";
import type {
  AdmissionReceipt,
  Agent,
  Approval,
  Conversation,
  InfrastructurePressure,
  Job,
  MessageSubmit,
  ReconcileInput,
  TaskResume,
  TicketIdentity,
  WorkspaceTransaction,
} from "fortipi-contract";
import { canonicalJson } from "fortipi-contract";
import { treeReadPermissions } from "./keys.js";
import {
  type TreeRecoveryState,
  type TreeStateStore,
  type TreeStoredIntent,
  validTreeRecoveryState,
} from "./profiles.js";
import { Projection, TreeProjection } from "./projection.js";

export interface ControllerOptions {
  treeState?: TreeStateStore;
}
async function hashText(value: string): Promise<string> {
  const bytes = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return Array.from(new Uint8Array(bytes), (byte) => byte.toString(16).padStart(2, "0")).join("");
}

export type View =
  | "conversation"
  | "agents"
  | "conversations"
  | "task"
  | "approvals"
  | "reconcile"
  | "workspace"
  | "ids"
  | "help"
  | "profiles"
  | "tree"
  | "tree-prompts"
  | "tree-intents";
export interface Choice {
  id: string;
  title: string;
}
export class Controller {
  client: FortiPiClient;
  projection = new Projection();
  readonly tree = new TreeProjection();
  readonly treeIntents = new Map<string, TreeStoredIntent>();
  treeConnection: ConnectionStatus = "offline";
  treeActions: readonly TreeStreamAction[] = treeReadPermissions;
  treeRoots: string[] = [];
  connection: ConnectionStatus = "offline";
  view: View = "conversation";
  choices: Choice[] = [];
  agentId: string | undefined;
  conversationId: string | undefined;
  composer = "";
  detail = "";
  notice = "";
  searchProgress = "";
  private searchQuery = "";
  nextPageToken: string | undefined;
  pressure: InfrastructurePressure | undefined;
  ticketIdentity: TicketIdentity | undefined;
  private cursorScope: CursorScope | undefined;
  selectedApproval: Approval | undefined;
  selectedJob: Job | undefined;
  private selection = new AbortController();
  private live = new AbortController();
  private connectionEpoch = 0;
  private browsing = new AbortController();
  private generation = 0;
  private subscription: Subscription | undefined;
  private pending:
    | { conversationId: string; kind: "send" | "steer"; body: MessageSubmit }
    | undefined;
  private readonly listeners = new Set<() => void>();
  private treeSession: TreeSession | undefined;
  private treeEpoch = 0;
  private treeAuthorityEpoch = 0;
  private treeAgent: string | undefined;
  private treeIdentity: TicketIdentity | undefined;
  private readonly treeCheckpoints = new Map<string, Projection>();
  private readonly treeCursors = new Map<string, number>();
  private readonly treeScopes = new Map<string, CursorScope>();
  private readonly treeCommands = new Map<string, TreeCommand>();
  private treeStore: TreeStateStore | undefined;
  private treeSaved: readonly TreeRecoveryState[] = [];
  private treeWrites = Promise.resolve();
  private selectedTreeRequest: TreePendingRequest | undefined;
  private selectedTreeApproval: Approval | undefined;
  private treeClosePreview:
    | {
        node: TreeNode;
        session: TreeSession;
        intent: TreeIntent;
        epoch: number;
        authority: number;
        scopeKey: string;
      }
    | undefined;
  constructor(client: FortiPiClient, options: ControllerOptions = {}) {
    this.client = client;
    this.treeStore = options.treeState;
  }
  listen(listener: () => void): () => void {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }
  changed(): void {
    for (const listener of this.listeners) listener();
  }
  report(error: unknown): void {
    const issue = error instanceof FortiPiError ? error : new FortiPiError("action_failed");
    this.notice = `${issue.code}${issue.requestId ? ` request ${issue.requestId}` : ""}${issue.details?.reason ? ` (${issue.details.reason})` : ""}`;
    if (
      issue.code === "unauthenticated" ||
      issue.code === "invalid_application_credential" ||
      issue.code === "invalid_credential_file"
    )
      this.notice +=
        "; select a profile or replace its protected application credential through operator tooling";
    if (issue.code === "unauthorized")
      this.notice += "; this application credential lacks the requested grant";
    if (issue.details?.setup) this.notice += `; operator setup: ${issue.details.setup}`;
    this.pressure = issue.details?.pressure;
    this.changed();
  }
  private resetSelection(): number {
    this.live.abort();
    this.connectionEpoch++;
    this.subscription?.close();
    this.subscription = undefined;
    this.selection.abort();
    this.selection = new AbortController();
    this.browsing.abort();
    this.browsing = new AbortController();
    this.generation++;
    return this.generation;
  }
  changeClient(client: FortiPiClient): void {
    this.stopTrees();
    this.tree.clear();
    this.treeIntents.clear();
    this.treeCommands.clear();
    this.treeCheckpoints.clear();
    this.treeScopes.clear();
    this.treeCursors.clear();
    this.treeRoots = [];
    this.treeAgent = undefined;
    this.treeIdentity = undefined;
    this.selectedTreeRequest = undefined;
    this.selectedTreeApproval = undefined;
    this.treeSaved = [];
    this.treeActions = treeReadPermissions;
    this.resetSelection();
    this.client = client;
    this.projection = new Projection();
    this.pending = undefined;
    this.agentId = undefined;
    this.conversationId = undefined;
    this.ticketIdentity = undefined;
    this.cursorScope = undefined;
    this.composer = "";
    this.connection = "offline";
    this.choices = [];
    this.detail = "";
    this.selectedApproval = undefined;
    this.selectedJob = undefined;
    this.changed();
  }
  async browse(kind: "agents" | "conversations", query = "", continuation = false): Promise<void> {
    if (continuation) query = this.searchQuery;
    else this.searchQuery = query;
    this.browsing.abort();
    this.browsing = new AbortController();
    const signal = AbortSignal.any([this.selection.signal, this.browsing.signal]);
    const generation = this.generation;
    const agentId = this.agentId;
    if (kind === "conversations" && !agentId) throw new FortiPiError("select_agent");
    const client = this.client;
    this.view = kind;
    if (!continuation) {
      this.choices = [];
      this.nextPageToken = undefined;
    }
    let token = continuation ? this.nextPageToken : undefined;
    const seen = new Set<string>();
    let pages = 0;
    do {
      this.searchProgress = `Searching page ${++pages}${token ? " (continued)" : ""}`;
      this.changed();
      const page =
        kind === "agents"
          ? await client.agents.list(
              { limit: 100, ...(token ? { pageToken: token } : {}) },
              { signal },
            )
          : await client.conversations.list(
              agentId as string,
              { limit: 100, ...(token ? { pageToken: token } : {}) },
              { signal },
            );
      if (generation !== this.generation || signal.aborted) return;
      for (const item of page.items) {
        const id =
          "conversationId" in item
            ? (item as Conversation).conversationId
            : (item as Agent).agentId;
        const title = "title" in item ? item.title : item.name;
        if (!query || `${id} ${title}`.toLowerCase().includes(query.toLowerCase()))
          this.choices.push({ id, title });
      }
      token = page.nextPageToken;
      this.nextPageToken = token;
      if (token && seen.has(token)) throw new FortiPiError("invalid_pagination");
      if (token) seen.add(token);
      this.changed();
      // Yield visible continuation after bounded work; search remains cancellable.
    } while (query && token && pages < 10 && this.choices.length < 1000);
    this.searchProgress = `${this.choices.length} matches${token ? " — /more continues" : " — complete"}`;
    this.changed();
  }
  stopSearch(): void {
    this.browsing.abort();
    this.searchProgress = "Search stopped; /more continues";
    this.changed();
  }
  async choose(id: string): Promise<void> {
    if (this.view === "agents") {
      this.agentId = id;
      await this.browse("conversations");
    } else if (this.view === "conversations") await this.open(id, this.agentId);
    else if (this.view === "approvals") await this.approval(id);
    else if (this.view === "tree") await this.focusTree(id);
    else if (this.view === "tree-prompts") await this.treePrompt(id);
  }
  async create(title = "New conversation"): Promise<void> {
    if (!this.agentId) throw new FortiPiError("select_agent");
    const generation = this.generation;
    const value = await this.client.conversations.create(
      this.agentId,
      { requestId: globalThis.crypto.randomUUID(), title },
      { signal: this.selection.signal },
    );
    if (generation === this.generation) await this.open(value.conversationId, value.agentId);
  }
  async open(conversationId: string, agentId = this.agentId): Promise<void> {
    if (!agentId) throw new FortiPiError("select_agent");
    if (this.treeAgent && this.treeAgent !== agentId) {
      await this.detachTrees();
      this.tree.clear();
      this.treeRoots = [];
      this.treeAgent = undefined;
      this.treeCheckpoints.clear();
      this.treeScopes.clear();
      this.treeCursors.clear();
      this.treeIdentity = undefined;
      this.treeIntents.clear();
      this.treeCommands.clear();
    }
    this.resetSelection();
    this.agentId = agentId;
    this.choices = [];
    this.conversationId = conversationId;
    this.projection = new Projection(
      this.client.http.protocol?.infrastructure.bounds.inlineTailBytes ?? 32768,
    );
    this.composer = "";
    this.pending = undefined;
    this.detail = "";
    this.notice = "";
    this.selectedApproval = undefined;
    this.selectedJob = undefined;
    this.view = "conversation";
    this.changed();
    await this.connect(false);
  }
  private async connect(retain: boolean): Promise<void> {
    const id = this.conversationId;
    if (!id) throw new FortiPiError("select_conversation");
    const agentId = this.agentId;
    if (!agentId) throw new FortiPiError("select_agent");
    const generation = this.generation;
    const epoch = ++this.connectionEpoch;
    if (retain) this.cursorScope = this.subscription?.scope ?? this.cursorScope;
    else this.cursorScope = undefined;
    this.subscription?.close();
    this.live.abort();
    this.live = new AbortController();
    const liveSignal = AbortSignal.any([this.live.signal, this.selection.signal]);
    const current = () =>
      generation === this.generation && epoch === this.connectionEpoch && !liveSignal.aborted;
    const priorScope = this.cursorScope;
    const subscription = this.client.conversations.subscribe(id, {
      agentId,
      signal: liveSignal,
      ...(retain && priorScope ? { after: this.projection.cursor, scope: priorScope } : {}),
      onSnapshot: async (value) => {
        if (!current()) return;
        const restored = new Projection(
          this.client.http.protocol?.infrastructure.bounds.inlineTailBytes ?? 32768,
        );
        restored.replace(value);
        const client = this.client;
        const signal = liveSignal;
        let after = value.retainedFloor;
        while (after < value.lastEventSeq) {
          const page = await client.conversations.events(
            id,
            {
              after,
              through: value.lastEventSeq,
              limit: Math.min(100, client.http.protocol?.limits.replayPage ?? 100),
            },
            { signal },
          );
          if (!current()) return;
          if (page.after !== after || page.through !== value.lastEventSeq || !page.events.length)
            throw new FortiPiError("invalid_replay");
          for (const event of page.events) {
            if (
              event.eventSeq !== after + 1 ||
              event.conversationId !== id ||
              event.deploymentId !== client.http.protocol?.deploymentId
            )
              throw new FortiPiError("invalid_replay");
            restored.restoreContext(event);
            after = event.eventSeq;
          }
          if (page.nextAfter !== after || (!page.hasMore && after !== value.lastEventSeq))
            throw new FortiPiError("invalid_replay");
        }
        if (!current()) return;
        // Historical metadata cannot replace the authoritative snapshot's current task state.
        if (restored.snapshot) restored.snapshot.conversation = structuredClone(value.conversation);
        this.projection = restored;
        this.agentId = value.conversation.agentId;
        this.changed();
      },
      onEvent: (event) => {
        if (!current()) return;
        this.projection.apply(event);
        this.changed();
      },
      onIdentity: (identity) => {
        if (!current()) return;
        if (identity.role !== "client") {
          this.projection = new Projection();
          this.ticketIdentity = undefined;
          this.cursorScope = undefined;
          this.composer = "";
          this.pending = undefined;
          this.detail = "";
          this.selectedApproval = undefined;
          this.selectedJob = undefined;
          this.choices = [];
          throw new FortiPiError("application_credential_required");
        }
        if (
          this.ticketIdentity &&
          cursorScopeKey({
            origin: this.client.http.origin,
            agentId,
            conversationId: id,
            identity: this.ticketIdentity,
          }) !==
            cursorScopeKey({
              origin: this.client.http.origin,
              agentId,
              conversationId: id,
              identity,
            })
        ) {
          this.projection = new Projection();
          this.composer = "";
          this.pending = undefined;
          this.detail = "";
          this.selectedApproval = undefined;
          this.selectedJob = undefined;
          this.choices = [];
        }
        this.ticketIdentity = identity;
        this.changed();
      },
      onStatus: (status, error) => {
        if (!current()) return;
        this.connection = status;
        if (status === "online") {
          this.pressure = undefined;
          this.notice = "Connected";
        }
        if (error) this.report(error);
        this.changed();
      },
    });
    this.subscription = subscription;
    void subscription.done.catch((error) => {
      if (current()) this.report(error);
    });
    await subscription.ready;
    if (current()) this.cursorScope = subscription.scope;
  }
  async disconnect(): Promise<void> {
    if (this.treeSession) await this.detachTrees();
    const epoch = ++this.connectionEpoch;
    this.live.abort();
    const subscription = this.subscription;
    this.cursorScope = subscription?.scope ?? this.cursorScope;
    this.subscription = undefined;
    subscription?.close();
    await subscription?.done.catch(() => {});
    if (epoch !== this.connectionEpoch) return;
    this.connection = "offline";
    this.notice = "Disconnected; committed projection retained";
    this.changed();
  }
  async reconnect(): Promise<void> {
    if (this.treeRoots.length && !this.treeSession) await this.watchTrees();
    if (!this.conversationId) return;
    await this.connect(true);
  }
  async resnapshot(): Promise<void> {
    if (this.treeRoots.length) await this.watchTrees(undefined, this.treeActions, false);
    if (!this.conversationId) return;
    await this.connect(false);
  }
  async send(kind: "send" | "steer" = "send"): Promise<AdmissionReceipt> {
    const id = this.conversationId;
    if (!id || !this.composer.trim()) throw new FortiPiError("empty_message");
    if (
      this.pending &&
      (this.pending.kind !== kind ||
        this.pending.body.content !== this.composer ||
        this.pending.conversationId !== id)
    )
      throw new FortiPiError("unresolved_message_intent");
    this.pending ??= {
      conversationId: id,
      kind,
      body: Object.freeze({
        clientRequestId: globalThis.crypto.randomUUID(),
        content: this.composer,
        busyBehavior: "reject",
      }),
    };
    const pending = this.pending;
    const generation = this.generation;
    this.composer = "";
    this.changed();
    try {
      const receipt =
        kind === "send"
          ? await this.client.conversations.send(id, pending.body, {
              signal: this.selection.signal,
            })
          : await this.client.conversations.steer(
              id,
              { clientRequestId: pending.body.clientRequestId, content: pending.body.content },
              { signal: this.selection.signal },
            );
      if (generation === this.generation && this.pending === pending) {
        this.pending = undefined;
        if (this.composer === pending.body.content) this.composer = "";
        this.notice = `Accepted ${receipt.taskId}; awaiting committed completion`;
        this.changed();
      }
      return receipt;
    } catch (error) {
      if (generation === this.generation && !this.composer) this.composer = pending.body.content;
      if (
        error instanceof FortiPiError &&
        ["conflict", "invalid_request", "unauthorized", "unauthenticated"].includes(error.code) &&
        generation === this.generation
      )
        this.pending = undefined;
      if (generation === this.generation) this.changed();
      throw error;
    }
  }
  discardIntent(): void {
    this.pending = undefined;
    this.notice = "Local intent released; accepted work may still have effects";
    this.changed();
  }
  async task(id?: string): Promise<void> {
    id ??= [...this.projection.tasks.keys()].at(-1);
    if (!id) throw new FortiPiError("task_id_required");
    const generation = this.generation;
    const task = await this.client.tasks.get(id, { signal: this.selection.signal });
    if (generation !== this.generation) return;
    this.projection.tasks.set(id, task);
    this.view = "task";
    this.detail = JSON.stringify(task, null, 2);
    this.changed();
  }
  async cancel(id?: string) {
    id ??= [...this.projection.tasks.keys()].at(-1);
    if (!id) throw new FortiPiError("task_id_required");
    const generation = this.generation;
    const receipt = await this.client.tasks.cancel(
      id,
      { requestId: globalThis.crypto.randomUUID(), reason: "User requested cancellation" },
      { signal: this.selection.signal },
    );
    if (generation === this.generation) {
      this.notice = `Cancel intent persisted: ${receipt.disposition.state}; possible external effects: ${receipt.disposition.possibleExternalEffects}`;
      this.changed();
    }
    return receipt;
  }
  async resume(id: string, continuation: TaskResume["continuation"]): Promise<void> {
    const generation = this.generation;
    const receipt = await this.client.tasks.resume(
      id,
      { requestId: globalThis.crypto.randomUUID(), continuation },
      { signal: this.selection.signal },
    );
    if (generation !== this.generation) return;
    this.notice = `Resume intent ${receipt.operationId}: ${receipt.disposition.state}`;
    this.changed();
  }
  listApprovals(): void {
    this.view = "approvals";
    this.choices = [...this.projection.approvals.values()].map((a) => ({
      id: a.approvalId,
      title: `${a.state} ${a.operation.tool} (${a.operation.trust})`,
    }));
    this.detail = "Select an approval; /approvals ID can retrieve any authorized approval.";
    this.changed();
  }
  tool(id: string): void {
    const tool = this.projection.tools.get(id);
    if (!tool) throw new FortiPiError("tool_id_required");
    this.view = "task";
    this.detail = JSON.stringify(tool, null, 2);
    this.changed();
  }
  async transact(workspaceId: string, input: WorkspaceTransaction): Promise<void> {
    const generation = this.generation;
    const receipt = await this.client.workspaces.transact(workspaceId, input, {
      signal: this.selection.signal,
    });
    if (generation !== this.generation) return;
    this.projection.workspaceState.set(workspaceId, `committed ${receipt.revision}`);
    this.view = "workspace";
    this.detail = JSON.stringify(receipt, null, 2);
    this.changed();
  }
  retryIntent(): Promise<AdmissionReceipt> {
    if (!this.pending) throw new FortiPiError("no_pending_intent");
    this.composer = this.pending.body.content;
    return this.send(this.pending.kind);
  }
  async approval(id: string): Promise<void> {
    const generation = this.generation;
    const approval = await this.client.approvals.get(id, { signal: this.selection.signal });
    if (generation !== this.generation) return;
    this.selectedApproval = approval;
    this.projection.approvals.set(id, approval);
    this.view = "approvals";
    this.detail = JSON.stringify(approval, null, 2);
    this.changed();
  }
  async decide(decision: "approve" | "reject"): Promise<void> {
    const shown = this.selectedApproval;
    if (!shown) throw new FortiPiError("select_approval");
    const generation = this.generation;
    const current = await this.client.approvals.get(shown.approvalId, {
      signal: this.selection.signal,
    });
    if (generation !== this.generation) return;
    if (this.selectedApproval !== shown) throw new FortiPiError("stale_approval_context");
    this.selectedApproval = current;
    if (
      current.state !== "pending" ||
      current.version !== shown.version ||
      canonicalJson(current.operation) !== canonicalJson(shown.operation) ||
      current.operation.expiresAt <= Date.now()
    ) {
      this.detail = JSON.stringify(current, null, 2);
      this.changed();
      throw new FortiPiError("stale_approval_context");
    }
    const result = await this.client.approvals.decide(
      current.approvalId,
      {
        requestId: globalThis.crypto.randomUUID(),
        expectedVersion: current.version,
        operationDigest: current.operation.operationDigest,
        decision,
      },
      { signal: this.selection.signal },
    );
    if (generation !== this.generation || this.selectedApproval !== current) return;
    this.selectedApproval = result;
    this.projection.approvals.set(result.approvalId, result);
    this.detail = JSON.stringify(result, null, 2);
    this.notice = `${decision} recorded; local executor policy remains independent`;
    this.changed();
  }
  async job(id?: string): Promise<void> {
    id ??= [...this.projection.jobs.keys()].at(-1);
    if (!id) throw new FortiPiError("job_id_required");
    const generation = this.generation;
    const value = await this.client.jobs.get(id, { signal: this.selection.signal });
    if (generation !== this.generation) return;
    this.selectedJob = value;
    this.view = "reconcile";
    this.detail = JSON.stringify(value, null, 2);
    this.changed();
  }
  async reconcile(action: ReconcileInput["action"], reason: string): Promise<void> {
    const shown = this.selectedJob;
    if (!shown || !reason.trim()) throw new FortiPiError("reconciliation_context_required");
    const generation = this.generation;
    const current = await this.client.jobs.get(shown.jobId, { signal: this.selection.signal });
    if (generation !== this.generation) return;
    if (this.selectedJob !== shown) throw new FortiPiError("stale_job_context");
    if (current.version !== shown.version) {
      this.selectedJob = current;
      this.detail = JSON.stringify(current, null, 2);
      this.changed();
      throw new FortiPiError("stale_job_context");
    }
    const receipt = await this.client.jobs.reconcile(
      current.jobId,
      {
        requestId: globalThis.crypto.randomUUID(),
        expectedVersion: current.version,
        reason,
        action,
      },
      { signal: this.selection.signal },
    );
    if (generation !== this.generation || this.selectedJob !== shown) return;
    this.notice = `Reconciliation ${receipt.disposition}${receipt.newJobId ? ` new job ${receipt.newJobId}` : ""}; external effects are not rolled back`;
    this.detail = JSON.stringify(receipt, null, 2);
    this.changed();
  }
  async workspace(id: string): Promise<void> {
    const generation = this.generation;
    const value = await this.client.workspaces.get(id, { signal: this.selection.signal });
    if (generation !== this.generation) return;
    this.projection.workspace = value;
    this.view = "workspace";
    this.detail = JSON.stringify(value, null, 2);
    this.changed();
  }
  async diff(id: string, from: string, to: string): Promise<void> {
    const generation = this.generation;
    const value = await this.client.workspaces.diff(
      id,
      { revision: from, otherRevision: to },
      { signal: this.selection.signal },
    );
    if (generation === this.generation) {
      this.view = "workspace";
      this.detail = JSON.stringify(value, null, 2);
      this.changed();
    }
  }
  async read(id: string, revision: string, path: string): Promise<void> {
    const generation = this.generation;
    const bytes = await this.client.workspaces.read(
      id,
      { revision, path, range: { start: 0, end: 32767 } },
      { signal: this.selection.signal },
    );
    if (generation === this.generation) {
      this.view = "workspace";
      this.detail = `${path} @ ${revision}\n${new TextDecoder().decode(bytes)}`;
      this.changed();
    }
  }
  async artifact(id: string, destination?: string): Promise<void> {
    const reference = this.projection.artifacts.get(id);
    if (!reference) throw new FortiPiError("artifact_id_required");
    const generation = this.generation;
    const bytes = await this.client.artifacts.read(reference, { signal: this.selection.signal });
    if (generation !== this.generation) return;
    if (destination) {
      await writeFile(resolve(destination), bytes, { flag: "wx", mode: 0o600 });
      if (generation !== this.generation) return;
      this.notice = "Artifact saved (new file)";
    } else {
      this.view = "workspace";
      this.detail = `${reference.size} bytes; bounded preview:\n${new TextDecoder().decode(bytes.slice(0, 32768))}`;
    }
    this.changed();
  }
  setTreeStore(store: TreeStateStore): void {
    this.treeStore = store;
    this.treeSaved = [];
  }
  private stopTrees(): void {
    this.treeClosePreview = undefined;
    this.treeEpoch++;
    this.treeSession?.detach();
    this.treeSession = undefined;
    this.treeConnection = "offline";
  }
  async detachTrees(): Promise<void> {
    const session = this.treeSession;
    for (const root of this.treeRoots) {
      const scope = session?.scope(root);
      if (scope) this.treeScopes.set(root, scope);
    }
    this.stopTrees();
    await session?.done.catch(() => {});
    this.notice = "Detached locally; durable roots and descendants remain open";
    await this.saveTreeState();
    this.changed();
  }
  private recoveryState(): TreeRecoveryState | undefined {
    const identity = this.treeIdentity,
      agentId = this.treeAgent;
    if (!identity || !agentId || !this.treeRoots.length) return;
    const state: TreeRecoveryState = {
      version: 1,
      origin: this.client.http.origin,
      agentId,
      deploymentId: identity.deploymentId,
      principalId: identity.principalId,
      roots: [...this.treeRoots],
      actions: [...this.treeActions],
      ...(this.tree.focused ? { focusId: this.tree.focused } : {}),
      cursors: [...this.treeCursors].map(([rootId, after]) => ({ rootId, after })),
      pending: structuredClone([...this.treeIntents.values()]),
    };
    if (!validTreeRecoveryState(state)) throw new FortiPiError("invalid_tree_recovery");
    return state;
  }
  private async saveTreeState(beforeSendIntentId?: string): Promise<void> {
    const state = this.recoveryState();
    const store = this.treeStore;
    await this.writeTreeState(store, state, beforeSendIntentId);
  }
  private async writeTreeState(
    store: TreeStateStore | undefined,
    state: TreeRecoveryState | undefined,
    beforeSendIntentId?: string,
  ): Promise<void> {
    if (!state || !store) return;
    const write = this.treeWrites
      .catch(() => {})
      .then(() => store.write(state, beforeSendIntentId));
    this.treeWrites = write;
    await write;
  }
  async flushTreeState(): Promise<void> {
    await this.treeWrites;
  }
  async restoreTrees(): Promise<boolean> {
    const store = this.treeStore,
      client = this.client,
      epoch = this.treeEpoch;
    const savedStates = (await store?.read()) ?? [];
    if (store !== this.treeStore || client !== this.client || epoch !== this.treeEpoch)
      throw new FortiPiError("aborted");
    this.treeSaved = savedStates;
    if (!this.treeSaved.every(validTreeRecoveryState))
      throw new FortiPiError("invalid_tree_recovery");
    const saved = this.treeSaved
      .filter(
        (state) =>
          state.origin === this.client.http.origin &&
          (!this.agentId || state.agentId === this.agentId),
      )
      .at(-1);
    if (!saved) return false;
    this.agentId = saved.agentId;
    // Persisted cursors are observations only: a new process has no applied projection.
    await this.watchTrees(saved.roots, saved.actions, false);
    if (store !== this.treeStore || client !== this.client) throw new FortiPiError("aborted");
    if (saved.focusId && this.tree.nodes.has(saved.focusId)) await this.focusTree(saved.focusId);
    this.notice = "Reattached by public IDs; pending actions require explicit retry";
    this.changed();
    return true;
  }
  async watchTrees(
    rootIds?: readonly string[],
    actions: readonly TreeStreamAction[] = this.treeActions,
    retain = true,
  ): Promise<void> {
    const agentId = this.agentId;
    if (!agentId) throw new FortiPiError("select_agent");
    const roots = rootIds
      ? [...rootIds]
      : this.treeRoots.length
        ? [...this.treeRoots]
        : this.conversationId
          ? [this.tree.nodes.get(this.conversationId)?.rootId ?? this.conversationId]
          : [];
    if (!roots.length) throw new FortiPiError("select_conversation");
    const changedScope =
      this.treeAgent !== agentId ||
      canonicalJson(this.treeRoots) !== canonicalJson(roots) ||
      canonicalJson(this.treeActions) !== canonicalJson(actions);
    for (const root of this.treeRoots) {
      const scope = this.treeSession?.scope(root);
      if (scope) this.treeScopes.set(root, scope);
    }
    this.stopTrees();
    if (changedScope) {
      this.tree.clear();
      this.treeCheckpoints.clear();
      this.treeScopes.clear();
      this.treeCursors.clear();
      this.treeIntents.clear();
      this.treeCommands.clear();
    }
    if (this.treeAgent !== agentId) {
      this.treeIntents.clear();
      this.treeCommands.clear();
      this.treeIdentity = undefined;
    }
    this.treeAgent = agentId;
    const epoch = this.treeEpoch,
      client = this.client;
    this.treeRoots = roots;
    this.treeActions = [...actions];
    await this.treeWrites.catch(() => {});
    const savedStates = (await this.treeStore?.read()) ?? [];
    if (epoch !== this.treeEpoch || client !== this.client) return;
    this.treeSaved = savedStates;
    const current = () => epoch === this.treeEpoch && client === this.client;
    let attached = false;
    let identityIssue: FortiPiError | undefined;
    const session = client.trees.connect({
      agentId,
      roots: roots.map((rootId) => {
        const scope = this.treeScopes.get(rootId),
          checkpoint = this.treeCheckpoints.get(rootId);
        return {
          rootId,
          ...(retain && scope && checkpoint ? { after: checkpoint.cursor, scope } : {}),
        };
      }),
      actions,
      onIdentity: (identity) => {
        if (!current()) return;
        if (identity.role !== "client") {
          this.tree.clear();
          this.treeIntents.clear();
          this.treeCommands.clear();
          this.ticketIdentity = undefined;
          this.selectedTreeRequest = undefined;
          this.selectedTreeApproval = undefined;
          this.treeClosePreview = undefined;
          identityIssue = new FortiPiError("application_credential_required");
          throw identityIssue;
        }
        if (
          this.treeIdentity &&
          canonicalJson({ ...this.treeIdentity, credentialExpiresAt: null }) !==
            canonicalJson({ ...identity, credentialExpiresAt: null })
        ) {
          this.treeAuthorityEpoch++;
          this.tree.clear();
          this.treeCheckpoints.clear();
          this.treeScopes.clear();
          this.treeCursors.clear();
          this.treeIntents.clear();
          this.treeCommands.clear();
          this.selectedTreeRequest = undefined;
          this.selectedTreeApproval = undefined;
        }
        this.treeIdentity = identity;
        this.ticketIdentity = identity;
        const saved = this.treeSaved.find(
          (state) =>
            state.origin === client.http.origin &&
            state.agentId === agentId &&
            state.deploymentId === identity.deploymentId &&
            state.principalId === identity.principalId &&
            canonicalJson([...new Set(state.roots)].sort()) ===
              canonicalJson([...new Set(roots)].sort()) &&
            canonicalJson([...new Set(state.actions)].sort()) ===
              canonicalJson([...new Set(actions)].sort()),
        );
        if (saved && !this.treeIntents.size)
          for (const item of saved.pending)
            this.treeIntents.set(item.requestId, {
              ...structuredClone(item),
              status: item.status === "pending" ? "uncertain" : item.status,
            });
        this.changed();
      },
      onSnapshot: (rootId, snapshot) => {
        if (!current()) return;
        const projection = new Projection();
        projection.replace(snapshot);
        this.treeCheckpoints.set(rootId, projection);
        this.treeCursors.set(rootId, snapshot.lastEventSeq);
        this.changed();
      },
      onEvent: (rootId, event) => {
        if (!current()) return;
        this.treeCheckpoints.get(rootId)?.apply(event);
        this.tree.apply(event);
        if (this.view === "tree") this.treeChoices();
        this.changed();
      },
      onCursor: async (rootId, after) => {
        if (!current()) return;
        this.treeCursors.set(rootId, after);
        await this.saveTreeState();
      },
      onStatus: (status, error) => {
        if (!current()) return;
        this.treeConnection = status;
        if (error) this.report(error);
        if (status === "online" && attached)
          void this.refreshTrees().catch((error) => {
            if (current()) this.report(error);
          });
        this.changed();
      },
    });
    this.treeSession = session;
    void session.done.catch((error) => {
      if (current()) this.report(identityIssue ?? error);
    });
    try {
      await session.ready;
    } catch (error) {
      throw identityIssue ?? error;
    }
    if (!current()) return;
    attached = true;
    for (const root of roots) {
      const scope = session.scope(root);
      if (scope) this.treeScopes.set(root, scope);
    }
    await this.refreshTrees();
    this.showTree();
    await this.saveTreeState();
  }
  async refreshTrees(rootId?: string): Promise<void> {
    const session = this.treeSession,
      epoch = this.treeEpoch;
    if (!session) throw new FortiPiError("tree_detached");
    for (const root of rootId ? [rootId] : this.treeRoots) {
      const pages: TreeSnapshot[] = [],
        seen = new Set<string>();
      let token: string | undefined;
      for (let count = 0; count < 10; count++) {
        const page = await session.snapshot(root, {
          limit: 100,
          ...(token ? { pageToken: token } : {}),
        });
        if (epoch !== this.treeEpoch || session !== this.treeSession) return;
        pages.push(page);
        if (!page.hasMore) break;
        if (!page.nextAfter || seen.has(page.nextAfter))
          throw new FortiPiError("invalid_pagination");
        seen.add(page.nextAfter);
        token = page.nextAfter;
      }
      this.tree.replace(root, pages);
      if (pages.at(-1)?.hasMore)
        this.notice = "Tree paging paused after 1000 nodes; narrow the selected root";
    }
    if (!this.tree.focused || !this.tree.nodes.has(this.tree.focused)) {
      const first = this.treeRoots[0];
      if (first && this.tree.nodes.has(first)) this.tree.focus(first);
    }
    if (this.view === "tree") this.treeChoices();
    this.changed();
  }
  private treeChoices(): void {
    this.choices = this.tree.rows().map(({ node, depth, unread, waiting }) => ({
      id: node.nodeId,
      title: `${"  ".repeat(depth)}${this.tree.focused === node.nodeId ? "> " : ""}${node.nodeId} ${node.state} g${node.generation}/${node.activeGeneration}${unread ? ` +${unread} feedback` : ""}${waiting ? ` ${waiting} request(s)` : ""}`,
    }));
  }
  showTree(): void {
    this.view = "tree";
    this.treeChoices();
    this.changed();
  }
  async focusTree(nodeId: string): Promise<void> {
    const node = this.tree.nodes.get(nodeId);
    if (!node) throw new FortiPiError("tree_node_required");
    this.tree.focus(nodeId);
    const opening = this.open(nodeId, node.agentId);
    const generation = this.generation;
    await opening;
    if (generation === this.generation) {
      this.showTree();
      await this.saveTreeState();
    }
  }
  showTreePrompts(): void {
    this.view = "tree-prompts";
    this.choices = [...this.tree.pending.values()].map((p) => ({
      id: p.requestId,
      title: `${p.nodeId} ${p.kind}: ${p.allowed.join(" / ")} (v${p.expectedVersion})`,
    }));
    this.detail =
      "Choose a typed request; /tree-reply REQUEST CHOICE [text]. Only its listed choices are valid.";
    this.changed();
  }
  async treePrompt(requestId: string): Promise<void> {
    const request = this.tree.pending.get(requestId);
    if (!request) throw new FortiPiError("tree_request_unavailable");
    const captured = structuredClone(request),
      epoch = this.treeEpoch,
      authority = this.treeAuthorityEpoch;
    const approval =
      request.kind === "approval" ? await this.client.approvals.get(request.objectId) : undefined;
    if (
      epoch !== this.treeEpoch ||
      authority !== this.treeAuthorityEpoch ||
      this.tree.pending.get(requestId) !== request
    )
      throw new FortiPiError("tree_request_stale");
    this.selectedTreeRequest = captured;
    this.selectedTreeApproval = approval;
    this.view = "tree-prompts";
    this.detail = JSON.stringify({ request: captured, ...(approval ? { approval } : {}) }, null, 2);
    this.changed();
  }
  showTreeIntents(): void {
    this.view = "tree-intents";
    this.choices = [];
    this.detail =
      [...this.treeIntents.values()]
        .map(
          (p) =>
            `${p.requestId} ${p.nodeId} ${p.kind} g${p.generation}/${p.activeGeneration}: ${p.status}${p.receipt ? ` receipt ${p.receipt.operationId} (${p.receipt.state})` : ""}`,
        )
        .join("\n") || "No tracked tree actions";
    this.detail +=
      "\nRetry is explicit and keeps the original IDs and generations. Restored message/title text must match its digest.";
    this.changed();
  }
  async forgetTreeIntent(requestId: string): Promise<void> {
    const record = this.treeIntents.get(requestId),
      state = this.recoveryState(),
      store = this.treeStore,
      client = this.client,
      epoch = this.treeEpoch,
      authority = this.treeAuthorityEpoch,
      identity = this.treeIdentity;
    if (!record || !state) throw new FortiPiError("tree_intent_unavailable");
    if (store) {
      if (!store.forget) throw new FortiPiError("tree_forget_unsupported");
      await this.treeWrites.catch(() => {});
      await store.forget(state, requestId, record.digest);
    }
    if (
      store !== this.treeStore ||
      client !== this.client ||
      epoch !== this.treeEpoch ||
      authority !== this.treeAuthorityEpoch ||
      identity !== this.treeIdentity ||
      this.treeIntents.get(requestId) !== record
    )
      return;
    this.treeIntents.delete(requestId);
    this.treeCommands.delete(requestId);
    this.notice = "Local tracking removed; server work was not cancelled";
    this.showTreeIntents();
  }
  private treeTarget(): TreeNode {
    const node = this.tree.focused ? this.tree.nodes.get(this.tree.focused) : undefined;
    if (!node) throw new FortiPiError("tree_node_required");
    return structuredClone(node);
  }
  private treeCapability(...actions: TreeStreamAction[]): void {
    if (actions.some((action) => !this.treeActions.includes(action)))
      throw new FortiPiError("tree_action_not_enabled");
  }
  private async runTreeIntent(
    node: TreeNode,
    intent: TreeIntent,
    beforeSend?: () => void,
  ): Promise<TreeReceipt> {
    const session = this.treeSession,
      epoch = this.treeEpoch,
      authorityEpoch = this.treeAuthorityEpoch,
      scope = session?.scope(node.rootId);
    if (!session || !scope) throw new FortiPiError("tree_detached");
    const command = intent.command,
      body = command.input.body;
    const kind: TreeStoredIntent["kind"] =
      command.type === "tree.launch"
        ? "launch"
        : command.type === "tree.input"
          ? command.input.body.mode
          : command.type === "tree.control"
            ? command.input.body.action
            : "reply";
    const record: TreeStoredIntent = {
      requestId: body.requestId,
      rootId: node.rootId,
      nodeId: node.nodeId,
      kind,
      generation: body.expectedGeneration,
      activeGeneration:
        "expectedActiveGeneration" in body ? body.expectedActiveGeneration : node.activeGeneration,
      digest: await hashText(canonicalJson(command)),
      scopeDigest: await hashText(cursorScopeKey(scope)),
      status: "pending",
      ...(command.type === "tree.reply"
        ? {
            pendingRequestId: command.input.body.pendingRequestId,
            expectedVersion: command.input.body.expectedVersion,
            reply: command.input.body.reply,
          }
        : {}),
    };
    const known = this.treeIntents.get(record.requestId);
    if (
      known?.status === "accepted" &&
      known.digest === record.digest &&
      known.scopeDigest === record.scopeDigest
    ) {
      record.status = "accepted";
      if (known.receipt) record.receipt = structuredClone(known.receipt);
    }
    if (
      epoch !== this.treeEpoch ||
      authorityEpoch !== this.treeAuthorityEpoch ||
      session !== this.treeSession
    )
      throw new FortiPiError("aborted");
    beforeSend?.();
    if (!this.treeIntents.has(record.requestId) && this.treeIntents.size >= 32)
      throw new FortiPiError("tree_intent_tracking_full");
    this.treeIntents.set(record.requestId, record);
    this.treeCommands.set(record.requestId, command);
    await this.saveTreeState(record.requestId); // This exact durable row is required before the wire.
    if (
      epoch !== this.treeEpoch ||
      authorityEpoch !== this.treeAuthorityEpoch ||
      session !== this.treeSession
    )
      throw new FortiPiError("aborted");
    try {
      beforeSend?.();
      const receipt = await intent.send();
      if (
        epoch === this.treeEpoch &&
        authorityEpoch === this.treeAuthorityEpoch &&
        session === this.treeSession
      ) {
        record.status = "accepted";
        record.receipt = {
          operationId: receipt.operationId,
          nodeId: receipt.node.nodeId,
          state: receipt.node.state,
          taskId: receipt.admission?.taskId ?? null,
        };
        this.tree.node(receipt.node);
        this.notice =
          kind === "close"
            ? `Close accepted for ${node.nodeId}; ${receipt.node.state}. Descendants remain visible until settled.`
            : `${kind} accepted for ${node.nodeId}: ${receipt.operationId}`;
        const store = this.treeStore,
          client = this.client,
          identity = this.treeIdentity,
          owns = () =>
            store === this.treeStore &&
            client === this.client &&
            identity === this.treeIdentity &&
            epoch === this.treeEpoch &&
            authorityEpoch === this.treeAuthorityEpoch &&
            session === this.treeSession;
        let state: TreeRecoveryState | undefined;
        try {
          state = this.recoveryState();
          await this.writeTreeState(store, state);
        } catch {
          // An authenticated ACK is still an ACK if another writer changed the
          // metadata revision. Reconcile metadata only, never replay the effect.
          try {
            if (!store || !state) throw new FortiPiError("tree_state_unavailable");
            await store.read(); // Observe current revisions; update this ACK only.
            await this.writeTreeState(store, { ...state, pending: [structuredClone(record)] });
          } catch {
            if (owns())
              this.notice +=
                "; accepted receipt retained locally; recovery storage needs reconciliation";
          }
        }
        if (owns()) {
          if (this.view === "tree") this.treeChoices();
          this.changed();
        }
      }
      return receipt;
    } catch (error) {
      if (
        epoch === this.treeEpoch &&
        authorityEpoch === this.treeAuthorityEpoch &&
        session === this.treeSession
      ) {
        if (record.status !== "accepted")
          record.status =
            error instanceof TreeCommandError && error.uncertain
              ? "uncertain"
              : error instanceof FortiPiError &&
                  (error.code === "conflict" || error.code === "tree_close_confirmation_stale")
                ? "stale"
                : "denied";
        await this.saveTreeState();
        if (error instanceof FortiPiError && error.code === "conflict")
          await this.refreshTrees(node.rootId).catch(() => {});
        this.report(error);
        this.changed();
      }
      throw error;
    }
  }
  async launchTree(title: string): Promise<TreeReceipt> {
    this.treeCapability("trees.launch", "conversations.create");
    const node = this.treeTarget();
    if (!this.treeSession) throw new FortiPiError("tree_detached");
    return this.runTreeIntent(node, this.treeSession.launch(node, title));
  }
  async inputTree(text: string, mode: "queue" | "steer" = "queue"): Promise<TreeReceipt> {
    this.treeCapability(
      "trees.input",
      mode === "steer" ? "conversations.steer" : "messages.submit",
    );
    const node = this.treeTarget();
    if (!this.treeSession) throw new FortiPiError("tree_detached");
    const intent = this.treeSession.input(node, text, mode),
      generation = this.generation,
      client = this.client,
      epoch = this.treeEpoch;
    this.composer = "";
    try {
      return await this.runTreeIntent(node, intent);
    } catch (error) {
      if (
        generation === this.generation &&
        client === this.client &&
        epoch === this.treeEpoch &&
        this.tree.focused === node.nodeId &&
        !this.composer
      )
        this.composer = text;
      throw error;
    }
  }
  async controlTree(action: "interrupt" | "close"): Promise<TreeReceipt> {
    if (action === "close") throw new FortiPiError("tree_close_confirmation_required");
    this.treeCapability("trees.control", "tasks.cancel");
    const node = this.treeTarget();
    if (!this.treeSession) throw new FortiPiError("tree_detached");
    return this.runTreeIntent(node, this.treeSession.interrupt(node));
  }
  previewTreeClose(): { nodeId: string; requestId: string } {
    this.treeCapability("trees.control", "tasks.cancel");
    const node = this.treeTarget(),
      session = this.treeSession;
    const scope = session?.scope(node.rootId);
    if (!session || !scope) throw new FortiPiError("tree_detached");
    const intent = session.closeTree(node);
    this.treeClosePreview = {
      node,
      session,
      intent,
      epoch: this.treeEpoch,
      authority: this.treeAuthorityEpoch,
      scopeKey: cursorScopeKey(scope),
    };
    const requestId = intent.command.requestId;
    this.detail = `Close subtree ${node.nodeId} (root ${node.rootId}, lifetime ${node.generation}, turn ${node.activeGeneration}).\nThis closes this node and ALL its descendants, including children still starting. Other subtrees are unaffected.\nNo close has been sent. Confirm this exact preview with:\n/close-tree confirm ${node.nodeId} ${requestId}\nOr /close-tree cancel. Detach and terminal exit do not confirm.`;
    this.notice = `Close preview for subtree ${node.nodeId}; explicit named confirmation required`;
    this.view = "tree-intents";
    this.choices = [];
    this.changed();
    return { nodeId: node.nodeId, requestId };
  }
  cancelTreeClose(): void {
    const pending = this.treeClosePreview !== undefined;
    this.treeClosePreview = undefined;
    this.notice = pending
      ? "Close preview cancelled; no close sent"
      : "No pending close preview; previously confirmed actions are unchanged";
    this.showTree();
  }
  async confirmTreeClose(nodeId: string, requestId: string): Promise<TreeReceipt> {
    const preview = this.treeClosePreview;
    if (!preview) throw new FortiPiError("tree_close_confirmation_required");
    if (nodeId !== preview.node.nodeId || requestId !== preview.intent.command.requestId)
      throw new FortiPiError("tree_close_confirmation_mismatch");
    const valid = () => {
      const node = this.tree.nodes.get(nodeId),
        scope = this.treeSession?.scope(preview.node.rootId);
      if (
        preview.session !== this.treeSession ||
        preview.epoch !== this.treeEpoch ||
        preview.authority !== this.treeAuthorityEpoch ||
        !scope ||
        cursorScopeKey(scope) !== preview.scopeKey ||
        !node ||
        canonicalJson(node) !== canonicalJson(preview.node)
      )
        throw new FortiPiError("tree_close_confirmation_stale");
    };
    valid();
    this.treeClosePreview = undefined;
    this.showTree();
    return this.runTreeIntent(preview.node, preview.intent, valid);
  }
  async replyTree(
    requestId: string,
    reply: TreeReply["reply"],
    content = "",
  ): Promise<TreeReceipt> {
    this.treeCapability(
      "trees.reply",
      reply === "resume"
        ? "tasks.resume"
        : reply === "next-submit"
          ? "messages.submit"
          : "approvals.decide",
    );
    const request = this.tree.pending.get(requestId),
      node = request ? this.tree.nodes.get(request.nodeId) : undefined;
    if (!request || !node || !this.treeSession) throw new FortiPiError("tree_request_unavailable");
    const captured = structuredClone(node),
      selected = structuredClone(request),
      session = this.treeSession,
      epoch = this.treeEpoch,
      authority = this.treeAuthorityEpoch;
    if (request.kind === "approval") {
      const shown = this.selectedTreeApproval;
      if (!shown || this.selectedTreeRequest?.requestId !== requestId) {
        await this.treePrompt(requestId);
        throw new FortiPiError("review_tree_approval");
      }
      const current = await this.client.approvals.get(request.objectId);
      if (
        epoch !== this.treeEpoch ||
        authority !== this.treeAuthorityEpoch ||
        session !== this.treeSession ||
        this.tree.pending.get(requestId) !== request ||
        current.state !== "pending" ||
        current.version !== selected.expectedVersion ||
        current.operation.operationDigest !== selected.operationDigest ||
        canonicalJson(current.operation) !== canonicalJson(shown.operation) ||
        current.operation.expiresAt <= Date.now()
      ) {
        this.detail = JSON.stringify(current, null, 2);
        this.changed();
        throw new FortiPiError("tree_request_stale");
      }
    }
    const intent = session.reply(captured, selected, reply, content);
    return this.runTreeIntent(captured, intent);
  }
  async retryTree(requestId: string, text = ""): Promise<TreeReceipt> {
    const record = this.treeIntents.get(requestId),
      session = this.treeSession,
      epoch = this.treeEpoch,
      authority = this.treeAuthorityEpoch;
    const node = record ? this.tree.nodes.get(record.nodeId) : undefined;
    if (!record || !node || !session) throw new FortiPiError("tree_intent_unavailable");
    if (record.kind === "close" && record.status !== "uncertain" && record.status !== "accepted")
      throw new FortiPiError("tree_close_confirmation_required");
    const scope = session.scope(record.rootId);
    if (!scope || (await hashText(cursorScopeKey(scope))) !== record.scopeDigest)
      throw new FortiPiError("tree_intent_scope_changed");
    let command = this.treeCommands.get(requestId);
    if (!command) {
      const common = { requestId, expectedGeneration: record.generation },
        active = { ...common, expectedActiveGeneration: record.activeGeneration };
      const type =
        record.kind === "launch"
          ? "tree.launch"
          : record.kind === "queue" || record.kind === "steer"
            ? "tree.input"
            : record.kind === "reply"
              ? "tree.reply"
              : "tree.control";
      const operationId =
        type === "tree.launch"
          ? "launchSubagent"
          : type === "tree.input"
            ? "inputSubagent"
            : type === "tree.reply"
              ? "replySubagent"
              : "controlSubagent";
      const body =
        record.kind === "launch"
          ? { ...common, title: text }
          : record.kind === "queue" || record.kind === "steer"
            ? { ...active, mode: record.kind, content: text }
            : record.kind === "reply"
              ? {
                  ...active,
                  pendingRequestId: record.pendingRequestId!,
                  expectedVersion: record.expectedVersion!,
                  reply: record.reply!,
                  content: text,
                }
              : { ...active, action: record.kind };
      command = {
        type,
        requestId,
        input: { operationId, path: { id: record.nodeId }, query: {}, body },
      } as TreeCommand;
    }
    if ((await hashText(canonicalJson(command))) !== record.digest)
      throw new FortiPiError("tree_intent_text_mismatch");
    if (
      epoch !== this.treeEpoch ||
      authority !== this.treeAuthorityEpoch ||
      session !== this.treeSession
    )
      throw new FortiPiError("tree_intent_scope_changed");
    return this.runTreeIntent(structuredClone(node), session.intent(node, command));
  }
  ids(): string {
    return [
      `origin ${this.client.http.origin}`,
      `deployment ${this.client.http.protocol?.deploymentId ?? "unknown"}`,
      `principal ${this.ticketIdentity?.principalId ?? "unknown"}`,
      ...(this.ticketIdentity
        ? [
            `credential ${this.ticketIdentity.credential.credentialId} generation ${this.ticketIdentity.credential.generation} grantVersion ${this.ticketIdentity.credential.grantVersion}`,
            `credential expiry ${this.ticketIdentity.credentialExpiresAt ?? "none advertised"}`,
          ]
        : []),
      `agent ${this.agentId ?? "none"}`,
      `conversation ${this.conversationId ?? "none"}`,
      `cursor ${this.projection.cursor}`,
      ...this.tree
        .rows()
        .map(
          ({ node }) =>
            `tree ${node.nodeId} root ${node.rootId} parent ${node.parentId ?? "none"} ${node.state} generation ${node.generation}/${node.activeGeneration}`,
        ),
      ...[...this.treeIntents.values()].map(
        (item) =>
          `tree intent ${item.requestId} ${item.nodeId} ${item.kind} ${item.status}${item.receipt ? ` receipt ${item.receipt.operationId}` : ""}`,
      ),
      ...[...this.projection.tasks.keys()].map((id) => `task ${id}`),
      ...[...this.projection.jobs.keys()].map((id) => `job ${id}`),
      ...[...this.projection.approvals.keys()].map((id) => `approval ${id}`),
      ...[...this.projection.artifacts.keys()].map((id) => `artifact ${id}`),
    ].join("\n");
  }
  close(): void {
    this.stopTrees();
    this.resetSelection();
    this.connection = "closed";
    this.changed();
  }
}
