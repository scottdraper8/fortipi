import type {
  ClientCommand,
  ClientEvent,
  ConversationProjection,
  PageQuery,
  ResourceScope,
  TicketIdentity,
  TreeControl,
  TreeInput,
  TreeLaunch,
  TreeNode,
  TreePendingRequest,
  TreeReceipt,
  TreeReply,
  TreeSnapshot,
} from "fortipi-contract";
import { canonicalJson } from "fortipi-contract";
import type { FortiPiClient } from "./client.js";
import { cursorScopeKey } from "./cursor.js";
import { checkAbort, delay, FortiPiError, failure } from "./errors.js";
import { subscriptionState } from "./subscription.js";
import { openStream, type StreamConnection } from "./transport.js";
import type { ConnectionStatus, CursorScope } from "./types.js";

export type TreeCommand = Extract<
  ClientCommand,
  {
    type: "tree.launch" | "tree.input" | "tree.control" | "tree.reply";
  }
>;
type SnapshotCommand = Extract<ClientCommand, { type: "tree.snapshot" }>;
type TreeWireCommand = TreeCommand | SnapshotCommand;
const treeStreamActions = [
  "events.read",
  "conversations.read",
  "trees.read",
  "trees.launch",
  "conversations.create",
  "trees.input",
  "messages.submit",
  "conversations.steer",
  "trees.control",
  "tasks.cancel",
  "trees.reply",
  "tasks.resume",
  "approvals.decide",
  "jobs.reconcile",
] as const;
export type TreeStreamAction = (typeof treeStreamActions)[number];
const treeStreamActionSet = new Set<string>(treeStreamActions);
/** Validate the concrete, finite ticket ceiling before discovery or credential acquisition. */
export function treeResourceScope(
  agentId: string,
  rootIds: readonly string[],
  actions: readonly TreeStreamAction[],
): ResourceScope {
  const concrete = (value: unknown): value is string =>
    typeof value === "string" && /^[A-Za-z0-9_-]{1,128}$/.test(value);
  if (
    !concrete(agentId) ||
    !Array.isArray(rootIds) ||
    !rootIds.length ||
    rootIds.length > 100 ||
    !rootIds.every(concrete) ||
    new Set(rootIds).size !== rootIds.length ||
    !Array.isArray(actions) ||
    !actions.length ||
    actions.length > 100 ||
    !actions.every((action) => typeof action === "string" && treeStreamActionSet.has(action)) ||
    new Set(actions).size !== actions.length ||
    !actions.includes("events.read")
  )
    throw new FortiPiError("invalid_request");
  return {
    agentIds: [agentId],
    conversationIds: [...rootIds],
    actions: [...actions],
    workspaceIds: [],
    tools: [],
    executorIds: [],
    backendIds: [],
  };
}
export interface TreeWatch {
  rootId: string;
  /** Supply only with the already applied projection and its authenticated scope. */
  after?: number;
  scope?: CursorScope;
}
export interface TreeSessionOptions {
  agentId: string;
  roots: readonly TreeWatch[];
  /** Exact ticket ceiling; no wildcard or implicit additional permissions. */
  actions: readonly TreeStreamAction[];
  signal?: AbortSignal;
  /** Replace the applied conversation projection. Read the paginated tree/pending view with snapshot(). */
  onSnapshot(rootId: string, snapshot: ConversationProjection): Promise<void> | void;
  onEvent(rootId: string, event: ClientEvent): Promise<void> | void;
  /** Persist/present this typed wait. Reply through an intent, never an arbitrary callback. */
  onRequest?(rootId: string, request: TreePendingRequest): Promise<void> | void;
  onCursor?(rootId: string, cursor: number): Promise<void> | void;
  onStatus?(status: ConnectionStatus, error?: FortiPiError): void;
  onIdentity?(identity: TicketIdentity): void;
  maxReconnects?: number;
}
/** Includes only the original public command, never a credential, ticket, or raw transport cause. */
export class TreeCommandError extends FortiPiError {
  readonly command: TreeCommand;
  readonly uncertain: boolean;
  constructor(command: TreeCommand, issue: FortiPiError, uncertain = false) {
    super(issue.code, {
      ...(issue.requestId === undefined ? {} : { requestId: issue.requestId }),
      retryable: issue.retryable,
      ...(issue.status === undefined ? {} : { status: issue.status }),
      ...(issue.details === undefined ? {} : { details: issue.details }),
      ...(issue.retryAfterMs === undefined ? {} : { retryAfterMs: issue.retryAfterMs }),
    });
    this.command = command;
    this.uncertain = uncertain;
  }
}
export interface TreeIntent {
  readonly command: TreeCommand;
  /** Explicit retry retains the exact command, expected generations and request IDs. */
  send(): Promise<TreeReceipt>;
}
export interface TreeSession {
  readonly ready: Promise<void>;
  readonly done: Promise<void>;
  cursor(rootId: string): number;
  scope(rootId: string): CursorScope | undefined;
  snapshot(rootId: string, query?: PageQuery): Promise<TreeSnapshot>;
  intent(node: TreeNode, command: TreeCommand): TreeIntent;
  launch(node: TreeNode, title: string): TreeIntent;
  input(node: TreeNode, content: string, mode?: TreeInput["mode"]): TreeIntent;
  interrupt(node: TreeNode): TreeIntent;
  closeTree(node: TreeNode): TreeIntent;
  reply(
    node: TreeNode,
    request: TreePendingRequest,
    choice: TreeReply["reply"],
    content?: string,
  ): TreeIntent;
  /** Local transport disposal only: sends no agent Close/Interrupt/unsubscribe command. */
  detach(): void;
}

type Pending = {
  command: TreeWireCommand;
  rootId: string;
  timer: ReturnType<typeof setTimeout>;
  resolve(receipt: TreeReceipt | TreeSnapshot): void;
  reject(error: FortiPiError): void;
};
function immutable<T>(value: T): T {
  if (value && typeof value === "object") {
    for (const child of Object.values(value)) immutable(child);
    Object.freeze(value);
  }
  return value;
}

/** One JSON socket, one exact ticket ceiling, independent applied cursor per root. */
export function treeSession(client: FortiPiClient, supplied: TreeSessionOptions): TreeSession {
  const { roots: configuredRoots, actions: configuredActions, ...callbacks } = supplied;
  if (
    !Array.isArray(configuredRoots) ||
    !configuredRoots.every((root) => root && typeof root === "object")
  )
    throw new FortiPiError("invalid_request");
  const requestedResources = treeResourceScope(
    callbacks.agentId,
    configuredRoots.map((root) => root.rootId),
    configuredActions,
  );
  const roots = structuredClone(configuredRoots).map((root): TreeWatch => {
    if (root.after !== undefined && (!Number.isSafeInteger(root.after) || root.after < 0))
      throw new FortiPiError("cursor.invalid");
    if (root.after !== undefined && !root.scope) throw new FortiPiError("cursor_scope_required");
    if (!root.scope) return root;
    client.http.validation.assert("TicketIdentity", root.scope.identity);
    if (
      root.scope.requestedResources === undefined ||
      canonicalJson(root.scope.requestedResources) !== canonicalJson(requestedResources)
    )
      return { rootId: root.rootId };
    // The shared legacy replay state checks authenticated scalar identity. The tree
    // wrapper separately binds the exact requested ceiling on restoration and export.
    const { requestedResources: _requested, ...scope } = root.scope;
    return { ...root, scope };
  });
  const actions = [...configuredActions];
  const controller = new AbortController();
  const signal = callbacks.signal
    ? AbortSignal.any([callbacks.signal, controller.signal])
    : controller.signal;
  const pending = new Map<string, Pending>();
  const known = new Map<string, { command: TreeWireCommand; rootId: string; bytes: number }>();
  let knownBytes = 0;
  const subscriptions = new Map<string, string>();
  let connection: StreamConnection | undefined,
    transportOpen = false;
  const work = new Map<string, Promise<void>>();
  let queued = 0,
    queuedBytes = 0,
    applicationFailed = false;
  let readyResolve: () => void = () => {},
    readyReject: (error: unknown) => void = () => {};
  const ready = new Promise<void>((resolve, reject) => {
    readyResolve = resolve;
    readyReject = reject;
  });
  void ready.catch(() => {});
  const channels = new Map(
    roots.map((root) => [
      root.rootId,
      subscriptionState(
        client,
        root.rootId,
        {
          agentId: callbacks.agentId,
          ...(root.after === undefined ? {} : { after: root.after }),
          ...(root.scope ? { scope: root.scope } : {}),
          onSnapshot: (snapshot) => callbacks.onSnapshot(root.rootId, snapshot),
          onEvent: async (event) => {
            await callbacks.onEvent(root.rootId, event);
            if (event.type === "tree.request" && callbacks.onRequest) {
              client.http.validation.assert("TreePendingRequest", event.payload);
              await callbacks.onRequest(root.rootId, event.payload as TreePendingRequest);
            }
          },
          ...(callbacks.onCursor
            ? { onCursor: (cursor: number) => callbacks.onCursor!(root.rootId, cursor) }
            : {}),
        },
        signal,
      ),
    ]),
  );
  function channel(rootId: string) {
    const value = channels.get(rootId);
    if (!value) throw new FortiPiError("scope_mismatch");
    return value;
  }
  function scopedCursor(rootId: string): CursorScope | undefined {
    const value = channel(rootId).scope;
    return value
      ? { ...structuredClone(value), requestedResources: structuredClone(requestedResources) }
      : undefined;
  }
  function stopPending(issue: FortiPiError) {
    for (const [id, entry] of pending) {
      clearTimeout(entry.timer);
      pending.delete(id);
      entry.reject(
        "body" in entry.command.input
          ? new TreeCommandError(entry.command as TreeCommand, issue, true)
          : issue,
      );
    }
  }
  function applyWork(rootId: string, run: () => Promise<void>, bytes: number) {
    queued++;
    queuedBytes += bytes;
    if (
      queued > (client.http.protocol?.limits.socketBufferFrames ?? 256) ||
      queuedBytes > (client.http.protocol?.limits.socketBufferBytes ?? 1048576)
    ) {
      queued--;
      queuedBytes -= bytes;
      applicationFailed = true;
      connection?.fail(new FortiPiError("stream_overflow", { retryable: true }));
      return;
    }
    work.set(
      rootId,
      (work.get(rootId) ?? Promise.resolve()).then(async () => {
        try {
          if (!applicationFailed && !signal.aborted) await run();
        } catch (error) {
          applicationFailed = true;
          connection?.fail(failure(error));
        } finally {
          queued--;
          queuedBytes -= bytes;
        }
      }),
    );
  }
  function checkedNode(node: TreeNode): string {
    client.http.validation.assert("TreeNode", node);
    if (node.agentId !== callbacks.agentId || !channels.has(node.rootId))
      throw new FortiPiError("scope_mismatch");
    return node.rootId;
  }
  function send(command: TreeWireCommand, rootId: string): Promise<TreeReceipt | TreeSnapshot> {
    try {
      checkAbort(signal);
      channel(rootId);
      client.http.validation.assert("ClientCommand", command);
      if (!transportOpen || !connection) throw new FortiPiError("offline", { retryable: true });
      if (pending.size >= (client.http.protocol?.limits.socketBufferFrames ?? 256))
        throw new FortiPiError("stream_overflow", { retryable: true });
      if (pending.has(command.requestId)) throw new FortiPiError("request_in_flight");
      const prior = known.get(command.requestId);
      if (
        prior &&
        (prior.rootId !== rootId || canonicalJson(prior.command) !== canonicalJson(command))
      )
        throw new FortiPiError("request_identity_changed");
      if (!prior) {
        const bytes = new TextEncoder().encode(JSON.stringify(command)).length;
        const maximum = client.http.protocol?.limits.socketBufferBytes ?? 1048576;
        const frames = client.http.protocol?.limits.socketBufferFrames ?? 256;
        for (const [id, old] of known) {
          if (known.size < frames && knownBytes + bytes <= maximum) break;
          if (!pending.has(id)) {
            known.delete(id);
            knownBytes -= old.bytes;
          }
        }
        if (known.size >= frames || knownBytes + bytes > maximum)
          throw new FortiPiError("stream_overflow", { retryable: true });
        known.set(command.requestId, { command, rootId, bytes });
        knownBytes += bytes;
      }
      return new Promise((resolve, reject) => {
        const timer = setTimeout(() => {
          pending.delete(command.requestId);
          const issue = new FortiPiError("command_timeout", { retryable: true });
          reject(
            "body" in command.input
              ? new TreeCommandError(command as TreeCommand, issue, true)
              : issue,
          );
        }, client.http.options.timeoutMs ?? 30000);
        pending.set(command.requestId, { command, rootId, timer, resolve, reject });
        try {
          connection!.send(command);
        } catch (error) {
          clearTimeout(timer);
          pending.delete(command.requestId);
          const issue = failure(error);
          reject(
            "body" in command.input
              ? new TreeCommandError(command as TreeCommand, issue, true)
              : issue,
          );
        }
      });
    } catch (error) {
      const issue = failure(error);
      return Promise.reject(
        "body" in command.input ? new TreeCommandError(command as TreeCommand, issue) : issue,
      );
    }
  }
  function makeIntent(command: TreeCommand, rootId: string): TreeIntent {
    client.http.validation.assert("ClientCommand", command);
    if (!["tree.launch", "tree.input", "tree.control", "tree.reply"].includes(command.type))
      throw new FortiPiError("invalid_request");
    const value = immutable(structuredClone(command));
    let boundScope: string | undefined;
    return Object.freeze({
      command: value,
      send: async () => {
        const current = scopedCursor(rootId);
        const key = current ? cursorScopeKey(current) : undefined;
        if (boundScope && key !== boundScope)
          throw new TreeCommandError(value, new FortiPiError("intent_scope_changed"));
        if (transportOpen && key) boundScope ??= key;
        return (await send(value, rootId)) as TreeReceipt;
      },
    });
  }
  function effect<K extends TreeCommand["type"]>(
    node: TreeNode,
    type: K,
    operationId: Extract<TreeCommand, { type: K }>["input"]["operationId"],
    body: TreeLaunch | TreeInput | TreeControl | TreeReply,
  ): TreeIntent {
    return makeIntent(
      {
        type,
        requestId: body.requestId,
        input: { operationId, path: { id: node.nodeId }, query: {}, body },
      } as TreeCommand,
      checkedNode(node),
    );
  }
  const done = (async () => {
    let retries = 0,
      onlineSince = 0;
    try {
      while (!signal.aborted) {
        try {
          onlineSince = 0;
          callbacks.onStatus?.(retries ? "reconnecting" : "connecting");
          await client.negotiate(signal);
          let ticket = await client.tickets.tree(
            callbacks.agentId,
            roots.map((r) => r.rootId),
            actions,
            { signal },
          );
          for (let refreshes = 0; ; refreshes++) {
            const epoch = client.http.authenticationEpoch;
            for (const state of channels.values()) await state.acceptTicket(ticket);
            try {
              callbacks.onIdentity?.(structuredClone(ticket.identity));
            } catch {
              throw new FortiPiError("handler_failed");
            }
            for (const state of channels.values()) if (!state.initialized) await state.snapshot();
            // Replay arrives in the subscribe ACK with the socket open, so a replayed
            // typed request may await its reply without blocking connection setup.
            if (ticket.expiresAt > Date.now() + 1000 && epoch === client.http.authenticationEpoch)
              break;
            if (refreshes >= 2) throw new FortiPiError("unstable_credential_scope");
            ticket = await client.tickets.tree(
              callbacks.agentId,
              roots.map((r) => r.rootId),
              actions,
              { signal },
            );
          }
          subscriptions.clear();
          applicationFailed = false;
          connection = openStream(
            client.http,
            ticket.ticket,
            signal,
            async (frame) => {
              if ("durability" in frame) {
                const state = channel(frame.conversationId);
                if (frame.type === "tree.node.changed") {
                  const node = frame.payload as TreeNode;
                  if (node.rootId !== frame.conversationId || node.agentId !== callbacks.agentId)
                    throw new FortiPiError("scope_mismatch");
                }
                applyWork(
                  frame.conversationId,
                  () => state.apply(frame),
                  new TextEncoder().encode(JSON.stringify(frame)).length,
                );
                return;
              }
              if (frame.type === "resync_required") {
                connection?.fail(
                  new FortiPiError(
                    frame.reason === "cursor.expired" ? "cursor.expired" : "resync_required",
                    { retryable: true },
                  ),
                );
                return;
              }
              const rootId = subscriptions.get(frame.requestId);
              if (rootId) {
                if (frame.type === "error") throw FortiPiError.remote(frame.error);
                if (frame.type !== "ack" || frame.operationId !== "replayEvents")
                  throw new FortiPiError("invalid_wire");
                applyWork(
                  rootId,
                  async () => {
                    const state = channel(rootId);
                    await state.page(frame.receipt);
                    if (frame.receipt.hasMore && state.cursor.value < frame.receipt.through)
                      await state.replay(frame.receipt.through);
                    subscriptions.delete(frame.requestId);
                    if (!subscriptions.size) {
                      onlineSince = Date.now();
                      callbacks.onStatus?.("online");
                      readyResolve();
                    }
                  },
                  new TextEncoder().encode(JSON.stringify(frame)).length,
                );
                return;
              }
              const waiting = pending.get(frame.requestId);
              const entry = waiting ?? known.get(frame.requestId);
              if (!entry) throw new FortiPiError("unexpected_ack");
              if (frame.type === "error") {
                if (!waiting) return;
                clearTimeout(waiting.timer);
                pending.delete(frame.requestId);
                const issue = FortiPiError.remote(frame.error);
                waiting.reject(
                  "body" in entry.command.input
                    ? new TreeCommandError(entry.command as TreeCommand, issue)
                    : issue,
                );
                return;
              }
              if (frame.operationId !== entry.command.input.operationId || !("receipt" in frame))
                throw new FortiPiError("invalid_wire");
              if (frame.operationId === "snapshotSubagents") {
                const snapshot = frame.receipt;
                if (
                  snapshot.root.nodeId !== entry.command.input.path.id ||
                  snapshot.root.rootId !== entry.rootId ||
                  snapshot.root.agentId !== callbacks.agentId ||
                  snapshot.nodes.some(
                    (n) => n.rootId !== entry.rootId || n.agentId !== callbacks.agentId,
                  )
                )
                  throw new FortiPiError("scope_mismatch");
              } else {
                const receipt = frame.receipt as TreeReceipt;
                if (
                  receipt.requestId !== (entry.command as TreeCommand).input.body.requestId ||
                  receipt.node.rootId !== entry.rootId ||
                  receipt.node.agentId !== callbacks.agentId ||
                  (frame.operationId === "launchSubagent"
                    ? receipt.node.parentId
                    : receipt.node.nodeId) !== entry.command.input.path.id
                )
                  throw new FortiPiError("scope_mismatch");
              }
              if (waiting) {
                clearTimeout(waiting.timer);
                pending.delete(frame.requestId);
                waiting.resolve(frame.receipt as TreeReceipt | TreeSnapshot);
              }
            },
            () =>
              roots.map((root) => {
                transportOpen = true;
                const requestId = globalThis.crypto.randomUUID();
                subscriptions.set(requestId, root.rootId);
                return {
                  type: "conversation.subscribe",
                  requestId,
                  input: {
                    operationId: "replayEvents",
                    path: { id: root.rootId },
                    query: { after: channel(root.rootId).cursor.value },
                  },
                } as const;
              }),
          );
          await connection.done;
          if (!signal.aborted) throw new FortiPiError("disconnected", { retryable: true });
        } catch (error) {
          transportOpen = false;
          const issue = failure(error);
          if (onlineSince && Date.now() - onlineSince >= 30000) retries = 0;
          stopPending(issue);
          await Promise.all(work.values());
          connection?.close();
          connection = undefined;
          if (signal.aborted) break;
          if (issue.code === "cursor.expired" || issue.code === "resync_required") {
            for (const state of channels.values()) state.reset();
          } else if (
            [
              "unauthenticated",
              "unauthorized",
              "cursor.invalid",
              "handler_failed",
              "invalid_wire",
              "scope_mismatch",
              "conflicting_event_identity",
              "invalid_replay",
              "unexpected_ack",
            ].includes(issue.code) ||
            (![
              "event_gap",
              "stream_overflow",
              "disconnected",
              "handshake_failed",
              "handshake_timeout",
              "subscribe_timeout",
            ].includes(issue.code) &&
              !issue.retryable)
          ) {
            throw issue;
          }
          if (++retries > (callbacks.maxReconnects ?? 8)) throw issue;
          const pressure = issue.details?.pressure;
          if (pressure && pressure.action !== "retry-later") throw issue;
          callbacks.onStatus?.("reconnecting", issue);
          const wait = Math.max(
            issue.retryAfterMs ?? issue.details?.retryAfterMs ?? 0,
            pressure?.retryAt === undefined ? 0 : pressure.retryAt - Date.now(),
            Math.min(30000, 250 * 2 ** Math.min(retries - 1, 7)) *
              (0.75 + (client.http.options.random ?? Math.random)() / 2),
          );
          await delay(Math.min(86400000, wait), signal);
        } finally {
          transportOpen = false;
        }
      }
    } catch (error) {
      readyReject(error);
      throw error;
    } finally {
      connection?.close();
      stopPending(new FortiPiError("closed"));
      await Promise.all(work.values());
      readyReject(new FortiPiError("closed"));
      callbacks.onStatus?.(signal.aborted ? "closed" : "paused");
    }
  })();
  void done.catch(() => {});
  return {
    ready,
    done,
    cursor: (rootId) => channel(rootId).cursor.value,
    scope: scopedCursor,
    snapshot: (rootId, query = {}) =>
      send(
        {
          type: "tree.snapshot",
          requestId: globalThis.crypto.randomUUID(),
          input: {
            operationId: "snapshotSubagents",
            path: { id: rootId },
            query: structuredClone(query),
          },
        },
        rootId,
      ) as Promise<TreeSnapshot>,
    intent: (node, command) => {
      client.http.validation.assert("ClientCommand", command);
      if (command.input.path.id !== node.nodeId) throw new FortiPiError("scope_mismatch");
      return makeIntent(command, checkedNode(node));
    },
    launch: (node, title) =>
      effect(node, "tree.launch", "launchSubagent", {
        requestId: globalThis.crypto.randomUUID(),
        expectedGeneration: node.generation,
        title,
      }),
    input: (node, content, mode = "queue") =>
      effect(node, "tree.input", "inputSubagent", {
        requestId: globalThis.crypto.randomUUID(),
        expectedGeneration: node.generation,
        expectedActiveGeneration: node.activeGeneration,
        mode,
        content,
      }),
    interrupt: (node) =>
      effect(node, "tree.control", "controlSubagent", {
        requestId: globalThis.crypto.randomUUID(),
        expectedGeneration: node.generation,
        expectedActiveGeneration: node.activeGeneration,
        action: "interrupt",
      }),
    closeTree: (node) =>
      effect(node, "tree.control", "controlSubagent", {
        requestId: globalThis.crypto.randomUUID(),
        expectedGeneration: node.generation,
        expectedActiveGeneration: node.activeGeneration,
        action: "close",
      }),
    reply: (node, request, choice, content = "") => {
      checkedNode(node);
      client.http.validation.assert("TreePendingRequest", request);
      if (
        request.nodeId !== node.nodeId ||
        request.activeGeneration !== node.activeGeneration ||
        !request.allowed.includes(choice) ||
        (request.kind === "approval"
          ? !["approve", "reject"].includes(choice) || request.operationDigest === null
          : !["resume", "next-submit"].includes(choice) || request.operationDigest !== null)
      )
        throw new FortiPiError("invalid_request");
      return effect(node, "tree.reply", "replySubagent", {
        requestId: globalThis.crypto.randomUUID(),
        pendingRequestId: request.requestId,
        expectedGeneration: node.generation,
        expectedActiveGeneration: request.activeGeneration,
        expectedVersion: request.expectedVersion,
        reply: choice,
        content,
      });
    },
    detach: () => controller.abort(),
  };
}
