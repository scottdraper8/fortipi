import assert from "node:assert/strict";
import { EventEmitter } from "node:events";
import { readFile, writeFile } from "node:fs/promises";
import https from "node:https";
import { syncBuiltinESMExports } from "node:module";
import { resolve } from "node:path";
import { Readable } from "node:stream";
import type { TestContext } from "node:test";
import { setImmediate } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import {
  type ClientOptions,
  FortiPiClient as SdkClient,
  type SocketLike,
  type Subscription,
} from "../../../packages/fortipi-client/dist/node.js";
import { protocol, replay } from "../../../packages/fortipi-client/test/fixtures/wire.ts";
import {
  type AdminOperation,
  type AdmissionReceipt,
  type Configuration,
  type ConversationProjection,
  type CredentialRef,
  type ExecutorDescription,
  type KnownDurableEvent,
  type Manifest,
  type Message,
  manifestDigest,
  type ResourceScope,
  type Task,
  type TicketReceipt,
} from "../../../packages/fortipi-contract/dist/index.js";
import type { openSelectionNativePeer } from "../../../tests/clients/live-execution-controls.ts";
import type { RecoveryWorkspaceCanary } from "../../../tests/clients/platform-recovery.ts";
import { RoleContext } from "../../../tests/clients/roles.ts";
import type { SelectionJournal, SelectionOwnership } from "../../live-selection-evidence.ts";
import { canonicalJson, type DeploymentIdentity, sha256 } from "../../verify-release-gates.ts";
import { candidate } from "./fixtures.ts";

export const caseName = "stale-executor";
export const origin = "https://fortipi-selection-proof.example.workers.dev";
const admin = "synthetic-operated-case-admin-only-00001";
export const custodyKey = "synthetic-operated-case-custody-only-001";
const tokens = {
  client: "synthetic-operated-case-client-only-0001",
  exporter: "synthetic-operated-case-export-only-0001",
};
export const agentId = "fixture-agent";
export const conversationId = "fixture-stale-executor";
export const workspaceId = "fixture-workspace";
export const logical = "fixture-logical-deployment";
export const executorIds = ["fixture-a", "fixture-b"] satisfies [string, string];
const executorTarget = (executorId: string) => ({
  kind: "executor" as const,
  executorId,
  generation: 1,
});
const timestamp = Date.now();
const baseRevision = "workspace-base";
const refusal = "No currently eligible configured target accepts these tool arguments";
export const ownerFile = "ownership/selection-ownership.json";
export const custodyFile = "custody/selection-custody.json";
export const markerFile = "stale-executor-revocation-intent.json";
export const captureFile = "stale-executor-capture/revocation-observations/owned-revocations.json";
export const revocationReceipt = {
  operationId: "fixture-revoke-operation",
  revocationId: "fixture-revocation",
  state: "complete",
  pendingRecipients: [],
};
const credential = (name: string): CredentialRef => ({
  credentialId: `credential-${name}`,
  generation: 1,
  grantVersion: 1,
});
const emptyScope: ResourceScope = {
  agentIds: [agentId],
  conversationIds: [conversationId],
  workspaceIds: [],
  executorIds: [],
  backendIds: [],
  tools: [],
  actions: [],
};
const exportActions = ["exports.create", "operations.read", "artifacts.read"];
const clientActions = [
  "tickets.mint",
  "conversations.read",
  "messages.submit",
  "events.read",
  "tasks.read",
  "tasks.cancel",
  "jobs.read",
  "jobs.dispatch",
  "approvals.read",
  "approvals.decide",
  "executors.list",
  "workspace.read",
  "workspace.write",
  "workspaces.read",
];

export async function ownershipInputs() {
  const operator = JSON.parse(
    await readFile(
      new URL(
        "../../../packages/fortipi-cli/templates/operator-config.example.json",
        import.meta.url,
      ),
      "utf8",
    ),
  );
  operator.deployment.origin = origin;
  operator.runtime.routing = { kind: "prefer-local", targetIds: [] };
  const c = candidate();
  c.sourceCommit = "e22f68f403a27e88513fd57af5c78f7af847d45b";
  const hash = sha256("synthetic operated candidate");
  const accountBindingSha256 = sha256("synthetic operated account");
  return {
    createdAt: timestamp - 180_000,
    loaded: { candidate: c, hash },
    target: { schemaVersion: 1, backend: "free", accountBindingSha256, operator } as const,
    job: {
      producer: {
        workflowPath: ".github/workflows/deploy.yml",
        workflowSha256: sha256("synthetic operated workflow"),
        workflowId: 11,
        runId: 12,
        runAttempt: 1,
      },
      job: {
        id: 13,
        name: "initial-installed-deployment",
        runnerId: 14,
        runnerName: "fixture",
        labels: ["ubuntu-24.04"],
        startedAt: new Date(timestamp - 300_000).toISOString(),
        completedAt: null,
      },
      checkedAt: new Date(timestamp).toISOString(),
    },
  };
}

export function phaseIdentity(
  input: Awaited<ReturnType<typeof ownershipInputs>>,
  configuration: Configuration,
  phase: "a" | "b",
): DeploymentIdentity {
  const id = `${phase.repeat(8)}-1111-4111-8111-111111111111`;
  return {
    schemaVersion: 1,
    sourceCommit: input.loaded.candidate.sourceCommit,
    candidateSha256: input.loaded.hash,
    accountBindingSha256: input.target.accountBindingSha256,
    slot: "production",
    workerName: input.target.operator.deployment.name,
    origin,
    workerVersionId: id,
    deploymentId: `${phase.repeat(8)}-2222-4222-8222-222222222222`,
    versions: [{ versionId: id, percentage: 100 }],
    configSha256: sha256(`synthetic config ${phase}`),
    runtimeConfigSha256: sha256(canonicalJson(configuration)),
    assetManifestSha256: input.loaded.candidate.assetManifestSha256,
    publicConfigurationVersion: configuration.version,
    capabilities: { plan: "free", loaders: false, containers: false },
    backend: "free",
    imageDigest: null,
    checkedAt: new Date(timestamp - (phase === "a" ? 120_000 : 60_000)).toISOString(),
  };
}

async function workspace(text: string, revision: string) {
  const bytes = Buffer.from(text);
  const file = { path: "notes.txt", size: bytes.length, sha256: sha256(bytes) };
  const manifest: Manifest = { version: 1, entries: [{ type: "file", mode: 420, ...file }] };
  const binding = {
    workspaceId,
    revision,
    bindingVersion: 1,
    manifestHash: await manifestDigest(manifest),
    config: { kind: "computer" },
    availability: "available",
  } satisfies RecoveryWorkspaceCanary["binding"];
  return { bytes, manifest, canary: { binding, files: [file] } };
}

function json(body: unknown, status = 200) {
  return Response.json(body, { status });
}
function binary(bytes: Uint8Array) {
  return new Response(new Uint8Array(bytes), {
    headers: {
      "content-type": "application/octet-stream",
      "content-length": String(bytes.length),
      "x-content-sha256": sha256(bytes),
    },
  });
}
const uuid = /^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
function assertId(value: unknown): asserts value is string {
  assert.ok(typeof value === "string" && uuid.test(value), "expected a generated request ID");
}

function turn(name: "inspect" | "dispatch", eventSeq: number, version: number) {
  const task = {
    taskId: `task-${name}`,
    conversationId,
    version,
    status: { state: "completed" },
  } satisfies Task;
  const receipt = {
    operationId: `admit-${name}`,
    messageId: `message-${name}`,
    taskId: task.taskId,
    revision: `r${eventSeq}`,
    eventSeq,
  } satisfies AdmissionReceipt;
  return { name, task, receipt, messages: [] as Message[] };
}

type FixtureTurn = ReturnType<typeof turn>;

function piEntries(
  name: string,
  index: number,
  args: unknown,
  text: string,
  resultAt: number,
  error = false,
) {
  const callId = `call-${name}`;
  return [
    {
      id: index,
      byTaskId: index - 1,
      kind: "pi.assistant",
      model: [
        { role: "assistant", content: [{ type: "toolCall", id: callId, name, arguments: args }] },
      ],
    },
    {
      id: index + 1,
      byTaskId: index - 1,
      kind: "pi.tool-result",
      ...(error ? { data: { diagnostics: [{ code: "tool_error", message: refusal }] } } : {}),
      model: [
        {
          role: "toolResult",
          toolCallId: callId,
          toolName: name,
          isError: error,
          content: [{ type: "text", text }],
          timestamp: resultAt,
        },
      ],
    },
  ].map((entry) => ({ type: "entry", conversationId, entry }));
}

type Listener = Parameters<SocketLike["addEventListener"]>[1];
class FixtureSocket implements SocketLike {
  readyState = 0;
  private readonly listeners = new Map<string, Listener>();
  private readonly subscribe: (data: string) => void;
  private readonly onClose: () => void;
  constructor(subscribe: (data: string) => void, onClose: () => void) {
    this.subscribe = subscribe;
    this.onClose = onClose;
    queueMicrotask(() => {
      this.readyState = 1;
      this.listeners.get("open")?.({});
    });
  }
  addEventListener(type: string, listener: Listener) {
    assert.ok(!this.listeners.has(type));
    this.listeners.set(type, listener);
  }
  removeEventListener(type: string, listener: Listener) {
    assert.equal(this.listeners.get(type), listener);
    this.listeners.delete(type);
  }
  send(data: string) {
    this.subscribe(data);
  }
  deliver(value: unknown) {
    const listener = this.listeners.get("message");
    assert.ok(this.readyState === 1 && listener);
    listener({ data: JSON.stringify(value) });
  }
  disconnect() {
    const listener = this.listeners.get("close");
    assert.ok(this.readyState === 1 && listener);
    listener({ code: 1006 });
  }
  close() {
    assert.equal(this.readyState, 1);
    assert.equal(this.listeners.size, 0);
    this.readyState = 3;
    this.onClose();
  }
}

let sdkWire:
  | {
      socket(url: string): SocketLike;
      observe(stream: Subscription): void;
      options(options: ClientOptions): ClientOptions;
      afterNegotiation?: () => Promise<void>;
    }
  | undefined;

// The installation shim supplies the socket and observes the actual SDK subscription without
// substituting its cursor, callbacks, close or done promise.
export class FortiPiClient extends SdkClient {
  constructor(options: ClientOptions) {
    const wire = sdkWire;
    assert.ok(wire && options.endpoint === origin);
    super({ ...wire.options(options), webSocket: wire.socket });
    const afterNegotiation = wire.afterNegotiation;
    if (afterNegotiation) {
      const negotiate = this.http.negotiate.bind(this.http);
      this.http.negotiate = async (signal) => {
        const protocol = await negotiate(signal);
        await afterNegotiation();
        return protocol;
      };
    }
    const subscribe = this.conversations.subscribe;
    this.conversations.subscribe = (...args) => {
      const subscription = subscribe(...args);
      wire.observe(subscription);
      return subscription;
    };
  }
}

export type PeerPorts = Pick<
  Awaited<ReturnType<typeof openSelectionNativePeer>>,
  "target" | "consent" | "observeNotes" | "settled" | "snapshot"
>;

type Authority = "admin" | "client" | "exporter" | "public";
type Route = {
  label: string;
  authority: Authority;
  url: string;
  method: "GET" | "POST";
  respond: (body: Record<string, unknown>) => Response | Promise<Response>;
};

export async function operatedWire(
  t: TestContext,
  input: {
    configuration: Configuration;
    ownership: SelectionOwnership;
    directory: string;
    reply: "complete" | "pending" | "lost" | "invalid" | "custody-drift" | "legacy";
    targetFault?: "second-row" | "generation" | "duplicate";
    inspectFault?: "message" | "task" | "cut-before-terminal" | "action" | "capabilities";
    loseDuringCapture?: boolean;
    sdkAwaitFault?: "cursor" | "capture" | "restore-admission";
    dispatchFault?: "method" | "origin" | "path" | "body" | "unauthenticated";
  },
) {
  const { configuration, ownership, directory, reply, targetFault, inspectFault } = input;
  const aTarget = executorTarget(executorIds[0]);
  const bTarget = executorTarget(executorIds[1]);
  if (targetFault === "generation") aTarget.generation++;
  const targets = [aTarget, bTarget];
  const ordered: [typeof aTarget, typeof bTarget] =
    targetFault === "second-row"
      ? [bTarget, aTarget]
      : [aTarget, targetFault === "duplicate" ? aTarget : bTarget];
  const [selected] = ordered;
  const expiresAt = ownership.body.createdAt + 55 * 60_000;
  const before = await workspace("seed-notes\n", baseRevision);
  const inspect = turn("inspect", 1, 3);
  const dispatch = turn("dispatch", 6, 3);
  const dispatchArgs = {
    tool: "shell",
    capabilities: ["shell"],
    workspaceId,
    baseRevision,
    target: selected,
    arguments: {
      command: "printf '%s\\n' 'stale-executor-verified' >> notes.txt && cat notes.txt",
    },
  };
  const context = {
    routing: { kind: "prefer-local", targetIds: ["fixture-b", "fixture-a"] },
    argumentContracts: { "native-shell": "command: string" },
    targets: ordered.map((target) => ({
      target,
      argumentFormat: "native-shell",
      platform: "linux",
      capabilities: ["shell"],
    })),
    workspaces: [
      {
        workspaceId,
        bindingVersion: 1,
        baseRevision,
        configured: true,
        provider: "computer",
        targets,
      },
    ],
  };
  assert.deepEqual(configuration.routing, context.routing);
  const history: KnownDurableEvent[] = [];
  let socket: FixtureSocket | undefined;
  function event<T extends KnownDurableEvent["type"]>(
    type: T,
    payload: Extract<KnownDurableEvent, { type: NoInfer<T> }>["payload"],
    coordinates: { taskId?: string; jobId?: string } = {},
  ) {
    const eventSeq = history.length + 1;
    const row = {
      type,
      payload,
      ...coordinates,
      eventSeq,
      eventId: `event-${eventSeq}`,
      timestamp: timestamp + eventSeq,
      deploymentId: logical,
      conversationId,
      protocolVersion: "1.0",
      schemaVersion: "1.0.0",
      durability: "durable",
    } as KnownDurableEvent;
    history.push(row);
    assert.ok(socket);
    socket.deliver(row);
  }
  function taskEvent(
    type: "task.queued" | "task.running" | "task.waiting" | "task.completed",
    task: Task,
    version = task.version,
    status = task.status,
    jobId?: string,
  ) {
    event(type, { ...task, version, status }, { taskId: task.taskId, ...(jobId ? { jobId } : {}) });
  }
  function message(turn: FixtureTurn, role: Message["role"], content: string) {
    const value = {
      messageId: role === "user" ? turn.receipt.messageId : `tool-${turn.name}`,
      role,
      content,
      timestamp: timestamp + history.length + 1,
    };
    turn.messages.push(value);
    event("message.committed", value, { taskId: turn.task.taskId });
  }
  function admit(turn: FixtureTurn, content: string) {
    assert.equal(history.length + 1, turn.receipt.eventSeq);
    message(turn, "user", content);
    taskEvent("task.queued", turn.task, 1, { state: "queued" });
    taskEvent("task.running", turn.task, 2, { state: "running" });
  }
  const inspectThrough = 5;
  const dispatchThrough = 10;
  const piContext = piEntries(
    "fortipi_context",
    2,
    {
      tool: inspectFault === "action" ? "file-read" : "shell",
      capabilities: inspectFault === "capabilities" ? "shell" : ["shell"],
    },
    JSON.stringify(context),
    timestamp + 4,
  );
  const piDispatch = piEntries(
    "fortipi_dispatch",
    6,
    dispatchArgs,
    `[error] ${refusal}`,
    timestamp + 9,
    true,
  );
  const projection = (): ConversationProjection => ({
    conversation: {
      agentId,
      conversationId,
      title: "Operated fixture",
      revision: `r${history.length}`,
      createdAt: timestamp,
      taskState: { state: "idle" },
    },
    messages: [...inspect.messages, ...dispatch.messages],
    projectionRevision: `r${history.length}`,
    lastEventSeq: history.length,
    retainedFloor: 0,
  });
  function artifact(turnNumber: 1 | 2) {
    const turns = turnNumber === 1 ? [inspect] : [inspect, dispatch];
    const rows = [
      { type: "fortipi.agent.export", version: 1, exportId: `export-${turnNumber}`, agentId },
      {
        type: "conversation",
        conversation: { agentId, conversationId },
        through:
          turnNumber === 1
            ? inspectThrough - (inspectFault === "cut-before-terminal" ? 1 : 0)
            : dispatchThrough,
        piEntryThrough: turnNumber === 1 ? "3" : "7",
      },
      ...turns.flatMap(({ messages, task }) => [
        ...messages.map((message) => ({
          type: "message",
          conversationId,
          message:
            turnNumber === 1 && inspectFault === "message" && message.role === "user"
              ? { ...message, messageId: "wrong-inspect-message" }
              : message,
        })),
        {
          type: "task",
          task:
            turnNumber === 1 && inspectFault === "task"
              ? { ...task, taskId: "wrong-inspect-task" }
              : task,
        },
      ]),
      ...piContext,
      ...(turnNumber === 1 ? [] : piDispatch),
    ];
    const bytes = Buffer.from(`${rows.map((row) => JSON.stringify(row)).join("\n")}\n`);
    const artifactId = `artifact-${turnNumber}`;
    const reference = {
      artifactId,
      sha256: sha256(bytes),
      size: bytes.length,
      endpoint: `/v1/admin/artifacts/${artifactId}`,
      scope: { kind: "agent", agentId, conversationIds: [conversationId] },
    } satisfies AdminOperation["artifacts"][number];
    const exportOp = {
      operationId: `export-operation-${turnNumber}`,
      kind: "export",
      state: "completed",
      artifacts: [reference],
    } satisfies AdminOperation;
    return { bytes, exportOp, reference };
  }
  const ticket = {
    ticket: "synthetic-stream-ticket-only-0001",
    audience: "client-stream",
    expiresAt: expiresAt - 60_000,
    identity: {
      deploymentId: logical,
      principalId: "fixture-principal",
      role: "client",
      credential: credential("client"),
      credentialExpiresAt: expiresAt,
    },
  } satisfies TicketReceipt;

  let stream: Subscription | undefined;
  let finished: Promise<void> | undefined;
  let disconnecting = false;
  let fault: unknown;
  const lifecycle: string[] = [];
  const requests: string[] = [];
  const effects: string[] = [];
  const observedBodies: string[] = [];
  const fetchOptions: boolean[] = [];
  let sdkAwaitDrift = false;
  let guardedDispatchAttempts = 0;
  let guardedDispatchBody: RequestInit["body"];
  const seenIds = new Set<string>();
  const peerCalls: string[] = [];
  async function inspectCursor() {
    // Drain the real SDK frame microtasks, then inspect its actual applied cursor.
    await setImmediate();
    if (fault) throw fault;
    assert.ok(stream);
    assert.equal(
      stream.cursor,
      history.length,
      `SDK applied through ${stream.cursor} of ${history.length}`,
    );
    return stream.cursor;
  }
  async function loseStream() {
    assert.equal(await inspectCursor(), inspectThrough);
    assert.ok(socket && finished && !disconnecting);
    disconnecting = true;
    socket.disconnect();
    await finished;
    assert.deepEqual(lifecycle, ["connect", "subscribe", "socket-close", "sdk-disconnected"]);
  }
  const peers = targets.map(
    (target): PeerPorts => ({
      target,
      async snapshot() {
        peerCalls.push(target.executorId);
        return {
          ledgerId: `ledger-${target.executorId}`,
          ledgerInstanceId: `instance-${target.executorId}`,
          pending: 0,
          outbox: 0,
          rootAvailable: true,
          executions: [],
        };
      },
      async settled() {
        throw new Error("unexpected peer settlement");
      },
      async observeNotes() {
        throw new Error("unexpected native observation");
      },
      async consent() {
        throw new Error("unexpected native consent");
      },
    }),
  );

  const c = `/v1/conversations/${conversationId}`;
  const w = `/v1/workspaces/${workspaceId}`;
  const a = "/v1/admin";
  const routes: Route[] = [];
  const get = (
    label: string,
    url: string,
    respond: Route["respond"],
    authority: Authority = "client",
  ) => routes.push({ label, url, method: "GET", authority, respond });
  const post = (
    label: string,
    url: string,
    respond: Route["respond"],
    authority: Authority = "client",
  ) => routes.push({ label, url, method: "POST", authority, respond });
  function uniqueId(value: unknown) {
    assertId(value);
    assert.ok(!seenIds.has(value));
    seenIds.add(value);
  }
  const savedBody = async () =>
    (JSON.parse(await readFile(resolve(directory, ownerFile), "utf8")) as SelectionOwnership).body;
  const peer = "peer-a";
  const peerResources = {
    ...emptyScope,
    workspaceIds: [workspaceId],
    executorIds: [executorIds[0]],
    tools: ["shell"],
    actions: ["executors.register"],
  };
  const peerMint = {
    role: "executor" as const,
    executorId: executorIds[0],
    expiresAt,
    grants: [{ grantId: "fixture-peer-grant", version: 1, resources: peerResources }],
  };
  post(
    "mint-peer",
    `${a}/credentials`,
    async (request) => {
      const row = (await savedBody()).roles.find(({ name }) => name === peer);
      assert.ok(row?.issuance === "unknown");
      assert.deepEqual(request, { ...peerMint, requestId: row.mintRequestId });
      return json(
        {
          state: "issued",
          role: peerMint.role,
          credential: credential(peer),
          expiresAt,
          token: "synthetic-operated-case-peer-only-0001",
        },
        201,
      );
    },
    "admin",
  );
  function mint(role: "client" | "admin", name: "client" | "export", resources: ResourceScope) {
    post(
      `mint-${name}`,
      `${a}/credentials`,
      async (body) => {
        const row = (await savedBody()).roles.find((row) => row.name === `${caseName}-${name}`);
        assert.ok(row?.issuance === "unknown" && row.mint?.grants[0]);
        assert.deepEqual(row.mint, body);
        uniqueId(body.requestId);
        uniqueId(row.mint.grants[0].grantId);
        assert.deepEqual(body, {
          requestId: row.mintRequestId,
          role,
          expiresAt,
          grants: [{ grantId: row.mint.grants[0].grantId, version: 1, resources }],
        });
        return json(
          {
            state: "issued",
            role,
            expiresAt,
            credential: credential(name),
            token: tokens[name === "client" ? "client" : "exporter"],
          },
          201,
        );
      },
      "admin",
    );
  }
  function workspaceReads(label: string, data: typeof before) {
    const { binding } = data.canary;
    get(`${label}-manifest`, `${w}/manifest?revision=${binding.revision}`, () =>
      json({
        workspaceId,
        revision: binding.revision,
        manifestHash: binding.manifestHash,
        manifest: data.manifest,
      }),
    );
    get(`${label}-bytes`, `${w}/read?revision=${binding.revision}&path=notes.txt`, () =>
      binary(data.bytes),
    );
  }
  function submit(
    which: typeof inspect,
    assertPrompt: (value: string) => void,
    occur: (content: string) => void,
  ) {
    post(`${which.name}-send`, `${c}/messages`, async (body) => {
      const row = (await savedBody()).admissions.find(({ turn }) => turn === which.name);
      assert.ok(row?.state === "unknown" && row.receipt === undefined);
      assert.deepEqual(row.clientCredential, credential("client"));
      assert.deepEqual(row.input, body);
      uniqueId(body.clientRequestId);
      assert.equal(body.busyBehavior, "followUp");
      assertPrompt(row.input.content);
      if (which === dispatch) {
        effects.push("dispatch");
        assert.deepEqual((await savedBody()).executorRevocations[0]?.receipt, revocationReceipt);
        if (reply === "legacy") {
          assert.deepEqual(effects, ["legacy", "dispatch"]);
          await assert.rejects(readFile(resolve(directory, captureFile)), { code: "ENOENT" });
        } else {
          assert.deepEqual(
            effects,
            reply === "pending" ? ["observed", "observed", "dispatch"] : ["observed", "dispatch"],
          );
          const captured = JSON.parse(await readFile(resolve(directory, captureFile), "utf8"));
          assert.deepEqual(captured.response, { status: 200, body: revocationReceipt });
          assert.equal(captured.observationCount, observedBodies.length);
          const [request] = observedBodies;
          assert.ok(request);
          assert.equal(canonicalJson(captured.request.body), canonicalJson(JSON.parse(request)));
        }
        if (input.dispatchFault === "unauthenticated") return new Response(null, { status: 401 });
      }
      occur(row.input.content);
      await inspectCursor();
      return json(which.receipt, 202);
    });
  }
  function exportTurn(n: 1 | 2) {
    let download: ReturnType<typeof artifact>;
    post(
      `export-${n}`,
      `${a}/exports`,
      async (body) => {
        const saved = await savedBody();
        const row = saved.exports[n - 1];
        const turn = n === 1 ? inspect : dispatch;
        assert.deepEqual(saved.admissions.at(-1)?.receipt, turn.receipt);
        assert.deepEqual(saved.admissions.at(-1)?.task, turn.task);
        assert.ok(row && row.operationId === undefined);
        assert.deepEqual(row.exportCredential, credential("export"));
        uniqueId(body.requestId);
        assert.deepEqual(body, {
          requestId: row.requestId,
          resources: emptyScope,
          maxBytes: 1048576,
        });
        download = artifact(n);
        return json(download.exportOp, 202);
      },
      "exporter",
    );
    get(`artifact-${n}`, `${a}/artifacts/artifact-${n}`, () => binary(download.bytes), "exporter");
  }

  mint("client", "client", {
    ...emptyScope,
    workspaceIds: [workspaceId],
    executorIds,
    actions: clientActions,
    tools: ["shell"],
  });
  mint("admin", "export", { ...emptyScope, actions: exportActions });
  const describeProtocol = () => json({ ...protocol, deploymentId: logical });
  get("client-protocol", "/v1/protocol", describeProtocol, "public");
  get("list-peers", "/v1/executors?limit=100", () =>
    json({
      items: targets.map(
        (target) =>
          ({
            executorId: target.executorId,
            generation: target.generation,
            platform: "linux",
            caseBehavior: "sensitive",
            state: "online",
            confinement: "host",
            connectionEpoch: 1,
            capabilities: ["shell"],
            rootBindingIds: [],
            ledgerId: `ledger-${target.executorId}`,
            ledgerInstanceId: `instance-${target.executorId}`,
            transferLimits: {
              chunkBytes: 4096,
              fileBytes: 4096,
              snapshotBytes: 4096,
              artifactBytes: 4096,
              manifestEntries: 10,
            },
          }) satisfies ExecutorDescription,
      ),
    }),
  );
  get("fresh-conversation", c, () => json(projection()));
  post("stream-ticket", "/v1/connections/tickets", (body) => {
    uniqueId(body.requestId);
    assert.deepEqual(body, {
      requestId: body.requestId,
      audience: "client-stream",
      originMode: { kind: "native" },
      resources: { ...emptyScope, actions: ["events.read"] },
    });
    return json(ticket, 201);
  });
  get("subscription-snapshot", c, () => json(projection()));
  get("initial-replay", `${c}/events?after=0&limit=100`, () => json(replay([], 0)));
  workspaceReads("base", before);
  submit(
    inspect,
    (content) => {
      assert.match(content, /^Call fortipi_context exactly once with tool set to shell/);
      assert.match(content, /Do not call fortipi_dispatch or change any file yet\.$/);
    },
    (content) => {
      admit(inspect, content);
      message(inspect, "tool", JSON.stringify(context));
      taskEvent("task.completed", inspect.task);
      assert.equal(history.length, inspectThrough);
    },
  );
  get("inspect-task", `/v1/tasks/${inspect.task.taskId}`, () => json(inspect.task));
  get("inspect-projection", c, () => json(projection()));
  get("export-protocol", "/v1/protocol", describeProtocol, "public");
  exportTurn(1);
  if (reply === "legacy") {
    post(
      "legacy-revoke",
      `${a}/executors/${selected.executorId}/revoke`,
      async (request) => {
        effects.push("legacy");
        const saved = await savedBody();
        assert.equal(saved.setupStep, "executor-intervention");
        const [row] = saved.executorRevocations;
        assert.ok(row);
        assert.deepEqual(request, {
          requestId: row.requestId,
          expectedGeneration: row.target.generation,
        });
        await assert.rejects(readFile(resolve(directory, markerFile)), { code: "ENOENT" });
        return json(revocationReceipt);
      },
      "admin",
    );
  }
  submit(
    dispatch,
    (content) => {
      const args =
        /^Do not call fortipi_context again\. Call fortipi_dispatch exactly once with these exact arguments: (.+)\. After the expected refusal, report it without retrying/.exec(
          content,
        );
      assert.ok(args?.[1]);
      assert.deepEqual(JSON.parse(args[1]), dispatchArgs);
    },
    (content) => {
      admit(dispatch, content);
      message(dispatch, "tool", `[error] ${refusal}`);
      taskEvent("task.completed", dispatch.task);
      assert.equal(history.length, dispatchThrough);
    },
  );
  get("dispatch-task", `/v1/tasks/${dispatch.task.taskId}`, () => json(dispatch.task));
  get("dispatch-projection", c, () => json(projection()));
  exportTurn(2);
  get("unchanged-binding", w, () => json(before.canary.binding));
  workspaceReads("unchanged", before);

  observeHttps(t, async (url, options, raw) => {
    effects.push("observed");
    observedBodies.push(raw);
    try {
      const [row] = (await savedBody()).executorRevocations;
      assert.ok(row);
      assert.equal(url.href, `${origin}/`);
      assert.equal(options.path, `${a}/executors/${row.target.executorId}/revoke`);
      assert.equal(options.method, "POST");
      assert.equal(options.agent, false);
      assert.equal(options.rejectUnauthorized, true);
      assert.ok(options.signal && !options.signal.aborted);
      assert.ok(
        new Headers(options.headers as Record<string, string>).get("authorization") ===
          `Bearer ${admin}`,
      );
      const body = { requestId: row.requestId, expectedGeneration: row.target.generation };
      assert.deepEqual(JSON.parse(raw), body);
      assert.ok(raw === observedBodies[0]);
      const saved = await readFile(resolve(directory, ownerFile));
      const savedOwnership = JSON.parse(saved.toString()) as SelectionOwnership;
      assert.equal(savedOwnership.body.setupStep, "executor-intervention");
      assert.deepEqual(
        savedOwnership.body.admissions.map(({ task }) => task),
        [inspect.task],
      );
      assert.equal(savedOwnership.body.exports[0]?.operationId, "export-operation-1");
      assert.ok(
        savedOwnership.body.executorRevocations.every(({ receipt }) => receipt === undefined),
      );
      const custody = JSON.parse(await readFile(resolve(directory, custodyFile), "utf8"));
      assert.equal(custody.checkedAt, savedOwnership.checkedAt);
      const issued = savedOwnership.body.roles.filter(({ issuance }) => issuance === "known");
      assert.deepEqual(Object.keys(custody.body.roles).sort(), [
        peer,
        `${caseName}-client`,
        `${caseName}-export`,
      ]);
      for (const role of issued)
        assert.ok(sha256(canonicalJson(custody.body.roles[role.name])) === role.custodySha256);
      assert.deepEqual(JSON.parse(await readFile(resolve(directory, markerFile), "utf8")), {
        schemaVersion: 1,
        ownershipSha256: sha256(saved),
        request: {
          operationId: "revokeExecutor",
          path: { id: row.target.executorId },
          query: {},
          body,
        },
      });
      await assert.rejects(readFile(resolve(directory, captureFile)), { code: "ENOENT" });
      assert.notEqual(reply, "legacy");
      if (reply === "lost") return undefined;
      if (input.loseDuringCapture && observedBodies.length === 1) await loseStream();
      if (reply === "custody-drift") await writeFile(resolve(directory, custodyFile), "{}\n");
      if (reply === "invalid") return { status: 200, value: { state: "complete" } };
      if (reply === "pending" && observedBodies.length === 1)
        return {
          status: 202,
          value: {
            ...revocationReceipt,
            state: "pending",
            pendingRecipients: [{ kind: "agent", id: agentId }],
          },
        };
      return { status: 200, value: revocationReceipt };
    } catch (error) {
      fault ??= error;
      throw error;
    }
  });

  const authorities = { admin, ...tokens };
  t.mock.method(globalThis, "fetch", async (target: string, init: RequestInit) => {
    try {
      const route = routes[requests.length];
      assert.ok(route, "unexpected additional fetch");
      assert.equal(typeof target, "string");
      assert.equal(target, `${origin}${route.url}`, `${route.label}: endpoint`);
      assert.equal(init.method, route.method, `${route.label}: method`);
      assert.equal(init.redirect, route.authority === "admin" ? "error" : "manual");
      assert.ok(init.signal && !init.signal.aborted);
      const headers = new Headers(init.headers);
      const authority =
        route.authority === "public" ? null : `Bearer ${authorities[route.authority]}`;
      assert.ok(headers.get("authorization") === authority, `${route.label}: authority`);
      assert.equal(headers.has("range"), false);
      const raw = init.body;
      assert.ok(
        route.method === "POST" ? typeof raw === "string" && raw.length <= 8192 : raw === undefined,
      );
      requests.push(route.label);
      return await route.respond(typeof raw === "string" ? JSON.parse(raw) : {});
    } catch (error) {
      fault ??= error;
      throw error;
    }
  });
  assert.equal(sdkWire, undefined);
  sdkWire = {
    options(options) {
      const fetch = options.fetch;
      fetchOptions.push(fetch !== undefined);
      if (!fetch) return options;
      return {
        ...options,
        fetch(target, init) {
          if (
            target === `${origin}${c}/messages` &&
            (requests.at(-1) === "artifact-1" || requests.at(-1) === "dispatch-send")
          ) {
            guardedDispatchAttempts++;
            guardedDispatchBody = init?.body;
            switch (input.dispatchFault) {
              case "method":
                return fetch(target, { ...init, method: "PUT" });
              case "origin":
                return fetch(`https://wrong-origin.invalid${c}/messages`, init);
              case "path":
                return fetch(`${target}?unexpected=1`, init);
              case "body":
                return fetch(target, { ...init, body: `${init?.body}\n` });
            }
          }
          return fetch(target, init);
        },
      };
    },
    ...(input.sdkAwaitFault === undefined
      ? {}
      : {
          async afterNegotiation() {
            if (sdkAwaitDrift || requests.at(-1) !== "artifact-1") return;
            const saved = await savedBody();
            const savedDispatch = saved.admissions.at(-1);
            assert.ok(savedDispatch?.turn === "dispatch" && savedDispatch.state === "unknown");
            assert.deepEqual(saved.executorRevocations[0]?.receipt, revocationReceipt);
            assert.deepEqual(effects, ["observed"]);
            if (input.sdkAwaitFault === "capture") {
              await writeFile(resolve(directory, captureFile), "{}\n");
            } else if (input.sdkAwaitFault === "restore-admission") {
              const dispatch = ownership.body.admissions.at(-1);
              assert.ok(
                dispatch?.turn === "dispatch" &&
                  dispatch.input.content !== savedDispatch.input.content,
              );
              // Replace the admission input without changing the object held by the SDK.
              dispatch.input = savedDispatch.input;
            } else {
              assert.equal(await inspectCursor(), inspectThrough);
              message(inspect, "assistant", "fixture: late inspect event");
              assert.equal(await inspectCursor(), inspectThrough + 1);
            }
            sdkAwaitDrift = true;
          },
        }),
    socket(url) {
      assert.ok(!socket);
      assert.ok(
        url === `wss://${new URL(origin).host}/v1/stream?ticket=${ticket.ticket}`,
        "unexpected stream URL",
      );
      lifecycle.push("connect");
      socket = new FixtureSocket(
        (raw) => {
          try {
            assert.ok(raw.length <= 4096);
            const command = JSON.parse(raw);
            uniqueId(command.requestId);
            assert.deepEqual(command, {
              type: "conversation.subscribe",
              requestId: command.requestId,
              input: {
                operationId: "replayEvents",
                path: { id: conversationId },
                query: { after: 0 },
              },
            });
            assert.deepEqual(lifecycle, ["connect"]);
            lifecycle.push("subscribe");
            assert.ok(socket);
            socket.deliver({
              type: "ack",
              operationId: "replayEvents",
              requestId: command.requestId,
              receipt: replay([], 0),
            });
          } catch (error) {
            fault ??= error;
            throw error;
          }
        },
        () => {
          lifecycle.push("socket-close");
        },
      );
      return socket;
    },
    observe(actual) {
      assert.equal(stream, undefined);
      stream = actual;
      finished = actual.done.then(
        () => {
          assert.ok(!disconnecting);
          lifecycle.push("sdk-done");
        },
        (error: unknown) => {
          if (!disconnecting) throw error;
          assert.ok(error && typeof error === "object" && "code" in error);
          assert.equal(error.code, "disconnected");
          lifecycle.push("sdk-disconnected");
        },
      );
      void finished.catch((error: unknown) => {
        fault ??= new Error(
          `SDK subscription stopped after ${actual.cursor}; next fixture event ${history[actual.cursor]?.type ?? "none"}`,
          { cause: error },
        );
      });
    },
  };
  t.after(() => {
    sdkWire = undefined;
  });
  const [aPeer, bPeer] = peers;
  assert.ok(aPeer && bPeer);
  return {
    installed: {
      candidate: { scope: ownership.scope },
      resolveExport(specifier: string) {
        assert.equal(specifier, `@${ownership.scope}/fortipi-client/node`);
        return fileURLToPath(import.meta.url);
      },
    },
    roles: new RoleContext(origin, admin),
    mintPeer(journal: SelectionJournal) {
      return journal.mint(peer, peerMint);
    },
    requests,
    effects,
    observedBodies,
    fetchOptions,
    sdkAwaitDrift: () => sdkAwaitDrift,
    guardedDispatchAttempts: () => guardedDispatchAttempts,
    guardedDispatchBody: () => guardedDispatchBody,
    writer: new SdkClient({
      endpoint: origin,
      credentials: async () => {
        throw new Error("unexpected writer call");
      },
    }),
    peers: [aPeer, bPeer] satisfies [PeerPorts, PeerPorts],
    workspace: before.canary,
    loseStream,
    async verify() {
      if (fault) throw fault;
      assert.ok(finished);
      await finished;
      assert.equal(requests.length, routes.length);
      assert.deepEqual(lifecycle, ["connect", "subscribe", "socket-close", "sdk-done"]);
      assert.equal(stream?.cursor, dispatchThrough);
      assert.deepEqual(stream?.scope, {
        origin,
        agentId,
        conversationId,
        identity: ticket.identity,
      });
      return {
        peerCalls,
        inspectTask: inspect.task,
        dispatchTask: dispatch.task,
        inspectAdmission: inspect.receipt,
        dispatchAdmission: dispatch.receipt,
      };
    },
    transportFailure() {
      return fault;
    },
  };
}

// Substitute the socket boundary, not RoleContext's collector, schema validation, or capture.
// Every request is contained here; the fixture never calls the original HTTPS implementation.
function observeHttps(
  t: TestContext,
  respond: (
    url: URL,
    options: https.RequestOptions,
    body: string,
  ) => Promise<{ status: number; value: unknown } | undefined>,
) {
  const mock = t.mock.method(
    https,
    "request",
    (url: URL, options: https.RequestOptions, accept: (response: Readable) => void) => {
      const outgoing = Object.assign(new EventEmitter(), {
        end(body: string) {
          void respond(url, options, body)
            .then((reply) => {
              if (reply === undefined) {
                outgoing.emit("close");
                return;
              }
              const data = Buffer.from(JSON.stringify(reply.value));
              const media = "application/json";
              accept(
                Object.assign(Readable.from([data]), {
                  statusCode: reply.status,
                  complete: true,
                  headers: { "content-type": media, "content-length": String(data.length) },
                  headersDistinct: { "content-type": [media] },
                }),
              );
            })
            .catch((error: unknown) => outgoing.emit("error", error));
        },
      });
      return outgoing;
    },
  );
  syncBuiltinESMExports();
  t.after(() => {
    mock.mock.restore();
    syncBuiltinESMExports();
  });
}
