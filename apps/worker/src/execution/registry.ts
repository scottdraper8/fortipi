import { BACKGROUND_CONTEXT, type Context } from "@earendil-works/chord/context";
import {
  type ConversationId,
  createRegistry,
  defineDoc,
  defineTask,
  defineTool,
  GenerationTask,
  hook,
  hookTask,
  LiveDoc,
  type TaskId,
  type ToolExecutionApi,
} from "@earendil-works/pi-durable";
import Ajv from "ajv/dist/2020.js";
import { operationDigest } from "fortipi-contract";
import type { Admission, Conversations } from "../agent/conversations.js";
import type { Projection } from "../agent/projection.js";
import { repairRetryAt } from "../agent/repair-retry.js";
import type { Subagents } from "../agent/subagents.js";
import { assertTreeTurn, treeLineage } from "../agent/tree-state.js";
import { check, digest, resourceId, ServiceError, same, scope, unwrap } from "../api/common.js";
import type * as D from "../boundary/dto.js";
import type { Env } from "../boundary/env.js";
import { currentToolContext } from "./context.js";
import type { Dispatch } from "./dispatch.js";
import { isTerminal, type Jobs } from "./jobs.js";
import { operationalMetadata } from "./metadata.js";
import { configuredRouting } from "./routing.js";
import { acceptsArguments, argumentContracts } from "./tool-arguments.js";

export const ChildDoc = defineDoc({
  kind: "fortipi.dispatch-child",
  version: 1,
  scope: "task",
  initial: (): { child: number | null } => ({ child: null }),
  checkpointWhen: () => true,
});
const parameters = {
  type: "object",
  additionalProperties: false,
  properties: {
    tool: { type: "string", enum: ["shell", "javascript"], minLength: 1, maxLength: 128 },
    arguments: {
      type: "object",
      additionalProperties: true,
      description: Object.values(argumentContracts).join("\n"),
      properties: {
        command: { type: "string", maxLength: 65536 },
        source: { type: "string", maxLength: 65536 },
        input: {},
      },
    },
    workspaceId: { type: "string", minLength: 1, maxLength: 128 },
    baseRevision: { type: "string", minLength: 1, maxLength: 128 },
    target: {
      oneOf: [
        {
          type: "object",
          additionalProperties: false,
          properties: {
            kind: { const: "executor" },
            executorId: { type: "string" },
            generation: { type: "integer", minimum: 1 },
          },
          required: ["kind", "executorId", "generation"],
        },
        {
          type: "object",
          additionalProperties: false,
          properties: {
            kind: { const: "backend" },
            backendId: { type: "string" },
            generation: { type: "integer", minimum: 1 },
          },
          required: ["kind", "backendId", "generation"],
        },
      ],
    },
    capabilities: { type: "array", items: { type: "string" }, maxItems: 100 },
  },
  required: ["tool", "arguments", "workspaceId", "baseRevision", "capabilities"],
} as const;
interface ToolInput {
  tool: string;
  arguments: D.JsonObject;
  workspaceId: string;
  baseRevision: string;
  target?: D.BackendRef;
  capabilities: string[];
}
const validTool = new Ajv({ strict: true }).compile<ToolInput>(parameters);
const contextParameters = {
  type: "object",
  additionalProperties: false,
  properties: {
    tool: parameters.properties.tool,
    capabilities: parameters.properties.capabilities,
    workspaceId: parameters.properties.workspaceId,
    pageToken: { type: "string", maxLength: 1024 },
    executorPageToken: { type: "string", maxLength: 1024 },
    limit: { type: "integer", minimum: 1, maximum: 100 },
    target: parameters.properties.target,
  },
  required: ["tool", "capabilities"],
} as const;
const validContext = new Ajv({ strict: true }).compile<
  Omit<D.ToolContextRequest, "agentId" | "conversationId">
>(contextParameters);
const treeParameters = {
  type: "object",
  additionalProperties: false,
  properties: {
    action: {
      type: "string",
      enum: ["launch", "queue", "steer", "status", "interrupt", "close", "reply"],
    },
    nodeId: { type: "string", maxLength: 128 },
    content: { type: "string", maxLength: 65536 },
    pendingRequestId: { type: "string", maxLength: 128 },
    expectedVersion: { type: "integer", minimum: 0, maximum: Number.MAX_SAFE_INTEGER },
    reply: { type: "string", enum: ["approve", "reject", "resume", "next-submit"] },
    title: { type: "string", maxLength: 256 },
  },
  required: ["action"],
} as const;
const validTree = new Ajv({ strict: false }).compile<{
  action: string;
  nodeId?: string;
  content?: string;
  title?: string;
  pendingRequestId?: string;
  expectedVersion?: number;
  reply?: D.TreeReply["reply"];
}>(treeParameters);
interface DispatchResult {
  output: string;
  isError: boolean;
}
export type DispatchTask = ReturnType<
  typeof defineTask<{ jobId: string }, { phase: "step" }, DispatchResult>
>;
interface Intent {
  jobId: string;
  operationId: string;
  argumentDigest: string;
  deadline: number;
  auth: D.AuthContext;
  conversationId: string;
  taskId: string;
  /** Resolved once, before child creation. Older retained intents recover it from their existing job. */
  target?: D.BackendRef;
  nativeGeneration?: number;
}
export function buildRegistry(deps: {
  jobs: Jobs;
  dispatch: Dispatch;
  projection: Projection;
  conversations: Conversations;
  subagents: Subagents;
  env: Env;
  dispatchReady?: (task: DispatchTask) => void;
}) {
  const { jobs, dispatch, projection, conversations } = deps;
  const dispatchTask = defineTask<{ jobId: string }, { phase: "step" }, DispatchResult>({
    name: "fortipi.dispatch",
    version: 1,
    initial: () => ({ phase: "step" }),
    phases: {
      step: async (task, runtime, context) => {
        let progress: { done: boolean; wakeAt?: number };
        try {
          progress = await dispatch.tick(task.input.jobId);
        } catch (error) {
          // Reentry queries the persisted attempt. Error text is never persisted or model-visible.
          const state = await jobs.state(task.input.jobId);
          await jobs.store.put("job-pressure", state.job.jobId, {
            phase: state.job.state,
            code: error instanceof ServiceError ? error.code : "interrupted",
            message:
              error instanceof ServiceError ? error.message : "Dispatch transport interrupted",
          });
          if (
            state.job.state === "result_pending_commit" &&
            error instanceof ServiceError &&
            error.code === "workspace.conflict" &&
            ["expired_lease", "stale_fence", "expected_revision"].includes(
              String(error.details?.reason),
            )
          ) {
            // An immutable prepared result cannot repair its own stale authority.
            // Preserve it and the consumed Pi outcome for explicit reconciliation.
            await dispatch.finish(
              state,
              "requires_reconciliation",
              "Workspace publication authority expired or changed; explicit reconciliation required",
            );
            progress = { done: true };
          } else if (state.deadline <= Date.now()) {
            await jobs.interrupt(task.input.jobId, "Dispatch deadline reached during recovery");
            progress = { done: true };
          } else {
            await runtime.sleepUntil(
              Math.min(
                state.deadline,
                error instanceof ServiceError && error.retryable === true
                  ? (repairRetryAt(error) ?? Date.now() + 30000)
                  : Date.now() + 30000,
              ),
              { phase: "step" },
              context,
            );
            return;
          }
        }
        if (progress.done) {
          const state = await jobs.state(task.input.jobId);
          const pendingTerminal = await jobs.store.get("terminal-notification", state.job.jobId);
          const result: DispatchResult = {
            output: pendingTerminal
              ? "Execution completed; executor terminal confirmation remains pending"
              : (state.job.preparedResult?.output.tail ?? `Job ${state.job.state}`),
            isError: state.job.state !== "completed" || !!pendingTerminal,
          };
          await runtime.commit(
            () => ({ status: "terminal", outcome: { status: "completed", result } }),
            context,
          );
          return;
        }
        await runtime.sleepUntil(progress.wakeAt ?? Date.now() + 5000, { phase: "step" }, context);
      },
    },
    abort: async (task, runtime, context) => {
      const state = await jobs.state(task.input.jobId);
      if (!isTerminal(state.job)) {
        state.cancel ??= { requestId: `abort_${state.job.jobId}`, reason: "Pi tool cancelled" };
        await dispatch.save(state);
        await dispatch.tick(task.input.jobId).catch(() => {});
      }
      await runtime.commit(
        () => ({ status: "terminal", outcome: { status: "aborted", reason: "cancelled" } }),
        context,
      );
    },
  });
  const projectTask = defineTask<{ conversationId: number }, { phase: "project" }, null>({
    name: "fortipi.project",
    version: 1,
    initial: () => ({ phase: "project" }),
    phases: {
      project: async (task, runtime, context) => {
        const mapped = await jobs.store.get<{ conversationId: string }>(
          "pi-map",
          String(task.input.conversationId),
        );
        if (mapped) {
          const progress = await projection.advance(mapped.conversationId);
          if (progress.more) {
            const delay = progress.blockedOnAdmission ? 5000 : 1;
            await runtime.sleepUntil(Date.now() + delay, { phase: "project" }, context);
            return;
          }
        }
        await runtime.commit(
          () => ({ status: "terminal", outcome: { status: "completed", result: null } }),
          context,
        );
      },
    },
    abort: async (_task, runtime, context) => {
      await runtime.commit(() => ({ status: "terminal", outcome: { status: "aborted" } }), context);
    },
  });
  deps.dispatchReady?.(dispatchTask);
  const contextTool = defineTool({
    name: "fortipi_context",
    description:
      "Discover current scoped workspaces, revisions, eligible targets and their argument contracts for shell or javascript. Follow nextPageToken for workspace pages and nextExecutorPageToken for target pages, preserving the other token; workspaceId narrows a known workspace and limit lowers page size. Use the configured workspace when unambiguous, otherwise ask which to use. Facts confer no authority; dispatch rechecks them. No physical roots or credentials are returned.",
    parameters: contextParameters,
    replay: "safe",
    execute: async (input, api, context) => {
      check(validContext(input), "invalid_request", "Invalid context request");
      const owner = await initiatingAdmission(api, context, conversations);
      const value = await currentToolContext(
        jobs.authority,
        { ...owner.auth, deadline: Date.now() + 30000 },
        {
          agentId: jobs.authority.agentId,
          conversationId: owner.conversationId,
          tool: input.tool as string,
          capabilities: input.capabilities as string[],
          ...(typeof input.workspaceId === "string" ? { workspaceId: input.workspaceId } : {}),
          ...(input.pageToken ? { pageToken: input.pageToken } : {}),
          ...(input.executorPageToken ? { executorPageToken: input.executorPageToken } : {}),
          ...(input.limit ? { limit: input.limit } : {}),
          ...(input.target ? { target: input.target } : {}),
        },
      );
      return { output: [{ type: "text" as const, text: JSON.stringify(value) }] };
    },
  });
  const tool = defineTool({
    name: "fortipi_dispatch",
    description:
      "Request an authorized workspace operation. First use fortipi_context for workspaceId/baseRevision; omit target to use configured routing, or pass a discovered target for an explicit override. Host execution requires independent executor consent. Mutations wait for approval; uncertain dispatch is queried, never rerun.",
    parameters,
    replay: "safe",
    execute: async (input, api, context) => {
      check(validTool(input), "invalid_request", "Invalid tool input");
      const args = input;
      const key = `${jobs.authority.agentId}:${api.conversationId}:${api.taskId}`;
      const argumentDigest = await digest(args);
      let intent = await jobs.store.get<Intent>("tool-intent", key);
      if (intent)
        check(intent.argumentDigest === argumentDigest, "conflict", "Tool task arguments changed");
      else {
        const owner = await initiatingAdmission(api, context, conversations);
        intent = {
          jobId: resourceId("j", jobs.authority.agentId),
          operationId: resourceId("m", jobs.authority.agentId),
          argumentDigest,
          deadline: Date.now() + 300000,
          auth: owner.auth,
          conversationId: owner.conversationId,
          taskId: owner.taskId,
          ...(owner.nativeGeneration === undefined
            ? {}
            : { nativeGeneration: owner.nativeGeneration }),
        };
        const candidate = intent;
        intent = await jobs.store.transaction(async (tx) => {
          const old = await jobs.store.get<Intent>("tool-intent", key, tx);
          if (old) {
            check(old.argumentDigest === argumentDigest, "conflict", "Tool task arguments changed");
            return old;
          }
          await jobs.store.put("tool-intent", key, candidate, tx);
          return candidate;
        });
      }
      const existing = await jobs.store.get<{ jobId: string; digest: string }>("job-task", key);
      if (!intent.target) {
        let target: D.BackendRef;
        if (existing) target = (await jobs.state(existing.jobId)).operation.target;
        else {
          const request: D.ToolContextRequest = {
            agentId: jobs.authority.agentId,
            conversationId: intent.conversationId,
            workspaceId: args.workspaceId,
            tool: args.tool,
            capabilities: args.capabilities,
            ...(args.target ? { target: args.target } : {}),
          };
          const discoveryAuth = { ...intent.auth, deadline: Date.now() + 30000 };
          const cursors = new Set<string>();
          let preference: D.Configuration["routing"] | undefined;
          let best: D.CurrentToolContext["targets"][number] | undefined;
          do {
            const topology = await currentToolContext(jobs.authority, discoveryAuth, request);
            if (preference)
              check(
                same(preference, topology.routing),
                "conflict",
                "Routing changed while selecting a target",
              );
            preference = topology.routing;
            const workspace = topology.workspaces.find((w) => w.workspaceId === args.workspaceId);
            if (workspace) {
              check(
                workspace.baseRevision === args.baseRevision,
                "workspace.conflict",
                "Workspace base changed",
              );
              const members = new Set(workspace.targets.map((ref) => JSON.stringify(ref)));
              const candidates = topology.targets.filter(
                (candidate) =>
                  members.has(JSON.stringify(candidate.target)) &&
                  acceptsArguments(candidate.argumentFormat, args.arguments),
              );
              if (best) candidates.push(best);
              const selected = configuredRouting.select({
                operation: args,
                preference: topology.routing,
                ...(args.target ? { explicitTarget: args.target } : {}),
                eligible: candidates.map((candidate) => ({
                  ...candidate,
                  grants: intent!.auth.grants,
                  reachable: true,
                  revisionCompatible: true,
                })),
              });
              if (selected.kind === "selected")
                best = candidates.find((c) => same(c.target, selected.target));
            }
            const cursor = topology.nextExecutorPageToken;
            if (!cursor) break;
            check(!cursors.has(cursor), "conflict", "Target discovery cursor did not advance");
            cursors.add(cursor);
            request.executorPageToken = cursor;
          } while (request.executorPageToken !== undefined);
          check(
            best,
            "unavailable_executor",
            "No currently eligible configured target accepts these tool arguments",
          );
          target = best.target;
        }
        intent = await jobs.store.transaction(async (tx) => {
          const current = await jobs.store.get<Intent>("tool-intent", key, tx);
          check(
            current && current.argumentDigest === argumentDigest,
            "conflict",
            "Tool intent changed",
          );
          if (current.target) return current;
          const resolved = { ...current, target };
          await jobs.store.put("tool-intent", key, resolved, tx);
          return resolved;
        });
      }
      const target = intent.target;
      check(target, "conflict", "Resolved tool target missing");
      const arguments_ = args.arguments as D.JsonObject;
      const auth = { ...intent.auth, deadline: Date.now() + 30000 };
      const resources = scope({
        agentIds: [jobs.authority.agentId],
        conversationIds: [intent.conversationId],
        actions: ["jobs.dispatch"],
        workspaceIds: [args.workspaceId],
        tools: [args.tool],
        ...(target.kind === "executor"
          ? { executorIds: [target.executorId] }
          : { backendIds: [target.backendId] }),
      });
      const jobRegistration = unwrap(
        await jobs.authority.control.registerAuthorityRecipient(auth, {
          credential: {
            credentialId: auth.credentialId,
            generation: auth.generation,
            grantVersion: auth.grantVersion,
          },
          recipient: { kind: "agent", id: jobs.authority.agentId },
          resources,
        }),
      );
      auth.registrationId = jobRegistration.registrationId;
      await jobs.authority.current(auth, resources);
      const preimage: D.OperationDigestInput = {
        deploymentId: auth.deploymentId,
        agentId: jobs.authority.agentId,
        conversationId: intent.conversationId,
        tool: args.tool,
        arguments: arguments_,
        workspaceId: args.workspaceId,
        baseRevision: args.baseRevision,
        target,
        policyVersion: 1,
        grantVersion: auth.grantVersion,
        deadline: intent.deadline,
      };
      const opDigest = await operationDigest(preimage);
      const operation: D.ApprovalOperation = {
        operationId: intent.operationId,
        operationDigest: opDigest,
        tool: args.tool,
        arguments: arguments_,
        workspaceId: args.workspaceId,
        baseRevision: args.baseRevision,
        target,
        trust: target.kind === "executor" ? "host" : "isolated",
        capabilities: args.capabilities,
        policyVersion: 1,
        grantVersion: auth.grantVersion,
        expiresAt: intent.deadline,
      };
      if (!existing) {
        await jobs.authority.physical.beforeGrowth(auth, resources);
        await jobs.authority.operation(
          auth,
          intent.conversationId,
          intent.operationId,
          intent.conversationId,
          "jobs.dispatch",
          intent.auth,
        );
        const capacity = unwrap(
          await jobs.authority.control.reserveCapacity(auth, {
            operationId: intent.operationId,
            ownerId: intent.conversationId,
            policyVersion: 1,
            bytes: 16384,
            admissionSlots: 0,
          }),
        );
        const ws = deps.env.WORKSPACES.getByName(args.workspaceId);
        const registered = unwrap(
          await jobs.authority.control.registerAuthorityRecipient(auth, {
            credential: {
              credentialId: auth.credentialId,
              generation: auth.generation,
              grantVersion: auth.grantVersion,
            },
            recipient: { kind: "workspace", id: args.workspaceId },
            resources: {
              agentIds: [jobs.authority.agentId],
              conversationIds: [intent.conversationId],
              workspaceIds: [args.workspaceId],
              actions: ["jobs.dispatch", "workspace.write"],
              tools: [args.tool],
              executorIds: target.kind === "executor" ? [target.executorId] : [],
              backendIds: target.kind === "backend" ? [target.backendId] : [],
            },
          }),
        );
        const binding = await operationalMetadata(
          ws,
          { ...auth, registrationId: registered.registrationId },
          {
            agentId: jobs.authority.agentId,
            conversationId: intent.conversationId,
            workspaceId: args.workspaceId,
            baseRevision: args.baseRevision,
          },
        );
        if (binding.config.kind === "local") {
          check(
            target.kind === "executor" && target.executorId === binding.config.executorId,
            "conflict",
            "Local workspace target changed",
          );
        }
        let executorTransferLimits: D.ExecutorTransferLimits | undefined;
        if (target.kind === "executor") {
          const current = unwrap(
            await jobs.authority.control.resolveExecutorGeneration(auth, {
              workspaceId: args.workspaceId,
              bindingVersion: binding.bindingVersion,
              executorId: target.executorId,
            }),
          );
          check(
            current.executorGeneration === target.generation,
            "conflict",
            "Local executor generation changed",
          );
          if (current.transferLimits) executorTransferLimits = current.transferLimits;
        }
        const job: D.Job = {
          jobId: intent.jobId,
          agentId: jobs.authority.agentId,
          conversationId: intent.conversationId,
          taskId: intent.taskId,
          workspaceId: args.workspaceId,
          baseRevision: args.baseRevision,
          operationDigest: opDigest,
          state: "created",
          version: 1,
        };
        const draft: D.EventDraft = {
          protocolVersion: "1.0",
          schemaVersion: "1.0.0",
          deploymentId: auth.deploymentId,
          conversationId: intent.conversationId,
          durability: "durable",
          type: "job.state.changed",
          payload: job,
          jobId: job.jobId,
          taskId: job.taskId,
        };
        await jobs.seed(
          auth,
          { job, piTaskId: key, capacityReservationId: capacity.reservationId, event: draft },
          operation,
          binding.bindingVersion,
          intent.deadline,
          {
            baseManifestHash: binding.manifestHash,
            ...(intent.nativeGeneration === undefined
              ? {}
              : { treeNativeRun: intent.nativeGeneration }),
            ...(binding.config.kind === "local"
              ? { rootBindingId: binding.config.rootBindingId }
              : {}),
            ...(executorTransferLimits ? { executorTransferLimits } : {}),
          },
        );
      }
      // Child allocation and reference share ONE Pi commit. No app SQL or remote call runs inside it.
      const childId = await api.commit(async (tx) => {
        const doc = await tx.doc(ChildDoc, api.taskId);
        if (doc.child !== null) return doc.child as TaskId<DispatchResult>;
        const child = await tx.createTask(
          dispatchTask,
          { jobId: intent!.jobId },
          { ownership: { kind: "task", taskId: api.taskId }, abandonOnRestart: false },
        );
        doc.child = child;
        return child;
      }, context);
      context.abortSignal?.throwIfAborted();
      const child = await api.waitForTask(childId, context);
      const settled = child.state.outcome;
      if (settled.status !== "completed")
        return {
          output: [
            { type: "text" as const, text: "Dispatch interrupted; inspect the existing job" },
          ],
          isError: true,
        };
      return {
        output: [{ type: "text" as const, text: settled.result.output }],
        isError: settled.result.isError,
      };
    },
  });
  const registry = createRegistry();
  const treeTool = defineTool({
    name: "fortipi_subagent",
    description:
      "Manage this durable parent's descendants through the same authorized protocol as public clients. Launch does not wait for child completion. Queue, steer, inspect, interrupt or close only this subtree. Child feedback is delivered durably; client or parent-turn interruption does not close children.",
    parameters: treeParameters,
    replay: "safe",
    execute: async (input, api, context) => {
      check(validTree(input), "invalid_request", "Invalid subagent input");
      const owner = await initiatingAdmission(api, context, conversations);
      const auth = { ...owner.auth, deadline: Date.now() + 30000 };
      const parent = await deps.subagents.ensure(auth, owner.conversationId);
      await deps.subagents.refresh(parent.node.nodeId);
      context.abortSignal?.throwIfAborted();
      const target = typeof input.nodeId === "string" ? input.nodeId : owner.conversationId;
      check(
        (await treeLineage(jobs.store, target)).some((p) => p.node.nodeId === owner.conversationId),
        "unauthorized",
        "Native caller cannot manage another subtree",
      );
      const node = await deps.subagents.refresh(target);
      check(owner.nativeGeneration !== undefined, "unauthorized", "Native generation unavailable");
      const initiator = {
        nodeId: owner.conversationId,
        nativeRun: owner.nativeGeneration,
        checkAbort: () => context.abortSignal?.throwIfAborted(),
      };
      const source = `tree-tool:${api.conversationId}:${api.taskId}`;
      const fingerprint = await digest(input);
      const stable = await jobs.store.once("tree-tool", source, input, async () => ({
        requestId: resourceId("m", jobs.authority.agentId),
        digest: fingerprint,
        generation: node.node.generation,
        activeGeneration: node.node.activeGeneration,
      }));
      check(stable.digest === fingerprint, "conflict", "Native delegation arguments changed");
      let value: D.TreeReceipt | D.TreeSnapshot;
      if (input.action === "status")
        value = await deps.subagents.snapshot(auth, target, { limit: 100 });
      else {
        const expected = {
          requestId: stable.requestId,
          expectedGeneration: stable.generation,
          expectedActiveGeneration: stable.activeGeneration,
        };
        if (input.action === "launch")
          value = await deps.subagents.request(
            auth,
            target,
            "launch",
            {
              requestId: stable.requestId,
              expectedGeneration: stable.generation,
              title: typeof input.title === "string" && input.title ? input.title : "Subagent",
            },
            initiator,
          );
        else if (input.action === "queue" || input.action === "steer") {
          check(
            typeof input.content === "string" && input.content.length > 0,
            "invalid_request",
            "Subagent input required",
          );
          value = await deps.subagents.request(
            auth,
            target,
            "input",
            {
              ...expected,
              mode: input.action === "queue" ? "queue" : "steer",
              content: input.content,
            },
            initiator,
          );
        } else if (input.action === "reply") {
          check(
            input.pendingRequestId && input.expectedVersion !== undefined && input.reply,
            "invalid_request",
            "Typed pending reply required",
          );
          value = await deps.subagents.request(
            auth,
            target,
            "reply",
            {
              ...expected,
              pendingRequestId: input.pendingRequestId,
              expectedVersion: input.expectedVersion,
              reply: input.reply,
              content: input.content ?? "",
            },
            initiator,
          );
        } else {
          check(
            input.action === "interrupt" || input.action === "close",
            "invalid_request",
            "Unknown delegation action",
          );
          value = await deps.subagents.request(
            auth,
            target,
            "control",
            { ...expected, action: input.action },
            initiator,
          );
        }
      }
      return { output: [{ type: "text" as const, text: JSON.stringify(value) }] };
    },
  });
  registry.install({
    name: "fortipi",
    tools: [contextTool, tool, treeTool],
    tasks: [dispatchTask, projectTask],
    hooks: [
      hook(GenerationTask, {
        afterRun: (_run, api) => ({
          tasks: [hookTask(projectTask, { conversationId: api.conversationId })],
        }),
      }),
    ],
  });
  return registry;
}
async function initiatingAdmission(
  api: ToolExecutionApi,
  context: Context,
  conversations: Conversations,
): Promise<Admission> {
  const live = await api.snapshot(LiveDoc, api.conversationId, context);
  check(live?.run?.inputs.length, "unauthorized", "Tool invocation has no initiating admission");
  const harness = await conversations.host.pi.pi();
  const inputs = await harness.commit(
    async (tx) => Promise.all(live.run!.inputs.map((input) => tx.submission(input))),
    context,
  );
  const admissions: Admission[] = [];
  for (const input of inputs) {
    check(input?.requestId, "unauthorized", "Private input cannot claim application authority");
    const mapped = await conversations.host.store.get<{ key: string }>(
      "operation-admission",
      input.requestId,
    );
    check(mapped, "unauthorized", "Initiating application admission unavailable");
    const admission = await conversations.host.store.get<Admission>("admission", mapped.key);
    check(admission, "unauthorized", "Initiating application admission unavailable");
    admissions.push(
      admission.continuation?.operationId === input.requestId
        ? { ...admission, auth: admission.continuation.auth }
        : admission,
    );
  }
  const first = admissions[0];
  check(
    first &&
      admissions.every(
        (a) =>
          a.auth.principalId === first.auth.principalId &&
          a.auth.credentialId === first.auth.credentialId &&
          a.auth.generation === first.auth.generation &&
          a.auth.grantVersion === first.auth.grantVersion,
      ),
    "unauthorized",
    "Mixed initiating identities require a separately authorized operation",
  );
  await conversations.host.treeProgress?.(first.conversationId);
  await assertTreeTurn(conversations.host.store, first.conversationId);
  // A delayed tool cannot borrow the next model generation's initiating input.
  const currentRun = live.run!.taskId;
  await harness.commit(async (tx) => {
    let task = await tx.task(api.taskId);
    let depth = 0;
    while (task && task.id !== currentRun && task.owner !== undefined && depth++ < 64)
      task = await tx.task(task.owner);
    check(
      task?.id === currentRun && !task.abortRequested,
      "unauthorized",
      "Stale native generation",
    );
  }, context);
  return { ...first, nativeGeneration: currentRun };
}
