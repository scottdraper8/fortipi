import { BACKGROUND_CONTEXT } from "@earendil-works/chord/context";
import { type ConversationId, LiveDoc } from "@earendil-works/pi-durable";
import {
  check,
  digest,
  Lanes,
  permits,
  resourceId,
  ServiceError,
  scope,
  unwrap,
} from "../api/common.js";
import { treeOrdinaryAction, treePurposeFor } from "../api/tree-actions.js";
import type * as D from "../boundary/dto.js";
import { isTerminal } from "../execution/jobs.js";
import type { Controls } from "./controls.js";
import type { Admission, AdmissionIntent, Conversations, CreationIntent } from "./conversations.js";
import { repairRetryAt } from "./repair-retry.js";
import type { ConversationRow, Sql } from "./store.js";
import { assertTreeOpen, type TreeRecord, treeLineage, treeOpen } from "./tree-state.js";

type Body = D.TreeLaunch | D.TreeInput | D.TreeControl | D.TreeReply;
interface Intent {
  key: string;
  kind: "launch" | "input" | "control" | "reply";
  nodeId: string;
  auth: D.AuthContext;
  body: Body;
  digest: string;
  operationId: string;
  childId?: string;
  nativeRun?: number | null;
  nativeSubmission?: number;
  recoveryAuth?: D.AuthContext;
  taskId?: string | null;
  receipt?: D.TreeReceipt;
  terminal?: "rejected" | "closed";
}
interface CloseWork {
  nodeId: string;
  after: string;
  auth: D.AuthContext;
  waiting?: boolean;
}
interface Feedback {
  value: D.TreeFeedback;
  operationId: string;
  auth: D.AuthContext;
  originAuth?: D.AuthContext;
}
interface Pending {
  value: D.TreePendingRequest;
  winner?: string;
  digest?: string;
  resolved?: D.TreeRequestResolution["resolution"];
}
const terminal = (task: D.Task | undefined) =>
  !!task && ["completed", "failed", "cancelled", "interrupted"].includes(task.status.state);
const fresh = (auth: D.AuthContext): D.AuthContext => ({ ...auth, deadline: Date.now() + 30000 });
const isClose = (intent: Intent) =>
  intent.kind === "control" && (intent.body as D.TreeControl).action === "close";

/** One server authority for native tools, HTTP and the existing duplex JSON stream. */
export class Subagents {
  readonly conversations: Conversations;
  readonly controls: Controls;
  readonly lanes = new Lanes();
  get host() {
    return this.conversations.host;
  }
  get store() {
    return this.host.store;
  }
  constructor(conversations: Conversations, controls: Controls) {
    this.conversations = conversations;
    this.controls = controls;
  }
  async ensure(auth: D.AuthContext, cid: string, action = "trees.read"): Promise<TreeRecord> {
    await this.host.authority.authorize(auth, action, cid);
    const old = await this.store.get<TreeRecord>("tree-node", cid);
    if (old) return this.binding(auth, old, action === "trees.control");
    const row = await this.store.get<ConversationRow>("conversation", cid);
    check(row?.published, "not_found", "Conversation unavailable");
    await this.host.authority.physical.makeRoom(
      auth,
      scope({ agentIds: [this.host.agentId], conversationIds: [cid], actions: [action] }),
      8192,
    );
    const record = await this.store.transaction(async (tx) => {
      const existing = await this.store.get<TreeRecord>("tree-node", cid, tx);
      if (existing) return existing;
      await this.host.authority.current(
        auth,
        scope({ agentIds: [this.host.agentId], conversationIds: [cid], actions: [action] }),
        tx,
      );
      this.store.admissionHeadroom((await this.store.pendingGrowth(tx)) + 8192);
      const value: TreeRecord = {
        node: {
          nodeId: cid,
          rootId: cid,
          parentId: null,
          agentId: this.host.agentId,
          state: "open",
          generation: 0,
          activeGeneration: 0,
          version: 1,
          taskId: null,
        },
        auth,
        nativeRun: null,
        feedbackAfter: row.last,
      };
      await this.store.put("tree-node", cid, value, tx);
      await this.changed(value, tx);
      return value;
    });
    return this.binding(auth, record, action === "trees.control");
  }
  async binding(auth: D.AuthContext, record: TreeRecord, cleanupOnly = false): Promise<TreeRecord> {
    const node = record.node;
    const binding = unwrap(
      await this.host.authority.control.bindTreeNode(fresh(auth), {
        agentId: node.agentId,
        rootId: node.rootId,
        parentId: node.parentId,
        nodeId: node.nodeId,
        bindingVersion: 1,
        ...(cleanupOnly ? { cleanupOnly: true as const } : {}),
      }),
    );
    return this.store.transaction(async (tx) => {
      const current = (await this.store.get<TreeRecord>("tree-node", node.nodeId, tx))!;
      current.policy = binding.policy;
      await this.store.put("tree-node", node.nodeId, current, tx);
      return current;
    });
  }
  async changed(record: TreeRecord, tx: Sql): Promise<void> {
    await this.store.append(tx, `tree:${record.node.nodeId}:${record.node.version}`, {
      ...this.conversations.draft(record.node.rootId),
      deploymentId: record.auth.deploymentId,
      type: "tree.node.changed",
      payload: record.node,
    });
  }
  async refresh(cid: string): Promise<TreeRecord> {
    const record = await this.store.get<TreeRecord>("tree-node", cid);
    check(record, "not_found", "Tree node unavailable");
    const row = await this.store.get<ConversationRow>("conversation", cid);
    if (!row?.published) return record;
    const harness = await this.host.pi.pi();
    const live = await harness.snapshot(
      LiveDoc,
      Number(row.piId) as ConversationId,
      BACKGROUND_CONTEXT,
    );
    const nativeRun = live?.run?.taskId ?? null;
    let taskId: string | null = null;
    if (live?.run?.inputs[0] !== undefined) {
      const submission = await harness.commit(
        (tx) => tx.submission(live.run!.inputs[0]!),
        BACKGROUND_CONTEXT,
      );
      if (submission?.requestId) {
        const mapping = await this.store.get<{ key: string }>(
          "operation-admission",
          submission.requestId,
        );
        if (mapping)
          taskId =
            (await this.store.get<{ taskId: string }>("admission", mapping.key))?.taskId ?? null;
      }
    }
    if (taskId === null && nativeRun !== null && record.nativeRun === nativeRun)
      taskId = record.node.taskId;
    if (taskId === null && nativeRun === null) {
      const last = await this.store.db.get<{ data: string }>(
        "SELECT data FROM fp_records_v1 WHERE kind='admission' AND json_extract(data,'$.conversationId')=? AND json_extract(data,'$.receipt.taskId') IS NOT NULL ORDER BY json_extract(data,'$.receipt.eventSeq') DESC LIMIT 1",
        cid,
      );
      if (last) taskId = (JSON.parse(last.data) as { taskId: string }).taskId;
    }
    return this.store.transaction(async (tx) => {
      const current = (await this.store.get<TreeRecord>("tree-node", cid, tx))!;
      if (current.nativeRun !== nativeRun || (taskId !== null && current.node.taskId !== taskId)) {
        // The private native generation, not a queued input or client connection, advances the epoch.
        if (
          (nativeRun !== null && nativeRun !== current.nativeRun) ||
          (current.node.taskId !== taskId && nativeRun === null)
        )
          current.node.activeGeneration++;
        if (nativeRun !== current.nativeRun) delete current.interruptedRun;
        if (nativeRun !== current.nativeRun) delete current.nativeSubmission;
        if (live?.run?.inputs[0] !== undefined) current.nativeSubmission = live.run.inputs[0];
        check(
          Number.isSafeInteger(current.node.activeGeneration),
          "quota_paused",
          "Tree generation exhausted",
        );
        current.nativeRun = nativeRun;
        if (taskId !== null) current.node.taskId = taskId;
        current.node.version++;
        await this.store.put("tree-node", cid, current, tx);
        await this.changed(current, tx);
      }
      return current;
    });
  }
  async request(
    auth: D.AuthContext,
    cid: string,
    kind: Intent["kind"],
    body: Body,
    initiator?: { nodeId: string; nativeRun: number; checkAbort(): void },
  ): Promise<D.TreeReceipt> {
    const root = await this.ensure(auth, cid, `trees.${kind}`);
    const requestedAction = `trees.${kind}`;
    auth = await this.host.authority.forTree(
      auth,
      cid,
      scope({
        agentIds: [this.host.agentId],
        conversationIds: [cid],
        actions: [requestedAction, treeOrdinaryAction(requestedAction, body)],
      }),
      undefined,
      treePurposeFor(requestedAction),
    );
    const admitted = await this.lanes.run(
      root.node.rootId,
      async (): Promise<Intent | D.TreeReceipt> => {
        const action = `trees.${kind === "launch" ? "launch" : kind === "input" ? "input" : kind === "reply" ? "reply" : "control"}`;
        await this.host.authority.authorize(auth, action, cid);
        const key = `${auth.principalId}:${cid}:${kind}:${body.requestId}`;
        const fingerprint = await digest(body);
        const aliasKey = `${cid}:${kind}:${body.requestId}`;
        const alias = await this.store.get<{ key: string }>("tree-intent-alias", aliasKey);
        let old = await this.store.get<Intent>("tree-intent", alias?.key ?? key);
        if (old) {
          check(old.digest === fingerprint, "conflict", "Tree request identity changed");
          if (isClose(old)) old = await this.closeReceipt(old);
          check(!old.terminal, "conflict", "Original tree request is terminal");
          old.recoveryAuth = auth;
          if (kind === "reply") await this.recoverReply(auth, old);
          if (
            kind === "control" &&
            (body as D.TreeControl).action === "interrupt" &&
            old.taskId &&
            (await treeOpen(this.store, cid))
          )
            await this.controls.recoverOwned(auth, cid, old.taskId, old.operationId, old.auth);
          if (kind === "input") {
            const key = `${old.auth.principalId}:${cid}:${old.operationId}`;
            const original =
              (await this.store.get<Admission>("admission", key)) ??
              (await this.store.get<AdmissionIntent>("admission-intent", key));
            if (original) {
              original.originAuth ??= original.auth;
              original.auth = await this.host.authority.forTree(
                auth,
                cid,
                scope({
                  agentIds: [this.host.agentId],
                  conversationIds: [cid],
                  actions: [original.mode === "steer" ? "conversations.steer" : "messages.submit"],
                }),
              );
              await this.host.authority.operation(
                original.auth,
                cid,
                original.operationId,
                cid,
                original.mode === "steer" ? "conversations.steer" : "messages.submit",
                original.originAuth,
              );
              await this.store.put(
                "capacity" in original ? "admission" : "admission-intent",
                key,
                original,
                undefined,
                original.state === "settled" ? undefined : Date.now(),
              );
            }
          }
          await this.store.put(
            "tree-intent",
            old.key,
            old,
            undefined,
            old.receipt ? undefined : Date.now(),
          );
          const feedbackResources = scope({
            agentIds: [this.host.agentId],
            conversationIds: [cid],
            actions: ["trees.input", "messages.submit"],
          });
          // A narrow launch/control/reply retry cannot replace the node's input automation.
          // Both references change only under one current, purpose-bound input grant.
          if (permits(auth.grants, feedbackResources)) {
            const feedbackAuth = await this.host.authority.forTree(
              auth,
              cid,
              feedbackResources,
              undefined,
              "input",
            );
            await this.host.authority.current(feedbackAuth, feedbackResources);
            const record = (await this.store.get<TreeRecord>("tree-node", cid))!;
            record.auth = feedbackAuth;
            await this.store.put("tree-node", cid, record);
            // Fresh authorized recovery retains outbox IDs and original receipts.
            for (const item of await this.store.page<Feedback>("tree-feedback", 16)) {
              if (item.value.value.parentId === cid)
                await this.store.put(
                  "tree-feedback",
                  item.id,
                  {
                    ...item.value,
                    originAuth: item.value.originAuth ?? item.value.auth,
                    auth: feedbackAuth,
                  },
                  undefined,
                  Date.now(),
                );
            }
          }
          if (kind === "control" && (body as D.TreeControl).action === "close") {
            const work = await this.store.get<CloseWork>("tree-close", old.operationId);
            if (work)
              await this.store.put(
                "tree-close",
                old.operationId,
                { ...work, auth },
                undefined,
                Date.now(),
              );
            await this.host.arm();
          }
          return old.receipt ?? old;
        }
        const current = await this.refresh(cid);
        if (initiator) {
          initiator.checkAbort();
          const owner = await this.refresh(initiator.nodeId);
          check(
            owner.nativeRun === initiator.nativeRun && owner.interruptedRun !== initiator.nativeRun,
            "conflict",
            "Native parent generation changed",
          );
        }
        const closing = kind === "control" && (body as D.TreeControl).action === "close";
        if (!closing) await assertTreeOpen(this.store, cid);
        check(
          current.node.generation === body.expectedGeneration,
          "conflict",
          "Tree lifetime generation changed",
        );
        if (
          "expectedActiveGeneration" in body &&
          !closing &&
          !("mode" in body && body.mode === "queue")
        )
          check(
            current.node.activeGeneration === body.expectedActiveGeneration,
            "conflict",
            "Active generation changed",
          );
        const intent: Intent = {
          key,
          kind,
          nodeId: cid,
          body,
          auth,
          digest: fingerprint,
          operationId: resourceId("m", this.host.agentId),
          nativeRun: current.nativeRun,
          ...(current.nativeSubmission !== undefined
            ? { nativeSubmission: current.nativeSubmission }
            : {}),
          taskId: current.node.taskId,
        };
        const bytes = new TextEncoder().encode(JSON.stringify(intent)).byteLength + 8192;
        await this.host.authority.physical.makeRoom(
          auth,
          scope({ agentIds: [this.host.agentId], conversationIds: [cid], actions: [action] }),
          bytes,
        );
        await this.store.transaction(async (tx) => {
          if (initiator) {
            initiator.checkAbort();
            const owner = await this.store.get<TreeRecord>("tree-node", initiator.nodeId, tx);
            check(
              owner?.nativeRun === initiator.nativeRun &&
                owner.interruptedRun !== initiator.nativeRun,
              "conflict",
              "Native parent generation changed",
            );
          }
          if (!closing) await assertTreeOpen(this.store, cid, tx);
          const latest = (await this.store.get<TreeRecord>("tree-node", cid, tx))!;
          check(
            latest.node.generation === body.expectedGeneration &&
              (closing || latest.node.activeGeneration === current.node.activeGeneration),
            "conflict",
            "Tree authority changed",
          );
          await this.host.authority.current(
            auth,
            scope({ agentIds: [this.host.agentId], conversationIds: [cid], actions: [action] }),
            tx,
          );
          this.store.admissionHeadroom((await this.store.pendingGrowth(tx)) + bytes);
          if (kind === "launch") {
            const launch = body as D.TreeLaunch;
            const childId = resourceId("c", this.host.agentId);
            intent.childId = childId;
            const child: TreeRecord = {
              node: {
                nodeId: childId,
                rootId: latest.node.rootId,
                parentId: cid,
                agentId: this.host.agentId,
                state: "starting",
                generation: 0,
                activeGeneration: 0,
                version: 1,
                taskId: null,
              },
              auth,
              creationKey: `tree:${key}`,
              nativeRun: null,
              feedbackAfter: 0,
            };
            const creation: CreationIntent = {
              key: child.creationKey!,
              digest: fingerprint,
              conversationId: childId,
              title: launch.title,
              auth,
              state: "pending",
              operationId: intent.operationId,
              policyVersion: this.store.policy.version,
              growthBytes:
                bytes + new TextEncoder().encode(JSON.stringify(child)).byteLength + 8192,
            };
            await this.store.claimGrowth(intent.operationId, creation.growthBytes!, tx);
            await this.store.put("tree-node", childId, child, tx);
            await this.store.put("creation", creation.key, creation, tx, Date.now());
            await this.changed(child, tx);
          }
          if (kind === "control" && (body as D.TreeControl).action === "close") {
            if (latest.node.state !== "closing" && latest.node.state !== "closed") {
              latest.node.state = "closing";
              latest.node.generation++;
              latest.node.version++;
            }
            await this.store.put("tree-node", cid, latest, tx);
            await this.store.put(
              "tree-close",
              intent.operationId,
              { nodeId: cid, after: "", auth } satisfies CloseWork,
              tx,
              Date.now(),
            );
            await this.changed(latest, tx);
            // The accepted close outcome is atomic with its lifetime fence and
            // recovery work. Completion remains observable through the tree.
            intent.receipt = {
              requestId: body.requestId,
              operationId: intent.operationId,
              node: { ...latest.node },
              admission: null,
            };
          }
          if (kind === "control" && (body as D.TreeControl).action === "interrupt") {
            check(
              latest.nativeRun !== null && latest.node.taskId,
              "conflict",
              "No active generation to interrupt",
            );
            latest.interruptedRun = latest.nativeRun;
            latest.node.activeGeneration++;
            latest.node.version++;
            await this.store.put("tree-node", cid, latest, tx);
            await this.changed(latest, tx);
          }
          if (kind === "reply") {
            const reply = body as D.TreeReply;
            const pending = await this.store.get<Pending>(
              "tree-request",
              reply.pendingRequestId,
              tx,
            );
            check(
              pending &&
                pending.value.nodeId === cid &&
                pending.value.activeGeneration === current.node.activeGeneration &&
                pending.value.expectedVersion === reply.expectedVersion &&
                pending.value.allowed.includes(reply.reply),
              "conflict",
              "Pending request changed",
            );
            check(!pending.winner, "conflict", "Pending request already claimed");
            pending.winner = key;
            pending.digest = fingerprint;
            await this.store.put("tree-request", reply.pendingRequestId, pending, tx);
          }
          await this.store.put(
            "tree-intent",
            key,
            intent,
            tx,
            intent.receipt ? undefined : Date.now(),
          );
          await this.store.put("tree-intent-alias", aliasKey, { key }, tx);
        });
        await this.host.arm();
        return intent;
      },
    );
    // Never hold the root admission lane across allocation/submission IO: close
    // and interrupt must be able to fence an already-admitted starting child.
    return "kind" in admitted ? this.perform(admitted) : admitted;
  }
  async recoverReply(auth: D.AuthContext, intent: Intent): Promise<void> {
    const input = intent.body as D.TreeReply;
    const pending = await this.store.get<Pending>("tree-request", input.pendingRequestId);
    check(
      pending?.winner === intent.key && pending.digest === intent.digest,
      "conflict",
      "Original reply claim changed",
    );
    if (!(await treeOpen(this.store, intent.nodeId))) return;
    if (input.reply === "resume") {
      await this.controls.recoverOwned(
        auth,
        intent.nodeId,
        pending.value.objectId,
        intent.operationId,
        intent.auth,
      );
    } else if (input.reply === "next-submit") {
      const key = `${intent.auth.principalId}:${intent.nodeId}:${intent.operationId}`;
      const lower =
        (await this.store.get<Admission>("admission", key)) ??
        (await this.store.get<AdmissionIntent>("admission-intent", key));
      if (!lower || lower.state === "closed") return;
      lower.originAuth ??= lower.auth;
      lower.auth = await this.host.authority.forTree(
        auth,
        intent.nodeId,
        scope({
          agentIds: [this.host.agentId],
          conversationIds: [intent.nodeId],
          actions: ["messages.submit"],
        }),
      );
      await this.host.authority.operation(
        lower.auth,
        intent.nodeId,
        lower.operationId,
        intent.nodeId,
        "messages.submit",
        lower.originAuth,
      );
      await this.store.put(
        "capacity" in lower ? "admission" : "admission-intent",
        key,
        lower,
        undefined,
        lower.state === "settled" ? undefined : Date.now(),
      );
    }
  }
  /** Recover an admitted close whose caller disappeared before receipt publication. */
  async closeReceipt(intent: Intent): Promise<Intent> {
    return this.store.transaction(async (tx) => {
      const current = await this.store.get<Intent>("tree-intent", intent.key, tx);
      check(
        current?.digest === intent.digest && isClose(current),
        "conflict",
        "Original close intent changed",
      );
      check(current.terminal !== "rejected", "conflict", "Original tree request was rejected");
      if (!current.receipt) {
        const record = await this.store.get<TreeRecord>("tree-node", current.nodeId, tx);
        check(
          record &&
            (record.node.state === "closing" || record.node.state === "closed") &&
            record.node.generation >= current.body.expectedGeneration,
          "conflict",
          "Committed close lifetime fence required",
        );
        current.receipt = {
          requestId: current.body.requestId,
          operationId: current.operationId,
          node: { ...record.node },
          admission: null,
        };
      }
      // Legacy cleanup may have marked this accepted close as closed before
      // publishing its receipt. Rejected input intents never enter this path.
      delete current.terminal;
      await this.store.put("tree-intent", current.key, current, tx);
      return current;
    });
  }
  async perform(intent: Intent): Promise<D.TreeReceipt> {
    let latest = (await this.store.get<Intent>("tree-intent", intent.key)) ?? intent;
    if (isClose(latest)) latest = await this.closeReceipt(latest);
    check(!latest.terminal, "conflict", "Original tree request is terminal");
    if (latest.receipt) return latest.receipt;
    if ((await this.store.get<TreeRecord>("tree-node", latest.nodeId))?.node.state === "closed") {
      await this.terminalize(latest, "closed");
      throw new ServiceError("conflict", "Original tree lifetime is closed");
    }
    try {
      return await this.performOpen(latest);
    } catch (error) {
      if (error instanceof ServiceError && error.code === "conflict") {
        const rejected = await this.store.get<{ acknowledged: boolean; reclaimed: boolean }>(
          "admission-rejected",
          `${latest.auth.principalId}:${latest.nodeId}:${latest.operationId}`,
        );
        if (rejected?.acknowledged && rejected.reclaimed)
          await this.terminalize(latest, "rejected");
        if (latest.kind === "reply") {
          const pending = await this.store.get<Pending>(
            "tree-request",
            (latest.body as D.TreeReply).pendingRequestId,
          );
          if (pending?.resolved === "closed" || pending?.resolved === "interrupted")
            await this.terminalize(latest, pending.resolved === "closed" ? "closed" : "rejected");
        }
      }
      throw error;
    }
  }
  async terminalize(intent: Intent, reason: "rejected" | "closed"): Promise<void> {
    if (isClose(intent)) {
      await this.closeReceipt(intent);
      return;
    }
    await this.store.transaction(async (tx) => {
      const current = await this.store.get<Intent>("tree-intent", intent.key, tx);
      check(current?.digest === intent.digest, "conflict", "Original tree request changed");
      if (current.receipt) return;
      current.terminal ??= reason;
      await this.store.put("tree-intent", current.key, current, tx);
    });
    if (intent.kind === "reply")
      await this.resolveRequest(
        (intent.body as D.TreeReply).pendingRequestId,
        reason === "closed" ? "closed" : "interrupted",
      );
  }
  async finishClosedIntents(cid: string): Promise<boolean> {
    const rows = await this.store.db.all<{ data: string }>(
      "SELECT data FROM fp_records_v1 WHERE kind='tree-intent' AND json_extract(data,'$.nodeId')=? AND json_extract(data,'$.receipt') IS NULL AND json_extract(data,'$.terminal') IS NULL ORDER BY id LIMIT 16",
      cid,
    );
    for (const row of rows) await this.terminalize(JSON.parse(row.data) as Intent, "closed");
    return rows.length === 16;
  }
  async performOpen(intent: Intent): Promise<D.TreeReceipt> {
    const existing = await this.store.get<Intent>("tree-intent", intent.key);
    check(!existing?.terminal, "conflict", "Original tree request is terminal");
    if (existing?.receipt) return existing.receipt;
    let admission: D.AdmissionReceipt | null = null;
    const requestedAction = `trees.${intent.kind}`;
    const auth = await this.host.authority.forTree(
      fresh(intent.recoveryAuth ?? intent.auth),
      intent.nodeId,
      scope({
        agentIds: [this.host.agentId],
        conversationIds: [intent.nodeId],
        actions: [requestedAction, treeOrdinaryAction(requestedAction, intent.body)],
      }),
      undefined,
      treePurposeFor(requestedAction),
    );
    if (intent.kind === "launch") {
      const child = (await this.store.get<TreeRecord>("tree-node", intent.childId!))!;
      const creation = await this.store.get<CreationIntent>("creation", child.creationKey!);
      check(creation, "interrupted", "Child allocation intent unavailable");
      if (child.node.state !== "closed") {
        await this.binding(auth, child);
        creation.originAuth ??= creation.auth;
        creation.auth = await this.host.authority.forTree(
          auth,
          child.node.nodeId,
          scope({
            agentIds: [this.host.agentId],
            conversationIds: [child.node.nodeId],
            actions: ["conversations.create", "trees.launch"],
          }),
          undefined,
          "launch",
        );
        await this.store.put("creation", creation.key, creation, undefined, Date.now());
        await this.conversations.lanes.run("creation", () =>
          this.conversations.finishCreation(creation),
        );
      }
      await this.store.transaction(async (tx) => {
        const latest = (await this.store.get<TreeRecord>("tree-node", child.node.nodeId, tx))!;
        // Parent TURN interruption does not matter. Parent LIFETIME closure does.
        const ancestors = await treeLineage(this.store, intent.nodeId, tx);
        if (latest.node.state === "starting") {
          latest.node.state = ancestors.every((p) => p.node.state === "open") ? "open" : "closing";
          latest.node.version++;
          await this.store.put("tree-node", latest.node.nodeId, latest, tx);
          await this.changed(latest, tx);
        }
      });
    } else if (intent.kind === "input") {
      const input = intent.body as D.TreeInput;
      const map = await this.store.get<{ key: string }>("operation-admission", intent.operationId);
      const priorKey =
        map?.key ?? `${intent.auth.principalId}:${intent.nodeId}:${intent.operationId}`;
      const prior = await this.store.get<Admission>("admission", priorKey);
      if (prior?.receipt) admission = prior.receipt;
      else if (prior) {
        const resources = scope({
          agentIds: [this.host.agentId],
          conversationIds: [intent.nodeId],
          actions: [input.mode === "steer" ? "conversations.steer" : "messages.submit"],
        });
        prior.originAuth ??= prior.auth;
        prior.auth = await this.host.authority.forTree(auth, intent.nodeId, resources);
        await this.store.put("admission", priorKey, prior, undefined, Date.now());
        admission = await this.conversations.finishAdmission(prior);
      } else {
        await assertTreeOpen(this.store, intent.nodeId);
        if (input.mode === "steer") {
          if (
            (await this.refresh(intent.nodeId)).node.activeGeneration !==
              input.expectedActiveGeneration &&
            !(await this.store.get("admission-intent", priorKey))
          )
            await this.terminalize(intent, "rejected");
          check(
            (await this.refresh(intent.nodeId)).node.activeGeneration ===
              input.expectedActiveGeneration,
            "conflict",
            "Steering generation changed",
          );
        }
        const pending = await this.store.get<AdmissionIntent>("admission-intent", priorKey);
        if (pending) {
          pending.originAuth ??= pending.auth;
          pending.auth = await this.host.authority.forTree(
            auth,
            intent.nodeId,
            scope({
              agentIds: [this.host.agentId],
              conversationIds: [intent.nodeId],
              actions: [input.mode === "steer" ? "conversations.steer" : "messages.submit"],
            }),
          );
          await this.store.put("admission-intent", priorKey, pending, undefined, Date.now());
          admission = await this.conversations.finishSubmission(pending);
        } else
          admission = await this.conversations.submit(
            auth,
            intent.nodeId,
            {
              clientRequestId: intent.operationId,
              content: input.content,
              ...(input.mode === "queue"
                ? { busyBehavior: "followUp" as const }
                : { expectedActiveGeneration: input.expectedActiveGeneration }),
            },
            input.mode === "steer",
            input.mode === "steer" &&
              intent.nativeRun !== null &&
              intent.nativeRun !== undefined &&
              intent.nativeSubmission !== undefined
              ? { taskId: intent.nativeRun, submissionId: intent.nativeSubmission }
              : undefined,
            intent.auth,
          );
      }
    } else if (intent.kind === "control") {
      const input = intent.body as D.TreeControl;
      if (input.action === "interrupt" && intent.taskId && typeof intent.nativeRun === "number") {
        await this.controls.request(
          auth,
          {
            operationId: "cancelTask",
            path: { id: intent.taskId },
            query: {},
            body: { requestId: intent.operationId },
          },
          intent.nativeRun,
          false,
          intent.auth,
          true,
        );
      }
    } else {
      const input = intent.body as D.TreeReply;
      const pending = await this.store.get<Pending>("tree-request", input.pendingRequestId);
      check(pending?.winner === intent.key, "conflict", "Reply winner changed");
      const onceKind =
        pending.value.kind === "approval"
          ? "approval-decision"
          : input.reply === "resume"
            ? "task-control"
            : "admission";
      const onceKey =
        input.reply === "next-submit"
          ? `${intent.auth.principalId}:${intent.nodeId}:${intent.operationId}`
          : `${intent.auth.principalId}:${pending.value.objectId}:${intent.operationId}`;
      const previous = await this.store.get<{ receipt?: D.AdmissionReceipt; value?: unknown }>(
        onceKind,
        onceKey,
      );
      if (previous?.value || previous?.receipt) admission = previous.receipt ?? null;
      else {
        await assertTreeOpen(this.store, intent.nodeId);
        const current = await this.refresh(intent.nodeId);
        if (current.node.activeGeneration !== input.expectedActiveGeneration && !pending.resolved)
          await this.resolveRequest(input.pendingRequestId, "interrupted");
        check(
          current.node.activeGeneration === input.expectedActiveGeneration && !pending.resolved,
          "conflict",
          "Reply generation changed",
        );
        if (pending.value.kind === "continuation") {
          const task = await this.store.get<D.Task>("task", pending.value.objectId);
          check(
            task?.version === input.expectedVersion &&
              task.status.state === "waiting" &&
              task.status.supportedContinuations.includes(input.reply),
            "conflict",
            "Supported continuation changed",
          );
        }
        if (pending.value.kind === "approval") {
          check(
            input.reply === "approve" || input.reply === "reject",
            "invalid_request",
            "Approval reply required",
          );
          const approval = await this.store.get<D.Approval>("approval", pending.value.objectId);
          check(approval, "not_found", "Approval unavailable");
          unwrap(
            await this.controls.jobs.decideApproval(
              auth,
              {
                approvalId: pending.value.objectId,
                decision: {
                  requestId: intent.operationId,
                  expectedVersion: input.expectedVersion,
                  operationDigest: pending.value.operationDigest!,
                  decision: input.reply,
                },
                event: {
                  ...this.conversations.draft(intent.nodeId),
                  deploymentId: auth.deploymentId,
                  type: "approval.resolved",
                  payload: approval,
                },
              },
              intent.auth,
            ),
          );
        } else if (input.reply === "next-submit") {
          check(input.content.length > 0, "invalid_request", "Continuation input required");
          admission = await this.conversations.submit(
            auth,
            intent.nodeId,
            {
              clientRequestId: intent.operationId,
              content: input.content,
              busyBehavior: "followUp",
            },
            false,
            undefined,
            intent.auth,
          );
        } else {
          check(input.reply === "resume", "invalid_request", "Supported continuation required");
          await this.controls.request(
            auth,
            {
              operationId: "resumeTask",
              path: { id: pending.value.objectId },
              query: {},
              body: {
                requestId: intent.operationId,
                continuation: "resume",
                expectedActiveGeneration: input.expectedActiveGeneration,
              },
            },
            undefined,
            false,
            intent.auth,
          );
        }
      }
      await this.resolveRequest(input.pendingRequestId, "replied");
    }
    const node = await this.refresh(intent.childId ?? intent.nodeId);
    const receipt: D.TreeReceipt = {
      requestId: intent.body.requestId,
      operationId: intent.operationId,
      node: node.node,
      admission,
    };
    const committed = await this.store.transaction(async (tx) => {
      const current = await this.store.get<Intent>("tree-intent", intent.key, tx);
      check(current?.digest === intent.digest, "conflict", "Tree intent changed");
      check(!current.terminal, "conflict", "Original tree request is terminal");
      current.receipt ??= receipt;
      await this.store.put("tree-intent", intent.key, current, tx);
      return current.receipt;
    });
    await this.host.notify(node.node.rootId);
    return committed;
  }
  async pending(record: TreeRecord): Promise<D.TreePendingRequest[]> {
    const values: D.TreePendingRequest[] = [];
    if (record.interruptedRun !== undefined && record.interruptedRun === record.nativeRun)
      return values;
    const cid = record.node.nodeId;
    const approvals = await this.store.db.all<{ data: string }>(
      "SELECT data FROM fp_records_v1 WHERE kind='approval' AND json_extract(data,'$.conversationId')=? AND json_extract(data,'$.state')='pending' ORDER BY id LIMIT 4",
      cid,
    );
    for (const row of approvals) {
      const a = JSON.parse(row.data) as D.Approval;
      const value = await this.pendingOnce(record, `approval:${a.approvalId}:${a.version}`, {
        objectId: a.approvalId,
        expectedVersion: a.version,
        kind: "approval",
        allowed: ["approve", "reject"],
        operationDigest: a.operation.operationDigest,
      });
      if (value) values.push(value);
    }
    if (record.node.taskId) {
      const task = await this.store.get<D.Task>("task", record.node.taskId);
      const mapping = task
        ? await this.store.get<{ key: string }>("task-admission", task.taskId)
        : undefined;
      const settled = mapping
        ? await this.store.get<{ state: string }>("admission", mapping.key)
        : undefined;
      if (task?.status.state === "waiting" && settled?.state === "settled") {
        const allowed = task.status.supportedContinuations.filter(
          (x): x is "resume" | "next-submit" => x === "resume" || x === "next-submit",
        );
        if (allowed.length) {
          const value = await this.pendingOnce(record, `task:${task.taskId}:${task.version}`, {
            objectId: task.taskId,
            expectedVersion: task.version,
            kind: "continuation",
            allowed,
            operationDigest: null,
          });
          if (value) values.push(value);
        }
      }
    }
    return values;
  }
  async pendingOnce(
    record: TreeRecord,
    source: string,
    input: Pick<
      D.TreePendingRequest,
      "objectId" | "expectedVersion" | "kind" | "allowed" | "operationDigest"
    >,
  ): Promise<D.TreePendingRequest | null> {
    const result = await this.store.transaction(async (tx) => {
      const key = `${record.node.nodeId}:${record.node.activeGeneration}:${source}`;
      const old = await this.store.get<{ id: string }>("tree-request-source", key, tx);
      if (old) {
        const pending = (await this.store.get<Pending>("tree-request", old.id, tx))!;
        return pending.winner || pending.resolved ? null : pending.value;
      }
      const value: D.TreePendingRequest = {
        ...input,
        requestId: resourceId("m", this.host.agentId),
        nodeId: record.node.nodeId,
        activeGeneration: record.node.activeGeneration,
      };
      this.store.admissionHeadroom((await this.store.pendingGrowth(tx)) + 8192);
      await this.store.put("tree-request", value.requestId, { value } satisfies Pending, tx);
      await this.store.put("tree-request-source", key, { id: value.requestId }, tx);
      await this.store.append(tx, `tree-request:${key}`, {
        ...this.conversations.draft(record.node.rootId),
        deploymentId: record.auth.deploymentId,
        type: "tree.request",
        payload: value,
      });
      return value;
    });
    if (result) await this.host.notify(record.node.rootId);
    return result;
  }
  async resolveRequest(
    id: string,
    resolution: D.TreeRequestResolution["resolution"],
  ): Promise<void> {
    await this.store.transaction(async (tx) => {
      const pending = await this.store.get<Pending>("tree-request", id, tx);
      if (!pending || pending.resolved) return;
      pending.resolved = resolution;
      await this.store.put("tree-request", id, pending, tx);
      const node = (await this.store.get<TreeRecord>("tree-node", pending.value.nodeId, tx))!;
      await this.store.append(tx, `tree-request-resolved:${id}`, {
        ...this.conversations.draft(node.node.rootId),
        deploymentId: node.auth.deploymentId,
        type: "tree.request.resolved",
        payload: { requestId: id, nodeId: node.node.nodeId, resolution },
      });
    });
  }
  async invalidateRequests(record: TreeRecord): Promise<void> {
    const rows = await this.store.db.all<{ id: string; data: string }>(
      "SELECT id,data FROM fp_records_v1 WHERE kind='tree-request' AND json_extract(data,'$.value.nodeId')=? AND json_extract(data,'$.resolved') IS NULL ORDER BY id LIMIT 16",
      record.node.nodeId,
    );
    const open = await treeOpen(this.store, record.node.nodeId);
    for (const row of rows) {
      const pending = JSON.parse(row.data) as Pending;
      if (pending.winner) {
        const winner = await this.store.get<Intent>("tree-intent", pending.winner);
        if (winner?.receipt) await this.resolveRequest(row.id, "replied");
        else if (winner?.terminal)
          await this.resolveRequest(
            row.id,
            winner.terminal === "closed" ? "closed" : "interrupted",
          );
        // The winner owns its underlying durable receipt. Its own resume may
        // have advanced the native epoch before its reply acknowledgment.
        continue;
      }
      if (!open) await this.resolveRequest(row.id, "closed");
      else if (
        pending.value.activeGeneration !== record.node.activeGeneration ||
        record.interruptedRun === record.nativeRun
      )
        await this.resolveRequest(row.id, "interrupted");
    }
  }
  async snapshot(auth: D.AuthContext, cid: string, query: D.PageQuery): Promise<D.TreeSnapshot> {
    const selected = await this.ensure(auth, cid);
    const after = query.pageToken ?? "";
    // Opaque cursor state is bound to deployment, principal, selected subtree and grants.
    const cursor = after
      ? await this.store.get<{
          principal: string;
          node: string;
          grant: number;
          credential: string;
          generation: number;
          deployment: string;
          after: string;
        }>("tree-page", after)
      : undefined;
    check(
      !after ||
        (cursor?.principal === auth.principalId &&
          cursor.node === cid &&
          cursor.grant === auth.grantVersion &&
          cursor.credential === auth.credentialId &&
          cursor.generation === auth.generation &&
          cursor.deployment === auth.deploymentId),
      "invalid_request",
      "Tree page scope changed",
    );
    const rows = await this.store.db.all<{ id: string; data: string }>(
      "SELECT id,data FROM fp_records_v1 WHERE kind='tree-node' AND json_extract(data,'$.node.rootId')=? AND id>? ORDER BY id LIMIT ?",
      selected.node.rootId,
      cursor?.after ?? "",
      query.limit ?? 100,
    );
    const nodes: D.TreeNode[] = [],
      pending: D.TreePendingRequest[] = [];
    for (const row of rows) {
      if (!(await treeLineage(this.store, row.id)).some((p) => p.node.nodeId === cid)) continue;
      await this.host.authority.authorize(auth, "trees.read", row.id);
      const record = await this.refresh(row.id);
      await this.invalidateRequests(record);
      nodes.push(record.node);
      if (
        record.node.state === "open" &&
        (await treeOpen(this.store, row.id)) &&
        pending.length < 100
      )
        pending.push(...(await this.pending(record)).slice(0, 100 - pending.length));
    }
    let nextAfter: string | null = null;
    if (rows.length === (query.limit ?? 100)) {
      nextAfter = resourceId("m", this.host.agentId);
      await this.store.put("tree-page", nextAfter, {
        principal: auth.principalId,
        node: cid,
        grant: auth.grantVersion,
        credential: auth.credentialId,
        generation: auth.generation,
        deployment: auth.deploymentId,
        after: rows.at(-1)!.id,
      });
    }
    await this.host.authority.current(
      auth,
      scope({ agentIds: [this.host.agentId], conversationIds: [cid], actions: ["trees.read"] }),
    );
    const rootRow = await this.store.get<ConversationRow>("conversation", selected.node.rootId);
    return {
      root: (await this.store.get<TreeRecord>("tree-node", cid))!.node,
      nodes,
      pending,
      through: rootRow?.last ?? 0,
      hasMore: nextAfter !== null,
      nextAfter,
    };
  }
  async observe(cid: string): Promise<void> {
    const record = await this.store.get<TreeRecord>("tree-node", cid);
    if (!record) return;
    const latest = await this.refresh(cid);
    await this.invalidateRequests(latest);
    if (await treeOpen(this.store, cid)) await this.pending(latest);
    if (!record.node.parentId) return;
    const rows = await this.store.db.all<{ seq: number; data: string }>(
      "SELECT seq,data FROM fp_events_v1 WHERE conversation=? AND seq>? ORDER BY seq LIMIT 16",
      cid,
      record.feedbackAfter,
    );
    for (const row of rows)
      await this.store.transaction(async (tx) => {
        const current = (await this.store.get<TreeRecord>("tree-node", cid, tx))!;
        if (row.seq <= current.feedbackAfter) return;
        const event = JSON.parse(row.data) as D.DurableEvent;
        const text =
          event.type === "message.completed"
            ? (event.payload as D.Message).content
            : event.type.startsWith("task.")
              ? `Task ${(event.payload as D.Task).status?.state ?? "changed"}`
              : null;
        if (text !== null) {
          const parent = (await this.store.get<TreeRecord>(
            "tree-node",
            current.node.parentId!,
            tx,
          ))!;
          const value: D.TreeFeedback = {
            nodeId: cid,
            parentId: parent.node.nodeId,
            sourceSeq: row.seq,
            content: text.slice(0, 65000),
          };
          const outbox: Feedback = {
            value,
            operationId: resourceId("m", this.host.agentId),
            auth: parent.auth,
          };
          // Public progress is live; only an outcome wakes the parent's model.
          // Queued/running status must not manufacture repeated model turns.
          if (event.type === "message.completed" || event.type === "task.interrupted") {
            this.store.admissionHeadroom(
              (await this.store.pendingGrowth(tx)) +
                new TextEncoder().encode(JSON.stringify(outbox)).byteLength +
                8192,
            );
            await this.store.put("tree-feedback", `${cid}:${row.seq}`, outbox, tx, Date.now());
          }
          await this.store.append(tx, `tree-feedback:${cid}:${row.seq}`, {
            ...this.conversations.draft(current.node.rootId),
            deploymentId: current.auth.deploymentId,
            type: "tree.feedback",
            payload: value,
          });
        }
        current.feedbackAfter = row.seq;
        await this.store.put("tree-node", cid, current, tx);
      });
    if (rows.length === 16)
      await this.store.put("tree-observe", cid, { cid }, undefined, Date.now());
    else await this.store.remove("tree-observe", cid);
    if (rows.length) {
      await this.host.arm();
      await this.host.notify(record.node.rootId);
    }
  }
  async drain(budget: D.DrainBudget): Promise<D.DrainProgress> {
    let processed = 0;
    const cap = Math.min(16, budget.maxItems);
    for (const item of await this.store.page<{ cid: string }>(
      "tree-observe",
      Math.min(1, cap),
      "",
      Date.now(),
    )) {
      await this.observe(item.value.cid);
      processed++;
    }
    for (const item of await this.store.page<Intent>(
      "tree-intent",
      Math.max(0, cap - processed),
      "",
      Date.now(),
    )) {
      if (processed >= cap || Date.now() >= budget.deadline) break;
      try {
        await this.perform(item.value);
      } catch (e) {
        const current = await this.store.get<Intent>("tree-intent", item.id);
        if (current && !current.receipt && !current.terminal)
          await this.store.put("tree-intent", item.id, current, undefined, repairRetryAt(e));
      }
      processed++;
    }
    for (const item of await this.store.page<CloseWork>(
      "tree-close",
      Math.max(0, cap - processed),
      "",
      Date.now(),
    )) {
      if (processed >= cap || Date.now() >= budget.deadline) break;
      try {
        await this.closeStep(item.id, item.value);
      } catch (e) {
        await this.store.put("tree-close", item.id, item.value, undefined, repairRetryAt(e));
      }
      processed++;
    }
    for (const item of await this.store.page<Feedback>(
      "tree-feedback",
      Math.max(0, cap - processed),
      "",
      Date.now(),
    )) {
      if (processed >= cap || Date.now() >= budget.deadline) break;
      try {
        if (await treeOpen(this.store, item.value.value.parentId)) {
          const f = item.value;
          const feedbackAuth = await this.host.authority.forTree(
            fresh(f.auth),
            f.value.parentId,
            scope({
              agentIds: [this.host.agentId],
              conversationIds: [f.value.parentId],
              actions: ["messages.submit", "trees.input"],
            }),
            undefined,
            "input",
          );
          await this.conversations.submit(
            feedbackAuth,
            f.value.parentId,
            {
              clientRequestId: f.operationId,
              busyBehavior: "followUp",
              content: `[Subagent ${f.value.nodeId}]\n${f.value.content}`,
            },
            false,
            undefined,
            f.originAuth ?? f.auth,
          );
        }
        await this.store.remove("tree-feedback", item.id);
      } catch (e) {
        await this.store.put("tree-feedback", item.id, item.value, undefined, repairRetryAt(e));
      }
      processed++;
    }
    const due = await this.store.db.get<{ due: number | null }>(
      "SELECT MIN(due) due FROM fp_records_v1 WHERE kind IN ('tree-intent','tree-close','tree-feedback','tree-observe') AND due IS NOT NULL",
    );
    return {
      processed,
      remaining: due?.due != null,
      ...(due?.due != null ? { nextWakeAt: Math.max(Date.now(), due.due) } : {}),
    };
  }
  async closeAdmissions(cid: string, auth: D.AuthContext): Promise<boolean> {
    let pending = false;
    const waiting = await this.store.db.all<{ id: string }>(
      "SELECT id FROM fp_records_v1 WHERE kind='admission-intent' AND json_extract(data,'$.conversationId')=? AND json_extract(data,'$.state')!='closed' ORDER BY id LIMIT 100",
      cid,
    );
    for (const item of waiting)
      if (!(await this.conversations.closeAdmissionIntent(item.id, auth))) pending = true;
    const rows = await this.store.db.all<{ data: string }>(
      "SELECT data FROM fp_records_v1 WHERE kind='admission' AND json_extract(data,'$.conversationId')=? AND json_extract(data,'$.state')!='settled' ORDER BY id LIMIT 100",
      cid,
    );
    for (const item of rows) {
      pending = true;
      const admission = JSON.parse(item.data) as Admission;
      const jobs = await this.store.db.all<{ data: string }>(
        "SELECT data FROM fp_records_v1 WHERE kind='job' AND json_extract(data,'$.job.taskId')=? ORDER BY id LIMIT 100",
        admission.taskId,
      );
      if (
        jobs.length === 100 ||
        jobs.some((j) => !isTerminal((JSON.parse(j.data) as { job: D.Job }).job))
      )
        continue;
      const original =
        admission.continuation?.originAuth ??
        admission.continuation?.auth ??
        admission.originAuth ??
        admission.auth;
      const operationId = admission.continuation?.operationId ?? admission.operationId;
      const capacity = unwrap(
        await this.host.authority.control.bindTreeOperation(auth, {
          nodeId: cid,
          operationId,
          ownerId: cid,
          action: admission.continuation
            ? "tasks.resume"
            : admission.mode === "steer"
              ? "conversations.steer"
              : "messages.submit",
          origin: {
            credentialId: original.credentialId,
            generation: original.generation,
            grantVersion: original.grantVersion,
            principalId: original.principalId,
          },
          recovery: true,
          closeOnly: true,
        }),
      );
      check(
        capacity?.reservationId ===
          (admission.continuation?.capacity ?? admission.capacity).reservationId,
        "conflict",
        "Original admission capacity remains uncertain",
      );
      admission.settlementAuth = auth;
      await this.store.put("admission", admission.key, admission, undefined, Date.now());
    }
    return pending || waiting.length === 100;
  }
  async closeStep(id: string, work: CloseWork): Promise<void> {
    const selected = (await this.store.get<TreeRecord>("tree-node", work.nodeId))!;
    const rows = await this.store.db.all<{ id: string }>(
      "SELECT id FROM fp_records_v1 WHERE kind='tree-node' AND json_extract(data,'$.node.rootId')=? AND id>? ORDER BY id LIMIT 8",
      selected.node.rootId,
      work.after,
    );
    let waiting = false;
    for (const row of rows) {
      if (!(await treeLineage(this.store, row.id)).some((p) => p.node.nodeId === work.nodeId))
        continue;
      let record = (await this.store.get<TreeRecord>("tree-node", row.id))!;
      let nodeWaiting = false;
      if (record.node.state === "closed") continue;
      if (record.node.state !== "closing")
        await this.store.transaction(async (tx) => {
          record = (await this.store.get<TreeRecord>("tree-node", row.id, tx))!;
          record.node.state = "closing";
          record.node.generation++;
          record.node.version++;
          await this.store.put("tree-node", row.id, record, tx);
          await this.changed(record, tx);
        });
      await this.invalidateRequests(record);
      const conversation = await this.store.get<ConversationRow>("conversation", row.id);
      if (!conversation?.published) await this.binding(fresh(work.auth), record, true);
      const nodeAuth = await this.host.authority.forTree(
        fresh(work.auth),
        row.id,
        scope({
          agentIds: [this.host.agentId],
          conversationIds: [row.id],
          actions: ["trees.control", "tasks.cancel"],
        }),
        undefined,
        "control",
      );
      if (!conversation?.published) {
        if (
          !record.creationKey ||
          !(await this.conversations.closeCreation(record.creationKey, nodeAuth))
        ) {
          waiting = true;
          continue;
        }
        await this.store.transaction(async (tx) => {
          const current = (await this.store.get<TreeRecord>("tree-node", row.id, tx))!;
          current.node.state = "closed";
          current.node.version++;
          await this.store.put("tree-node", row.id, current, tx);
          await this.changed(current, tx);
          const originalKey = current.creationKey?.startsWith("tree:")
            ? current.creationKey.slice(5)
            : undefined;
          const original = originalKey
            ? await this.store.get<Intent>("tree-intent", originalKey, tx)
            : undefined;
          if (original && original.childId === row.id && !original.receipt) {
            original.receipt = {
              requestId: original.body.requestId,
              operationId: original.operationId,
              node: current.node,
              admission: null,
            };
            await this.store.put("tree-intent", original.key, original, tx);
          }
        });
        continue;
      }
      await this.host.authority.authorize(nodeAuth, "tasks.cancel", row.id);
      // Join app admissions before native abort; later admissions see the
      // durable closing fence and cannot submit after this join returns.
      await this.conversations.lanes.run(row.id, () =>
        this.host.pi.session(conversation.piId).abort(),
      );
      nodeWaiting ||= await this.closeAdmissions(row.id, nodeAuth);
      const tasks = await this.store.db.all<{ data: string }>(
        "SELECT data FROM fp_records_v1 WHERE kind='task' AND json_extract(data,'$.conversationId')=? AND json_extract(data,'$.status.state') NOT IN ('completed','failed','cancelled','interrupted') ORDER BY id LIMIT 100",
        row.id,
      );
      if (tasks.length === 100) nodeWaiting = true;
      for (const t of tasks) {
        const task = JSON.parse(t.data) as D.Task;
        if (!terminal(task)) {
          await this.controls.request(
            nodeAuth,
            {
              operationId: "cancelTask",
              path: { id: task.taskId },
              query: {},
              body: { requestId: id },
            },
            undefined,
            true,
          );
          const associated = await this.store.db.all<{ data: string }>(
            "SELECT data FROM fp_records_v1 WHERE kind='job' AND json_extract(data,'$.job.taskId')=? ORDER BY id LIMIT 100",
            task.taskId,
          );
          const mapping = await this.store.get<{ key: string }>("task-admission", task.taskId);
          const admission = mapping
            ? await this.store.get<import("./conversations.js").Admission>("admission", mapping.key)
            : undefined;
          if (
            admission?.state === "settled" &&
            associated.every((j) => isTerminal((JSON.parse(j.data) as { job: D.Job }).job))
          ) {
            // Session.abort above joined native work. A retained kept-input is
            // history, not an active native task or permission to restart it.
            await this.store.transaction(async (tx) => {
              const current = await this.store.get<D.Task>("task", task.taskId, tx);
              if (!current || terminal(current)) return;
              const value: D.Task = {
                ...current,
                version: current.version + 1,
                status: { state: "cancelled" },
              };
              await this.store.put("task", value.taskId, value, tx);
              const row = (await this.store.get<import("./conversations.js").Admission>(
                "admission",
                mapping!.key,
                tx,
              ))!;
              row.treeClosed = true;
              await this.store.put("admission", row.key, row, tx);
              await this.store.append(tx, `tree-close-task:${task.taskId}`, {
                ...this.conversations.draft(task.conversationId),
                deploymentId: work.auth.deploymentId,
                type: "task.interrupted",
                payload: value,
                taskId: task.taskId,
              });
            });
          } else nodeWaiting = true;
        }
      }
      const pending = await this.store.db.get<{ n: number }>(
        "SELECT count(*) n FROM fp_records_v1 WHERE (kind IN ('admission','admission-intent') AND json_extract(data,'$.conversationId')=? AND json_extract(data,'$.state') NOT IN ('settled','closed')) OR (kind='creation' AND json_extract(data,'$.conversationId')=? AND json_extract(data,'$.state') NOT IN ('complete','closed'))",
        row.id,
        row.id,
      );
      const children = await this.store.db.get<{ n: number }>(
        "SELECT count(*) n FROM fp_records_v1 WHERE kind='tree-node' AND json_extract(data,'$.node.parentId')=? AND json_extract(data,'$.node.state')!='closed'",
        row.id,
      );
      if (pending?.n || children?.n) nodeWaiting = true;
      if (!nodeWaiting) nodeWaiting = await this.finishClosedIntents(row.id);
      if (!nodeWaiting)
        await this.store.transaction(async (tx) => {
          const current = (await this.store.get<TreeRecord>("tree-node", row.id, tx))!;
          current.node.state = "closed";
          current.node.version++;
          await this.store.put("tree-node", row.id, current, tx);
          await this.changed(current, tx);
        });
      waiting ||= nodeWaiting;
    }
    work.waiting ||= waiting;
    if (rows.length === 8) work.after = rows.at(-1)!.id;
    else if (work.waiting) {
      work.after = "";
      work.waiting = false;
    } else {
      await this.store.remove("tree-close", id);
      await this.host.notify(selected.node.rootId);
      return;
    }
    await this.store.put("tree-close", id, work, undefined, Date.now() + 1000);
  }
}
