import type {
  Approval,
  ApprovalOperation,
  ByteReference,
  ClientEvent,
  ConversationProjection,
  DurableEvent,
  Job,
  KnownDurableEvent,
  KnownVolatileEvent,
  Task,
  TreeFeedback,
  TreeNode,
  TreePendingRequest,
  TreeSnapshot,
  WorkspaceBinding,
} from "fortipi-contract";
import { isKnownEventType } from "fortipi-contract";

export class Projection {
  snapshot: ConversationProjection | undefined;
  readonly tasks = new Map<string, Task>();
  readonly jobs = new Map<string, Job>();
  readonly approvals = new Map<string, Approval>();
  readonly tools = new Map<string, ApprovalOperation>();
  readonly output = new Map<string, string>();
  private readonly outputSequence = new Map<string, number>();
  readonly artifacts = new Map<string, ByteReference>();
  readonly workspaceState = new Map<string, string>();
  readonly appliedIds: string[] = [];
  readonly assistantTasks = new Set<string>();
  readonly completedTasks = new Set<string>();
  readonly generic: string[] = [];
  workspace: WorkspaceBinding | undefined;
  cursor = 0;
  readonly tailBytes: number;
  constructor(tailBytes = 32768) {
    this.tailBytes = tailBytes;
  }
  replace(snapshot: ConversationProjection): void {
    this.snapshot = structuredClone(snapshot);
    this.tasks.clear();
    this.jobs.clear();
    this.approvals.clear();
    this.tools.clear();
    this.output.clear();
    this.outputSequence.clear();
    this.artifacts.clear();
    this.workspaceState.clear();
    this.appliedIds.length = 0;
    this.assistantTasks.clear();
    this.completedTasks.clear();
    this.generic.length = 0;
    this.cursor = snapshot.lastEventSeq;
  }
  apply(event: ClientEvent): void {
    if (event.durability === "volatile") {
      const volatile = event as KnownVolatileEvent;
      if (volatile.type === "message.delta")
        this.tail(volatile.payload.messageId, volatile.payload.text);
      if (
        volatile.type === "tool.execution.output" &&
        volatile.payload.sequence > (this.outputSequence.get(volatile.payload.jobId) ?? -1)
      ) {
        this.outputSequence.set(volatile.payload.jobId, volatile.payload.sequence);
        this.tail(volatile.payload.jobId, volatile.payload.text);
      }
      return;
    }
    this.cursor = event.eventSeq;
    if (this.snapshot) this.snapshot.lastEventSeq = this.cursor;
    this.appliedIds.push(event.eventId);
    if (this.appliedIds.length > 4096) this.appliedIds.shift();
    if (!isKnownEventType(event.type)) {
      this.generic.push(`${event.type} ${event.eventId}`);
      if (this.generic.length > 100) this.generic.shift();
      return;
    }
    this.applyKnown(event as KnownDurableEvent);
  }
  /** Rebuild metadata through a snapshot barrier without replaying its messages or cursor. */
  restoreContext(event: DurableEvent): void {
    if (
      event.type === "message.completed" &&
      event.taskId &&
      (event as KnownDurableEvent & { type: "message.completed" }).payload.role === "assistant"
    )
      this.recordTask(this.assistantTasks, event.taskId);
    if (
      !isKnownEventType(event.type) ||
      event.type.startsWith("message.") ||
      event.type.startsWith("conversation.")
    )
      return;
    this.applyKnown(event as KnownDurableEvent);
  }
  private applyKnown(known: KnownDurableEvent): void {
    switch (known.type) {
      case "message.committed":
      case "message.completed": {
        if (
          known.type === "message.completed" &&
          known.payload.role === "assistant" &&
          known.taskId
        )
          this.recordTask(this.assistantTasks, known.taskId);
        if (!this.snapshot) break;
        const messages = this.snapshot.messages;
        const index = messages.findIndex(
          (message) => message.messageId === known.payload.messageId,
        );
        if (index < 0) messages.push(known.payload);
        else messages[index] = known.payload;
        if (messages.length > 100) messages.shift();
        this.output.delete(known.payload.messageId);
        break;
      }
      case "conversation.created":
      case "conversation.updated":
        if (this.snapshot) {
          this.snapshot.conversation = known.payload;
          this.snapshot.projectionRevision = known.payload.revision;
        }
        break;
      case "tool.execution.requested":
        this.tools.set(known.toolCallId ?? known.payload.operationId, known.payload);
        break;
      case "task.queued":
      case "task.running":
      case "task.waiting":
      case "task.completed":
      case "task.interrupted":
        if (
          known.type === "task.completed" &&
          known.payload.conversationId === known.conversationId
        )
          this.recordTask(this.completedTasks, known.payload.taskId);
        this.tasks.set(known.payload.taskId, known.payload);
        if (this.snapshot) this.snapshot.conversation.taskState = known.payload.status;
        break;
      case "approval.requested":
      case "approval.resolved":
      case "approval.expired":
        this.approvals.set(known.payload.approvalId, known.payload);
        break;
      case "job.state.changed":
        this.jobs.set(known.payload.jobId, known.payload);
        break;
      case "tool.execution.completed":
        this.output.delete(known.payload.jobId);
        this.tail(known.payload.jobId, known.payload.result.output.tail);
        for (const ref of known.payload.result.output.artifacts)
          this.artifacts.set(ref.artifactId ?? ref.sha256, ref);
        this.workspaceState.set(
          known.payload.result.identity.lease.workspaceId,
          known.payload.receipt
            ? `committed ${known.payload.receipt.revision}`
            : "result_pending_commit",
        );
        break;
      case "workspace.revision.committed":
        this.workspaceState.set(known.payload.workspaceId, `committed ${known.payload.revision}`);
        break;
      case "workspace.sync.required":
        this.workspaceState.set(
          known.payload.workspaceId,
          `sync required ${known.payload.revision}`,
        );
        break;
      case "workspace.conflict":
        this.workspaceState.set(known.payload.workspaceId, `conflict ${known.payload.reason}`);
        break;
      default:
        this.generic.push(`${known.type} ${known.eventId}`);
        if (this.generic.length > 100) this.generic.shift();
    }
    for (const map of [
      this.tasks,
      this.jobs,
      this.approvals,
      this.tools,
      this.output,
      this.outputSequence,
      this.artifacts,
      this.workspaceState,
    ])
      while (map.size > 100) {
        const key = map.keys().next().value;
        if (key) map.delete(key);
        else break;
      }
  }
  private tail(id: string, text: string): void {
    const bytes = new TextEncoder().encode((this.output.get(id) ?? "") + text);
    this.output.set(id, new TextDecoder().decode(bytes.slice(-this.tailBytes)));
    while (this.output.size > 100) {
      const key = this.output.keys().next().value;
      if (!key) break;
      this.output.delete(key);
    }
  }
  private recordTask(tasks: Set<string>, taskId: string): void {
    tasks.add(taskId);
    while (tasks.size > 100) {
      const first = tasks.values().next().value;
      if (!first) break;
      tasks.delete(first);
    }
  }
}

/** Public tree DTOs only; focus and unread feedback are local to the viewing client. */
export class TreeProjection {
  readonly nodes = new Map<string, TreeNode>();
  readonly pending = new Map<string, TreePendingRequest>();
  readonly feedback = new Map<string, TreeFeedback[]>();
  readonly unread = new Map<string, number>();
  readonly more = new Map<string, string>();
  readonly roots = new Set<string>();
  private readonly sequence = new Map<string, number>();
  private readonly feedbackSequence = new Map<string, number>();
  private readonly resolved = new Set<string>();
  focused: string | undefined;
  clear(): void {
    for (const map of [
      this.nodes,
      this.pending,
      this.feedback,
      this.unread,
      this.more,
      this.sequence,
      this.feedbackSequence,
    ])
      map.clear();
    this.roots.clear();
    this.resolved.clear();
    this.focused = undefined;
  }
  focus(id: string): void {
    if (!this.nodes.has(id)) throw new Error("Unknown public tree node");
    this.focused = id;
    this.unread.set(id, 0);
  }
  node(node: TreeNode): void {
    const old = this.nodes.get(node.nodeId);
    if (!old || node.version >= old.version) this.nodes.set(node.nodeId, structuredClone(node));
  }
  replace(rootId: string, pages: readonly TreeSnapshot[]): void {
    const first = pages[0],
      last = pages.at(-1);
    if (!first || !last) return;
    this.roots.add(rootId);
    const seen = new Set<string>(),
      waits = new Set<string>();
    for (const page of pages) {
      if (page.root.nodeId !== rootId || page.root.rootId !== rootId)
        throw new Error("Tree snapshot scope changed");
      this.node(page.root);
      seen.add(rootId);
      for (const node of page.nodes) {
        if (node.rootId !== rootId || node.agentId !== page.root.agentId)
          throw new Error("Tree node scope changed");
        this.node(node);
        seen.add(node.nodeId);
      }
      for (const request of page.pending) {
        waits.add(request.requestId);
        if (!this.resolved.has(request.requestId))
          this.pending.set(request.requestId, structuredClone(request));
      }
    }
    if (!last.hasMore && (this.sequence.get(rootId) ?? 0) <= first.through) {
      const owned = new Set(
        [...this.nodes.values()]
          .filter((node) => node.rootId === rootId)
          .map((node) => node.nodeId),
      );
      for (const [id, node] of this.nodes)
        if (node.rootId === rootId && !seen.has(id)) this.nodes.delete(id);
      for (const [id, request] of this.pending)
        if (owned.has(request.nodeId) && !waits.has(id)) this.pending.delete(id);
    }
    if (last.hasMore && last.nextAfter) this.more.set(rootId, last.nextAfter);
    else this.more.delete(rootId);
  }
  apply(event: ClientEvent): void {
    if (event.durability !== "durable") return;
    this.sequence.set(event.conversationId, event.eventSeq);
    const known = event as KnownDurableEvent;
    if (known.type === "tree.node.changed") {
      this.roots.add(known.payload.rootId);
      this.node(known.payload);
    } else if (known.type === "tree.feedback") {
      const item = known.payload;
      if (item.sourceSeq <= (this.feedbackSequence.get(item.nodeId) ?? -1)) return;
      this.feedbackSequence.set(item.nodeId, item.sourceSeq);
      const items = this.feedback.get(item.nodeId) ?? [];
      items.push(structuredClone(item));
      if (items.length > 16) items.shift();
      this.feedback.set(item.nodeId, items);
      if (this.focused !== item.nodeId)
        this.unread.set(item.nodeId, Math.min(999, (this.unread.get(item.nodeId) ?? 0) + 1));
    } else if (known.type === "tree.request") {
      if (!this.resolved.has(known.payload.requestId))
        this.pending.set(known.payload.requestId, structuredClone(known.payload));
    } else if (known.type === "tree.request.resolved") {
      this.pending.delete(known.payload.requestId);
      this.resolved.add(known.payload.requestId);
      while (this.resolved.size > 1000) this.resolved.delete(this.resolved.values().next().value!);
    }
  }
  rows(): { node: TreeNode; depth: number; unread: number; waiting: number }[] {
    const children = new Map<string | null, TreeNode[]>();
    for (const node of this.nodes.values()) {
      const list = children.get(node.parentId) ?? [];
      list.push(node);
      children.set(node.parentId, list);
    }
    const counts = new Map<string, number>();
    for (const request of this.pending.values())
      counts.set(request.nodeId, (counts.get(request.nodeId) ?? 0) + 1);
    const output: { node: TreeNode; depth: number; unread: number; waiting: number }[] = [],
      seen = new Set<string>();
    const walk = (node: TreeNode, depth: number) => {
      if (seen.has(node.nodeId) || depth > 64) return;
      seen.add(node.nodeId);
      output.push({
        node,
        depth,
        unread: this.unread.get(node.nodeId) ?? 0,
        waiting: counts.get(node.nodeId) ?? 0,
      });
      for (const child of children.get(node.nodeId) ?? []) walk(child, depth + 1);
    };
    for (const root of children.get(null) ?? []) walk(root, 0);
    for (const node of this.nodes.values()) if (!seen.has(node.nodeId)) walk(node, 0);
    return output;
  }
}
