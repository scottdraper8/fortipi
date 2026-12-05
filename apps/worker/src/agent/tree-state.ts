import { check, permits } from "../api/common.js";
import type * as D from "../boundary/dto.js";
import type { Sql, Store } from "./store.js";

/** Application ownership, not the owner of one native tool/model invocation. */
export interface TreeRecord {
  node: D.TreeNode;
  auth: D.AuthContext;
  creationKey?: string;
  nativeRun: number | null;
  nativeSubmission?: number;
  policy?: D.ResourceScope;
  interruptedRun?: number;
  feedbackAfter: number;
}

export async function assertTreeTurn(store: Store, cid: string, tx: Sql = store.db): Promise<void> {
  await assertTreeOpen(store, cid, tx);
  const current = await store.get<TreeRecord>("tree-node", cid, tx);
  check(
    !current ||
      current.interruptedRun === undefined ||
      current.interruptedRun !== current.nativeRun,
    "conflict",
    "Active generation was interrupted",
  );
}

export async function treeLineage(
  store: Store,
  cid: string,
  tx: Sql = store.db,
): Promise<TreeRecord[]> {
  const lineage: TreeRecord[] = [];
  const seen = new Set<string>();
  let current = await store.get<TreeRecord>("tree-node", cid, tx);
  while (current) {
    check(!seen.has(current.node.nodeId), "conflict", "Cyclic tree ownership");
    // Bound ancestry work independently of available object storage.
    check(lineage.length < 64, "quota_paused", "Tree ancestry bound reached");
    seen.add(current.node.nodeId);
    lineage.push(current);
    if (current.node.parentId === null) {
      check(current.node.rootId === current.node.nodeId, "conflict", "Invalid tree root");
      break;
    }
    const parent = await store.get<TreeRecord>("tree-node", current.node.parentId, tx);
    check(
      parent && parent.node.rootId === current.node.rootId,
      "conflict",
      "Tree owner unavailable",
    );
    current = parent;
  }
  return lineage;
}

/** Ancestors fence lifetime only: interrupting a parent TURN never closes children. */
export async function treeOpen(store: Store, cid: string, tx: Sql = store.db): Promise<boolean> {
  return (await treeLineage(store, cid, tx)).every(({ node }) => node.state === "open");
}

export async function assertTreeOpen(
  store: Store,
  cid: string,
  tx: Sql = store.db,
  resources?: D.ResourceScope,
): Promise<void> {
  for (const { node, policy } of await treeLineage(store, cid, tx)) {
    check(node.state === "open", "conflict", "Agent lifetime is not open");
    if (resources)
      check(
        policy &&
          permits([{ grantId: "tree-policy", version: 1, resources: policy }], {
            ...resources,
            conversationIds: resources.conversationIds.map(() => node.rootId),
          }),
        "unauthorized",
        "Delegation cannot widen ancestor grants",
      );
  }
}
