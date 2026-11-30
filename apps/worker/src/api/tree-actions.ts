import { routeCatalog } from "fortipi-contract";
import type * as D from "../boundary/dto.js";

const reads = new Set(routeCatalog.filter((r) => r.method === "GET").map((r) => r.action));
export function treePurposeFor(action: string): D.TreePurpose {
  if (action === "trees.launch" || action === "conversations.create") return "launch";
  if (action === "trees.control" || action === "tasks.cancel") return "control";
  if (
    action === "trees.reply" ||
    action === "tasks.resume" ||
    action === "approvals.decide" ||
    action === "jobs.reconcile"
  )
    return "reply";
  return reads.has(action as never) || action === "events.read" ? "read" : "input";
}
export function treeOrdinaryAction(action: string, body: unknown): string {
  const value = body as { mode?: string; reply?: string } | undefined;
  switch (action) {
    case "trees.read":
      return "conversations.read";
    case "trees.launch":
      return "conversations.create";
    case "trees.control":
      return "tasks.cancel";
    case "trees.input":
      return value?.mode === "steer" ? "conversations.steer" : "messages.submit";
    case "trees.reply":
      return value?.reply === "resume"
        ? "tasks.resume"
        : value?.reply === "next-submit"
          ? "messages.submit"
          : "approvals.decide";
    default:
      return action;
  }
}
