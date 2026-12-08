import { matchesKey } from "@earendil-works/pi-tui";
import type { TreeStreamAction } from "fortipi-client/node";
export const treePermissions = [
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
] as const satisfies readonly TreeStreamAction[];
export const treeReadPermissions: readonly TreeStreamAction[] = [
  "events.read",
  "conversations.read",
  "trees.read",
];
export type Navigation =
  | "next"
  | "previous"
  | "escape"
  | "quit"
  | "page-up"
  | "page-down"
  | undefined;
export function navigation(data: string): Navigation {
  if (matchesKey(data, "ctrl+c")) return "quit";
  if (matchesKey(data, "shift+tab")) return "previous";
  if (matchesKey(data, "tab")) return "next";
  if (matchesKey(data, "escape")) return "escape";
  if (matchesKey(data, "pageUp")) return "page-up";
  if (matchesKey(data, "pageDown")) return "page-down";
  return undefined;
}
