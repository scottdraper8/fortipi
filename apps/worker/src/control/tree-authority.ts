import { routeCatalog } from "fortipi-contract";
import { resourceAgent } from "../api/common.js";
import type * as D from "../boundary/dto.js";
import { contains, emptyScope, roleAllows } from "./authorization.js";
import type { CredentialRecord } from "./identity.js";
import { check, id, json, ref, type Store, same } from "./store.js";

const fields = Object.keys(emptyScope()) as (keyof D.ResourceScope)[];
const appActions: string[] = [
  ...new Set([
    ...routeCatalog
      .filter((r) => r.audience === "application" && r.action !== "tickets.mint")
      .map((r) => r.action),
    "jobs.dispatch",
    "workspace.read",
    "workspace.write",
  ]),
];
const readActions: string[] = [
  ...new Set([
    ...routeCatalog
      .filter((r) => r.audience === "application" && r.method === "GET")
      .map((r) => r.action),
    "events.read",
    "trees.read",
  ]),
];
const launchActions = [...readActions, "trees.launch", "conversations.create"];
const controlActions = [...readActions, "trees.control", "tasks.cancel"];
const purposeActions: Record<D.TreePurpose, readonly string[]> = {
  read: readActions,
  launch: launchActions,
  control: controlActions,
  input: appActions,
  reply: appActions,
};
const purposeAction = (purpose: D.TreePurpose) => `trees.${purpose}`;
export function treePurpose(action: string): D.TreePurpose {
  if (action === "trees.launch" || action === "conversations.create") return "launch";
  if (action === "trees.control" || action === "tasks.cancel") return "control";
  if (
    action === "trees.reply" ||
    action === "tasks.resume" ||
    action === "approvals.decide" ||
    action === "jobs.reconcile"
  )
    return "reply";
  if (readActions.includes(action)) return "read";
  return "input";
}
function intersect(a: D.ResourceScope, b: D.ResourceScope): D.ResourceScope {
  const result = emptyScope();
  for (const f of fields)
    result[f] = a[f].includes("*")
      ? [...b[f]]
      : b[f].includes("*")
        ? [...a[f]]
        : a[f].filter((x) => b[f].includes(x));
  return result;
}
function rootScope(resources: D.ResourceScope, binding: D.TreeAuthorityBinding): D.ResourceScope {
  check(
    resources.agentIds.every((x) => x === binding.agentId),
    "unauthorized",
    "Tree proof agent scope changed",
  );
  check(
    resources.conversationIds.every((x) => x === binding.nodeId),
    "unauthorized",
    "Tree proof must name only its concrete node",
  );
  return { ...resources, agentIds: [binding.agentId], conversationIds: [binding.rootId] };
}
function rootPolicy(binding: D.TreeBindingInput): D.ResourceScope {
  return {
    agentIds: [binding.agentId],
    conversationIds: [binding.rootId],
    actions: appActions,
    workspaceIds: ["*"],
    tools: ["*"],
    executorIds: ["*"],
    backendIds: ["*"],
  };
}
function sourcePolicy(
  store: Store,
  ctx: D.AuthContext,
  binding: D.TreeAuthorityBinding,
): D.ResourceScope {
  if (!ctx.treeProofId) return rootPolicy(binding);
  const source = store.get<TreeProof>("tree-proof", ctx.treeProofId);
  check(
    source &&
      source.binding.agentId === binding.agentId &&
      source.binding.rootId === binding.rootId,
    "unauthorized",
    "Derived authority cannot cross roots",
  );
  let current: D.TreeAuthorityBinding | undefined = binding;
  let depth = 0;
  while (
    current &&
    current.nodeId !== source.binding.nodeId &&
    current.parentId !== null &&
    depth++ < 64
  )
    current = store.get<D.TreeAuthorityBinding>("tree-binding", current.parentId);
  check(
    current?.nodeId === source.binding.nodeId,
    "unauthorized",
    "Derived authority cannot reach a sibling",
  );
  return { ...source.grant.resources, conversationIds: [binding.rootId] };
}
function grantFor(
  binding: D.TreeAuthorityBinding,
  original: D.Grant,
  purpose: D.TreePurpose,
  _ceiling?: D.ResourceScope,
  parentPolicy?: D.ResourceScope,
): D.Grant {
  let resources = intersect(
    purpose === "control" ? binding.controlPolicy : binding.policy,
    original.resources,
  );
  if (parentPolicy) resources = intersect(resources, parentPolicy);
  // Ticket ceilings authorize the client command, not the later model's
  // authority. Every model effect retains its admitted purpose/current grant.
  resources.actions = resources.actions.filter((x) => purposeActions[purpose].includes(x));
  resources.agentIds = [binding.agentId];
  resources.conversationIds = [binding.nodeId];
  return { ...original, resources };
}
interface TreeProof {
  proofId: string;
  credential: D.CredentialRef;
  principalId: string;
  binding: D.TreeAuthorityBinding;
  rootGrantId: string;
  rootGrantVersion: number;
  purpose: D.TreePurpose;
  requested: D.ResourceScope;
  policy: D.ResourceScope;
  ceiling?: D.ResourceScope;
  grant: D.Grant;
  expiresAt: number;
  issuerRegistration?: string;
  registrationId?: string;
}
export function treeProofGrants(
  store: Store,
  credential: CredentialRecord,
  ctx: D.AuthContext,
  allowExpired = false,
): D.Grant[] {
  const proof = store.get<TreeProof>("tree-proof", ctx.treeProofId!);
  check(
    proof &&
      same(proof.credential, ref(credential)) &&
      proof.principalId === credential.principalId,
    "unauthenticated",
    "Derived credential proof changed",
  );
  check(
    allowExpired || proof.expiresAt > Date.now(),
    "unauthenticated",
    "Derived authority proof expired",
  );
  const binding = store.get<D.TreeAuthorityBinding>("tree-binding", proof.binding.nodeId);
  check(binding && same(binding, proof.binding), "unauthenticated", "Derived node binding changed");
  const original = credential.grants.find(
    (g) => g.grantId === proof.rootGrantId && g.version === proof.rootGrantVersion,
  );
  check(
    original && (original.expiresAt === undefined || original.expiresAt > Date.now()),
    "unauthenticated",
    "Root grant expired or changed",
  );
  const wanted = rootScope(proof.requested, binding);
  wanted.actions = [
    ...new Set([
      ...wanted.actions,
      purposeAction(proof.purpose),
      ...proof.requested.actions.map((a) => purposeAction(treePurpose(a))),
    ]),
  ];
  check(contains(original.resources, wanted), "unauthorized", "One current root grant is required");
  const computed = grantFor(binding, original, proof.purpose, proof.ceiling, proof.policy);
  check(same(computed, proof.grant), "unauthenticated", "Derived grant recomputation changed");
  const registration = ctx.registrationId
    ? store.get<D.AuthorityRegistration>("recipient", ctx.registrationId)
    : undefined;
  check(
    proof.registrationId
      ? registration &&
          registration.treeProofId === proof.proofId &&
          same(registration.credential, ref(ctx)) &&
          contains(computed.resources, registration.resources)
      : ctx.registrationId === proof.issuerRegistration,
    "unauthenticated",
    "Derived registration changed",
  );
  return [computed];
}
export function bindTreeNode(
  store: Store,
  credential: CredentialRecord,
  ctx: D.AuthContext,
  input: D.TreeBindingInput,
): D.TreeAuthorityBinding {
  const { cleanupOnly, ...tuple } = input;
  input = tuple;
  check(
    ctx.role !== "executor" && input.bindingVersion === 1,
    "unauthorized",
    "Application tree authority required",
  );
  check(
    [input.nodeId, input.rootId, ...(input.parentId ? [input.parentId] : [])].every(
      (x) =>
        typeof x === "string" &&
        /^[A-Za-z0-9_-]{1,128}$/.test(x) &&
        resourceAgent(x) === input.agentId,
    ),
    "invalid_request",
    "Tree IDs must belong to one agent",
  );
  const registration = ctx.registrationId
    ? store.get<D.AuthorityRegistration>("recipient", ctx.registrationId)
    : undefined;
  check(
    registration &&
      registration.recipient.kind === "agent" &&
      registration.recipient.id === input.agentId &&
      same(registration.credential, ref(ctx)),
    "unauthorized",
    "Current concrete AgentSession recipient required",
  );
  const old = store.get<D.TreeAuthorityBinding>("tree-binding", input.nodeId);
  const purpose: D.TreePurpose = cleanupOnly
    ? "control"
    : old || input.parentId === null
      ? "read"
      : "launch";
  const ordinary = cleanupOnly
    ? "tasks.cancel"
    : old || input.parentId === null
      ? "conversations.read"
      : "conversations.create";
  const wanted = {
    ...emptyScope(),
    agentIds: [input.agentId],
    conversationIds: [input.rootId],
    actions: [ordinary, purposeAction(purpose)],
  };
  const original = credential.grants.find(
    (g) => (g.expiresAt === undefined || g.expiresAt > Date.now()) && contains(g.resources, wanted),
  );
  check(
    original && roleAllows(ctx, ordinary),
    "unauthorized",
    "Root tree and ordinary authority must share one grant",
  );
  if (old) {
    const { policy: _policy, controlPolicy: _controlPolicy, depth: _depth, ...tuple } = old;
    check(same(tuple, input), "conflict", "A node cannot be reparented");
    sourcePolicy(store, ctx, old);
    return old;
  }
  let policy = rootPolicy(input),
    controlPolicy = { ...rootPolicy(input), actions: controlActions },
    depth = 0;
  if (input.parentId === null)
    check(input.nodeId === input.rootId, "conflict", "Root identity changed");
  else {
    const parent = store.get<D.TreeAuthorityBinding>("tree-binding", input.parentId);
    check(
      parent &&
        parent.agentId === input.agentId &&
        parent.rootId === input.rootId &&
        input.nodeId !== input.rootId,
      "conflict",
      "Parent tree binding unavailable",
    );
    depth = parent.depth + 1;
    controlPolicy = parent.controlPolicy;
    check(
      depth < 64 && input.parentId !== input.nodeId,
      "quota_paused",
      "Tree ancestry bound reached",
    );
    policy = intersect(parent.policy, original.resources);
    if (cleanupOnly)
      policy = {
        ...parent.policy,
        actions: parent.policy.actions.filter(
          (a) => readActions.includes(a) || a === "trees.control" || a === "tasks.cancel",
        ),
      };
    else if (ctx.treeProofId) {
      const source = store.get<TreeProof>("tree-proof", ctx.treeProofId);
      const admitted = source
        ? credential.grants.find(
            (g) => g.grantId === source.rootGrantId && g.version === source.rootGrantVersion,
          )
        : undefined;
      check(source && admitted, "unauthorized", "Current admitted delegation ceiling required");
      // Keep the actual admission's capability ceiling, independently of the
      // temporary launch-only action filter. Separate grants never form a union.
      policy = intersect(policy, intersect(source.policy, admitted.resources));
    }
  }
  policy.agentIds = [input.agentId];
  policy.conversationIds = [input.rootId];
  const binding: D.TreeAuthorityBinding = { ...input, policy, controlPolicy, depth };
  sourcePolicy(
    store,
    ctx,
    input.parentId ? store.get<D.TreeAuthorityBinding>("tree-binding", input.parentId)! : binding,
  );
  store.put(
    "tree-binding",
    input.nodeId,
    binding,
    `agent:${input.agentId}`,
    `root:${input.rootId}`,
  );
  return binding;
}
export function deriveTreeAuthority(
  store: Store,
  credential: CredentialRecord,
  ctx: D.AuthContext,
  input: D.TreeAuthorityInput,
): D.AuthContext {
  const binding = store.get<D.TreeAuthorityBinding>("tree-binding", input.nodeId);
  // Ordinary roots retain their original, exact credential semantics.
  if (!binding || (binding.parentId === null && input.purpose === undefined && !ctx.treeProofId))
    return ctx;
  check(binding.agentId === input.agentId, "unauthorized", "Tree proof agent changed");
  const prior = ctx.treeProofId ? store.get<TreeProof>("tree-proof", ctx.treeProofId) : undefined;
  const purpose =
    input.purpose ?? prior?.purpose ?? treePurpose(input.resources.actions[0] ?? "events.read");
  check(
    input.resources.actions.every((a) => purposeActions[purpose].includes(a)),
    "unauthorized",
    "Action is outside tree purpose",
  );
  const command = rootScope(input.resources, binding);
  // The ticket ceiling covers the requested command only. Tree-purpose actions
  // remain a requirement of the current root grant.
  if (input.ceiling)
    check(
      contains(
        {
          ...input.ceiling,
          conversationIds: input.ceiling.conversationIds.map((x) =>
            x === binding.nodeId ? binding.rootId : x,
          ),
        },
        command,
      ),
      "unauthorized",
      "Command exceeds original ticket ceiling",
    );
  const wanted = {
    ...command,
    actions: [
      ...new Set([
        ...command.actions,
        purposeAction(purpose),
        ...input.resources.actions.map((a) => purposeAction(treePurpose(a))),
      ]),
    ],
  };
  const ceiling = input.ceiling;
  const policy =
    prior?.binding.nodeId === binding.nodeId && prior.purpose === purpose
      ? prior.policy
      : sourcePolicy(store, ctx, binding);
  const original = credential.grants.find(
    (g) =>
      (g.expiresAt === undefined || g.expiresAt > Date.now()) &&
      contains(g.resources, wanted) &&
      contains(grantFor(binding, g, purpose, ceiling, policy).resources, input.resources),
  );
  check(
    original && ctx.role !== "executor",
    "unauthorized",
    "No one root grant covers this child purpose and operation",
  );
  const grant = grantFor(binding, original, purpose, ceiling, policy);
  const stable = json({
    credential: ref(ctx),
    nodeId: binding.nodeId,
    bindingVersion: binding.bindingVersion,
    grantId: original.grantId,
    version: original.version,
    purpose,
    policy,
    ceiling: ceiling ?? null,
  });
  const key = store.get<{ id: string }>("tree-proof-key", stable);
  const old = key ? store.get<TreeProof>("tree-proof", key.id) : undefined;
  const proofId = old?.proofId ?? id();
  const expiresAt = Math.min(
    Date.now() + 30000,
    ctx.credentialExpiresAt ?? Number.MAX_SAFE_INTEGER,
    original.expiresAt ?? Number.MAX_SAFE_INTEGER,
  );
  const proof: TreeProof = {
    proofId,
    credential: ref(ctx),
    principalId: ctx.principalId,
    binding,
    rootGrantId: original.grantId,
    rootGrantVersion: original.version,
    purpose,
    requested: input.resources,
    policy,
    ...(ceiling ? { ceiling } : {}),
    grant,
    expiresAt,
    ...(ctx.registrationId ? { issuerRegistration: ctx.registrationId } : {}),
    ...(old?.registrationId ? { registrationId: old.registrationId } : {}),
  };
  store.put(
    "tree-proof",
    proofId,
    proof,
    `credential:${ctx.credentialId}`,
    `agent:${binding.agentId}`,
  );
  store.put("tree-proof-key", stable, { id: proofId });
  return {
    ...ctx,
    grants: [grant],
    treeProofId: proofId,
    ...(proof.registrationId ? { registrationId: proof.registrationId } : {}),
  };
}
export function bindTreeProofRegistration(
  store: Store,
  ctx: D.AuthContext,
  registrationId: string,
): D.AuthContext {
  if (!ctx.treeProofId) return ctx;
  const proof = store.get<TreeProof>("tree-proof", ctx.treeProofId);
  check(proof, "unauthenticated", "Derived proof unavailable");
  proof.registrationId = registrationId;
  store.put(
    "tree-proof",
    proof.proofId,
    proof,
    `credential:${ctx.credentialId}`,
    `agent:${proof.binding.agentId}`,
  );
  return { ...ctx, registrationId };
}
/** Only a current, registered server proof may bridge an existing tree operation. */
export function treeOperationBinding(
  store: Store,
  ctx: D.AuthContext,
): D.TreeAuthorityBinding | undefined {
  if (!ctx.treeProofId) return undefined;
  const proof = store.get<TreeProof>("tree-proof", ctx.treeProofId);
  check(
    proof && proof.expiresAt > Date.now(),
    "unauthenticated",
    "Current tree operation proof required",
  );
  return proof.binding;
}
