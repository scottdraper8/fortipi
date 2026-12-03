import assert from "node:assert/strict";
import test from "node:test";
import { resourceId } from "../../src/api/common.ts";
import type * as D from "../../src/boundary/dto.js";
import { config, harness, request, uuid, value } from "./harness.ts";

async function naturalWindow(): Promise<void> {
  const left = 60000 - (Date.now() % 60000);
  if (left < 10000) await new Promise((resolve) => setTimeout(resolve, left + 50));
}

test("one physical nested-route invocation can use the last principal slot without deduplicating distinct RPCs", async () => {
  const h = await harness();
  try {
    await naturalWindow();
    const ctx = await h.auth(); // One actual authenticate RPC admission.
    const bound = config.infrastructure.bounds.requestsPerPrincipalMinute;
    assert.equal(bound, 30);
    // Reusing a logical requestId must not hide the cost of separate actual RPCs.
    for (let n = 0; n < bound - 2; n++)
      assert.equal((await h.cp.listAgents(ctx, request("listAgents", undefined))).ok, true);
    const contenders = await Promise.all([
      h.cp.handleApi(ctx, request("listAgents", undefined)),
      h.cp.handleApi(ctx, request("listAgents", undefined)),
    ]);
    assert.equal(
      contenders.filter((result) => result.ok).length,
      1,
      "one actual handleApi invocation must use the last slot without a second internal-method charge",
    );
    const rejected = contenders.find((result) => !result.ok);
    assert.ok(rejected && !rejected.ok);
    assert.equal(rejected.code, "rate_limited");
    const after = await h.cp.listAgents(ctx, request("listAgents", undefined));
    assert.equal(
      after.ok,
      false,
      "a distinct real RPC must still be rejected after the exact bound",
    );
    if (!after.ok) assert.equal(after.code, "rate_limited");
  } finally {
    await h.close();
  }
});

async function agent(
  h: Awaited<ReturnType<typeof harness>>,
  admin: D.AuthContext,
): Promise<string> {
  const created = value(
    await h.cp.createAgent(
      admin,
      request("createAgent", {
        requestId: uuid(),
        name: "Ordinary application",
        model: { providerId: "cloudflare", modelId: "selected-model" },
      }),
    ),
  );
  assert.equal(created.status, 201);
  if (created.status !== 201) assert.fail("Agent creation failed");
  return created.body.agentId;
}
function resources(agentId: string, action: string, conversationId?: string): D.ResourceScope {
  return {
    agentIds: [agentId],
    conversationIds: conversationId ? [conversationId] : [],
    workspaceIds: [],
    executorIds: [],
    backendIds: [],
    tools: [],
    actions: [action],
  };
}
async function registered(
  h: Awaited<ReturnType<typeof harness>>,
  auth: D.AuthContext,
  scope: D.ResourceScope,
): Promise<D.AuthContext> {
  const registration = value(
    await h.cp.registerAuthorityRecipient(auth, {
      credential: {
        credentialId: auth.credentialId,
        generation: auth.generation,
        grantVersion: auth.grantVersion,
      },
      recipient: { kind: "agent", id: scope.agentIds[0] ?? "missing" },
      resources: scope,
    }),
  );
  const context = { ...auth, registrationId: registration.registrationId };
  await h.env.AGENT_SESSIONS.getByName(scope.agentIds[0] ?? "missing").reportStorage(
    context,
    "agent",
  );
  return context;
}
const reservationInput = (ownerId: string, admissionSlots = 0) => ({
  ownerId,
  operationId: uuid(),
  policyVersion: 1,
  bytes: 4096,
  admissionSlots,
});

test("explicit current tree recovery preserves one capacity identity across new principals and a delayed valid original", async () => {
  const h = await harness();
  try {
    await naturalWindow();
    const admin = await h.auth(),
      agentId = await agent(h, admin);
    const rootId = resourceId("c", agentId),
      nodeId = resourceId("c", agentId);
    const manager = await registered(h, admin, resources(agentId, "conversations.read", rootId));
    value(
      await h.cp.bindTreeNode(manager, {
        agentId,
        rootId,
        nodeId: rootId,
        parentId: null,
        bindingVersion: 1,
      }),
    );
    value(
      await h.cp.bindTreeNode(manager, {
        agentId,
        rootId,
        nodeId,
        parentId: rootId,
        bindingVersion: 1,
      }),
    );
    const launchCredential = await h.mint({
      requestId: uuid(),
      role: "client",
      grants: [
        {
          grantId: "launch-only",
          version: 1,
          resources: {
            ...resources(agentId, "conversations.create", rootId),
            actions: ["trees.read", "conversations.read", "trees.launch", "conversations.create"],
          },
        },
      ],
    });
    const launchContext = value(
      await h.cp.deriveTreeAuthority(await h.auth(launchCredential.token), {
        agentId,
        nodeId: rootId,
        purpose: "launch",
        resources: {
          ...resources(agentId, "conversations.create", rootId),
          actions: ["trees.launch", "conversations.create"],
        },
      }),
    );
    assert.equal(
      value(
        await h.cp.authorize({
          principal: launchContext,
          action: "conversations.create",
          resources: resources(agentId, "conversations.create", rootId),
        }),
      ).allowed,
      true,
      "Paired create+launch needs no input grant",
    );
    assert.equal(
      (
        await h.cp.deriveTreeAuthority(launchContext, {
          agentId,
          nodeId: rootId,
          purpose: "input",
          resources: resources(agentId, "messages.submit", rootId),
        })
      ).ok,
      false,
      "Launch-only authority cannot become input authority",
    );
    const issued = await Promise.all(
      [0, 1, 2].map(() =>
        h.mint({
          requestId: uuid(),
          role: "client",
          grants: [
            {
              grantId: "root-input",
              version: 1,
              resources: {
                ...resources(agentId, "messages.submit", rootId),
                actions: [
                  "messages.submit",
                  "conversations.steer",
                  "trees.input",
                  "trees.read",
                  "conversations.read",
                ],
              },
            },
          ],
        }),
      ),
    );
    const actors = await Promise.all(
      issued.map(async (c) => {
        const auth = await h.auth(c.token);
        return value(
          await h.cp.deriveTreeAuthority(auth, {
            agentId,
            nodeId,
            purpose: "input",
            resources: resources(agentId, "messages.submit", nodeId),
          }),
        );
      }),
    );
    const original = actors[0]!,
      adopted = actors[1]!,
      unrelated = actors[2]!;
    const otherOperation = value(
      await h.cp.deriveTreeAuthority(original, {
        agentId,
        nodeId,
        purpose: "input",
        resources: resources(agentId, "conversations.steer", nodeId),
      }),
    );
    assert.equal(
      value(
        await h.cp.authorize({
          principal: original,
          action: "messages.submit",
          resources: resources(agentId, "messages.submit", nodeId),
        }),
      ).allowed,
      true,
      "Another same-node registration does not invalidate the admitted input",
    );
    assert.equal(
      value(
        await h.cp.authorize({
          principal: otherOperation,
          action: "conversations.steer",
          resources: resources(agentId, "conversations.steer", nodeId),
        }),
      ).allowed,
      true,
    );
    assert.notEqual(original.principalId, adopted.principalId);
    const input = reservationInput(nodeId, 1);
    const origin = {
      credentialId: original.credentialId,
      generation: original.generation,
      grantVersion: original.grantVersion,
      principalId: original.principalId,
    };
    const claim = {
      nodeId,
      operationId: input.operationId,
      ownerId: nodeId,
      action: "messages.submit",
      origin,
      recovery: false,
    };
    value(await h.cp.bindTreeOperation(original, claim));
    const gate = Promise.withResolvers<void>();
    const delayedOriginal = (async () => {
      await gate.promise;
      return h.cp.reserveCapacity(original, input);
    })();
    const before = JSON.parse(await h.cp.capacityUsage()) as { reserved: number; slots: number };
    assert.equal(
      (await h.cp.reserveCapacity(unrelated, input)).ok,
      false,
      "Reconnect/current scope alone does not adopt an old operation",
    );
    value(await h.cp.bindTreeOperation(adopted, { ...claim, recovery: true }));
    const first = value(await h.cp.reserveCapacity(adopted, input));
    gate.resolve();
    assert.deepEqual(
      value(await delayedOriginal),
      first,
      "The still-valid delayed original cannot create a second principal-key reservation",
    );
    assert.deepEqual(value(await h.cp.reserveCapacity(adopted, input)), first);
    assert.equal(await h.cp.rowCount("capacity_reservation"), 1);
    const after = JSON.parse(await h.cp.capacityUsage()) as { reserved: number; slots: number };
    assert.equal(after.reserved - before.reserved, input.bytes);
    assert.equal(after.slots - before.slots, 1);
    assert.equal(
      (await h.cp.reserveCapacity(adopted, { ...input, bytes: input.bytes + 1 })).ok,
      false,
    );
    value(
      await h.cp.settleCapacity(adopted, {
        reservationId: first.reservationId,
        disposition: "unused",
        observedBytes: 0,
      }),
    );

    // A committed CP reservation whose application reply was lost is found by
    // immutable origin/op/owner before any allocation under the fresh actor.
    const lostInput = reservationInput(nodeId, 1);
    const lostClaim = { ...claim, operationId: lostInput.operationId };
    value(await h.cp.bindTreeOperation(original, lostClaim));
    const lost = value(await h.cp.reserveCapacity(original, lostInput));
    value(await h.cp.bindTreeOperation(adopted, { ...lostClaim, recovery: true }));
    assert.deepEqual(value(await h.cp.reserveCapacity(adopted, lostInput)), lost);
    assert.equal(await h.cp.rowCount("capacity_reservation"), 2);
    const retained = JSON.parse((await h.cp.capacityProvenance(lost.reservationId))!) as {
      principal: string;
      reservation: D.CapacityReservation;
    };
    assert.equal(retained.principal, original.principalId);
    assert.deepEqual(retained.reservation, lost);
    value(
      await h.cp.settleCapacity(adopted, {
        reservationId: lost.reservationId,
        disposition: "consumed",
        observedBytes: 1024,
      }),
    );
    assert.equal(
      (
        await h.cp.settleCapacity(unrelated, {
          reservationId: lost.reservationId,
          disposition: "consumed",
          observedBytes: 1024,
        })
      ).ok,
      false,
    );
    assert.equal(
      (
        await h.cp.bindTreeOperation(adopted, {
          ...lostClaim,
          recovery: true,
          origin: { ...origin, principalId: "forged" },
        })
      ).ok,
      false,
    );
    const controlCredential = await h.mint({
      requestId: uuid(),
      role: "client",
      grants: [
        {
          grantId: "close-only",
          version: 1,
          resources: {
            ...resources(agentId, "tasks.cancel", rootId),
            actions: ["tasks.cancel", "trees.control"],
          },
        },
      ],
    });
    const control = value(
      await h.cp.deriveTreeAuthority(await h.auth(controlCredential.token), {
        agentId,
        nodeId,
        purpose: "control",
        resources: resources(agentId, "tasks.cancel", nodeId),
      }),
    );
    const closingInput = reservationInput(nodeId, 1),
      closingClaim = { ...claim, operationId: closingInput.operationId };
    value(await h.cp.bindTreeOperation(original, closingClaim));
    const closeGate = Promise.withResolvers<void>();
    const delayedBeforeClose = (async () => {
      await closeGate.promise;
      return h.cp.reserveCapacity(original, closingInput);
    })();
    assert.equal(
      value(
        await h.cp.bindTreeOperation(control, { ...closingClaim, recovery: true, closeOnly: true }),
      ),
      null,
      "The exact fenced operation had no reservation; this allocates none",
    );
    closeGate.resolve();
    assert.equal(
      (await delayedBeforeClose).ok,
      false,
      "Closed canonical claim fences the delayed valid original before legacy-key allocation",
    );
    assert.equal(
      (await h.cp.reserveCapacity(control, closingInput)).ok,
      false,
      "Cleanup authority cannot become launch/input capacity authority",
    );
    assert.equal(await h.cp.rowCount("capacity_reservation"), 2);
    value(
      await h.cp.bindTreeOperation(control, { ...lostClaim, recovery: true, settlementOnly: true }),
    );
    assert.equal(
      value(
        await h.cp.settleCapacity(control, {
          reservationId: lost.reservationId,
          disposition: "consumed",
          observedBytes: 1024,
        }),
      ).reservationId,
      lost.reservationId,
      "Close-only authority can finish the same measured original settlement",
    );
    value(
      await h.cp.revokeCredential(
        admin,
        request(
          "revokeCredential",
          { requestId: uuid(), expectedGeneration: original.generation },
          { id: original.credentialId },
        ),
      ),
    );
    for (const context of [original, otherOperation])
      assert.equal(
        (
          await h.cp.authorize({
            principal: context,
            action: "messages.submit",
            resources: resources(agentId, "messages.submit", nodeId),
          })
        ).ok,
        false,
        "Independent registrations retain credential revocation checks",
      );
    assert.equal(
      value(
        await h.cp.authorize({
          principal: adopted,
          action: "messages.submit",
          resources: resources(agentId, "messages.submit", nodeId),
        }),
      ).allowed,
      true,
    );
  } finally {
    await h.close();
  }
});

test("ordinary registered Agent operations reserve and complete only their retained owner and one current logical grant", async () => {
  const h = await harness();
  try {
    await naturalWindow();
    const admin = await h.auth();
    const first = await agent(h, admin);
    const second = await agent(h, admin);
    const create = resources(first, "conversations.create");
    const issued = await h.mint({
      requestId: uuid(),
      role: "client",
      grants: [
        { grantId: "create", version: 1, resources: { ...create, agentIds: [first, second] } },
      ],
    });
    const auth = await h.auth(issued.token);
    const own = await registered(h, auth, create);
    assert.equal(
      (await h.cp.describeAgent(own, request("describeAgent", undefined, { agentId: first }))).ok,
      false,
      "logical operation registration must not grant public agent configuration reads",
    );
    assert.equal(
      (await h.cp.handleApi(own, request("describeAgent", undefined, { agentId: first }))).ok,
      false,
    );
    const other = await registered(h, auth, resources(second, "conversations.create"));
    const input = reservationInput(first);
    assert.equal(
      (await h.cp.reserveCapacity(auth, input)).ok,
      false,
      "raw logical grant cannot reserve without current Agent registration",
    );
    assert.equal(
      (await h.cp.reserveCapacity(own, { ...input, ownerId: second })).ok,
      false,
      "registration cannot select another owner",
    );
    assert.equal(
      (await h.cp.reserveCapacity(own, { ...input, admissionSlots: 1 })).ok,
      false,
      "creation authority cannot acquire job slots",
    );
    const admitted = value(await h.cp.reserveCapacity(own, input));
    assert.equal(
      value(await h.cp.reserveCapacity(own, input)).reservationId,
      admitted.reservationId,
    );
    assert.equal((await h.cp.reserveCapacity(own, { ...input, bytes: 8192 })).ok, false);
    const settle = {
      reservationId: admitted.reservationId,
      disposition: "consumed" as const,
      observedBytes: 1024,
    };
    assert.equal(
      (await h.cp.settleCapacity(other, settle)).ok,
      false,
      "cross-agent registration cannot complete original reservation",
    );
    assert.equal(
      (await h.cp.settleCapacity(auth, settle)).ok,
      false,
      "unregistered caller cannot complete retained Agent reservation",
    );
    assert.equal(
      value(await h.cp.settleCapacity(own, settle)).state,
      "settled",
      "minimal conversations.create grant must complete without hidden capacity grants",
    );
    assert.equal(value(await h.cp.settleCapacity(own, settle)).state, "settled");
    assert.equal((await h.cp.settleCapacity(own, { ...settle, observedBytes: 2048 })).ok, false);

    const send = resources(first, "messages.submit", "conversation");
    const sender = await h.mint({
      requestId: uuid(),
      role: "client",
      grants: [{ grantId: "send", version: 1, resources: send }],
    });
    const sendAuth = await h.auth(sender.token);
    const sendOwn = await registered(h, sendAuth, send);
    assert.equal(
      (await h.cp.reserveCapacity(sendOwn, reservationInput(first, 1))).ok,
      false,
      "message authority requires registered conversation owner",
    );
    const message = value(await h.cp.reserveCapacity(sendOwn, reservationInput("conversation", 1)));
    assert.equal(
      value(
        await h.cp.settleCapacity(sendOwn, {
          reservationId: message.reservationId,
          disposition: "unused",
          observedBytes: 0,
        }),
      ).state,
      "settled",
      "minimal messages.submit grant must settle its existing admission",
    );
    const union = await h.mint({
      requestId: uuid(),
      role: "client",
      grants: [
        { grantId: "agent-only", version: 1, resources: { ...send, conversationIds: [] } },
        { grantId: "conversation-only", version: 1, resources: { ...send, agentIds: [] } },
      ],
    });
    const unionAuth = await h.auth(union.token);
    assert.equal(
      (
        await h.cp.registerAuthorityRecipient(unionAuth, {
          credential: union.credential,
          recipient: { kind: "agent", id: first },
          resources: send,
        })
      ).ok,
      false,
      "separate grants cannot be unioned into operation authority",
    );
    for (const action of ["conversations.fork", "conversations.steer", "tasks.resume"]) {
      const operation = resources(first, action, "conversation");
      const credential = await h.mint({
        requestId: uuid(),
        role: "client",
        grants: [{ grantId: uuid(), version: 1, resources: operation }],
      });
      const actor = await registered(h, await h.auth(credential.token), operation);
      const fork = action === "conversations.fork";
      const claim = value(
        await h.cp.reserveCapacity(
          actor,
          reservationInput(fork ? first : "conversation", fork ? 0 : 1),
        ),
      );
      assert.equal(
        value(
          await h.cp.settleCapacity(actor, {
            reservationId: claim.reservationId,
            disposition: "unused",
            observedBytes: 0,
          }),
        ).state,
        "settled",
        `${action} must complete its exact registered operation without capacity grants`,
      );
    }
  } finally {
    await h.close();
  }
});

test("registered completion survives new-admission pressure but each retry consumes the unchanged install and repair pools", async () => {
  const h = await harness();
  try {
    await naturalWindow();
    const admin = await h.auth(); // install/application 1
    const target = await agent(h, admin); // 2
    const create = resources(target, "conversations.create");
    const issued = [];
    for (let n = 0; n < 3; n++)
      issued.push(
        await h.mint({
          requestId: uuid(),
          role: "client",
          grants: [{ grantId: "create", version: 1, resources: create }],
        }),
      ); // +6 = 8
    const actors: D.AuthContext[] = [];
    for (const credential of issued)
      actors.push(await registered(h, await h.auth(credential.token), create)); // +9 = 17, including actual samples
    const owner = actors[0];
    assert.ok(owner);
    const reserved = value(await h.cp.reserveCapacity(owner, reservationInput(target))); // 18
    const counts = [8, 4, 3, 3];
    const all = [admin, ...actors];
    let admitted = 18;
    const appLimit = Math.floor(
      config.infrastructure.bounds.requestsPerInstallMinute *
        (1 - config.infrastructure.bounds.headroomFraction),
    );
    assert.equal(appLimit, 90);
    for (const [index, actor] of all.entries()) {
      while ((counts[index] ?? 0) < 30 && admitted < appLimit) {
        value(await h.cp.listAgents(actor, request("listAgents", undefined)));
        counts[index] = (counts[index] ?? 0) + 1;
        admitted++;
      }
    }
    assert.equal(admitted, 90);
    const unknown = await h.cp.settleCapacity(owner, {
      reservationId: uuid(),
      disposition: "unused",
      observedBytes: 0,
    });
    assert.equal(unknown.ok, false, "unknown claims cannot borrow completion headroom");
    if (!unknown.ok) assert.equal(unknown.code, "rate_limited");
    const denied = await h.cp.listAgents(owner, request("listAgents", undefined));
    assert.equal(denied.ok, false);
    if (!denied.ok) assert.equal(denied.code, "rate_limited");
    const settle = {
      reservationId: reserved.reservationId,
      disposition: "consumed" as const,
    };
    const repairLimit = Math.floor(
      config.infrastructure.bounds.requestsPerInstallMinute *
        config.infrastructure.bounds.headroomFraction,
    );
    assert.equal(repairLimit, 30);
    for (let n = 0; n < repairLimit - 1; n++) {
      const result = await h.cp.settleCapacity(owner, settle);
      assert.equal(
        result.ok,
        true,
        "registered completion must use retained headroom after application exhaustion",
      );
      assert.equal(value(result).state, "settled");
    }
    const race = await Promise.all([
      h.cp.settleCapacity(owner, settle),
      h.cp.settleCapacity(owner, settle),
    ]);
    assert.equal(
      race.filter((result) => result.ok).length,
      1,
      "exactly one real completion RPC can take the final install/repair slot",
    );
    const rejected = race.find((result) => !result.ok);
    assert.ok(rejected && !rejected.ok);
    assert.equal(rejected.code, "rate_limited");
    const after = await h.cp.settleCapacity(owner, settle);
    assert.equal(
      after.ok,
      false,
      "reusing reservation and requestId must not mask physical retry cost",
    );
    assert.equal(await h.cp.rowCount("capacity_reservation"), 1);
  } finally {
    await h.close();
  }
});

test("retained Agent capacity rejects expired logical grants, credential floors and action escalation", async () => {
  const h = await harness();
  try {
    await naturalWindow();
    const admin = await h.auth();
    const target = await agent(h, admin);
    const create = resources(target, "conversations.create");
    const expiresAt = Date.now() + 2000;
    const issued = await h.mint({
      requestId: uuid(),
      role: "client",
      grants: [{ grantId: "short", version: 1, expiresAt, resources: create }],
    });
    const own = await registered(h, await h.auth(issued.token), create);
    const reserved = value(await h.cp.reserveCapacity(own, reservationInput(target)));
    await new Promise((resolve) => setTimeout(resolve, Math.max(0, expiresAt - Date.now() + 20)));
    const settlement = {
      reservationId: reserved.reservationId,
      disposition: "unused" as const,
      observedBytes: 0,
    };
    assert.equal(
      (await h.cp.settleCapacity(own, settlement)).ok,
      false,
      "retained registration cannot outlive its current logical grant",
    );

    const current = await h.mint({
      requestId: uuid(),
      role: "client",
      grants: [{ grantId: "create", version: 1, resources: create }],
    });
    const auth = await h.auth(current.token);
    const registeredAuth = await registered(h, auth, create);
    const pending = value(await h.cp.reserveCapacity(registeredAuth, reservationInput(target)));
    assert.equal(
      (await h.cp.settleCapacity(registeredAuth, settlement)).ok,
      false,
      "another principal cannot claim an old reservation",
    );
    value(
      await h.cp.revokeCredential(
        admin,
        request(
          "revokeCredential",
          {
            requestId: uuid(),
            expectedGeneration: 1,
          },
          { id: current.credential.credentialId },
        ),
      ),
    );
    assert.equal(
      (
        await h.cp.settleCapacity(registeredAuth, {
          ...settlement,
          reservationId: pending.reservationId,
        })
      ).ok,
      false,
      "current CP credential floor precedes retained completion",
    );

    const broad = { ...create, actions: ["conversations.create", "messages.submit"] };
    const mixed = await h.mint({
      requestId: uuid(),
      role: "client",
      grants: [{ grantId: "mixed", version: 1, resources: broad }],
    });
    const mixedAuth = await registered(h, await h.auth(mixed.token), broad);
    assert.equal(
      (await h.cp.reserveCapacity(mixedAuth, reservationInput(target))).ok,
      false,
      "ambiguous registered actions cannot imply a capacity operation",
    );
    assert.equal(
      await h.cp.rowCount("capacity_reservation"),
      2,
      "denied completion must preserve outstanding evidence",
    );
  } finally {
    await h.close();
  }
});

test("an events.read child command inside an events.read ceiling succeeds only when the current root grant covers trees.read", async () => {
  const h = await harness();
  try {
    await naturalWindow();
    const admin = await h.auth(),
      agentId = await agent(h, admin);
    const rootId = resourceId("c", agentId),
      nodeId = resourceId("c", agentId);
    const manager = await registered(h, admin, resources(agentId, "conversations.read", rootId));
    value(
      await h.cp.bindTreeNode(manager, {
        agentId,
        rootId,
        nodeId: rootId,
        parentId: null,
        bindingVersion: 1,
      }),
    );
    value(
      await h.cp.bindTreeNode(manager, {
        agentId,
        rootId,
        nodeId,
        parentId: rootId,
        bindingVersion: 1,
      }),
    );
    const issued = await h.mint({
      requestId: uuid(),
      role: "client",
      grants: [
        {
          grantId: "events-and-trees",
          version: 1,
          resources: {
            ...resources(agentId, "events.read", rootId),
            actions: ["events.read", "trees.read"],
          },
        },
      ],
    });
    const auth = await h.auth(issued.token);
    const ceiling = resources(agentId, "events.read", nodeId);
    const derived = value(
      await h.cp.deriveTreeAuthority(auth, {
        agentId,
        nodeId,
        resources: resources(agentId, "events.read", nodeId),
        ceiling,
      }),
    );
    assert.equal(
      value(
        await h.cp.authorize({
          principal: derived,
          action: "events.read",
          resources: resources(agentId, "events.read", nodeId),
        }),
      ).allowed,
      true,
      "events.read child command inside an events.read ceiling succeeds",
    );
    const proofs = await h.cp.rowCount("tree-proof");
    const proofKeys = await h.cp.rowCount("tree-proof-key");
    const recipients = await h.cp.rowCount("recipient");
    const outside = await h.cp.deriveTreeAuthority(auth, {
      agentId,
      nodeId,
      resources: resources(agentId, "trees.read", nodeId),
      ceiling,
    });
    assert.equal(outside.ok, false, "a command action outside the ticket ceiling is refused");
    if (!outside.ok) assert.equal(outside.code, "unauthorized");
    assert.equal(await h.cp.rowCount("tree-proof"), proofs);
    assert.equal(await h.cp.rowCount("tree-proof-key"), proofKeys);
    assert.equal(await h.cp.rowCount("recipient"), recipients);
    const narrow = await h.mint({
      requestId: uuid(),
      role: "client",
      grants: [
        {
          grantId: "events-only",
          version: 1,
          resources: resources(agentId, "events.read", rootId),
        },
      ],
    });
    const missing = await h.cp.deriveTreeAuthority(await h.auth(narrow.token), {
      agentId,
      nodeId,
      resources: resources(agentId, "events.read", nodeId),
      ceiling,
    });
    assert.equal(missing.ok, false, "a root grant that lacks trees.read is still refused");
    if (!missing.ok) assert.equal(missing.code, "unauthorized");
    const split = await h.mint({
      requestId: uuid(),
      role: "client",
      grants: [
        {
          grantId: "split-events",
          version: 1,
          resources: resources(agentId, "events.read", rootId),
        },
        {
          grantId: "split-trees",
          version: 1,
          resources: resources(agentId, "trees.read", rootId),
        },
      ],
    });
    assert.equal(
      (
        await h.cp.deriveTreeAuthority(await h.auth(split.token), {
          agentId,
          nodeId,
          resources: resources(agentId, "events.read", nodeId),
          ceiling,
        })
      ).ok,
      false,
      "separate grants cannot be unioned for command and tree-purpose authority",
    );
    assert.equal(
      (
        await h.cp.deriveTreeAuthority(auth, {
          agentId,
          nodeId,
          resources: resources(agentId, "events.read", nodeId),
          ceiling: resources(agentId, "events.read", resourceId("c", agentId)),
        })
      ).ok,
      false,
      "a sibling ceiling cannot authorize the requested child",
    );
    assert.equal(await h.cp.rowCount("tree-proof"), proofs, "refused derivation writes no proof");
    assert.equal(
      await h.cp.rowCount("tree-proof-key"),
      proofKeys,
      "refused derivation writes no proof key",
    );
    assert.equal(
      await h.cp.rowCount("recipient"),
      recipients,
      "refused derivation writes no recipient",
    );
  } finally {
    await h.close();
  }
});
