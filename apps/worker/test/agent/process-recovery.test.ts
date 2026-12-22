import assert from "node:assert/strict";
import { createServer } from "node:http";
import test from "node:test";
import { setTimeout as pause } from "node:timers/promises";
import { sourceTestDiagnostic } from "../../../../scripts/source-test-processes.ts";
import { scope } from "../../src/api/common.ts";
import type * as D from "../../src/boundary/dto.js";
import { eventually } from "./harness.ts";
import { processCueMatches, processHarness, processRequestFailure } from "./process-harness.ts";
import type { TestAgentSession } from "./runtime-worker.js";

type NativeInputProbe = Awaited<ReturnType<TestAgentSession["inspectConversation"]>>;

interface ProbeState {
  lifecycleStorage?: {
    enabled: boolean;
    cap: number | null;
    peak: number | null;
    current: number;
    reservationBase: number | null;
  };
  scheduledTreeIntents: number;
  barrier: string | null;
  admissions: {
    operationId: string;
    messageId: string;
    taskId: string;
    receipt: D.AdmissionReceipt | null;
  }[];
  creations: {
    conversationId: string;
    state: string;
    piId: string | null;
    nativeRun: number | null;
    nonterminalTasks: number | null;
  }[];
  piIds: string[];
}
interface CompletionWitness {
  enabled: boolean;
  entered: boolean;
  released: boolean;
  replyProduced: boolean;
  generation: string;
}
test("standalone readiness refuses a foreign listener after actual runtime death", {
  timeout: 45000,
}, async (t) => {
  const h = await processHarness();
  const foreign = createServer((_request, response) => {
    response.setHeader("Connection", "close");
    response.end("foreign-ready");
  });
  let listening = false;
  let failure: { error: unknown } | undefined;
  try {
    await h.crash(); // Verifies that the killed group included the real workerd.
    for (let attempt = 0; attempt < 100 && !listening; attempt++) {
      try {
        await new Promise<void>((accept, reject) => {
          const failed = (error: Error) => reject(error);
          foreign.once("error", failed);
          foreign.listen(Number(new URL(h.origin).port), "127.0.0.1", () => {
            foreign.off("error", failed);
            listening = true;
            accept();
          });
        });
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "EADDRINUSE") throw error;
        await pause(50);
      }
    }
    assert.equal(listening, true, "The controlled foreign listener must own the endpoint");
    const check = await fetch(`${h.origin}/__test/ping`, { signal: t.signal });
    assert.equal(check.status, 200);
    assert.equal(await check.text(), "foreign-ready");
    await assert.rejects(
      h.start(),
      /Wrangler (?:exited before readiness|terminated by signal|not ready)|Owned Wrangler announced a different readiness endpoint/,
    );
  } catch (error) {
    failure = { error };
  }
  const results = await Promise.allSettled([
    h.close(),
    new Promise<void>((accept, reject) => {
      if (!listening) return accept();
      foreign.close((error) => (error ? reject(error) : accept()));
      foreign.closeAllConnections();
    }),
  ]);
  for (const result of results)
    if (result.status === "rejected") failure ??= { error: result.reason };
  if (failure) throw failure.error;
});
test("initial standalone startup retries a raced port handoff before exposing its endpoint", {
  timeout: 30000,
}, async (t) => {
  const h = await processHarness(undefined, { initialPortCollision: true });
  try {
    const response = await fetch(`${h.origin}/__test/ping`, { signal: t.signal });
    assert.equal(response.status, 200);
  } finally {
    await h.close();
  }
});

test("SIGKILL/reopen preserves canary, allocation provenance and stable accepted input", {
  timeout: 90000,
}, async (t) => {
  let phase = "initial.start";
  const began = performance.now();
  let entered = began;
  const emitPhase = (event: "enter" | "abort") => {
    try {
      const now = performance.now();
      const line = JSON.stringify({
        diagnostic: "source-recovery-phase",
        event,
        phase,
        elapsedMs: Math.round(now - began),
        phaseMs: Math.round(now - entered),
      });
      if (sourceTestDiagnostic(`# ${line}`)) console.log(line);
    } catch {
      /* Diagnostics cannot replace the test result. */
    }
  };
  const mark = (next: string) => {
    phase = next;
    entered = performance.now();
    emitPhase("enter");
  };
  const onAbort = () => emitPhase("abort");
  t.signal.addEventListener("abort", onAbort, { once: true });
  t.after(() => t.signal.removeEventListener("abort", onAbort));
  emitPhase("enter");
  const failure = (error: unknown): never => {
    const diagnostic: {
      phase: string;
      kind: string;
      code: string | null;
      location: string | null;
    } = {
      phase,
      kind: "unknown",
      code: null,
      location: null,
    };
    try {
      diagnostic.kind =
        error instanceof assert.AssertionError
          ? "assertion"
          : error instanceof Error
            ? "error"
            : "non-error";
      if (error !== null && typeof error === "object") {
        const code = Object.getOwnPropertyDescriptor(error, "code")?.value;
        if (
          typeof code === "string" &&
          [
            "ERR_ASSERTION",
            "ECONNRESET",
            "ECONNREFUSED",
            "ETIMEDOUT",
            "ABORT_ERR",
            "ERR_TEST_FAILURE",
          ].includes(code)
        )
          diagnostic.code = code;
        const stack = Object.getOwnPropertyDescriptor(error, "stack")?.value;
        const frame =
          typeof stack === "string"
            ? /[\\/]((?:process-(?:recovery\.test|harness)|harness)\.ts):(\d{1,6}):(\d{1,6})/.exec(
                stack.slice(0, 4096),
              )
            : null;
        if (frame) diagnostic.location = `${frame[1]}:${frame[2]}:${frame[3]}`;
      }
      t.diagnostic(
        JSON.stringify({ ...diagnostic, request: processRequestFailure(error) ?? null }),
      );
    } catch {
      /* Diagnostics must not replace the original thrown value. */
    }
    throw error;
  };
  const h = await processHarness(undefined, { holdAfterSubmit: true }).catch(failure);
  try {
    mark("agent.create");
    const agent = await h.api<D.Agent>("/v1/agents", {
      requestId: crypto.randomUUID(),
      name: "process",
      model: { providerId: "cloudflare", modelId: "@cf/zai-org/glm-5.3-flash" },
    });
    assert.equal(agent.status, 201, JSON.stringify(agent.body));
    const probe = `/__test/agents/${agent.body.agentId}`;
    const canary = { nonce: crypto.randomUUID() };
    mark("canary.write");
    assert.deepEqual((await h.api(`${probe}/canary`, canary, "PUT")).body, canary);
    mark("canary.crash");
    await h.crash();
    mark("canary.restart");
    await h.start();
    mark("canary.read");
    assert.deepEqual(
      (await h.api(`${probe}/canary`)).body,
      canary,
      "Committed data must survive a real ungraceful process death before recovery claims",
    );
    mark("allocation.initial");
    const initialPiIds = (await h.api<ProbeState>(`${probe}/state`)).body.piIds;
    const creation = { requestId: crypto.randomUUID(), title: "killed allocation" };
    mark("allocation.arm");
    await h.api(`${probe}/fault`, "after-create");
    const lostCreate = h
      .api(`/v1/agents/${agent.body.agentId}/conversations`, creation)
      .catch(() => undefined);
    mark("allocation.wait");
    const allocated = await eventually(
      async () => (await h.api<ProbeState>(`${probe}/state`)).body,
      (s) => s.barrier === "after-create",
    );
    assert.equal(allocated.piIds.length, initialPiIds.length + 1);
    assert.equal(allocated.creations.length, 1);
    mark("allocation.crash");
    await h.crash();
    mark("allocation.lost");
    await lostCreate;
    mark("allocation.restart");
    await h.start();
    mark("allocation.retry");
    const conversation = await h.api<D.Conversation>(
      `/v1/agents/${agent.body.agentId}/conversations`,
      creation,
    );
    assert.equal(conversation.status, 201, JSON.stringify(conversation.body));
    assert.equal(conversation.body.conversationId, allocated.creations[0]!.conversationId);
    assert.deepEqual(
      (await h.api<ProbeState>(`${probe}/state`)).body.piIds,
      allocated.piIds,
      "Lost allocation response must not allocate a second Pi conversation",
    );
    for (const point of ["before-submit", "after-submit"] as const) {
      mark(`${point}.arm`);
      const input = {
        clientRequestId: crypto.randomUUID(),
        content: point,
        busyBehavior: "followUp",
      };
      const previous = (await h.api<ProbeState>(`${probe}/state`)).body.admissions.map(
        (a) => a.operationId,
      );
      const observation = await h.armBarrier(agent.body.agentId, point);
      const lost = h
        .api(`/v1/conversations/${conversation.body.conversationId}/messages`, input)
        .catch(() => undefined);
      mark(`${point}.wait`);
      await eventually(async () => observation.cue(), Boolean);
      let held: CompletionWitness | undefined;
      if (point === "after-submit") {
        held = await eventually(
          async () => {
            const result = await h.api<CompletionWitness>(`${probe}/completion`);
            assert.equal(result.status, 200);
            return result.body;
          },
          (state) => state.entered,
        );
        assert.equal(held.enabled, true);
        assert.equal(held.generation, observation.arm.generation);
        assert.equal(held.released, false);
        assert.equal(
          held.replyProduced,
          false,
          "The model reply must remain unfinished before SIGKILL",
        );
        const denied = await fetch(`${h.origin}${probe}/completion`, {
          method: "POST",
          headers: { Authorization: "Bearer deliberately-invalid-test-admin" },
          signal: AbortSignal.any([t.signal, AbortSignal.timeout(3000)]),
        });
        assert.equal(denied.status, 403);
        await denied.arrayBuffer();
        const unchanged = (await h.api<CompletionWitness>(`${probe}/completion`)).body;
        assert.equal(unchanged.generation, held.generation);
        assert.equal(unchanged.released, false);
        assert.equal(unchanged.replyProduced, false);
      }
      mark(`${point}.crash`);
      await h.crash();
      mark(`${point}.lost`);
      await lost;
      mark(`${point}.restart`);
      await h.start();
      mark(`${point}.witness`);
      const before = await h.readWitness(observation.arm);
      const identity = before.admissions.find((a) => !previous.includes(a.operationId));
      assert.ok(identity);
      assert.equal(identity.receipt, null);
      mark(`${point}.retry`);
      const accepted = await h.api<D.AdmissionReceipt>(
        `/v1/conversations/${conversation.body.conversationId}/messages`,
        input,
      );
      assert.equal(accepted.status, 202, JSON.stringify(accepted.body));
      assert.equal(accepted.body.operationId, identity.operationId);
      assert.equal(accepted.body.messageId, identity.messageId);
      assert.equal(accepted.body.taskId, identity.taskId);
      if (point === "after-submit") {
        assert.ok(held);
        const replacement = (await h.api<CompletionWitness>(`${probe}/completion`)).body;
        assert.equal(replacement.enabled, true);
        assert.notEqual(replacement.generation, held.generation);
        assert.equal(replacement.released, false);
        assert.equal(replacement.replyProduced, false);
        const released = await h.api<CompletionWitness>(`${probe}/completion`, {}, "POST");
        assert.equal(released.status, 200);
        assert.equal(released.body.generation, replacement.generation);
        assert.equal(released.body.released, true);
      }
      mark(`${point}.complete`);
      const completed = await eventually(
        async () =>
          (
            await h.api<D.ConversationProjection>(
              `/v1/conversations/${conversation.body.conversationId}`,
            )
          ).body,
        (s) => s.messages?.some((m) => m.content === `answer:${point}`),
      );
      assert.equal(
        completed.messages.filter((m) => m.role === "user" && m.content === point).length,
        1,
      );
      mark(`${point}.inspect`);
      const entries = (
        await h.api<{ entries: { kind: string; text: string }[] }>(
          `${probe}/inspect?cid=${conversation.body.conversationId}`,
        )
      ).body.entries;
      assert.equal(
        entries.filter((e) => e.kind === "pi.user" && e.text === point).length,
        1,
        "Count actual Pi input entries, not only deduplicated public projections",
      );
      mark(`${point}.repeat`);
      const repeat = await h.api<D.AdmissionReceipt>(
        `/v1/conversations/${conversation.body.conversationId}/messages`,
        input,
      );
      assert.deepEqual(repeat, accepted);
    }
  } catch (error) {
    failure(error);
  } finally {
    mark("cleanup");
    await h.close().catch(failure);
  }
});

test("premature cues from held or rejected marker transactions cannot become historical proof", {
  timeout: 90000,
}, async () => {
  for (const fault of ["hold", "reject"] as const) {
    const h = await processHarness();
    try {
      const agent = await h.api<D.Agent>("/v1/agents", {
        requestId: crypto.randomUUID(),
        name: "negative-marker",
        model: { providerId: "cloudflare", modelId: "@cf/zai-org/glm-5.3-flash" },
      });
      assert.equal(agent.status, 201);
      const probe = `/__test/agents/${agent.body.agentId}`;
      const conversation = await h.api<D.Conversation>(
        `/v1/agents/${agent.body.agentId}/conversations`,
        { requestId: crypto.randomUUID(), title: "marker rejection" },
      );
      assert.equal(conversation.status, 201);
      const canary = { nonce: crypto.randomUUID() };
      await h.api(`${probe}/canary`, canary, "PUT");
      const observation = await h.armBarrier(agent.body.agentId, "before-submit", fault);
      const input = {
        clientRequestId: crypto.randomUUID(),
        content: fault,
        busyBehavior: "followUp",
      };
      const lost = h
        .api(`/v1/conversations/${conversation.body.conversationId}/messages`, input)
        .catch(() => undefined);
      await eventually(async () => observation.cue(), Boolean);
      assert.equal(observation.cue(), false, "A cue is consumed once");
      await h.crash();
      await lost;
      await h.start();
      assert.equal(observation.cue(), false, "An old child pipe cannot cue its replacement");
      assert.deepEqual((await h.api(`${probe}/canary`)).body, canary);
      await assert.rejects(h.readWitness(observation.arm), /Missing committed historical marker/);
      assert.equal(
        (
          await h.api(`${probe}/fault`, {
            runId: observation.arm.runId,
            armId: observation.arm.armId,
            point: observation.arm.point,
          })
        ).status,
        409,
        "Replaying the old arm cannot refresh its generation",
      );
      const accepted = await h.api<D.AdmissionReceipt>(
        `/v1/conversations/${conversation.body.conversationId}/messages`,
        input,
      );
      assert.equal(accepted.status, 202);
      await eventually(
        async () =>
          (
            await h.api<D.ConversationProjection>(
              `/v1/conversations/${conversation.body.conversationId}`,
            )
          ).body,
        (s) => s.messages?.some((m) => m.content === `answer:${fault}`),
      );
      // Actual late submission/recovery has run in the replacement generation.
      // A read must still neither manufacture nor repair the rolled-back witness.
      await assert.rejects(h.readWitness(observation.arm), /Missing committed historical marker/);
      assert.deepEqual((await h.api(`${probe}/canary`)).body, canary);
    } finally {
      await h.close();
    }
  }
});

test("kill cues match only the exact run, agent, phase, arm and actor generation; no storage proof", () => {
  const arm = {
    runId: crypto.randomUUID(),
    agentId: "agent-local",
    point: "before-submit" as const,
    armId: crypto.randomUUID(),
    generation: crypto.randomUUID(),
  };
  const cue = `FORTIPI_PROCESS_CUE ${JSON.stringify(arm)}`;
  assert.equal(processCueMatches(cue, arm), true);
  for (const key of ["runId", "agentId", "point", "armId", "generation"] as const)
    assert.equal(processCueMatches(cue, { ...arm, [key]: "foreign" }), false);
  assert.equal(processCueMatches(`${cue} synthetic-private-canary`, arm), false);
  assert.equal(
    processCueMatches(
      `FORTIPI_PROCESS_CUE {"runId":"synthetic-private-canary",${JSON.stringify(arm).slice(1)}`,
      arm,
    ),
    false,
  );
  assert.equal(
    processCueMatches(
      `FORTIPI_PROCESS_CUE ${JSON.stringify({ ...arm, private: "synthetic-private-canary" })}`,
      arm,
    ),
    false,
  );
});
test("SIGKILL preserves admitted child ownership and queued feedback; mid-close recovery leaves the other root alive", {
  timeout: 90000,
}, async () => {
  const h = await processHarness(undefined, { holdAfterSubmit: true, lifecycleAdmissions: 8 });
  try {
    const created = await h.api<D.Agent>("/v1/agents", {
      requestId: crypto.randomUUID(),
      name: "tree-recovery",
      model: { providerId: "cloudflare", modelId: "@cf/zai-org/glm-5.3-flash" },
    });
    assert.equal(created.status, 201);
    const agentId = created.body.agentId;
    const probe = `/__test/agents/${agentId}`;
    const checkLifecycleStorage = async () => {
      const report = (await h.api<ProbeState>(`${probe}/state`)).body.lifecycleStorage;
      assert.ok(report);
      const cap = 8 * 1024 * 1024;
      assert.equal(report.enabled, true);
      assert.equal(report.cap, cap);
      assert.equal(report.reservationBase, cap);
      assert.ok(report.peak !== null && report.peak >= report.current && report.peak <= cap);
      assert.ok(Number.isSafeInteger(report.current) && report.current <= cap);
    };
    await checkLifecycleStorage();
    const roots = await Promise.all(
      ["A", "B"].map((title) =>
        h.api<D.Conversation>(`/v1/agents/${agentId}/conversations`, {
          requestId: crypto.randomUUID(),
          title,
        }),
      ),
    );
    for (const root of roots) assert.equal(root.status, 201);
    const a = roots[0]!.body.conversationId,
      b = roots[1]!.body.conversationId;
    const tree = async (id: string) => {
      const result = await h.api<D.TreeSnapshot>(`/v1/conversations/${id}/tree`);
      assert.equal(result.status, 200);
      return result.body;
    };
    await Promise.all([tree(a), tree(b)]);
    const held = await h.api<D.AdmissionReceipt>(`/v1/conversations/${a}/messages`, {
      clientRequestId: crypto.randomUUID(),
      content: "hold-completion",
      busyBehavior: "followUp",
    });
    assert.equal(held.status, 202);
    await eventually(
      () => h.api<D.Task>(`/v1/tasks/${held.body.taskId}`),
      (r) => r.body.status.state === "running",
    );
    const active = await tree(a);
    const rootGrant = [
      {
        grantId: "durable-A",
        version: 1,
        resources: scope({
          agentIds: [agentId],
          conversationIds: [a],
          actions: [
            "conversations.read",
            "conversations.create",
            "messages.submit",
            "events.read",
            "trees.read",
            "trees.launch",
            "trees.input",
            "trees.control",
            "tasks.cancel",
          ],
        }),
      },
    ];
    const owner = await h.api<D.CredentialReceipt>("/v1/admin/credentials", {
      requestId: crypto.randomUUID(),
      role: "client",
      grants: rootGrant,
    });
    assert.equal(owner.status, 201);
    if (owner.body.state !== "issued") assert.fail("Expected original root owner issuance");
    await h.api(`${probe}/fault`, "after-create");
    const body: D.TreeLaunch = {
      requestId: crypto.randomUUID(),
      expectedGeneration: 0,
      title: "child allocated before parent interrupt",
    };
    const lost = h
      .api<D.TreeReceipt>(`/v1/conversations/${a}/children`, body, "POST", owner.body.token)
      .catch(() => undefined);
    const allocated = await eventually(
      async () => (await h.api<ProbeState>(`${probe}/state`)).body,
      (s) => s.barrier === "after-create",
    );
    const pending = await tree(a);
    const child = pending.nodes.find((n) => n.parentId === a)!;
    assert.equal(child.state, "starting", "The durable parent edge exists before allocation reply");
    assert.equal(
      allocated.creations.filter((creation) => creation.conversationId === child.nodeId).length,
      1,
      "Exactly one creation intent belongs to the admitted child, alongside the two root intents",
    );
    const originalParentRun = allocated.creations.find(
      (creation) => creation.conversationId === a,
    )!.nativeRun;
    assert.notEqual(originalParentRun, null);
    const interrupted = await h.api<D.TreeReceipt>(`/v1/conversations/${a}/tree/control`, {
      requestId: crypto.randomUUID(),
      expectedGeneration: 0,
      expectedActiveGeneration: active.root.activeGeneration,
      action: "interrupt",
    });
    assert.equal(interrupted.status, 202, "A held allocation cannot lock parent-turn interruption");
    await h.crash();
    await lost;
    await h.start();
    const revoked = await h.api(
      `/v1/admin/credentials/${owner.body.credential.credentialId}/revoke`,
      { requestId: crypto.randomUUID(), expectedGeneration: owner.body.credential.generation },
    );
    assert.ok(revoked.status === 200 || revoked.status === 202);
    const replacement = await h.api<D.CredentialReceipt>("/v1/admin/credentials", {
      requestId: crypto.randomUUID(),
      role: "client",
      grants: rootGrant,
    });
    assert.equal(replacement.status, 201);
    if (replacement.body.state !== "issued") assert.fail("Expected fresh root owner issuance");
    assert.notEqual(replacement.body.credential.credentialId, owner.body.credential.credentialId);
    const recovered = await h.api<D.TreeReceipt>(
      `/v1/conversations/${a}/children`,
      body,
      "POST",
      replacement.body.token,
    );
    assert.equal(recovered.status, 202);
    assert.equal(recovered.body.node.nodeId, child.nodeId);
    assert.equal(
      recovered.body.node.state,
      "open",
      "Admitted child survives parent TURN interruption",
    );
    assert.deepEqual(
      (await h.api<ProbeState>(`${probe}/state`)).body.piIds,
      allocated.piIds,
      "Provenance recovery cannot allocate a second private conversation",
    );
    // The earlier turn was explicitly interrupted. A new authorized parent turn
    // now stays active so the next crash tests automatic recovery, not auto-resume
    // of an intentionally paused failed turn under afterFailedRun: keep.
    const interruptedParent = await eventually(
      async () => (await h.api<NativeInputProbe>(`${probe}/inspect?cid=${a}`)).body.runState,
      (state) => state.taskId === null && state.failure === "aborted",
    );
    assert.equal(interruptedParent.taskId, null);
    const laterParent = await h.api<D.AdmissionReceipt>(`/v1/conversations/${a}/messages`, {
      clientRequestId: crypto.randomUUID(),
      content: "after-submit",
      busyBehavior: "followUp",
    });
    assert.equal(laterParent.status, 202);
    const parentHeld = await eventually(
      async () => (await h.api<CompletionWitness>(`${probe}/completion`)).body,
      (state) => state.entered && !state.released && !state.replyProduced,
    );
    assert.equal(parentHeld.enabled, true);
    const grand = await h.api<D.TreeReceipt>(`/v1/conversations/${child.nodeId}/children`, {
      requestId: crypto.randomUUID(),
      expectedGeneration: 0,
      title: "durable grandchild",
    });
    assert.equal(grand.status, 202);
    const input = await h.api<D.TreeReceipt>(`/v1/conversations/${child.nodeId}/tree/input`, {
      requestId: crypto.randomUUID(),
      expectedGeneration: 0,
      expectedActiveGeneration: 0,
      mode: "queue",
      content: "feedback-persisted-before-owner-crash",
    });
    assert.equal(input.status, 202);
    const feedback = `[Subagent ${child.nodeId}]`;
    const queuedProjection = await eventually(
      async () => (await h.api<D.ConversationProjection>(`/v1/conversations/${a}`)).body,
      (s) =>
        s.messages.some(
          (m) =>
            m.role === "user" &&
            m.content.includes(feedback) &&
            m.content.includes("feedback-persisted-before-owner-crash"),
        ),
    );
    const feedbackMessage = queuedProjection.messages.find(
      (message) =>
        message.role === "user" &&
        message.content.includes(feedback) &&
        message.content.includes("feedback-persisted-before-owner-crash"),
    )!;
    const beforeCrash = (await h.api<NativeInputProbe>(`${probe}/inspect?cid=${a}`)).body;
    assert.equal((await tree(a)).root.taskId, laterParent.body.taskId);
    assert.equal(
      (await h.api<D.Task>(`/v1/tasks/${laterParent.body.taskId}`)).body.status.state,
      "running",
    );
    const queuedFeedback = beforeCrash.inputStates.find(
      (submission) => submission.messageId === feedbackMessage.messageId,
    )!;
    assert.ok(queuedFeedback);
    assert.equal(queuedFeedback.state, "queued");
    assert.equal(queuedFeedback.hasEntry, false);
    assert.notEqual(beforeCrash.runState.taskId, null);
    assert.notEqual(
      beforeCrash.runState.taskId,
      originalParentRun,
      "Feedback waits behind a different actual parent generation",
    );
    const identities = (await h.api<ProbeState>(`${probe}/state`)).body.piIds;
    await h.crash();
    await h.start();
    const reopenedParentHeld = await eventually(
      async () => (await h.api<CompletionWitness>(`${probe}/completion`)).body,
      (state) => state.entered && !state.released && !state.replyProduced,
    );
    assert.notEqual(reopenedParentHeld.generation, parentHeld.generation);
    const afterCrash = (await h.api<NativeInputProbe>(`${probe}/inspect?cid=${a}`)).body;
    assert.equal(afterCrash.runState.taskId, beforeCrash.runState.taskId);
    assert.deepEqual(
      afterCrash.inputStates.find(
        (submission) => submission.messageId === feedbackMessage.messageId,
      ),
      queuedFeedback,
      "The same native feedback submission survives the crash without another parent input",
    );
    assert.equal((await h.api(`${probe}/completion`, {}, "POST")).status, 200);
    const resumed = await eventually(
      async () =>
        (await h.api<{ entries: { kind: string; text: string }[] }>(`${probe}/inspect?cid=${a}`))
          .body.entries,
      (entries) =>
        entries.some(
          (e) =>
            e.kind === "pi.user" &&
            e.text.includes(feedback) &&
            e.text.includes("feedback-persisted-before-owner-crash"),
        ),
    );
    assert.equal(
      resumed.filter(
        (e) =>
          e.kind === "pi.user" &&
          e.text.includes(feedback) &&
          e.text.includes("feedback-persisted-before-owner-crash"),
      ).length,
      1,
      "Queued feedback resumes one actual Pi input after runtime death",
    );
    assert.deepEqual((await h.api<ProbeState>(`${probe}/state`)).body.piIds, identities);
    await h.api(`${probe}/fault`, "before-tree-close");
    const beforeClose = await tree(a);
    const close: D.TreeControl = {
      requestId: crypto.randomUUID(),
      expectedGeneration: beforeClose.root.generation,
      expectedActiveGeneration: beforeClose.root.activeGeneration,
      action: "close",
    };
    const closing = await h.api<D.TreeReceipt>(`/v1/conversations/${a}/tree/control`, close);
    assert.equal(closing.status, 202);
    await eventually(
      async () => (await h.api<ProbeState>(`${probe}/state`)).body,
      (s) => s.barrier === "before-tree-close",
    );
    assert.equal((await tree(a)).root.state, "closing");
    await h.crash();
    await h.start();
    assert.deepEqual(
      await h.api(`/v1/conversations/${a}/tree/control`, close),
      closing,
      "Close retry retains its original intent and receipt",
    );
    const closed = await eventually(
      async () => {
        await h.api(`${probe}/repair`, {}, "POST");
        return tree(a);
      },
      (s) => s.nodes.every((n) => n.state === "closed"),
    );
    assert.equal(closed.nodes.length, 3);
    assert.equal(
      (await tree(b)).root.state,
      "open",
      "Other same-principal root survives the close cascade and DO restart",
    );
    assert.deepEqual((await h.api<ProbeState>(`${probe}/state`)).body.piIds, identities);
    const third = await h.api<D.Conversation>(`/v1/agents/${agentId}/conversations`, {
      requestId: crypto.randomUUID(),
      title: "close-only pending ownership",
    });
    assert.equal(third.status, 201);
    const c = third.body.conversationId;
    await tree(c);
    const launchOwner = await h.api<D.CredentialReceipt>("/v1/admin/credentials", {
      requestId: crypto.randomUUID(),
      role: "client",
      grants: [
        {
          grantId: "C-launch",
          version: 1,
          resources: scope({
            agentIds: [agentId],
            conversationIds: [c],
            actions: ["conversations.read", "conversations.create", "trees.read", "trees.launch"],
          }),
        },
      ],
    });
    if (launchOwner.body.state !== "issued") assert.fail("Expected original pending-child owner");
    await h.api(`${probe}/fault`, "after-create");
    const pendingLaunch: D.TreeLaunch = {
      requestId: crypto.randomUUID(),
      expectedGeneration: 0,
      title: "must-close-original-allocation",
    };
    const unacknowledged = h
      .api(`/v1/conversations/${c}/children`, pendingLaunch, "POST", launchOwner.body.token)
      .catch(() => undefined);
    await eventually(
      async () => (await h.api<ProbeState>(`${probe}/state`)).body,
      (s) => s.barrier === "after-create",
    );
    const admittedChild = (await tree(c)).nodes.find((n) => n.parentId === c)!;
    assert.equal(admittedChild.state, "starting");
    const originalAllocations = (await h.api<ProbeState>(`${probe}/state`)).body.piIds;
    await h.crash();
    await unacknowledged;
    await h.start();
    await h.api(`/v1/admin/credentials/${launchOwner.body.credential.credentialId}/revoke`, {
      requestId: crypto.randomUUID(),
      expectedGeneration: launchOwner.body.credential.generation,
    });
    const cleanup = await h.api<D.CredentialReceipt>("/v1/admin/credentials", {
      requestId: crypto.randomUUID(),
      role: "client",
      grants: [
        {
          grantId: "C-close-only",
          version: 1,
          resources: scope({
            agentIds: [agentId],
            conversationIds: [c],
            actions: ["trees.control", "tasks.cancel"],
          }),
        },
      ],
    });
    if (cleanup.body.state !== "issued") assert.fail("Expected fresh close-only owner");
    const closeOnly: D.TreeControl = {
      requestId: crypto.randomUUID(),
      expectedGeneration: 0,
      expectedActiveGeneration: 0,
      action: "close",
    };
    const closeAccepted = await h.api<D.TreeReceipt>(
      `/v1/conversations/${c}/tree/control`,
      closeOnly,
      "POST",
      cleanup.body.token,
    );
    assert.equal(
      closeAccepted.status,
      202,
      "Cleanup does not require trees.launch/conversations.create authority",
    );
    await eventually(
      async () => {
        await h.api(`${probe}/repair`, {}, "POST");
        return tree(c);
      },
      (s) => s.nodes.length === 2 && s.nodes.every((n) => n.state === "closed"),
    );
    const stoppedAllocation = (await h.api<ProbeState>(`${probe}/state`)).body;
    assert.deepEqual(
      stoppedAllocation.piIds,
      originalAllocations,
      "Close never allocates a replacement private conversation",
    );
    const originalCreation = stoppedAllocation.creations.find(
      (item) => item.conversationId === admittedChild.nodeId,
    )!;
    assert.equal(originalCreation.state, "closed");
    assert.notEqual(originalCreation.piId, null);
    assert.equal(originalCreation.nativeRun, null);
    assert.equal(
      originalCreation.nonterminalTasks,
      0,
      "The exact original native allocation has no live owned work",
    );
    assert.deepEqual(
      await h.api(`/v1/conversations/${c}/tree/control`, closeOnly, "POST", cleanup.body.token),
      closeAccepted,
    );
    assert.equal((await tree(b)).root.state, "open");
    assert.equal(
      (await h.api<ProbeState>(`${probe}/state`)).body.scheduledTreeIntents,
      0,
      "Closed/rejected original intents remain historical, not recurring repair work",
    );
    assert.equal(
      (await tree(a)).nodes.find((n) => n.nodeId === grand.body.node.nodeId)!.state,
      "closed",
    );
    await checkLifecycleStorage();
  } finally {
    await h.close();
  }
});
