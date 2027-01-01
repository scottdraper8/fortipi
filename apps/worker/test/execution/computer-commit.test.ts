import assert from "node:assert/strict";
import { readFile, writeFile } from "node:fs/promises";
import test from "node:test";
import { FortiPiClient } from "../../../../packages/fortipi-client/dist/node.js";
import { canonicalJson } from "../../../../packages/fortipi-contract/dist/index.js";
import { Approvals, hash } from "../../../../packages/fortipi-executor/dist/index.js";
import {
  selectionExport,
  selectionExportScope,
} from "../../../../tests/clients/live-selection-tools.ts";
import type * as D from "../../src/boundary/dto.js";
import { eventually, pause } from "../agent/harness.ts";
import { nativeService } from "./native-service.ts";

async function assertOriginalPublicFacts(n: Awaited<ReturnType<typeof nativeService>>, job: D.Job) {
  assert.ok(job.state === "completed" && job.evidence.kind === "committed");
  assert.equal(job.evidence.receipt.providerKind, "computer");
  assert.ok(job.preparedResult?.uploadId);
  const committed = n.f.ledger.get(n.job.jobId)?.committed;
  assert.ok(committed);
  assert.deepEqual(committed.evidence, job.evidence);
  assert.deepEqual(committed.identity, job.execution);
  assert.equal(committed.terminalVersion, job.version);

  const { agentId } = n.agent;
  const { conversationId } = n.conversation;
  await eventually(
    () => n.h.api<D.Task>(`/v1/tasks/${n.sent.body.taskId}`, undefined, "GET", n.actor.token),
    (task) => task.status === 200 && task.body.status.state === "completed",
  );
  const issued = await n.h.api<D.CredentialReceipt>("/v1/admin/credentials", {
    requestId: crypto.randomUUID(),
    role: "admin",
    grants: [
      {
        grantId: crypto.randomUUID(),
        version: 1,
        resources: selectionExportScope(agentId, conversationId),
      },
    ],
  });
  assert.equal(issued.status, 201);
  assert.equal(issued.body.state, "issued");
  const { token } = issued.body;
  const client = new FortiPiClient({
    endpoint: n.f.profile.origin,
    allowLoopbackHttp: true,
    credentials: async () => token,
  });
  const { transcript } = await selectionExport(client, agentId, conversationId, [
    token,
    n.actor.token,
  ]);
  assert.deepEqual(transcript.jobs, [job]);
  const replay = await n.h.api<D.ReplayPage>(
    `/v1/conversations/${conversationId}/events?after=0&through=${transcript.through}&limit=100`,
  );
  assert.equal(replay.status, 200);
  assert.equal(replay.body.hasMore, false);
  assert.equal(replay.body.nextAfter, transcript.through);
  const approved = replay.body.events.filter(
    ({ type, jobId }) => type === "approval.resolved" && jobId === job.jobId,
  );
  assert.equal(approved.length, 1);
  const [approval] = approved;
  assert.ok(approval);
  assert.equal(approval.taskId, job.taskId);
  assert.deepEqual(transcript.approvalDigests, [hash(canonicalJson(approval.payload))]);
  const terminal = replay.body.events.find(({ eventSeq }) => eventSeq === committed.eventSeq);
  assert.ok(terminal && terminal.type === "job.state.changed" && terminal.jobId === job.jobId);
  assert.deepEqual(terminal.payload, job);
}

test("actual file-bearing Computer snapshot reaches native stage, Workspace CAS and persisted terminal confirmation", {
  timeout: 65000,
}, async () => {
  const calls: { path: string; method: string; status: number }[] = [];
  const n = await nativeService({
    computer: true,
    computerFiles: 1,
    changed: true,
    observeHttp: (value) => calls.push(value),
  });
  try {
    let starts = "";
    for (let i = 0; i < 700; i++) {
      const row = n.f.ledger.get(n.job.jobId);
      if (row?.state === "pending" && row.decision === "pending") {
        const approvals = new Approvals(n.f.ledger),
          exact = approvals.list().find((entry) => entry.jobId === n.job.jobId);
        assert.ok(exact);
        approvals.decide(exact.jobId, exact.digest, "allow");
        await n.runtime.tick();
      }
      starts = await readFile(n.marker, "utf8").catch(() => "");
      if (starts) break;
      await pause(25);
    }
    if (!starts)
      console.log(
        JSON.stringify({
          nativeState: n.f.ledger.get(n.job.jobId)?.state,
          reason: n.f.ledger.get(n.job.jobId)?.reason,
          calls,
          diagnostic: JSON.parse(await n.probe.jobDiagnosticsJson(n.job.jobId)),
        }),
      );
    assert.equal(starts.match(/start/g)?.length, 1);
    await writeFile(n.gate, "finish");
    let job: D.Job | undefined;
    for (let i = 0; i < 700; i++) {
      const actual = await n.h.api<D.Job>(`/v1/jobs/${n.job.jobId}`);
      assert.equal(actual.status, 200);
      job = actual.body;
      if (
        job.state === "completed" ||
        job.state === "requires_reconciliation" ||
        job.state === "failed"
      )
        break;
      if (i % 25 === 0) {
        const diagnostic = JSON.parse(await n.probe.jobDiagnosticsJson(n.job.jobId)) as {
          pressure: { code: string; message: string } | null;
        };
        if (diagnostic.pressure?.code === "unauthorized") break;
      }
      await pause(50);
    }
    if (job?.state !== "completed") console.log(await n.probe.jobDiagnosticsJson(n.job.jobId));
    console.log(
      JSON.stringify({ state: job?.state, native: n.f.ledger.get(n.job.jobId)?.state, calls }),
    );
    assert.equal(job?.state, "completed");
    assert.ok(
      calls.some(
        (call) => call.path.includes("/blobs/") && call.method === "GET" && call.status === 200,
      ),
    );
    assert.ok(
      calls.some(
        (call) => call.path.endsWith("/uploads") && call.method === "POST" && call.status === 201,
      ),
    );
    assert.ok(calls.some((call) => call.path.endsWith("/validate") && call.status === 200));
    assert.ok(
      calls.some(
        (call) => call.path.includes("/chunks/") && call.method === "PUT" && call.status === 204,
      ),
    );
    for (let i = 0; i < 200 && !n.f.ledger.get(n.job.jobId)?.committed; i++) await pause(25);
    assert.ok(n.f.ledger.get(n.job.jobId)?.committed);
    await assertOriginalPublicFacts(n, job);
    assert.equal((await readFile(n.marker, "utf8")).match(/start/g)?.length, 1);
  } finally {
    await n.close();
  }
});
