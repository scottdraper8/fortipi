import assert from "node:assert/strict";
import { mkdtemp, readFile, realpath, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { resolve } from "node:path";
import { test } from "node:test";
import type { DeviceEvidenceData } from "../../../tests/clients/device-observer.ts";
import { authenticatedLiveClaims, retainedReleaseLedger } from "../../live-recovery-evidence.ts";
import { canonicalJson, sha256 } from "../../verify-release-gates.ts";

const file = (path: string, bytes: string) => ({
  path,
  size: Buffer.byteLength(bytes),
  sha256: sha256(bytes),
});
const binding = (revision: string, manifestHash = sha256(`manifest-${revision}`)) => ({
  workspaceId: "workspace",
  bindingVersion: 1,
  config: { kind: "computer" as const },
  revision,
  manifestHash,
  availability: "available" as const,
});
const phase = (name: "a" | "b", revision: string, fence: string, eventThrough: number) => ({
  workspace: { binding: binding(revision), files: [file("notes.txt", revision)] },
  admission: {
    operationId: `admission-${name}`,
    messageId: `message-${name}`,
    taskId: `task-${name}`,
    revision: `conversation-${name}`,
    eventSeq: eventThrough,
  },
  requestId: `request-${name}`,
  promptSha256: sha256(`prompt-${name}`),
  jobId: `job-${name}`,
  executionId: `execution-${name}`,
  commitId: `commit-${name}`,
  commitDigest: sha256(`commit-${name}`),
  receiptSha256: sha256(`receipt-${name}`),
  oldLease: { fence },
  eventThrough,
  eventPrefixSha256: sha256(`events-${name}`),
});

async function claim(root: string, name: string, version: number, label: string, fence: string) {
  const path = `${name}.json`;
  const bytes = `${canonicalJson({
    observation: {
      releaseRevision: {
        version,
        label,
        revision: `r${version}`,
        manifestHash: sha256(`manifest-r${version}`),
        bindingVersion: 1,
        fence,
        workspaceId: "workspace",
        eventThrough: version,
        eventPrefixSha256: sha256(`events-${version}`),
        receipt: {
          commitId: `commit-${version}`,
          commitDigest: sha256(`commit-${version}`),
        },
      },
      files: [file("notes.txt", `r${version}`)],
      jobId: `job-${version}`,
      executionId: `execution-${version}`,
      task: { taskId: `task-${version}` },
      conversationId: "conversation",
    },
  })}\n`;
  await writeFile(resolve(root, path), bytes);
  return {
    id: name,
    outcome: "pass" as const,
    result: { path, size: Buffer.byteLength(bytes), sha256: sha256(bytes), mode: 420 as const },
  };
}

test("verify-existing orchestration carries authenticated claims and exposes only fixed reads", async () => {
  const source = await readFile(
    new URL("../../../tests/clients/run-evidence.ts", import.meta.url),
    "utf8",
  );
  const start = source.indexOf(
    'if (input.mode === "live" && installed && recovery?.mode === "verify-existing")',
  );
  const end = source.indexOf("  if (cleanup.length)", start);
  assert.ok(start >= 0 && end > start);
  const block = source.slice(start, end);
  for (const required of [
    "assertAuthenticatedLiveClaims",
    "authenticatedOriginalClaim: true",
    "mutatingLiveContext: false",
    "readOnlyReleaseSurface",
    "observeUnchangedReleaseLedger({ roles, ledger })",
    "assert.deepEqual(after, before)",
    "runExistingApplicationRecovery",
    "surface.refuseMutation(operation)",
    '"mintConnectionTicket"',
    '"createExport"',
  ])
    assert.ok(block.includes(required), `Missing verify-existing guard: ${required}`);
  assert.equal(block.match(/observeUnchangedReleaseLedger\(\{ roles, ledger \}\)/g)?.length, 2);
  for (const forbidden of [
    "roles.issue(",
    "roles.revokeAndWait(",
    ".tickets.mint(",
    "liveContext(",
    "runDeviceContinuation(",
  ])
    assert.equal(block.includes(forbidden), false, `Forbidden verify-existing call: ${forbidden}`);
});

test("retained release ledger uses observed six-revision fences, receipts, bytes, jobs and events", async () => {
  const temporary = await mkdtemp(resolve(tmpdir(), "fortipi-retained-ledger-"));
  const root = await realpath(temporary);
  try {
    const v2Receipt = { commitId: "commit-2", commitDigest: sha256("commit-2") };
    const a = phase("a", "r3", "phase-a-fence", 3);
    const replacement = phase("b", "r4", "phase-b-fence", 4);
    const devices = {
      initial: {
        seed: {
          workspace: { binding: binding("r2"), files: [file("notes.txt", "r2")] },
          retention: {
            v1: binding("r1"),
            v2: {
              binding: binding("r2"),
              files: [file("notes.txt", "r2")],
              fence: "seed-fence",
              receipt: v2Receipt,
            },
          },
        },
      },
      a: { ...a, conversationId: "conversation" },
      b: { replacement },
    } as unknown as DeviceEvidenceData;
    const claims = [
      await claim(root, "workspace-atomicity", 5, "workspace-atomicity", "workspace-fence"),
      await claim(root, "ordinary-tools", 6, "ordinary-tools", "ordinary-job-fence"),
    ];
    const authenticated = await authenticatedLiveClaims(root, claims);
    assert.deepEqual(
      authenticated.map((claim) => claim.result),
      claims.map((claim) => claim.result),
    );
    const result = await retainedReleaseLedger(root, claims, devices);
    const ledger = result.releaseLedger as {
      agentId: string;
      currentRevision: string;
      currentFence: string;
      revisions: Array<Record<string, unknown>>;
    };
    assert.equal(ledger.agentId, devices.initial.seed.agentId);
    assert.equal(ledger.currentRevision, "r6");
    assert.equal(ledger.currentFence, "ordinary-job-fence");
    assert.equal(ledger.revisions.length, 6);
    assert.equal(ledger.revisions[0]?.fence, null);
    assert.equal(ledger.revisions[1]?.fence, "seed-fence");
    assert.equal(ledger.revisions[1]?.receiptSha256, sha256(canonicalJson(v2Receipt)));
    assert.equal(ledger.revisions[2]?.fence, "phase-a-fence");
    assert.equal(ledger.revisions[3]?.fence, "phase-b-fence");
    assert.equal(ledger.revisions[3]?.revision, "r4");
    assert.equal(ledger.revisions[4]?.fence, "workspace-fence");
    assert.equal(ledger.revisions[5]?.fence, "ordinary-job-fence");
    assert.equal(ledger.revisions[5]?.jobId, "job-6");
    assert.equal(ledger.revisions[5]?.executionId, "execution-6");
    assert.equal(ledger.revisions[5]?.eventPrefixSha256, sha256("events-6"));

    const malformed = await retainedReleaseLedger(
      root,
      claims.filter((row) => row.id !== "workspace-atomicity"),
      devices,
    );
    assert.deepEqual(malformed, {});

    await writeFile(resolve(root, "workspace-atomicity.json"), "{}\n");
    await assert.rejects(authenticatedLiveClaims(root, claims));
    assert.deepEqual(await retainedReleaseLedger(root, claims, devices), {});
  } finally {
    await rm(temporary, { recursive: true, force: true });
  }
});
