import assert from "node:assert/strict";
import test from "node:test";
import { failedWorkspaceReclaimDigest, freeInfrastructurePolicy } from "fortipi-contract";
import type { ControlPlaneRpc } from "../../src/boundary/control-plane.js";
import type * as D from "../../src/boundary/dto.js";
import type { StorageSampleInput } from "../../src/boundary/infrastructure.js";
import {
  failedWorkspaceReclaimAuthorizationMac,
  verifyFailedWorkspaceReclaimAuthorization,
} from "../../src/reclaim-authority.ts";
import type { TestWorkspace } from "./fixtures/local-authority.js";
import { bootstrap, harness, request, uuid, value } from "./harness.ts";

const fixture = "apps/worker/test/control/fixtures/local-authority.ts";
const createRequest: D.WorkspaceBindingCreate = {
  requestId: "failed_workspace_create",
  config: { kind: "computer" },
};
const sha = (digit: string): string => digit.repeat(64);
const apiOf = (cp: unknown): Pick<ControlPlaneRpc, "handleApi"> =>
  cp as Pick<ControlPlaneRpc, "handleApi">;
const workspaceOf = (h: Awaited<ReturnType<typeof harness>>, workspaceId: string) =>
  h.env.WORKSPACES.getByName(workspaceId) as unknown as Pick<
    TestWorkspace,
    | "seedReclaimFault"
    | "reclaimKeys"
    | "reclaimReceipt"
    | "reclaimAuthority"
    | "ageReclaimAuthorityPastDeadline"
    | "observedReclaimAuthorities"
    | "observeFailedInitializationReclaim"
    | "armBindingReclaimRace"
    | "bindingReclaimRaceState"
    | "produceBindingReclaimAcknowledgement"
    | "releaseBindingReclaimRace"
    | "armWorkspaceMutationRace"
    | "workspaceMutationRaceEntered"
    | "releaseWorkspaceMutationRace"
    | "sampleStorageReclaimRace"
    | "executionObservationReclaimRace"
    | "workspaceAuth"
    | "reserveCapacity"
    | "exportData"
  >;

async function waitFor(observation: () => Promise<boolean>, message: string): Promise<void> {
  for (let attempt = 0; attempt < 100; attempt++) {
    if (await observation()) return;
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  assert.fail(message);
}

function reclaimInput(
  deploymentId: string,
  _historicalPrincipalId: string,
  _workspaceId: string | null,
  reclaimRequestId = "reclaim_failed_workspace",
): D.FailedWorkspaceReclaimInput {
  return {
    reclaimRequestId,
    historicalAuthorityDigest: sha("1"),
    failedRunId: 51269222042,
    failedRunAttempt: 1,
    failedCandidateSha256: sha("2"),
    recoveryCandidateSha256: sha("3"),
    recoverySourceSha: sha("4"),
    controlPlaneDeploymentId: deploymentId,
    createRequest,
  };
}

const requestKey = (principalId: string): string =>
  `create:${principalId}:${createRequest.requestId}`;

async function pinnedHarness(input: D.FailedWorkspaceReclaimInput) {
  const digest = await failedWorkspaceReclaimDigest(input);
  const h = await harness({
    fixturePath: fixture,
    workspaceClass: "TestWorkspace",
    failedWorkspaceReclaimDigest: digest,
  });
  assert.equal(h.deploymentId, input.controlPlaneDeploymentId);
  return h;
}

function usage(raw: string): { total: number } {
  return JSON.parse(raw) as { total: number };
}
interface BindingReclaimRaceState {
  request: unknown | null;
  due: number | null;
  hold: unknown | null;
  bindings: number;
  pending: number;
  repairs: number;
  intent: boolean;
  tombstone: boolean;
}
function bindingReclaimRaceState(raw: string): BindingReclaimRaceState {
  return JSON.parse(raw) as BindingReclaimRaceState;
}

function refused(result: D.Outcome<unknown>, code: D.ErrorCode): void {
  assert.equal(result.ok, false, JSON.stringify(result));
  if (!result.ok) assert.equal(result.code, code);
}

function workspaceSample(sampleId: string): StorageSampleInput {
  return {
    sampleId,
    policyVersion: 1,
    sampleSeq: 1,
    observedAt: Date.now(),
    coverage: { kind: "workspace", bytes: 0, censusVersion: 1 },
    coveredReservationIds: [],
  };
}

test("one pinned recovery supports absent, pending, applied, and published empty states", async () => {
  const probe = await harness({ fixturePath: fixture, workspaceClass: "TestWorkspace" });
  const deploymentId = probe.deploymentId;
  const principalId = (await probe.auth()).principalId;
  await probe.close();

  for (const state of ["absent", "pending-absent", "pending-applied", "published-empty"] as const) {
    const workspaceId = `failed_${state.replaceAll("-", "_")}`;
    const input = reclaimInput(
      deploymentId,
      principalId,
      state === "absent" ? null : workspaceId,
      `reclaim_${workspaceId}`,
    );
    assert.equal("historicalPrincipalId" in input, false);
    assert.equal("requestKey" in input, false);
    assert.equal("workspaceId" in input, false);
    const h = await pinnedHarness(input);
    try {
      const admin = await h.auth();
      assert.equal(admin.principalId, principalId);
      if (state === "published-empty")
        value(
          await h.cp.createAgent(
            admin,
            request("createAgent", {
              requestId: "stable_agent_request",
              name: "Stable release Agent",
              model: { providerId: "cloudflare", modelId: "fixture" },
            }),
          ),
        );
      if (state !== "absent")
        await h.cp.seedFailedWorkspace(state, admin, workspaceId, createRequest);
      const before = usage(await h.cp.storageUsage()).total;
      const response = value(
        await apiOf(h.cp).handleApi(admin, request("reclaimFailedWorkspaceInitialization", input)),
      );
      assert.equal(response.status, 200);
      assert.equal(response.body.observation, state);
      assert.equal(response.body.state, state === "absent" ? "absent" : "reclaimed");
      assert.equal(response.body.historicalPrincipalId, principalId);
      assert.equal(response.body.requestKey, requestKey(principalId));
      assert.equal(response.body.workspaceId, state === "absent" ? undefined : workspaceId);
      assert.equal(
        response.body.releasedBytes,
        state === "absent" ? 0 : freeInfrastructurePolicy.bounds.workspaceBytes,
      );
      const after = usage(await h.cp.storageUsage()).total;
      assert.equal(before - after, response.body.releasedBytes);
      assert.equal(
        after,
        freeInfrastructurePolicy.bounds.objectBytes * (state === "published-empty" ? 2 : 1),
      );
      assert.deepEqual(
        value(
          await apiOf(h.cp).handleApi(
            await h.auth(),
            request("reclaimFailedWorkspaceInitialization", input),
          ),
        ).body,
        response.body,
      );
      refused(
        await apiOf(h.cp).handleApi(await h.auth(), request("createWorkspace", createRequest)),
        "conflict",
      );
      const rows = await h.cp.reclaimRowCounts();
      assert.equal(rows.binding, 0);
      assert.equal(rows.binding_pending, 0);
      assert.equal(rows.binding_request, 0);
      assert.equal(rows.workspace_reclaim_intent, 0);
      assert.equal(rows.workspace_reclaim_tombstone, 1);
      assert.equal(rows.workspace_reclaim_receipt, 1);
      if (state !== "absent") {
        const workspace = workspaceOf(h, workspaceId);
        assert.deepEqual(await workspace.reclaimKeys(), ["failed-initialization-reclaim"]);
        const authority = await workspace.reclaimAuthority();
        assert.ok(authority);
        assert.equal(authority.principalId, principalId);
        assert.equal(authority.requestKey, requestKey(principalId));
        assert.equal(authority.workspaceId, workspaceId);
        assert.match(authority.authorizationMac, /^[a-f0-9]{64}$/);
        assert.equal(await verifyFailedWorkspaceReclaimAuthorization(bootstrap, authority), true);
      }
    } finally {
      await h.close();
    }
  }
});

test("a minted alternate administrator cannot finalize an absent historical request", async () => {
  const probe = await harness({ fixturePath: fixture, workspaceClass: "TestWorkspace" });
  const deploymentId = probe.deploymentId;
  const historical = await probe.auth();
  await probe.close();
  const input = reclaimInput(deploymentId, historical.principalId, null, "reclaim_absent_admin");
  const h = await pinnedHarness(input);
  try {
    const issued = await h.mint({
      requestId: uuid(),
      role: "admin",
      grants: [
        {
          grantId: "alternate-admin",
          version: 1,
          resources: {
            agentIds: [],
            conversationIds: [],
            workspaceIds: [],
            executorIds: [],
            backendIds: [],
            tools: [],
            actions: ["workspaces.create", "workspaces.reclaim-failed-initialization"],
          },
        },
      ],
    });
    const alternate = await h.auth(issued.token);
    assert.notEqual(alternate.principalId, historical.principalId);
    refused(
      await apiOf(h.cp).handleApi(
        alternate,
        request("reclaimFailedWorkspaceInitialization", input),
      ),
      "unauthorized",
    );
    assert.equal((await h.cp.reclaimRowCounts()).workspace_reclaim_tombstone, 0);
    const receipt = value(
      await apiOf(h.cp).handleApi(
        await h.auth(),
        request("reclaimFailedWorkspaceInitialization", input),
      ),
    );
    assert.equal(receipt.status, 200);
    assert.equal(receipt.body.observation, "absent");
    assert.equal(receipt.body.historicalPrincipalId, historical.principalId);
    assert.equal(receipt.body.requestKey, requestKey(historical.principalId));
  } finally {
    await h.close();
  }
});

test("alternate-admin request poisoning and ambiguous historical rows fail closed", async () => {
  const probe = await harness({ fixturePath: fixture, workspaceClass: "TestWorkspace" });
  const deploymentId = probe.deploymentId;
  const principalId = (await probe.auth()).principalId;
  await probe.close();

  for (const mode of ["mismatched", "ambiguous"] as const) {
    const input = reclaimInput(deploymentId, principalId, null, `reclaim_${mode}_rows`);
    const h = await pinnedHarness(input);
    try {
      const bootstrapAdmin = await h.auth();
      const issued = await h.mint({
        requestId: uuid(),
        role: "admin",
        grants: [
          {
            grantId: `alternate-${mode}`,
            version: 1,
            resources: {
              agentIds: [],
              conversationIds: [],
              workspaceIds: ["alternate_historical_workspace"],
              executorIds: [],
              backendIds: [],
              tools: [],
              actions: [
                "workspaces.create",
                "workspace.read",
                "workspaces.reclaim-failed-initialization",
              ],
            },
          },
        ],
      });
      const alternate = await h.auth(issued.token);
      if (mode === "ambiguous")
        await h.cp.seedFailedWorkspace(
          "pending-absent",
          bootstrapAdmin,
          "bootstrap_historical_workspace",
          createRequest,
        );
      await h.cp.seedFailedWorkspace(
        "pending-absent",
        alternate,
        "alternate_historical_workspace",
        createRequest,
      );
      refused(
        await apiOf(h.cp).handleApi(
          bootstrapAdmin,
          request("reclaimFailedWorkspaceInitialization", input),
        ),
        "conflict",
      );
      refused(
        await apiOf(h.cp).handleApi(
          alternate,
          request("reclaimFailedWorkspaceInitialization", input),
        ),
        "unauthorized",
      );
      const rows = await h.cp.reclaimRowCounts();
      assert.equal(rows.workspace_reclaim_intent, 0);
      assert.equal(rows.workspace_reclaim_tombstone, 0);
      assert.equal(rows.binding_request, mode === "ambiguous" ? 2 : 1);
    } finally {
      await h.close();
    }
  }
});

test("the deployed digest rejects substitutions and non-admin callers before reclaim", async () => {
  const probe = await harness({ fixturePath: fixture, workspaceClass: "TestWorkspace" });
  const deploymentId = probe.deploymentId;
  const principalId = (await probe.auth()).principalId;
  await probe.close();
  const workspaceId = "failed_substitution";
  const input = reclaimInput(deploymentId, principalId, workspaceId, `reclaim_${workspaceId}`);
  const h = await pinnedHarness(input);
  try {
    const admin = await h.auth();
    await h.cp.seedFailedWorkspace("pending-absent", admin, workspaceId, createRequest);
    const before = await h.cp.reclaimRowCounts();
    for (const changed of [
      { ...input, failedRunId: input.failedRunId + 1 },
      { ...input, failedRunAttempt: input.failedRunAttempt + 1 },
      { ...input, failedCandidateSha256: sha("8") },
      { ...input, historicalAuthorityDigest: sha("9") },
      {
        ...input,
        createRequest: { ...input.createRequest, requestId: "another_failed_request" },
      },
      { ...input, reclaimRequestId: "another_reclaim_request" },
    ])
      refused(
        await apiOf(h.cp).handleApi(
          await h.auth(),
          request("reclaimFailedWorkspaceInitialization", changed),
        ),
        "unauthorized",
      );
    const issued = await h.mint({
      requestId: uuid(),
      role: "client",
      grants: [
        {
          grantId: "forged-reclaim",
          version: 1,
          resources: {
            agentIds: [],
            conversationIds: [],
            workspaceIds: [workspaceId],
            executorIds: [],
            backendIds: [],
            tools: [],
            actions: ["workspaces.reclaim-failed-initialization"],
          },
        },
      ],
    });
    const client = await h.auth(issued.token);
    refused(
      await apiOf(h.cp).handleApi(client, request("reclaimFailedWorkspaceInitialization", input)),
      "unauthorized",
    );
    assert.deepEqual(
      JSON.parse(JSON.stringify(await h.cp.reclaimRowCounts())),
      JSON.parse(JSON.stringify(before)),
    );
  } finally {
    await h.close();
  }
});

test("Workspace HMAC rejects reuse of one deployed digest with changed authority fields", async () => {
  const probe = await harness({ fixturePath: fixture, workspaceClass: "TestWorkspace" });
  const deploymentId = probe.deploymentId;
  const principalId = (await probe.auth()).principalId;
  await probe.close();
  const workspaceId = "failed_hmac_binding";
  const input = reclaimInput(deploymentId, principalId, workspaceId, `reclaim_${workspaceId}`);
  const deployedDigest = await failedWorkspaceReclaimDigest(input);
  const h = await pinnedHarness(input);
  try {
    const unsigned: Omit<D.FailedWorkspaceReclaimAuthority, "authorizationMac"> = {
      kind: "failed-workspace-reclaim",
      authorityDigest: deployedDigest,
      deploymentId,
      reclaimRequestId: input.reclaimRequestId,
      principalId,
      workspaceId,
      requestKey: requestKey(principalId),
      createRequestDigest: sha("5"),
      applicationDigest: sha("6"),
      deadline: Date.now() + 30_000,
    };
    const authority: D.FailedWorkspaceReclaimAuthority = {
      ...unsigned,
      authorizationMac: await failedWorkspaceReclaimAuthorizationMac(bootstrap, unsigned),
    };
    const workspace = workspaceOf(h, workspaceId);
    const accepted = await workspace.observeFailedInitializationReclaim(authority);
    assert.equal(accepted.ok, true, JSON.stringify(accepted));
    if (accepted.ok) assert.equal(accepted.value, null);

    for (const changed of [
      { ...authority, workspaceId: "another_workspace" },
      { ...authority, reclaimRequestId: "another_reclaim_request" },
      { ...authority, requestKey: `create:${principalId}:another_create_request` },
      { ...authority, createRequestDigest: sha("7") },
      { ...authority, principalId: "another_historical_admin" },
      { ...authority, deploymentId: "another_deployment" },
      { ...authority, deadline: authority.deadline - 1 },
      { ...authority, applicationDigest: sha("8") },
      { ...authority, authorizationMac: sha("9") },
    ])
      refused(await workspace.observeFailedInitializationReclaim(changed), "unauthorized");
    for (const deadline of [Date.now() - 1, Date.now() + 60_000]) {
      const changed = { ...unsigned, deadline };
      refused(
        await workspace.observeFailedInitializationReclaim({
          ...changed,
          authorizationMac: await failedWorkspaceReclaimAuthorizationMac(bootstrap, changed),
        }),
        "unauthorized",
      );
    }
    assert.deepEqual(await workspace.reclaimKeys(), []);
  } finally {
    await h.close();
  }
});

test("nonempty, secondary, unknown, and extra ControlPlane state fail closed", async () => {
  const probe = await harness({ fixturePath: fixture, workspaceClass: "TestWorkspace" });
  const deploymentId = probe.deploymentId;
  const principalId = (await probe.auth()).principalId;
  await probe.close();

  for (const fault of [
    "unknown",
    "nonempty",
    "secondary",
    "lease",
    "registration",
    "upload",
    "export",
    "fact",
    "artifact",
    "execution",
    "extra-authority",
  ] as const) {
    const workspaceId = `failed_fault_${fault}`;
    const input = reclaimInput(deploymentId, principalId, workspaceId, `reclaim_${workspaceId}`);
    const h = await pinnedHarness(input);
    try {
      const admin = await h.auth();
      await h.cp.seedFailedWorkspace("pending-applied", admin, workspaceId, createRequest);
      await workspaceOf(h, workspaceId).seedReclaimFault(fault);
      const before = usage(await h.cp.storageUsage()).total;
      refused(
        await apiOf(h.cp).handleApi(admin, request("reclaimFailedWorkspaceInitialization", input)),
        "conflict",
      );
      assert.equal(usage(await h.cp.storageUsage()).total, before);
      const rows = await h.cp.reclaimRowCounts();
      assert.equal(rows.workspace_reclaim_intent, 1);
      assert.equal(rows.workspace_reclaim_tombstone, 0);
      refused(
        await apiOf(h.cp).handleApi(await h.auth(), request("createWorkspace", createRequest)),
        "unavailable",
      );
    } finally {
      await h.close();
    }
  }

  const workspaceId = "failed_fault_control";
  const input = reclaimInput(deploymentId, principalId, workspaceId, `reclaim_${workspaceId}`);
  const h = await pinnedHarness(input);
  try {
    const admin = await h.auth();
    await h.cp.seedFailedWorkspace("pending-absent", admin, workspaceId, createRequest);
    await h.cp.seedWorkspaceSecondary(workspaceId, "job");
    refused(
      await apiOf(h.cp).handleApi(admin, request("reclaimFailedWorkspaceInitialization", input)),
      "conflict",
    );
    assert.equal((await h.cp.reclaimRowCounts()).workspace_reclaim_intent, 0);
  } finally {
    await h.close();
  }
});

test("a preexisting Workspace storage sample is discovered by key and fails closed before tombstoning", async () => {
  const probe = await harness({ fixturePath: fixture, workspaceClass: "TestWorkspace" });
  const deploymentId = probe.deploymentId;
  const principalId = (await probe.auth()).principalId;
  await probe.close();
  const workspaceId = "failed_preexisting_sample";
  const input = reclaimInput(deploymentId, principalId, workspaceId, `reclaim_${workspaceId}`);
  const h = await pinnedHarness(input);
  try {
    const admin = await h.auth();
    await h.cp.seedFailedWorkspace("pending-absent", admin, workspaceId, createRequest);
    const before = usage(await h.cp.storageUsage()).total;
    const sample = JSON.parse(
      await h.cp.sampleFailedWorkspace(workspaceId, workspaceSample("preexisting_sample")),
    ) as { chargeBytes: number; sampleSeq: number };
    assert.deepEqual(sample, {
      chargeBytes: freeInfrastructurePolicy.bounds.workspaceBytes,
      sampleSeq: 1,
    });
    const sampleRows = JSON.parse(await h.cp.workspaceSampleRows(workspaceId)) as {
      key: string;
      value: string;
    }[];
    assert.equal(sampleRows.length, 1);
    assert.equal(sampleRows[0]?.key, `workspace:${workspaceId}:preexisting_sample`);
    assert.equal(sampleRows[0]?.value.includes(workspaceId), false);
    refused(
      await apiOf(h.cp).handleApi(admin, request("reclaimFailedWorkspaceInitialization", input)),
      "conflict",
    );
    assert.equal((await workspaceOf(h, workspaceId).reclaimReceipt()) ?? null, null);
    const rows = await h.cp.reclaimRowCounts();
    assert.equal(rows.workspace_reclaim_intent, 0);
    assert.equal(rows.workspace_reclaim_tombstone, 0);
    assert.equal(await h.cp.workspaceSampleCount(workspaceId), 1);
    assert.equal(usage(await h.cp.storageUsage()).total, before);
  } finally {
    await h.close();
  }
});

test("missing, pending, or malformed allocation fails before the Workspace tombstone", async () => {
  const probe = await harness({ fixturePath: fixture, workspaceClass: "TestWorkspace" });
  const deploymentId = probe.deploymentId;
  const principalId = (await probe.auth()).principalId;
  await probe.close();
  for (const fault of ["missing", "pending", "malformed"] as const) {
    const workspaceId = `failed_allocation_${fault}`;
    const input = reclaimInput(deploymentId, principalId, workspaceId, `reclaim_${workspaceId}`);
    const h = await pinnedHarness(input);
    try {
      const admin = await h.auth();
      await h.cp.seedFailedWorkspace("pending-applied", admin, workspaceId, createRequest);
      await h.cp.mutateWorkspaceAllocation(workspaceId, fault);
      refused(
        await apiOf(h.cp).handleApi(admin, request("reclaimFailedWorkspaceInitialization", input)),
        fault === "missing" ? "not_found" : "conflict",
      );
      assert.equal((await workspaceOf(h, workspaceId).reclaimReceipt()) ?? null, null);
      assert.equal((await h.cp.reclaimRowCounts()).workspace_reclaim_intent, 0);
    } finally {
      await h.close();
    }
  }
});

test("repair holds and request-key-only unknown rows fail closed before tombstoning", async () => {
  const probe = await harness({ fixturePath: fixture, workspaceClass: "TestWorkspace" });
  const deploymentId = probe.deploymentId;
  const principalId = (await probe.auth()).principalId;
  await probe.close();
  for (const fault of ["repair-hold", "unknown"] as const) {
    const workspaceId = `failed_request_row_${fault.replace("-", "_")}`;
    const input = reclaimInput(deploymentId, principalId, workspaceId, `reclaim_${workspaceId}`);
    const h = await pinnedHarness(input);
    try {
      const admin = await h.auth();
      await h.cp.seedFailedWorkspace("pending-absent", admin, workspaceId, createRequest);
      await h.cp.seedReclaimRequestRow(requestKey(principalId), fault);
      refused(
        await apiOf(h.cp).handleApi(admin, request("reclaimFailedWorkspaceInitialization", input)),
        "conflict",
      );
      assert.equal((await workspaceOf(h, workspaceId).reclaimReceipt()) ?? null, null);
      assert.equal((await h.cp.reclaimRowCounts()).workspace_reclaim_intent, 0);
    } finally {
      await h.close();
    }
  }
});

test("a crash after the Workspace tombstone resumes without losing applied-state evidence", async () => {
  const probe = await harness({ fixturePath: fixture, workspaceClass: "TestWorkspace" });
  const deploymentId = probe.deploymentId;
  const principalId = (await probe.auth()).principalId;
  await probe.close();
  const workspaceId = "failed_tombstone_crash";
  const input = reclaimInput(deploymentId, principalId, workspaceId, `reclaim_${workspaceId}`);
  const h = await pinnedHarness(input);
  try {
    const admin = await h.auth();
    await h.cp.seedFailedWorkspace("pending-applied", admin, workspaceId, createRequest);
    const before = usage(await h.cp.storageUsage()).total;
    await h.cp.refuseWrites("reclaim");
    refused(
      await apiOf(h.cp).handleApi(admin, request("reclaimFailedWorkspaceInitialization", input)),
      "internal",
    );
    const workspace = workspaceOf(h, workspaceId);
    assert.deepEqual(await workspace.reclaimKeys(), ["failed-initialization-reclaim"]);
    const tombstoneAuthority = await workspace.reclaimAuthority();
    assert.ok(tombstoneAuthority);
    assert.equal(usage(await h.cp.storageUsage()).total, before);
    assert.equal((await h.cp.reclaimRowCounts()).workspace_reclaim_intent, 1);
    await h.cp.refuseWrites(null);
    const resumed = value(
      await apiOf(h.cp).handleApi(
        await h.auth(),
        request("reclaimFailedWorkspaceInitialization", input),
      ),
    );
    if (resumed.status !== 200) assert.fail("Missing resumed reclaim receipt");
    assert.equal(resumed.body.observation, "pending-applied");
    assert.deepEqual(
      JSON.parse(JSON.stringify(await workspace.reclaimAuthority())),
      JSON.parse(JSON.stringify(tombstoneAuthority)),
    );
    assert.equal(before - usage(await h.cp.storageUsage()).total, 67108864);
  } finally {
    await h.close();
  }
});

test("an expired persisted reclaim authority is refreshed while replaying the exact tombstone", async () => {
  const probe = await harness({ fixturePath: fixture, workspaceClass: "TestWorkspace" });
  const deploymentId = probe.deploymentId;
  const principalId = (await probe.auth()).principalId;
  await probe.close();
  const workspaceId = "failed_expired_reclaim_authority";
  const input = reclaimInput(deploymentId, principalId, workspaceId, `reclaim_${workspaceId}`);
  const h = await pinnedHarness(input);
  try {
    const admin = await h.auth();
    const workspace = workspaceOf(h, workspaceId);
    await h.cp.seedFailedWorkspace("pending-applied", admin, workspaceId, createRequest);
    await h.cp.refuseWrites("reclaim");
    refused(
      await apiOf(h.cp).handleApi(admin, request("reclaimFailedWorkspaceInitialization", input)),
      "internal",
    );
    const originalReceipt = await workspace.reclaimReceipt();
    const originalAuthority = await workspace.reclaimAuthority();
    assert.ok(originalReceipt && originalAuthority);
    await workspace.ageReclaimAuthorityPastDeadline();
    const expiredAuthority = await workspace.reclaimAuthority();
    assert.ok(expiredAuthority);
    assert.ok(expiredAuthority.deadline <= Date.now());
    assert.equal(
      await verifyFailedWorkspaceReclaimAuthorization(bootstrap, expiredAuthority),
      true,
    );
    await new Promise((resolve) => setTimeout(resolve, 5));
    await h.cp.refuseWrites(null);
    const resumed = value(
      await apiOf(h.cp).handleApi(
        await h.auth(),
        request("reclaimFailedWorkspaceInitialization", input),
      ),
    );
    assert.equal(resumed.status, 200);
    assert.equal(resumed.body.workspaceTombstoneId, originalReceipt.tombstoneId);
    const observed = await workspace.observedReclaimAuthorities();
    assert.equal(observed.length, 2);
    const freshAuthority = observed[1];
    assert.ok(freshAuthority);
    assert.ok(freshAuthority.deadline > Date.now());
    assert.ok(freshAuthority.deadline > originalAuthority.deadline);
    assert.notEqual(freshAuthority.authorizationMac, expiredAuthority.authorizationMac);
    assert.equal(await verifyFailedWorkspaceReclaimAuthorization(bootstrap, freshAuthority), true);
    const stableAuthority = (authority: D.FailedWorkspaceReclaimAuthority) => {
      const { deadline: _deadline, authorizationMac: _authorizationMac, ...stable } = authority;
      return stable;
    };
    assert.deepEqual(stableAuthority(freshAuthority), stableAuthority(originalAuthority));
    const resign = async (
      changed: D.FailedWorkspaceReclaimAuthority,
    ): Promise<D.FailedWorkspaceReclaimAuthority> => {
      const { authorizationMac: _authorizationMac, ...unsigned } = changed;
      return {
        ...unsigned,
        authorizationMac: await failedWorkspaceReclaimAuthorizationMac(bootstrap, unsigned),
      };
    };
    for (const [changed, code] of [
      [{ ...freshAuthority, deploymentId: "changed_deployment" }, "conflict"],
      [{ ...freshAuthority, reclaimRequestId: "changed_reclaim" }, "conflict"],
      [
        {
          ...freshAuthority,
          principalId: "changed_principal",
          requestKey: `create:changed_principal:${createRequest.requestId}`,
        },
        "conflict",
      ],
      [
        {
          ...freshAuthority,
          requestKey: `create:${principalId}:changed_request`,
        },
        "conflict",
      ],
      [{ ...freshAuthority, createRequestDigest: sha("7") }, "conflict"],
      [{ ...freshAuthority, applicationDigest: sha("8") }, "conflict"],
      [{ ...freshAuthority, authorityDigest: sha("9") }, "unauthorized"],
      [{ ...freshAuthority, workspaceId: "changed_workspace" }, "unauthorized"],
    ] as const)
      refused(await workspace.observeFailedInitializationReclaim(await resign(changed)), code);
    assert.deepEqual(
      JSON.parse(JSON.stringify(await workspace.reclaimReceipt())),
      JSON.parse(JSON.stringify(originalReceipt)),
    );
    assert.deepEqual(await workspace.reclaimKeys(), ["failed-initialization-reclaim"]);
  } finally {
    await h.close();
  }
});

test("final reclaim refuses changed ControlPlane topology after the Workspace tombstone", async () => {
  const probe = await harness({ fixturePath: fixture, workspaceClass: "TestWorkspace" });
  const deploymentId = probe.deploymentId;
  const principalId = (await probe.auth()).principalId;
  await probe.close();
  const cases = [
    { state: "pending-absent", fault: "change-request" },
    { state: "pending-absent", fault: "change-pending" },
    { state: "pending-absent", fault: "delete-pending" },
    { state: "pending-absent", fault: "add-binding" },
    { state: "published-empty", fault: "change-binding" },
    { state: "published-empty", fault: "delete-binding" },
    { state: "published-empty", fault: "add-pending" },
    { state: "published-empty", fault: "delete-request" },
  ] as const;

  for (const { state, fault } of cases) {
    const workspaceId = `failed_final_${state.replaceAll("-", "_")}_${fault.replaceAll("-", "_")}`;
    const input = reclaimInput(deploymentId, principalId, workspaceId, `reclaim_${workspaceId}`);
    const h = await pinnedHarness(input);
    const workspace = workspaceOf(h, workspaceId);
    let reclaim:
      | Promise<D.Outcome<D.OperationResponse<"reclaimFailedWorkspaceInitialization">>>
      | undefined;
    try {
      const admin = await h.auth();
      await h.cp.seedFailedWorkspace(state, admin, workspaceId, createRequest);
      const beforeUsage = usage(await h.cp.storageUsage()).total;
      const beforeAllocation = await h.cp.workspaceAllocation(workspaceId);
      assert.ok(beforeAllocation);
      await workspace.armBindingReclaimRace("none");

      reclaim = apiOf(h.cp).handleApi(
        admin,
        request("reclaimFailedWorkspaceInitialization", input),
      );
      await waitFor(
        async () => (await workspace.bindingReclaimRaceState()).reclaimTombstoned,
        `Reclaim did not persist its Workspace tombstone for ${state}/${fault}`,
      );
      await h.cp.mutateReclaimControlState(requestKey(principalId), workspaceId, fault);
      await workspace.releaseBindingReclaimRace("reclaim");
      const rejected = await reclaim;
      assert.equal(rejected.ok, false, `${state}/${fault}: ${JSON.stringify(rejected)}`);
      if (!rejected.ok)
        assert.equal(rejected.code, "conflict", `${state}/${fault}: ${JSON.stringify(rejected)}`);
      reclaim = undefined;

      assert.equal(usage(await h.cp.storageUsage()).total, beforeUsage);
      assert.equal(await h.cp.workspaceAllocation(workspaceId), beforeAllocation);
      const rows = await h.cp.reclaimRowCounts();
      assert.equal(rows.workspace_reclaim_intent, 1);
      assert.equal(rows.workspace_reclaim_tombstone, 0);
      assert.equal(rows.workspace_reclaim_receipt, 0);
      assert.deepEqual(await workspace.reclaimKeys(), ["failed-initialization-reclaim"]);
    } finally {
      await workspace.releaseBindingReclaimRace("reclaim").catch(() => {});
      await Promise.allSettled([reclaim].filter((pending) => pending !== undefined));
      await h.close();
    }
  }
});

test("published-empty retry replays the exact Workspace tombstone after request deletion", async () => {
  const probe = await harness({ fixturePath: fixture, workspaceClass: "TestWorkspace" });
  const deploymentId = probe.deploymentId;
  const principalId = (await probe.auth()).principalId;
  await probe.close();
  const workspaceId = "failed_published_tombstone_crash";
  const input = reclaimInput(deploymentId, principalId, workspaceId, `reclaim_${workspaceId}`);
  const h = await pinnedHarness(input);
  try {
    const admin = await h.auth();
    await h.cp.seedFailedWorkspace("published-empty", admin, workspaceId, createRequest);
    const before = usage(await h.cp.storageUsage()).total;
    await h.cp.refuseWrites("reclaim");
    refused(
      await apiOf(h.cp).handleApi(admin, request("reclaimFailedWorkspaceInitialization", input)),
      "internal",
    );
    const tombstone = await workspaceOf(h, workspaceId).reclaimReceipt();
    assert.ok(tombstone);
    assert.equal(tombstone.priorState, "applied-empty");
    await h.cp.deleteReclaimBindingRequest(requestKey(principalId));
    await h.cp.refuseWrites(null);
    const resumed = value(
      await apiOf(h.cp).handleApi(
        await h.auth(),
        request("reclaimFailedWorkspaceInitialization", input),
      ),
    );
    assert.equal(resumed.status, 200);
    assert.equal(resumed.body.observation, "published-empty");
    assert.equal(resumed.body.workspaceTombstoneId, tombstone.tombstoneId);
    assert.equal(before - usage(await h.cp.storageUsage()).total, 67108864);
  } finally {
    await h.close();
  }
});

test("a gated alarm cannot write after reclaim intent and the Workspace tombstone", async () => {
  const probe = await harness({ fixturePath: fixture, workspaceClass: "TestWorkspace" });
  const deploymentId = probe.deploymentId;
  const principalId = (await probe.auth()).principalId;
  await probe.close();
  const workspaceId = "failed_alarm_reclaim_race";
  const input = reclaimInput(deploymentId, principalId, workspaceId, `reclaim_${workspaceId}`);
  const h = await pinnedHarness(input);
  const workspace = workspaceOf(h, workspaceId);
  let alarm: Promise<void> | undefined;
  let reclaim:
    | Promise<D.Outcome<D.OperationResponse<"reclaimFailedWorkspaceInitialization">>>
    | undefined;
  try {
    const admin = await h.auth();
    await h.cp.seedFailedWorkspace("pending-absent", admin, workspaceId, createRequest);
    assert.equal(await h.cp.expireBindingDeadlines(), 1);
    const beforeRequest = bindingReclaimRaceState(
      await h.cp.bindingReclaimRaceState(requestKey(principalId)),
    );
    assert.ok(beforeRequest.request);
    assert.notEqual(beforeRequest.due, null);
    assert.equal(beforeRequest.hold, null);
    const beforeCapacity = usage(await h.cp.storageUsage()).total;

    await workspace.armBindingReclaimRace();
    alarm = h.cp.drainTest();
    await waitFor(
      async () => (await workspace.bindingReclaimRaceState()).alarmObservationEntered,
      "Alarm did not enter the controlled binding observation",
    );

    reclaim = apiOf(h.cp).handleApi(admin, request("reclaimFailedWorkspaceInitialization", input));
    await waitFor(
      async () => (await workspace.bindingReclaimRaceState()).reclaimTombstoned,
      "Reclaim did not persist its Workspace tombstone",
    );
    const held = bindingReclaimRaceState(
      await h.cp.bindingReclaimRaceState(requestKey(principalId)),
    );
    assert.deepEqual(held.request, beforeRequest.request);
    assert.equal(held.due, null);
    assert.equal(held.hold, null);
    assert.equal(held.bindings, 0);
    assert.equal(held.pending, 1);
    assert.equal(held.repairs, 0);
    assert.equal(held.intent, true);
    assert.equal(held.tombstone, false);

    await workspace.releaseBindingReclaimRace("alarm");
    await alarm;
    alarm = undefined;
    const afterAlarm = bindingReclaimRaceState(
      await h.cp.bindingReclaimRaceState(requestKey(principalId)),
    );
    assert.deepEqual(afterAlarm, held);

    await workspace.releaseBindingReclaimRace("reclaim");
    const receipt = value(await reclaim);
    reclaim = undefined;
    assert.equal(receipt.status, 200);
    assert.equal(receipt.body.state, "reclaimed");
    assert.equal(receipt.body.observation, "pending-absent");
    assert.equal(
      beforeCapacity - usage(await h.cp.storageUsage()).total,
      freeInfrastructurePolicy.bounds.workspaceBytes,
    );
    assert.deepEqual(
      bindingReclaimRaceState(await h.cp.bindingReclaimRaceState(requestKey(principalId))),
      {
        request: null,
        due: null,
        hold: null,
        bindings: 0,
        pending: 0,
        repairs: 0,
        intent: false,
        tombstone: true,
      },
    );
  } finally {
    await workspace.releaseBindingReclaimRace("alarm").catch(() => {});
    await workspace.releaseBindingReclaimRace("reclaim").catch(() => {});
    await Promise.allSettled([alarm, reclaim].filter((pending) => pending !== undefined));
    await h.close();
  }
});

test("a successful late alarm acknowledgement cannot publish after reclaim tombstoning", async () => {
  const probe = await harness({ fixturePath: fixture, workspaceClass: "TestWorkspace" });
  const deploymentId = probe.deploymentId;
  const principalId = (await probe.auth()).principalId;
  await probe.close();
  const workspaceId = "failed_alarm_ack_reclaim_race";
  const input = reclaimInput(deploymentId, principalId, workspaceId, `reclaim_${workspaceId}`);
  const h = await pinnedHarness(input);
  const workspace = workspaceOf(h, workspaceId);
  let alarm: Promise<void> | undefined;
  let reclaim:
    | Promise<D.Outcome<D.OperationResponse<"reclaimFailedWorkspaceInitialization">>>
    | undefined;
  try {
    const admin = await h.auth();
    await h.cp.seedFailedWorkspace("pending-absent", admin, workspaceId, createRequest);
    assert.equal(await h.cp.expireBindingDeadlines(), 1);
    const beforeRequest = bindingReclaimRaceState(
      await h.cp.bindingReclaimRaceState(requestKey(principalId)),
    );
    const beforeCapacity = usage(await h.cp.storageUsage()).total;

    await workspace.armBindingReclaimRace("ack");
    alarm = h.cp.drainTest();
    await waitFor(
      async () => (await workspace.bindingReclaimRaceState()).alarmObservationEntered,
      "Alarm did not pause after its initial active-request check",
    );
    await workspace.produceBindingReclaimAcknowledgement();
    assert.equal((await workspace.bindingReclaimRaceState()).alarmAcknowledged, true);

    reclaim = apiOf(h.cp).handleApi(admin, request("reclaimFailedWorkspaceInitialization", input));
    await waitFor(
      async () => (await workspace.bindingReclaimRaceState()).reclaimTombstoned,
      "Reclaim did not persist its Workspace tombstone",
    );
    const held = bindingReclaimRaceState(
      await h.cp.bindingReclaimRaceState(requestKey(principalId)),
    );
    assert.deepEqual(held.request, beforeRequest.request);
    assert.equal(held.due, null);
    assert.equal(held.hold, null);
    assert.equal(held.bindings, 0);
    assert.equal(held.pending, 1);
    assert.equal(held.repairs, 0);
    assert.equal(held.intent, true);
    assert.equal(held.tombstone, false);
    assert.deepEqual(await workspace.reclaimKeys(), ["failed-initialization-reclaim"]);

    await workspace.releaseBindingReclaimRace("alarm");
    await alarm;
    alarm = undefined;
    assert.deepEqual(
      bindingReclaimRaceState(await h.cp.bindingReclaimRaceState(requestKey(principalId))),
      held,
    );
    assert.deepEqual(await workspace.reclaimKeys(), ["failed-initialization-reclaim"]);

    await workspace.releaseBindingReclaimRace("reclaim");
    const receipt = value(await reclaim);
    reclaim = undefined;
    assert.equal(receipt.status, 200);
    assert.equal(receipt.body.state, "reclaimed");
    assert.equal(receipt.body.observation, "pending-applied");
    assert.equal(
      beforeCapacity - usage(await h.cp.storageUsage()).total,
      freeInfrastructurePolicy.bounds.workspaceBytes,
    );
    assert.deepEqual(
      bindingReclaimRaceState(await h.cp.bindingReclaimRaceState(requestKey(principalId))),
      {
        request: null,
        due: null,
        hold: null,
        bindings: 0,
        pending: 0,
        repairs: 0,
        intent: false,
        tombstone: true,
      },
    );
  } finally {
    await workspace.releaseBindingReclaimRace("alarm").catch(() => {});
    await workspace.releaseBindingReclaimRace("reclaim").catch(() => {});
    await Promise.allSettled([alarm, reclaim].filter((pending) => pending !== undefined));
    await h.close();
  }
});

test("a late Workspace sample is fenced after reclaim intent and cannot change exact capacity", async () => {
  const probe = await harness({ fixturePath: fixture, workspaceClass: "TestWorkspace" });
  const deploymentId = probe.deploymentId;
  const principalId = (await probe.auth()).principalId;
  await probe.close();
  const workspaceId = "failed_sample_reclaim_race";
  const input = reclaimInput(deploymentId, principalId, workspaceId, `reclaim_${workspaceId}`);
  const h = await pinnedHarness(input);
  const workspace = workspaceOf(h, workspaceId);
  let reclaim:
    | Promise<D.Outcome<D.OperationResponse<"reclaimFailedWorkspaceInitialization">>>
    | undefined;
  try {
    const admin = await h.auth();
    await h.cp.seedFailedWorkspace("pending-absent", admin, workspaceId, createRequest);
    const beforeCapacity = usage(await h.cp.storageUsage()).total;
    const allocation = await h.cp.workspaceAllocation(workspaceId);
    assert.ok(allocation);
    await h.cp.startLateWorkspaceSample(
      workspaceId,
      workspaceSample("late_sample_after_reclaim_intent"),
    );
    await workspace.armBindingReclaimRace("none");

    reclaim = apiOf(h.cp).handleApi(admin, request("reclaimFailedWorkspaceInitialization", input));
    await waitFor(
      async () => (await workspace.bindingReclaimRaceState()).reclaimTombstoned,
      "Reclaim did not persist its Workspace tombstone",
    );
    const held = bindingReclaimRaceState(
      await h.cp.bindingReclaimRaceState(requestKey(principalId)),
    );
    assert.equal(held.intent, true);
    assert.equal(held.tombstone, false);
    assert.equal(await h.cp.finishLateWorkspaceSample(), 409);
    assert.equal(await h.cp.workspaceAllocation(workspaceId), allocation);
    assert.equal(await h.cp.workspaceSampleCount(workspaceId), 0);

    await workspace.releaseBindingReclaimRace("reclaim");
    const receipt = value(await reclaim);
    reclaim = undefined;
    assert.equal(receipt.status, 200);
    assert.equal(receipt.body.state, "reclaimed");
    assert.equal(receipt.body.releasedBytes, freeInfrastructurePolicy.bounds.workspaceBytes);
    assert.equal(
      beforeCapacity - usage(await h.cp.storageUsage()).total,
      freeInfrastructurePolicy.bounds.workspaceBytes,
    );
    assert.equal(
      usage(await h.cp.storageUsage()).total,
      freeInfrastructurePolicy.bounds.objectBytes,
    );
    assert.equal(await h.cp.workspaceAllocation(workspaceId), undefined);
    assert.equal(await h.cp.workspaceSampleCount(workspaceId), 0);
  } finally {
    await h.cp.finishLateWorkspaceSample().catch(() => {});
    await workspace.releaseBindingReclaimRace("reclaim").catch(() => {});
    await Promise.allSettled([reclaim].filter((pending) => pending !== undefined));
    await h.close();
  }
});

test("held Workspace mutations cannot resurrect state after the permanent reclaim tombstone", async () => {
  const probe = await harness({ fixturePath: fixture, workspaceClass: "TestWorkspace" });
  const deploymentId = probe.deploymentId;
  const principalId = (await probe.auth()).principalId;
  await probe.close();

  for (const kind of ["reserve", "storage", "export", "execution"] as const) {
    const workspaceId = `failed_mutation_${kind}`;
    const input = reclaimInput(deploymentId, principalId, workspaceId, `reclaim_mutation_${kind}`);
    const h = await pinnedHarness(input);
    const workspace = workspaceOf(h, workspaceId);
    let operation: Promise<D.Outcome<unknown>> | undefined;
    let reclaim:
      | Promise<D.Outcome<D.OperationResponse<"reclaimFailedWorkspaceInitialization">>>
      | undefined;
    try {
      const admin = await h.auth();
      await h.cp.seedFailedWorkspace("pending-applied", admin, workspaceId, createRequest);
      await workspace.armBindingReclaimRace("none");
      await workspace.armWorkspaceMutationRace(kind);
      const context = {
        ...(await workspace.workspaceAuth()),
        requestId: `reclaim-race-${kind}`,
        deadline: Date.now() + 30_000,
      };
      if (kind === "reserve")
        operation = workspace.reserveCapacity(context, {
          operationId: "reclaim-race-reservation",
          ownerId: workspaceId,
          policyVersion: freeInfrastructurePolicy.version,
          bytes: 1024,
          admissionSlots: 0,
        });
      else if (kind === "storage")
        operation = workspace.sampleStorageReclaimRace(context, workspaceId);
      else if (kind === "export")
        operation = workspace.exportData(context, {
          exportId: "reclaim-race-export",
          action: "backups.create",
          resources: {
            agentIds: [],
            conversationIds: [],
            workspaceIds: [workspaceId],
            actions: [],
            tools: [],
            executorIds: [],
            backendIds: [],
          },
          maxBytes: freeInfrastructurePolicy.bounds.snapshotBytes,
          deadline: context.deadline,
        });
      else operation = workspace.executionObservationReclaimRace(context, workspaceId);
      const entered = waitFor(
        () => workspace.workspaceMutationRaceEntered(),
        `Held ${kind} mutation did not reach its post-authority await`,
      );
      const early = await Promise.race([
        entered.then(() => null),
        operation.then((result) => result),
      ]);
      if (early) assert.fail(`Held ${kind} mutation completed early: ${JSON.stringify(early)}`);
      reclaim = apiOf(h.cp).handleApi(
        admin,
        request("reclaimFailedWorkspaceInitialization", input),
      );
      await waitFor(
        async () => (await workspace.bindingReclaimRaceState()).reclaimTombstoned,
        `Reclaim did not tombstone the Workspace during the held ${kind} mutation`,
      );
      assert.deepEqual(await workspace.reclaimKeys(), ["failed-initialization-reclaim"]);
      await workspace.releaseWorkspaceMutationRace();
      refused(await operation, "conflict");
      assert.deepEqual(
        await workspace.reclaimKeys(),
        ["failed-initialization-reclaim"],
        `${kind} mutation resurrected Workspace state after reclaim`,
      );
      await workspace.releaseBindingReclaimRace("reclaim");
      const response = value(await reclaim);
      assert.equal(response.status, 200);
      if (response.status !== 200) assert.fail(JSON.stringify(response));
      assert.equal(response.body.workspaceId, workspaceId);
      assert.deepEqual(await workspace.reclaimKeys(), ["failed-initialization-reclaim"]);
    } finally {
      await workspace.releaseWorkspaceMutationRace().catch(() => {});
      await workspace.releaseBindingReclaimRace("reclaim").catch(() => {});
      await Promise.allSettled([operation, reclaim].filter((pending) => pending !== undefined));
      await h.close();
    }
  }
});

test("reclaim converges with stale apply and alarm replay without resurrection", async () => {
  const probe = await harness({ fixturePath: fixture, workspaceClass: "TestWorkspace" });
  const deploymentId = probe.deploymentId;
  const principalId = (await probe.auth()).principalId;
  await probe.close();
  const workspaceId = "failed_race";
  const input = reclaimInput(deploymentId, principalId, workspaceId, `reclaim_${workspaceId}`);
  const h = await pinnedHarness(input);
  try {
    const admin = await h.auth();
    await h.cp.seedFailedWorkspace("pending-absent", admin, workspaceId, createRequest);
    await h.cp.captureSeededBinding(workspaceId);
    const before = usage(await h.cp.storageUsage()).total;
    const [reclaim, stale] = await Promise.all([
      apiOf(h.cp).handleApi(admin, request("reclaimFailedWorkspaceInitialization", input)),
      h.cp.applyCapturedBinding(),
      h.cp.drainTest(),
    ]);
    const receipt = value(reclaim);
    assert.equal(receipt.status, 200);
    assert.ok(
      receipt.body.observation === "pending-absent" ||
        receipt.body.observation === "pending-applied",
    );
    assert.equal(before - usage(await h.cp.storageUsage()).total, 67108864);
    if (!stale.ok) assert.equal(stale.code, "conflict");
    await h.cp.drainTest();
    refused(
      await apiOf(h.cp).handleApi(await h.auth(), request("createWorkspace", createRequest)),
      "conflict",
    );
    assert.deepEqual(await workspaceOf(h, workspaceId).reclaimKeys(), [
      "failed-initialization-reclaim",
    ]);
  } finally {
    await h.close();
  }
});
