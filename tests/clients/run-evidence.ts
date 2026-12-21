import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdir } from "node:fs/promises";
import { dirname, isAbsolute, resolve, sep } from "node:path";
import { pathToFileURL } from "node:url";
import { promisify } from "node:util";
import { provision } from "../../apps/worker/test/integration/fixture-state.ts";
import {
  admissionRecovery,
  concurrentAdmissionBoundary,
  lifecycleRecovery,
} from "../../apps/worker/test/integration/oracles.ts";
import {
  replayLiveRace,
  retainedReplayBounds,
  storedHistoryLifecycle,
} from "../../apps/worker/test/integration/replay-scenarios.ts";
import { start } from "../../apps/worker/test/integration/runtime.ts";
import {
  fenceGeneration,
  interruptedRevocation,
  ticketsAndRevoke,
} from "../../apps/worker/test/integration/tickets-revoke.ts";
import {
  readWorkspace,
  stageWorkspace,
  workspaceAtomicBytes,
} from "../../apps/worker/test/integration/workspace-portability.ts";
import type {
  AgentConversationGrantScope,
  ModelConfig,
  Protocol,
} from "../../packages/fortipi-contract/dist/index.js";
import {
  applicationRecoveryChannel,
  discoverApplicationRecoveryMode,
  infrastructureObservationChannel,
} from "../../scripts/application-recovery-channel.ts";
import {
  type CandidateReadContext,
  loadCandidate,
  resolveCandidateReadContext,
} from "../../scripts/prepare-release.ts";
import {
  assertAuthenticatedLiveClaims,
  type DeviceWorkspaceLedger,
  releaseWorkspaceRequestId,
} from "../../scripts/release-resource-identities.ts";
import {
  assertDeployment,
  freshness,
  object,
  readJson,
  regularBytes,
  sha256,
  string,
} from "../../scripts/verify-release-gates.ts";
import { type Installed, install } from "../distribution/install.ts";
import { compatibilityReview, imageSourceReview, supplyReview } from "../distribution/review.ts";
import {
  keyboardConversationTui,
  keyboardTreeTui,
  keyboardTui,
  smokeTui,
} from "../pty/installed-tui.ts";
import { browser, liveBrowserPort } from "./browser.ts";
import { localBrowser } from "./browser-local.ts";
import {
  assertDeviceEvidenceData,
  type DeviceEvidenceData,
  observeUnchangedReleaseLedger,
  readOnlyReleaseSurface,
  runDeviceContinuation,
} from "./device-observer.ts";
import {
  type ClaimResult,
  type DecisionClientPort,
  type EvidenceInput,
  evidenceProducer,
  type Identity,
  liveRecoveryReady,
  readDeviceEvidenceData,
  readSelectionEvidenceData,
  releaseSet,
  type ScenarioEvidence,
  writeEvidence,
} from "./evidence.ts";
import { type LiveRecoveryBridge, liveContext, publicTreeContext } from "./live.ts";
import {
  InfrastructureEvidenceUnavailable,
  type InfrastructureObserver,
} from "./live-infrastructure-controls.ts";
import { withLocalBrowserLane } from "./local-browser-lane.ts";
import { observeLocalEvidence } from "./local-evidence-observation.ts";
import { openLocalPublicExecutor } from "./local-public-executor.ts";
import { runNativeDaemon } from "./native-daemon.ts";
import { nativePlatform } from "./native-matrix.ts";
import { runExistingApplicationRecovery } from "./platform-recovery.ts";
import { publicFlow } from "./public-flow.ts";
import { pythonCreation } from "./python.ts";
import { type CleanupObservation, RoleContext } from "./roles.ts";

export type { ClaimResult, EvidenceInput } from "./evidence.ts";

const repository = resolve(import.meta.dirname, "../..");
async function nextControlRequestWindow(): Promise<void> {
  const next = (Math.floor(Date.now() / 60000) + 1) * 60000 + 100;
  await new Promise<void>((accept) => setTimeout(accept, next - Date.now()));
}
/** No import-time I/O or test registration. Owner9 calls exactly this coordinator. */
export async function runEvidence(
  input: EvidenceInput,
  context?: CandidateReadContext,
  recovery?: LiveRecoveryBridge,
  devices?: DeviceEvidenceData,
  infrastructure?: InfrastructureObserver,
): Promise<ClaimResult[]> {
  assert.ok(["local", "native", "live"].includes(input.mode));
  assert.ok(input.mode === "live" || recovery === undefined, "Recovery bridge is live-only");
  assert.ok(
    input.mode === "live" || infrastructure === undefined,
    "Infrastructure observer is live-only",
  );
  if (infrastructure) assert.equal(typeof infrastructure.read, "function");
  assert.ok(
    input.mode === "live" || (devices === undefined && input.devicesReceipt === undefined),
    "Device evidence is live-only",
  );
  assert.ok(
    devices === undefined || input.devicesReceipt === undefined,
    "Use exactly one device data transport",
  );
  assert.ok(
    input.mode === "live" || input.selectionReceipt === undefined,
    "Selection evidence is live-only",
  );
  if (recovery) {
    if (recovery.mode === "perform") {
      assert.equal(typeof recovery.bridge.perform, "function");
      assert.equal(typeof recovery.bridge.finish, "function");
    } else {
      assert.equal(recovery.mode, "verify-existing");
      assert.equal(typeof recovery.bridge.verifyExisting, "function");
    }
  }
  const fixture = resolve(input.fixture);
  assert.ok(
    fixture.startsWith(`${resolve(repository, "tests/clients/fixtures")}${sep}`) &&
      fixture.endsWith(".json"),
  );
  assert.deepEqual(
    JSON.parse((await regularBytes(fixture)).toString()),
    { schemaVersion: 1, mode: "local", seed: 1010 },
    "Use the full deterministic NONSECRET fixture; dispatch cannot select fewer claims",
  );
  const manifest = object(await readJson(resolve(repository, "package.json")));
  assert.equal(
    process.versions.node,
    string(object(object(manifest.fortipi).toolchain).node),
    "Verified exact Node toolchain required",
  );
  assert.ok(
    input.mode === "local" || context,
    "Native/live trusted setup requires an explicit authenticated candidate read context before payload access",
  );
  const loaded = await loadCandidate(input.candidateManifest, context);
  const git = async (...args: string[]) =>
    (await promisify(execFile)("git", args, { cwd: repository })).stdout.trim();
  const sha = await git("rev-parse", "HEAD");
  assert.equal(sha, loaded.candidate.sourceCommit, "Evidence source and candidate must match");
  assert.equal(
    await git("status", "--porcelain"),
    "",
    "Evidence must run from frozen clean source",
  );
  if (loaded.candidate.scope === "fortipi-ci-test")
    assert.equal(loaded.candidate.publishable, false);
  const producer = await evidenceProducer(input, loaded.candidate);
  const identity: Identity = {
    sourceCommit: sha,
    candidateSha256: loaded.hash,
    assetManifestSha256: loaded.candidate.assetManifestSha256,
    platform: process.platform,
    imageBuiltManifestDigest: loaded.candidate.image.builtManifestDigest,
    lockSha256: loaded.candidate.hashes.lock,
    toolchainPolicySha256: loaded.candidate.hashes.toolchainPolicy,
    fixtureSha256: sha256(await regularBytes(fixture)),
    producer,
    architecture: process.arch,
    node: process.versions.node,
    seed: 1010,
    deployments: [],
  };
  if (input.mode === "live") {
    assert.ok(input.deploymentReceipt, "Actual validated deployment receipt required");
    const deployment = await readJson(input.deploymentReceipt);
    assertDeployment(deployment);
    assert.equal(deployment.sourceCommit, sha);
    assert.equal(deployment.candidateSha256, loaded.hash);
    assert.equal(deployment.assetManifestSha256, loaded.candidate.assetManifestSha256);
    freshness(deployment.checkedAt, 0.25);
    assert.equal(new URL(deployment.origin).protocol, "https:");
    identity.deployments.push(deployment);
  } else
    assert.equal(
      input.deploymentReceipt,
      undefined,
      "Source/native evidence cannot borrow a deployment identity",
    );
  await mkdir(dirname(resolve(input.out)), { mode: 0o700, recursive: true });
  await mkdir(resolve(input.out), { mode: 0o700 });
  if (input.mode === "live") {
    const current = identity.deployments[0];
    assert.ok(current);
    if (input.devicesReceipt)
      devices = await readDeviceEvidenceData(input.devicesReceipt, input.out, current);
    else if (devices) assertDeviceEvidenceData(devices, current);
  }
  const results: ClaimResult[] = [];
  const observeLocal = (
    stage: string,
    event: "enter" | "exit",
    began: number,
    outcome: unknown = null,
  ) => {
    if (input.mode === "local")
      observeLocalEvidence(stage, event, performance.now() - began, outcome);
  };
  const cleanup: CleanupObservation[] = [];
  const command = [
    process.execPath,
    resolve(import.meta.dirname, "run-evidence.ts"),
    input.mode,
    "--candidate",
    resolve(input.candidateManifest),
    "--fixture",
    fixture,
    "--out",
    resolve(input.out),
    ...(input.deploymentReceipt ? ["--deployment", resolve(input.deploymentReceipt)] : []),
    ...(input.devicesReceipt ? ["--devices", input.devicesReceipt] : []),
  ];
  const invocation =
    process.argv[1] && resolve(process.argv[1]) === resolve(import.meta.dirname, "run-evidence.ts")
      ? "actual-cli"
      : "equivalent-cli-for-exported-runEvidence";
  async function measure(
    id: string,
    scenarioPorts: string[],
    oracle: string,
    scenario: () => Promise<Record<string, unknown>>,
    limitations: string[],
    sensitivity: string[] = [],
    sink: ClaimResult[] = results,
  ) {
    const began = performance.now();
    observeLocal(id, "enter", began);
    try {
      const observation = await scenario();
      sink.push({
        id,
        outcome: "pass",
        identity,
        command,
        observation: {
          ...observation,
          scenarioPorts,
          invocation,
          durationMs: Math.round(performance.now() - began),
        },
        oracle,
        limitations,
        sensitivity,
      });
    } catch (error) {
      // Arbitrary library diagnostics may include request bodies/roles. Preserve
      // sanitized failure metadata, never stringify the thrown object/stack.
      sink.push({
        id,
        outcome:
          error instanceof InfrastructureEvidenceUnavailable
            ? "unavailable"
            : error instanceof Error && error.name === "TimeoutError"
              ? "timeout"
              : "fail",
        identity,
        command,
        observation: {
          scenarioPorts,
          invocation,
          errorClass: error instanceof Error ? error.name : "UnknownFailure",
          durationMs: Math.round(performance.now() - began),
        },
        oracle,
        limitations,
        sensitivity,
      });
    }
    observeLocal(id, "exit", began, sink.at(-1)?.outcome);
    process.stderr.write(`${id}: ${sink.at(-1)!.outcome}\n`);
  }
  let installed: Installed | undefined;
  await measure(
    "distribution-install",
    ["installed-five-packs", "strict-imports", "prepare", "deploy", "--dry-run"],
    "Every retained archive installs independently and together outside checkout with exact reviewed SRI/exports/bins; installed actual Worker dry-build succeeds",
    async () => {
      installed = await install(input.candidateManifest, context);
      return installed.observation;
    },
    [
      "Synthetic scope registry is installation evidence, not npm rights or publication eligibility",
    ],
  );
  async function localClaims(joinBrowser: () => Promise<readonly ClaimResult[]>) {
    const localLimits = [
      "Disposable source fixture composes real PiHarness/workerd/SQLite with faux model and acknowledged barriers",
      "Process death proves local disk recovery, not platform eviction; synthetic traffic headroom is not actual Free account capacity",
    ];
    await measure(
      "supply-chain",
      ["supplyReview"],
      "Retained exact archive/SRI/license facts and both reviewed locks match the candidate's source policies; recorded findings are exactly governed by expiring exceptions",
      () => supplyReview(input.candidateManifest, context),
      [
        "Recorded exact graph review is time-bound; no publication provenance or future security clearance",
      ],
    );
    await measure(
      "compatibility-review",
      ["compatibilityReview"],
      "Four reviewed installed/source cohorts and twelve fresh strict policy/release observations match this candidate; all sixteen lookahead outcomes remain honest",
      () => compatibilityReview(input.candidateManifest, context),
      [
        "Known or ambiguous current impact blocks; uninstalled main is lookahead, never future-code or runtime clearance",
      ],
    );
    await measure(
      "image-security",
      ["imageSourceReview", "verifySourceKit"],
      "Actual retained image metadata, source archive, signed runtime/source/security inputs, SEA and legal source kit reproduce its immutable identity",
      () => imageSourceReview(input.candidateManifest, context),
      [
        "Source/security-input verification only; actual Linux image runtime proof remains separately authenticated",
      ],
    );
    await measure(
      "measurement-sensitivity",
      ["runSensitivity", "baseline-mutant-restored", "seed1010"],
      "Each required single-site disposable fault reaches its independent behavioral falsifier and the restored producer passes at unchanged source bytes",
      async () => {
        const port = (await import(
          pathToFileURL(resolve(repository, "apps/worker/test/integration/sensitivity.ts")).href
        )) as {
          runSensitivity(
            candidate: string,
            out: string,
            context?: CandidateReadContext,
          ): Promise<{ id: string; outcome: string }[]>;
        };
        const mutations = await port.runSensitivity(
          input.candidateManifest,
          resolve(input.out, "sensitivity"),
          context,
        );
        assert.deepEqual(
          mutations.map((row) => row.id).sort(),
          [
            "admission-identity",
            "canonical-bytes-before-cas",
            "completed-generation",
            "start-ledger-dedup",
            "final-admission-reservation",
          ].sort(),
        );
        assert.ok(
          mutations.every((row) => row.outcome === "killed"),
          "Survived, unreached or unavailable mutation blocks the sensitivity claim",
        );
        return {
          mutations,
          detailedObservations: "sensitivity/sensitivity.json",
          candidateSourceUntouched: true,
        };
      },
      [
        "Disposable local faults measure these oracles, never live production; compiler failure or timeout is not a behavioral kill",
        "Approved falsifier4 scope is real Ledger-to-OS component boundary with separate full-runtime1/1/1 control; scheduler, authority, local/Computer journals, recovery and network are omitted from that component claim",
      ],
    );
    await measure(
      "admission-durability",
      ["admissionRecovery", "seed1010"],
      "One supported actual Pi input and original receipt survive both submit boundaries and same-storage SIGKILL/reopen",
      admissionRecovery,
      localLimits,
    );
    await measure(
      "pi-lifecycle",
      ["lifecycleRecovery", "seed1010"],
      "One durable running task resumes through actual Pi lifecycle after death and completes with unchanged identity",
      lifecycleRecovery,
      localLimits,
    );
    await measure(
      "infrastructure-boundaries",
      ["concurrentAdmissionBoundary", "workspacePolicyBoundaries", "seed1010"],
      "Last-slot concurrency admits one original Pi input; public file/snapshot/manifest below/at/above allocations preserve published bytes on refusal",
      async () => {
        const port = (await import(
          pathToFileURL(resolve(repository, "apps/worker/test/integration/policy-boundaries.ts"))
            .href
        )) as {
          workspacePolicyBoundaries(): Promise<Record<string, unknown>>;
        };
        return {
          admissions: await concurrentAdmissionBoundary(),
          workspaceAllocations: await port.workspacePolicyBoundaries(),
        };
      },
      [
        ...localLimits,
        "Configured allocation boundaries do not prove shared Free account headroom; event/output/reclamation controls are companion observations",
      ],
    );
    await measure(
      "application-replay",
      ["storedHistoryLifecycle", "retainedReplayBounds", "seed1010"],
      "Original committed envelopes survive actual Pi compaction/reset, fork and reopen; expired and future cursor outcomes stay distinct",
      async () => ({
        history: await storedHistoryLifecycle(),
        bounds: await retainedReplayBounds(),
      }),
      localLimits,
    );
    await measure(
      "replay-live-race",
      ["replayLiveRace", "seed1010"],
      "A committed task between captured actual HTTP replay high-water and native live attachment arrives once, in original order",
      replayLiveRace,
      localLimits,
    );
    await measure(
      "ticket-grants-revoke",
      ["ticketsAndRevoke", "interruptedRevocation", "seed1010"],
      "One-use native upgrades reject reuse/expiry/audience, active access closes on actual revoke, and durable pending fanout survives death",
      async () => ({
        tickets: await ticketsAndRevoke(),
        interruptedFanout: await interruptedRevocation(),
      }),
      localLimits,
    );
    await measure(
      "fence-generation",
      ["fenceGeneration", "seed1010"],
      "An actual CP-allowed and already-authenticated call cannot pass after the recipient commits its generation invalidation",
      fenceGeneration,
      localLimits,
    );
    await measure(
      "workspace-atomicity",
      ["workspaceAtomicBytes", "seed1010"],
      "Real Computer old/new byte hashes and same receipt survive partial upload, changed digest, stale base and actual commit-response SIGKILL",
      workspaceAtomicBytes,
      [...localLimits, "Verified reclamation/device replacement are separately required claims"],
    );
    await measure(
      "local-apply-receipt",
      ["localApplyReceipt", "rejectedLocalBytes", "seed1010"],
      "Real non-job native apply stays pinned until its original metadata receipt; a lost acknowledgment cannot repeat effects and stale rejected publication preserves actual canonical bytes",
      async () => {
        const port = (await import(
          pathToFileURL(resolve(repository, "apps/worker/test/integration/local-bytes.ts")).href
        )) as {
          localApplyReceipt(): Promise<Record<string, unknown>>;
          rejectedLocalBytes(): Promise<Record<string, unknown>>;
        };
        return {
          acknowledgmentRecovery: await port.localApplyReceipt(),
          staleCanonicalBytes: await port.rejectedLocalBytes(),
        };
      },
      [
        ...localLimits,
        "Native transport loss/reconnect is distinct from process death; actual journals and files are retained",
      ],
      ["canonical-bytes-before-cas"],
    );
    await measure(
      "device-replacement",
      ["deviceReplacement", "seed1010"],
      "Real distinct native roots/SQLite files preserve one conversation and actual Computer R0/R1/R2 bytes after deleting all of A before B materializes its base",
      async () => {
        const port = (await import(
          pathToFileURL(resolve(repository, "apps/worker/test/integration/device-replacement.ts"))
            .href
        )) as {
          deviceReplacement(): Promise<Record<string, unknown>>;
        };
        return port.deviceReplacement();
      },
      [
        ...localLimits,
        "Same host/source runtime APIs; separate live devices and paid JS/Linux remain mandatory companion proofs",
      ],
    );
    await measure(
      "sealed-store-retirement",
      ["storeRetirement", "seed1010"],
      "Real elapsed grace protects an unreferenced Computer child, confirmed deletion reduces physical bytes, and published independent hashes survive",
      async () => {
        const port = (await import(
          pathToFileURL(resolve(repository, "apps/worker/test/integration/storage-lifecycle.ts"))
            .href
        )) as {
          storeRetirement(): Promise<Record<string, unknown>>;
        };
        return port.storeRetirement();
      },
      [
        ...localLimits,
        "Direct authenticated component allocation/retirement uses actual owner/child methods; no live account capacity inference",
      ],
    );
    // Detailed LOCAL contributions are executed once, retaining the original
    // replay/retirement observations. They never become a live alias or root-
    // test-count claim. A missing qualified helper blocks the original row too.
    await measure(
      "local-infrastructure-details",
      [
        "runLocalInfrastructureDetails",
        "produceDefaultComputerDeclarations",
        "runInfrastructureLocalOutput",
        "produceLocalRefusalRestoration",
        "existing-retention-and-retirement",
      ],
      "Actual LOCAL default declarations/output/pressure/SQLite/staging/history/headroom plus same-run retention/physical retirement complete the original infrastructure claim",
      async () => {
        const core = object(
          await import(
            pathToFileURL(
              resolve(repository, "apps/worker/test/integration/infrastructure-local.ts"),
            ).href
          ),
        );
        const completeLocal = core.completeLocalInfrastructureObservation;
        assert.ok(typeof completeLocal === "function");
        await git(
          "ls-files",
          "--error-unmatch",
          "tests/clients/infrastructure-local-output.ts",
          "tests/clients/infrastructure-local-refusal.ts",
        );
        const original = results.find((row) => row.id === "infrastructure-boundaries");
        const replay = results.find((row) => row.id === "application-replay");
        const retirement = results.find((row) => row.id === "sealed-store-retirement");
        assert.ok(
          original?.outcome === "pass" &&
            replay?.outcome === "pass" &&
            retirement?.outcome === "pass",
        );
        const { infrastructureFixtureBounds } = await import("./live-infrastructure-controls.ts");
        const { canonicalJson } = await import("../../packages/fortipi-contract/dist/index.js");
        const complete = object(
          await completeLocal({
            observation: original.observation,
            retention: object(replay.observation.bounds),
            retirement: retirement.observation,
            baseBoundsSha256: sha256(canonicalJson(infrastructureFixtureBounds)),
          }),
        );
        original.observation = object(complete.observation);
        assert.ok(Array.isArray(complete.limitations));
        original.limitations.push(...complete.limitations.map((value) => string(value, 8192)));
        original.oracle =
          "Detailed actual LOCAL admission, workspace bytes/staging/history, event/output retention, receiver refusal/restoration, retained completion headroom and physical retirement preserve original identities/bytes under declared local allocations/faults";
        original.limitations.push(
          "All detailed cases are LOCAL; controlled fault/refusal, traffic headroom and lower allocation values never certify Cloudflare account ceilings or observed provider exhaustion",
        );
        return {
          originalClaim: original.id,
          detailedCases: original.observation.localInfrastructureDetails,
        };
      },
      [
        ...localLimits,
        "Qualified output/refusal helpers and all detailed original observations are mandatory; no synthetic replacement or missing-source skip",
      ],
    );
    if (results.find((row) => row.id === "local-infrastructure-details")?.outcome !== "pass") {
      const original = results.find((row) => row.id === "infrastructure-boundaries");
      if (original) original.outcome = "unavailable";
    }
    let tuiObservation: Record<string, unknown> | undefined;
    const execution = (await import(
      pathToFileURL(resolve(repository, "apps/worker/test/integration/execution.ts")).href
    )) as {
      executionDecisions(
        decide?: (port: DecisionClientPort) => Promise<void>,
      ): Promise<Record<string, unknown>>;
    };
    await measure(
      "native-consent-and-receipt",
      ["executionDecisions", "seed1010"],
      "Actual CP remote consent and independent native consent precede one fsynced start; original Pi child/receipt survives repeated assignment",
      () =>
        execution.executionDecisions(
          installed
            ? async ({ role, firstJob, assertRejectedAndSettledWithoutStart }) => {
                const ports = installed!;
                const module = (await import(
                  pathToFileURL(
                    ports.resolveExport(`@${ports.candidate.scope}/fortipi-client/node`),
                  ).href
                )) as typeof import("../../packages/fortipi-client/dist/node.js");
                const client = new module.FortiPiClient({
                  endpoint: role.endpoint,
                  credentials: async () => role.token,
                  allowLoopbackHttp: true,
                });
                const keyboard = await keyboardTui(ports, role, client, {
                  ...firstJob,
                  assertRejectedWithoutProcessStart: assertRejectedAndSettledWithoutStart,
                });
                tuiObservation = { approval: keyboard };
                assert.ok(!JSON.stringify(tuiObservation).includes(role.token));
              }
            : undefined,
        ),
      [...localLimits, "Crash/reconciliation/installed daemon companion remains required"],
    );
    await measure(
      "scoped-relay",
      ["executionDecisions.scopedRelay", "seed1010"],
      "Actual native owner/public relay returns independently hashed file bytes, rejects a write-only reader and reports unavailable on owner loss while conversation state remains readable",
      async () => {
        const row = results.find((value) => value.id === "native-consent-and-receipt");
        assert.equal(row?.outcome, "pass");
        const relay = object(row.observation.scopedRelay);
        assert.equal(relay.actualPublicRead, true);
        assert.equal(relay.writeOnlyReadStatus, 403);
        assert.equal(relay.ownerLossReadStatus, 503);
        assert.equal(relay.conversationAfterOwnerLoss, 200);
        return relay;
      },
      [
        ...localLimits,
        "Same source native owner; no platform eviction or live separate-host inference",
      ],
    );
    const recovery = (await import(
      pathToFileURL(resolve(repository, "apps/worker/test/integration/dispatch-recovery.ts")).href
    )) as {
      dispatchRecovery(): Promise<Record<string, unknown>>;
      approvalReconciliation(): Promise<Record<string, unknown>>;
    };
    await measure(
      "dispatch-safety",
      ["executionDecisions", "dispatchRecovery", "seed1010"],
      "Actual stable Pi child/execution and one fsynced native start survive acknowledged seed, atomic attachment and retained-receipt service death",
      async () => {
        const consent = results.find((row) => row.id === "native-consent-and-receipt");
        assert.equal(consent?.outcome, "pass");
        return { consent: consent.observation, recovery: await recovery.dispatchRecovery() };
      },
      [
        ...localLimits,
        "Reusable real component recovery seam with strengthened fsynced nonce marker; no platform eviction or separate host claim",
      ],
    );
    await measure(
      "approval-reconcile",
      ["executionDecisions", "approvalReconciliation", "seed1010"],
      "Remote/native consent precede effects, actual unknown effects remain uncertain, and an explicitly authorized new job retains its own approval requirement",
      async () => {
        assert.equal(
          results.find((row) => row.id === "native-consent-and-receipt")?.outcome,
          "pass",
        );
        return recovery.approvalReconciliation();
      },
      [
        ...localLimits,
        "Reconciliation preserves the original consumed Pi outcome and quarantine; no blind side-effect retry",
      ],
    );
    const modelsPath = "apps/worker/test/integration/cloud-models.ts";
    try {
      await git("ls-files", "--error-unmatch", modelsPath);
      await regularBytes(resolve(repository, modelsPath));
      const port = (await import(pathToFileURL(resolve(repository, modelsPath)).href)) as {
        runModelsSecurity?: () => Promise<ScenarioEvidence>;
      };
      assert.equal(typeof port.runModelsSecurity, "function");
      let modelEvidence: ScenarioEvidence | undefined;
      await measure(
        "models-security",
        ["runModelsSecurity", "seed1010"],
        "Actual encrypted CP/Pi Models and provider factories preserve auth generations against synthetic protocol peers",
        async () => {
          modelEvidence = await port.runModelsSecurity!();
          return modelEvidence.observation;
        },
        ["Synthetic protocol peers/keys; no external provider/OAuth or live Workers AI acceptance"],
      );
      if (modelEvidence) {
        const row = results.at(-1)!;
        row.oracle = modelEvidence.oracle;
        row.sensitivity = modelEvidence.sensitivity;
        row.limitations = modelEvidence.limitations;
      }
    } catch {
      // Qualified helper is a parent-owned source handoff. Missing source stays
      // a required unavailable row below; no substitute or auto-copy is used.
    }
    if (installed) {
      const ports = installed;
      await measure(
        "installed-tui-pty",
        ["keyboardTui", "keyboardConversationTui", "smokeTui", "seed1010"],
        "Actual installed TUI keys/current cells create/select/send, preserve offline replay and reject a real job with zero starts; normal controller smoke also completes",
        async () => {
          assert.ok(tuiObservation, "Actual seeded-job keyboard decision is required");
          const runtime = await start({ wranglerBin: ports.wranglerBin }),
            roles = new RoleContext(runtime.endpoint, runtime.admin);
          try {
            const state = await provision(runtime, (body) => roles.issue(body));
            const resources: AgentConversationGrantScope = {
              ...state.clientResources,
              agentIds: [state.agent.agentId],
              conversationIds: ["*"],
            };
            const consentedClient = await roles.issue({
              requestId: crypto.randomUUID(),
              role: "client",
              grants: [{ grantId: crypto.randomUUID(), version: 1, resources }],
            });
            const role = {
              endpoint: runtime.endpoint,
              token: consentedClient.token,
              agentId: state.agent.agentId,
              conversationId: state.conversations[0]!.conversationId,
            };
            const module = (await import(
              pathToFileURL(ports.resolveExport(`@${ports.candidate.scope}/fortipi-client/node`))
                .href
            )) as typeof import("../../packages/fortipi-client/dist/node.js");
            const client = new module.FortiPiClient({
              endpoint: role.endpoint,
              credentials: async () => role.token,
              allowLoopbackHttp: true,
            });
            const keyboard = await keyboardConversationTui(ports, role, client, async (title) => {
              const deadline = Date.now() + 20000;
              let id: string | undefined;
              while (!id && Date.now() < deadline) {
                const page = await client.conversations.list(role.agentId, { limit: 100 });
                const created = page.items.filter((conversation) => conversation.title === title);
                assert.ok(
                  created.length <= 1,
                  "One keyboard creation cannot create duplicate conversations",
                );
                id = created[0]?.conversationId;
                if (!id) await new Promise<void>((accept) => setTimeout(accept, 50));
              }
              assert.ok(
                id,
                "The initial public client must observe the actual keyboard-created conversation",
              );
              return { ...role, conversationId: id };
            });
            const observation = { ...tuiObservation, keyboard, smoke: await smokeTui(ports, role) };
            roles.assertSanitized(observation);
            return observation;
          } finally {
            cleanup.push(...(await roles.cleanup()));
            await runtime.dispose();
          }
        },
        [
          ...localLimits,
          "Separate real plain-response and seeded-tool fixtures; no model/scheduler replacement or action injection",
          "Explicit all-conversation consent for one concrete fixture agent precedes TUI startup; unchanged ephemeral client role/file removed/revoked after use",
        ],
      );
      await measure(
        "installed-node-client",
        ["publicFlow", "installed-node-export", "seed1010"],
        "Actual retained public Node client preserves task-correlated committed messages, original receipts and exact offline replay on the actual service",
        async () => {
          const runtime = await start({ wranglerBin: ports.wranglerBin });
          const roles = new RoleContext(runtime.endpoint, runtime.admin);
          try {
            const state = await provision(runtime, (body) => roles.issue(body));
            const module = (await import(
              pathToFileURL(ports.resolveExport(`@${ports.candidate.scope}/fortipi-client/node`))
                .href
            )) as typeof import("../../packages/fortipi-client/dist/node.js");
            const client = () =>
              new module.FortiPiClient({
                endpoint: runtime.endpoint,
                credentials: async () => state.client.token,
                allowLoopbackHttp: true,
              });
            const observed = await publicFlow(client(), client(), {
              agentId: state.agent.agentId,
              conversationId: state.conversations[0]!.conversationId,
              seed: 1010,
            });
            roles.assertSanitized(observed);
            return observed;
          } finally {
            cleanup.push(...(await roles.cleanup()));
            await runtime.dispose();
          }
        },
        [
          "Synthetic source model; actual installed public client and real TCP/workerd/SQLite; no live-provider inference",
        ],
      );
      results.push(...(await joinBrowser()));
      await measure(
        "independent-python",
        ["python3", "-I", "-B", "examples/python-client/client.py"],
        "Independent stdlib implementation negotiates actual service, retains idempotent receipt and applies durable offline resume",
        async () => {
          const runtime = await start({ wranglerBin: ports.wranglerBin });
          const roles = new RoleContext(runtime.endpoint, runtime.admin);
          try {
            const state = await provision(runtime, (body) => roles.issue(body));
            const observation = await pythonCreation(
              {
                endpoint: runtime.endpoint,
                token: state.client.token,
                agentId: state.agent.agentId,
                conversationId: state.conversations[1]!.conversationId,
              },
              async (id) => {
                const role = await roles.issue({
                  requestId: crypto.randomUUID(),
                  role: "client",
                  grants: [
                    {
                      grantId: crypto.randomUUID(),
                      version: 1,
                      resources: { ...state.clientResources, conversationIds: [id] },
                    },
                  ],
                });
                return {
                  endpoint: runtime.endpoint,
                  token: role.token,
                  agentId: state.agent.agentId,
                  conversationId: id,
                };
              },
            );
            roles.assertSanitized(observation);
            return observation;
          } finally {
            cleanup.push(...(await roles.cleanup()));
            await runtime.dispose();
          }
        },
        ["Local actual service, synthetic model; wire-peer negatives are separately classified"],
      );
      await measure(
        "public-subagents",
        [
          "installed-tui-PTY",
          "independent-stdlib-Python",
          "same-source-public-Worker",
          "native-duplex",
        ],
        "Actual installed TUI and independent Python share one scoped role, retain owned public trees across fresh processes, correlate live request/reply/feedback and isolate named subtree closure; LOCAL accepted steering is applied on the real native runtime",
        async () => {
          const runtime = await start({ wranglerBin: ports.wranglerBin, lifecycleAdmissions: 8 }),
            roles = new RoleContext(runtime.endpoint, runtime.admin),
            setup = (stage: string) =>
              process.stderr.write(
                `${JSON.stringify({ diagnostic: "public-tree-setup", stage })}\n`,
              );
          let localExecutor: Awaited<ReturnType<typeof openLocalPublicExecutor>> | undefined;
          try {
            const state = await provision(runtime, (body) => roles.issue(body));
            setup("provisioned");
            const created = await roles.call({
              operationId: "createWorkspace",
              path: {},
              query: {},
              body: { requestId: crypto.randomUUID(), config: { kind: "computer" } },
            });
            setup("workspace-created");
            const writer = await roles.issue({
              requestId: crypto.randomUUID(),
              role: "client",
              grants: [
                {
                  grantId: crypto.randomUUID(),
                  version: 1,
                  resources: {
                    agentIds: [],
                    conversationIds: [],
                    workspaceIds: [created.workspaceId],
                    executorIds: [],
                    backendIds: [],
                    tools: [],
                    actions: ["workspace.read", "workspace.write"],
                  },
                },
              ],
            });
            setup("writer-issued");
            const bytes = {
              "public-canary.txt": Buffer.from("seed1010-public-subagent-workspace\n"),
            };
            const staged = await stageWorkspace(runtime, created, writer.token, bytes);
            let binding = created;
            try {
              const committed = await staged.commit();
              assert.equal(committed.status, 200);
              binding = {
                ...created,
                revision: committed.body.revision,
                manifestHash: committed.body.manifestHash,
              };
            } finally {
              await staged.release();
            }
            setup("workspace-committed");
            await readWorkspace(runtime, binding, writer.token, bytes);
            setup("workspace-read");
            const [model, protocol] = await Promise.all([
              runtime.api<ModelConfig>("/__integration/model"),
              runtime.api<Protocol>("/v1/protocol"),
            ]);
            assert.equal(model.status, 200);
            assert.equal(protocol.status, 200);
            const executorId = crypto.randomUUID();
            const target = { kind: "executor" as const, executorId, generation: 1 };
            const infrastructure = structuredClone(protocol.body.infrastructure);
            infrastructure.profile = "verified";
            infrastructure.accountPlan = "paid";
            infrastructure.bounds.requestsPerPrincipalMinute = 1000;
            infrastructure.bounds.requestsPerInstallMinute = 1000;
            setup("configuration-inputs");
            let configurationPatched = false;
            const proof = await publicTreeContext({
              installed: ports,
              roles,
              agentId: state.agent.agentId,
              workspace: {
                binding,
                files: Object.entries(bytes).map(([path, b]) => ({
                  path,
                  size: b.length,
                  sha256: sha256(b),
                })),
              },
              target,
              mode: "local",
              prepareQualification: async () => {
                setup("configuration-window-wait");
                await nextControlRequestWindow();
                setup("configuration-window-ready");
              },
              prepareDispatch: async (dispatch, content, conversationIds) => {
                if (!configurationPatched) {
                  await roles.call({
                    operationId: "patchConfiguration",
                    path: {},
                    query: {},
                    body: {
                      requestId: crypto.randomUUID(),
                      expectedVersion: 1,
                      configuration: {
                        version: 2,
                        workspace: binding.config,
                        execution: {
                          kind: "native",
                          executorId: target.executorId,
                          trust: "host",
                        },
                        routing: {
                          kind: "explicit",
                          targetIds: [target.executorId],
                        },
                        models: [model.body],
                        infrastructure,
                      },
                    },
                  });
                  configurationPatched = true;
                  setup("configuration-patched");
                }
                if (!localExecutor) {
                  localExecutor = await openLocalPublicExecutor({
                    installed: ports,
                    roles,
                    protocol: protocol.body,
                    agentId: state.agent.agentId,
                    workspace: binding,
                    executorId,
                    conversationIds,
                  });
                  assert.deepEqual(localExecutor.target, target);
                  setup("executor-online");
                }
                assert.equal(
                  (
                    await runtime.api(`/__test/agents/${state.agent.agentId}/targeted-tool`, {
                      dispatch,
                      content,
                    })
                  ).status,
                  200,
                );
              },
              dispatchState: async () => {
                const response = await runtime.api<{
                  calls: number;
                  invoked: boolean;
                  matched: boolean;
                  lastUserContains: boolean;
                  contextContains: boolean;
                }>(`/__test/agents/${state.agent.agentId}/targeted-state`);
                assert.equal(response.status, 200);
                return response.body;
              },
              releaseLocalCompletion: async () => {
                assert.equal(
                  (
                    await runtime.api(
                      `/__integration/release-completion/${state.agent.agentId}`,
                      {},
                    )
                  ).status,
                  200,
                );
              },
            });
            setup("context-ready");
            const observed = await keyboardTreeTui(ports, proof);
            roles.assertSanitized(observed);
            return {
              ...observed,
              localProfile: {
                activeAdmissions: 8,
                physicalBytesReadCap: 8 * 1024 * 1024,
                defaultFreeCapacityClaim: false,
                peakWriteRssAccountClaim: false,
              },
            };
          } finally {
            await localExecutor?.close();
            cleanup.push(...(await roles.cleanup()));
            await runtime.dispose();
          }
        },
        [
          ...localLimits,
          "Explicit existing faux-provider lifecycle profile: eight admissions plus observed-at-read 8MiB whole-DB cap, not default Free concurrency or emitted candidate Worker/provider/Paid proof.",
          "A disclosed verified/paid local routing substitute enters a fresh bounded 1000/minute request window before qualification; it is not provider or Paid account evidence.",
          "One real installed executor session establishes target reachability; rejection occurs before assignment and is not native command execution evidence.",
          "Actual commands, task/admission state, tree ownership and typed human decisions are public; fixture model arming/release stays outside the proof port.",
        ],
      );
      await measure(
        "public-clients",
        [
          "installed-node-client",
          "installed-browser",
          "installed-tui-pty",
          "independent-python",
          "public-subagents",
        ],
        "All four genuine installed/native/independent client observations agree with the same public committed-task and replay contract",
        async () => {
          const clients = [
            "installed-node-client",
            "installed-browser",
            "installed-tui-pty",
            "independent-python",
            "public-subagents",
          ].map((id) => results.find((row) => row.id === id));
          assert.ok(
            clients.every((row) => row?.outcome === "pass"),
            "A missing or failed actual client cannot be inferred from another client",
          );
          return {
            clients: clients.map((row) => ({ id: row!.id, observation: row!.observation })),
          };
        },
        [
          "Local actual service with synthetic model; deployed clients require their own actual deployment identity",
        ],
      );
    }
  }
  if (input.mode === "local") {
    if (installed) {
      const ports = installed;
      await withLocalBrowserLane(
        (sink: ClaimResult[]) =>
          measure(
            "installed-browser",
            ["Chromium", "installed-browser-export", "seed1010"],
            "Native browser fetch/ticket WebSocket applies correlated committed completion and exact offline replay",
            () => localBrowser(ports),
            [
              "Local source model fixture; no live provider or account capacity claim",
              "Disposable fixture CA is trusted only by dedicated Node children; Chromium exact leaf-SPKI exception substitutes certificate authentication, not public PKI/hostname/revocation proof",
            ],
            [],
            sink,
          ),
        localClaims,
      );
    } else await localClaims(async () => []);
  }
  if (input.mode === "native" && installed) {
    const ports = installed;
    await measure(
      "portable-daemon-platform",
      ["installed-executor", "native-platform", process.platform],
      "Actual native OS enforces protected roots, no link/traversal escape, SQLite single-daemon exclusion, shell argv and descendant termination",
      () => nativePlatform(ports),
      [
        "Only the current actual OS is measured; no substitution for another native runner",
        "Daemon authority/consent/output/dedup/recovery companion remains required",
      ],
    );
    await measure(
      "portable-daemon",
      ["nativePlatform", "runNativeDaemon", process.platform],
      "Actual current-OS installed executor enforces native protections, exact remote/local consent, confinement refusal, single daemon, bounded readable output and retained execution after abrupt reopen",
      async () => {
        const platform = results.find((row) => row.id === "portable-daemon-platform");
        assert.equal(platform?.outcome, "pass");
        const daemon = await runNativeDaemon(ports, context);
        return { platform: platform.observation, daemon };
      },
      [
        "Raw receipt uses portable-daemon and this actual OS; owner9 authenticates/aggregates three independent native jobs",
        "Local real service/synthetic model; no substitute for live separate devices or paid backend proof",
      ],
    );
  }
  if (input.mode === "live" && installed && recovery?.mode !== "verify-existing") {
    const deployment = identity.deployments[0];
    assert.ok(deployment);
    const liveInstalled = installed;
    const originalDeployments = structuredClone(identity.deployments);
    // Only the trusted coordinator reads this role; no child environment below
    // inherits it. Parent producer/deployment validation has already succeeded.
    const admin = process.env.FORTIPI_ADMIN_TOKEN;
    assert.ok(admin, "Trusted live coordinator admin role is required");
    const roles = new RoleContext(deployment.origin, admin);
    try {
      if (deployment.backend === "free") {
        await measure(
          "selection-acceptance",
          [
            "authenticated-fixed-selection-sidecar",
            "public-export-raw-call-witness",
            "fresh-F-reads",
          ],
          "Authenticated A/B/F identities and two installed peers prove omitted configured selection, explicit override, three valid cached refusals without effects, fresh public exports/receipts/bytes and complete independent cleanup",
          async () => {
            assert.ok(input.selectionReceipt, "Required Free selection sidecar is unavailable");
            const selected = await readSelectionEvidenceData(
              input.selectionReceipt,
              input.out,
              deployment,
            );
            return {
              ...selected.observation,
              initialReference: selected.initial,
              cleanupReference: selected.cleanup,
              historicalPhases: selected.history.phases,
              caseNames: selected.history.cases.map((c) => c.name),
            };
          },
          [
            "Original performed A/B/F history and fresh reads under the current initial rollout; no second flip or physical-host-loss claim",
            "Provider/Actions proof is pending until this required protected LIVE gate actually runs",
          ],
          [
            "Missing claim, malformed/coercion-dependent raw call, incompatible payload, association mismatch, unknown issuance/cleanup or uncertain F blocks recovery and release",
          ],
        );
      }
      if (devices) {
        const history = devices;
        const deviceInstallation = installed;
        const limits: string[] = [],
          sensitivity: string[] = [];
        await measure(
          "cloud-local-portability",
          ["original-device-continuation", "installed-node-read-only", "authenticated-phase-data"],
          "Fresh scoped reads retain original device A/B tasks/jobs/receipts/event prefixes and R0/R1/R2 bytes without repeating an admission, executor or effect",
          async () => {
            const evidence = await runDeviceContinuation({
              installed: deviceInstallation,
              roles,
              deployment,
              devices: history,
            });
            limits.push(...evidence.limitations);
            sensitivity.push(...evidence.sensitivity);
            return { ...evidence.observation, qualifiedPortOracle: evidence.oracle };
          },
          limits,
          sensitivity,
        );
      } else {
        results.push({
          id: "cloud-local-portability",
          outcome: "unavailable",
          identity,
          command,
          observation: { originalDeviceHistoryProvided: false },
          oracle:
            "Authenticated original performed device history plus complete cleanup and fresh public reads are required",
          limitations: [
            "Missing data cannot be replaced by a local source case, serialized authority flag or new executor run",
          ],
          sensitivity: [],
        });
      }
      let live: Awaited<ReturnType<typeof liveContext>> | undefined;
      await measure(
        "models-security",
        ["liveContext", "workersAi", "seed1010"],
        "Unmodified installed candidate uses a configured available actual Workers AI model and commits a correlated assistant answer plus terminal task",
        async () => {
          const selected = input.selectionReceipt
            ? await readSelectionEvidenceData(input.selectionReceipt, input.out, deployment)
            : undefined;
          const bound = selected?.history.resources;
          if (deployment.backend === "free")
            assert.ok(
              bound && devices,
              "Free perform requires authenticated selection and device resources",
            );
          live = await liveContext(
            liveInstalled,
            deployment,
            roles,
            bound && devices
              ? {
                  candidateSha256: deployment.candidateSha256,
                  agent: {
                    candidateSha256: deployment.candidateSha256,
                    requestId: bound.agentRequestId,
                    name: bound.agentName,
                    model: bound.model,
                    agentId: bound.agentId,
                    workspaceRequestId: bound.workspaceRequestId,
                    workspaceId: bound.workspaceId,
                  },
                  deviceWorkspace: {
                    candidateSha256: deployment.candidateSha256,
                    requestId: releaseWorkspaceRequestId(
                      deployment.candidateSha256,
                      "deviceWorkspace",
                    ),
                    workspaceId: devices.initial.seed.workspace.binding.workspaceId,
                  },
                  publication: "workspace-atomicity",
                }
              : undefined,
          );
          if (bound && devices)
            assert.equal(
              live.agent.agentId,
              bound.agentId,
              "Perform must reuse the authenticated selection agent",
            );
          return live.workersAi();
        },
        [
          "Actual target/model proof only; synthetic peer checks separately qualify other provider adapters",
          "No external OAuth/subscription or paid backend inference",
        ],
      );
      if (live) {
        const context = live;
        const workspaceLimits: string[] = [],
          workspaceSensitivity: string[] = [];
        await measure(
          "workspace-atomicity",
          ["runLiveWorkspace", "installed-node-export", "public-Computer", "seed1010"],
          "Actual public Computer publication, original receipt retry, independent canonical byte hashes, stale-base and changed-digest rejection, and writer/read-only boundaries preserve the same committed bytes",
          async () => {
            const evidence = await context.workspace();
            workspaceLimits.push(...evidence.limitations);
            workspaceSensitivity.push(...evidence.sensitivity);
            return { ...evidence.observation, qualifiedPortOracle: evidence.oracle };
          },
          workspaceLimits,
          workspaceSensitivity,
        );
        const controlLimits: string[] = [],
          controlSensitivity: string[] = [];
        let execution: Awaited<ReturnType<typeof context.executionControls>> | undefined;
        await measure(
          "live-execution-setup",
          ["openLiveExecutionControls", "installed-native-CLI", "scoped-public-roles"],
          "Actual Linux installed executor uses only its private supported XDG registry/profile and one exact public application scope",
          async () => {
            execution = await context.executionControls();
            return { actualPlatform: process.platform, privateXdgState: true };
          },
          [
            "Source controlled checks cannot substitute for actual installed execution against the authenticated deployed target",
          ],
        );
        if (execution) {
          const ports = execution;
          try {
            if (deployment.backend === "free") {
              const limits: string[] = [],
                sensitivity: string[] = [];
              await measure(
                "ordinary-tools",
                [
                  "openLiveExecutionControls",
                  "ordinary-natural-prompt",
                  "public-context-and-Computer-bytes",
                ],
                "A fresh actual Workers AI conversation discovers scoped context before consent and commits the nonce-bearing file using the unchanged configured target preference and exact public admission/job/task/Computer identities",
                async () => {
                  const evidence = await ports.ordinary();
                  limits.push(...evidence.limitations);
                  sensitivity.push(...evidence.sensitivity);
                  return { ...evidence.observation, qualifiedPortOracle: evidence.oracle };
                },
                limits,
                sensitivity,
              );
            }
            for (const [id, port] of [
              ["dispatch-safety", ports.dispatch],
              ["approval-reconcile", ports.reconciliation],
            ] as const) {
              const limits: string[] = [],
                sensitivity: string[] = [];
              await measure(
                id,
                [
                  "openLiveExecutionControls",
                  id,
                  "installed-native-CLI",
                  "public-model-driven-job",
                ],
                id === "dispatch-safety"
                  ? "One original admission, exact remote/native consent and fsynced start survive actual same-ledger daemon loss without re-executing a completed job"
                  : "Actual started native uncertainty is acknowledged without rewriting the original outcome; distinct public FreshJobs authorization still requires its own rejected-before-assignment approval",
                async () => {
                  const evidence = await port();
                  limits.push(...evidence.limitations);
                  sensitivity.push(...evidence.sensitivity);
                  return { ...evidence.observation, qualifiedPortOracle: evidence.oracle };
                },
                limits,
                sensitivity,
              );
            }
          } finally {
            await measure(
              "live-execution-role-cleanup",
              ["live-execution-close", "public-complete-revocations"],
              "The real daemon exits and both scoped client/executor roles complete public revocation before provider recovery",
              async () => {
                await ports.close();
                return { daemonClosed: true, rolesRevoked: true };
              },
              [
                "Pending/unknown cleanup fails this prerequisite; outer ownership cleanup remains independent",
              ],
            );
          }
        }
        await measure(
          "live-pending-task-controls",
          ["runLiveTaskControls", "installed-node-export", "public-cancel", "seed1010"],
          "Actual model dispatch waits without assignment; scoped cancellation retains the original conservative receipt and late approval cannot resurrect the cancelled job",
          async () => {
            const evidence = await context.pendingTaskControls();
            controlLimits.push(...evidence.limitations);
            controlSensitivity.push(...evidence.sensitivity);
            return { ...evidence.observation, qualifiedPortOracle: evidence.oracle };
          },
          controlLimits,
          controlSensitivity,
        );
        let access: Record<string, unknown> | undefined;
        await measure(
          "ticket-grants-revoke",
          ["publicAccess", "actual-expiry", "native-ticket-upgrades"],
          "Real default native upgrades enforce one-use/elapsed expiry/audience/scope; public complete revoke closes acknowledged access and rejects fresh work",
          async () => {
            access = await context.access();
            return access;
          },
          [
            "Actual live transport and generation propagation; no controlled production fault endpoint or replacement transport",
          ],
        );
        await measure(
          "fence-generation",
          ["publicAccess.cachedRecipient", "pre-revocation-ticket"],
          "An acknowledged real recipient loses access and an unused previously issued ticket cannot bypass completed credential-generation invalidation",
          async () => {
            assert.ok(access);
            assert.equal(access.cachedRecipientAccessClosed, true);
            assert.equal(access.staleUnusedTicketRejected, true);
            return access;
          },
          [
            "Controlled already-allowed CP call fencing is the separate same-source integrated oracle; live proof observes actual recipient/ticket propagation",
          ],
        );
        await measure(
          "live-installed-node",
          ["publicFlow", "installed-node-export", "seed1010"],
          "Actual installed public Node client preserves receipt/task correlation and canonical offline replay against the deployed service",
          () => context.publicNode(),
          ["Browser/TUI/native-device companion evidence remains required for public-clients"],
        );
        await measure(
          "independent-python",
          ["python3", "-I", "-B", "examples/python-client/client.py"],
          "Independent stdlib client preserves TLS, actual tickets, committed tasks and durable replay on the same deployed contract",
          async () =>
            pythonCreation(await context.publicRole(2, "python"), context.authorizeConversation),
          ["External-provider and paid backend success are separate claims"],
        );
        await measure(
          "installed-tui-smoke",
          ["smokeTui", "installed-bin", "seed1010"],
          "Actual installed TUI controller performs committed send, read controls and offline replay against the unchanged deployed service",
          async () => smokeTui(installed!, await context.publicRole(2, "tui")),
          [
            "Live keyboard/job decision companion remains required; no PTY claim from controller smoke",
          ],
        );
        await measure(
          "live-installed-tui-keyboard",
          ["keyboardConversationTui", "installed-bin", "seed1010"],
          "Actual installed TUI keys create and auto-open with the initial consented client, select/send and display correlated committed tasks plus offline replay on the unchanged deployed service",
          async () => {
            const role = await context.publicRole(2, "tui");
            const client = context.clientForRole(role.token);
            return keyboardConversationTui(installed!, role, client, (title) =>
              context.observeCreated(title, role, client),
            );
          },
          [
            "Live native/cloud job decision and recovery companions remain separately required; no external OAuth or paid backend inference",
          ],
        );
        await measure(
          "live-infrastructure-discovery",
          ["liveContext.infrastructure", "seed1010"],
          "Actual deployed protocol/configuration and authenticated deployment capabilities agree before clients may invoke available backends",
          context.infrastructure,
          [
            "Discovery does not prove account-wide capacity/exhaustion; infrastructure-boundaries remains a separate required live claim",
          ],
        );
        await measure(
          "websocket-security",
          ["liveContext.webSocketSecurity", "raw-TLS-WebSocket", "seed1010"],
          "The exact deployed candidate refuses permessage-deflate and rejects a malformed RSV1 Ping with close 1002 before any Pong",
          context.webSocketSecurity,
          [
            "The scoped one-use ticket proves the authenticated public upgrade path; the source-controlled local workerd binary is not treated as the provider runtime",
          ],
        );
        await measure(
          "installed-browser",
          ["Chromium", "installed-browser-export", "seed1010"],
          "Actual browser native CORS/ticket transport preserves committed tasks/replay and acknowledged access is removed on public role revocation",
          async () => {
            const web = await browser(installed!, { port: liveBrowserPort });
            try {
              const role = await context.publicRole(1, "browser");
              const witness = await roles.issueBrowserRevocation(role.agentId, role.conversationId);
              assert.ok(
                witness.credential.credentialId !== role.credential.credentialId,
                "Revocation witness must be an independently issued principal",
              );
              return await web.run(
                {
                  endpoint: role.endpoint,
                  token: role.token,
                  agentId: role.agentId,
                  conversationId: role.conversationId,
                  seed: 1010,
                },
                {
                  input: {
                    endpoint: roles.endpoint,
                    token: witness.token,
                    agentId: role.agentId,
                    conversationId: role.conversationId,
                    seed: 1010,
                  },
                  revoke: async () => {
                    const receipt = await roles.revokeAndWait(witness.credential.credentialId);
                    assert.equal(
                      receipt.state,
                      "complete",
                      "Live browser revocation remains pending; repeat in a fresh evidence run",
                    );
                  },
                },
              );
            } finally {
              await web.close();
            }
          },
          [
            "Requires exact https://127.0.0.1:10110 in the target's ordinary browser-origin allowlist; no injected Origin/header or browser transport",
            "Disposable HTTPS page identity uses an exact Chromium leaf-SPKI exception; deployed endpoint remains ordinary public HTTPS",
          ],
        );
        await measure(
          "public-subagents",
          [
            "installed-tui-PTY",
            "independent-stdlib-Python",
            "same-candidate-live-Worker",
            "native-duplex",
          ],
          "Actual installed TUI and independent Python exchange live tree commands, feedback and one correlated typed decision; process restart and explicit named closure preserve/isolate the public tree",
          async () => {
            const proof = await context.publicSubagents();
            const observed = await keyboardTreeTui(installed!, proof);
            assert.equal(
              observed.python.acceptedSteerTaskId,
              null,
              "LIVE must not label a stale-steer refusal as accepted instruction",
            );
            return observed;
          },
          [
            "Unchanged actual candidate Worker/model/TLS endpoint; no provider replacement, held LIVE model, private probe, online executor or Paid capacity inference.",
            "Accepted steering is exercised by the genuine LOCAL public Python/Worker native-lifecycle proof and separate core cases. LIVE accepted steering remains unobserved; its stale-turn refusal is not counted as success.",
          ],
        );
        await measure(
          "public-clients",
          [
            "live-installed-node",
            "installed-browser",
            "installed-tui-smoke",
            "live-installed-tui-keyboard",
            "independent-python",
            "public-subagents",
            "websocket-security",
          ],
          "All actual installed/independent clients preserve committed task correlation and offline replay while the same deployed identity rejects vulnerable WebSocket framing",
          async () => {
            const ids = [
              "live-installed-node",
              "installed-browser",
              "installed-tui-smoke",
              "live-installed-tui-keyboard",
              "independent-python",
              "public-subagents",
              "websocket-security",
            ];
            const clients = ids.map((id) => results.find((row) => row.id === id));
            assert.ok(clients.every((row) => row?.outcome === "pass"));
            return {
              clients: clients.map((row) => {
                assert.ok(row);
                return { id: row.id, observation: row.observation };
              }),
            };
          },
          [
            "Live backend/native decisions, platform recovery, separate devices and real account limits remain independent required claims",
          ],
        );
        // One infrastructure run replaces the earlier partial declaration/rate
        // invocations. Its fresh public controls are retained separately from
        // required provider observations, never aliased from local tests.
        let controls: Awaited<ReturnType<typeof context.infrastructureControls>> | undefined;
        const publicLimits: string[] = [],
          publicSensitivity: string[] = [];
        await measure(
          "live-infrastructure-controls",
          ["runLiveInfrastructureControls", "installed-public-SDK", "default-policy"],
          "Fresh actual Free ordinary canonical reads, known above-only refusals, final-slot contention/refused-key recovery and request-window recovery preserve bytes and confirmed cleanup; required nine-case default details are authenticated LOCAL",
          async () => {
            assert.ok(
              ["models-security", "cloud-local-portability"].every((id) =>
                results.some((row) => row.id === id && row.outcome === "pass"),
              ),
              "Actual model and canonical transfer observations are required before Free infrastructure controls",
            );
            controls = await context.infrastructureControls();
            publicLimits.push(...controls.publicControls.limitations);
            publicSensitivity.push(...controls.publicControls.sensitivity);
            return {
              ...controls.publicControls.observation,
              providerReadRequest: controls.readRequest,
            };
          },
          publicLimits,
          publicSensitivity,
        );
        const qualified = controls;
        if (qualified) {
          const limits: string[] = [],
            sensitivity: string[] = [];
          await measure(
            "live-infrastructure-observations",
            ["fresh-public-controls", "trusted-read-only-provider-observer", "active-idle-windows"],
            "Compare scoped active/idle provider request/write records with explicit quality/windows/lag; optional CPU sums and isolate-memory P99 retain unknowns, not exact absence or peaks",
            async () => {
              const evidence = await qualified.qualify(infrastructure);
              limits.push(...evidence.limitations);
              sensitivity.push(...evidence.sensitivity);
              return { ...evidence.observation, qualifiedPortOracle: evidence.oracle };
            },
            limits,
            sensitivity,
          );
        }
        const compositeLimits: string[] = [],
          compositeSensitivity: string[] = [];
        await measure(
          "infrastructure-boundaries",
          [
            "original-detailed-LOCAL-gate",
            "actual-Free-public-controls",
            "scoped-provider-comparison",
          ],
          "Authenticated detailed LOCAL observations and actual unchanged Free ordinary behavior jointly satisfy infrastructure obligations without claiming live account exhaustion",
          async () => {
            if (!qualified)
              throw new InfrastructureEvidenceUnavailable(
                "Actual Free public infrastructure controls unavailable",
              );
            const evidence = qualified.composite(identity);
            compositeLimits.push(...evidence.limitations);
            compositeSensitivity.push(...evidence.sensitivity);
            return { ...evidence.observation, qualifiedPortOracle: evidence.oracle };
          },
          compositeLimits,
          compositeSensitivity,
        );
      }
      assert.equal(
        (
          await roles.call({
            operationId: "getConfiguration",
            path: {},
            query: {},
            body: undefined,
          })
        ).version,
        deployment.publicConfigurationVersion,
        "Live target configuration changed during evidence",
      );
      // Provider recovery is LAST. All earlier observations and the shared
      // identity remain the original V0. Trusted9 separately observes V1 and
      // authenticates the explicit transition before composing its final gate.
      const recoveryContext = live;
      const ready =
        recoveryContext !== undefined && liveRecoveryReady(results, identity.deployments);
      if (recovery && recoveryContext && ready) {
        await measure(
          "platform-recovery",
          ["application-only-checkpoints", recovery.mode, "private-inherited-IPC"],
          recovery.mode === "perform"
            ? "Actual distinct same-byte provider version transition preserves the original canary/task/receipt; original public continuation and both checkpoints qualify"
            : "Authenticated original provider/run/artifact lineage and current V1 agree with fresh read-only checks of the original completed application canary",
          () =>
            recoveryContext.applicationRecovery(
              recovery,
              resolve(input.out, "application-recovery"),
            ),
          [
            "Shared row/root deployment identities remain original startup identity; parent owns fresh final provider observation and qualified transition gate composition",
            "Reset inferred from provider contract; incarnation, eviction and physical host not observed",
            "Human-approval wait before assignment; no effectful running-task, executor-host loss, separate-host or Paid backend proof",
          ],
        );
        const platform = results.find((row) => row.id === "platform-recovery");
        if (platform?.outcome === "pass")
          results.push({
            ...platform,
            id: "pi-lifecycle",
            command: [...platform.command],
            observation: {
              platformRecoveryClaimId: "platform-recovery",
              recoveryMode: recovery.mode,
              originalStartupDeploymentId: deployment.deploymentId,
            },
            oracle:
              "The actual approved controlled-recovery observation retains original durable Pi/application task, receipt, canonical event prefix and supported continuation; it does not establish executor-host loss",
          });
      } else {
        results.push({
          id: "platform-recovery",
          outcome: "unavailable",
          identity,
          command,
          observation: {
            privateRecoveryBridgeProvided: recovery !== undefined,
            precedingLiveObservationsPassed: !!ready,
          },
          oracle:
            "Actual private bridge and passing public prerequisites are required before a provider recovery operation",
          sensitivity: [],
          limitations: [
            "Missing inherited IPC/mode or failed public prerequisites cannot be replaced by an environment flag or local restart",
          ],
        });
      }
      assert.deepEqual(
        identity.deployments,
        originalDeployments,
        "Recovery cannot relabel original row/root identities",
      );
      for (const row of results) roles.assertSanitized(row);
    } finally {
      cleanup.push(...(await roles.cleanup()));
    }
  }
  if (input.mode === "live" && installed && recovery?.mode === "verify-existing") {
    const deployment = identity.deployments[0];
    assert.ok(deployment);
    const admin = process.env.FORTIPI_ADMIN_TOKEN;
    assert.ok(admin, "Trusted live coordinator admin role is required");
    const roles = new RoleContext(deployment.origin, admin);
    const surface = readOnlyReleaseSurface(roles);
    try {
      assert.ok(
        input.selectionReceipt,
        "Verify-existing requires the authenticated selection sidecar",
      );
      const selected = await readSelectionEvidenceData(
        input.selectionReceipt,
        input.out,
        deployment,
      );
      const claims = selected.originalLiveClaims;
      assert.ok(claims, "Verify-existing requires the authenticated original live claim sidecar");
      assertAuthenticatedLiveClaims(claims, releaseSet("live", [deployment]));
      for (const claim of claims) {
        if (
          claim.id === "workspace-atomicity" ||
          claim.id === "platform-recovery" ||
          claim.id === "pi-lifecycle" ||
          results.some((row) => row.id === claim.id)
        )
          continue;
        await measure(
          claim.id,
          ["authenticated-original-live-claim", "read-only-release-observer"],
          "Original live claim is authenticated and not re-executed",
          async () => ({
            authenticatedOriginalClaim: true,
            result: claim.result,
            mutatingLiveContext: false,
          }),
          ["Verify-existing does not allocate, mint, commit, admit, or call liveContext"],
        );
      }
      const ledger = selected.releaseLedger as DeviceWorkspaceLedger | undefined;
      assert.ok(ledger, "Verify-existing requires the retained device revision ledger");
      await measure(
        "workspace-atomicity",
        ["read-only-release-observer", "retained-revision-ledger"],
        "Fresh read-only observation proves the current binding, revision, fence and retained historical identities are unchanged",
        async () => {
          const before = await observeUnchangedReleaseLedger({ roles, ledger });
          for (const operation of [
            "createAgent",
            "configureAgent",
            "createWorkspace",
            "rebindWorkspace",
            "acquireWorkspaceLease",
            "beginUpload",
            "putUploadChunk",
            "validateUpload",
            "commitUpload",
            "transactWorkspace",
            "mintCredential",
            "revokeCredential",
            "rotateCredential",
            "mintConnectionTicket",
            "createConversation",
            "steerConversation",
            "forkConversation",
            "cancelTask",
            "resumeTask",
            "reconcileJob",
            "revokeExecutor",
            "createExport",
          ])
            await assert.rejects(surface.refuseMutation(operation));
          const after = await observeUnchangedReleaseLedger({ roles, ledger });
          assert.deepEqual(after, before);
          return {
            ...after,
            historicalBytesUnchanged: after.historicalBytes > 0,
            liveContextCalled: false,
          };
        },
        ["No Agent, Workspace, credential, executor, admission, or commit is created"],
      );
      await measure(
        "platform-recovery",
        ["read-only-release-observer", "authenticated-original-lineage"],
        "Authenticated original provider lineage agrees with fresh read-only checks and creates no replacement resources",
        async () => {
          const refuse = () => {
            throw new Error("mutating liveContext path refused");
          };
          const reader = {
            conversations: {
              get: (id: string) => surface.conversation(id),
              events: (id: string, query: { after?: number } = {}) =>
                surface.events(id, query.after ?? 0),
              send: refuse,
            },
            tasks: { get: (id: string) => surface.describeTask(id) },
            jobs: { get: (id: string) => surface.describeJob(id) },
            approvals: { get: (id: string) => surface.describeApproval(id) },
            workspaces: {
              get: (id: string) => surface.describeWorkspace(id),
              read: (id: string, query: { revision: string; path: string }) =>
                surface.read(id, query.revision, query.path),
            },
          };
          return {
            mode: "verify-existing" as const,
            ...(await runExistingApplicationRecovery({
              deployment,
              client: reader as never,
              bridge: recovery.bridge,
            })),
            liveContextCalled: false,
          };
        },
        ["Read-only history phase; no redeploy, allocation, mint, commit, or admission"],
      );
      const platform = results.find((row) => row.id === "platform-recovery");
      if (platform?.outcome === "pass")
        results.push({
          ...platform,
          id: "pi-lifecycle",
          command: [...platform.command],
          observation: {
            ...platform.observation,
            platformRecoveryClaimId: "platform-recovery",
            recoveryMode: "verify-existing",
            liveContextCalled: false,
          },
        });
    } finally {
      cleanup.push(...(await roles.cleanup()));
    }
  }
  if (cleanup.length)
    results.push({
      id: "ephemeral-role-cleanup",
      outcome: cleanup.every((r) => r.state === "complete") ? "pass" : "fail",
      identity,
      command,
      observation: { roles: cleanup, invocation, scenarioPorts: ["RoleContext.cleanup"] },
      oracle:
        "Every issued ephemeral role is publicly revoked; pending recipients/unknown disposition block acceptance",
      sensitivity: [],
      limitations: [],
    });
  // Every required but unobserved claim is explicit and blocking. Scenario ports
  // are added here as implemented; a partial source checkpoint never earns gate.json.
  for (const id of releaseSet(input.mode, identity.deployments))
    if (!results.some((r) => r.id === id))
      results.push({
        id,
        outcome: "unavailable",
        identity,
        command,
        observation: { requiredEvidenceObserved: false, invocation },
        oracle:
          "Approved thread10 requires actual observed behavior and its applicable sensitivity; missing rows cannot be waived",
        sensitivity: [],
        limitations: [
          "Required composed scenario/native job/live capability evidence is not yet available at this source checkpoint",
        ],
      });
  // Authentication/install belongs to trusted setup. Post-client integrity
  // reads metadata and installed bytes; it must not acquire new archive-read
  // authority or reconstruct the producer's packages on this native OS.
  let finalBegan = performance.now();
  observeLocal("installed-integrity", "enter", finalBegan);
  if (installed) await installed.verifyUnchanged();
  else assert.equal(sha256(await regularBytes(input.candidateManifest)), loaded.hash);
  observeLocal("installed-integrity", "exit", finalBegan);
  finalBegan = performance.now();
  observeLocal("checkout-integrity", "enter", finalBegan);
  assert.equal(await git("status", "--porcelain"), "", "Evidence changed frozen source");
  observeLocal("checkout-integrity", "exit", finalBegan);
  finalBegan = performance.now();
  observeLocal("producer-integrity", "enter", finalBegan);
  assert.deepEqual(await evidenceProducer(input, loaded.candidate), producer);
  observeLocal("producer-integrity", "exit", finalBegan);
  finalBegan = performance.now();
  observeLocal("write-evidence", "enter", finalBegan);
  await writeEvidence(input, loaded.candidate, identity, results);
  observeLocal("write-evidence", "exit", finalBegan);
  return results;
}
export function argumentsFor(argv: string[]): EvidenceInput {
  const [mode, ...args] = argv;
  assert.ok(
    mode === "local" || mode === "native" || mode === "live",
    "Expected local, native or live",
  );
  const values = new Map<string, string>();
  for (let i = 0; i < args.length; i += 2) {
    const key = args[i],
      value = args[i + 1];
    assert.ok(
      key &&
        ["--candidate", "--fixture", "--out", "--deployment", "--devices", "--selection"].includes(
          key,
        ) &&
        value &&
        !values.has(key),
      "Invalid or duplicate evidence argument",
    );
    values.set(key, value);
  }
  const candidateManifest = values.get("--candidate"),
    fixture = values.get("--fixture"),
    out = values.get("--out");
  assert.ok(candidateManifest && fixture && out, "Candidate, fixture and output are required");
  const devicesReceipt = values.get("--devices");
  const selectionReceipt = values.get("--selection");
  if (selectionReceipt !== undefined) {
    assert.equal(mode, "live");
    assert.ok(isAbsolute(selectionReceipt));
  }
  if (devicesReceipt !== undefined) {
    assert.equal(mode, "live", "Device receipt is live-only");
    assert.ok(isAbsolute(devicesReceipt), "Device receipt path must be absolute");
  }
  return {
    mode,
    candidateManifest: resolve(candidateManifest),
    fixture: resolve(fixture),
    out: resolve(out),
    ...(values.has("--deployment")
      ? { deploymentReceipt: resolve(values.get("--deployment")!) }
      : {}),
    ...(devicesReceipt !== undefined ? { devicesReceipt } : {}),
    ...(selectionReceipt !== undefined ? { selectionReceipt } : {}),
  };
}
if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  void Promise.resolve()
    .then(async () => {
      const input = argumentsFor(process.argv.slice(2));
      let recovery: LiveRecoveryBridge | undefined;
      let infrastructure: InfrastructureObserver | undefined;
      if (process.send && process.connected) {
        assert.equal(input.mode, "live", "Recovery bridge is live-only");
        const mode = await discoverApplicationRecoveryMode();
        recovery =
          mode === "perform"
            ? { mode, bridge: applicationRecoveryChannel("perform") }
            : { mode, bridge: applicationRecoveryChannel("verify-existing") };
        const observations = infrastructureObservationChannel();
        infrastructure = {
          // The domain consumer validates the closed, attributed result before
          // qualifying it. IPC supplies data rather than metric authority.
          read: (request) => observations.read(request),
        };
      }
      const context = await resolveCandidateReadContext(input.candidateManifest);
      return runEvidence(input, context, recovery, undefined, infrastructure);
    })
    .then((rows) => {
      process.stdout.write(
        `${JSON.stringify({
          claims: rows.length,
          passed: rows.filter((r) => r.outcome === "pass").length,
          complete: rows.length > 0 && rows.every((r) => r.outcome === "pass"),
        })}\n`,
      );
      if (!rows.length || rows.some((r) => r.outcome !== "pass")) process.exitCode = 1;
      // Reaching this callback proves runEvidence returned, not that the process exited or claims passed.
      if (process.argv[2] === "local") observeLocalEvidence("cli-return", "exit", 0);
    })
    .catch(() => {
      process.stderr.write(
        "Required evidence input/scenario/identity unavailable or invalid; no acceptance.\n",
      );
      process.exitCode = 1;
    });
}
