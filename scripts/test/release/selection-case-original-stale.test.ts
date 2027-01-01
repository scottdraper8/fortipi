import assert from "node:assert/strict";
import { writeFileSync } from "node:fs";
import { lstat, mkdtemp, readFile, realpath, rm } from "node:fs/promises";
import { registerHooks } from "node:module";
import { tmpdir } from "node:os";
import { resolve } from "node:path";
import { type TestContext, test } from "node:test";
import type { Configuration } from "../../../packages/fortipi-contract/dist/index.js";
import type { RoleContext } from "../../../tests/clients/roles.ts";
import type {
  SelectionCaseProof,
  SelectionJournal,
  SelectionOwnedAdmission,
  SelectionOwnership,
  SelectionSetupStep,
} from "../../live-selection-evidence.ts";
import { canonicalJson, type DeploymentIdentity } from "../../verify-release-gates.ts";
import {
  agentId,
  captureFile,
  caseName,
  conversationId,
  custodyFile,
  custodyKey,
  executorIds,
  logical,
  markerFile,
  operatedWire,
  ownerFile,
  ownershipInputs,
  phaseIdentity,
  revocationReceipt,
  workspaceId,
} from "./selection-case-original-stale-fixture.ts";

type Wire = Awaited<ReturnType<typeof operatedWire>>;
type Source = typeof import("../../live-selection-evidence.ts") & {
  runCase(
    input: Pick<Wire, "installed" | "workspace" | "peers" | "writer"> & {
      journal: SelectionJournal;
      name: typeof caseName;
      configuration: Configuration;
      progress(step: SelectionSetupStep): void;
      dispatchContext: "staged" | "recovery";
      originalStaleCase?: object;
    },
  ): Promise<SelectionCaseProof>;
  beginOriginalSelectionCases(
    journal: SelectionJournal,
    roles: RoleContext,
    context: "staged",
    deployment: DeploymentIdentity,
    logical: string,
  ): void;
  OriginalStaleCaseCapability: new (journal: SelectionJournal) => object;
  caseOrder(): string[];
  witnessCount(journal: SelectionJournal): number;
};

async function loadSource(schedule: "production" | "partial") {
  const url = new URL(
    `../../live-selection-evidence.ts?test=original-stale-${schedule}`,
    import.meta.url,
  );
  let augmented = false;
  const hooks = registerHooks({
    load(loaded, context, nextLoad) {
      const original = nextLoad(loaded, context);
      if (loaded !== url.href) return original;
      assert.ok(!augmented && original.format === "module-typescript" && original.source != null);
      const source =
        typeof original.source === "string"
          ? original.source
          : new TextDecoder("utf-8", { fatal: true }).decode(original.source);
      assert.ok(Buffer.byteLength(source) <= 524_288);
      const scheduleDeclaration = "const originalSelectionCaseOrder = [...selectionEvidenceCases];";
      assert.equal(source.split(scheduleDeclaration).length, 2);
      augmented = true;
      return {
        ...original,
        source: `${schedule === "partial" ? source.replace(scheduleDeclaration, 'const originalSelectionCaseOrder = ["stale-executor"];') : source}
export { runCase, beginOriginalSelectionCases, OriginalStaleCaseCapability };
export function caseOrder() { return [...originalSelectionCaseOrder]; }
export function witnessCount(journal) { return fileSelectionWriters.get(journal).originalCases.witnesses.length; }
`,
      };
    },
  });
  try {
    const source = (await import(url.href)) as Source;
    assert.ok(augmented);
    return source;
  } finally {
    hooks.deregister();
  }
}

async function fixture(
  t: TestContext,
  source: Source,
  reply: Parameters<typeof operatedWire>[1]["reply"],
  targetFault?: Parameters<typeof operatedWire>[1]["targetFault"],
  fault?: Pick<
    Parameters<typeof operatedWire>[1],
    "inspectFault" | "loseDuringCapture" | "sdkAwaitFault" | "dispatchFault"
  >,
) {
  const directory = await mkdtemp(resolve(await realpath(tmpdir()), "selection-original-stale-"));
  t.after(() => rm(directory, { recursive: true, force: true }));
  const input = await ownershipInputs();
  const owned = source.createSelectionOwnership(input, executorIds);
  const { body } = owned;
  const targetA = source.selectionTarget(body.reviewedTarget, executorIds);
  const targetB = source.selectionTarget(body.reviewedTarget, executorIds.toReversed());
  const configuration = (targetB.operator as { runtime: Configuration }).runtime;
  const a = phaseIdentity(input, (targetA.operator as { runtime: Configuration }).runtime, "a");
  const b = phaseIdentity(input, configuration, "b");
  Object.assign(body, {
    agentId,
    workspaceId,
    issuanceDeployment: b,
    nativeClosure: "running",
    setupStage: "exercise-routing",
    setupCase: null,
    setupStep: "enter-stage",
  });
  body.conversations[caseName] = conversationId;
  body.phases.push(
    { phase: "a", target: targetA, intentAt: a.checkedAt, deployment: a },
    { phase: "b", target: targetB, intentAt: b.checkedAt, deployment: b },
  );
  const wire = await operatedWire(t, {
    configuration,
    ownership: owned,
    directory,
    reply,
    ...(targetFault ? { targetFault } : {}),
    ...fault,
  });
  const journal = source.fileSelectionJournal(directory, owned, wire.roles, custodyKey);
  await journal.save();
  await wire.mintPeer(journal);
  source.beginOriginalSelectionCases(journal, wire.roles, "staged", b, logical);
  assert.equal(source.witnessCount(journal), 0);
  const capability = new source.OriginalStaleCaseCapability(journal);
  async function run(
    settings: {
      legacy?: boolean;
      journal?: SelectionJournal;
      capability?: object;
      progress?: (step: SelectionSetupStep) => void;
      dispatchContext?: "staged" | "recovery";
      configuration?: Configuration;
    } = {},
  ) {
    try {
      return await source.runCase({
        ...wire,
        journal: settings.journal ?? journal,
        name: caseName,
        configuration: settings.configuration ?? configuration,
        dispatchContext: settings.dispatchContext ?? "staged",
        ...(settings.legacy ? {} : { originalStaleCase: settings.capability ?? capability }),
        progress(step) {
          body.setupCase = caseName;
          body.setupStep = step;
          settings.progress?.(step);
        },
      });
    } catch (error) {
      throw wire.transportFailure() ?? error;
    }
  }
  async function noCapture() {
    for (const file of [markerFile, captureFile])
      await assert.rejects(lstat(resolve(directory, file)), { code: "ENOENT" });
  }
  async function assertUnknownDispatch() {
    const saved = JSON.parse(
      await readFile(resolve(directory, ownerFile), "utf8"),
    ) as SelectionOwnership;
    assert.deepEqual(saved.body.executorRevocations[0]?.receipt, revocationReceipt);
    const dispatch = saved.body.admissions.at(-1);
    assert.equal(dispatch?.turn, "dispatch");
    assert.equal(dispatch.state, "unknown");
    assert.equal(dispatch.receipt, undefined);
    return dispatch;
  }
  return {
    directory,
    owned,
    body,
    journal,
    configuration,
    wire,
    run,
    noCapture,
    assertUnknownDispatch,
  };
}

const refusal = { message: "Original stale executor case refused" };

test("unwired original stale case: one-case partial schedule and production-order control", {
  skip: process.getuid === undefined && "requires POSIX file modes",
  timeout: 45_000,
}, async (t) => {
  const production = await loadSource("production");
  const partial = await loadSource("partial");
  assert.deepEqual(production.caseOrder(), [
    "preferred-a",
    "preferred-b",
    "override-a",
    "stale-revision",
    "expired-grant",
    caseName,
  ]);
  assert.deepEqual(partial.caseOrder(), [caseName]);
  const actual = await import("../../live-selection-evidence.ts");
  assert.ok(
    !Object.hasOwn(actual, "runCase") && !Object.hasOwn(actual, "OriginalStaleCaseCapability"),
  );

  await t.test("production order rejects stale-first before case requests", async (t) => {
    const f = await fixture(t, production, "complete");
    await assert.rejects(f.run(), refusal);
    await assert.rejects(f.run({ legacy: true }), refusal);
    assert.deepEqual(f.wire.requests, ["mint-peer"]);
    assert.deepEqual(f.wire.effects, []);
    await f.noCapture();
  });

  await t.test("forged and foreign capabilities do not reserve the writer", async (t) => {
    const f = await fixture(t, partial, "complete");
    await assert.rejects(f.run({ capability: {} }), refusal);
    await assert.rejects(
      f.run({ capability: Object.create(partial.OriginalStaleCaseCapability.prototype) }),
      refusal,
    );
    const reopened = partial.fileSelectionJournal(
      f.directory,
      structuredClone(f.owned),
      f.wire.roles,
      custodyKey,
    );
    await assert.rejects(f.run({ journal: reopened }), refusal);
    const deployment = reopened.ownership.body.issuanceDeployment;
    assert.ok(deployment);
    partial.beginOriginalSelectionCases(reopened, f.wire.roles, "staged", deployment, logical);
    await assert.rejects(
      f.run({ capability: new partial.OriginalStaleCaseCapability(reopened) }),
      refusal,
    );
    assert.deepEqual(f.wire.requests, ["mint-peer"]);
    assert.deepEqual(f.wire.effects, []);
    await f.noCapture();
    await f.run();
    await f.wire.verify();
    assert.deepEqual(f.wire.effects, ["observed", "dispatch"]);
  });

  for (const fault of ["wrong-context", "wrong-configuration"] as const) {
    await t.test(`${fault} consumes the genuine writer before preflight`, async (t) => {
      const f = await fixture(t, partial, "legacy");
      await assert.rejects(
        f.run(
          fault === "wrong-context"
            ? { dispatchContext: "recovery" }
            : { configuration: { ...f.configuration, version: f.configuration.version + 1 } },
        ),
        refusal,
      );
      await assert.rejects(f.run({ legacy: true }), refusal);
      await assert.rejects(f.run(), refusal);
      await assert.rejects(
        f.run({ capability: new partial.OriginalStaleCaseCapability(f.journal) }),
        refusal,
      );
      assert.deepEqual(f.wire.requests, ["mint-peer"]);
      assert.deepEqual(f.wire.effects, []);
      await f.noCapture();
    });
  }

  for (const reply of ["complete", "pending", "legacy"] as const) {
    await t.test(`${reply}: dispatch follows the saved exact receipt`, async (t) => {
      const f = await fixture(t, partial, reply);
      const proof = await f.run({ legacy: reply === "legacy" });
      const facts = await f.wire.verify();
      assert.deepEqual(proof.intervention, {
        kind: "executor",
        target: f.body.executorRevocations[0]?.target,
        receipt: revocationReceipt,
      });
      assert.deepEqual(proof.before, f.wire.workspace);
      assert.deepEqual(proof.after, proof.before);
      assert.deepEqual(proof.inspectAdmission, facts.inspectAdmission);
      assert.deepEqual(proof.admission, facts.dispatchAdmission);
      assert.deepEqual(proof.task, facts.dispatchTask);
      assert.equal(proof.job, undefined);
      assert.equal(proof.expected.mode, "explicit");
      assert.equal(proof.calls.dispatch.result.isError, true);
      assert.deepEqual(facts.peerCalls, [...executorIds, ...executorIds, ...executorIds]);
      assert.equal(partial.witnessCount(f.journal), 1);
      assert.deepEqual(f.wire.fetchOptions, [reply !== "legacy", false]);
      assert.equal(f.wire.guardedDispatchAttempts(), reply === "legacy" ? 0 : 1);
      if (reply === "legacy") await f.noCapture();
      if (reply === "pending")
        assert.deepEqual(f.wire.observedBodies, [
          f.wire.observedBodies[0],
          f.wire.observedBodies[0],
        ]);
    });
  }

  for (const inspectFault of [
    "message",
    "task",
    "cut-before-terminal",
    "action",
    "capabilities",
  ] as const) {
    await t.test(`inspect ${inspectFault} mismatch refuses before revocation`, async (t) => {
      const f = await fixture(t, partial, "complete", undefined, { inspectFault });
      await assert.rejects(f.run(), refusal);
      assert.equal(f.wire.requests.at(-1), "artifact-1");
      assert.deepEqual(f.wire.effects, []);
      assert.equal(f.body.admissions.length, 1);
      assert.equal(f.body.setupStep, "inspect-turn");
      await f.noCapture();
    });
  }

  await t.test("stream loss during pending capture permits no replay or dispatch", async (t) => {
    const f = await fixture(t, partial, "pending", undefined, { loseDuringCapture: true });
    await assert.rejects(f.run(), refusal);
    await assert.rejects(f.run({ legacy: true }), refusal);
    assert.deepEqual(f.wire.effects, ["observed"]);
    assert.equal(f.wire.requests.at(-1), "artifact-1");
    assert.equal(f.body.admissions.length, 1);
    assert.ok(f.body.executorRevocations.every(({ receipt }) => receipt === undefined));
    assert.ok((await lstat(resolve(f.directory, markerFile))).isFile());
    await assert.rejects(lstat(resolve(f.directory, captureFile)), { code: "ENOENT" });
  });

  for (const fault of ["stream loss", "capture drift"] as const) {
    await t.test(`${fault} after the dispatch intent save prevents the wire send`, async (t) => {
      const f = await fixture(t, partial, "complete");
      const save = f.journal.save.bind(f.journal);
      const path = resolve(f.directory, captureFile);
      let injected = false;
      t.mock.method(f.journal, "save", async () => {
        await save();
        if (f.body.admissions.at(-1)?.turn === "dispatch") {
          assert.ok(!injected);
          if (fault === "stream loss") await f.wire.loseStream();
          else writeFileSync(path, "{}\n");
          injected = true;
        }
      });
      await assert.rejects(f.run(), refusal);
      assert.ok(injected);
      await assert.rejects(f.run({ legacy: true }), refusal);
      assert.deepEqual(f.wire.effects, ["observed"]);
      assert.equal(f.wire.requests.at(-1), "artifact-1");
      assert.ok((await lstat(path)).isFile());
      if (fault === "capture drift") assert.equal(await readFile(path, "utf8"), "{}\n");
      await f.assertUnknownDispatch();
    });
  }

  for (const sdkAwaitFault of ["cursor", "capture"] as const) {
    await t.test(
      `${sdkAwaitFault} drift inside SDK negotiation prevents underlying fetch`,
      async (t) => {
        const f = await fixture(t, partial, "complete", undefined, { sdkAwaitFault });
        await assert.rejects(f.run(), refusal);
        assert.ok(f.wire.sdkAwaitDrift());
        assert.equal(f.wire.guardedDispatchAttempts(), 1);
        assert.deepEqual(f.wire.effects, ["observed"]);
        assert.equal(f.wire.requests.at(-1), "artifact-1");
        await f.assertUnknownDispatch();
        await assert.rejects(f.run({ legacy: true }), refusal);
      },
    );
  }

  await t.test(
    "SDK input changed after save is refused after the admission is restored",
    async (t) => {
      const f = await fixture(t, partial, "complete", undefined, {
        sdkAwaitFault: "restore-admission",
      });
      const save = f.journal.save.bind(f.journal);
      const changedContent = "fixture: changed dispatch input";
      let original: SelectionOwnedAdmission["input"] | undefined;
      t.mock.method(f.journal, "save", async () => {
        await save();
        const row = f.body.admissions.at(-1);
        if (row?.turn !== "dispatch") return;
        assert.equal(original, undefined);
        original = row.input;
        row.input = { ...original, content: changedContent };
      });

      await assert.rejects(f.run(), (error: unknown) => {
        assert.equal(
          f.wire.requests.at(-1),
          "artifact-1",
          "changed SDK body reached underlying fetch",
        );
        assert.ok(error instanceof Error);
        assert.equal(error.message, refusal.message);
        return true;
      });
      assert.ok(original && f.wire.sdkAwaitDrift());
      assert.equal(f.wire.guardedDispatchAttempts(), 1);
      assert.equal(
        f.wire.guardedDispatchBody(),
        canonicalJson({ ...original, content: changedContent }),
      );
      assert.deepEqual(f.wire.effects, ["observed"]);
      assert.deepEqual(f.body.admissions.at(-1)?.input, original);
      assert.deepEqual((await f.assertUnknownDispatch()).input, original);
      await assert.rejects(f.run({ legacy: true }), refusal);
    },
  );

  for (const dispatchFault of ["method", "origin", "path", "body"] as const) {
    await t.test(
      `dispatch ${dispatchFault} mismatch refuses before underlying fetch`,
      async (t) => {
        const f = await fixture(t, partial, "complete", undefined, { dispatchFault });
        await assert.rejects(f.run(), refusal);
        assert.equal(f.wire.guardedDispatchAttempts(), 1);
        assert.deepEqual(f.wire.effects, ["observed"]);
        assert.equal(f.wire.requests.at(-1), "artifact-1");
        await f.assertUnknownDispatch();
      },
    );
  }

  await t.test("SDK credential refresh cannot forward a second dispatch", async (t) => {
    const f = await fixture(t, partial, "complete", undefined, {
      dispatchFault: "unauthenticated",
    });
    await assert.rejects(f.run(), refusal);
    assert.equal(f.wire.guardedDispatchAttempts(), 2);
    assert.deepEqual(f.wire.effects, ["observed", "dispatch"]);
    assert.equal(f.wire.requests.at(-1), "dispatch-send");
    await f.assertUnknownDispatch();
    await assert.rejects(f.run({ legacy: true }), refusal);
  });

  for (const fault of ["second-row", "generation", "duplicate"] as const) {
    await t.test(`${fault} context target cannot invoke either revocation transport`, async (t) => {
      const f = await fixture(t, partial, "complete", fault);
      if (fault === "duplicate") await assert.rejects(f.run());
      else await assert.rejects(f.run(), refusal);
      assert.equal(f.wire.requests.at(-1), "artifact-1");
      assert.deepEqual(f.wire.effects, []);
      assert.equal(f.body.admissions.length, 1);
      await f.noCapture();
    });
  }

  for (const file of [custodyFile, ownerFile]) {
    await t.test(`drift in ${file} is not overwritten by intervention save`, async (t) => {
      const f = await fixture(t, partial, "complete");
      const path = resolve(f.directory, file);
      await assert.rejects(
        f.run({
          progress(step) {
            if (step === "executor-intervention") writeFileSync(path, "{}\n");
          },
        }),
        refusal,
      );
      assert.equal(await readFile(path, "utf8"), "{}\n");
      assert.deepEqual(f.wire.effects, []);
      assert.equal(f.body.admissions.length, 1);
      await f.noCapture();
    });
  }

  await t.test(
    "corrupt retained capture cannot authorize the unchanged dispatch sender",
    async (t) => {
      const f = await fixture(t, partial, "complete");
      const path = resolve(f.directory, captureFile);
      await assert.rejects(
        f.run({
          progress(step) {
            if (step === "dispatch-turn") writeFileSync(path, "{}\n");
          },
        }),
      );
      assert.equal(await readFile(path, "utf8"), "{}\n");
      assert.deepEqual(f.wire.effects, ["observed"]);
      assert.equal(f.wire.requests.at(-1), "artifact-1");
      const saved = JSON.parse(await readFile(resolve(f.directory, ownerFile), "utf8"));
      assert.deepEqual(
        saved.body.admissions.map(({ turn }: { turn: string }) => turn),
        ["inspect"],
      );
      assert.deepEqual(saved.body.executorRevocations[0].receipt, revocationReceipt);
    },
  );

  for (const reply of ["lost", "invalid", "custody-drift"] as const) {
    await t.test(`${reply}: one arrival, no dispatch, fallback, or replay`, async (t) => {
      const f = await fixture(t, partial, reply);
      await assert.rejects(f.run(), refusal);
      assert.deepEqual(f.wire.effects, ["observed"]);
      assert.equal(f.wire.requests.at(-1), "artifact-1");
      assert.equal(f.body.admissions.length, 1);
      assert.ok(f.body.executorRevocations.every(({ receipt }) => receipt === undefined));
      assert.equal(partial.witnessCount(f.journal), 0);
      assert.ok((await lstat(resolve(f.directory, markerFile))).isFile());
      await assert.rejects(lstat(resolve(f.directory, captureFile)), { code: "ENOENT" });
      if (reply === "custody-drift")
        assert.equal(await readFile(resolve(f.directory, custodyFile), "utf8"), "{}\n");
      await assert.rejects(f.run(), refusal);
      await assert.rejects(f.run({ legacy: true }), refusal);
      await assert.rejects(
        f.run({ capability: new partial.OriginalStaleCaseCapability(f.journal) }),
        refusal,
      );
      assert.deepEqual(f.wire.effects, ["observed"]);
    });
  }
});
