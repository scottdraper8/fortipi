import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import fs, {
  chmod,
  link,
  lstat,
  mkdir,
  mkdtemp,
  readdir,
  readFile,
  realpath,
  rename,
  rm,
  symlink,
  writeFile,
} from "node:fs/promises";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { type TestContext, test } from "node:test";
import { canonicalJson } from "../../../packages/fortipi-contract/src/canonical-json.ts";
import {
  publishRecoveryStatusCursor,
  type RecoveryStatusAttempt,
  type ValidatedRecoveryStatusSnapshot,
} from "../../recovery-status-cursor.ts";

const digest = (bytes: string) => createHash("sha256").update(bytes).digest("hex");
const current = {
  sourceCommit: "1".repeat(40),
  candidateSha256: digest("candidate bytes"),
  scope: "fixture",
  recoveryId: "12345678-1234-8234-9234-123456789abc",
  workflowPath: ".github/workflows/deploy.yml",
  workflowId: 71,
  workflowSha256: digest("workflow bytes"),
  runId: 101,
  runAttempt: 2,
  producerJobId: 201,
  intentSha256: digest("intent bytes\n"),
} satisfies RecoveryStatusAttempt;
const phaseA = { phaseA: digest("phase A") };
const phaseF = {
  ...phaseA,
  reclaim: digest("reclaim"),
  phaseB: digest("phase B"),
  selectionPartial: digest("selection partial"),
  phaseF: digest("phase F"),
};
const selection = {
  ...phaseF,
  draft: digest("draft"),
  selectionComplete: digest("completion"),
};
const receipt = { ...selection, receipt: digest("receipt") };
const terminal = { ...receipt, terminalArtifact: digest("terminal artifact binding") };
const phaseFFiles = [
  "phase-a-checkpoint.json",
  "reclaim-checkpoint.json",
  "phase-b-checkpoint.json",
  "phase-f-checkpoint.json",
  "selection-partial.json",
];
const selectionFiles = [
  ...phaseFFiles,
  "post-cutover-recovery-draft.json",
  "selection-complete.json",
];
const receiptFiles = [...selectionFiles, "post-cutover-recovery-receipt.json"];

function snapshot(
  stage: ValidatedRecoveryStatusSnapshot["stage"] = "intent-authenticated",
  memberDigests: ValidatedRecoveryStatusSnapshot["memberDigests"] = {},
  identity: RecoveryStatusAttempt = current,
): ValidatedRecoveryStatusSnapshot {
  return { identity, stage, memberDigests };
}

async function fixture(t: TestContext) {
  const temp = await realpath(tmpdir());
  const root = await mkdtemp(join(temp, "fortipi-status-cursor-"));
  t.after(() => rm(root, { recursive: true, force: true }));
  const directory = join(root, "private");
  await mkdir(directory, { mode: 0o700 });
  for (const path of [directory, root, temp]) {
    await using handle = await fs.open(path, "r");
    await handle.sync();
  }
  // Trust the test runner's temp storage for this fixture only, not as platform qualification.
  const qualify = (path: string) => path === directory;
  const name = "current-status-cursor.json";
  return {
    root,
    directory,
    name,
    record: join(directory, name),
    pending: join(directory, ".current-status-cursor.pending"),
    lock: join(directory, ".current-status-cursor.lock"),
    qualify,
    publish: (proposed: ValidatedRecoveryStatusSnapshot, attempt = current) =>
      publishRecoveryStatusCursor(directory, attempt, proposed, qualify),
  };
}

async function versionOf(path: string) {
  const { dev, ino, mtimeNs, ctimeNs } = await lstat(path, { bigint: true });
  return { dev, ino, mtimeNs, ctimeNs, bytes: await readFile(path) };
}

function wireStatus(stage: string, checkpoints: string[]) {
  const terminal = stage === "terminal";
  // Alphabetical property order is the existing wire v1 hash oracle.
  const statusSha256 = digest(
    JSON.stringify({ checkpoints, recoveryId: current.recoveryId, stage, terminal }),
  );
  return {
    schemaVersion: 1,
    stage,
    checkpoints,
    recoveryId: current.recoveryId,
    terminal,
    statusSha256,
  };
}

test("publishes the current attempt privately through the v1 frontiers, including same-rank additions", async (t) => {
  const f = await fixture(t);
  const ladder = [
    [snapshot(), []],
    [snapshot("phase-a-provider-observed", phaseA), phaseFFiles.slice(0, 1)],
    [snapshot("reclaim-complete", { ...phaseA, reclaim: phaseF.reclaim }), phaseFFiles.slice(0, 2)],
    [
      snapshot("phase-b-provider-observed", {
        ...phaseA,
        reclaim: phaseF.reclaim,
        phaseB: phaseF.phaseB,
      }),
      phaseFFiles.slice(0, 3),
    ],
    [
      snapshot("application-selection-complete", {
        ...phaseA,
        reclaim: phaseF.reclaim,
        phaseB: phaseF.phaseB,
        selectionPartial: phaseF.selectionPartial,
      }),
      [
        "phase-a-checkpoint.json",
        "reclaim-checkpoint.json",
        "phase-b-checkpoint.json",
        "selection-partial.json",
      ],
    ],
    [snapshot("phase-f-provider-observed", phaseF), phaseFFiles],
    [
      snapshot("phase-f-provider-observed", { ...phaseF, draft: selection.draft }),
      [...phaseFFiles, "post-cutover-recovery-draft.json"],
    ],
    [snapshot("selection-complete", selection), selectionFiles],
    [snapshot("selection-complete", receipt), receiptFiles],
    [snapshot("terminal", terminal), [...receiptFiles, "artifact-terminal.json"]],
  ] as const;
  assert.deepEqual(await readdir(f.directory), []);
  for (const [i, [proposed, checkpoints]] of ladder.entries()) {
    const expected = wireStatus(proposed.stage, [...checkpoints]);
    assert.deepEqual(await f.publish(proposed), {
      outcome: i === 0 ? "initialized" : "advanced",
      status: expected,
    });
    const saved = JSON.parse(await readFile(f.record, "utf8"));
    assert.deepEqual(saved.identity, current);
    assert.deepEqual(saved.memberDigests, proposed.memberDigests);
    assert.deepEqual(saved.status, expected);
  }
  const retained = await versionOf(f.record);
  const directoryBefore = await lstat(f.directory, { bigint: true });
  const reversed = Object.fromEntries(Object.entries(terminal).reverse());
  assert.deepEqual(await f.publish(snapshot("terminal", reversed)), {
    outcome: "unchanged",
    status: wireStatus("terminal", [...receiptFiles, "artifact-terminal.json"]),
  });
  assert.deepEqual(await versionOf(f.record), retained);
  const directoryAfter = await lstat(f.directory, { bigint: true });
  assert.equal(directoryAfter.mtimeNs, directoryBefore.mtimeNs);
  assert.equal(directoryAfter.ctimeNs, directoryBefore.ctimeNs);
  assert.equal((await lstat(f.record)).mode & 0o777, 0o600);
  assert.deepEqual(await readdir(f.directory), [f.name]);
  assert.deepEqual(await readdir(f.root), ["private"]);
});

test("missing or failed trusted storage qualification refuses publication without writes", async (t) => {
  const f = await fixture(t);
  const proposed = snapshot();
  const args = [f.directory, current, proposed] as const;
  const before = await lstat(f.directory, { bigint: true });
  const required = /Trusted cursor storage qualification required/;
  const refused = /Cursor storage qualification failed/;
  const failure = new Error("Storage qualification unavailable");
  const serialized = JSON.parse('{"qualified":true}');
  await assert.rejects(Reflect.apply(publishRecoveryStatusCursor, undefined, args), required);
  await assert.rejects(publishRecoveryStatusCursor(...args, serialized), required);
  await assert.rejects(
    publishRecoveryStatusCursor(...args, () => serialized),
    refused,
  );
  await assert.rejects(
    publishRecoveryStatusCursor(...args, async (path) => {
      assert.equal(path, f.directory);
      assert.deepEqual(await readdir(path), []);
      return false;
    }),
    refused,
  );
  await assert.rejects(
    publishRecoveryStatusCursor(...args, () => Promise.reject(failure)),
    failure,
  );
  assert.deepEqual(await readdir(f.directory), []);
  const after = await lstat(f.directory, { bigint: true });
  assert.equal(after.mtimeNs, before.mtimeNs);
  assert.equal(after.ctimeNs, before.ctimeNs);

  await f.publish(proposed);
  const retained = await versionOf(f.record);
  await assert.rejects(
    publishRecoveryStatusCursor(...args, () => false),
    refused,
  );
  assert.deepEqual(await versionOf(f.record), retained);
  assert.deepEqual(await readdir(f.directory), [f.name]);
});

test("requires every current identity field even at absence; an identical v1 projection grants no authority", async (t) => {
  const f = await fixture(t);
  const changes = {
    sourceCommit: "2".repeat(40),
    candidateSha256: digest("other candidate"),
    scope: "other-scope",
    recoveryId: "abcdef12-1234-8234-9234-123456789abc",
    workflowPath: ".github/workflows/verify.yml",
    workflowId: 72,
    workflowSha256: digest("other workflow"),
    runId: 102,
    runAttempt: 1,
    producerJobId: 202,
    intentSha256: digest("intent bytes"),
  } satisfies RecoveryStatusAttempt;
  const otherIdentities = Object.entries(changes).map(
    ([key, value]) => [key, { ...current, [key]: value }] as const,
  );
  for (const [key, identity] of otherIdentities) {
    await assert.rejects(
      f.publish(snapshot("intent-authenticated", {}, identity)),
      /Snapshot is not from the current attempt/,
      key,
    );
  }
  assert.deepEqual(await readdir(f.directory), []);
  await f.publish(snapshot());
  const retained = await versionOf(f.record);
  for (const [key, identity] of otherIdentities) {
    await assert.rejects(
      f.publish(snapshot("intent-authenticated", {}, identity), identity),
      /Retained cursor is not from the current attempt/,
      key,
    );
  }
  assert.deepEqual(await versionOf(f.record), retained);
  assert.deepEqual(await readdir(f.directory), [f.name]);
});

test("monotonic checks refuse stage regression, member removal, enrichment and a claimed stage", async (t) => {
  const f = await fixture(t);
  const withDraft = { ...phaseF, draft: selection.draft };
  const withUnknownMember = { ...withDraft, "extra.json": digest("untrusted filename") };
  await f.publish(snapshot("phase-f-provider-observed", withDraft));
  const retained = await versionOf(f.record);
  const cases = [
    [snapshot("phase-a-provider-observed", phaseA), /stage regression/],
    [snapshot("phase-f-provider-observed", phaseF), /removed a prior member/],
    [
      snapshot("selection-complete", { ...selection, draft: digest("bound draft") }),
      /changed a prior member digest/,
    ],
    [snapshot("selection-complete", withDraft), /stage disagrees/],
    [snapshot("terminal", receipt), /stage disagrees/],
    [
      snapshot("phase-f-provider-observed", { ...withDraft, phaseF: "not-a-digest" }),
      /Invalid cursor member digest/,
    ],
    [snapshot("phase-f-provider-observed", withUnknownMember), /Invalid cursor member digest/],
  ] as const;
  for (const [proposed, error] of cases) {
    await assert.rejects(f.publish(proposed), error);
    assert.deepEqual(await versionOf(f.record), retained);
    assert.deepEqual(await readdir(f.directory), [f.name]);
  }
  await f.publish(snapshot("terminal", terminal));
  const finished = await versionOf(f.record);
  await assert.rejects(f.publish(snapshot("selection-complete", receipt)), /terminal demotion/);
  assert.deepEqual(await versionOf(f.record), finished);
});

test("read rejects noncanonical, torn, oversized and projection-inconsistent private bytes", async (t) => {
  const f = await fixture(t);
  await f.publish(snapshot("phase-f-provider-observed", phaseF));
  const text = await readFile(f.record, "utf8");
  const parsed = JSON.parse(text);
  const { cursorSha256: _, ...payload } = parsed;
  function rehash(value: unknown) {
    return `${canonicalJson({ ...(value as typeof payload), cursorSha256: digest(canonicalJson(value)) })}\n`;
  }
  const wrongProjection = wireStatus("phase-a-provider-observed", phaseFFiles.slice(0, 1));
  const publicMarker = wireStatus("phase-f-provider-observed", phaseFFiles);
  const corruptions = [
    [`${canonicalJson(publicMarker)}\n`, /Invalid cursor object/],
    [` ${text}`, /Noncanonical/],
    [`{"schemaVersion":1,${text.slice(1)}`, /Noncanonical/],
    [text.slice(0, -8), /Malformed/],
    [
      `${canonicalJson({ ...parsed, memberDigests: { ...phaseF, phaseF: digest("bit drift") } })}\n`,
      /Noncanonical/,
    ],
    [rehash({ ...payload, status: wrongProjection }), /inconsistent/],
    [" ".repeat(16_385), /Unsafe cursor record/],
  ] as const;
  for (const [bytes, error] of corruptions) {
    await writeFile(f.record, bytes);
    const before = await versionOf(f.record);
    await assert.rejects(f.publish(snapshot("phase-f-provider-observed", phaseF)), error);
    assert.deepEqual(await versionOf(f.record), before);
    assert.deepEqual(await readdir(f.directory), [f.name]);
  }
});

test("refuses unsafe canonical paths, parents and cursor entries without following them", async (t) => {
  const f = await fixture(t);
  const alias = join(f.root, "alias");
  await symlink(f.directory, alias);
  const nested = join(f.directory, "nested");
  await mkdir(nested, { mode: 0o700 });
  const publishAt = (directory: string) =>
    publishRecoveryStatusCursor(directory, current, snapshot(), f.qualify);
  await assert.rejects(publishAt("private"), /canonical absolute directory/);
  await assert.rejects(publishAt(`${f.directory}/../private`), /canonical absolute directory/);
  await assert.rejects(publishAt(join(alias, "nested")), /Unprotected cursor ancestry/);
  await chmod(f.root, 0o770);
  await assert.rejects(f.publish(snapshot()), /Unprotected cursor ancestry/);
  await chmod(f.root, 0o700);
  await chmod(f.directory, 0o750);
  await assert.rejects(f.publish(snapshot()), /directory must be private/);
  await chmod(f.directory, 0o700);
  const target = join(f.root, "outside");
  await symlink(target, f.record);
  await assert.rejects(f.publish(snapshot()), /Unsafe cursor record/);
  assert.ok((await lstat(f.record)).isSymbolicLink());
  await assert.rejects(lstat(target), { code: "ENOENT" });
  await writeFile(target, "outside", { mode: 0o600 });
  await assert.rejects(f.publish(snapshot()), /Unsafe cursor record/);
  await rm(f.record);
  await link(target, f.record);
  await assert.rejects(f.publish(snapshot()), /Unsafe cursor record/);
  assert.equal(await readFile(target, "utf8"), "outside");
  await rm(f.record);
  await f.publish(snapshot());
  await chmod(f.record, 0o640);
  await assert.rejects(f.publish(snapshot()), /Unsafe cursor record/);
  assert.deepEqual((await readdir(f.directory)).sort(), [f.name, "nested"].sort());
});

function interceptRename(t: TestContext, substitute: typeof rename) {
  const replacement = t.mock.method(fs, "rename", substitute);
  syncBuiltinESMExports();
  return () => {
    replacement.mock.restore();
    syncBuiltinESMExports();
  };
}

test("a competing publisher cannot observe success or modify the cursor while installation is fenced", async (t) => {
  const f = await fixture(t);
  await f.publish(snapshot());
  const before = await versionOf(f.record);
  const entered = Promise.withResolvers<void>();
  const proceed = Promise.withResolvers<void>();
  const install = rename;
  const restore = interceptRename(t, async (from, to) => {
    assert.equal(from, f.pending);
    assert.equal(to, f.record);
    entered.resolve();
    await proceed.promise;
    await install(from, to);
  });
  const publishing = f.publish(snapshot("phase-a-provider-observed", phaseA));
  try {
    await Promise.race([
      entered.promise,
      publishing.then(() => assert.fail("Installation was not intercepted")),
    ]);
    assert.deepEqual(await versionOf(f.record), before);
    await assert.rejects(f.publish(snapshot()), /Cursor publication is fenced/);
    await assert.rejects(
      f.publish(snapshot("phase-f-provider-observed", phaseF)),
      /Cursor publication is fenced/,
    );
    assert.deepEqual(await versionOf(f.record), before);
  } finally {
    proceed.resolve();
    try {
      assert.equal((await publishing).outcome, "advanced");
    } finally {
      restore();
    }
  }
  assert.deepEqual(await readdir(f.directory), [f.name]);
});

test("exclusive acquisition cannot replace a lock created after the idle observation", async (t) => {
  const f = await fixture(t);
  await f.publish(snapshot());
  const before = await versionOf(f.record);
  const nativeOpen = fs.open;
  const replacement = t.mock.method(fs, "open", async (...args: Parameters<typeof fs.open>) => {
    if (args[0] === f.lock) {
      const competingLock = await nativeOpen(f.lock, "wx", 0o600);
      try {
        await competingLock.writeFile("competing writer");
      } finally {
        await competingLock.close();
      }
    }
    return nativeOpen(...args);
  });
  syncBuiltinESMExports();
  try {
    await assert.rejects(f.publish(snapshot("phase-a-provider-observed", phaseA)), {
      code: "EEXIST",
    });
  } finally {
    replacement.mock.restore();
    syncBuiltinESMExports();
  }
  assert.equal(await readFile(f.lock, "utf8"), "competing writer");
  assert.deepEqual(await versionOf(f.record), before);
  await assert.rejects(lstat(f.pending), { code: "ENOENT" });
});

test("interrupted installation before rename fences retries", async (t) => {
  const f = await fixture(t);
  await f.publish(snapshot());
  const before = await versionOf(f.record);
  const restore = interceptRename(t, async (from, to) => {
    assert.equal(from, f.pending);
    assert.equal(to, f.record);
    throw new Error("Injected installation interruption");
  });
  const next = snapshot("phase-a-provider-observed", phaseA);
  try {
    await assert.rejects(f.publish(next), /Injected installation interruption/);
  } finally {
    restore();
  }
  assert.deepEqual(await versionOf(f.record), before);
  assert.deepEqual(JSON.parse(await readFile(f.pending, "utf8")).memberDigests, phaseA);
  assert.equal((await lstat(f.lock)).mode & 0o777, 0o600);
  await assert.rejects(f.publish(next), /Cursor publication is fenced/);
  await assert.rejects(
    f.publish(snapshot("phase-f-provider-observed", phaseF)),
    /Cursor publication is fenced/,
  );
  await rm(f.lock);
  await assert.rejects(f.publish(next), /fenced by a staging entry/);
  assert.deepEqual(await versionOf(f.record), before);
});

test("syncs the fence before staging and refuses retries after a failed post-rename directory sync", async (t) => {
  const f = await fixture(t);
  const next = snapshot("phase-a-provider-observed", phaseA);
  const trace: string[] = [];
  const beforeInstall = [
    "synced lock",
    "synced directory",
    "opening staging",
    "writing staging",
    "synced staging",
  ];
  let failInstallSync = false;
  const nativeOpen = fs.open;
  const replacement = t.mock.method(fs, "open", async (...args: Parameters<typeof fs.open>) => {
    const [path] = args;
    if (path === f.pending) trace.push("opening staging");
    const handle = await nativeOpen(...args);
    if (path === f.pending) {
      const write = handle.writeFile.bind(handle);
      t.mock.method(handle, "writeFile", (...args: Parameters<typeof write>) => {
        trace.push("writing staging");
        return write(...args);
      });
    }
    if (path === f.directory || path === f.lock || path === f.pending) {
      const nativeSync = handle.sync.bind(handle);
      let directorySyncs = 0;
      t.mock.method(handle, "sync", async () => {
        if (path === f.directory && ++directorySyncs === 2) {
          trace.push("syncing installation");
          if (failInstallSync) {
            // Rename has installed the staged inode. Fail on the real FileHandle.sync surface.
            assert.deepEqual(JSON.parse(await readFile(f.record, "utf8")).memberDigests, phaseA);
            await assert.rejects(lstat(f.pending), { code: "ENOENT" });
            await handle.close();
          }
          await nativeSync();
          trace.push("synced installation");
          return;
        }
        await nativeSync();
        const entry = path === f.directory ? "directory" : path === f.lock ? "lock" : "staging";
        trace.push(`synced ${entry}`);
      });
    }
    return handle;
  });
  syncBuiltinESMExports();
  try {
    assert.deepEqual(await f.publish(snapshot()), {
      outcome: "initialized",
      status: wireStatus("intent-authenticated", []),
    });
    assert.deepEqual(trace, [...beforeInstall, "syncing installation", "synced installation"]);
    assert.deepEqual(await readdir(f.directory), [f.name]);
    trace.length = 0;
    failInstallSync = true;
    await assert.rejects(f.publish(next), { code: "EBADF" });
    assert.deepEqual(trace, [...beforeInstall, "syncing installation"]);
  } finally {
    replacement.mock.restore();
    syncBuiltinESMExports();
  }
  const after = await versionOf(f.record);
  assert.deepEqual(
    JSON.parse(after.bytes.toString()).status,
    wireStatus(next.stage, phaseFFiles.slice(0, 1)),
  );
  assert.equal((await lstat(f.lock)).mode & 0o777, 0o600);
  await assert.rejects(f.publish(next), /fenced by a lock/);
  await assert.rejects(
    f.publish(snapshot("phase-f-provider-observed", phaseF)),
    /fenced by a lock/,
  );
  assert.deepEqual(await versionOf(f.record), after);
  assert.deepEqual((await readdir(f.directory)).sort(), [".current-status-cursor.lock", f.name]);
});
