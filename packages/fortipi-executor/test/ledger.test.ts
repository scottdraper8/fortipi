import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { readFile, rm } from "node:fs/promises";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { defaults } from "../dist/config.js";
import { Guard, Ledger, ledgerRegistryIdentity, rootRegistry } from "../dist/ledger.js";
import { Output } from "../dist/output.js";
import { assignment, fixture } from "./fixtures/daemon.ts";

const exec = promisify(execFile);
const daemon = fileURLToPath(new URL("./fixtures/daemon.ts", import.meta.url));

test("retained snapshot keeps closed rows with their metadata across connections", async () => {
  const f = await fixture();
  try {
    const closed = await assignment("never execute the synthetic ledger row");
    const active = structuredClone(closed);
    active.identity.jobId = "retained-readback-active";
    active.identity.executionId = "retained-readback-execution";
    if (active.identity.lease.ownerKind !== "job") throw new Error("job lease fixture required");
    active.identity.lease.jobId = active.identity.jobId;
    const terminal = f.ledger.admit(closed, "retained-closed");
    f.ledger.admit(active, "retained-active");
    terminal.state = "closed";
    const mark = `cleanup_done_${closed.identity.executionId}`;
    const secondMark = `cleanup_done_${active.identity.executionId}`;
    const root = "retained-snapshot-root";
    f.ledger.transaction(() => {
      f.ledger.put(terminal);
      f.ledger.saveRecord("stages", mark, { manifestHash: "first" });
      f.ledger.pin(root, closed.identity.jobId);
    });
    assert.deepEqual(f.ledger.identities(), [active.identity]);
    const reopened = await Ledger.open(f.directory, f.ledger.ledgerId, f.ledger.limits);
    try {
      assert.deepEqual(reopened.identities(), [active.identity]);
      const publish = () =>
        f.ledger.transaction(() => {
          terminal.assignment.identity.lease.leaseVersion = 2;
          f.ledger.put(terminal);
          f.ledger.saveRecord("stages", secondMark, { manifestHash: "second" });
          f.ledger.release(root, closed.identity.jobId);
        });
      reopened.readSnapshot(() => {
        const rows = reopened.retainedJobs();
        assert.deepEqual(
          new Map(rows.map(({ assignment, state }) => [assignment.identity.jobId, state])),
          new Map([
            [closed.identity.jobId, "closed"],
            [active.identity.jobId, "pending"],
          ]),
        );
        assert.throws(publish, /database is locked/i);
        assert.deepEqual(reopened.record("stages", mark), { manifestHash: "first" });
        assert.equal(reopened.record("stages", secondMark), undefined);
        assert.equal(reopened.rootAvailable(root), false);
        assert.equal(
          reopened.get(closed.identity.jobId)?.assignment.identity.lease.leaseVersion,
          1,
        );
      });
      publish();
      reopened.readSnapshot(() => {
        assert.deepEqual(reopened.record("stages", secondMark), { manifestHash: "second" });
        assert.equal(reopened.rootAvailable(root), true);
        assert.equal(
          reopened.retainedJobs().find(({ state }) => state === "closed")?.assignment.identity.lease
            .leaseVersion,
          2,
        );
      });
      assert.deepEqual(reopened.identities(), [active.identity]);
    } finally {
      reopened.close();
    }
    const bounded = await Ledger.open(f.directory, f.ledger.ledgerId, {
      ...f.ledger.limits,
      historyRows: 1,
    });
    try {
      assert.throws(
        () => bounded.readSnapshot(() => bounded.retainedJobs()),
        /history bound exceeded/,
      );
      assert.deepEqual(bounded.identities(), [active.identity]);
    } finally {
      bounded.close();
    }
  } finally {
    await f.cleanup();
  }
});

test("FULL start intent survives abrupt process exit; reopen cannot win another start", async () => {
  const f = await fixture();
  try {
    const a = await assignment("this must never be spawned");
    await assert.rejects(
      exec(process.execPath, [daemon, "claim-crash", f.directory, JSON.stringify(a)]),
      { code: 71 },
    );
    f.ledger.recover();
    assert.equal(f.ledger.get(a.identity.jobId)?.state, "unknown");
    assert.equal(
      f.ledger.claim(a.identity.jobId, "key", "synthetic-root", a.identity.jobId),
      false,
    );
    const changed = structuredClone(a);
    changed.identity.lease.fence = "2";
    assert.throws(() => f.ledger.admit(changed, "key"), /identity conflict/);
    assert.equal(f.ledger.rootAvailable("synthetic-root"), false);
  } finally {
    await f.cleanup();
  }
});
test("actual SQLite page exhaustion rolls output back and retains the original uncertain start identity", async () => {
  const f = await fixture();
  try {
    const a = await assignment("never"),
      row = f.ledger.admit(a, "approval");
    row.decision = "allow";
    f.ledger.put(row);
    assert.equal(f.ledger.claim(a.identity.jobId, "approval", f.root.key, a.identity.jobId), true);
    const pages = f.ledger.db.prepare("PRAGMA page_count").get() as { page_count: number };
    f.ledger.db.exec(`PRAGMA max_page_count=${pages.page_count + 1}`);
    const output = new Output(f.ledger, a.identity, f.ledger.limits);
    assert.throws(() => output.append("stdout", Buffer.from("x".repeat(50000))), /full|space/i);
    assert.equal(f.ledger.get(a.identity.jobId)?.bodyHash, row.bodyHash);
    assert.equal(f.ledger.get(a.identity.jobId)?.state, "start_intent");
    assert.equal(f.ledger.outbox().length, 0);
    f.ledger.db.exec("PRAGMA max_page_count=32768");
    f.ledger.recover();
    assert.equal(f.ledger.get(a.identity.jobId)?.state, "unknown");
    assert.equal(f.ledger.claim(a.identity.jobId, "approval", f.root.key, a.identity.jobId), false);
  } finally {
    await f.cleanup();
  }
});
test("an actual interrupted SQLite write reopens with its protected hot journal and preserves committed bytes", async () => {
  const f = await fixture();
  let reopened: Ledger | undefined;
  f.ledger.db.prepare("INSERT INTO meta VALUES ('durable_canary','before')").run();
  f.ledger.close();
  try {
    await assert.rejects(exec(process.execPath, [daemon, "journal-crash", f.directory]), {
      code: 74,
    });
    reopened = await Ledger.open(f.directory, "ledger", defaults);
    assert.equal(
      (
        reopened.db.prepare("SELECT value FROM meta WHERE key='durable_canary'").get() as {
          value: string;
        }
      ).value,
      "before",
    );
  } finally {
    reopened?.close();
    await rm(f.path, { recursive: true, force: true });
  }
});
test("SQLite guards exclude another process and alternate profile ledger for the same root", async () => {
  const f = await fixture();
  let guard: Guard | undefined;
  try {
    const path = join(f.directory, "guard.sqlite");
    guard = await Guard.acquire(path);
    await assert.rejects(exec(process.execPath, [daemon, "guard", path]), (e: unknown) => {
      assert.equal((e as { stdout: string }).stdout.trim(), "locked");
      return true;
    });
    guard.close();
    guard = undefined;
    assert.equal((await exec(process.execPath, [daemon, "guard", path])).stdout.trim(), "acquired");
    const registry = join(f.path, "registry");
    const g = await rootRegistry(registry, [
      { key: f.root.key, ledgerId: "a", ledgerPath: f.directory },
    ]);
    for (const lock of g) lock.close();
    await assert.rejects(
      rootRegistry(registry, [{ key: f.root.key, ledgerId: "b", ledgerPath: f.directory }]),
      /another ledger/,
    );
  } finally {
    guard?.close();
    await f.cleanup();
  }
});
test("one winning start claim; renewable expiry is stable, changed body conflicts; lost ledger is never rebuilt", async () => {
  const f = await fixture();
  try {
    const a = await assignment("true"),
      row = f.ledger.admit(a, "key");
    row.decision = "allow";
    f.ledger.put(row);
    const renewed = structuredClone(a);
    renewed.identity.lease.expiresAt += 1000;
    renewed.identity.lease.leaseVersion++;
    assert.equal(f.ledger.admit(renewed, "key").bodyHash, row.bodyHash);
    assert.equal(f.ledger.claim(a.identity.jobId, "key", f.root.key, a.identity.jobId), true);
    assert.equal(f.ledger.claim(a.identity.jobId, "key", f.root.key, a.identity.jobId), false);
    const changed = structuredClone(a);
    changed.arguments.command = "different";
    assert.throws(() => f.ledger.admit(changed, "key"), /identity conflict/);
    assert.throws(() => f.ledger.capacity(f.ledger.limits.ledgerBytes), /capacity exhausted/);
  } finally {
    await f.cleanup();
  }
  const lost = await fixture();
  lost.ledger.close();
  await rm(join(lost.directory, "ledger.sqlite"));
  try {
    await assert.rejects(Ledger.open(lost.directory, "ledger", defaults));
    assert.match(await readFile(join(lost.directory, "identity.json"), "utf8"), /ledger/);
  } finally {
    await rm(lost.path, { recursive: true, force: true });
  }
});
test("executor generation cannot replace its durable ledger by selecting another root or profile", async () => {
  const f = await fixture();
  const registry = join(f.path, "independent-registry");
  const identity = ledgerRegistryIdentity(f.profile, f.directory, "provision");
  try {
    for (const guard of await rootRegistry(registry, [], undefined, identity)) guard.close();
    await assert.rejects(rootRegistry(registry, [], undefined, identity), /already bound/);
    for (const guard of await rootRegistry(registry, [], undefined, { ...identity, mode: "bind" }))
      guard.close();
    await assert.rejects(
      rootRegistry(
        registry,
        [
          {
            key: "different-root",
            ledgerId: "replacement",
            ledgerPath: join(f.path, "replacement"),
          },
        ],
        undefined,
        {
          ...identity,
          mode: "bind",
          ledgerId: "replacement",
          ledgerPath: join(f.path, "replacement"),
        },
      ),
      /already bound/,
    );
    for (const guard of await rootRegistry(registry, [], undefined, {
      ...identity,
      executorGeneration: identity.executorGeneration + 1,
    }))
      guard.close();
    // Registry loss must not erase its separately persisted identity sentinel.
    await rm(join(registry, "registry.sqlite"));
    await assert.rejects(rootRegistry(registry, [], undefined, { ...identity, mode: "bind" }));
  } finally {
    await f.cleanup();
  }
});

test("one-time provision retains a closed SQLite instance across reopen; missing, malformed and legacy instance metadata never regenerate", async () => {
  const f = await fixture();
  const first = f.ledger.ledgerInstanceId,
    incarnation = f.ledger.incarnation;
  let reopened: Ledger | undefined;
  try {
    assert.match(first, /^[0-9a-f-]{36}$/);
    f.ledger.close();
    reopened = await Ledger.open(f.directory, "ledger", defaults);
    assert.equal(reopened.ledgerInstanceId, first);
    assert.notEqual(reopened.incarnation, incarnation);
    const record = reopened.db
      .prepare("SELECT value FROM meta WHERE key='ledger_identity'")
      .get() as { value: string };
    for (const invalid of [
      null,
      "{}",
      JSON.stringify({ ...JSON.parse(record.value), ledgerId: "different" }),
      JSON.stringify({ ...JSON.parse(record.value), extra: true }),
      JSON.stringify({ ...JSON.parse(record.value), ledgerInstanceId: "" }),
    ]) {
      if (invalid === null)
        reopened.db.prepare("DELETE FROM meta WHERE key='ledger_identity'").run();
      else
        reopened.db
          .prepare("INSERT OR REPLACE INTO meta VALUES ('ledger_identity',?)")
          .run(invalid);
      await assert.rejects(Ledger.open(f.directory, "ledger", defaults), /ledger instance/);
      assert.equal(
        (
          reopened.db.prepare("SELECT value FROM meta WHERE key='ledger_identity'").get() as
            | { value: string }
            | undefined
        )?.value,
        invalid === null ? undefined : invalid,
      );
    }
    reopened.db
      .prepare("INSERT OR REPLACE INTO meta VALUES ('ledger_identity',?)")
      .run(record.value);
    reopened.db.exec("DROP TABLE pins");
    await assert.rejects(Ledger.open(f.directory, "ledger", defaults), /no such table/);
    reopened.close();
    await assert.rejects(Ledger.provision(f.directory, "ledger", defaults), /already provisioned/);
  } finally {
    if (reopened?.db.isOpen) reopened.close();
    if (f.ledger.db.isOpen) f.ledger.close();
    await rm(f.path, { recursive: true, force: true });
  }
});
