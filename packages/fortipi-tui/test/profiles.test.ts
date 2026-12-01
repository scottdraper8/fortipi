import assert from "node:assert/strict";
import { execFile, spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { writeSync } from "node:fs";
import {
  chmod,
  lstat,
  mkdtemp,
  readFile,
  realpath,
  rename,
  rm,
  symlink,
  unlink,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import { promisify, types } from "node:util";
import {
  applicationCredential,
  loadProfiles,
  openTreeStateStore,
  type Profile,
  type Profiles,
  saveProfiles,
  type TreeRecoveryState,
} from "fortipi-tui";
import {
  checkProtected,
  protectDirectory,
  windowsAclHelper,
  writeProtected,
} from "../dist/credentials.js";

void test("the actual TUI bin selects a private profiles file with default-home access denied", async () => {
  const directory = await mkdtemp(join(tmpdir(), "fortipi-profile-bin-"));
  const root = fileURLToPath(new URL("../../../", import.meta.url));
  const bin = resolve(root, "packages/fortipi-tui/dist/bin.js");
  try {
    const helper = windowsAclHelper("C:\\Windows", "C:\\Users\\FortiPi");
    assert.equal(
      helper.executable,
      "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
    );
    assert.equal(
      helper.env.PATH,
      "C:\\Windows\\System32;C:\\Windows;C:\\Windows\\System32\\WindowsPowerShell\\v1.0",
    );
    assert.equal(
      helper.env.PSModulePath,
      "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\Modules",
    );
    for (const systemRoot of ["", ".", "Windows", "C:Windows", "C:\\fake", "\\\\server\\Windows"])
      assert.throws(() => windowsAclHelper(systemRoot, "C:\\Users\\FortiPi"), {
        code: "unsafe_credential_permissions",
      });
    assert.throws(() => windowsAclHelper("C:\\Windows", "relative"), {
      code: "unsafe_credential_permissions",
    });
    await protectDirectory(directory);
    const path = join(directory, "profiles.json");
    await saveProfiles(
      {
        version: 1,
        profiles: [
          {
            name: "private",
            endpoint: "https://example.test",
            credentialFile: join(directory, "unused-client.json"),
          },
        ],
      },
      path,
    );
    const run = async (args: string[]) =>
      promisify(execFile)(
        process.execPath,
        [
          "--permission",
          `--allow-fs-read=${root}`,
          `--allow-fs-read=${directory}`,
          // Existing Windows ACL checks invoke a fixed PowerShell -NoProfile helper.
          ...(process.platform === "win32" ? ["--allow-child-process"] : []),
          bin,
          ...args,
        ],
        {
          cwd: directory,
          env: {
            PATH: process.env.PATH,
            ...(process.env.SystemRoot ? { SystemRoot: process.env.SystemRoot } : {}),
          },
          timeout: 15000,
          maxBuffer: 65536,
        },
      ).then(
        () => assert.fail("Noninteractive TUI unexpectedly succeeded"),
        (error: { code: number; stderr: string }) => {
          assert.equal(error.code, 1);
          return error.stderr;
        },
      );
    // The normal path is outside the explicit filesystem grants; it cannot read user profiles.
    assert.match(await run([]), /invalid_profiles/);
    assert.match(
      await run(["--profiles-file", path, "--profile", "private"]),
      /interactive_terminal_required/,
    );
    for (const args of [
      ["--profiles-file"],
      ["--profiles-file", "relative.json"],
      ["--profiles-file", path, "--profiles-file", path],
    ])
      assert.match(await run(args), /invalid_arguments/);
    if (process.platform !== "win32") {
      await chmod(path, 0o644);
      assert.match(await run(["--profiles-file", path]), /invalid_profiles/);
    }
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

const sharedPhases = [
  "profile-guards",
  "win-acl",
  "shared-open",
  "actors-ready",
  "row-contracts",
  "selection",
  "hold",
  "busy",
  "journal-negative",
  "kill",
  "commit-kill",
  "reopen-bounds",
  "stop",
  "close-stores",
  "missing-corrupt",
  "cleanup",
  "done",
] as const;
type SharedProgress = (
  phase: (typeof sharedPhases)[number],
  event: "enter" | "exit",
  actor?: "a" | "b" | "c" | null,
) => void;

/** Real SQLite/OS processes; synthetic metadata, no backend/credential loading. */
async function sharedRecoveryOracle(
  directory: string,
  legacy: TreeRecoveryState,
  progress: SharedProgress,
) {
  progress("shared-open", "enter");
  const outerDirectory = directory;
  if (process.platform === "win32") {
    const parent = join(directory, "MiXeD-Recovery");
    await protectDirectory(parent);
    await protectDirectory(join(parent, "private"));
    directory = join(directory, "MIXED-RECOVERY", "private");
    const canonical = await realpath(directory),
      aliasInfo = await lstat(directory),
      canonicalInfo = await lstat(canonical);
    assert.notEqual(canonical, resolve(directory), "Exercise a genuine Windows spelling alias");
    assert.equal(aliasInfo.dev, canonicalInfo.dev);
    assert.equal(aliasInfo.ino, canonicalInfo.ino);
  }
  const path = join(directory, "shared-profiles.json");
  const profile: Profile = {
    name: "local",
    endpoint: legacy.origin,
    credentialFile: join(directory, "unused-client.json"),
    treeState: [legacy],
  };
  const { treeState: _legacy, ...plainProfile } = profile;
  const other: Profile = { ...plainProfile, name: "other" };
  await saveProfiles({ version: 1, profiles: [profile, other] }, path);
  const originalJson = await readFile(path, "utf8");
  const observer = await openTreeStateStore(path, profile),
    otherObserver = await openTreeStateStore(path, other);
  progress("shared-open", "exit");
  const actors: ReturnType<typeof sharedProcess>[] = [];
  const start = async (actor: "a" | "b" | "c") => {
    const child = sharedProcess(path, "local", actor, progress);
    actors.push(child);
    progress("actors-ready", "enter", actor);
    await child.ready;
    progress("actors-ready", "exit", actor);
    return child;
  };
  const record = (
    requestId: string,
    status: TreeRecoveryState["pending"][number]["status"] = "pending",
  ) => ({
    ...legacy.pending[0]!,
    requestId,
    digest: createHash("sha256").update(requestId).digest("hex"),
    status,
  });
  const state = (...pending: TreeRecoveryState["pending"]) => ({
    ...structuredClone(legacy),
    pending,
  });
  try {
    const a = await start("a"),
      b = await start("b");
    const left = record("writer_A"),
      right = record("writer_B");
    progress("row-contracts", "enter");
    await Promise.all([a.command("read"), b.command("read")]);
    await a.command("write", { state: state(left), beforeSend: left.requestId });
    await b.command("write", { state: state(right), beforeSend: right.requestId });
    const snapshot = (await observer.read())[0]!;
    assert.deepEqual(
      snapshot.pending.map((p) => p.requestId).sort(),
      [legacy.pending[0]!.requestId, "writer_A", "writer_B"].sort(),
    );
    await Promise.all([a.command("read"), b.command("read")]);
    const accepted = {
      ...left,
      status: "accepted" as const,
      receipt: { operationId: "ack_A", nodeId: left.nodeId, state: "open" as const, taskId: null },
    };
    await a.command("write", { state: state(accepted) });
    await b.command("write", { state: state({ ...left, status: "uncertain" }) });
    assert.deepEqual(
      (await observer.read())[0]!.pending.find((p) => p.requestId === left.requestId),
      accepted,
      "Stale uncertainty cannot replace another process's committed ACK",
    );
    await a.command("forget", {
      state: state(accepted),
      requestId: left.requestId,
      digest: left.digest,
    });
    await b.command("write", { state: state(left, right) });
    assert(
      !(await observer.read())[0]!.pending.some((p) => p.requestId === left.requestId),
      "A stale snapshot cannot resurrect explicit forget",
    );
    await assert.rejects(b.command("write", { state: state(left), beforeSend: left.requestId }), {
      code: "tree_intent_forgotten",
    });
    const legitimate = record("legitimate_after_refusal");
    await b.command("write", { state: state(legitimate), beforeSend: legitimate.requestId });
    assert(
      (await observer.read())[0]!.pending.some((p) => p.requestId === legitimate.requestId),
      "Legitimate other-row work survives a refused stale send",
    );
    await assert.rejects(
      b.command("write", {
        state: state({ ...right, nodeId: "forged_node" }),
        beforeSend: right.requestId,
      }),
      { code: "tree_state_conflict" },
    );
    await Promise.all([a.command("read"), b.command("read")]);
    await a.command("write", { state: state({ ...right, status: "uncertain" }) });
    await assert.rejects(b.command("write", { state: state({ ...right, status: "denied" }) }), {
      code: "tree_state_conflict",
    });
    assert.equal(
      (await observer.read())[0]!.pending.find((p) => p.requestId === right.requestId)?.status,
      "uncertain",
    );
    progress("row-contracts", "exit");
    progress("selection", "enter");
    await observer.select({ agentId: "stable_selection" });
    await otherObserver.select({ agentId: "other_selection" });
    await a.command("select", { selection: { agentId: "from_A" } });
    await b.command("select", { selection: { agentId: "from_B" } });
    assert.deepEqual(await observer.selection(), { agentId: "from_B" });
    assert.deepEqual(await otherObserver.selection(), { agentId: "other_selection" });
    assert.equal(
      await readFile(path, "utf8"),
      originalJson,
      "Writes/exits never replace cached profile configuration",
    );
    progress("selection", "exit");
    progress("hold", "enter", "a");
    await a.command("hold");
    progress("hold", "exit", "a");
    progress("busy", "enter");
    await assert.rejects(observer.select({ agentId: "must_not_commit" }), (error: unknown) => {
      const fields: Record<string, unknown> = Object.create(null);
      try {
        if (error && typeof error === "object" && !types.isProxy(error)) {
          for (const key of [
            "code",
            "treeStatePhase",
            "treeStateCheck",
            "treeStateJournalExitCode",
            "treeStateJournalKilled",
            "treeStateJournalStage",
          ]) {
            const descriptor = Object.getOwnPropertyDescriptor(error, key);
            if (descriptor && "value" in descriptor) fields[key] = descriptor.value;
          }
        }
      } catch {}
      try {
        // Keep all three original exact-value oracles. Boolean assertions never
        // render an unexpected error property or invoke its coercion hooks.
        assert.equal(fields.code === "tree_state_unavailable", true, "Expected closed store error");
        assert.equal(fields.treeStatePhase === "sql", true, "The held writer must reach SQL");
        assert.equal(fields.treeStateCheck === null, true, "No protection check may block SQL");
      } catch (verdict) {
        try {
          const closed = (value: unknown, allowed: readonly string[]) =>
              allowed.find((candidate) => candidate === value) ?? null,
            exit = fields.treeStateJournalExitCode,
            killed = fields.treeStateJournalKilled,
            line = `${JSON.stringify({
              diagnostic: "tui-shared-journal-failure",
              code: closed(fields.code, [
                "tree_state_unavailable",
                "unsafe_credential_file",
                "unsafe_credential_permissions",
              ]),
              phase: closed(fields.treeStatePhase, [
                "protection-before",
                "sql",
                "protection-after",
              ]),
              check: closed(fields.treeStateCheck, ["files", "identity", "journal", "wal-shm"]),
              childExit:
                typeof exit === "number" && Number.isSafeInteger(exit) && exit >= 0 && exit <= 255
                  ? exit
                  : null,
              childKilled: typeof killed === "boolean" ? killed : null,
              childStage: closed(fields.treeStateJournalStage, [
                "walk",
                "identity",
                "entry",
                "acl",
                "owner",
                "rules",
                "rights",
                "protect",
              ]),
            })}\n`;
          if (Buffer.byteLength(line, "utf8") <= 512) writeSync(2, line);
        } catch {}
        throw verdict;
      }
      return true;
    });
    progress("busy", "exit");
    if (process.platform === "win32") {
      const journalFailure = (error: unknown, stage: "walk" | "rules") => {
        const value = error as {
          code?: unknown;
          treeStatePhase?: unknown;
          treeStateCheck?: unknown;
          treeStateJournalExitCode?: unknown;
          treeStateJournalKilled?: unknown;
          treeStateJournalStage?: unknown;
        };
        assert.equal(value.code, "tree_state_unavailable");
        assert.equal(value.treeStateJournalStage, stage);
        assert(
          value.treeStateJournalExitCode === null ||
            (typeof value.treeStateJournalExitCode === "number" &&
              Number.isSafeInteger(value.treeStateJournalExitCode) &&
              value.treeStateJournalExitCode >= 0 &&
              value.treeStateJournalExitCode <= 255),
          "Only an actual bounded child exit code or null is retained",
        );
        assert(
          value.treeStateJournalKilled === null ||
            typeof value.treeStateJournalKilled === "boolean",
          "Killed is a child scalar, not evidence of a timeout",
        );
        return value;
      };
      const junction = join(outerDirectory, "recovery-intermediate-junction");
      progress("journal-negative", "enter");
      await symlink(await realpath(dirname(directory)), junction, "junction");
      try {
        await assert.rejects(
          openTreeStateStore(join(junction, "private", "shared-profiles.json"), profile),
          (error: unknown) => {
            const value = journalFailure(error, "walk");
            assert.equal(
              value.treeStatePhase,
              undefined,
              "Reject the reparse path before opening SQLite",
            );
            return true;
          },
        );
        await checkProtected(`${path}.tree-state.sqlite-journal`);
      } finally {
        await unlink(junction);
      }
      const journalAcl = async (operation: "add" | "check" | "remove") => {
        const helper = windowsAclHelper();
        const pending = promisify(execFile)(
          helper.executable,
          [
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "$ErrorActionPreference='Stop';$p=$env:FORTIPI_ACL_TARGET;" +
              "$a=[IO.File]::GetAccessControl($p);$sid=[Security.Principal.SecurityIdentifier]::new('S-1-1-0');" +
              "$r=[Security.AccessControl.FileSystemAccessRule]::new($sid,'Read','Allow');" +
              "if($env:FORTIPI_ACL_OPERATION -eq 'add'){$a.AddAccessRule($r)}" +
              "elseif($env:FORTIPI_ACL_OPERATION -eq 'remove'){$a.RemoveAccessRuleSpecific($r)}" +
              "else{$found=$false;$read=[int64][Security.AccessControl.FileSystemRights]::Read;foreach($x in $a.GetAccessRules($true,$true,[Security.Principal.SecurityIdentifier])){if($x.IdentityReference.Value -eq 'S-1-1-0' -and $x.AccessControlType -eq 'Allow' -and ([int64]$x.FileSystemRights -band $read) -eq $read){$found=$true}};if(!$found){throw 'lost-broad-rule'};exit};" +
              "[IO.File]::SetAccessControl($p,$a)",
          ],
          {
            env: {
              ...helper.env,
              FORTIPI_ACL_TARGET: `${path}.tree-state.sqlite-journal`,
              FORTIPI_ACL_OPERATION: operation,
            },
            windowsHide: true,
            timeout: 3000,
            maxBuffer: 4096,
          },
        );
        pending.child.stdin?.on("error", () => undefined);
        pending.child.stdin?.end();
        await pending;
      };
      await journalAcl("add");
      try {
        await assert.rejects(observer.selection(), (error: unknown) => {
          const value = journalFailure(error, "rules");
          assert.equal(value.treeStatePhase, "protection-before");
          assert.equal(value.treeStateCheck, "journal");
          return true;
        });
        await journalAcl("check");
      } finally {
        await journalAcl("remove");
      }
      progress("journal-negative", "exit");
    }
    await a.kill();
    assert.deepEqual(
      await observer.selection(),
      { agentId: "from_B" },
      "Killed uncommitted SQLite transaction rolls back",
    );
    progress("commit-kill", "enter", "c");
    const c = await start("c"),
      survives = record("commit_before_wire");
    await c.command("commit-and-hold", { state: state(survives), beforeSend: survives.requestId });
    await c.kill();
    assert.deepEqual(
      (await observer.read())[0]!.pending.find((p) => p.requestId === survives.requestId),
      survives,
      "Commit survives writer death before wire",
    );
    progress("commit-kill", "exit", "c");
    progress("reopen-bounds", "enter");
    const old = legacy.pending[0]!;
    await observer.forget(legacy, old.requestId, old.digest);
    await saveProfiles({ version: 1, profiles: [profile, other] }, path);
    const reopened = await openTreeStateStore(path, profile);
    try {
      assert(!(await reopened.read())[0]!.pending.some((p) => p.requestId === old.requestId));
    } finally {
      await reopened.close();
    }
    const filled = Array.from({ length: 32 }, (_, n) => record(`bounded_${n}`));
    const bounded = { ...legacy, principalId: "bounded_principal", pending: filled };
    await observer.write(bounded);
    await assert.rejects(
      observer.write({ ...bounded, pending: [record("over_capacity")] }, "over_capacity"),
      { code: "tree_intent_tracking_full" },
    );
    assert.equal(
      (await observer.read()).find((s) => s.principalId === "bounded_principal")!.pending.length,
      32,
    );
    progress("reopen-bounds", "exit");
  } finally {
    progress("stop", "enter");
    await Promise.allSettled(actors.map((a) => a.stop()));
    progress("stop", "exit");
    progress("close-stores", "enter");
    await observer.close();
    await otherObserver.close();
    progress("close-stores", "exit");
  }
  progress("missing-corrupt", "enter");
  const database = `${path}.tree-state.sqlite`,
    withheld = `${database}.withheld`;
  await rename(database, withheld);
  try {
    await assert.rejects(openTreeStateStore(path, profile), { code: "tree_state_unavailable" });
    await assert.rejects(lstat(database), { code: "ENOENT" });
  } finally {
    await rename(withheld, database);
  }
  const bytes = await readFile(database);
  try {
    await writeFile(database, "not a SQLite database");
    await assert.rejects(openTreeStateStore(path, profile), { code: "tree_state_unavailable" });
  } finally {
    await writeFile(database, bytes);
  }
  if (process.platform !== "win32") {
    await chmod(database, 0o644);
    try {
      await assert.rejects(openTreeStateStore(path, profile));
    } finally {
      await chmod(database, 0o600);
    }
  }
  progress("missing-corrupt", "exit");
}

function sharedProcess(
  path: string,
  name: string,
  actor: "a" | "b" | "c",
  progress: SharedProgress,
) {
  const program = String.raw`
import {DatabaseSync} from 'node:sqlite';
const api=await import(process.argv[3]);
const path=process.argv[1],name=process.argv[2];
let store,held;
try {
 const p=(await api.loadProfiles(path)).profiles.find(p=>p.name===name);
 store=await api.openTreeStateStore(path,p);process.send({ready:true});
 process.on('message',async m=>{
  try {
   let result;
   if(m.op==='read')result=await store.read();
   else if(m.op==='write'||m.op==='commit-and-hold'){await store.write(m.data.state,m.data.beforeSend);result='committed';}
   else if(m.op==='forget')await store.forget(m.data.state,m.data.requestId,m.data.digest);
   else if(m.op==='select')await store.select(m.data.selection);
   else if(m.op==='hold'){
    held=new DatabaseSync(path+'.tree-state.sqlite',{timeout:100});held.exec('BEGIN IMMEDIATE');
    held.prepare('UPDATE selections SET data=? WHERE profile=(SELECT id FROM profiles WHERE name=? LIMIT 1)').run(JSON.stringify({agentId:'uncommitted'}),name);result='held';
   }else if(m.op==='stop'){await store.close();process.send({seq:m.seq,result:null},()=>process.disconnect());return;}
   else throw Error('unexpected');
   process.send({seq:m.seq,result:result??null});
  }catch(e){const code=typeof e?.code==='string'&&/^tree_[a-z_]+$/.test(e.code)?e.code:'child_failed';process.send({seq:m.seq,error:code});}
 });
}catch{process.send({ready:false});process.exitCode=1;process.disconnect();}
`;
  const child = spawn(
    process.execPath,
    [
      "--input-type=module",
      "-e",
      program,
      path,
      name,
      pathToFileURL(resolve(import.meta.dirname, "../dist/index.js")).href,
    ],
    {
      env: {
        PATH: process.env.PATH,
        ...(process.platform === "win32" ? { SystemRoot: process.env.SystemRoot } : {}),
      },
      stdio: ["ignore", "pipe", "pipe", "ipc"],
    },
  );
  let seq = 0,
    diagnostics = 0,
    exited = false;
  const ready = Promise.withResolvers<void>(),
    waiting = new Map<number, { resolve(value: unknown): void; reject(error: Error): void }>();
  const startup = setTimeout(() => {
    ready.reject(Error("Shared store startup deadline"));
    child.kill("SIGKILL");
  }, 15000);
  void ready.promise.then(
    () => clearTimeout(startup),
    () => clearTimeout(startup),
  );
  child.stdout!.on("data", (data: Buffer) => {
    diagnostics += data.length;
  });
  child.stderr!.on("data", (data: Buffer) => {
    diagnostics += data.length;
  });
  child.on("message", (message) => {
    const m = message as { ready?: boolean; seq?: number; result?: unknown; error?: string };
    if (m.ready !== undefined) {
      if (m.ready) ready.resolve();
      else ready.reject(Error("Shared store child setup failed"));
      return;
    }
    const pending = waiting.get(m.seq!);
    waiting.delete(m.seq!);
    if (m.error) pending?.reject(Object.assign(Error(m.error), { code: m.error }));
    else pending?.resolve(m.result);
  });
  child.once("error", (e) => {
    ready.reject(e);
    for (const w of waiting.values()) w.reject(e);
  });
  const ended = new Promise<{ code: number | null; signal: NodeJS.Signals | null }>((resolve) =>
    child.once("exit", (code, signal) => {
      exited = true;
      ready.reject(Error("Shared store child exited"));
      for (const w of waiting.values()) w.reject(Error("Shared store child exited"));
      resolve({ code, signal });
    }),
  );
  function command(op: string, data: object = {}) {
    return new Promise<unknown>((resolve, reject) => {
      const request = ++seq,
        timer = setTimeout(() => {
          waiting.delete(request);
          child.kill("SIGKILL");
          reject(Error("Shared store child deadline"));
        }, 15000);
      waiting.set(request, {
        resolve: (v) => {
          clearTimeout(timer);
          resolve(v);
        },
        reject: (e) => {
          clearTimeout(timer);
          reject(e);
        },
      });
      child.send({ seq: request, op, data });
    });
  }
  return {
    ready: ready.promise,
    command,
    async kill() {
      if (!exited) child.kill("SIGKILL");
      progress("kill", "enter", actor);
      const result = await ended;
      assert.equal(result.signal, "SIGKILL");
      assert.equal(diagnostics, 0);
      progress("kill", "exit", actor);
    },
    async stop() {
      if (!exited) {
        await command("stop");
        progress("stop", "enter", actor);
        const result = await ended;
        assert.equal(result.code, 0);
        progress("stop", "exit", actor);
      }
      assert.equal(diagnostics, 0);
    },
  };
}

void test("profiles and credentials use protected real files, bind origin and reject role, permissions and symlink aliases", async () => {
  let began: bigint | undefined;
  try {
    began = process.hrtime.bigint();
  } catch {}
  const progress: SharedProgress = (phase, event, actor = null) => {
    try {
      if (
        began === undefined ||
        !sharedPhases.includes(phase) ||
        (event !== "enter" && event !== "exit") ||
        (actor !== null && actor !== "a" && actor !== "b" && actor !== "c")
      )
        return;
      const elapsedMs = Math.max(
          0,
          Math.min(120000, Number((process.hrtime.bigint() - began) / 1000000n)),
        ),
        line = `${JSON.stringify({
          diagnostic: "tui-shared-progress",
          phase,
          event,
          elapsedMs,
          actor,
        })}\n`;
      if (Buffer.byteLength(line, "utf8") <= 128) writeSync(2, line);
    } catch {}
  };
  progress("profile-guards", "enter");
  const directory = await mkdtemp(join(tmpdir(), "fortipi-profile-"));
  try {
    await protectDirectory(directory);
    const path = join(directory, "profiles.json"),
      credential = join(directory, "application.json");
    const profiles = {
      version: 1 as const,
      profiles: [{ name: "local", endpoint: "https://example.test", credentialFile: credential }],
    };
    await saveProfiles(profiles, path);
    assert.deepEqual(await loadProfiles(path), profiles);
    const recovery: TreeRecoveryState = {
      version: 1,
      origin: "https://example.test",
      agentId: "agent_1",
      deploymentId: "deployment_1",
      principalId: "principal_1",
      roots: ["root_A", "root_B"],
      focusId: "child_A",
      actions: ["events.read", "conversations.read", "trees.read"],
      cursors: [{ rootId: "root_A", after: 19 }],
      pending: [
        {
          requestId: "original_request",
          rootId: "root_A",
          nodeId: "child_A",
          kind: "queue",
          generation: 2,
          activeGeneration: 3,
          digest: "a".repeat(64),
          scopeDigest: "b".repeat(64),
          status: "uncertain",
        },
      ],
    };
    const persisted: Profiles = {
      ...profiles,
      profiles: [{ ...profiles.profiles[0]!, treeState: [recovery] }],
    };
    await saveProfiles(persisted, path);
    assert.deepEqual((await loadProfiles(path)).profiles[0]!.treeState, [recovery]);
    const unchanged = await readFile(path, "utf8");
    const unsafe = structuredClone(persisted) as unknown as {
      profiles: { treeState: unknown[] }[];
    };
    unsafe.profiles[0]!.treeState = [
      {
        ...recovery,
        pending: [
          {
            ...recovery.pending[0]!,
            content: "must-not-persist-user-text",
            token: "must-not-persist-credential",
          },
        ],
      },
    ];
    await assert.rejects(saveProfiles(unsafe as unknown as Profiles, path), {
      code: "invalid_profiles",
    });
    assert.equal(
      await readFile(path, "utf8"),
      unchanged,
      "Rejected secret/body fields cannot alter the protected recovery metadata",
    );
    assert(!unchanged.includes("must-not-persist"));
    await writeProtected(
      credential,
      JSON.stringify({
        version: 1,
        endpoint: "https://example.test",
        role: "client",
        token: "synthetic-application",
      }),
    );
    assert.equal(
      await applicationCredential(credential, "https://example.test"),
      "synthetic-application",
    );
    await assert.rejects(applicationCredential(credential, "https://foreign.test"));
    const operator = join(directory, "operator.json");
    await writeProtected(
      operator,
      JSON.stringify({
        version: 1,
        endpoint: "https://example.test",
        role: "admin",
        token: "synthetic-operator",
      }),
    );
    await assert.rejects(applicationCredential(operator, "https://example.test"));
    progress("profile-guards", "exit");
    if (process.platform === "win32") {
      progress("win-acl", "enter");
      const broad = join(directory, "broad"),
        alias = join(directory, "junction");
      await protectDirectory(broad);
      const helper = windowsAclHelper();
      const pending = promisify(execFile)(
        helper.executable,
        [
          "-NoLogo",
          "-NoProfile",
          "-NonInteractive",
          "-Command",
          "$ErrorActionPreference='Stop';$p=$env:FORTIPI_ACL_TARGET;" +
            "$a=[IO.Directory]::GetAccessControl($p);" +
            "$a.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new([Security.Principal.SecurityIdentifier]::new('S-1-1-0'),'Read','Allow'));" +
            "[IO.Directory]::SetAccessControl($p,$a)",
        ],
        {
          env: { ...helper.env, FORTIPI_ACL_TARGET: broad },
          windowsHide: true,
          timeout: 3000,
          maxBuffer: 16384,
        },
      );
      pending.child.stdin?.on("error", () => undefined);
      pending.child.stdin?.end();
      await pending;
      await assert.rejects(checkProtected(broad, true), {
        code: "unsafe_credential_permissions",
      });
      await symlink(broad, alias, "junction");
      await assert.rejects(checkProtected(alias, true), { code: "unsafe_credential_file" });
      await assert.rejects(protectDirectory(alias), { code: "unsafe_credential_permissions" });
      await assert.rejects(checkProtected(broad, true), {
        code: "unsafe_credential_permissions",
      });
      await rm(alias);
      await protectDirectory(broad);
      progress("win-acl", "exit");
    }
    progress("profile-guards", "enter");
    if (process.platform !== "win32") {
      await chmod(credential, 0o644);
      await assert.rejects(applicationCredential(credential, "https://example.test"));
      await chmod(credential, 0o600);
      const alias = join(directory, "alias.json");
      await symlink(credential, alias);
      await assert.rejects(applicationCredential(alias, "https://example.test"));
    }
    await writeFile(
      path,
      JSON.stringify({
        version: 1,
        profiles: [{ name: "bad", endpoint: "https://example.test", credentialFile: "relative" }],
      }),
    );
    await assert.rejects(loadProfiles(path), { code: "invalid_profiles" });
    progress("profile-guards", "exit");
    await sharedRecoveryOracle(directory, recovery, progress);
  } finally {
    progress("cleanup", "enter");
    await rm(directory, { recursive: true, force: true });
    progress("cleanup", "exit");
  }
  progress("done", "exit");
});
