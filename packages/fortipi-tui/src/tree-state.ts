import { type ChildProcess, execFile } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { lstat, realpath, rename, unlink } from "node:fs/promises";
import { basename, dirname, isAbsolute, resolve } from "node:path";
import { DatabaseSync as Database } from "node:sqlite";
import { promisify, types } from "node:util";
import { FortiPiError } from "fortipi-client/node";
import { canonicalJson } from "fortipi-contract";
import {
  checkProtected,
  protectDirectory,
  readProtected,
  windowsAclHelper,
  writeProtected,
} from "./credentials.js";
import {
  type Profile,
  profilePath,
  type TreeRecoveryState,
  type TreeStateStore,
  type TreeStoredIntent,
  validTreeRecoveryState,
} from "./profiles.js";

export interface TreeSelection {
  agentId?: string;
  conversationId?: string;
}
export interface SharedTreeStateStore extends TreeStateStore {
  forget(state: TreeRecoveryState, requestId: string, digest: string): Promise<void>;
  selection(): Promise<TreeSelection>;
  select(value: TreeSelection): Promise<void>;
  close(): Promise<void>;
}
type Row = {
  id: string;
  context: string;
  binding: string;
  data: string;
  revision: number;
  forgotten: number;
};
type Marker = { version: 1; id: string; ready: boolean };
const hash = (v: unknown) => createHash("sha256").update(canonicalJson(v)).digest("hex");
const fail = (code = "tree_state_unavailable"): never => {
  throw new FortiPiError(code);
};
const id = (v: unknown): v is string => typeof v === "string" && /^[A-Za-z0-9_-]{1,128}$/.test(v);
const missing = (e: unknown) => (e as NodeJS.ErrnoException)?.code === "ENOENT";
function normalize(input: TreeRecoveryState): TreeRecoveryState {
  let state: TreeRecoveryState;
  try {
    state = structuredClone(input);
  } catch {
    return fail("invalid_tree_recovery");
  }
  if (!validTreeRecoveryState(state)) return fail("invalid_tree_recovery");
  state.roots = [...new Set(state.roots)].sort();
  state.actions = [...new Set(state.actions)].sort();
  if (
    state.pending.some((p) => !state.roots.includes(p.rootId)) ||
    new Set(state.pending.map((p) => p.requestId)).size !== state.pending.length ||
    state.cursors.some((c) => !state.roots.includes(c.rootId))
  )
    return fail("invalid_tree_recovery");
  return state;
}
const contextId = (state: TreeRecoveryState) =>
  hash({
    origin: state.origin,
    agentId: state.agentId,
    deploymentId: state.deploymentId,
    principalId: state.principalId,
    roots: state.roots,
    actions: state.actions,
  });
const immutable = ({ status: _status, receipt: _receipt, ...rest }: TreeStoredIntent) => rest;
function markerValue(raw: string): Marker {
  const v: unknown = JSON.parse(raw);
  if (!v || typeof v !== "object" || Object.keys(v).sort().join() !== "id,ready,version")
    return fail();
  const m = v as Marker;
  if (
    m.version !== 1 ||
    typeof m.id !== "string" ||
    !/^[a-f0-9-]{36}$/.test(m.id) ||
    typeof m.ready !== "boolean"
  )
    return fail();
  return m;
}

/** SQLite may create a token-default Windows journal DACL. Only this fixed
 * owned sidecar may be narrowed, after validating every existing allow/owner.
 * No bytes or security metadata from another path are repaired.
 */
async function journalProtection(database: string) {
  const original = `${database}-journal`,
    before = await lstat(original),
    parent = await lstat(dirname(database));
  let path = original;
  if (
    !database.endsWith(".sqlite") ||
    !before.isFile() ||
    before.isSymbolicLink() ||
    before.nlink !== 1
  )
    return fail();
  if (process.platform !== "win32") return checkProtected(path);
  await checkProtected(dirname(database), true);
  await checkProtected(database);
  // Windows case and 8.3 spellings may name the same owned directory. Bind
  // canonical paths to the checked objects; string equality is not identity.
  const realParent = await realpath(dirname(database)),
    canonicalParent = await lstat(realParent),
    resolvedJournal = await realpath(original),
    resolvedParent = await lstat(dirname(resolvedJournal)),
    resolvedEntry = await lstat(resolvedJournal);
  path = resolve(realParent, basename(original));
  const canonicalEntry = await lstat(path);
  if (
    !canonicalParent.isDirectory() ||
    canonicalParent.isSymbolicLink() ||
    canonicalParent.dev !== parent.dev ||
    canonicalParent.ino !== parent.ino ||
    resolvedParent.dev !== parent.dev ||
    resolvedParent.ino !== parent.ino ||
    !canonicalEntry.isFile() ||
    canonicalEntry.isSymbolicLink() ||
    canonicalEntry.nlink !== 1 ||
    !resolvedEntry.isFile() ||
    resolvedEntry.isSymbolicLink() ||
    resolvedEntry.nlink !== 1 ||
    canonicalEntry.dev !== before.dev ||
    canonicalEntry.ino !== before.ino ||
    resolvedEntry.dev !== before.dev ||
    resolvedEntry.ino !== before.ino
  )
    return fail();
  const script =
    "$ErrorActionPreference='Stop';$p=$env:FORTIPI_SQLITE_JOURNAL;$original=$env:FORTIPI_SQLITE_JOURNAL_ORIGINAL;" +
    "$stage='walk';try{$cursor=$original;while($cursor){if(([IO.File]::GetAttributes($cursor) -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'reparse'};$next=[IO.Path]::GetDirectoryName($cursor);if($next -eq $cursor){break};$cursor=$next};" +
    "$stage='identity';$i=[System.Security.Principal.WindowsIdentity]::GetCurrent();$sid=$i.User.Value;$ok=@($sid,'S-1-5-18','S-1-5-32-544');" +
    "$stage='entry';if(([int][System.IO.File]::GetAttributes($p) -band 1024) -ne 0){throw 'entry'};" +
    "$stage='acl';$a=[System.IO.File]::GetAccessControl($p,[System.Security.AccessControl.AccessControlSections]'Owner,Access');" +
    "$stage='owner';if($ok -notcontains $a.GetOwner([System.Security.Principal.SecurityIdentifier]).Value){throw 'owner'};" +
    "$stage='rules';$rules=@($a.GetAccessRules($true,$true,[System.Security.Principal.SecurityIdentifier]));$mine=$false;foreach($r in $rules){if($r.AccessControlType -ne 'Allow' -or $ok -notcontains $r.IdentityReference.Value){throw 'rules'};if($r.IdentityReference.Value -eq $sid -and ([int64]$r.FileSystemRights -band 2032127) -eq 2032127){$mine=$true}};" +
    "$stage='rights';if(!$mine){throw 'rights'};" +
    "$stage='protect';if(!$a.AreAccessRulesProtected){$a.SetAccessRuleProtection($true,$false);foreach($r in @($a.GetAccessRules($true,$true,[System.Security.Principal.SecurityIdentifier]))){$a.RemoveAccessRuleSpecific($r)};$a.SetOwner($i.User);$a.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new($i.User,'FullControl','Allow'));[System.IO.File]::SetAccessControl($p,$a)}" +
    "}catch{try{[Console]::Out.WriteLine('FORTIPI_SQLITE_JOURNAL_STAGE:'+$stage)}catch{};throw}";
  let child: ChildProcess | undefined;
  try {
    const helper = windowsAclHelper();
    const pending = promisify(execFile)(
      helper.executable,
      ["-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script],
      {
        timeout: 3000,
        maxBuffer: 4096,
        windowsHide: true,
        env: {
          ...helper.env,
          FORTIPI_SQLITE_JOURNAL: path,
          FORTIPI_SQLITE_JOURNAL_ORIGINAL: original,
        },
      },
    );
    child = pending.child;
    pending.child.stdin?.on("error", () => undefined);
    pending.child.stdin?.end();
    await pending;
  } catch (cause) {
    try {
      await lstat(path);
    } catch (e) {
      if (missing(e)) return;
      throw e;
    }
    const error = new FortiPiError("tree_state_unavailable");
    // Only owned child scalars and an exact finite token survive. Killed is
    // not a timeout observation; stderr and the original error stay private.
    try {
      const exitCode = child?.exitCode,
        killed = child?.killed,
        output =
          cause && typeof cause === "object" && !types.isProxy(cause)
            ? Object.getOwnPropertyDescriptor(cause, "stdout")?.value
            : undefined,
        stages = [
          "walk",
          "identity",
          "entry",
          "acl",
          "owner",
          "rules",
          "rights",
          "protect",
        ] as const,
        stage =
          typeof output === "string" && output.length <= 80
            ? (stages.find(
                (value) =>
                  output === `FORTIPI_SQLITE_JOURNAL_STAGE:${value}\n` ||
                  output === `FORTIPI_SQLITE_JOURNAL_STAGE:${value}\r\n`,
              ) ?? null)
            : null;
      Object.defineProperties(error, {
        treeStateJournalExitCode: {
          value:
            typeof exitCode === "number" &&
            Number.isSafeInteger(exitCode) &&
            exitCode >= 0 &&
            exitCode <= 255
              ? exitCode
              : null,
          enumerable: true,
        },
        treeStateJournalKilled: {
          value: typeof killed === "boolean" ? killed : null,
          enumerable: true,
        },
        treeStateJournalStage: { value: stage, enumerable: true },
      });
    } catch {}
    throw error;
  }
  const after = await lstat(path),
    parentAfter = await lstat(dirname(database)),
    canonicalParentAfter = await lstat(realParent);
  if (
    before.dev !== after.dev ||
    before.ino !== after.ino ||
    parent.dev !== parentAfter.dev ||
    parent.ino !== parentAfter.ino ||
    parent.dev !== canonicalParentAfter.dev ||
    parent.ino !== canonicalParentAfter.ino
  )
    return fail();
  await checkProtected(path);
}

/** One protected database for this profiles file; never a credential store.
 * The independent marker makes a missing initialized DB an error, not an import.
 */
export async function openTreeStateStore(
  profilesFile: string | undefined,
  profile: Profile,
): Promise<SharedTreeStateStore> {
  const base = resolve(profilesFile ?? profilePath()),
    path = `${base}.tree-state.sqlite`,
    marker = `${path}.identity.json`;
  let origin: string;
  try {
    origin = new URL(profile.endpoint).origin;
  } catch {
    return fail("invalid_profiles");
  }
  if (
    typeof profile.name !== "string" ||
    typeof profile.endpoint !== "string" ||
    typeof profile.credentialFile !== "string" ||
    !isAbsolute(profile.credentialFile) ||
    !/^[A-Za-z0-9_-]{1,64}$/.test(profile.name) ||
    profile.endpoint.length > 4096
  )
    return fail("invalid_profiles");
  // Exclude mutable selection/focus/legacy recovery fields. Hash the configured
  // credential PATH only; its contents are neither read nor copied here.
  const profileKey = hash({
    name: profile.name,
    endpoint: profile.endpoint,
    credentialFile: resolve(profile.credentialFile),
    allowLoopbackHttp: profile.allowLoopbackHttp ?? false,
  });
  await protectDirectory(dirname(base));
  let identity: Marker,
    createdIdentity = false;
  try {
    identity = markerValue(await readProtected(marker));
  } catch (e) {
    if (!missing(e)) return fail();
    try {
      await lstat(path);
      return fail();
    } catch (e) {
      if (!missing(e)) throw e;
    }
    const proposed: Marker = { version: 1, id: randomUUID(), ready: false };
    try {
      await writeProtected(marker, canonicalJson(proposed));
      identity = proposed;
      createdIdentity = true;
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== "EEXIST") return fail();
      identity = markerValue(await readProtected(marker));
    }
  }
  try {
    await checkProtected(path);
  } catch (e) {
    if (!missing(e) || !createdIdentity || markerValue(await readProtected(marker)).ready)
      return fail();
    try {
      await writeProtected(path, "");
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== "EEXIST") return fail();
    }
    await checkProtected(path);
  }
  const entry = await lstat(path);
  async function protection(
    observe?: (check: "files" | "identity" | "journal" | "wal-shm") => void,
  ) {
    observe?.("files");
    await checkProtected(dirname(path), true);
    await checkProtected(marker);
    await checkProtected(path);
    observe?.("identity");
    const current = await lstat(path),
      m = markerValue(await readProtected(marker));
    if (current.dev !== entry.dev || current.ino !== entry.ino || m.id !== identity.id)
      return fail();
    for (const suffix of ["-journal", "-wal", "-shm"]) {
      try {
        await lstat(`${path}${suffix}`);
      } catch (e) {
        if (missing(e)) continue;
        throw e;
      }
      observe?.(suffix === "-journal" ? "journal" : "wal-shm");
      if (suffix !== "-journal") return fail();
      try {
        await journalProtection(path);
      } catch (e) {
        if (!missing(e)) throw e;
      }
    }
  }
  await protection();
  let db: Database;
  try {
    db = new Database(path, { timeout: 100 });
  } catch {
    return fail();
  }
  let closed = false,
    closing = false,
    lane: Promise<unknown> = Promise.resolve();
  const observed = new Map<string, { revision: number; data: string; context: string }>();
  const key = (context: string, requestId: string) => `${context}:${requestId}`;
  function transaction<T>(fn: () => T): T {
    db.exec("BEGIN IMMEDIATE");
    try {
      const value = fn();
      db.exec("COMMIT");
      return value;
    } catch (e) {
      try {
        db.exec("ROLLBACK");
      } catch {}
      throw e;
    }
  }
  function execute<T>(
    fn: () => {
      value: T;
      updates?: Map<string, { revision: number; data: string; context: string }>;
    },
  ): Promise<T> {
    if (closing) return Promise.reject(new FortiPiError("tree_state_unavailable"));
    const next = lane
      .catch(() => {})
      .then(async () => {
        if (closed) return fail();
        let phase: "protection-before" | "sql" | "protection-after" = "protection-before";
        let check: "files" | "identity" | "journal" | "wal-shm" | null = null;
        const observe = (value: Exclude<typeof check, null>) => {
          check = value;
        };
        try {
          await protection(observe);
          phase = "sql";
          check = null;
          const result = transaction(fn);
          phase = "protection-after";
          await protection(observe);
          if (result.updates) for (const [k, v] of result.updates) observed.set(k, v);
          return result.value;
        } catch (e) {
          const error = e instanceof FortiPiError ? e : new FortiPiError("tree_state_unavailable");
          // Finite local failure context only: never retain SQL, paths, ACLs or the cause.
          Object.defineProperties(error, {
            treeStatePhase: { value: phase, enumerable: true },
            treeStateCheck: { value: check, enumerable: true },
          });
          throw error;
        }
      });
    lane = next;
    return next;
  }
  function rows(context: string): Row[] {
    return db
      .prepare(
        "SELECT id,context,binding,data,revision,forgotten FROM intents WHERE profile=? AND context=? AND forgotten=0 ORDER BY id LIMIT 33",
      )
      .all(profileKey, context) as unknown as Row[];
  }
  function readContext(
    context: string,
    view: string,
  ): { state: TreeRecoveryState; records: Row[] } {
    const records = rows(context);
    const state = normalize({
      ...JSON.parse(view),
      pending: records.map((r) => JSON.parse(r.data)),
    });
    if (contextId(state) !== context || state.origin !== origin) return fail();
    for (const row of records)
      if (
        row.id !== JSON.parse(row.data).requestId ||
        row.binding !== hash({ context, intent: immutable(JSON.parse(row.data)) }) ||
        !Number.isSafeInteger(row.revision) ||
        row.revision < 1
      )
        return fail();
    return { state, records };
  }
  function putContext(state: TreeRecoveryState): string {
    if (state.origin !== origin) return fail("tree_state_scope_changed");
    const context = contextId(state),
      { pending: _pending, ...view } = state;
    const existing = db
      .prepare("SELECT id FROM contexts WHERE profile=? AND id=?")
      .get(profileKey, context);
    if (
      !existing &&
      Number(
        (
          db.prepare("SELECT COUNT(*) AS n FROM contexts WHERE name=?").get(profile.name) as {
            n: number;
          }
        ).n,
      ) >= 8
    )
      return fail("tree_profile_contexts_full");
    const touched = Number(
      (db.prepare("SELECT COALESCE(MAX(touched),0)+1 AS n FROM contexts").get() as { n: number }).n,
    );
    db.prepare(
      "INSERT INTO contexts(profile,name,id,data,touched) VALUES(?,?,?,?,?) ON CONFLICT(profile,id) DO UPDATE SET data=excluded.data,touched=excluded.touched",
    ).run(profileKey, profile.name, context, canonicalJson(view), touched);
    return context;
  }
  function insert(context: string, intent: TreeStoredIntent) {
    if (rows(context).length >= 32) return fail("tree_intent_tracking_full");
    db.prepare(
      "INSERT INTO intents(profile,name,context,id,binding,data,revision,forgotten) VALUES(?,?,?,?,?,?,1,0)",
    ).run(
      profileKey,
      profile.name,
      context,
      intent.requestId,
      hash({ context, intent: immutable(intent) }),
      canonicalJson(intent),
    );
  }
  try {
    db.exec(
      "PRAGMA journal_mode=DELETE; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON; PRAGMA trusted_schema=OFF",
    );
    if ((db.prepare("PRAGMA quick_check").get() as { quick_check: string }).quick_check !== "ok")
      return fail();
    if (createdIdentity)
      transaction(() => {
        db.exec(
          "CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY,value TEXT NOT NULL); CREATE TABLE IF NOT EXISTS profiles(id TEXT PRIMARY KEY,name TEXT NOT NULL); CREATE TABLE IF NOT EXISTS contexts(profile TEXT NOT NULL,name TEXT NOT NULL,id TEXT NOT NULL,data TEXT NOT NULL,touched INTEGER NOT NULL,PRIMARY KEY(profile,id)); CREATE TABLE IF NOT EXISTS intents(profile TEXT NOT NULL,name TEXT NOT NULL,context TEXT NOT NULL,id TEXT NOT NULL,binding TEXT NOT NULL,data TEXT NOT NULL,revision INTEGER NOT NULL,forgotten INTEGER NOT NULL,PRIMARY KEY(profile,id)); CREATE TABLE IF NOT EXISTS imported(profile TEXT PRIMARY KEY); CREATE TABLE IF NOT EXISTS selections(profile TEXT PRIMARY KEY,data TEXT NOT NULL); CREATE INDEX IF NOT EXISTS context_intents ON intents(profile,context,forgotten,id)",
        );
        const saved = db.prepare("SELECT value FROM meta WHERE key='identity'").get() as
          | { value: string }
          | undefined;
        if (saved && saved.value !== identity.id) return fail();
        db.prepare("INSERT OR IGNORE INTO meta VALUES('identity',?)").run(identity.id);
        db.prepare("INSERT OR IGNORE INTO meta VALUES('version','1')").run();
      });
    if (
      (
        db.prepare("SELECT value FROM meta WHERE key='identity'").get() as
          | { value: string }
          | undefined
      )?.value !== identity.id ||
      (
        db.prepare("SELECT value FROM meta WHERE key='version'").get() as
          | { value: string }
          | undefined
      )?.value !== "1"
    )
      return fail();
    for (const sql of [
      "SELECT id,name FROM profiles LIMIT 0",
      "SELECT profile,name,id,data,touched FROM contexts LIMIT 0",
      "SELECT profile,name,context,id,binding,data,revision,forgotten FROM intents LIMIT 0",
      "SELECT profile FROM imported LIMIT 0",
      "SELECT profile,data FROM selections LIMIT 0",
    ])
      db.prepare(sql).all();
    if (!identity.ready) {
      const temp = `${marker}.${randomUUID()}.tmp`;
      try {
        await writeProtected(temp, canonicalJson({ ...identity, ready: true }));
        await rename(temp, marker);
      } finally {
        await unlink(temp).catch(() => {});
      }
      identity = { ...identity, ready: true };
    }
    await protection();
    await execute(() => {
      if (!db.prepare("SELECT id FROM profiles WHERE id=?").get(profileKey)) {
        if ((db.prepare("SELECT COUNT(*) AS n FROM profiles").get() as { n: number }).n >= 100)
          return fail("tree_profiles_full");
        db.prepare("INSERT INTO profiles VALUES(?,?)").run(profileKey, profile.name);
      }
      if (!db.prepare("SELECT profile FROM imported WHERE profile=?").get(profileKey)) {
        if ((profile.treeState?.length ?? 0) > 8) return fail("invalid_tree_recovery");
        for (const source of profile.treeState ?? []) {
          const state = normalize(source),
            context = putContext(state);
          for (const intent of state.pending) {
            const old = db
              .prepare("SELECT binding FROM intents WHERE profile=? AND id=?")
              .get(profileKey, intent.requestId) as { binding: string } | undefined;
            if (old) {
              if (old.binding !== hash({ context, intent: immutable(intent) }))
                return fail("tree_state_conflict");
            } else insert(context, intent);
          }
        }
        db.prepare("INSERT INTO imported VALUES(?)").run(profileKey);
      }
      return { value: undefined };
    });
  } catch (e) {
    db.close();
    if (e instanceof FortiPiError) throw e;
    return fail();
  }

  return {
    read: () =>
      execute(() => {
        const views = db
          .prepare("SELECT id,data FROM contexts WHERE profile=? ORDER BY touched,id LIMIT 9")
          .all(profileKey) as unknown as { id: string; data: string }[];
        if (views.length > 8) return fail();
        const updates = new Map<string, { revision: number; data: string; context: string }>();
        const value = views.map((view) => {
          const { state, records } = readContext(view.id, view.data);
          for (const row of records)
            updates.set(key(view.id, row.id), {
              revision: row.revision,
              data: row.data,
              context: row.context,
            });
          return state;
        });
        return { value, updates };
      }),
    write: async (input, beforeSendIntentId) => {
      const state = normalize(input);
      if (
        beforeSendIntentId !== undefined &&
        (!id(beforeSendIntentId) || !state.pending.some((p) => p.requestId === beforeSendIntentId))
      )
        return Promise.reject(new FortiPiError("tree_intent_unavailable"));
      return execute(() => {
        const context = putContext(state),
          updates = new Map<string, { revision: number; data: string; context: string }>();
        for (const intent of state.pending) {
          const binding = hash({ context, intent: immutable(intent) }),
            data = canonicalJson(intent),
            observedKey = key(context, intent.requestId);
          const old = db
            .prepare(
              "SELECT id,context,binding,data,revision,forgotten FROM intents WHERE profile=? AND id=?",
            )
            .get(profileKey, intent.requestId) as Row | undefined;
          if (!old) {
            if (observed.has(observedKey)) return fail("tree_state_conflict");
            insert(context, intent);
            updates.set(observedKey, { revision: 1, data, context });
            continue;
          }
          if (old.context !== context || old.binding !== binding)
            return fail("tree_state_conflict");
          const previous = observed.get(observedKey),
            saved = normalize({ ...state, pending: [JSON.parse(old.data)] }).pending[0]!;
          if (
            old.id !== saved.requestId ||
            old.binding !== hash({ context, intent: immutable(saved) }) ||
            !Number.isSafeInteger(old.revision) ||
            old.revision < 1
          )
            return fail();
          if (beforeSendIntentId === intent.requestId) {
            if (old.forgotten) return fail("tree_intent_forgotten");
            if (intent.kind === "close" && (saved.status === "stale" || saved.status === "denied"))
              return fail("tree_close_confirmation_required");
          }
          if (previous?.data === data) continue; // Unchanged stale snapshots never write another actor's row.
          if (saved.status === "accepted" && intent.status !== "accepted") continue;
          if (old.data === data) {
            updates.set(observedKey, { revision: old.revision, data, context });
            continue;
          }
          if (!previous || previous.revision !== old.revision) return fail("tree_state_conflict");
          if (
            saved.status === "accepted" &&
            canonicalJson(saved.receipt ?? null) !== canonicalJson(intent.receipt ?? null)
          )
            return fail("tree_state_conflict");
          const result = db
            .prepare(
              "UPDATE intents SET data=?,revision=revision+1 WHERE profile=? AND id=? AND revision=?",
            )
            .run(data, profileKey, intent.requestId, previous.revision);
          if (result.changes !== 1) return fail("tree_state_conflict");
          updates.set(observedKey, { revision: old.revision + 1, data, context });
        }
        return { value: undefined, updates };
      });
    },
    forget: async (input, requestId, digest) => {
      const state = normalize(input),
        context = contextId(state);
      return execute(() => {
        const old = db
          .prepare("SELECT context,data,forgotten FROM intents WHERE profile=? AND id=?")
          .get(profileKey, requestId) as Pick<Row, "context" | "data" | "forgotten"> | undefined;
        const supplied = state.pending.find((p) => p.requestId === requestId);
        if (!supplied || supplied.digest !== digest) return fail("tree_intent_unavailable");
        if (
          old &&
          (old.context !== context ||
            hash(immutable(JSON.parse(old.data))) !== hash(immutable(supplied)))
        )
          return fail("tree_state_conflict");
        if (
          !old?.forgotten &&
          (
            db
              .prepare("SELECT COUNT(*) AS n FROM intents WHERE name=? AND forgotten=1")
              .get(profile.name) as { n: number }
          ).n >= 1024
        )
          return fail("tree_tombstones_full");
        if (!old) {
          putContext(state);
          db.prepare(
            "INSERT INTO intents(profile,name,context,id,binding,data,revision,forgotten) VALUES(?,?,?,?,?,?,1,1)",
          ).run(
            profileKey,
            profile.name,
            context,
            requestId,
            hash({ context, intent: immutable(supplied) }),
            canonicalJson(supplied),
          );
        }
        db.prepare("UPDATE intents SET forgotten=1 WHERE profile=? AND id=?").run(
          profileKey,
          requestId,
        );
        return { value: undefined };
      });
    },
    selection: () =>
      execute(() => {
        const row = db.prepare("SELECT data FROM selections WHERE profile=?").get(profileKey) as
          | { data: string }
          | undefined;
        const value = row ? (JSON.parse(row.data) as TreeSelection) : {};
        if (
          !value ||
          typeof value !== "object" ||
          Array.isArray(value) ||
          Object.keys(value).some((k) => !["agentId", "conversationId"].includes(k)) ||
          (value.agentId !== undefined && !id(value.agentId)) ||
          (value.conversationId !== undefined && !id(value.conversationId))
        )
          return fail();
        return { value };
      }),
    select: async (value) => {
      const copy = structuredClone(value);
      if (
        !copy ||
        typeof copy !== "object" ||
        Array.isArray(copy) ||
        Object.keys(copy).some((k) => !["agentId", "conversationId"].includes(k)) ||
        (copy.agentId !== undefined && !id(copy.agentId)) ||
        (copy.conversationId !== undefined && !id(copy.conversationId))
      )
        return Promise.reject(new FortiPiError("invalid_tree_recovery"));
      return execute(() => {
        db.prepare(
          "INSERT INTO selections VALUES(?,?) ON CONFLICT(profile) DO UPDATE SET data=excluded.data",
        ).run(profileKey, canonicalJson(copy));
        return { value: undefined };
      });
    },
    close: async () => {
      closing = true;
      await lane.catch(() => {});
      if (!closed) {
        closed = true;
        db.close();
      }
    },
  };
}
