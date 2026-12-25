import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { randomUUID } from "node:crypto";
import { copyFile, mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, posix, relative, resolve, win32 } from "node:path";
import test from "node:test";
import { promisify } from "node:util";
import {
  FULL_SOURCE_TEST_PRIORITY,
  FULL_SOURCE_TEST_ROOTS,
  fullSourceTestAdmission,
  fullSourceTestPriorityPositions,
  repository,
  SOURCE_TEST_CONCURRENCY,
  tests,
} from "../../build-workspaces.ts";

const orderedRelease = "scripts/test/release/00-ordered.test.ts";
const gates = "scripts/test/release/gates.test.ts";
const renderer = "packages/fortipi-tui/test/views.test.ts";
const profiler = "scripts/test/release/source-failure-diagnostics.test.ts";
const liveRecovery = "scripts/test/release/live-recovery-evidence.test.ts";
const startup = "apps/worker/test/validation/startup.test.ts";
const provenance = "packages/fortipi-cli/test/enforcer-context-provenance.test.ts";
const roots = [...FULL_SOURCE_TEST_ROOTS];

async function fixture(fail?: "ordinary" | "gates") {
  const directory = await mkdtemp(join(tmpdir(), "fortipi-test-schedule-"));
  const journal = join(directory, "observed.txt");
  const files = [
    "packages/fortipi-contract/test/ordinary.test.ts",
    `packages/fortipi-client/test/extra-${randomUUID()}.spec.ts`,
    renderer,
    "packages/fortipi-executor/test/ordinary.test.ts",
    provenance,
    startup,
    ...Array.from({ length: 16 }, (_, index) => `apps/worker/test/ordinary-${index}.test.ts`),
    orderedRelease,
    ...FULL_SOURCE_TEST_PRIORITY,
    profiler,
    gates,
    "tests/clients/ordinary.test.ts",
    "tests/clients/gates.test.ts",
  ];
  await writeFile(journal, "");
  for (const path of files) {
    await mkdir(dirname(join(directory, path)), { recursive: true });
    const cases = path === gates ? ["one", "two"] : ["one"];
    await writeFile(
      join(directory, path),
      `import test from 'node:test';import {appendFile} from 'node:fs/promises';\n${cases.map((name) => `test(${JSON.stringify(name)},async()=>{await appendFile(${JSON.stringify(journal)},${JSON.stringify(`${path}:${name}\n`)});${(fail === "ordinary" && path === files[0]) || (fail === "gates" && path === gates) ? "throw new Error('controlled child failure');" : ""}});`).join("\n")}\n`,
    );
  }
  await copyFile(
    resolve(repository, "scripts/source-test-processes.ts"),
    join(directory, "scripts/source-test-processes.ts"),
  );
  await copyFile(
    resolve(repository, "scripts/bounded-diagnostic-lines.ts"),
    join(directory, "scripts/bounded-diagnostic-lines.ts"),
  );
  await copyFile(
    resolve(repository, "scripts/source-test-runner.ts"),
    join(directory, "scripts/source-test-runner.ts"),
  );
  return {
    directory,
    files,
    journal,
    close: () => rm(directory, { recursive: true, force: true }),
  };
}

function runner(directory: string, advance = 2000) {
  let clock = 0,
    active = false;
  const calls: { files: string[]; timeout: number; began: number; args: string[] }[] = [];
  return {
    calls,
    now: () => clock,
    execute: async (command: string, args: string[], cwd?: string, timeout?: number) => {
      assert.equal(active, false, "A serial lane must await the previous child");
      assert.equal(cwd, directory);
      assert.ok(timeout !== undefined && timeout > 0);
      assert.ok(!args.some((a) => a.startsWith("--test-name-pattern")));
      const ordered = args[0] === join(directory, "scripts/source-test-runner.ts");
      const files = ordered ? args.slice(2) : args.slice(4);
      if (ordered)
        assert.deepEqual(args.slice(0, 2), [
          join(directory, "scripts/source-test-runner.ts"),
          `--concurrency=${SOURCE_TEST_CONCURRENCY}`,
        ]);
      else
        assert.deepEqual(args.slice(0, 4), [
          "--require",
          join(directory, "scripts/source-test-processes.ts"),
          "--test",
          "--test-reporter=tap",
        ]);
      calls.push({ files, timeout, began: clock, args });
      active = true;
      try {
        await promisify(execFile)(command, args, { cwd, env: {}, timeout, maxBuffer: 100_000 });
      } finally {
        active = false;
        clock += advance;
      }
    },
  };
}

test("discovered files run once: ordinary children, isolated owners, gates, then provenance under one deadline", {
  timeout: 25000,
}, async () => {
  const f = await fixture();
  try {
    assert.ok(SOURCE_TEST_CONCURRENCY >= 1 && SOURCE_TEST_CONCURRENCY <= 4);
    const r = runner(f.directory);
    await tests([...roots], true, 22_000, {
      directory: f.directory,
      execute: r.execute,
      now: r.now,
    });
    assert.equal(r.calls.length, 10);
    const ordinaryCalls = r.calls.slice(0, 5);
    const ordinaryCall = ordinaryCalls.flatMap((call) => call.files);
    const priorityFiles = FULL_SOURCE_TEST_PRIORITY.map((path) => join(f.directory, path));
    const priorityPositions = fullSourceTestPriorityPositions(ordinaryCall.length);
    assert.equal(priorityPositions.length, priorityFiles.length);
    for (const [index, path] of priorityFiles.entries())
      assert.equal(ordinaryCall[priorityPositions[index] as number], path);
    const prioritySet = new Set(priorityFiles);
    const expectedNonPriority = roots.flatMap((root) =>
      f.files
        .filter(
          (path) =>
            path.startsWith(`${root}/`) &&
            ![renderer, profiler, startup, gates, provenance].includes(path) &&
            !FULL_SOURCE_TEST_PRIORITY.includes(path as (typeof FULL_SOURCE_TEST_PRIORITY)[number]),
        )
        .sort()
        .map((path) => join(f.directory, path)),
    );
    assert.deepEqual(
      ordinaryCall.filter((path) => !prioritySet.has(path)),
      expectedNonPriority,
    );
    assert.deepEqual(
      ordinaryCall.slice(0, priorityPositions[0]),
      expectedNonPriority.slice(0, priorityPositions[0]),
    );
    assert.deepEqual(r.calls[1]?.files, [join(f.directory, liveRecovery)]);
    assert.deepEqual(r.calls[3]?.files, [
      join(f.directory, "scripts/test/release/platform-recovery.test.ts"),
    ]);
    const selected = r.calls.flatMap((c) => c.files);
    assert.equal(new Set(selected).size, selected.length);
    assert.deepEqual([...selected].sort(), f.files.map((p) => join(f.directory, p)).sort());
    assert.deepEqual(r.calls[5]?.files, [join(f.directory, renderer)]);
    assert.deepEqual(r.calls[6]?.files, [join(f.directory, profiler)]);
    assert.deepEqual(r.calls[7]?.files, [join(f.directory, startup)]);
    assert.deepEqual(r.calls[8]?.files, [join(f.directory, gates)]);
    assert.deepEqual(r.calls[9]?.files, [join(f.directory, provenance)]);
    assert.ok(r.calls.every((c) => c.timeout + c.began === 22_000));
    assert.ok(r.calls.every((c, i) => i === 0 || c.timeout < (r.calls[i - 1]?.timeout ?? 0)));
    const entries = (await readFile(f.journal, "utf8")).trim().split("\n");
    assert.deepEqual(
      [...entries].sort(),
      f.files
        .flatMap((path) =>
          (path === gates ? ["one", "two"] : ["one"]).map((name) => `${path}:${name}`),
        )
        .sort(),
      "Every controlled test body, including both gates bodies, must actually execute once",
    );
    const ordinary = f.files.filter(
      (p) => p !== renderer && p !== profiler && p !== startup && p !== gates && p !== provenance,
    );
    for (const path of ordinary)
      assert.ok(entries.indexOf(`${path}:one`) < entries.indexOf(`${renderer}:one`));
    assert.ok(entries.indexOf(`${renderer}:one`) < entries.indexOf(`${profiler}:one`));
    assert.ok(entries.indexOf(`${profiler}:one`) < entries.indexOf(`${startup}:one`));
    assert.ok(entries.indexOf(`${startup}:one`) < entries.indexOf(`${gates}:one`));
    assert.ok(entries.indexOf(`${gates}:one`) < entries.indexOf(`${gates}:two`));
    assert.ok(entries.indexOf(`${gates}:two`) < entries.indexOf(`${provenance}:one`));

    for (const root of roots) {
      await writeFile(f.journal, "");
      const subset = runner(f.directory);
      await tests([root], true, 10_000, {
        directory: f.directory,
        execute: subset.execute,
        now: subset.now,
      });
      assert.equal(
        subset.calls.length,
        root === "scripts/test/release" ? 3 : root === "apps/worker/test" ? 2 : 1,
      );
      assert.deepEqual(
        subset.calls.flatMap((call) => call.files).sort(),
        f.files
          .filter((p) => p.startsWith(`${root}/`))
          .map((p) => join(f.directory, p))
          .sort(),
      );
      if (root === "scripts/test/release") {
        const expectedOrdinary = f.files
          .filter(
            (path) =>
              path.startsWith("scripts/test/release/") && path !== profiler && path !== gates,
          )
          .sort()
          .map((path) => join(f.directory, path));
        assert.deepEqual(subset.calls[0]?.files, expectedOrdinary);
      }
    }
  } finally {
    await f.close();
  }
});

test("full source priority is complete-set-only and separator-safe", () => {
  for (const [platform, path, directory] of [
    ["linux", posix, "/repo"],
    ["win32", win32, "C:\\repo"],
  ] as const) {
    const normal = Array.from({ length: 35 }, (_, index) =>
      path.resolve(directory, `apps/worker/test/normal-${index}.test.ts`),
    );
    const priority = FULL_SOURCE_TEST_PRIORITY.map((file) => path.resolve(directory, file));
    const selected = [...normal.slice(0, 4), ...priority, ...normal.slice(4)];
    const ordered = fullSourceTestAdmission(selected, directory, platform);
    const positions = fullSourceTestPriorityPositions(ordered.length);
    assert.deepEqual(positions, [26, 28, 30, 32, 35]);
    for (const [index, file] of priority.entries())
      assert.equal(ordered[positions[index] as number], file);
    assert.deepEqual(ordered.slice(0, positions[0]), normal.slice(0, positions[0]));
    assert.deepEqual(
      ordered.filter((file) => !priority.includes(file)),
      normal,
    );
    const incomplete = selected.filter((file) => file !== priority[0]);
    assert.deepEqual(fullSourceTestAdmission(incomplete, directory, platform), incomplete);
    const duplicate = [...selected, selected[0] as string];
    assert.deepEqual(fullSourceTestAdmission(duplicate, directory, platform), duplicate);
  }
});

test("ordered runner preserves supplied process admission and failure status", {
  timeout: 15000,
}, async () => {
  const f = await fixture();
  try {
    const runnerPath = join(f.directory, "scripts/source-test-runner.ts");
    const supplied = [
      "tests/clients/ordinary.test.ts",
      orderedRelease,
      f.files.find((path) => path.startsWith("packages/fortipi-client/test/extra-")),
      "tests/clients/gates.test.ts",
    ].map((path) => {
      assert.ok(path);
      return join(f.directory, path);
    });
    const output = await promisify(execFile)(
      process.execPath,
      [runnerPath, `--concurrency=${SOURCE_TEST_CONCURRENCY}`, ...supplied],
      { cwd: f.directory, env: {}, timeout: 10_000, maxBuffer: 200_000 },
    );
    assert.match(output.stdout, /# fail 0\n/);
    const records = output.stderr
      .trim()
      .split("\n")
      .map((line) => JSON.parse(line) as Record<string, unknown>);
    assert.deepEqual(records[0], {
      diagnostic: "source-test-host",
      node: process.versions.node,
      availableParallelism: records[0]?.availableParallelism,
      files: supplied.length,
    });
    assert.deepEqual(
      records
        .filter((record) => record.diagnostic === "source-test-process" && record.event === "spawn")
        .map((record) => record.path),
      supplied.map((path) => relative(f.directory, path).replaceAll("\\", "/")),
    );
    assert.ok(
      records
        .filter((record) => record.diagnostic === "source-test-process" && record.event === "exit")
        .every((record) => record.code === 0),
    );

    const serial = await promisify(execFile)(
      process.execPath,
      [
        "--require",
        join(f.directory, "scripts/source-test-processes.ts"),
        "--test",
        "--test-reporter=tap",
        supplied[0] as string,
      ],
      { cwd: f.directory, env: {}, timeout: 10_000, maxBuffer: 200_000 },
    );
    const serialRecords = serial.stderr
      .trim()
      .split("\n")
      .map((line) => JSON.parse(line) as Record<string, unknown>);
    assert.equal(serialRecords[0]?.diagnostic, "source-test-host");
    assert.equal(serialRecords[0]?.files, 1);
    assert.equal(serialRecords[1]?.event, "spawn");
    assert.equal(serialRecords[1]?.path, "tests/clients/ordinary.test.ts");
    assert.equal(serialRecords.at(-1)?.event, "exit");
    assert.equal(serialRecords.at(-1)?.code, 0);

    const failure = join(f.directory, "tests/clients/ordered-failure.test.ts");
    await writeFile(
      failure,
      "import test from 'node:test';test('controlled failure',()=>{throw new Error('private failure');});\n",
    );
    await assert.rejects(
      promisify(execFile)(
        process.execPath,
        [runnerPath, `--concurrency=${SOURCE_TEST_CONCURRENCY}`, failure],
        { cwd: f.directory, env: {}, timeout: 10_000, maxBuffer: 200_000 },
      ),
      (error: unknown) => {
        const result = error as { code: number; stderr: string };
        assert.equal(result.code, 1);
        const exits = result.stderr
          .trim()
          .split("\n")
          .map((line) => JSON.parse(line) as Record<string, unknown>)
          .filter(
            (record) => record.diagnostic === "source-test-process" && record.event === "exit",
          );
        assert.equal(exits.length, 1);
        assert.equal(exits[0]?.path, "tests/clients/ordered-failure.test.ts");
        assert.equal(exits[0]?.code, 1);
        return true;
      },
    );
  } finally {
    await f.close();
  }
});

test("Windows executor deadline owners run without unrelated file contention", async () => {
  const directory = await mkdtemp(join(tmpdir(), "fortipi-windows-executor-schedule-"));
  try {
    const root = "packages/fortipi-executor/test",
      preclaim = join(directory, root, "preclaim.test.ts"),
      provision = join(directory, root, "provision.test.ts"),
      transport = join(directory, root, "transport.test.ts"),
      ordinary = join(directory, root, "ordinary.test.ts"),
      calls: string[][] = [];
    await mkdir(dirname(preclaim), { recursive: true });
    await writeFile(preclaim, "");
    await writeFile(provision, "");
    await writeFile(transport, "");
    await writeFile(ordinary, "");
    await tests([root], false, 10_000, {
      directory,
      windowsMetrics: true,
      execute: async (_command, args, cwd, timeout) => {
        assert.equal(cwd, directory);
        assert.ok(timeout !== undefined && timeout > 0);
        calls.push(args);
      },
    });
    assert.equal(calls.length, 4);
    for (const args of calls)
      assert.deepEqual(args.slice(0, 4), [
        "--require",
        join(directory, "scripts/windows-executor-metrics.ts"),
        "--test",
        "--test-reporter=tap",
      ]);
    assert.deepEqual(calls[0]?.slice(4), [ordinary]);
    assert.deepEqual(calls[1]?.slice(4), [preclaim]);
    assert.deepEqual(calls[2]?.slice(4), [provision]);
    assert.deepEqual(calls[3]?.slice(4), [transport]);
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test("ordinary or gates child failure blocks every later lane", { timeout: 25000 }, async () => {
  for (const failure of ["ordinary", "gates"] as const) {
    const f = await fixture(failure);
    try {
      const r = runner(f.directory);
      await assert.rejects(
        tests(roots, true, 22_000, { directory: f.directory, execute: r.execute, now: r.now }),
      );
      assert.equal(r.calls.length, failure === "ordinary" ? 1 : 9);
      assert.ok(!r.calls.flatMap((c) => c.files).includes(join(f.directory, provenance)));
      const entries = await readFile(f.journal, "utf8");
      assert.ok(!entries.includes(`${provenance}:`));
      if (failure === "ordinary") assert.ok(!entries.includes(`${gates}:`));
    } finally {
      await f.close();
    }
  }
});

test("exhausted shared time and missing or empty roots cannot start a later child", {
  timeout: 15000,
}, async () => {
  const f = await fixture();
  try {
    const r = runner(f.directory, 10_001);
    await assert.rejects(
      tests(roots, true, 10_000, { directory: f.directory, execute: r.execute, now: r.now }),
      /Full source test deadline exhausted/,
    );
    assert.equal(r.calls.length, 1);
    assert.ok(!(await readFile(f.journal, "utf8")).includes(`${gates}:`));
    await mkdir(join(f.directory, "empty"));
    for (const root of ["empty", "missing"]) {
      const unused = runner(f.directory);
      await assert.rejects(
        tests([root], true, 10_000, {
          directory: f.directory,
          execute: unused.execute,
          now: unused.now,
        }),
      );
      assert.deepEqual(unused.calls, []);
    }
  } finally {
    await f.close();
  }
});
