import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { randomUUID } from "node:crypto";
import { copyFile, mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, relative, resolve } from "node:path";
import test from "node:test";
import { promisify } from "node:util";
import { repository, SOURCE_TEST_CONCURRENCY, tests } from "../../build-workspaces.ts";

const orderedRelease = "scripts/test/release/00-ordered.test.ts";
const gates = "scripts/test/release/gates.test.ts";
const renderer = "packages/fortipi-tui/test/views.test.ts";
const profiler = "scripts/test/release/source-failure-diagnostics.test.ts";
const startup = "apps/worker/test/validation/startup.test.ts";
const provenance = "packages/fortipi-cli/test/enforcer-context-provenance.test.ts";
const roots = [
  "scripts/test/release",
  "packages/fortipi-client/test",
  "packages/fortipi-tui/test",
  "packages/fortipi-cli/test",
  "apps/worker/test",
  "tests/clients",
];

async function fixture(fail?: "ordinary" | "gates") {
  const directory = await mkdtemp(join(tmpdir(), "fortipi-test-schedule-"));
  const journal = join(directory, "observed.txt");
  const files = [
    orderedRelease,
    "tests/clients/ordinary.test.ts",
    "tests/clients/gates.test.ts",
    `packages/fortipi-client/test/extra-${randomUUID()}.spec.ts`,
    renderer,
    profiler,
    startup,
    gates,
    provenance,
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
  timeout: 15000,
}, async () => {
  const f = await fixture();
  try {
    assert.ok(SOURCE_TEST_CONCURRENCY >= 1 && SOURCE_TEST_CONCURRENCY <= 4);
    const r = runner(f.directory);
    // Overlapping roots cannot duplicate a selected file; the arbitrary spec is discovered normally.
    await tests([...roots, "tests/clients"], true, 14_000, {
      directory: f.directory,
      execute: r.execute,
      now: r.now,
    });
    assert.equal(r.calls.length, 6);
    assert.equal(r.calls[0]?.files[0], join(f.directory, orderedRelease));
    const selected = r.calls.flatMap((c) => c.files);
    assert.equal(new Set(selected).size, selected.length);
    assert.deepEqual([...selected].sort(), f.files.map((p) => join(f.directory, p)).sort());
    assert.deepEqual(r.calls[1]?.files, [join(f.directory, renderer)]);
    assert.deepEqual(r.calls[2]?.files, [join(f.directory, profiler)]);
    assert.deepEqual(r.calls[3]?.files, [join(f.directory, startup)]);
    assert.deepEqual(r.calls[4]?.files, [join(f.directory, gates)]);
    assert.deepEqual(r.calls[5]?.files, [join(f.directory, provenance)]);
    assert.ok(r.calls.every((c) => c.timeout + c.began === 14_000));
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

    for (const root of [
      "tests/clients",
      "packages/fortipi-tui/test",
      "scripts/test/release",
      "packages/fortipi-cli/test",
      "apps/worker/test",
    ]) {
      await writeFile(f.journal, "");
      const subset = runner(f.directory);
      await tests([root], true, 10_000, {
        directory: f.directory,
        execute: subset.execute,
        now: subset.now,
      });
      assert.equal(subset.calls.length, root === "scripts/test/release" ? 3 : 1);
      assert.deepEqual(
        subset.calls.flatMap((call) => call.files).sort(),
        f.files
          .filter((p) => p.startsWith(`${root}/`))
          .map((p) => join(f.directory, p))
          .sort(),
      );
    }
  } finally {
    await f.close();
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
      ordinary = join(directory, root, "ordinary.test.ts"),
      calls: string[][] = [];
    await mkdir(dirname(preclaim), { recursive: true });
    await writeFile(preclaim, "");
    await writeFile(provision, "");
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
    assert.equal(calls.length, 3);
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
  } finally {
    await rm(directory, { recursive: true, force: true });
  }
});

test("ordinary or gates child failure blocks every later lane", { timeout: 15000 }, async () => {
  for (const failure of ["ordinary", "gates"] as const) {
    const f = await fixture(failure);
    try {
      const r = runner(f.directory);
      await assert.rejects(
        tests(roots, true, 10_000, { directory: f.directory, execute: r.execute, now: r.now }),
      );
      assert.equal(r.calls.length, failure === "ordinary" ? 1 : 5);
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
