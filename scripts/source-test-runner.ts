import { pipeline } from "node:stream/promises";
import { run } from "node:test";
import { tap } from "node:test/reporters";
import { fileURLToPath } from "node:url";
import { observeSourceTestProcesses, sourceRecoveryPath } from "./source-test-processes.ts";

const preload = fileURLToPath(new URL("./source-test-processes.ts", import.meta.url));

export async function main(arguments_: readonly string[]): Promise<void> {
  const concurrencyMatch = /^--concurrency=([1-4])$/.exec(arguments_[0] ?? "");
  const files = arguments_.slice(1);
  if (
    concurrencyMatch === null ||
    files.length === 0 ||
    files.length > 512 ||
    new Set(files).size !== files.length ||
    files.some((file) => sourceRecoveryPath(file) === null)
  )
    throw new Error("Invalid source test selection");
  if (!observeSourceTestProcesses(files)) throw new Error("Source test observer unavailable");

  const tests = run({
    files: [...files],
    concurrency: Number(concurrencyMatch[1]),
    isolation: "process",
    execArgv: ["--require", preload],
  });
  let failed = false;
  tests.on("test:fail", () => {
    failed = true;
  });
  await pipeline(tests.compose(tap), process.stdout, { end: false });
  if (failed) process.exitCode = 1;
}

if (import.meta.main) await main(process.argv.slice(2));
