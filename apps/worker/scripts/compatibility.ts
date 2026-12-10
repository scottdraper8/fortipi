import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { assertWorkerdCompatibilityFlags } from "../../../scripts/workerd-security.ts";

export async function canonicalWorkerCompatibility(): Promise<{
  date: string;
  flags: string[];
}> {
  const config = JSON.parse(
    await readFile(resolve(dirname(fileURLToPath(import.meta.url)), "../wrangler.jsonc"), "utf8"),
  ) as { compatibility_date?: unknown; compatibility_flags?: unknown };
  assert.equal(config.compatibility_date, "2026-11-10");
  assertWorkerdCompatibilityFlags(config.compatibility_flags);
  return { date: config.compatibility_date, flags: [...config.compatibility_flags] };
}
