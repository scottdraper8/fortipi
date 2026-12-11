import assert from "node:assert/strict";
import { once } from "node:events";
import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { Readable } from "node:stream";
import test from "node:test";
import { prepare } from "../dist/assets.js";
import { CliError } from "../dist/errors.js";
import { runCommand } from "../dist/index.js";
import { config, temp } from "./fixtures.ts";

const rejectsWith = (code: string) => (error: unknown) => {
  assert.ok(error instanceof CliError);
  assert.equal(error.code, code);
  return true;
};

test("non-interactive model secrets fail closed before Wrangler and clear bounded input", async (t) => {
  const root = await temp(t);
  const operator = await config();
  operator.runtime.models.push({
    providerId: "openai",
    modelId: "gpt-5",
    auth: { kind: "secretRef", secretRef: "OPENAI_API_KEY" },
  });
  const configPath = join(root, "operator.json");
  const directory = join(root, "prepared");
  await writeFile(configPath, JSON.stringify(operator));
  await prepare(configPath, directory);

  const input = [
    "models",
    "configure",
    "--config",
    configPath,
    "--provider",
    "openai",
    "--auth",
    "binding",
    "--secret-ref",
    "OPENAI_API_KEY",
    "--directory",
    directory,
    "--secret-stdin",
    "--non-interactive",
  ];
  let calls = 0;
  let retained: Buffer | undefined;
  const execute = (
    secretInput: Readable,
    signal = new AbortController().signal,
    timeoutMs?: number,
  ) =>
    runCommand(timeoutMs === undefined ? input : [...input, "--timeout-ms", String(timeoutMs)], {
      signal,
      secretInput,
      wrangler: {
        async run(request) {
          calls++;
          assert.ok(Buffer.isBuffer(request.input));
          assert.equal(request.input.toString("utf8"), "synthetic-provider-secret\n");
          retained = request.input;
          return "";
        },
      },
    });

  await assert.rejects(execute(Readable.from([])), rejectsWith("secret_input_empty"));
  await assert.rejects(execute(Readable.from([" \t\n"])), rejectsWith("secret_input_empty"));
  await assert.rejects(
    execute(Readable.from(["\u00a0\u2028\u3000"])),
    rejectsWith("secret_input_empty"),
  );
  await assert.rejects(
    execute(Readable.from([Buffer.alloc(16385, 97)])),
    rejectsWith("secret_input_too_large"),
  );
  await assert.rejects(
    execute(Readable.from([Buffer.from([0xff])])),
    rejectsWith("secret_input_invalid"),
  );
  const tty = Object.assign(Readable.from(["echo-risk"]), { isTTY: true });
  await assert.rejects(execute(tty), rejectsWith("secret_stdin_requires_pipe"));
  const ended = Readable.from([]);
  ended.resume();
  await once(ended, "end");
  await assert.rejects(execute(ended), rejectsWith("secret_input_empty"));
  const closed = new Readable({
    read() {
      this.destroy();
    },
  });
  await assert.rejects(execute(closed), rejectsWith("secret_input_read_failed"));
  let sent = false;
  const stalled = new Readable({
    read() {
      if (!sent) {
        sent = true;
        this.push("partial-secret");
      }
    },
  });
  await assert.rejects(execute(stalled, undefined, 20), rejectsWith("secret_input_timed_out"));
  const controller = new AbortController();
  controller.abort();
  await assert.rejects(
    execute(Readable.from(["unread-secret"]), controller.signal),
    rejectsWith("cancelled"),
  );
  assert.equal(calls, 0);

  assert.deepEqual(await execute(Readable.from(["synthetic-provider-secret\n"])), {
    state: "binding_secret_uploaded",
    rolloutEvidence: "must-be-renewed",
  });
  assert.equal(calls, 1);
  assert.ok(retained);
  assert.ok(retained.every((value) => value === 0));
});
