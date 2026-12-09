import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import type { CredentialMint, Protocol, ResourceScope } from "fortipi-contract";
import { spawn as ptySpawn } from "node-pty";
import { argv } from "../dist/argv.js";
import { readConfig } from "../dist/config.js";
import { type CommandContext, runCommand } from "../dist/index.js";
import type { AuthInteraction } from "../dist/model-auth.js";
import { readProtected } from "../dist/profiles.js";
import type { SetupResult } from "../dist/setup.js";
import { config, temp } from "./fixtures.ts";

const execute = promisify(execFile);
const bin = fileURLToPath(new URL("../dist/bin.js", import.meta.url));
const emptyScope = (): ResourceScope => ({
  agentIds: [],
  workspaceIds: [],
  conversationIds: [],
  actions: [],
  tools: [],
  executorIds: [],
  backendIds: [],
});

async function harness(
  t: Parameters<typeof temp>[0],
  fault?: "deploy" | "credential",
  oauth = false,
) {
  const root = await temp(t);
  const operator = await config();
  operator.runtime.workspace = {
    kind: "local",
    executorId: "workspace-device",
    rootBindingId: "workspace-root",
  };
  operator.runtime.models.push(
    oauth
      ? {
          providerId: "anthropic",
          modelId: "claude-sonnet-4-5",
          auth: { kind: "oauth", providerId: "anthropic" },
        }
      : {
          providerId: "openai",
          modelId: "gpt-5",
          auth: { kind: "secretRef", secretRef: "OPENAI_API_KEY" },
        },
  );
  const input = join(root, "operator.json");
  const directory = join(root, "prepared");
  await writeFile(input, JSON.stringify(operator));
  const journalPath = join(root, operator.deployment.name, "setup-default.json");
  const journal = async () => JSON.parse(await readFile(journalPath, "utf8"));
  const calls: string[] = [];
  let modelReady = true;
  let targetReady = true;
  let minted: unknown;
  let oauthState = "";
  let ingested = false;
  const answers = [
    "0",
    "first-agent",
    "client",
    "client",
    "yes",
    "yes",
    "",
    "",
    "",
    "agents.read,conversations.create",
    "",
    "",
    "",
    "all",
    "login",
    "yes",
  ];
  const interaction: AuthInteraction = {
    async prompt(prompt) {
      if (prompt.type === "select" && prompt.options.some((o) => o.id === "copy_code"))
        return "copy_code";
      if (prompt.type === "manual_code") return `synthetic-code#${oauthState}`;
      const answer = answers.shift();
      assert.notEqual(answer, undefined, "unexpected setup question");
      return answer as string;
    },
    async notify(event) {
      if (event.type === "auth_url")
        oauthState = new URL(event.url).searchParams.get("state") ?? "";
      assert.equal(JSON.stringify(event).includes("synthetic-issued-token"), false);
    },
  };
  const scope = emptyScope();
  const workspace = {
    workspaceId: "workspace-first",
    bindingVersion: 1,
    config: operator.runtime.workspace,
    revision: "0",
    manifestHash: "a".repeat(64),
    availability: "available",
  };
  const agent = {
    agentId: "agent-first",
    name: "first-agent",
    configVersion: 1,
    model: { providerId: "cloudflare", modelId: "@cf/meta/llama-3.3-70b-instruct-fp8-fast" },
    status: "idle",
  };
  const protocol = (): Protocol => ({
    protocolVersion: "1.0",
    schemaVersion: "1.0.0",
    deploymentId: "actual-authority-id",
    supportedVersions: ["1.0"],
    features: [],
    schemas: [],
    models: operator.runtime.models.map((m) => ({
      providerId: m.providerId,
      modelId: m.modelId,
      capabilities: [],
      available: modelReady,
    })),
    infrastructure: operator.runtime.infrastructure,
    limits: {
      jsonBytes: 1048576,
      outputFrameBytes: 16384,
      chunkBytes: 1024,
      uploadTtlMs: 60000,
      ticketTtlMs: 10000,
      rpcDeadlineMs: 1000,
      replayPage: 100,
      socketBufferBytes: 65536,
      socketBufferFrames: 16,
    },
    retention: { kind: "conversation-lifetime", retainedFloor: 0 },
    backends: [{ kind: "native", available: true, confinement: "host" }],
  });
  const response = (value: unknown, status = 200) =>
    new Response(JSON.stringify(value), {
      status,
      headers: { "content-type": "application/json" },
    });
  const context: CommandContext = {
    profileDirectory: root,
    signal: new AbortController().signal,
    interaction,
    wrangler: {
      async run(request) {
        const state = await journal();
        assert.ok(
          state.setupId &&
            state.plan.workspace.requestId &&
            state.plan.agent.requestId &&
            state.plan.credential.requestId,
          "IDs must persist before Wrangler effects",
        );
        assert.equal(JSON.stringify(state).includes("synthetic-issued-token"), false);
        const kind = request.args.slice(0, 2).join(" ");
        if (request.args[0] === "login") {
          calls.push("wrangler:login");
          assert.equal(state.pending.stage, "login");
          return "";
        }
        if (kind === "secret list") {
          calls.push("wrangler:names");
          return JSON.stringify([
            { name: "EXISTING_PROVIDER_KEY" },
            { name: "OPENAI_API_KEY" },
            { name: "FORTIPI_MODEL_AUTH_KEY" },
          ]);
        }
        if (kind === "secret put") {
          calls.push("wrangler:bootstrap");
          assert.equal(
            request.args[2],
            "FORTIPI_ADMIN_TOKEN",
            "an existing provider key must never be replaced",
          );
          const profile = (await readProtected(join(root, "default.json"))) as { token: string };
          assert.ok(
            request.input === profile.token && !request.args.includes(profile.token),
            "persisted bootstrap travels only through stdin",
          );
          assert.equal(state.pending.stage, "deploy");
          return "";
        }
        assert.equal(request.args[0], "deploy");
        calls.push("wrangler:deploy");
        assert.equal(state.pending.stage, "deploy");
        if (fault === "deploy") throw new Error("synthetic reply lost after remote deployment");
        assert.ok(request.outputFile);
        await writeFile(
          request.outputFile,
          `${JSON.stringify({
            type: "deploy",
            version: 1,
            worker_name: operator.deployment.name,
            version_id: "12345678-1234-4234-8234-123456789abc",
            targets: [operator.deployment.origin],
          })}\n`,
        );
        return "";
      },
    },
    transport: async (url, init) => {
      const target = new URL(String(url));
      assert.equal(target.origin, operator.deployment.origin);
      if (target.pathname === "/health") return response({ status: "ok", protocolVersion: "1.0" });
      calls.push(`${init?.method}:${target.pathname}`);
      const profile = (await readProtected(join(root, "default.json"))) as { token: string };
      assert.ok(
        new Headers(init?.headers).get("authorization") === `Bearer ${profile.token}`,
        "exact protected bootstrap identity required",
      );
      const body = init?.body ? JSON.parse(String(init.body)) : undefined;
      if (target.pathname === "/v1/admin/models/anthropic/auth") {
        if (init?.method === "GET")
          return response({
            providerId: "anthropic",
            version: ingested ? 1 : null,
            generation: ingested ? 1 : 0,
            state: ingested ? "configured" : "absent",
          });
        assert.equal(init?.method, "PUT");
        const state = await journal();
        assert.equal(state.pending.stage, "provider");
        assert.equal(body.requestId, state.pending.requestId);
        assert.equal(body.credential.access, "synthetic-oauth-access");
        assert.equal(body.credential.refresh, "synthetic-oauth-refresh");
        assert.equal(JSON.stringify(state).includes(body.credential.access), false);
        ingested = true;
        return response({
          providerId: "anthropic",
          version: 1,
          generation: 1,
          state: "configured",
        });
      }
      if (init?.method === "POST") {
        const state = await journal();
        assert.equal(
          state.pending.requestId,
          body.requestId,
          "intent must be on disk before the transport sees a mutation",
        );
        if (target.pathname === "/v1/workspaces") {
          assert.deepEqual(body, state.plan.workspace);
          return response(workspace, 201);
        }
        if (target.pathname === "/v1/agents") {
          assert.deepEqual(body, state.plan.agent);
          return response(agent, 201);
        }
        assert.equal(target.pathname, "/v1/admin/credentials");
        assert.deepEqual(body.grants[0].resources, {
          ...scope,
          agentIds: [agent.agentId],
          workspaceIds: [workspace.workspaceId],
          conversationIds: state.plan.includeAgentConversations ? ["*"] : [],
          actions: ["agents.read", "conversations.create"],
        });
        assert.equal(body.role, "client");
        const reservation = (await readProtected(join(root, "client.json"))) as {
          requestId: string;
          state: string;
        };
        assert.equal(reservation.requestId, body.requestId);
        assert.equal(reservation.state, "pending");
        minted = body;
        if (fault === "credential") throw new Error("synthetic one-time response lost");
        return response(
          {
            credential: { credentialId: "credential-first", generation: 1, grantVersion: 1 },
            role: "client",
            state: "issued",
            token: "synthetic-issued-token",
          },
          201,
        );
      }
      if (target.pathname === "/v1/protocol") return response(protocol());
      if (target.pathname === "/v1/admin/configuration") return response(operator.runtime);
      if (target.pathname === "/v1/workspaces/workspace-first") return response(workspace);
      if (target.pathname === "/v1/agents/agent-first") return response(agent);
      if (target.pathname === "/v1/executors")
        return response({
          items: ["my-device", "workspace-device"].map((executorId) => ({
            executorId,
            ledgerId: `${executorId}-ledger`,
            ledgerInstanceId: `${executorId}-instance`,
            generation: 1,
            connectionEpoch: 1,
            platform: "linux",
            caseBehavior: "sensitive",
            confinement: "host",
            capabilities: [],
            rootBindingIds: ["workspace-root"],
            state: targetReady ? "online" : "offline",
            transferLimits: {
              chunkBytes: 1024,
              fileBytes: 1024,
              snapshotBytes: 1024,
              artifactBytes: 1024,
              manifestEntries: 10,
            },
          })),
        });
      assert.fail(`unexpected controlled route ${target.pathname}`);
    },
  };
  const run = async (nonInteractive = false) =>
    (await runCommand(
      [
        "setup",
        "--config",
        input,
        "--directory",
        directory,
        ...(nonInteractive ? ["--non-interactive"] : []),
      ],
      context,
    )) as SetupResult;
  return {
    root,
    input,
    directory,
    calls,
    context,
    run,
    journal,
    answers,
    minted: () => minted,
    models: (value: boolean) => {
      modelReady = value;
    },
    targets: (value: boolean) => {
      targetReady = value;
    },
  };
}

test("guided setup composes real commands with persisted explicit grants, readiness waits and mutation-free resume", async (t) => {
  const h = await harness(t);
  await assert.rejects(h.run(true), /setup_choices_require_terminal/);
  assert.equal(h.calls.length, 0, "canonical config alone cannot authorize initial grants");
  h.models(false);
  const waiting = await h.run();
  assert.equal(waiting.state, "setup-pending");
  assert.equal(waiting.reason, "selected_model_not_ready");
  assert.equal(
    h.calls.some((c) => c.startsWith("POST:")),
    false,
  );
  assert.equal(h.answers.length, 0);
  h.models(true);
  h.targets(false);
  const registered = await h.run(true);
  assert.equal(registered.state, "setup-pending");
  assert.equal(registered.reason, "workspace_or_execution_target_not_ready");
  assert.ok(h.minted());
  const mint = h.minted() as CredentialMint;
  assert.equal(mint.role, "client");
  const grant = mint.grants[0];
  assert.ok(grant);
  assert.deepEqual(grant.resources.conversationIds, ["*"]);
  assert.deepEqual(grant.resources.agentIds, ["agent-first"]);
  assert.deepEqual(grant.resources.actions, ["agents.read", "conversations.create"]);
  h.targets(true);
  const complete = await h.run(true);
  assert.equal(complete.state, "setup-completed");
  assert.equal(h.calls.filter((c) => c === "wrangler:deploy").length, 1);
  assert.equal(h.calls.filter((c) => c.startsWith("POST:")).length, 3);
  const delivered = (await readProtected(join(h.root, "client.json"))) as { token: string };
  assert.ok(delivered.token === "synthetic-issued-token");
  assert.equal(JSON.stringify(complete).includes(delivered.token), false);
  assert.equal(JSON.stringify(await h.journal()).includes(delivered.token), false);
  const cfg = await readConfig(h.input);
  assert.equal(cfg.runtime.infrastructure.profile, "free");
  const prepared = JSON.parse(await readFile(join(h.directory, "wrangler.json"), "utf8"));
  assert.equal(prepared.containers, undefined);
  assert.equal(prepared.worker_loaders, undefined);
  // Exercise deployment's own reserved file and cleanup with the real adapter/resolver.
  // Fixed local Node children replace Wrangler/provider/auth behavior entirely.
  const failedChild = await execute(
    process.execPath,
    [
      "--input-type=module",
      "-e",
      `import assert from 'node:assert/strict';
       import childProcess from 'node:child_process';
       import { readFileSync, lstatSync } from 'node:fs';
       import { syncBuiltinESMExports } from 'node:module';
       import { mock } from 'node:test';
       import { CliError, errorDiagnostic } from ${JSON.stringify(new URL("../dist/errors.js", import.meta.url).href)};
       const prepared = ${JSON.stringify(h.directory)};
       const originalSpawn = childProcess.spawn;
       const closed = [];
       let launched = 0, outputPath, reserved, fileWritten = false, reservationStable = false;
       let originalFailure, failure;
       const stamp = '2026-11-30T12:00:00.000Z';
       const formatterPath = ${JSON.stringify(fileURLToPath(import.meta.resolve("esbuild")))};
       const formatterProgram = \`
         const assert = require('node:assert/strict');
         const { stripVTControlCharacters } = require('node:util');
         const esbuild = require(FORMATTER_PATH);
         assert.equal(esbuild.version, '0.28.2');
         const headline = 'Your Worker failed validation because it exceeded startup limits.';
         const resource = '/accounts/' + 'a'.repeat(32) + '/workers/scripts/fortipi/versions';
         const apiText = 'A request to the Cloudflare API (' + resource + ') failed.';
         assert.ok(apiText.length > 100, 'Use the realistic long upload API error headline');
         const note = [
           'Uncaught Error: private-startup-note-canary [code: 10021]',
           '  at index.js:7:3',
           '✘ [ERROR] ' + headline,
           'private-multiline-note-canary',
         ].join('\\\\n');
         const helper = [
           headline, '', apiText, ' - ' + note, '',
           'To ensure fast responses, there are constraints on Worker startup, such as how much CPU it can use, or how long it can take. Your Worker has hit one of these startup limits. Try reducing the amount of work done during startup (outside the event handler), either by removing code or relocating it inside the event handler.',
           '', 'Refer to https://developers.cloudflare.com/workers/platform/limits/#worker-startup-time for more details',
         ].join('\\\\n');
         const [firstLine, ...otherLines] = helper.split('\\\\n');
         const helperOutput = esbuild.formatMessagesSync([
           { text: firstLine, notes: otherLines.map(text => ({ text })) },
         ], { kind: 'error', color: true, terminalWidth: undefined }).join('\\\\n');
         const apiOutput = esbuild.formatMessagesSync([
           { text: apiText, notes: [
             { text: note },
             { text: '\\\\nIf you think this is a bug, please open an issue at: https://github.com/cloudflare/workers-sdk/issues/new/choose' },
           ] },
         ], { kind: 'error', color: true, terminalWidth: undefined }).join('\\\\n');
         assert.ok(helperOutput.includes('\\\\x1b[') && apiOutput.includes('\\\\x1b['));
         const normalizedHelper = stripVTControlCharacters(helperOutput).trimEnd().split('\\\\n');
         const normalizedApi = stripVTControlCharacters(apiOutput).trimEnd().split('\\\\n');
         assert.equal(normalizedHelper[0], '✘ [ERROR] ' + headline);
         assert.equal(normalizedApi[0], '✘ [ERROR] ' + apiText);
         for (const lines of [normalizedHelper, normalizedApi]) {
           assert.ok(lines.slice(1).every(line => line === '' || line.startsWith('  ')),
             'Only the actual pinned formatter root headline may be unindented');
           assert.ok(lines.some(line => line.startsWith('  ') && line.includes('✘ [ERROR] ' + headline)),
             'A forged multiline-note headline stays inside the indented note body');
         }
         const framed = helperOutput + '\\\\n' + apiOutput + '\\\\n';
         assert.equal(stripVTControlCharacters(framed).split('\\\\n').filter(line => line.startsWith('✘ [ERROR] ')).length, 2);
         assert.ok(Buffer.byteLength(framed) < 65536);
         process.stderr.write(framed);
       \`.replace('FORMATTER_PATH', JSON.stringify(formatterPath));
       const rows = [
         { type: 'wrangler-session', version: 1, wrangler_version: '4.172.1',
           command_line_args: ['deploy', 'private-argv-canary'], log_file_path: 'private-logpath-canary', timestamp: stamp },
         { type: 'command-failed', version: 1, code: 10021, message: 'private-error-canary', timestamp: stamp },
       ].map((row) => JSON.stringify(row)).join('\\n') + '\\n';
       mock.method(childProcess, 'spawn', (command, args, options) => {
         const index = launched++;
         assert.ok(index < 2);
         assert.equal(command, process.execPath);
         assert.ok(args[0].replaceAll(String.fromCharCode(92), '/').endsWith('/wrangler/bin/wrangler.js'));
         assert.equal(options.cwd, prepared);
         assert.equal(options.shell, false);
         assert.deepEqual(options.stdio, ['pipe', 'pipe', 'pipe']);
         assert.equal(options.env.FORTIPI_ADMIN_TOKEN, undefined);
         assert.equal(options.env.CLOUDFLARE_API_TOKEN, 'synthetic-cf-role');
         let program;
         if (index === 0) {
           assert.deepEqual(args.slice(1, 4), ['secret', 'put', 'FORTIPI_ADMIN_TOKEN']);
           assert.equal(options.env.WRANGLER_OUTPUT_FILE_PATH, undefined);
           program = "let input='';process.stdin.on('data',b=>{input+=b;});process.stdin.on('end',()=>{if(input!==" +
             JSON.stringify(process.env.FORTIPI_ADMIN_TOKEN) + ")process.exitCode=2;});process.stdin.resume();";
         } else {
           assert.equal(args[1], 'deploy');
           outputPath = options.env.WRANGLER_OUTPUT_FILE_PATH;
           assert.equal(typeof outputPath, 'string');
           reserved = lstatSync(outputPath);
           assert.ok(reserved.isFile() && !reserved.isSymbolicLink() && reserved.nlink === 1 && reserved.size === 0);
           program = "require('node:fs').appendFileSync(process.env.WRANGLER_OUTPUT_FILE_PATH," +
             JSON.stringify(rows) + ");process.stdin.resume();process.exitCode=1;";
           // Real pinned formatter assertions run in this SAME child before its existing JSONL write.
           program = formatterProgram + program;
         }
         const child = originalSpawn(command, ['-e', program], options);
         child.once('close', (code, signal) => {
           closed.push([code, signal]);
           if (index === 1) {
             const stat = lstatSync(outputPath);
             fileWritten = readFileSync(outputPath, 'utf8') === rows;
             reservationStable = stat.dev === reserved.dev && stat.ino === reserved.ino &&
               stat.nlink === 1 && stat.size === Buffer.byteLength(rows);
           }
         });
         return child;
       });
       syncBuiltinESMExports();
       try {
         // Import after substitution: the real adapter can launch only these fixed children.
         const { wrangler } = await import(${JSON.stringify(new URL("../dist/wrangler.js", import.meta.url).href)});
         const { deploy } = await import(${JSON.stringify(new URL("../dist/deployment.js", import.meta.url).href)});
         const observedPort = { async run(request) {
           try { return await wrangler.run(request); }
           catch (error) { originalFailure = error; throw error; }
         } };
         try { await deploy(prepared, { bootstrap: 'existing' }, observedPort); }
         catch (error) { failure = error; }
       } finally {
         mock.restoreAll();
         syncBuiltinESMExports();
       }
       assert.ok(failure instanceof CliError);
       assert.equal(failure, originalFailure);
       let cleanupAbsent = false;
       try { lstatSync(outputPath); }
       catch (error) { if (error.code !== 'ENOENT') throw error; cleanupAbsent = true; }
       const wire = errorDiagnostic(failure, true);
       let diagnostic;
       try { diagnostic = JSON.parse(wire); }
       catch { diagnostic = { error: { code: wire } }; }
       console.log(JSON.stringify({ launched, closed, fileWritten, reservationStable, cleanupAbsent,
         sameError: failure === originalFailure, code: failure.code, exitCode: failure.exitCode,
         defaultText: errorDiagnostic(failure), diagnostic }));`,
    ],
    {
      env: {
        PATH: "/synthetic-no-tools",
        ...(process.platform === "win32"
          ? {
              SystemRoot: process.env.SystemRoot,
              WINDIR: process.env.WINDIR,
              TEMP: process.env.TEMP,
              TMP: process.env.TMP,
            }
          : {}),
        FORTIPI_ADMIN_TOKEN: "synthetic-bootstrap-admin-token-at-least-32-bytes",
        CLOUDFLARE_API_TOKEN: "synthetic-cf-role",
        CLOUDFLARE_ACCOUNT_ID: "synthetic-cf-account",
      },
      timeout: 15000,
    },
  );
  for (const canary of [
    "private-argv-canary",
    "private-logpath-canary",
    "private-error-canary",
    "private-startup-note-canary",
    "private-multiline-note-canary",
    "synthetic-bootstrap-admin-token-at-least-32-bytes",
    "synthetic-cf-role",
    "synthetic-cf-account",
  ]) {
    assert.equal(failedChild.stdout.includes(canary), false);
    assert.equal(failedChild.stderr.includes(canary), false);
  }
  const failed = JSON.parse(failedChild.stdout) as {
    launched: number;
    closed: [number | null, string | null][];
    fileWritten: boolean;
    reservationStable: boolean;
    cleanupAbsent: boolean;
    sameError: boolean;
    code: string;
    exitCode: number;
    defaultText: string;
    diagnostic: {
      error: {
        code: string;
        wrangler?: {
          operation?: string;
          boundary?: string;
          exitCode?: number | null;
          commandFailed?: true | null;
          commandCode?: number | null;
          startupHelper?: true | null;
        };
      };
    };
  };
  assert.equal(failed.launched, 2);
  assert.deepEqual(failed.closed, [
    [0, null],
    [1, null],
  ]);
  assert.equal(
    failed.fileWritten,
    true,
    "That deploy child wrote its own reserved JSONL before close",
  );
  assert.equal(failed.reservationStable, true);
  assert.equal(
    failed.cleanupAbsent,
    true,
    "Original failure cleanup still removes the scratch file",
  );
  assert.equal(failed.sameError, true);
  assert.equal(failed.code, "wrangler_failed_or_uncertain");
  assert.equal(failed.exitCode, 1);
  assert.equal(failed.defaultText, "wrangler_failed_or_uncertain");
  assert.equal(failed.diagnostic.error.code, failed.code);
  assert.equal(failed.diagnostic.error.wrangler?.operation, "deploy");
  assert.equal(failed.diagnostic.error.wrangler?.boundary, "close");
  assert.equal(failed.diagnostic.error.wrangler?.exitCode, 1);
  assert.equal(
    failed.diagnostic.error.wrangler?.commandCode,
    10021,
    "The same failed deploy child's reserved file supplies only its documented command code",
  );
  assert.equal(failed.diagnostic.error.wrangler?.commandFailed, true);
  assert.equal(
    failed.diagnostic.error.wrangler?.startupHelper,
    true,
    "Only the same real child, verified formatter frames and original 10021 file may supply the startup helper observation",
  );
});

test("resuming an older setup journal preserves its exact conversation scope", async (t) => {
  const h = await harness(t);
  h.models(false);
  assert.equal((await h.run()).state, "setup-pending");
  const journal = await h.journal();
  delete journal.plan.includeAgentConversations;
  const operator = await readConfig(h.input);
  const path = join(h.root, operator.deployment.name, "setup-default.json");
  await writeFile(path, JSON.stringify(journal), { mode: 0o600 });
  h.models(true);
  assert.equal((await h.run(true)).state, "setup-completed");
  const mint = h.minted() as CredentialMint;
  const grant = mint.grants[0];
  assert.ok(grant);
  assert.deepEqual(grant.resources.conversationIds, []);
});

test("lost deployment and one-time credential replies preserve identities and refuse blind replay", async (t) => {
  for (const fault of ["deploy", "credential"] as const) {
    const h = await harness(t, fault);
    const first = await h.run();
    assert.equal(first.state, "setup-uncertain");
    assert.equal(first.exitCode, 1);
    const before = await h.journal();
    assert.equal(before.pending.stage, fault);
    const identity = await readProtected(join(h.root, "default.json"));
    const mutations = h.calls.filter(
      (c) => c.startsWith("POST:") || c.startsWith("wrangler:"),
    ).length;
    const second = await h.run(true);
    assert.equal(second.state, "setup-uncertain");
    assert.equal(second.setupId, first.setupId);
    assert.equal(second.requestId, first.requestId);
    assert.deepEqual(await readProtected(join(h.root, "default.json")), identity);
    assert.equal(
      h.calls.filter((c) => c.startsWith("POST:") || c.startsWith("wrangler:")).length,
      mutations,
    );
    assert.equal(JSON.stringify(await h.journal()).includes("synthetic-issued-token"), false);
  }
});

test("guided provider readiness uses the real Pi copy-code flow and preserves an unknown existing model-auth key", async (t) => {
  const h = await harness(t, undefined, true);
  const original = globalThis.fetch;
  t.after(() => {
    globalThis.fetch = original;
  });
  let exchanges = 0;
  globalThis.fetch = async (url) => {
    assert.equal(String(url), "https://platform.claude.com/v1/oauth/token");
    exchanges++;
    return Response.json({
      access_token: "synthetic-oauth-access",
      refresh_token: "synthetic-oauth-refresh",
      expires_in: 3600,
    });
  };
  const ready = await h.run();
  assert.equal(ready.state, "setup-completed");
  assert.equal(exchanges, 1);
  assert.equal(h.calls.filter((c) => c === "PUT:/v1/admin/models/anthropic/auth").length, 1);
  assert.equal(JSON.stringify(await h.journal()).includes("synthetic-oauth-"), false);
  await assert.rejects(readFile(join(h.root, "fortipi-example/model-auth-key.json")), {
    code: "ENOENT",
  });
  assert.equal((await h.run(true)).state, "setup-completed");
  assert.equal(exchanges, 1, "acknowledged setup must not start another provider login");
});

test("interactive init uses an actual terminal; pipe/noninteractive inputs fail closed and cancellation writes no config", {
  timeout: 15000,
}, async (t) => {
  const root = await temp(t);
  assert.equal(
    argv(["setup", "--config", "operator.json", "--directory", "prepared"]).command,
    "setup",
  );
  for (const command of ["init", "setup"]) {
    for (const mode of [[], ["--non-interactive"]]) {
      await assert.rejects(
        execute(
          process.execPath,
          [
            bin,
            command,
            "--config",
            join(root, "blocked.json"),
            ...(command === "setup" ? ["--directory", join(root, "blocked")] : []),
            ...mode,
          ],
          { timeout: 3000 },
        ),
        (e: unknown) => {
          const error = e as { stderr: string };
          assert.match(
            error.stderr,
            /interactive_terminal_required|setup_choices_require_terminal/,
          );
          return true;
        },
      );
    }
  }
  const input = join(root, "interactive.json");
  const replies = [
    "guided-example",
    "https://guided.example.workers.dev",
    "",
    "cloudflare",
    "@cf/meta/llama-3.3-70b-instruct-fp8-fast",
    "local",
    "workspace-device",
    "workspace-root",
    "native",
    "execution-device",
    "host",
    "explicit",
    "execution-device",
    "yes",
  ];
  const prompts = [
    "Deployment name",
    "Exact HTTPS",
    "Cloudflare account ID",
    "Model provider",
    "Model ID",
    "Workspace storage",
    "Workspace executor ID",
    "Workspace root binding ID",
    "Execution backend",
    "Execution executor ID",
    "Registered executor confinement",
    "Routing preference",
    "Routing target IDs",
    "Write this configuration?",
  ];
  async function terminal(path: string, cancel: boolean) {
    const child = ptySpawn(process.execPath, [bin, "init", "--config", path, "--json"], {
      name: "xterm-256color",
      cols: 120,
      rows: 50,
      cwd: root,
      env: { PATH: process.env.PATH ?? "", TERM: "xterm-256color", LANG: "C" },
    });
    let output = "",
      at = 0;
    const timer = setTimeout(() => child.kill(), 10000);
    const completion = new Promise<number>((accept) =>
      child.onExit(({ exitCode }) => accept(exitCode)),
    );
    child.onData((bytes) => {
      output += bytes;
      if (output.includes(prompts[at] ?? "never-matching-complete")) {
        child.write(cancel ? "\u0003" : `${replies[at]}\r`);
        at++;
      }
    });
    const code = await completion;
    clearTimeout(timer);
    assert.equal(code, cancel ? 130 : 0, output);
    return output;
  }
  const output = await terminal(input, false);
  assert.match(output, /"state":"initialized"/);
  const created = await readConfig(input);
  assert.deepEqual(created.runtime.workspace, {
    kind: "local",
    executorId: "workspace-device",
    rootBindingId: "workspace-root",
  });
  assert.deepEqual(created.runtime.execution, {
    kind: "native",
    executorId: "execution-device",
    trust: "host",
  });
  assert.equal(created.runtime.infrastructure.profile, "free");
  const cancelled = join(root, "cancelled.json");
  await terminal(cancelled, true);
  await assert.rejects(readFile(cancelled), { code: "ENOENT" });
});
