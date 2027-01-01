import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { randomUUID, X509Certificate } from "node:crypto";
import { chown, lstat, mkdir, readFile, realpath, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { connect, getCACertificates } from "node:tls";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import type { Runtime } from "../../../apps/worker/test/integration/runtime.ts";
import type {
  ModelConfig,
  Protocol,
  WorkspaceBinding,
} from "../../../packages/fortipi-contract/dist/index.js";
import type { Profile } from "../../../packages/fortipi-executor/dist/index.js";
import { fixtureTLS, syntheticWorkersHostname } from "../../../tests/clients/fixture-tls.ts";
import type { RoleContext } from "../../../tests/clients/roles.ts";
import {
  assertIsolatedSyntheticOrigin,
  isolatedOriginEnvironment,
  proveOnlyLoopback,
  verifyNamespaceAncestor,
} from "./synthetic-workers-origin-linux.ts";

const run = promisify(execFile);
const origin = `https://${syntheticWorkersHostname}`;
const script = fileURLToPath(import.meta.url);
const stages = [
  "admission",
  "namespace",
  "fixture",
  "workerd",
  "tls",
  "sdk",
  "workspace",
  "native",
  "cleanup",
] as const;
type Stage = (typeof stages)[number];
let stage: Stage = "admission";
const refusal = "Operated Workers HTTPS fixture refused: ";
const receipt = Object.freeze({
  schemaVersion: 1,
  outcome: "pass",
  componentOnly: true,
  distinctNetworkAndMountNamespaces: true,
  defaultHttpsPort: true,
  actualOwnedWorkerd: true,
  untrustedCaRefused: true,
  exactFixtureLeaf: true,
  configuredFreePolicy: true,
  sdkHttpsAndWssSameLogicalDeployment: true,
  scopedClientOutsideConversationDenied: true,
  computerGenesisReadBack: true,
  nativeScopedRegistrationAndIdleLedger: true,
  toolJobs: 0,
});

function handshake(ca: Buffer | []) {
  return new Promise<Buffer>((resolve, reject) => {
    const socket = connect({
      host: syntheticWorkersHostname,
      servername: syntheticWorkersHostname,
      port: 443,
      ca,
      rejectUnauthorized: true,
    });
    let peer: Buffer | undefined;
    let failure: unknown;
    const timer = setTimeout(() => socket.destroy(new Error("Fixture TLS deadline")), 5_000);
    socket.once("error", (error) => {
      failure = error;
    });
    socket.once("close", () => {
      clearTimeout(timer);
      if (failure || !peer) reject(failure ?? new Error("Fixture TLS socket closed"));
      else resolve(peer);
    });
    socket.once("secureConnect", () => {
      try {
        assert.ok(socket.authorized && socket.remoteAddress === "127.0.0.1");
        peer = socket.getPeerCertificate().raw;
      } catch (error) {
        failure = error;
      } finally {
        socket.destroy();
      }
    });
  });
}

async function proveNative(
  root: string,
  roles: RoleContext,
  protocol: Protocol,
  workspace: WorkspaceBinding,
  agentId: string,
  conversationId: string,
  signal: AbortSignal,
) {
  const [{ spawnOwnedRuntime }, { stopOperatedProcess }, native] = await Promise.all([
    import("../../../apps/worker/test/owned-runtime.ts"),
    import("../../../apps/worker/test/integration/runtime.ts"),
    import("../../../packages/fortipi-executor/dist/index.js"),
  ]);
  const bin = fileURLToPath(
    new URL("../../../packages/fortipi-executor/dist/bin.js", import.meta.url),
  );
  const directory = join(root, "native");
  await mkdir(directory, { mode: 0o700 });
  const workspaceRoot = join(directory, "workspace");
  await mkdir(workspaceRoot, { mode: 0o700 });
  const env = await isolatedOriginEnvironment(join(directory, "process"), join(root, "ca.pem"));
  const profilePath = join(directory, "profile.json");
  const executorId = randomUUID();
  const resources = {
    agentIds: [agentId],
    conversationIds: [conversationId],
    workspaceIds: [workspace.workspaceId],
    executorIds: [executorId],
    backendIds: [],
    tools: [],
    actions: ["tickets.mint", "executors.register"],
  };
  const role = await roles.issue({
    role: "executor",
    executorId,
    requestId: randomUUID(),
    expiresAt: Date.now() + 300_000,
    grants: [{ grantId: randomUUID(), version: 1, resources }],
  });
  const profile: Profile = {
    version: 1,
    origin,
    deploymentId: protocol.deploymentId,
    executorId,
    executorGeneration: 1,
    credential: role.credential,
    token: role.token,
    ledgerId: randomUUID(),
    resources,
    bindings: [
      {
        rootBindingId: "fixture-root",
        path: workspaceRoot,
        workspaceId: workspace.workspaceId,
        bindingVersion: workspace.bindingVersion,
        revision: workspace.revision,
        manifestHash: workspace.manifestHash,
        providerKind: "computer",
      },
    ],
    policy: structuredClone(native.disabledPolicy),
    limits: {},
  };
  try {
    const platform = native.adapter();
    await native.privateWrite(profilePath, JSON.stringify(profile), platform, true);
    signal.throwIfAborted();
    await run(process.execPath, [bin, "init", "--profile", profilePath], {
      cwd: directory,
      env,
      timeout: 12_000,
      killSignal: "SIGKILL",
      maxBuffer: 16_384,
    });
    const ledgerDirectory = join(directory, profile.ledgerId);
    const readIdle = async () => {
      const { dev, ino } = await lstat(join(ledgerDirectory, "ledger.sqlite"));
      const ledger = await native.Ledger.open(
        ledgerDirectory,
        profile.ledgerId,
        native.effectiveLimits(),
        platform,
      );
      try {
        return ledger.readSnapshot(() => {
          assert.equal(ledger.retainedJobs().length, 0);
          assert.equal(ledger.pending().length, 0);
          assert.equal(ledger.outbox().length, 0);
          assert.equal(ledger.ledgerId, profile.ledgerId);
          return { dev, ino, instanceId: ledger.ledgerInstanceId };
        });
      } finally {
        ledger.close();
      }
    };
    const instance = await readIdle();
    signal.throwIfAborted();
    const daemon = spawnOwnedRuntime([bin, "start", "--profile", profilePath], {
      cwd: directory,
      env,
    });
    daemon.root.stdout?.resume();
    daemon.root.stderr?.resume();
    try {
      const end = Date.now() + 15_000;
      for (;;) {
        signal.throwIfAborted();
        assert.ok(!daemon.exited && !daemon.spawnError);
        const page = await roles.call(
          { operationId: "listExecutors", path: {}, query: {}, body: undefined },
          end,
        );
        const row = page.items.find((item) => item.executorId === executorId);
        if (row?.state === "online") {
          assert.equal(row.generation, 1);
          assert.equal(row.platform, "linux");
          assert.ok(row.connectionEpoch > 0);
          assert.equal(row.ledgerId, profile.ledgerId);
          assert.equal(row.ledgerInstanceId, instance.instanceId);
          assert.deepEqual(row.rootBindingIds, ["fixture-root"]);
          break;
        }
        // Leave room for bootstrap and credential cleanup in the real Free request budget.
        await delay(1_500, undefined, { signal });
      }
      assert.deepEqual(await readIdle(), instance);
      assert.ok(!daemon.exited);
    } finally {
      await stopOperatedProcess(daemon);
    }
    assert.ok(daemon.exited && daemon.exitCode === 0 && daemon.signalCode === null);
    assert.deepEqual(await readIdle(), instance);
  } finally {
    // No retry of initialization or start, including after a timeout.
    try {
      assert.equal((await roles.revokeAndWait(role.credential.credentialId)).state, "complete");
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  }
}

async function proveWorkerd(root: string, signal: AbortSignal) {
  const [
    { startIsolatedSyntheticOrigin },
    { FortiPiClient, FortiPiError },
    { RoleContext },
    contract,
  ] = await Promise.all([
    import("../../../apps/worker/test/integration/runtime.ts"),
    import("../../../packages/fortipi-client/dist/node.js"),
    import("../../../tests/clients/roles.ts"),
    import("../../../packages/fortipi-contract/dist/index.js"),
  ]);
  stage = "workerd";
  signal.throwIfAborted();
  const ca = await readFile(join(root, "ca.pem"));
  const leaf = new X509Certificate(await readFile(join(root, "leaf.pem")));
  assert.deepEqual(
    getCACertificates("extra").map((pem) => new X509Certificate(pem).raw),
    [new X509Certificate(ca).raw],
  );
  const runtime: Runtime = await startIsolatedSyntheticOrigin(root);
  const roles = new RoleContext(runtime.endpoint, runtime.admin);
  let clientCredentialId: string | undefined;
  let complete = false;
  try {
    stage = "tls";
    assert.equal(runtime.endpoint, origin);
    assert.equal(new URL(origin).port, "");
    // An explicitly empty trust set excludes even the child process's startup CA.
    await assert.rejects(handshake([]), (error: NodeJS.ErrnoException) =>
      [
        "SELF_SIGNED_CERT_IN_CHAIN",
        "UNABLE_TO_VERIFY_LEAF_SIGNATURE",
        "UNABLE_TO_GET_ISSUER_CERT_LOCALLY",
      ].includes(error.code ?? ""),
    );
    assert.deepEqual(await handshake(ca), leaf.raw);
    stage = "sdk";
    signal.throwIfAborted();
    const discovery = new FortiPiClient({
      endpoint: origin,
      credentials: async () => {
        throw new Error("Public discovery must not request an application credential");
      },
      timeoutMs: 6_000,
    });
    const protocol = await discovery.negotiate(signal);
    assert.equal(protocol.protocolVersion, "1.0");
    assert.match(protocol.deploymentId, /^[a-f0-9]{64}$/);
    assert.deepEqual(protocol.infrastructure, contract.freeInfrastructurePolicy);
    assert.deepEqual(
      protocol.backends.map(({ kind, available }) => [kind, available]),
      [
        ["cloud-js", false],
        ["linux", false],
        ["native", true],
      ],
    );

    // Only supplying a model configuration is synthetic; no turn or tool is submitted.
    const model = await runtime.api<ModelConfig>("/__integration/model");
    assert.equal(model.status, 200);
    const agent = await roles.call({
      operationId: "createAgent",
      path: {},
      query: {},
      body: {
        requestId: randomUUID(),
        name: "Operated origin",
        model: model.body,
      },
    });
    const createConversation = (title: string) =>
      roles.call({
        operationId: "createConversation",
        path: { agentId: agent.agentId },
        query: {},
        body: { requestId: randomUUID(), title },
      });
    const conversation = await createConversation("Selected conversation");
    const outside = await createConversation("Outside client scope");

    stage = "workspace";
    const workspace = await roles.call({
      operationId: "createWorkspace",
      path: {},
      query: {},
      body: {
        requestId: randomUUID(),
        config: { kind: "computer" },
      },
    });
    assert.equal(workspace.config.kind, "computer");
    const credential = await roles.issue({
      role: "client",
      requestId: randomUUID(),
      expiresAt: Date.now() + 300_000,
      grants: [
        {
          grantId: randomUUID(),
          version: 1,
          resources: {
            agentIds: [agent.agentId],
            conversationIds: [conversation.conversationId],
            workspaceIds: [workspace.workspaceId],
            executorIds: [],
            backendIds: [],
            tools: [],
            actions: [
              "conversations.read",
              "events.read",
              "tickets.mint",
              "workspace.read",
              "workspaces.read",
            ],
          },
        },
      ],
    });
    clientCredentialId = credential.credential.credentialId;
    const client = new FortiPiClient({
      endpoint: origin,
      credentials: async () => credential.token,
      timeoutMs: 6_000,
    });
    assert.deepEqual(await client.workspaces.get(workspace.workspaceId, { signal }), workspace);
    const manifest = await client.workspaces.manifest(
      workspace.workspaceId,
      { revision: workspace.revision },
      { signal },
    );
    assert.equal(manifest.workspaceId, workspace.workspaceId);
    assert.equal(manifest.revision, workspace.revision);
    assert.deepEqual(manifest.manifest.entries, []);
    assert.equal(manifest.manifestHash, workspace.manifestHash);

    stage = "sdk";
    assert.equal((await client.negotiate(signal)).deploymentId, protocol.deploymentId);
    await assert.rejects(
      client.conversations.get(outside.conversationId, { signal }),
      (error: unknown) => error instanceof FortiPiError && error.status === 403,
    );
    let snapshotSeen = false;
    const subscription = client.conversations.subscribe(conversation.conversationId, {
      agentId: agent.agentId,
      maxReconnects: 0,
      signal: AbortSignal.any([signal, AbortSignal.timeout(12_000)]),
      onSnapshot(snapshot) {
        assert.equal(snapshot.conversation.conversationId, conversation.conversationId);
        assert.equal(snapshot.conversation.agentId, agent.agentId);
        snapshotSeen = true;
      },
      onEvent() {},
    });
    try {
      await subscription.ready;
      assert.ok(snapshotSeen && subscription.scope);
      assert.equal(subscription.scope.origin, origin);
      assert.equal(subscription.scope.identity.deploymentId, protocol.deploymentId);
      assert.equal(subscription.scope.identity.role, "client");
      assert.deepEqual(subscription.scope.identity.credential, credential.credential);
    } finally {
      subscription.close();
      await subscription.done;
    }

    stage = "native";
    await proveNative(
      root,
      roles,
      protocol,
      workspace,
      agent.agentId,
      conversation.conversationId,
      signal,
    );
    signal.throwIfAborted();
    complete = true;
  } finally {
    try {
      if (clientCredentialId)
        assert.equal((await roles.revokeAndWait(clientCredentialId)).state, "complete");
    } finally {
      if (complete) stage = "cleanup";
      await runtime.dispose();
    }
  }
}

function runProbe(args: string[], cwd: string, env: NodeJS.ProcessEnv) {
  const timeout = 180_000;
  const end = performance.now() + timeout;
  return new Promise<string>((resolve, reject) => {
    const child = execFile(
      "/usr/bin/setpriv",
      args,
      { cwd, env, timeout, killSignal: "SIGTERM", maxBuffer: 32_768 },
      (error, stdout, stderr) => {
        clearTimeout(escalation);
        if (!error && performance.now() < end) resolve(stdout);
        else {
          stage =
            stages.find((label) => stderr.split("\n").includes(`${refusal}${label}`)) ?? "cleanup";
          reject(new Error("Operated namespace child failed"));
        }
      },
    );
    const escalation = setTimeout(() => {
      if (child.exitCode === null && child.signalCode === null) child.kill("SIGKILL");
    }, timeout + 20_000);
  });
}

async function inNamespace(controller: string) {
  stage = "namespace";
  assert.equal(process.getuid?.(), 0);
  const owner = await verifyNamespaceAncestor(controller);
  await proveOnlyLoopback();
  const command = (bin: string, args: string[]) =>
    run(bin, args, { timeout: 5_000, killSignal: "SIGKILL", maxBuffer: 32_768 });
  await command("/usr/bin/mount", ["--make-rprivate", "/"]);
  await command("/usr/sbin/ip", ["link", "set", "dev", "lo", "up"]);
  await proveOnlyLoopback();
  stage = "fixture";
  const tls = await fixtureTLS("synthetic-workers-origin");
  try {
    const hosts = join(tls.directory, "hosts-fixture");
    await writeFile(hosts, `127.0.0.1 localhost ${syntheticWorkersHostname}\n`, {
      flag: "wx",
      mode: 0o644,
    });
    const env = await isolatedOriginEnvironment(join(tls.directory, "probe"), tls.ca);
    await rm(join(tls.directory, "ca.key"));
    for (const file of [
      tls.directory,
      tls.ca,
      tls.cert,
      tls.key,
      join(tls.directory, "probe"),
      env.HOME,
      env.TMPDIR,
      env.XDG_CONFIG_HOME,
      env.XDG_CACHE_HOME,
      env.XDG_DATA_HOME,
      env.XDG_STATE_HOME,
      env.NPM_CONFIG_USERCONFIG,
      env.NPM_CONFIG_GLOBALCONFIG,
    ])
      await chown(file, owner.uid, owner.gid);
    await command("/usr/bin/mount", ["--bind", hosts, "/etc/hosts"]);
    try {
      await command("/usr/bin/mount", ["-o", "remount,bind,ro", "/etc/hosts"]);
      await assertIsolatedSyntheticOrigin(tls.directory);
      await command("/usr/sbin/sysctl", ["-w", "net.ipv4.ip_unprivileged_port_start=443"]);
      const stdout = await runProbe(
        [
          "--reuid",
          String(owner.uid),
          "--regid",
          String(owner.gid),
          "--clear-groups",
          "--no-new-privs",
          process.execPath,
          script,
          "probe",
          controller,
          tls.directory,
        ],
        tls.directory,
        env,
      );
      stage = "cleanup";
      assert.deepEqual(JSON.parse(stdout), receipt);
      await assertIsolatedSyntheticOrigin(tls.directory);
    } finally {
      await command("/usr/bin/umount", ["/etc/hosts"]);
    }
  } finally {
    await rm(tls.directory, { recursive: true, force: true });
  }
}

// The dedicated launcher must be a nonroot ancestor outside both namespaces.
// It invokes `namespace <ancestor-pid>` in fresh net/mount namespaces with a clean startup environment.
async function main() {
  assert.equal(process.platform, "linux");
  assert.equal(process.versions.node, "26.15.1");
  const [mode, controller, root, ...extra] = process.argv.slice(2);
  assert.ok(controller && extra.length === 0);
  if (mode === "namespace" && root === undefined) await inNamespace(controller);
  else {
    assert.ok(mode === "probe" && root);
    stage = "namespace";
    const owner = await verifyNamespaceAncestor(controller);
    assert.equal(process.getuid?.(), owner.uid);
    assert.equal(process.geteuid?.(), owner.uid);
    assert.equal(process.getgid?.(), owner.gid);
    assert.equal(process.getegid?.(), owner.gid);
    const status = await readFile("/proc/self/status", "utf8");
    assert.match(status, /^NoNewPrivs:[ \t]+1$/m);
    assert.match(status, /^CapEff:[ \t]+0+$/m);
    assert.equal(await realpath(root), root);
    const stat = await lstat(root);
    assert.ok(stat.isDirectory() && stat.uid === owner.uid && (stat.mode & 0o7777) === 0o700);
    await assertIsolatedSyntheticOrigin(root);
    const stop = new AbortController();
    const abort = () => stop.abort();
    const signal = AbortSignal.any([stop.signal, AbortSignal.timeout(140_000)]);
    process.once("SIGTERM", abort);
    try {
      await proveWorkerd(root, signal);
      signal.throwIfAborted();
    } finally {
      process.off("SIGTERM", abort);
    }
  }
  process.stdout.write(`${JSON.stringify(receipt)}\n`);
}

if (import.meta.main) {
  try {
    await main();
  } catch {
    process.stderr.write(`${refusal}${stage}\n`);
    process.exitCode = 1;
  }
}
