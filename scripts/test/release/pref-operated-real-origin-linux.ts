import assert from "node:assert/strict";
import { execFile, spawn } from "node:child_process";
import { randomUUID, X509Certificate } from "node:crypto";
import { closeSync } from "node:fs";
import {
  chmod,
  chown,
  lstat,
  mkdir,
  open,
  readFile,
  readlink,
  realpath,
  rm,
  writeFile,
} from "node:fs/promises";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { connect, getCACertificates } from "node:tls";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import type { Runtime } from "../../../apps/worker/test/integration/runtime.ts";
import type {
  CredentialReceipt,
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
} from "./synthetic-workers-origin-linux.ts";

const run = promisify(execFile);
const origin = `https://${syntheticWorkersHostname}`;
const script = fileURLToPath(import.meta.url);
const stages = [
  "admission",
  "namespace",
  "fixture",
  "reap-control",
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
const probeTimeoutSeconds = 180;
// The dedicated Ubuntu runner must supply /usr/bin/tini from its `tini` package
// (upstream krallin/tini). The fixture does not install it or substitute another init.
const namespaceInit = "/usr/bin/tini";
const outerProcFd = 3;
const outerProc = `/proc/self/fd/${outerProcFd}`;

// Each public admin call costs two admissions (authenticate and operation).
// With no intervening window reset: four simple writes (agent, workspace, two
// mints), and two conversations (authenticate, recipient, two authorizations,
// model, storage sample and reserve each). Retained settlement uses repair.
const bootstrapAdmissions = 4 * 2 + 2 * 7;
const cleanupCalls = 3; // Two revoke POSTs and one client status GET.
const readinessPolls = 1;

export function assertAdminBudget(limit: number) {
  assert.ok(bootstrapAdmissions + 2 * (readinessPolls + cleanupCalls) <= limit);
}

type IssuedCredential = Extract<CredentialReceipt, { state: "issued" }>["credential"];

export async function revokeOnce(
  roles: Pick<RoleContext, "call" | "callObservedRevocation" | "readRevocationObservation">,
  credential: IssuedCredential,
  allowPendingReadback: boolean,
) {
  const deadline = Date.now() + 15_000;
  const observation = await roles.callObservedRevocation(
    {
      operationId: "revokeCredential",
      path: { id: credential.credentialId },
      query: {},
      body: { requestId: randomUUID(), expectedGeneration: credential.generation },
    },
    deadline,
  );
  const {
    response: { body: receipt },
  } = roles.readRevocationObservation(observation);
  if (receipt.state === "complete") return;
  // The idle executor's control socket registers no agent or workspace recipient.
  assert.ok(allowPendingReadback, "Unexpected pending revocation for idle executor");
  // Allow the armed revocation alarm to drain before observing its original operation.
  await delay(3_000);
  const operation = await roles.call(
    {
      operationId: "getAdminOperation",
      path: { id: receipt.operationId },
      query: {},
      body: undefined,
    },
    deadline,
  );
  assert.equal(operation.operationId, receipt.operationId);
  assert.equal(operation.kind, "revocation");
  assert.equal(operation.state, "completed");
}

const receipt = Object.freeze({
  schemaVersion: 1,
  outcome: "pass",
  componentOnly: true,
  distinctNetworkAndMountNamespaces: true,
  adoptedChildReapedWhileProbeLive: true,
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
      // Pace the single readiness observation without spending the reserved cleanup slots.
      await delay(7_500, undefined, { signal });
      signal.throwIfAborted();
      assert.ok(!daemon.exited && !daemon.spawnError);
      const page = await roles.call(
        { operationId: "listExecutors", path: {}, query: {}, body: undefined },
        end,
      );
      const row = page.items.find((item) => item.executorId === executorId);
      assert.ok(row?.state === "online");
      assert.equal(row.generation, 1);
      assert.equal(row.platform, "linux");
      assert.ok(row.connectionEpoch > 0);
      assert.equal(row.ledgerId, profile.ledgerId);
      assert.equal(row.ledgerInstanceId, instance.instanceId);
      assert.deepEqual(row.rootBindingIds, ["fixture-root"]);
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
      await revokeOnce(roles, role.credential, false);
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
  let clientCredential: IssuedCredential | undefined;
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
    assertAdminBudget(protocol.infrastructure.bounds.requestsPerPrincipalMinute);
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
    clientCredential = credential.credential;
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
      if (clientCredential) await revokeOnce(roles, clientCredential, true);
    } finally {
      if (complete) stage = "cleanup";
      await runtime.dispose();
    }
  }
}

export function procParent(status: string, pid: number, pids = [pid]) {
  const field = (name: "Pid" | "PPid" | "NSpid") => {
    const match = new RegExp(`^${name}:[ \\t]+(\\d+(?:[ \\t]+\\d+)*)$`, "m").exec(status);
    assert.ok(match?.[1]);
    return match[1].split(/[ \t]+/).map(Number);
  };
  assert.deepEqual(field("Pid"), [pid]);
  assert.deepEqual(field("NSpid"), pids);
  const [parent, ...extra] = field("PPid");
  assert.ok(parent !== undefined && Number.isSafeInteger(parent) && extra.length === 0);
  return parent;
}

async function verifyAncestor(view: string, parent: number, controller: string) {
  assert.match(controller, /^[1-9]\d{0,8}$/);
  for (let depth = 0; depth < 32 && parent > 1; depth++) {
    const path = `${view}/${parent}`;
    const status = await readFile(`${path}/status`, "utf8");
    const next = procParent(status, parent);
    if (String(parent) === controller) {
      for (const ns of ["net", "mnt"])
        assert.notEqual(await readlink(`/proc/self/ns/${ns}`), await readlink(`${path}/ns/${ns}`));
      const id = (field: "Uid" | "Gid") => {
        const value = new RegExp(
          `^${field}:[ \\t]+([1-9]\\d{0,8})[ \\t]+\\1[ \\t]+\\1[ \\t]+\\1$`,
          "m",
        ).exec(status)?.[1];
        assert.ok(value);
        return Number(value);
      };
      return { uid: id("Uid"), gid: id("Gid") };
    }
    parent = next;
  }
  throw new Error("Operated namespace controller not present");
}

export async function verifyProbeChain(
  coords: { probe: number; watchdog: number; outerProbe: number; namespaceParent: number },
  statusAt: (view: "inner" | "outer", pid: number) => Promise<string>,
) {
  const { probe, watchdog, outerProbe, namespaceParent } = coords;
  async function parentOf(
    view: "inner" | "outer",
    pid: number,
    pids = [pid],
    name?: "timeout" | "tini" | "unshare",
  ) {
    assert.ok(Number.isSafeInteger(pid) && pid >= (view === "outer" ? 2 : 1));
    const status = await statusAt(view, pid);
    if (name) assert.equal(/^Name:[ \t]+([^\n]+)$/m.exec(status)?.[1], name);
    return procParent(status, pid, pids);
  }

  assert.ok(probe > 1 && watchdog > 1 && probe !== watchdog);
  assert.equal(await parentOf("inner", probe), watchdog);
  assert.equal(await parentOf("inner", watchdog, [watchdog], "timeout"), 1);
  assert.equal(await parentOf("inner", 1, [1], "tini"), 0);

  const outerWatchdog = await parentOf("outer", outerProbe, [outerProbe, probe]);
  const init = await parentOf("outer", outerWatchdog, [outerWatchdog, watchdog], "timeout");
  const launcher = await parentOf("outer", init, [init, 1], "tini");
  assert.ok(new Set([outerProbe, outerWatchdog, init, launcher, namespaceParent]).size === 5);
  assert.equal(await parentOf("outer", launcher, [launcher], "unshare"), namespaceParent);
  return parentOf("outer", namespaceParent);
}

async function verifyProbeAncestor(controller: string, namespaceParent: string) {
  assert.match(namespaceParent, /^[1-9]\d{0,8}$/);
  // The inherited FD retains the outer proc mount. NSpid joins the two
  // views; outer PIDs are used only for read-only ancestry checks.
  const ancestor = await verifyProbeChain(
    {
      probe: process.pid,
      watchdog: process.ppid,
      outerProbe: Number(await readlink(`${outerProc}/self`)),
      namespaceParent: Number(namespaceParent),
    },
    (view, pid) => readFile(`${view === "inner" ? "/proc" : outerProc}/${pid}/status`, "utf8"),
  );
  return verifyAncestor(outerProc, ancestor, controller);
}

export function probeArguments(args: readonly string[]) {
  // Tini reaps adopted children while timeout supervises the probe. When
  // timeout exits, Tini exits and the kernel tears down the PID namespace.
  // Keep setpriv below PID 1: changing its IDs clears unshare's parent-death signal.
  return [
    "--pid",
    "--fork",
    "--kill-child",
    "--mount-proc",
    namespaceInit,
    "--",
    "/usr/bin/timeout",
    "--foreground",
    "--signal=KILL",
    `${probeTimeoutSeconds}s`,
    "/usr/bin/setpriv",
    ...args,
  ];
}

const reapControlChild = `
  import { existsSync } from "node:fs";
  import { writeFile } from "node:fs/promises";
  import { setTimeout as delay } from "node:timers/promises";
  const signal = AbortSignal.timeout(10_000);
  while (!existsSync("release")) await delay(25, undefined, { signal });
  signal.throwIfAborted();
  await writeFile("exiting", "exiting", { flag: "wx", mode: 0o600 });
`;
const reapControlLauncher = `
  import { spawn } from "node:child_process";
  import { once } from "node:events";
  const child = spawn(process.execPath, ["--input-type=module", "--eval", process.argv[1]], {
    detached: true, stdio: "ignore",
  });
  await once(child, "spawn");
  process.stdout.write(String(child.pid));
  child.unref();
`;

async function proveAdoptedChild(root: string) {
  const cwd = join(root, "reap-control");
  await mkdir(cwd, { mode: 0o700 });
  const signal = AbortSignal.timeout(5_000);
  try {
    // Joining the launcher leaves its detached, gated child for PID 1 to adopt.
    const { stdout } = await run(
      process.execPath,
      ["--input-type=module", "--eval", reapControlLauncher, reapControlChild],
      { cwd, env: {}, signal, killSignal: "SIGKILL", maxBuffer: 1_024 },
    );
    assert.match(stdout, /^[1-9]\d{0,8}$/);
    const pid = Number(stdout);
    assert.ok(pid > 1 && pid !== process.pid && pid !== process.ppid);
    const path = `/proc/${pid}`;
    const status = await readFile(`${path}/status`, "utf8");
    assert.equal(procParent(status, pid), 1);
    assert.match(status, /^State:[ \t]+[RSD][ \t]+/m);

    // Only release the owned child through its private file gate, never by PID.
    await writeFile(join(cwd, "release"), "", { flag: "wx", mode: 0o600 });
    while (true) {
      signal.throwIfAborted();
      try {
        await lstat(path);
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
        break;
      }
      await delay(25, undefined, { signal });
    }
    assert.equal(await readFile(join(cwd, "exiting"), "utf8"), "exiting");
    signal.throwIfAborted();
  } finally {
    await rm(cwd, { recursive: true, force: true });
  }
}

async function runProbe(args: string[], cwd: string, env: NodeJS.ProcessEnv) {
  const proc = await open("/proc", "r");
  try {
    const timeout = probeTimeoutSeconds * 1_000;
    const end = performance.now() + timeout;
    return await new Promise<string>((resolve, reject) => {
      const child = spawn("/usr/bin/unshare", probeArguments(args), {
        cwd,
        env,
        stdio: ["ignore", "pipe", "pipe", proc.fd],
      });
      let failed = false;
      let abandoned = false;
      let rescue = false;
      const capture = (stream: typeof child.stdout | typeof child.stderr) => {
        const chunks: Buffer[] = [];
        let bytes = 0;
        stream?.on("data", (chunk: Buffer) => {
          bytes += chunk.length;
          if (bytes <= 32_768) chunks.push(chunk);
          else failed = true;
        });
        stream?.on("error", () => {
          failed = true;
        });
        return () => Buffer.concat(chunks).toString("utf8");
      };
      const stdout = capture(child.stdout);
      const stderr = capture(child.stderr);
      const fail = () => reject(new Error("Operated namespace child failed"));
      const stop = setTimeout(() => {
        // This is not a successful join. Target only the directly owned unshare;
        // --kill-child fences launcher death. Keep draining until the outer deadline.
        rescue = true;
        if (child.exitCode === null && child.signalCode === null) child.kill("SIGKILL");
      }, timeout + 15_000);
      const drain = setTimeout(() => {
        abandoned = true;
        stage = "cleanup";
        child.stdout?.destroy();
        child.stderr?.destroy();
        child.unref();
        fail();
      }, timeout + 20_000);
      child.on("error", () => {
        failed = true;
      });
      child.once("close", (code, signal) => {
        clearTimeout(stop);
        clearTimeout(drain);
        if (abandoned) return;
        if (code === 0 && signal === null && !failed && !rescue && performance.now() < end) {
          resolve(stdout());
        } else {
          const lines = rescue ? [] : stderr().split("\n");
          stage = stages.find((label) => lines.includes(`${refusal}${label}`)) ?? "cleanup";
          fail();
        }
      });
    });
  } finally {
    await proc.close();
  }
}

export async function writeOperatedHosts(path: string) {
  await writeFile(path, `127.0.0.1 localhost ${syntheticWorkersHostname}\n`, {
    flag: "wx",
    mode: 0o600,
  });
  await chmod(path, 0o644);
}

async function assertOperatedOrigin(root: string) {
  for (const path of [join(root, "hosts-fixture"), "/etc/hosts"]) {
    const stat = await lstat(path);
    assert.ok(stat.isFile() && stat.uid === 0 && (stat.mode & 0o7777) === 0o644);
  }
  await assertIsolatedSyntheticOrigin(root);
}

async function inNamespace(controller: string) {
  stage = "namespace";
  assert.equal(process.getuid?.(), 0);
  const parent = procParent(await readFile("/proc/self/status", "utf8"), process.pid);
  assert.equal(parent, process.ppid);
  const owner = await verifyAncestor("/proc", parent, controller);
  const init = await lstat(namespaceInit);
  assert.ok(
    init.isFile() && init.uid === 0 && (init.mode & 0o6022) === 0 && (init.mode & 0o100) !== 0,
  );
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
    await writeOperatedHosts(hosts);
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
      await assertOperatedOrigin(tls.directory);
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
          String(process.pid),
          tls.directory,
        ],
        tls.directory,
        env,
      );
      stage = "cleanup";
      assert.deepEqual(JSON.parse(stdout), receipt);
      await assertOperatedOrigin(tls.directory);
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
  const [mode, controller, namespaceParent, root, ...extra] = process.argv.slice(2);
  assert.ok(controller && extra.length === 0);
  if (mode === "namespace" && namespaceParent === undefined) {
    await inNamespace(controller);
    process.stdout.write(`${JSON.stringify({ ...receipt, reapedDisposablePidNamespace: true })}\n`);
  } else {
    assert.ok(mode === "probe" && namespaceParent && root);
    stage = "namespace";
    const status = await readFile("/proc/self/status", "utf8");
    const owner = await verifyProbeAncestor(controller, namespaceParent);
    closeSync(outerProcFd);
    assert.equal(process.getuid?.(), owner.uid);
    assert.equal(process.geteuid?.(), owner.uid);
    assert.equal(process.getgid?.(), owner.gid);
    assert.equal(process.getegid?.(), owner.gid);
    assert.match(status, /^NoNewPrivs:[ \t]+1$/m);
    assert.match(status, /^CapEff:[ \t]+0+$/m);
    assert.equal(await realpath(root), root);
    const stat = await lstat(root);
    assert.ok(stat.isDirectory() && stat.uid === owner.uid && (stat.mode & 0o7777) === 0o700);
    await assertOperatedOrigin(root);
    stage = "reap-control";
    await proveAdoptedChild(root);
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
    process.stdout.write(`${JSON.stringify(receipt)}\n`);
  }
}

if (import.meta.main) {
  try {
    await main();
  } catch {
    process.stderr.write(`${refusal}${stage}\n`);
    process.exitCode = 1;
  }
}
