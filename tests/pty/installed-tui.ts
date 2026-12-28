import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdir, mkdtemp, open, realpath, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { promisify } from "node:util";
import type { FortiPiClient } from "../../packages/fortipi-client/dist/node.js";
import type {
  ConversationProjection,
  DurableEvent,
  TreeNode,
} from "../../packages/fortipi-contract/dist/index.js";
import { execute } from "../../scripts/prepare-release.ts";
import type { PublicRole } from "../clients/python.ts";
import { type PublicTreeCanaryPort, publicTreeActions, pythonTrees } from "../clients/python.ts";
import type { Installed } from "../distribution/install.ts";
import { terminal } from "./terminal.ts";

async function until(read: () => Promise<boolean>, timeout = 20000, interval = 25) {
  const end = Date.now() + timeout;
  while (Date.now() < end) {
    if (await read()) return;
    await new Promise<void>((accept) => setTimeout(accept, interval));
  }
  throw new Error("Installed TUI public outcome did not commit before deadline");
}
/** Public normal-profile flow only; own protected temporary application role. */
export async function tuiProfile(installed: Installed, role: PublicRole) {
  const home = await realpath(await mkdtemp(resolve(tmpdir(), "fortipi-evidence-tui-")));
  try {
    const env: NodeJS.ProcessEnv = {
      PATH: process.env.PATH,
      LANG: "C.UTF-8",
      TERM: "xterm-256color",
      LOCALAPPDATA: resolve(home, "local"),
      ...(process.platform === "win32"
        ? {
            SystemRoot: process.env.SystemRoot,
            APPDATA: resolve(home, "roaming"),
          }
        : {}),
    };
    const name = `@${installed.candidate.scope}/fortipi-tui`;
    const entry = installed.resolveExport(name);
    const module = (await import(
      pathToFileURL(entry).href
    )) as typeof import("../../packages/fortipi-tui/dist/index.js");
    const executor = (await import(
      pathToFileURL(installed.resolveExport(`@${installed.candidate.scope}/fortipi-executor`)).href
    )) as typeof import("../../packages/fortipi-executor/dist/index.js");
    const platform = executor.adapter();
    await platform.protect(home, true);
    await platform.verifyProtection(home, true);
    const profilePath = resolve(home, "profiles.json");
    const bin = installed.bins["fortipi-tui"];
    assert.ok(bin, "Actual installed TUI bin required");
    await module.saveProfiles({ version: 1, profiles: [] }, profilePath);
    // Before any role file exists, prove this actual installed CLI honors the
    // qualified private-path port. An old/ignoring CLI cannot read the default
    // OS profile through this permission-guarded probe or pass by printing help.
    await assert.rejects(
      () =>
        promisify(execFile)(
          process.execPath,
          [
            "--permission",
            `--allow-fs-read=${installed.consumer}`,
            `--allow-fs-read=${home}`,
            // The product's existing Windows ACL check uses fixed PowerShell -NoProfile.
            ...(process.platform === "win32" ? ["--allow-child-process"] : []),
            bin,
            "--profiles-file",
            profilePath,
            "--profile",
            "missing",
            "--no-animation",
          ],
          { cwd: home, env, timeout: 15000, maxBuffer: 32768, windowsHide: true },
        ),
      (error: unknown) => {
        const failure = error as { code?: unknown; stderr?: unknown; killed?: unknown };
        return (
          failure.code === 1 &&
          failure.killed !== true &&
          typeof failure.stderr === "string" &&
          /^FortiPi: profile_required\s*$/.test(failure.stderr)
        );
      },
      "Actual installed TUI must read the protected empty private profile with default-home access denied",
    );
    const privateDirectory = resolve(home, "roles");
    await mkdir(privateDirectory, { mode: 0o700 });
    await platform.protect(privateDirectory, true);
    const credentialFile = resolve(privateDirectory, "client.json");
    const file = await open(credentialFile, "wx", 0o600);
    try {
      await platform.protect(credentialFile, false);
      await file.writeFile(
        JSON.stringify({ version: 1, endpoint: role.endpoint, role: "client", token: role.token }),
      );
      await file.sync();
    } finally {
      await file.close();
    }
    await platform.verifyProtection(credentialFile, false);
    assert.ok(
      (await module.applicationCredential(credentialFile, role.endpoint)) === role.token,
      "Protected ephemeral profile must retain the supplied client credential",
    );
    await module.saveProfiles(
      {
        version: 1,
        profiles: [
          {
            name: "evidence",
            endpoint: role.endpoint,
            credentialFile,
            agentId: role.agentId,
            conversationId: role.conversationId,
            allowLoopbackHttp: new URL(role.endpoint).protocol === "http:",
          },
        ],
      },
      profilePath,
    );
    return {
      home,
      env,
      bin,
      profilePath,
      credentialFile,
      dispose: () => rm(home, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 }),
    };
  } catch (error) {
    await rm(home, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 });
    throw error;
  }
}
export async function smokeTui(installed: Installed, role: PublicRole) {
  const profile = await tuiProfile(installed, role);
  try {
    const result = await execute(
      process.execPath,
      [
        profile.bin,
        "--profiles-file",
        profile.profilePath,
        "--profile",
        "evidence",
        "--no-animation",
        "--smoke",
      ],
      profile.home,
      profile.env,
      135000,
    );
    assert.ok(
      result.code === 0 && !result.timedOut,
      "Actual installed TUI controller smoke failed",
    );
    assert.ok(!result.stdout.includes(role.token));
    const phases = result.stdout
      .trim()
      .split("\n")
      .map((line) => JSON.parse(line) as { phase: string });
    assert.deepEqual(
      phases.map((p) => p.phase),
      ["discovery", "subscribed", "offline", "passed"],
    );
    return {
      installedTui: true,
      controllerSmoke: true,
      actualNativeFetchAndTickets: true,
      committedCompletionAndOfflineReplay: true,
      protectedEphemeralClientFile: true,
    };
  } finally {
    await profile.dispose();
  }
}
export interface TuiJob {
  jobId: string;
  approvalId: string;
  assertRejectedWithoutProcessStart(): Promise<void>;
}
export async function keyboardTui(
  installed: Installed,
  role: PublicRole,
  client: FortiPiClient,
  job: TuiJob,
) {
  const profile = await tuiProfile(installed, role);
  const pty = terminal(
    process.execPath,
    [
      profile.bin,
      "--profiles-file",
      profile.profilePath,
      "--profile",
      "evidence",
      "--no-animation",
    ],
    profile.home,
    profile.env,
  );
  try {
    await pty.wait(
      (s) => s.includes("FortiPi") && s.includes("online") && s.includes("focus composer"),
    );
    // Resolve the seeded real job before requesting another model turn. This
    // respects the actual one-slot policy; it never changes admission limits.
    const shownApproval = await client.approvals.get(job.approvalId);
    pty.write(`/approvals ${job.approvalId}\r`);
    await pty.wait((s) => s.includes("approvals") && s.includes("focus transcript"));
    // The real product follows the end of long details. Read the actual current
    // cells while paging upward; an off-screen ID is not a terminal failure.
    let approvalCells = await pty.currentScreen();
    for (
      let page = 0;
      page < 12 && !approvalCells.replaceAll("\n", "").includes(job.approvalId);
      page++
    ) {
      const previous = await pty.currentScreen();
      pty.write("\u001b[5~");
      await pty.wait((s) => s !== previous);
      approvalCells += `\n${await pty.currentScreen()}`;
    }
    assert.ok(
      approvalCells.replaceAll("\n", "").includes(job.approvalId),
      "Current approval context must identify the actual public job",
    );
    assert.ok(
      approvalCells.includes(shownApproval.operation.operationDigest),
      "Full approval digest must be visible before a decision",
    );
    assert.ok(approvalCells.includes(shownApproval.operation.tool));
    pty.write("\t");
    await pty.wait((s) => s.includes("focus composer"));
    pty.write("/reject\r");
    await job.assertRejectedWithoutProcessStart();
    pty.write("/quit\r");
    await pty.exit();
    return {
      installedTui: true,
      actualPty: true,
      platform: process.platform,
      screenCells: true,
      realJobId: job.jobId,
      actualApprovalId: job.approvalId,
      fullPublicApprovalDigestVisible: true,
      keyboardRejectAndZeroStarts: true,
      protectedEphemeralClientFile: true,
    };
  } finally {
    await pty.dispose();
    await profile.dispose();
  }
}
/** Plain conversation model fixture is independent of the two-response seeded
 * tool fixture. Both use actual installed bins, keys and the public contract. */
/** Actual installed processes/OS PTY, same application role and public tree
 * protocol as the independent Python processes. No controller/SDK injection. */
export async function keyboardTreeTui(installed: Installed, port: PublicTreeCanaryPort) {
  const progress = (stage: string) =>
    process.stderr.write(
      `${JSON.stringify({ diagnostic: "installed-tree-tui-progress", stage })}\n`,
    );
  progress("profile");
  const { role, client } = port,
    [rootA, rootB] = role.roots;
  const profile = await tuiProfile(installed, role);
  let pty: ReturnType<typeof terminal> | undefined;
  const module = (await import(
    pathToFileURL(installed.resolveExport(`@${installed.candidate.scope}/fortipi-tui`)).href
  )) as typeof import("../../packages/fortipi-tui/dist/index.js");
  async function savedTreeState() {
    const selected = (await module.loadProfiles(profile.profilePath)).profiles.find(
      (p) => p.name === "evidence",
    );
    assert.ok(selected);
    const store = await module.openTreeStateStore(profile.profilePath, selected);
    try {
      return await store.read();
    } finally {
      await store.close();
    }
  }
  async function snapshot(root: string) {
    const page = await client.trees.snapshot(root, { limit: 100 });
    assert.equal(page.hasMore, false, "The finite owned proof tree must fit this public snapshot");
    return page;
  }
  async function node(id: string, root: string) {
    const value = (await snapshot(root)).nodes.find((n) => n.nodeId === id);
    assert.ok(value);
    return value;
  }
  async function closed(id: string, root: string) {
    await until(async () => (await node(id, root)).state === "closed", 20000, 1000);
  }
  function launchPty() {
    const value = terminal(
      process.execPath,
      [
        profile.bin,
        "--profiles-file",
        profile.profilePath,
        "--profile",
        "evidence",
        "--no-animation",
      ],
      profile.home,
      profile.env,
    );
    value.resize(220, 100);
    return value;
  }
  try {
    pty = launchPty();
    progress("initial-online");
    await pty.wait((s) => s.includes("online") && s.includes("focus composer"));
    const rootsOnline = (s: string, focus: "list" | "composer") =>
      s.includes(`focus ${focus} | tree online`) &&
      s.includes(`${rootA}: open lifetime `) &&
      s.includes(`${rootB}: open lifetime `);
    pty.write(`/tree ${rootA} ${rootB}\r`);
    progress("roots-online");
    // Tree rows can render before /tree finishes and moves focus to the list.
    await pty.wait((s) => rootsOnline(s, "list"));
    pty.write("\u001b[Z");
    progress("actions-composer");
    await pty.wait((s) => rootsOnline(s, "composer"));
    pty.write(`/tree-actions ${publicTreeActions.join(",")}\r`);
    progress("actions-requested");
    await pty.wait(
      (s) =>
        rootsOnline(s, "composer") &&
        s.includes("Requested actions:") &&
        s.includes("trees.launch"),
    );
    pty.write(`/focus ${rootA}\r`);
    progress("root-focus");
    await pty.wait((s) => s.includes(`Focused node: ${rootA}`) && s.includes("focus composer"));
    const oldIds = new Set((await snapshot(rootA)).nodes.map((n) => n.nodeId));
    pty.write("/launch seed1010-tui-tree-child\r");
    let child: TreeNode | undefined;
    progress("child-open");
    await until(async () => {
      const candidates = (await snapshot(rootA)).nodes.filter(
        (n) => n.parentId === rootA && !oldIds.has(n.nodeId),
      );
      assert.ok(candidates.length <= 1);
      child = candidates[0];
      return child?.state === "open";
    });
    assert.ok(child);
    assert.equal(
      (await client.conversations.get(child.nodeId)).conversation.title,
      "seed1010-tui-tree-child",
    );
    pty.write(`/focus ${child.nodeId}\r`);
    await pty.wait((s) => s.includes(`Focused node: ${child!.nodeId}`));
    pty.write("/launch seed1010-tui-tree-grandchild\r");
    let grand: TreeNode | undefined;
    progress("grandchild-open");
    await until(async () => {
      const candidates = (await snapshot(rootA)).nodes.filter((n) => n.parentId === child!.nodeId);
      assert.equal(candidates.length <= 1, true);
      grand = candidates[0];
      return grand?.state === "open";
    });
    assert.ok(grand);
    pty.write(`/focus ${grand.nodeId}\r`);
    await pty.wait((s) => s.includes(`Focused node: ${grand!.nodeId}`));
    const prior = await savedTreeState();
    assert.ok(prior);
    const tracked = prior.flatMap((s) =>
      s.pending.map((p) => ({
        requestId: p.requestId,
        nodeId: p.nodeId,
        receipt: p.receipt?.operationId,
      })),
    );
    assert.ok(tracked.length >= 2);
    assert.ok(tracked.every((p) => !!p.receipt));
    pty.write("/quit\r");
    await pty.exit();
    pty = undefined;
    assert.equal((await node(child.nodeId, rootA)).state, "open");
    assert.equal((await node(grand.nodeId, rootA)).state, "open");
    const beforeRestart = (await snapshot(rootA)).nodes.map((n) => n.nodeId).sort();
    pty = launchPty();
    progress("restart-restored");
    await pty.wait(
      (s) => s.includes("tree online") && s.includes(`Focused node: ${grand!.nodeId}`),
    );
    assert.deepEqual((await snapshot(rootA)).nodes.map((n) => n.nodeId).sort(), beforeRestart);
    const restored = await savedTreeState();
    for (const original of tracked)
      assert.ok(
        restored?.some((s) =>
          s.pending.some(
            (p) =>
              p.requestId === original.requestId &&
              p.nodeId === original.nodeId &&
              p.receipt?.operationId === original.receipt,
          ),
        ),
        "Fresh installed process must retain the original scoped intent/receipt identities",
      );
    progress("python-tree-start");
    let decisionNodeId: string | undefined;
    const python = await pythonTrees(
      port,
      async (request, captured, replyPython) => {
        progress("python-request");
        assert.equal(request.nodeId, captured.nodeId);
        const page = await snapshot(rootA);
        assert.equal(page.pending.length, 1);
        assert.equal(page.pending[0]!.requestId, request.requestId);
        pty!.write(`/tree-refresh ${rootA}\r`);
        progress("python-tree-refresh");
        await pty!.wait((s) => s.includes("tree online") && s.includes(captured.nodeId));
        pty!.write("/tree-prompts\r");
        progress("python-prompts-list");
        try {
          await pty!.wait(
            (s) =>
              s.includes("focus list") && s.includes(captured.nodeId) && s.includes("approval"),
          );
        } catch (error) {
          const screen = await pty!.currentScreen();
          progress(
            `python-prompts-timeout-list-${screen.includes("focus list")}-node-${screen.includes(captured.nodeId)}-approval-${screen.includes("approval")}-offline-${screen.includes("offline")}-rate-${screen.includes("rate_limited")}`,
          );
          throw error;
        }
        pty!.write("\u001b[Z");
        progress("python-composer");
        await pty!.wait((s) => s.includes("focus composer"));
        pty!.write(`/tree-reply ${request.requestId} reject\r`);
        progress("python-reply-review");
        await pty!.wait((s) => s.includes("review_tree_approval") && s.includes(request.objectId));
        const competing = replyPython();
        pty!.write(`/tree-reply ${request.requestId} reject\r`);
        progress("python-reply-race");
        let outcome: Record<string, unknown>;
        try {
          outcome = await competing;
        } catch (error) {
          progress(`python-reply-error-${error instanceof Error ? error.name : "unknown"}`);
          throw error;
        }
        progress(`python-reply-outcome-${String(outcome.denied ?? "receipt")}`);
        if (outcome.denied === undefined) assert.ok(outcome.receipt);
        else assert.equal(outcome.denied, "conflict");
        pty!.write(`/focus ${captured.nodeId}\r`);
        progress("python-decision-focus");
        await pty!.wait((s) => s.includes(`Focused node: ${captured.nodeId}`));
        decisionNodeId = captured.nodeId;
        return {
          samePendingVersion: true,
          actualTypedReject: true,
          pythonWinner: outcome.denied === undefined,
          tuiReplySubmitted: true,
          typedApprovalPromptVisible: true,
        };
      },
      async () => {
        if (!port.prepareQualification) return;
        progress("qualification-window-wait");
        await port.prepareQualification();
        pty!.write("/quit\r");
        await pty!.exit();
        pty = launchPty();
        await pty.wait(
          (s) => s.includes("tree online") && s.includes(`Focused node: ${grand!.nodeId}`),
        );
        progress("qualification-window-ready");
      },
    );
    assert.ok(decisionNodeId);
    const decidedNodeId = decisionNodeId;
    pty.write(`/tree-refresh ${rootA}\r`);
    progress("python-feedback-refresh");
    await pty.wait(
      (s) => s.includes("tree online") && s.includes(decidedNodeId) && s.includes("feedback"),
    );
    pty.write(`/focus ${decidedNodeId}\r`);
    progress("python-feedback");
    await pty.wait((s) => s.includes(`Focused node: ${decidedNodeId}`));
    progress("python-tree-complete");
    assert.equal((await node(child.nodeId, rootA)).state, "open");
    assert.equal((await node(grand.nodeId, rootA)).state, "open");
    pty.write(`/focus ${child.nodeId}\r`);
    await pty.wait((s) => s.includes(`Focused node: ${child!.nodeId}`));
    pty.write("/close-tree\r");
    progress("close-confirmation");
    await pty.wait(
      (s) => s.includes(`Close subtree ${child!.nodeId}`) && s.includes("No close has been sent"),
    );
    assert.equal((await node(child.nodeId, rootA)).state, "open");
    const confirmation = (await pty.currentScreen()).match(
      /\/close-tree confirm ([A-Za-z0-9_-]+) ([A-Za-z0-9_-]+)/,
    );
    assert.ok(confirmation);
    assert.equal(confirmation[1], child.nodeId);
    pty.write(`/focus ${rootB}\r`);
    await pty.wait((s) => s.includes(`Focused node: ${rootB}`));
    pty.write(`${confirmation[0]}\r`);
    progress("subtree-closed");
    await closed(child.nodeId, rootA);
    await closed(grand.nodeId, rootA);
    const rootAState = (await snapshot(rootA)).root.state;
    const rootBState = (await snapshot(rootB)).root.state;
    progress(`post-close-roots-${rootAState}-${rootBState}`);
    assert.equal(rootAState, "open");
    assert.equal(rootBState, "open");
    const screenSha256 = await pty.screenDigest();
    pty.write("/detach\r");
    progress("detached");
    await pty.wait((s) => s.includes("tree offline"));
    pty.write("/quit\r");
    await pty.exit();
    pty = undefined;
    assert.equal((await snapshot(rootB)).root.state, "open");
    assert.equal(
      await module.applicationCredential(profile.credentialFile, role.endpoint),
      role.token,
    );
    return {
      installedTui: true,
      actualPty: true,
      mode: port.mode,
      roots: role.roots,
      tuiChildId: child.nodeId,
      tuiGrandchildId: grand.nodeId,
      screenSha256,
      freshInstalledProcessSameIds: true,
      retainedIntentIds: tracked.map((p) => p.requestId),
      explicitNamedSubtreeClose: true,
      focusChangeCannotRetarget: true,
      detachDoesNotClose: true,
      sameApplicationCredential: true,
      python,
      limitations: [
        "LOCAL uses the same-source real Worker/Pi/SQLite with a disclosed faux provider; LIVE uses the unchanged actual candidate Worker and model.",
        "Same public IDs/receipts/no extra allocation are observed across processes; duplicate network-frame absence is separately source-reviewed, not inferred from IDs.",
        "No online executor or provider-write success, account-wide headroom, physical host loss or Paid capacity is established here.",
      ],
    };
  } finally {
    progress("cleanup");
    await pty?.dispose();
    const cleanup = await Promise.allSettled(
      role.roots.map(async (root) => {
        const current = (await snapshot(root)).root;
        if (current.state !== "closed")
          await client.trees.control(root, {
            requestId: crypto.randomUUID(),
            expectedGeneration: current.generation,
            expectedActiveGeneration: current.activeGeneration,
            action: "close",
          });
        await closed(root, root);
      }),
    );
    await profile.dispose();
    assert.ok(
      cleanup.every((r) => r.status === "fulfilled"),
      "Owned public proof tree cleanup remains unresolved",
    );
  }
}

export async function keyboardConversationTui(
  installed: Installed,
  role: PublicRole,
  client: FortiPiClient,
  observeCreated: (title: string) => Promise<PublicRole>,
) {
  const profile = await tuiProfile(installed, role);
  const pty = terminal(
    process.execPath,
    [
      profile.bin,
      "--profiles-file",
      profile.profilePath,
      "--profile",
      "evidence",
      "--no-animation",
    ],
    profile.home,
    profile.env,
  );
  const events: DurableEvent[] = [];
  let observer = client.conversations.subscribe(role.conversationId, {
    agentId: role.agentId,
    maxReconnects: 0,
    onSnapshot() {},
    onEvent(event) {
      if (event.durability === "durable") events.push(event);
    },
  });
  let before: ConversationProjection | undefined;
  try {
    await observer.ready;
    await pty.wait(
      (s) => s.includes("FortiPi") && s.includes("online") && s.includes("focus composer"),
    );
    const title = "seed1010-pty-created";
    pty.write(`/new ${title}\r`);
    const createdRole = await observeCreated(title),
      createdConversationId = createdRole.conversationId;
    assert.equal(createdRole.endpoint, role.endpoint);
    assert.equal(createdRole.agentId, role.agentId);
    assert.notEqual(createdConversationId, role.conversationId);
    assert.ok(
      createdRole.token === role.token,
      "Creation observer must preserve the initial client credential",
    );
    // /ids observes the actual auto-open selection before any manual /open.
    await pty.wait((s) => s.includes("online") && s.includes(" | conversation | focus composer"));
    pty.write("/ids\r");
    await pty.wait(
      (s) =>
        s.includes("online") &&
        s.replaceAll("\n", "").includes(`conversation ${createdConversationId}`),
    );
    pty.write("\t");
    await pty.wait((s) => s.includes("focus composer"));
    assert.equal(
      (await client.conversations.get(createdConversationId)).conversation.conversationId,
      createdConversationId,
    );
    observer.close();
    await observer.done;
    events.length = 0;
    observer = client.conversations.subscribe(createdConversationId, {
      agentId: role.agentId,
      maxReconnects: 0,
      onSnapshot() {},
      onEvent(event) {
        if (event.durability === "durable") events.push(event);
      },
    });
    await observer.ready;
    pty.write(`/open ${createdConversationId} ${role.agentId}\r`);
    try {
      await pty.wait((s) => s.includes("online") && s.includes(" | conversation | focus composer"));
    } catch {
      const screen = await pty.currentScreen();
      const shown = (await import(
        pathToFileURL(installed.resolveExport(`@${installed.candidate.scope}/fortipi-tui`)).href
      )) as typeof import("../../packages/fortipi-tui/dist/index.js");
      assert.fail(
        `Created-conversation reopen incomplete: ${JSON.stringify({
          protectedRoleUnchanged:
            (await shown.applicationCredential(profile.credentialFile, role.endpoint)) ===
            role.token,
          unauthorized: screen.includes("unauthorized"),
          invalidCredential: screen.includes("credential"),
          connectionOffline: screen.includes("offline"),
          composerFocused: screen.includes("focus composer"),
          connecting: screen.includes("connecting"),
          accessRemoved: screen.includes("access-removed"),
          conversationView: screen.includes(" | conversation |"),
          intentVisible: screen.includes("/open"),
        })}`,
      );
    }
    pty.write("/ids\r");
    await pty.wait((s) => s.replaceAll("\n", "").includes(createdConversationId!));
    pty.write("\t");
    await pty.wait((s) => s.includes("focus composer"));
    pty.write(`/open ${role.conversationId} ${role.agentId}\r`);
    await pty.wait((s) => s.includes(" | conversation | focus composer") && s.includes("online"));
    // Populate the actual list and select through arrow/Enter handling.
    const selected = await client.conversations.get(role.conversationId);
    assert.match(selected.conversation.title, /^[A-Za-z0-9 _-]{1,100}$/);
    pty.write(`/conversations ${selected.conversation.title}\r`);
    await pty.wait(
      (s) => s.includes("conversations") && s.includes("focus list") && s.includes("1 matches"),
    );
    pty.write("\u001b[B\u001b[A\r");
    await pty.wait((s) => s.includes(" | conversation | focus composer") && s.includes("online"));
    pty.write("/ids\r");
    await pty.wait((s) => s.replaceAll("\n", "").includes(`conversation ${role.conversationId}`));
    pty.write("\t");
    await pty.wait((s) => s.includes("focus composer"));
    pty.write(`/open ${createdConversationId} ${role.agentId}\r`);
    await pty.wait((s) => s.includes(" | conversation | focus composer") && s.includes("online"));
    pty.write("/ids\r");
    await pty.wait((s) => s.replaceAll("\n", "").includes(`conversation ${createdConversationId}`));
    pty.write("\u001b");
    await pty.wait((s) => s.includes(" | conversation | focus composer"));
    pty.write("\t");
    await pty.wait((s) => s.includes("focus list"));
    pty.write("\t");
    await pty.wait((s) => s.includes("focus transcript"));
    pty.write("\t");
    await pty.wait((s) => s.includes("focus composer"));
    pty.resize(88, 28);
    pty.resize(130, 40);
    before = await client.conversations.get(createdConversationId);
    const cursorBefore = before.lastEventSeq;
    pty.write("seed1010-pty-keys\r");
    try {
      await until(async () =>
        events.some((event) => event.eventSeq > cursorBefore && event.type === "task.completed"),
      );
    } catch {
      const projection = await client.conversations.get(createdConversationId),
        screen = await pty.currentScreen();
      assert.fail(
        `Keyboard completion unavailable: ${JSON.stringify({
          publicUserCommitted: projection.messages.some(
            (message) => message.role === "user" && message.content === "seed1010-pty-keys",
          ),
          publicTaskState: projection.conversation.taskState.state,
          composerFocused: screen.includes("focus composer"),
          intentStillVisible: screen.includes("seed1010-pty-keys"),
          online: screen.includes("online"),
          newEventTypes: events
            .filter((event) => event.eventSeq > cursorBefore)
            .map((event) => event.type),
        })}`,
      );
    }
    const after = await client.conversations.get(createdConversationId);
    assert.equal(
      after.messages.filter((m) => m.role === "user" && m.content === "seed1010-pty-keys").length,
      1,
    );
    const created = events.filter(
      (event) => event.eventSeq > cursorBefore && event.type === "task.completed",
    );
    assert.equal(created.length, 1);
    assert.ok(created[0]!.taskId);
    assert.equal((await client.tasks.get(created[0]!.taskId!)).status.state, "completed");
    await pty.wait((s) => s.includes("seed1010-pty-keys") && s.includes("assistant"));
    pty.write("/disconnect\r");
    await pty.wait((s) => s.includes("offline"));
    const cursor = after.lastEventSeq;
    const offline = await client.conversations.send(createdConversationId, {
      clientRequestId: crypto.randomUUID(),
      content: "seed1010-pty-offline",
      busyBehavior: "followUp",
    });
    await until(async () =>
      events.some((event) => event.type === "task.completed" && event.taskId === offline.taskId),
    );
    pty.write("/reconnect\r");
    await pty.wait((s) => s.includes("online") && s.includes("seed1010-pty-offline"));
    const restored = await client.conversations.get(createdConversationId);
    assert.ok(restored.lastEventSeq > cursor);
    assert.equal(
      restored.messages.filter((m) => m.role === "user" && m.content === "seed1010-pty-offline")
        .length,
      1,
    );
    const visible = await pty.currentScreen();
    const ownTasks = new Set([created[0]!.taskId, offline.taskId]);
    const ownFinalIds = new Set(
      events
        .filter(
          (event) =>
            event.type === "message.completed" && !!event.taskId && ownTasks.has(event.taskId),
        )
        .map((event) => (event.payload as { messageId: string }).messageId),
    );
    assert.equal(
      ownFinalIds.size,
      2,
      "Both actual keyboard/offline tasks require their own canonical assistant identities",
    );
    for (const message of restored.messages.filter(
      (message) => message.role === "assistant" && ownFinalIds.has(message.messageId),
    ))
      assert.equal(
        visible.split(message.messageId).length - 1,
        1,
        "Each final assistant identity must render once in the current screen",
      );
    const shown = (await import(
      pathToFileURL(installed.resolveExport(`@${installed.candidate.scope}/fortipi-tui`)).href
    )) as typeof import("../../packages/fortipi-tui/dist/index.js");
    assert.ok(
      (await shown.applicationCredential(profile.credentialFile, role.endpoint)) === role.token,
      "The initial protected client credential must remain unchanged through creation and replay",
    );
    // Keep profile selection coverage after the initial client's full lifecycle.
    pty.write("/profiles\r");
    await pty.wait((s) => s.includes(" | profiles | focus list") && s.includes("evidence"));
    pty.write("\r");
    await pty.wait((s) => s.includes(" | agents | focus list"));
    pty.write("\t");
    await pty.wait((s) => s.includes("focus transcript"));
    pty.write("\t");
    await pty.wait((s) => s.includes("focus composer"));
    pty.write(`/open ${createdConversationId} ${role.agentId}\r`);
    await pty.wait((s) => s.includes("online") && s.includes(" | conversation | focus composer"));
    assert.ok(
      (await shown.applicationCredential(profile.credentialFile, role.endpoint)) === role.token,
      "Profile selection must preserve the initial client credential",
    );
    const screenSha256 = await pty.screenDigest();
    pty.write("/quit\r");
    await pty.exit();
    return {
      installedTui: true,
      actualPty: true,
      platform: process.platform,
      screenCells: true,
      focusAndResize: true,
      keyboardCreatedConversationId: createdConversationId,
      sameClientCreationAndOpen: true,
      keyboardNewAutoOpenedCreatedConversation: true,
      sameClientCreatedConversationSendSubscribeAndReplay: true,
      noCredentialReplacement: true,
      keyboardProfileSelectionWithSameCredential: true,
      keyboardListSelection: true,
      actualTaskId: created[0]!.taskId,
      keyboardSendCommitted: true,
      noDuplicateFinalScreenIdentities: true,
      offlineTaskId: offline.taskId,
      offlineResume: true,
      screenSha256,
      protectedEphemeralClientFile: true,
    };
  } finally {
    observer.close();
    await observer.done.catch(() => {});
    await pty.dispose();
    await profile.dispose();
  }
}
