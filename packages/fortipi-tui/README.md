# FortiPi TUI

An ordinary application client using the public SDK/contract and pinned Pi TUI.
Install the published TUI independently, then connect to an existing deployment.
The process holds application credentials only. Operator Cloudflare/GitHub/model
provider setup belongs to the CLI and server; a local executor is optional.

```sh
fortipi-tui --profile work --conversation conversation_id --no-animation
fortipi-tui --profile work --smoke
```

Node 26.13.1 or later is required. `--help` documents the installed-bin interface.
There are no token/secret arguments. The renderer uses static progress labels;
`--no-animation` preserves all controls and focus behavior.

Reopening needs the conversation's known agent. For `--conversation` or a saved
`conversationId`, set that profile's `agentId` as well. Interactively, select an
agent with `/agents` first or use `/open ID AGENT`. `open` rejects missing agent
context with `select_agent` before making a request; ticket minting never discovers
the agent by reading a conversation.

Profiles live outside the checkout at:

- macOS: `~/Library/Application Support/FortiPi/profiles.json`
- Linux: `${XDG_CONFIG_HOME:-~/.config}/fortipi/profiles.json`
- Windows: `%LOCALAPPDATA%/FortiPi/profiles.json`

Use `--profiles-file /absolute/protected/profiles.json` to select a different file.
Profile selections and conversation updates are saved to that same file. All
directory, file, and credential permission checks apply to the selected path.

Create a protected directory/profile file through operator tooling or an editor
that preserves restrictive permissions. Each credential file is independently
scoped to its normalized deployment origin:

```json
{
  "version": 1,
  "profiles": [
    {
      "name": "work",
      "endpoint": "https://agent.example",
      "credentialFile": "/absolute/protected/application.json"
    }
  ]
}
```

The referenced protected file has shape
`{ "version": 1, "endpoint": "https://agent.example", "role": "client", "token": "APPLICATION_CREDENTIAL" }`.
Optional profile fields: `agentId`, `conversationId`, `allowLoopbackHttp` (explicit
unencrypted loopback development only). Never put a deployment/operator/executor/
model-provider credential there. The TUI validates directory/file ownership and
0700/0600-style restrictions on POSIX, rejects links/hard links, bounds reads,
and checks the file opened is the one inspected. Windows uses protected ACLs with
only the current SID, SYSTEM and Administrators allowed. Unsafe files fail closed.
No application credential is passed to clipboard helpers or emitted in diagnostics.
The exported controller also accepts an application-owned SDK credential provider
for memory-only embedding; no ambient provider credential files are read.

Tab/Shift-Tab cycle composer, list and transcript. Arrows/Enter choose items,
Escape dismisses/stops search, and PageUp/PageDown page output. Ctrl-C and signals
restore terminal modes. Automatic URL opening is disabled. Remote terminal
controls/OSC links/bidi overrides are stripped. Copy uses the compiled pinned
clipboard helper in a separate process, killed after 500 ms; unavailable clipboard
support leaves selectable text and a visible fallback.

| Commands                                                                                       | Behavior                                                                                                                                  |
| ---------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------- |
| `/agents [search]`, `/conversations [search]`, `/more`                                         | Authorized paginated title/ID search, progress and cancellable continuation                                                               |
| `/new [title]`, `/open ID [AGENT]`, `/profiles`                                                | Create, reopen in the selected or specified agent, and switch selections; stale requests are cancelled/ignored                            |
| ordinary text, `/steer text`, `/retry`, `/discard-intent`                                      | Send or explicit steer; retry retains the uncertain intent identity; busy keeps input                                                     |
| `/task [ID]`, `/cancel [ID]`, `/resume ID continuation`, `/tool ID`                            | Task/control receipts and expanded tool/target/trust context                                                                              |
| `/approvals [ID]`, `/approve`, `/reject`                                                       | Full agent/principal/arguments/digest/capabilities/target/trust/workspace/base/policy/grant/expiry context; refetch before exact decision |
| `/reconcile [jobID]`                                                                           | Full canonical job evidence, versions, effects and dispositions                                                                           |
| `/ack-unknown reason`, `/ack-failed reason`, `/discard-staging reason`                         | Explicit reconciliation, never automatic rerun                                                                                            |
| `/accept-result reason`, `/new-job newJobID authorizationID reason`                            | Require existing result/receipt, or a separate explicit new-job authorization                                                             |
| `/workspace ID`, `/diff workspaceID revision otherRevision`, `/read workspaceID revision path` | Provider/revision/availability, sync/conflict state, qualified diffs and bounded read preview                                             |
| `/transaction workspaceID JSON`, `/artifact ID [destination]`                                  | Authorized canonical revision transaction; verified artifact preview or new exclusive 0600 destination file                               |
| `/ids`, `/copy`, `/status`, `/help`                                                            | Selectable identities, bounded optional copy, infrastructure capabilities/limits and help                                                 |
| `/disconnect`, `/reconnect`, `/resnapshot`, `/quit`                                            | Retain applied projection for live reconnect, explicitly resnapshot, exit                                                                 |

Connection state remains independent of task state. Offline/reconnecting/stale
views do not claim task failure. Waiting distinguishes model, cloud tool, device,
human approval, local policy and reconciliation/conflict. Streamed output remains
uncommitted; a result pending commit is not a workspace success. Cancellation
acknowledges durable intent and reports possible external effects, without rollback.
Approval does not enable native host trust: the operator must explicitly choose/
configure the local executor and its policy. Sharing the TUI host grants no authority.
Storage pressure reports reclamation/configuration; finite rate limits back off
without ticket storms. Free/unknown optional cloud capabilities stay unavailable.
Provider reauthentication is an operator action, without requesting provider secrets
or introducing hourly/weekly/token model budgets.

The authenticated ticket supplies displayed principal/deployment and credential
generation/grantVersion; the TUI rejects operator/executor roles. Reconnect retains
the matching scope and applied projection, and authority changes resnapshot. A
process restart always snapshots. Reopen restores pending task/job/approval/tool/
artifact metadata by bounded public replay through that snapshot's fixed cursor,
without replaying its messages into the screen or advancing a different cursor.

`--smoke` has a 120-second overall deadline and uses the **same controller** as
keyboard actions. It negotiates, selects/creates, subscribes by ticket, sends,
requires committed assistant and terminal task completion, saves/disconnects its
cursor, runs a second ordinary client's activity to completion while disconnected,
then reconnects and compares ordered applied IDs against stored replay and final
snapshot. It inspects/cancels a smoke-owned already-terminal task and requires the
canonical disposition. Failure/missing grants/timeout exits nonzero. Output contains
only phases and IDs. Smoke creates real conversation activity; use a suitable agent.

Completion specifically requires `message.completed` with an assistant payload and
an outer envelope `taskId` equal to the admitted receipt's `taskId`, together with
canonical `task.completed` for that same task. Neither timestamps, similar output,
`message.committed` nor another task's completion establishes that association.

The optional inherited `FORTIPI_TUI_OBSERVE_FD` (descriptor >=3) emits bounded
redacted view/focus/connection/cursor/applied-ID observations. It cannot issue
commands. Owner10/parent should independently install the actual tarball into an
empty consumer, run smoke against the persistent Worker and deployed endpoint,
then launch the binary in a real PTY: browse/select/create, type/send, switch focus,
disconnect/reconnect, and inspect an approval or reconciliation context/action.
Assert real screen cells, keyboard effects, public stored state and terminal cleanup;
passive observations are synchronization only. Repeat browser/default SDK and the
independent Python client against that same deployment.

Local tests use actual compiled public packages and Pi renderer. The smoke fixture
is an in-memory HTTP/WebSocket service using native fetch/WebSocket, with synthetic
credentials/answers and no durable backend/model loop. The terminal component
fixture records renderer output and is **not PTY evidence**. POSIX permission and
clipboard timeout checks run on real local files/processes. Windows ACL behavior,
installed packs, genuine Worker recovery, browser Origin enforcement and deployed/
PTY acceptance require the respective real environments. A fixture pass never
substitutes for those release gates.

`/tree ROOT [ROOT ...]` attaches the public duplex tree session. The tree shows
parent/child nesting, lifetime and active-turn generations, unread feedback and
pending typed requests. `/focus NODE` changes the conversation in the composer
without detaching the other roots. Snapshots follow bounded pages; a partial tree
is explicitly labelled and can be refreshed with `/tree-refresh ROOT`.

Tree sessions start with read permissions. `/tree-actions ACTION,ACTION,...`
requests an exact action ceiling, subject to the application's existing grants;
it does not grant permissions. Mutations require both their tree permission and
ordinary action (for example `trees.launch,conversations.create`). Include
`events.read,conversations.read,trees.read` for the live view. The help screen
lists the finite permissions and commands.

- `/launch TITLE` creates a child of the captured focused node.
- `/queue TEXT` queues input; `/steer TEXT` targets the captured current turn.
- `/interrupt` interrupts that turn while preserving descendants.
- `/close-tree` previews the named focused subtree and sends no close. Use the
  displayed `/close-tree confirm NODE REQUEST` to confirm that exact preview,
  or `/close-tree cancel`. Changing focus cannot retarget the confirmation;
  changed authority or node generations require a new preview. Once confirmed,
  it remains **closing** until the server settles it. Sibling trees stay attached.
- `/detach`, disconnect and terminal exit end only the local attachment.
- `/tree-prompts` displays correlated requests; choose a request to review it,
  then `/tree-reply REQUEST CHOICE [TEXT]` uses one of its advertised choices.
  Approval replies show and refetch the complete approval context.

The protected file beside the selected profiles file, named
`<profiles-file>.tree-state.sqlite`, shares recovery metadata between processes.
Its separate `.identity.json` marker prevents a missing initialized database from
silently becoming empty state. SQLite owns its rollback journal. Runtime TUI
processes update intent rows and per-profile selections rather than replacing the
startup profile JSON; configuration edits still use `saveProfiles` explicitly.
Legacy JSON `treeState` is imported once per configuration binding, so an old
snapshot cannot resurrect forgotten rows. Mutable selections do not change that
binding; origin/profile configuration and exact requested ceilings remain isolated.

Recovery contains only scoped public IDs, generations, digests, receipt summaries
and cursor observations. It never stores message/title text or credential
contents. Before a command is sent, its exact immutable intent must be committed.
An accepted server receipt stays accepted if a later metadata write fails; the
TUI reports that storage needs reconciliation instead of replaying the operation.
The existing eight-context, 32-tracked-intent and 100-root limits remain. Explicit
forget creates a permanent hidden record (at most 1024 per profile); limits fail
closed rather than dropping records, stealing stale locks or reclaiming by age.
A new process takes fresh
snapshots and does not replay mutations. `/tree-intents` lists tracked actions;
`/tree-retry REQUEST [ORIGINAL TEXT]` explicitly retries the original identity
after verifying its scope and text digest. `/tree-forget REQUEST` removes local
tracking only, without cancelling server work. Changed authority or a stale
generation is shown as a refusal rather than a request with a new identity.

The controller and keyboard tree cases use the actual public SDK and native local
HTTP/WebSocket transport. Their service models receipts and public events, but
omits backend authorization, Pi execution and backend durability. Controller
recreation exercises local metadata recovery; real process crash, independent
public clients and installed terminal behavior remain integration requirements.
The protected-file case also exercises two actual Node processes, SQLite commit/
rollback, writer death and stale-writer/forget races using synthetic metadata.
It establishes local storage mechanics, not backend or provider durability.
