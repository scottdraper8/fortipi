# FortiPi agent resume

Read `.agent-docs/initial-prompt.md`, this file, `.agent-docs/tmp/big-build/fortipi-v0-1-0/post-cutover-workspace-recovery-plan.json`, and `.agent-docs/tmp/big-build/fortipi-v0-1-0/post-cutover-recovery-manifest.json` before continuing. Preserve the initial prompt.

Canonical immutable `main` remains `bf71b008946f3a0ebad6c7951e0ba2ab710ccbe2`. Deployment run `51269222042` completed the one-time v5 cutover, then failed at `createWorkspace` because an elapsed deadline was reclassified as HTTP 401. Never rerun that deployment or repeat the cutover. Active v5 custody remains migration `v5-v0.1-release-control`, ControlPlane namespace `8938a6c3c7654df8b96bd73f1a9f3897`, Worker version `57d5c197-17b6-4576-ae35-f8528baf4332`, deployment `ae6ab56c-a623-4e7d-88c4-0bc1aa97494b`.

Current worktree: `/Users/scott/.agents/fortipi-v010-goal-01a1c73a/worktrees/post-cutover-recovery-20261223` on branch `big-build/fortipi-v0-1-0/post-cutover-recovery-20261223`. It contains an uncommitted, reviewed implementation of:

- strict elapsed-deadline acknowledgement reconciliation without weakening normal authentication;
- one incident-pinned failed-Workspace reclaim with exact historical principal/request/Workspace binding, prevalidated 64 MiB allocation, closed-world emptiness, permanent two-sided tombstones, fresh HMAC-authenticated internal RPC authority, and alarm/sample/mutation race fencing;
- post-cutover recovery confirmation, historical artifact authentication, immutable intent, v5 custody checks, resumable provider/application stages, separate recovery receipt, failed-terminal-producer republish, and strict independent verification;
- project-wide separation of GitHub, Cloudflare provider, and application-admin authority so no process receives provider and admin credentials together;
- recovery-only ordinary deployments with no new cutover intent/receipt or migration.

Focused verification under Node 26.15.1 passes: Worker deadline/reclaim/storage tests, contract compatibility/wire tests, generated-validator tests, recovery/workflow/evidence tests, Worker/tool typechecks, Biome formatting, YAML parsing, and `git diff --check`. Recovery reruns now authenticate and consume prior-attempt proof, device, selection, custody, and cleanup artifacts while independently authenticating the current job; partial selection journals rebind custody and reuse known roles without replaying unknown issuance. Device custody is file- and directory-synced before the ready journal. Final independent reviews returned `SECURITYPASS` and `EVIDENCEPASS`.

The governed pnpm executable remains blocked: the registry package metadata and optional native package are `12.25.1`, but both the Corepack entrypoint and freshly downloaded Darwin ARM64 binary report `12.18.0`. Do not represent this as pnpm 12.25.1 verification or bypass the executable pin. Dirty-source guards also correctly block release-grade build/asset/legal closure until the changes are committed.

Do not commit yet: project Git rules require user verification. Ask the user to verify/authorize the current diff. After explicit authorization and after restoring an executable that actually reports pnpm 12.25.1, commit with an imperative subject under 50 characters, run clean build/generation, pre-commit, full `pnpm test`, compatibility authority, and independent reviews. Then open/qualify/merge a PR to immutable `main`; regenerate image, candidate, six-platform native, integrated, and Cloudflare-access authority; dispatch one recovery deployment with `recover deploy v0.1.0 NEW_FULL_SHA fortipi from 51269222042 1 5ea96b8034aeb44c344f8aaf7dc2b4d331ccfef007f3159fdcfe97a4136035b0`; complete live and read-only independent verification. Only after deployed qualification ask for `NPM_TOKEN`, publish five packages, and create GitHub tag/release `v0.1.0`.

Current dirty diff: 63 tracked files changed with 6,952 insertions and 1,121 deletions; `git status --short` has 72 entries including generated/untracked recovery files. The comment-cleanup worktree remains quarantined. Issue #42 remains open. Retain all cancelled subagent artifacts.
