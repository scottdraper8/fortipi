# FortiPi agent resume

Read `.agent-docs/initial-prompt.md`, this file, the big-build manifest/ledger, and `.agent-docs/tmp/big-build/fortipi-v0-1-0/release-agent-identity-capacity-repair-plan.json` before continuing.

Immutable remote `main` is `aaf47d9d714c57691d6c0f050235e97bb51db7ba`. Post-merge CI `50736477372`, image proof `50736540645`, candidate/native `50737463084`, integrated `50746489097`, and Cloudflare access `50746517062` passed with authenticated references retained under `/tmp/fortipi-*-reference-aaf.json`.

Deployment run `50750380724` deployed phase A as worker version `72480204-49a4-46e7-b195-f9a5718d6694`, deployment `8699358e-f852-4b38-ac24-afef297d0713`, then failed closed at `createAgent` with HTTP 429 `quota_exceeded`. Authenticated ownership shows no Agent, Workspace, roles, executors, admissions, or jobs issued. The run is permanently nonqualifying. Artifacts are under `/tmp/deploy-aaf-50750380724-artifacts`; the log is `/tmp/deploy-aaf-50750380724-failed.log`.

The approved schemaVersion 3 repair authorizes one final pre-publication ControlPlane cutover, exact namespace custody, stable Agent reuse, distinct candidate-derived selection/device Workspaces, a six-revision retained device ledger, and strictly read-only independent verification. Exact migration tags are `v4-retain-v0.1-preview-control` and `v5-v0.1-release-control`. Free capacity remains exactly Control 128 MiB + Agent 128 MiB + two Workspaces at 64 MiB = 384 MiB.

The repair branch is `fix/final-v010-cutover-20261221`. Migration commit `93bc84c6c848a687bb910cc8102295e3309799cb` and cutover commit `b3630a59eae68b6a795359b1a9c3d4f16d17a3fa` are integrated. Cutover review returned `CUTOVERFINALPASS`.

The bounded-resource tranche is committed through `b01a86e` (`4edd2d2`, `2dd975a`, `34014c8`, `b01a86e`). It now:

- uses stable Agent request `ec36514c-d539-41a2-aeeb-3e2c12ea9c6d`, exact name/model body, replay, and fresh `describeAgent` closed-shape authentication;
- uses candidate/domain-separated selection and device Workspace requests;
- rejects a stale/nonempty fresh device Workspace before effects;
- retains actual v1 empty-create, v2 seed, v3 phase A, v4 phase B, v5 workspace-atomicity, and v6 ordinary-tools revisions with observed fences, exact bytes, commit IDs/digests/receipt hashes, jobs, tasks, conversations, and event-prefix hashes;
- preserves authenticated `history.cutover` and `history.resources` together;
- replaces verify-existing live execution with fixed read operations, bounded binary workspace reads, authenticated original claim carry-forward, fresh six-revision reads, and before/after unchanged checks without allocation, credential minting, admission, commit, cleanup mutation, or `liveContext`;
- adds exact 384 MiB capacity/no-partial-third-Workspace coverage and fixes the Worker-export closure fixture for the retired ControlPlane exports.

Verification: tool/workspace typechecks, `git diff --check`, build, targeted Biome, focused selection/device/resource/retention/observer suites, storage-budget/infrastructure-local suites, the complete pre-commit hook set, controlled recovery, application-recovery coordinator, asset/gates tests, and the complete clean-source `pnpm test` pass under Node 26.15.1, pnpm 12.25.1, and the relocated authenticated Python 3.15.2 at `/tmp/python3152-root/python@3.15/3.15.2/bin`. Focused forbidden-operation coverage includes credential/ticket/export minting, admissions, commits, revocations, allocation, and generic mutations; a source-contract test covers authenticated claim carry-forward plus before/after retained-ledger equality in the verify-existing orchestrator. Independent reviews returned `CAPACITYPASS`, `SECURITYPASS`, and `EVIDENCEPASS`.

After a clean commit and full verification: open the repair PR, qualify all policy/native checks, run required-current immediately before merge, merge to immutable `main`, regenerate image/candidate/native/integrated/access authority, dispatch exactly one `final-v0.1-control-cutover` deployment, then run independent read-only verification. Only after deployed qualification ask the user to add `NPM_TOKEN`, publish five packages, and create GitHub tag/release `v0.1.0`.

The aggressive comment-cleanup worktree remains quarantined at `/Users/scott/.agents/fortipi-v010-goal-01a1c73a/worktrees/comment-cleanup-v2-20261221`; do not merge it. `npm-release` still lacks `NPM_TOKEN`. Preserve `.agent-docs/initial-prompt.md` until explicit removal authorization.
