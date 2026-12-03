# Resume FortiPi

Goal ACTIVE through verified Cloudflare deployment and npm/GitHub publication. Read `AGENTS.md`, `.agent-docs/initial-prompt.md`, and `.agent-docs/testing-policy.md`. Preserve the original prompt and `.pi-deny`; never read or print secret values.

Canonical integration worktree: `/Users/scott/.agents/fortipi-v010-goal-01a1c73a/worktrees/v010-integration-20261130`. Branch `big-build/fortipi-v0-1-0/integration` contains:

- `7f6a953` — generic exact security-override/exception policy, direct tar 8.1.0 API migration, ordinary ws 8.23.1 resolution, exact Miniflare override, tracked node-gyp tar 7 exception, `.pi-deny` migration.
- `c4441f0` — independently reviewed nested ticket-ceiling enforcement.

Security plan: `/Users/scott/.agents/fortipi-v010-goal-01a1c73a/supply-chain-refresh-plan-20261203.json` received `PLANPASS`; final implementation review received `CODEPASS`. Tracking issues: FortiPi #37 for node-gyp tar 8 and #38 for Miniflare ws. Normal hooks pass without bypass. Frozen install preserves root lock `9596bbafbbbb26eeb6ff61f8299ff2b44fcf2f31d9f028c30b14801c5d70f532` and tools lock `a733ecd060d315539cceabcc74fb16158e1fe7a8c7384f9a364c04323725a02b`.

Verified locally: security policy live/stale checks; Unstale; supply-chain, pin, license-foundation and foundation checks; 31/31 foundation tests; schema and workspace/executor typechecks; 6/6 admission tests; 70/70 executor tests; native PTY. The full macOS build stops at the required actual Linux image producer handoff. The broad test run passed 749 tests and had 33 downstream asset/candidate failures caused by unavailable Linux-produced Worker/image/legal artifacts; CI owns those gates.

Compatibility deltas through agents0.34.1-tip, Computer0.11.4-tip, Pi1.7-tip, Wrangler4.170-tip, workerd v1.20261201.1 and Cloudflare compatibility docs are independently reviewed with no compatible mandatory pin change; updated baseline rows pass `--gh --required-current`. Rootless image proof exposed tar8 closing an xz stream at tar EOF and causing xz SIGPIPE; source notices now fully decompress into a private temporary tar before extraction. Next: commit and prove that fix in Linux image CI, then continue candidate, native-platform, deployment, public-client, npm, GitHub Release, and final verification gates. Do not bypass image handoff, clean-source guards, hooks, compatibility review, or security exceptions.
