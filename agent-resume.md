# FortiPi agent resume

Read `.agent-docs/initial-prompt.md`, this file, and the big-build manifest/ledger before continuing.

Immutable `main` remains `bb5cf615748f0b751d148cc2f9a732f0e63a36a2`. Main CI `48222747017`, compatibility `48222755289`, and image proof `48222759123` attempt 3 passed. The trusted image artifact is `16258432031`, digest `sha256:d8833fad9ed286fb88da288eb8c3c72968b8ea572a3dadbde3347fba4ebfcb06`, metadata SHA-256 `28f577993059db9970e4a9aae69ea15287f9c12079c7aa179f0609cb14e2748d`. Candidate run `48253094670` failed honestly because the old tar 7 exception became stale.

Current worktree branch `fix/node-gyp-13-2` includes committed dependency-cohort commits `2015821` and `9049d95`. The cohort adopts `node-gyp@13.2.0`, Wrangler `4.172.1`, Miniflare/workerd `20261207.1`, and workers-utils `0.63.0`; removes the former Miniflare `ws` override and tar 7 exception; and retains only `ws@8.23.1` and `tar@8.1.0`. Four exact release-age exclusions remain active and pass disposable necessity probes.

A public Undici security release subsequently identified thirteen vulnerabilities in the exact `undici@7.30.2` pins used by Wrangler, Miniflare, and workers-utils. The pending source now governs three expiring exact parent overrides to reviewed `undici@7.30.5`, with live GitHub repository-advisory validation, disposable stale probes, and local tracking issue #42. Fresh lock review covers 422 identities with zero findings on the resolved closure; `pnpm why undici` reports only `7.30.5` and `8.14.1`. Foundation tests pass 31/31, live security and release-age stale probes pass, typecheck and focused Biome pass, and current Agents/Pi/workerd/Wrangler movement is reviewed and held without adoption.

Commit the Undici governance and current compatibility snapshots autonomously, then rebind source-committed release references, regenerate worker assets, run full clean-source qualification, open and qualify the exact PR, and merge it. Close issue #37 after the qualified tar-8/node-gyp change merges, close issue #38 after the qualified no-`ws`-override change merges, and keep issue #42 open until a released qualified Cloudflare cohort removes all three Undici overrides.

`npm-release` has `NPM_SCOPE=fortipi` but no `NPM_TOKEN`. The user must add the `NPM_TOKEN` GitHub environment secret without exposing its value. Production Cloudflare secret names are present. Deployment, public verification, npm/GitHub publication, and final manifest/ledger reconciliation remain pending.

Preserve the original prompt until explicit removal authorization.
