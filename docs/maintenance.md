# Compatibility maintenance

The standalone **Compatibility review** workflow runs weekly public, read-only
required-current and lookahead checks plus `workflow_dispatch`. Pull requests run
the required-current mode only. Integration into the default branch
activates the schedule. It uses Node builtins and `contents: read`; no Cloudflare
account, npm or model credentials are needed. It writes an Actions summary and a small JSON report
to the job log (normal repository log retention); it creates no issues, comments,
messages, update PRs or artifacts. There is no product startup polling.

Run from the repository root with the pinned Node toolchain:

```sh
# Release-required observations, including the supported Node 26 stable line:
node tools/compatibility-watch/watch.ts --required-current
# Separate installed/global lookahead observations:
node tools/compatibility-watch/watch.ts
# Optional local public reads using existing gh authentication, without exposing tokens:
node tools/compatibility-watch/watch.ts --gh --required-current
node tools/compatibility-watch/watch.ts --gh
node --test tools/compatibility-watch/watch.test.ts
```

`catalog.ts` limits the check to official Cloudflare policy/compatibility sources,
Computer/computerd, upstream libfuse and Meson, Agents PiHarness/Lifecycle, the Pi package family, Wrangler,
workerd, Node, pnpm, TypeScript's original compiler release repository and node-pty. Policy watches include shared pricing
partials and compatibility flag data. GitHub Contents identities include recursive
directory tree hashes. Pi watches the used package family and shared runtime sources;
unrelated coding-agent guides and evals are outside this product's dependency scope.
Each repository ref resolves once per run; all its paths
are read at that commit. Release tags resolve to actual commits, including annotated tags;
retargeting a tag requires review. The release-required Node entry selects the
highest exact stable `v26.<minor>.<patch>` tag from one bounded matching-ref page,
authenticates its GitHub release and resolves its tag to a commit. The separate
Node lookahead follows GitHub's global latest release, which may be a different-major
alpha even when GitHub reports `prerelease:false`. Other latest-release pointers may
also be from a different major; default-branch package versions can be unreleased.
Neither versions nor semver labels establish breaking changes or safety.

Requests are GET-only to `api.github.com`, without redirects or retries: at most
64 requests per client, three concurrent sources, 10 seconds per request, 90 seconds
total and 512 KiB per response. Release/required-current and lookahead runs create
separate clients and inventories; their worst cases are 63 and 28 requests,
respectively. Empty, malformed, missing or potentially truncated responses cannot
turn green. GitHub rate limits/outages fail explicitly. The separate
workflow retains existing Action/version pins and StepSecurity block egress;
allowed hosts serve GitHub public reads/checkout, Node setup, StepSecurity,
PyPI metadata and OSV advisories.

Before checking upstream identities, the workflow reviews the exact Python
build/runtime inputs used by pre-commit. Changed artifact metadata or advisory
fingerprints stop the check. The shared canonical JSON implementation also runs
from a cold checkout, without installing packages or emitting the contract.
See [the pinned tool review](../tools/unstale/precommit-python-review.md) for its
archive, license, bundled-component assessment and private bootstrap commands.

Dependabot discovers the hashed Python inputs through
`tools/unstale/requirements.txt`; its version-update PR limit remains zero, so
only security updates can create PRs. Proposed changes still require the matching
lock, archive and license review. Installation uses the TypeScript bootstrap and
its verified private environment; the discovery file is not a second installer.

Default lookahead outcomes:

| Outcome                                           | Meaning and action                                                                                                                                         |
| ------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `unchanged` (exit 0 only if every source matches) | Matches a deliberately reviewed reference and its local pins. No full compatibility claim.                                                                 |
| `review-required` (exit 1)                        | Upstream content/release identity or a local pin changed. Inspect source, commit/diff and release-note links. Classification stays unknown until reviewed. |
| `check-unavailable` / `unknown` (exit 2)          | Access/timeout/HTTP failure, unfamiliar response, incomplete baseline or unreviewed catalog. Restore observation/review; never report an all-clear.        |

`--required-current` observes exactly seventeen release sources. Any
`unknown`/`check-unavailable`, malformed observation or incomplete active inventory
fails with exit 2. Available `review-required` drift in any of the thirteen current
policy/latest-release references still fails with exit 1. Only available
`review-required` changes confined to the four installed-reference watch entries
(Pi, Agents, Computer, Wrangler) may leave this command at exit 0. The separate
five-source lookahead inventory consists of those four installed references plus
the global Node lookahead; it has its own exit code and is never fetched by
`--required-current` or `--release`.
Their installed pins, locks, facts and security remain independently enforced by
required CI and candidate preparation using `--release`.
This PR command does not validate installed pins: valid local-pin drift in those
four entries also remains an unresolved `review-required` result. It cannot
replace the strict installed assessment or supply-chain checks.

This corrects maintenance coupling: source or Worker-cohort metadata changes do
not require acknowledging unrelated future-main changes to validate the guard.
A successful PR-mode check does not approve or acknowledge those upstream
snapshots, imply an upgrade, or establish full compatibility. Scheduled and
manual lookahead runs retain their nonzero alerts; baseline updates still require
individual review. Python metadata/advisory and mechanism checks remain fatal.

For each changed entry:

1. Read the linked primary diff/changelog. Review Cloudflare Free limits, reset and
   exhaustion semantics, pricing and paid capability gates against infrastructure
   bounds. Account-wide usage remains unknown. Review dependency API exports/hooks,
   task recovery/cancellation/replay, SQLite behavior, provider auth, native ABI and
   Computer/FUSE protocol/daemon changes relevant to the pinned FortiPi version.
2. Classify relevance using the actual diff. A documentation-only or unreleased
   change may be acknowledged with a precise reason for retaining the current pin.
   If adoption is needed, deliberately change exact pins/locks through the existing
   supply-chain review and validate with meaningful runtime/recovery, native/FUSE
   and installed-consumer tests plus license/notices, SBOM and security checks.
   Existing unstale and security-only Dependabot remain the security authority;
   ordinary upstream releases do not create version-bump PRs.
3. Update **only individually reviewed** entries in `baseline.json` in a reviewed
   commit: copy the report's observed snapshot and pins, retain/verify the catalog
   SHA-256 (`hash(source)` in `watch.ts`), and supply `reviewedAt` and a concise
   `reviewNote` describing evidence, disposition and remaining limits. Review the
   diff and rerun. There is intentionally no accept-all or automatic update command.
   A failed observation is never a usable baseline. Catalog changes require review
   too. Store hashes/identities and original short notes, not third-party articles.

The initial 2026-11-11 baseline records reviewed **reference identities and review
scope**, not a claim that all upstream APIs or future releases are compatible.
Its notes preserve material plan/experimental API caveats. Directory watches can
flag irrelevant edits; published pages may lag their official source repository,
and changes outside this small catalog remain possible.

## workerd security boundary

`apps/worker/workerd-security.json` records the authenticated npm workerd and
embedded Cap'n Proto identities, the complete reviewed fix sets for
GHSA-4595-5542-72c5 and GHSA-6gc6-qj5v-2x7h, and the disposition of each issue.
The npm workerd binary is a development/test dependency behind Wrangler; FortiPi
product source must not start it, and repository-owned local listeners remain
loopback-only. It is not the runtime that executes a deployed Worker on
Cloudflare.

Until an authenticated, release-age-qualified workerd cohort contains every
required fix (or a separately reviewed equivalent), every packaged deployment
must retain `no_web_socket_compression`, must not forward
`Sec-WebSocket-Extensions` into the Agent Session, and must preserve the same
flag in the container overlay. Release qualification also requires the exact
provider deployment to refuse `permessage-deflate` and to close a malformed RSV1
Ping with status 1002 without sending a Pong. Local Miniflare behavior is not
provider-runtime evidence. Removing the mitigation requires a new compatibility
review, exact candidate proof, and the retirement checks encoded in the policy;
a partial Cap'n Proto roll-up is insufficient.

The upstream libfuse release watch is separate from Computer's vendored native addon.
It tracks the existing canonical FUSE 3 pins in `tools/unstale/platform-tools.json`.
Before an image release, verify those pins match its exact Debian freeze and review
distro patches against relevant upstream fixes. The initial upstream reference
does not establish security or compatibility of the packaged native library.

Meson's release watch tracks the build tool's exact version, source commit, archive
and COPYING hashes in `tools/unstale/platform-tools.json`. Its latest-release
snapshot is a review pointer; it does not renew runtime or security acceptance.
Review build-option/API changes and Python requirements before adoption, retaining
the pinned entrypoint/license checks and private interpreter executable, prefix,
import and mapped-library verification. Validate the actual FUSE shared-library
and static-helper rebuild, replacement/relink and I/O through the existing process.
Update only the reviewed Meson baseline entry; other reference records retain their
original evidence and timestamps. Security-only Dependabot remains separate.

Release candidate and required CI assessment use `node tools/compatibility-watch/watch.ts --release`.
The format2 report contains exactly the seventeen release-source observations;
the separate five-source lookahead command keeps its own honest nonzero alerts
and is not fetched by release assessment. PR mode supplies no installed-release authority.
Four source-committed installed references (Pi, Agents, Computer, Wrangler) bind
exact pins and archives, declared patches, both locks, current product trees and
reviewed image inputs. The candidate separately binds the authenticated final
image metadata and source kit from the qualified image producer; source-bound
image outputs cannot be part of a source-committed compatibility fixed point.
A nonpublishable PR merge candidate may exercise a qualified head image, but only
a publishable candidate requires and authorizes the identical final source/image
commit. The other thirteen references—five Cloudflare policy/flag sources and eight
runner/latest-release sources, including the supported Node 26 line—must be freshly unchanged. Future main is neither
installed code nor a blanket safety claim.

A reviewed installed reference records its immutable primary byte identities,
semantic review time, current-impact disposition and limits. Equal bytes with
`hold` or `unknown` still refuse. Reopen it for changed source/exposure or known
or ambiguously applicable current risk. There is no automatic acceptance or
caller/env/dispatch override. Historical review times do not expire daily; the
report and actual full policy/advisory checks remain fresh within24h (at most
one minute future). Existing API/live bounds remain stricter where specified.

Only paired age-exception retirement and metadata/advisory review refresh are
excluded from immutable identity projections. Complete current workspace and
source-policy hashes remain validation inputs; normal pins, exact age-review
validation, SRI/signature/lifecycle/patch/license and fresh advisory enforcement
still run.
A lock, archive, patch, image input or coarse Worker/packages tree change
invalidates the source reference. A final image-output identity change instead
requires a newly authenticated image proof and candidate; it cannot reuse or be
relabelled as prior output. Both paths require normal review, never a copied
timestamp.

Runtime pins belong to the Worker/CLI manifests and frozen lock; coordinate their
runtime guards and review a new release cohort when those inputs change. Active
transformations in `patches/review.json` preserve the original signed archive
identity and record effective file hashes. The ordinary runtime bundle and
installed candidate must carry those effective bytes and modification notices.
Native-platform and deployed qualification remain separate requirements.

Both workspaces retain `minimumReleaseAge: 1440`
and `minimumReleaseAgeStrict: true`. An archive younger than 24h still needs an
exact locked identity, review reason, matching SRI and expiry derived from its
reviewed publication time plus 24h. A valid exact record may remain after natural
maturity without causing a build failure; retirement is administrative cleanup.
The pnpm YAML exclusion stays configured until paired retirement, so it is
redundant for those identical already-mature bytes, not an independent native
age check for that listed identity. Current raw policy bindings and all other
security checks still apply.

Candidate inventory retains exact report bytes. Owner10 detailSchemaVersion2
binds candidate/source/report/cohort/reference digests; owner9 rechecks those
bytes and current source predicate after producer/archive/payload authentication
at deployment and final release retention. Format1 remains watch/history data;
it cannot authorize a new release claim. Genuine candidate, native, deployed
Free/Paid, image, legal and final QA gates remain independent and mandatory.
No npm ownership or publication permission follows from the intended scope.

## Operator-confirmed Workers Free plan

Recorded standing operator decision (normalized): **Workers Free until the user
announces an upgrade.** Its original assertion timestamp is unknown. The private
release record preserves that uncertainty as `statementAt: null`; `recordedAt`
names record creation, never a provider billing observation or a refreshed
assertion. The statement hash covers the normalized sentence in the private helper.

Only the intended account's separately authenticated safe hash can activate this
source record. A configuration/profile/backend label cannot confirm a plan or
attest another account. On an announced upgrade, supersede/remove the record in
trusted source before new release proofs; retain original historical artifacts
without rewriting their hashes or times. Missing/foreign/superseded provenance
cannot clear required Free evidence. An operator-confirmed plan still requires
the existing authenticated provider deployment, actual workload and freshness
proofs. No Billing permission, new secret, model budget or plan change is implied.

Retained consumers read image metadata and advisory review from authenticated
candidate members, checking the declared file hashes before validation. They do
not require or reconstruct ignored canonical image/advisory files. Supplied
security data passes the same complete source-policy, both-lock, coverage,
findings, age/future, signature, lifecycle and policy checks as ordinary pins;
invalid supplied data never falls back to a fresh default. Missing mandatory
retained members refuse. The default current-source writer/path is unchanged.
