import assert from "node:assert/strict";
import { basename, dirname, resolve } from "node:path";
import { repository } from "./build-workspaces.ts";
import {
  bindPublicationJournalBytes,
  childEnvironment,
  execute,
  loadWorkflowCandidate,
  publicationJournalMaximumBytes,
  verifyProvenance,
} from "./prepare-release.ts";
import {
  type CandidateManifest,
  cliArgs,
  digest,
  freshness,
  type GitHubRequest,
  githubRequest,
  integer,
  object,
  privilegedCheckout,
  REPOSITORY,
  readProofBundle,
  records,
  regularBytes,
  remoteHash,
  saveJson,
  sha256,
  string,
  trustedMain,
  verifyCurrentReadinessSet,
  verifyPayload,
} from "./verify-release-gates.ts";
export function releaseChecksums(files: { name: string; sha256: string }[]): Buffer {
  return Buffer.from(
    `${[...files]
      .sort((a, b) => a.name.localeCompare(b.name, "en"))
      .map((file) => `${file.sha256}  ${file.name}`)
      .join("\n")}\n`,
  );
}

const publicationMetadataBounds = {
  "journal.json": publicationJournalMaximumBytes,
  "provenance.json": 65_536,
  "verified-bundles.json": 8_000_000,
  "registry-evidence-inventory.json": 8_000_000,
};
const publicationMetadataReadLimit = Object.values(publicationMetadataBounds).reduce(
  (total, limit) => total + limit,
  0,
);
const mib = 1024 * 1024;
const registryPathPrefix = "registry-evidence/";
type FinalizationRequest = GitHubRequest &
  Pick<ReturnType<typeof githubRequest>, "openArtifactSelection">;

/** Read-only publication evidence for the finalization asset plan. */
export async function readFinalizationPublicationAssets(
  source: { candidate: CandidateManifest; hash: string },
  journalPath: string,
  { runId, runAttempt }: { runId: number; runAttempt: number },
  request: FinalizationRequest,
  clock = Date.now,
) {
  assert.equal(basename(journalPath), "journal.json", "Expected fixed publication journal name");
  integer(runId);
  integer(runAttempt);
  const { candidate, hash } = source;
  const artifacts = object(
    await request(`/repos/${REPOSITORY}/actions/runs/${runId}/artifacts?per_page=100&page=1`),
  );
  assert.ok(
    Array.isArray(artifacts.artifacts) &&
      artifacts.artifacts.length === artifacts.total_count &&
      artifacts.artifacts.length <= 100,
  );
  const publication = artifacts.artifacts
    .map(object)
    .filter(
      (a) =>
        a.name ===
        `publication-${candidate.sourceCommit}-${candidate.scope}-${runId}-${runAttempt}`,
    );
  assert.equal(publication.length, 1);
  const published = publication[0];
  assert.ok(published);
  assert.equal(published.expired, false);
  assert.equal(object(published.workflow_run).id, runId);
  assert.equal(object(published.workflow_run).head_sha, candidate.sourceCommit);
  const jobs = object(
    await request(
      `/repos/${REPOSITORY}/actions/runs/${runId}/attempts/${runAttempt}/jobs?per_page=100&page=1`,
    ),
  );
  assert.ok(
    Array.isArray(jobs.jobs) && jobs.jobs.length === jobs.total_count && jobs.jobs.length <= 100,
  );
  const publishers = jobs.jobs.map(object).filter((j) => j.name === "publish");
  assert.equal(publishers.length, 1, "Missing or ambiguous publisher job");
  const publisher = object(publishers[0]);
  assert.equal(publisher.run_id, runId, "Publisher job run differs");
  assert.equal(publisher.run_attempt, runAttempt, "Publisher job attempt differs");
  assert.equal(publisher.head_sha, candidate.sourceCommit, "Publisher job source differs");
  assert.equal(publisher.conclusion, "success");
  assert.equal(publisher.status, "completed");
  const createdAt = Date.parse(string(published.created_at));
  const expiresAt = Date.parse(string(published.expires_at));
  const startedAt = Date.parse(string(publisher.started_at));
  const completedAt = Date.parse(string(publisher.completed_at));
  const observedAt = clock();
  assert.ok(
    startedAt <= createdAt && createdAt <= completedAt && completedAt <= observedAt,
    "Publication artifact is outside the completed publisher job window",
  );
  assert.ok(expiresAt > observedAt, "Original publication archive expired");

  const artifactDigest = string(published.digest);
  assert.match(artifactDigest, /^sha256:[a-f0-9]{64}$/);
  const reference = {
    runId,
    runAttempt,
    artifactId: integer(published.id),
    artifactName: string(published.name),
    artifactDigest,
    candidateSha256: hash,
  };
  const archiveEvidencePaths = new Set<string>();
  assert.ok(request.openArtifactSelection, "Bounded publication archive reader unavailable");
  const archive = await request.openArtifactSelection(reference, 128 * mib, {
    maximumEntries: 1500,
    maximumListedBytes: 256 * mib,
    maximumReadBytes: publicationMetadataReadLimit,
    memberLimit(name) {
      if (Object.hasOwn(publicationMetadataBounds, name))
        return publicationMetadataBounds[name as keyof typeof publicationMetadataBounds];
      if (!name.startsWith(registryPathPrefix)) return undefined;
      archiveEvidencePaths.add(name.slice(registryPathPrefix.length));
      return 32 * mib;
    },
  });
  async function snapshot(name: keyof typeof publicationMetadataBounds): Promise<Buffer> {
    const bytes = await archive.read(name);
    assert.ok(
      bytes.length > 0 && bytes.length <= publicationMetadataBounds[name],
      `Publication metadata outside byte bound: ${name}`,
    );
    return Buffer.from(bytes);
  }
  let journal: Buffer, provenanceBytes: Buffer, bundles: Buffer, registryInventoryBytes: Buffer;
  try {
    journal = await snapshot("journal.json");
    provenanceBytes = await snapshot("provenance.json");
    bundles = await snapshot("verified-bundles.json");
    registryInventoryBytes = await snapshot("registry-evidence-inventory.json");
  } finally {
    await archive.close();
  }
  const provenance = object(JSON.parse(provenanceBytes.toString("utf8")));
  assert.equal(provenance.schemaVersion, 1);
  assert.equal(provenance.candidateSha256, hash);
  assert.equal(provenance.sourceCommit, candidate.sourceCommit);
  assert.equal(provenance.publicationRunId, runId);
  assert.equal(provenance.publicationRunAttempt, runAttempt);
  const checkedAt = string(provenance.checkedAt);
  const checkedTime = Date.parse(checkedAt);
  // GitHub's artifact creation observation has second precision.
  assert.ok(
    checkedTime >= startedAt && checkedTime <= createdAt + 999 && checkedTime <= completedAt,
    "Provenance check is outside the original publisher-to-artifact window",
  );
  function assertFresh() {
    const now = clock();
    assert.ok(
      now >= completedAt && now < expiresAt,
      "Original publication archive expired or not yet complete",
    );
    freshness(checkedAt, 0.25, now);
  }
  assertFresh();
  assert.equal(sha256(bundles), digest(provenance.bundlesSha256), "Retained bundle SHA differs");
  const savedBundles = object(JSON.parse(bundles.toString("utf8")));
  assert.equal(savedBundles.schemaVersion, 1);
  assert.equal(savedBundles.candidateSha256, hash);
  const verified = verifyProvenance({ verified: savedBundles.packages }, candidate);
  assert.deepEqual(verified, provenance.verifiedPackages, "Retained provenance records differ");
  bindPublicationJournalBytes(journal, source, string(provenance.journalSha256), verified);

  const registryInventory = object(JSON.parse(registryInventoryBytes.toString("utf8")));
  assert.equal(registryInventory.schemaVersion, 1);
  assert.equal(registryInventory.candidateSha256, hash);
  records(registryInventory.files);
  assert.deepEqual(
    archiveEvidencePaths,
    new Set(registryInventory.files.map((file) => file.path)),
    "Original publication archive payload differs from retained inventory",
  );
  const registryDirectory = resolve(dirname(journalPath), "registry-evidence");
  await verifyPayload(registryDirectory, registryInventory.files);
  assertFresh();
  return {
    assertFresh,
    metadata: (
      [
        ["provenance.json", provenanceBytes],
        ["verified-bundles.json", bundles],
        ["journal.json", journal],
      ] as const
    ).map(([name, bytes]) => ({ name, bytes: async () => bytes, sha256: sha256(bytes) })),
    registryEvidence: registryInventory.files.map((file) => ({
      name: `registry-evidence__${file.path.replaceAll("/", "__")}`,
      bytes: () => regularBytes(resolve(registryDirectory, file.path), file.size),
      sha256: file.sha256,
    })),
  };
}

/** Reconcile existing tags/releases/assets; never move a tag or overwrite an asset. */
export async function collectReleaseAssets(
  candidatePath: string,
  proofsPath: string,
  journalPath: string,
  confirmation: string,
  readinessDirectory: string,
  request: FinalizationRequest = githubRequest(process.env.GITHUB_TOKEN),
  transport: typeof fetch = fetch,
): Promise<void> {
  const { candidate, hash, directory } = await loadWorkflowCandidate(candidatePath);
  assert.equal(
    confirmation,
    `finalize ${candidate.tag} ${candidate.sourceCommit} ${candidate.scope}`,
  );
  await privilegedCheckout(candidate);
  await trustedMain(candidate, request);
  const gate = await execute(
    process.execPath,
    [
      "scripts/verify-release-gates.ts",
      "verify",
      "--candidate",
      candidatePath,
      "--proofs",
      proofsPath,
      "--readiness",
      readinessDirectory,
      "--phase",
      "final-readiness",
    ],
    repository,
    childEnvironment({ GITHUB_TOKEN: process.env.GITHUB_TOKEN }),
    300000,
  );
  assert.equal(gate.code, 0, "Required release gates unavailable");
  const publication = await readFinalizationPublicationAssets(
    { candidate, hash },
    journalPath,
    {
      runId: Number(process.env.GITHUB_RUN_ID),
      runAttempt: Number(process.env.GITHUB_RUN_ATTEMPT),
    },
    request,
  );
  const { candidateArtifact, proofs } = await readProofBundle(proofsPath);
  const outputs = [
    ...candidate.files.map((f) => ({
      name: f.path.replaceAll("/", "__"),
      bytes: () => regularBytes(resolve(directory, f.path)),
      sha256: f.sha256,
    })),
    { name: "candidate.json", bytes: () => regularBytes(candidatePath), sha256: hash },
    ...publication.metadata,
    {
      name: "evidence-producers.json",
      bytes: async () =>
        Buffer.from(
          `${JSON.stringify({ candidateArtifact, proofs: proofs.map((p) => ({ artifact: p.artifact, receipt: p.receipt })) })}\n`,
        ),
      sha256: "",
    },
  ];
  const producers = outputs.at(-1);
  assert.ok(producers);
  producers.sha256 = sha256(await producers.bytes());
  for (const [index, proof] of proofs.entries())
    for (const file of [
      {
        path: "gate.json",
        sha256: sha256(await regularBytes(resolve(proof.directory, "gate.json"))),
      },
      ...proof.receipt.files,
    ])
      outputs.push({
        name: `evidence-${index}__${file.path.replaceAll("/", "__")}`,
        bytes: () => regularBytes(resolve(proof.directory, file.path)),
        sha256: file.sha256,
      });
  outputs.push(...publication.registryEvidence);
  const checksumBytes = releaseChecksums(outputs);
  outputs.push({
    name: "SHA256SUMS",
    bytes: async () => checksumBytes,
    sha256: sha256(checksumBytes),
  });
  assert.equal(
    new Set(outputs.map((f) => f.name)).size,
    outputs.length,
    "Release filename collision",
  );
  const base = `/repos/${REPOSITORY}`;
  const refs = await request(`${base}/git/matching-refs/tags/${candidate.tag}`);
  assert.ok(Array.isArray(refs));
  await verifyCurrentReadinessSet(
    candidate,
    hash,
    proofs,
    { directory: readinessDirectory, phase: "final-readiness" },
    request,
  );
  if (!refs.some((r) => object(r).ref === `refs/tags/${candidate.tag}`)) {
    publication.assertFresh();
    await request(`${base}/git/refs`, "POST", {
      ref: `refs/tags/${candidate.tag}`,
      sha: candidate.sourceCommit,
    });
  }
  await trustedMain(candidate, request);
  const releases: Record<string, unknown>[] = [];
  for (let page = 1; page <= 20; page++) {
    const response = await request(`${base}/releases?per_page=100&page=${page}`);
    assert.ok(Array.isArray(response));
    releases.push(...response.map(object));
    if (response.length < 100) break;
    assert.ok(page < 20, "Release pagination bound");
  }
  let release = releases.find((r) => r.tag_name === candidate.tag);
  if (!release) {
    publication.assertFresh();
    release = object(
      await request(`${base}/releases`, "POST", {
        tag_name: candidate.tag,
        target_commitish: candidate.sourceCommit,
        name: candidate.tag,
        draft: true,
        generate_release_notes: false,
        body: `FortiPi ${candidate.version}; source ${candidate.sourceCommit}; immutable candidate SHA-256 ${hash}. See retained evidence and notices.`,
      }),
    );
  }
  const id = integer(release.id);
  const assets: Record<string, unknown>[] = [];
  for (let page = 1; page <= 20; page++) {
    const response = await request(`${base}/releases/${id}/assets?per_page=100&page=${page}`);
    assert.ok(Array.isArray(response));
    assets.push(...response.map(object));
    if (response.length < 100) break;
    assert.ok(page < 20, "Asset pagination bound");
  }
  const token = process.env.GITHUB_TOKEN;
  assert.ok(token, "Release write credential unavailable");
  for (const output of outputs) {
    const existing = assets.filter((asset) => asset.name === output.name);
    assert.ok(existing.length <= 1, "Ambiguous release asset");
    if (existing[0]) {
      const asset = existing[0];
      assert.equal(
        asset.digest,
        `sha256:${output.sha256}`,
        "Existing release asset differs; no overwrite",
      );
      assert.equal(
        await remoteHash(
          `https://api.github.com${base}/releases/assets/${integer(asset.id)}`,
          { Authorization: `Bearer ${token}`, Accept: "application/octet-stream" },
          transport,
        ),
        output.sha256,
      );
      continue;
    }
    assert.equal(
      release.draft,
      true,
      "Published release missing retained asset; manual reconciliation required",
    );
    const bytes = await output.bytes();
    assert.equal(sha256(bytes), output.sha256);
    const url = `https://uploads.github.com${base}/releases/${id}/assets?name=${encodeURIComponent(output.name)}`;
    const init: RequestInit = {
      method: "POST",
      headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/octet-stream" },
      body: new Uint8Array(bytes),
      redirect: "error",
      signal: AbortSignal.timeout(120000),
    };
    publication.assertFresh();
    const response = await transport(url, init);
    assert.ok(response.ok, `Release asset upload HTTP ${response.status}`);
    const saved = object(await response.json());
    assert.equal(saved.name, output.name);
    assert.equal(saved.digest, `sha256:${output.sha256}`);
    assert.equal(saved.size, bytes.length);
  }
  await trustedMain(candidate, request);
  // Recheck freshness and exact artifacts after potentially long asset uploads, before making a draft public.
  const finalGate = await execute(
    process.execPath,
    [
      "scripts/verify-release-gates.ts",
      "verify",
      "--candidate",
      candidatePath,
      "--proofs",
      proofsPath,
      "--readiness",
      readinessDirectory,
      "--phase",
      "final-readiness",
    ],
    repository,
    childEnvironment({ GITHUB_TOKEN: process.env.GITHUB_TOKEN }),
    300000,
  );
  assert.equal(finalGate.code, 0);
  if (release.draft === true) {
    publication.assertFresh();
    await request(`${base}/releases/${id}`, "PATCH", { draft: false });
  }
  await saveJson(resolve(dirname(journalPath), "release.json"), {
    schemaVersion: 1,
    candidateSha256: hash,
    sourceCommit: candidate.sourceCommit,
    tag: candidate.tag,
    releaseId: id,
    assets: outputs.map((o) => ({ name: o.name, sha256: o.sha256 })),
    checkedAt: new Date().toISOString(),
  });
}
if (import.meta.main) {
  try {
    const a = cliArgs();
    assert.equal(process.argv[2], "finalize");
    await collectReleaseAssets(
      string(a.candidate),
      string(a.proofs),
      string(a.journal),
      string(a.confirm),
      string(a.readiness),
    );
  } catch {
    console.error(
      "Release finalization incomplete; retained tags/assets are not overwritten or rolled back.",
    );
    process.exitCode = 1;
  }
}
