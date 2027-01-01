import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { isDeepStrictEqual } from "node:util";
import type { RegistryCliOriginalArchive } from "./registry-cli-expected-members.ts";
import type { RegistryCliPhysicalPlan } from "./registry-cli-physical-plan.ts";
import type { RegistryNpmPreflight } from "./registry-npm-lock.ts";
import {
  assertTrustedRuntimeClosure,
  type RuntimeClosure,
  runtimeClosureDigest,
} from "./runtime-closure.ts";

const sourceName = "fortipi-cli";
const reviewedContexts = new Set([
  "@img/sharp-wasm32@0.35.5",
  "@emnapi/runtime@1.11.3",
  "tslib@2.9.1",
]);
const modules = "node_modules/";
const maxArchiveBytes = 128 * 1024 * 1024;

type UpstreamInventory = Extract<RegistryCliOriginalArchive, { kind: "upstream" }>;
interface Inputs {
  readonly closure: RuntimeClosure;
  readonly plan: RegistryCliPhysicalPlan;
  readonly inspection: Pick<RegistryNpmPreflight, "addresses" | "lockSha256" | "readArchive">;
  readonly address: string;
}

/** Requires an independently admitted CLI placement and its live, same-lock preflight view. */
export async function readRegistryCliUpstreamInventory({
  closure,
  plan,
  inspection,
  address,
}: Inputs): Promise<UpstreamInventory> {
  assertTrustedRuntimeClosure(closure);
  const { candidateSha256, closureSha256, sourceCommit, lockSha256 } = plan;
  assert.ok(
    sourceCommit === closure.sourceCommit && closureSha256 === runtimeClosureDigest(closure),
    "Registry CLI upstream plan differs from the trusted source closure",
  );
  assert.ok(
    [candidateSha256, lockSha256].every(
      (digest) => typeof digest === "string" && /^[a-f0-9]{64}$/.test(digest),
    ) && lockSha256 === inspection.lockSha256,
    "Registry CLI upstream plan differs from admitted custody",
  );

  assert.ok(typeof address === "string", "Invalid registry CLI upstream address");
  const retained = plan.retained.filter((row) => row.address.path === address);
  const [placement] = retained;
  assert.ok(
    retained.length === 1 &&
      placement?.address.kind === "external" &&
      placement.binding.kind === "context" &&
      !plan.lockOnly.some((row) => row.address.path === address),
    "Registry CLI upstream inventory requires one retained external context address",
  );
  const { binding } = placement;
  const admitted = inspection.addresses.filter((row) => row.path === address);
  assert.ok(
    admitted.length === 1 && isDeepStrictEqual(admitted[0], placement.address),
    "Registry CLI upstream address differs from the admitted archive or locator",
  );

  // Packed roots can retain a context whose source parents were pruned for Linux.
  const { context } = binding;
  const owner = closure.owners.find((row) => row.sourceName === sourceName);
  const node = closure.contexts.find((row) => row.key === context);
  assert.ok(node && owner?.contexts.includes(context), "Unknown or foreign registry CLI context");
  const source = closure.archives.find((row) => row.id === node.archiveId);
  assert.ok(source, "Missing reviewed registry CLI upstream source");
  assert.equal(source.platform, null, "Registry CLI platform archive requires its platform reader");
  assert.ok(!source.patch, "Registry CLI upstream archive was patched");
  assert.ok(
    !source.sourceAliases.length,
    "Registry CLI upstream archive has coalesced source aliases",
  );
  assert.ok(reviewedContexts.has(context), "Unsupported registry CLI upstream context");

  const { id, name, version, archiveSha256, integrity, manifestSha256, externalNative } = source;
  const planned = placement.address.archive;
  assert.ok(
    id === `${name}@${version}` &&
      address.startsWith(modules) &&
      address.slice(modules.length).split(`/${modules}`).at(-1) === name &&
      planned.name === name &&
      planned.version === version &&
      planned.sha256 === archiveSha256 &&
      planned.integrity === integrity &&
      isDeepStrictEqual(binding.archive, {
        id,
        name,
        version,
        archiveSha256,
        integrity,
        manifestSha256,
        externalNative,
      }),
    "Registry CLI upstream archive differs from the reviewed context identity",
  );
  // The unpatched closure binds this original member to the same raw archive verified below.
  const manifests = source.files.filter(({ path }) => path === "package.json");
  const [manifest] = manifests;
  assert.ok(
    source.manifest?.name === name &&
      source.manifest.version === version &&
      manifests.length === 1 &&
      manifest &&
      manifest.size > 0 &&
      manifest.sha256 === manifestSha256,
    "Registry CLI upstream archive lacks the reviewed original package.json",
  );

  const bytes = await inspection.readArchive(address);
  assert.ok(
    bytes instanceof Uint8Array && bytes.byteLength > 0 && bytes.byteLength <= maxArchiveBytes,
    "Invalid registry CLI upstream archive length",
  );
  const raw = new Uint8Array(bytes);
  assert.equal(
    createHash("sha256").update(raw).digest("hex"),
    archiveSha256,
    "Registry CLI upstream archive SHA-256 changed",
  );
  assert.equal(
    `sha512-${createHash("sha512").update(raw).digest("base64")}`,
    integrity,
    "Registry CLI upstream archive SRI changed",
  );

  return Object.freeze({
    kind: "upstream",
    address,
    custody: Object.freeze({ candidateSha256, closureSha256, sourceCommit, lockSha256 }),
    archive: Object.freeze({
      name,
      version,
      sourceName,
      sourceCommit,
      lockSha256: closure.inputs.lockSha256,
      reviewSha256: closure.inputs.reviewSha256,
      context,
      archiveId: id,
      archiveSha256,
      integrity,
      manifestSha256,
      files: Object.freeze(source.files.map((file) => Object.freeze({ ...file }))),
    }),
  });
}
