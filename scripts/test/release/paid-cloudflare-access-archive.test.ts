import assert from "node:assert/strict";
import { mkdir, rm, writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import { type TestContext, test } from "node:test";
import {
  type ArtifactReference,
  assertGate,
  canonicalJson,
  githubRequest,
  readAccessGate,
  readPaidCloudflareAccessArchive,
  sha256,
} from "../../verify-release-gates.ts";
import { candidate, directoryArchive, fact, temporary } from "./fixtures.ts";

const scope = "release-fixture";
const sourceCommit = "a".repeat(40);
const candidateSha256 = sha256("original candidate metadata");
const identity = { candidateSha256, sourceCommit, scope };
const checkedAt = "2026-01-02T03:04:05.678Z";
const now = Date.parse(checkedAt);
const accountBindingSha256 = "0123456789abcdef".repeat(4);
const producer = {
  workflowPath: ".github/workflows/access-paid-preflight.yml",
  workflowSha256: sha256("unverified workflow bytes"),
  workflowId: 41,
  runId: 123,
  runAttempt: 2,
};
const artifactId = 967;
const artifactName = `paid-cloudflare-access-${sourceCommit}-release-fixture-123-2`;
const encode = (value: unknown) => Buffer.from(`${canonicalJson(value)}\n`);
const cloudflare = {
  kind: "cloudflare",
  accountBindingSha256,
  checkedAt,
  checks: [
    "account-metadata",
    "workers-list",
    "workers-ai-catalog",
    "analytics-datasets-enabled",
    "workers-dev-subdomain",
  ],
};
const paid = { ...cloudflare, schemaVersion: 2, slot: "paid-validation" };
const payload = encode(paid);
function receipt(bytes = payload) {
  const result = fact("cloudflare.json", bytes);
  return {
    ...identity,
    schemaVersion: 1,
    kind: "paid-cloudflare-access",
    producer: { ...producer },
    checkedAt,
    claims: [{ id: "cloudflare-read-access", outcome: "pass", result }],
    platforms: [],
    deployments: [],
    files: [result],
  };
}
const gate = encode(receipt());

async function archive(
  t: TestContext,
  members: Readonly<Record<string, Buffer>>,
  directories: readonly string[] = [],
) {
  const directory = await temporary("fortipi-paid-access-fixture-");
  t.after(() => rm(directory, { recursive: true, force: true }));
  for (const name of directories) await mkdir(resolve(directory, name), { mode: 0o700 });
  for (const [name, bytes] of Object.entries(members)) {
    await writeFile(resolve(directory, name), bytes, { mode: 0o600 });
  }
  const zip = await directoryArchive(directory);
  t.after(() => zip.close());
  return { directory, bytes: zip.bytes };
}

function offline(t: TestContext, bytes: Buffer) {
  const download = `https://api.github.com/repos/scottdraper8/fortipi/actions/artifacts/${artifactId}/zip`;
  const transport = t.mock.fn<typeof fetch>(async (url, options) => {
    assert.equal(url, download, "Only the original archive URL may be requested");
    assert.equal(options?.redirect, "manual");
    assert.equal(new Headers(options?.headers).has("authorization"), false);
    return new Response(Uint8Array.from(bytes));
  });
  const request = githubRequest(undefined, transport);
  const bounded = t.mock.method(request, "verifyArtifactMembers");
  const unbounded = t.mock.method(request, "verifyArtifact");
  const reference: ArtifactReference = {
    candidateSha256,
    runId: 123,
    runAttempt: 2,
    artifactId,
    artifactName,
    artifactDigest: `sha256:${sha256(bytes)}`,
  };
  const bounds = { "gate.json": 8192, "cloudflare.json": 8192 };
  return {
    reference,
    readDefaultMembership() {
      return request.verifyArtifactMembers(reference, bounds);
    },
    checkRequests(count: number, rejectDirectories = true) {
      assert.equal(bounded.mock.callCount(), count);
      assert.equal(unbounded.mock.callCount(), 0);
      assert.equal(transport.mock.callCount(), count);
      for (const call of bounded.mock.calls) {
        assert.deepEqual(call.arguments[1], bounds);
        assert.deepEqual(
          call.arguments[2],
          rejectDirectories ? { rejectDirectories: true } : undefined,
        );
      }
    },
    read(gateHash = sha256(gate), ref = reference, expected = identity, clock = now) {
      return readPaidCloudflareAccessArchive(expected, ref, gateHash, request, clock);
    },
  };
}

async function rejectGate(
  t: TestContext,
  gateBytes: Buffer,
  error: RegExp | typeof TypeError,
  payloadBytes = payload,
  clock = now,
) {
  const { bytes } = await archive(t, { "gate.json": gateBytes, "cloudflare.json": payloadBytes });
  const probe = offline(t, bytes);
  await assert.rejects(probe.read(sha256(gateBytes), probe.reference, identity, clock), error);
  probe.checkRequests(1);
}

test("one digest-checked paid ZIP returns only original slot, account, time and unverified producer", async (t) => {
  const { bytes } = await archive(t, { "gate.json": gate, "cloudflare.json": payload });
  const probe = offline(t, bytes);
  assert.deepEqual(await probe.read(), {
    slot: "paid-validation",
    accountBindingSha256,
    checkedAt,
    producer,
  });
  probe.checkRequests(1);
});

test("invalid candidate identity, reference fields, name or expected digest make zero requests", async (t) => {
  const probe = offline(t, Buffer.alloc(0));
  for (const bad of [
    { ...identity, candidateSha256: `${candidateSha256}\n` },
    { ...identity, sourceCommit: "A".repeat(40) },
    { ...identity, scope: "release-fixture+alias" },
    { ...identity, scope: "" },
    { ...identity, repository: "unbound" },
  ]) {
    await assert.rejects(probe.read(undefined, undefined, bad));
  }
  const ref = probe.reference;
  const { runAttempt: _attempt, ...missing } = ref;
  const hiddenExtra = Object.defineProperty({ ...ref }, "extra", { value: true });
  const accessor = Object.defineProperty({ ...ref }, "artifactId", {
    get() {
      assert.fail("Reference getter must not be read");
    },
  });
  for (const [bad, error] of [
    [{ ...ref, candidateSha256: sha256("other candidate") }, /reference candidate/],
    [{ ...ref, artifactId: 0 }, /positive identity/],
    [{ ...ref, runId: Number.MAX_SAFE_INTEGER + 1 }, /positive identity/],
    [{ ...ref, runAttempt: 1.5 }, /positive identity/],
    [{ ...ref, runAttempt: 1 }, /artifact name differs/],
    [{ ...ref, artifactName: `${artifactName}\n` }, /Invalid string/],
    [{ ...ref, artifactName: artifactName.replace("paid-", "") }, /artifact name differs/],
    [{ ...ref, artifactDigest: `${ref.artifactDigest}\n` }, /Invalid string/],
    [{ ...ref, artifactDigest: ref.artifactDigest.toUpperCase() }, /match/],
    [hiddenExtra, /Unexpected paid archive fields/],
    [accessor, /Invalid paid archive field: artifactId/],
  ] as const) {
    await assert.rejects(probe.read(undefined, bad), error);
  }
  await assert.rejects(
    probe.read(undefined, missing as ArtifactReference),
    /Unexpected paid archive fields/,
  );
  await assert.rejects(probe.read(`${sha256(gate)}\n`), /Invalid string/);
  probe.checkRequests(0);
});

test("an alternative valid paid ZIP fails the original archive digest", async (t) => {
  const original = await archive(t, { "gate.json": gate, "cloudflare.json": payload });
  const otherPayload = encode({ ...paid, accountBindingSha256: sha256("other account") });
  const otherGate = encode(receipt(otherPayload));
  const other = await archive(t, { "gate.json": otherGate, "cloudflare.json": otherPayload });
  const probe = offline(t, other.bytes);
  await assert.rejects(
    probe.read(sha256(otherGate), {
      ...probe.reference,
      artifactDigest: `sha256:${sha256(original.bytes)}`,
    }),
    /archive digest mismatch/,
  );
  probe.checkRequests(1);
});

test("an exact-digest ZIP with an extra directory fails paid membership only", async (t) => {
  const { bytes } = await archive(t, { "gate.json": gate, "cloudflare.json": payload }, ["empty"]);
  const paidProbe = offline(t, bytes);
  await assert.rejects(paidProbe.read(), /ZIP directory entries rejected/);
  paidProbe.checkRequests(1);

  const defaultProbe = offline(t, bytes);
  const { members } = await defaultProbe.readDefaultMembership();
  assert.deepEqual(members["gate.json"], gate);
  assert.deepEqual(members["cloudflare.json"], payload);
  defaultProbe.checkRequests(1, false);
});

test("a valid swapped gate digest fails even when the ZIP digest matches", async (t) => {
  const { bytes } = await archive(t, { "gate.json": gate, "cloudflare.json": payload });
  const probe = offline(t, bytes);
  const otherGate = encode({ ...receipt(), producer: { ...producer, workflowId: 42 } });
  await assert.rejects(probe.read(sha256(otherGate)), /gate digest differs/);
  probe.checkRequests(1);
});

for (const [name, members, error] of [
  [
    "an extra npm.json",
    { "gate.json": gate, "cloudflare.json": payload, "npm.json": payload },
    /Expected values to be strictly deep-equal/,
  ],
  ["no cloudflare.json", { "gate.json": gate }, /Expected values to be strictly deep-equal/],
  ["no gate.json", { "cloudflare.json": payload }, /Metadata missing from actual archive/],
] as const) {
  test(`an exact-digest ZIP with ${name} fails membership without another download`, async (t) => {
    const { bytes } = await archive(t, members);
    const probe = offline(t, bytes);
    await assert.rejects(probe.read(), error);
    probe.checkRequests(1);
  });
}

test("an exact-digest ZIP with duplicate gate names fails ZIP membership", async (t) => {
  const { bytes } = await archive(t, {
    "gate.json": gate,
    "cloudflare.json": payload,
    "copy.json": gate,
  });
  // Replace the same-length name in the local and central headers, leaving the member bytes intact.
  const positions: number[] = [];
  for (let at = bytes.indexOf("copy.json"); at !== -1; at = bytes.indexOf("copy.json", at + 1)) {
    positions.push(at);
  }
  assert.equal(positions.length, 2);
  const [local, central] = positions;
  assert.ok(local !== undefined && central !== undefined);
  assert.equal(bytes.readUInt32LE(local - 30), 0x04034b50);
  assert.equal(bytes.readUInt32LE(central - 46), 0x02014b50);
  for (const at of positions) bytes.write("gate.json", at);
  const probe = offline(t, bytes);
  await assert.rejects(probe.read(), /Duplicate normalized ZIP path/);
  probe.checkRequests(1);
});

test("each ZIP member has its own inclusive 8192-byte bound", async (t) => {
  const paddedGate = Buffer.concat([gate, Buffer.alloc(8192 - gate.length, 0x20)]);
  const paddedPayload = Buffer.concat([payload, Buffer.alloc(8192 - payload.length, 0x20)]);
  await rejectGate(t, paddedGate, /Noncanonical paid access gate/);
  await rejectGate(
    t,
    encode(receipt(paddedPayload)),
    /Noncanonical paid Cloudflare/,
    paddedPayload,
  );
  await rejectGate(t, Buffer.concat([paddedGate, Buffer.from(" ")]), /selected\.bytes\.length/);
  const oversizedPayload = Buffer.concat([paddedPayload, Buffer.from(" ")]);
  await rejectGate(
    t,
    encode(receipt(oversizedPayload)),
    /selected\.bytes\.length/,
    oversizedPayload,
  );
});

test("exact hashes cannot excuse noncanonical or invalid UTF-8 gate bytes", async (t) => {
  await rejectGate(
    t,
    Buffer.from(
      gate.toString().replace('"schemaVersion":1', '"schemaVersion":1,"schemaVersion":1'),
    ),
    /Noncanonical/,
  );
  await rejectGate(t, Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), gate]), SyntaxError);
  const malformed = Buffer.from(gate);
  malformed[gate.indexOf("release-fixture")] = 0xff;
  await rejectGate(t, malformed, TypeError);
});

test("canonical gate binds exact version, paid kind, candidate, source and scope", async (t) => {
  for (const [patch, error] of [
    [{ schemaVersion: 2 }, /gate version/],
    [{ kind: "access" }, /gate kind/],
    [{ candidateSha256: sha256("wrong candidate") }, /gate candidate/],
    [{ sourceCommit: "b".repeat(40) }, /gate source/],
    [{ scope: "other-fixture" }, /gate scope/],
    [{ slot: "paid-validation" }, /Unexpected receipt field/],
  ] as const)
    await rejectGate(t, encode({ ...receipt(), ...patch }), error);
});

test("closed producer binds workflow path, run and attempt without verifying workflow bytes", async (t) => {
  for (const [patch, error] of [
    [{ workflowPath: ".github/workflows/release.yml" }, /workflow path differs/],
    [{ runId: producer.runId + 1 }, /producer run differs/],
    [{ runAttempt: producer.runAttempt - 1 }, /producer attempt differs/],
    [{ workflowSha256: `${producer.workflowSha256}\n` }, /Invalid string/],
    [{ workflowId: 0 }, /positive identity/],
    [{ job: "cloudflare-paid" }, /Unexpected receipt field/],
  ] as const) {
    await rejectGate(t, encode({ ...receipt(), producer: { ...producer, ...patch } }), error);
  }
});

test("one exact passing claim agrees with the closed one-row inventory and nothing else", async (t) => {
  const valid = receipt();
  const file = fact("cloudflare.json", payload);
  for (const [patch, error] of [
    [{ claims: [] }, /one paid access claim/],
    [{ claims: [...valid.claims, ...valid.claims] }, /one paid access claim/],
    [{ claims: [{ id: "npm-read-access", outcome: "pass", result: file }] }, /claim or inventory/],
    [
      { claims: [{ id: "cloudflare-read-access", outcome: "fail", result: file }] },
      /claim or inventory/,
    ],
    [
      {
        claims: [
          { id: "cloudflare-read-access", outcome: "pass", result: { ...file, mode: 0o644 } },
        ],
      },
      /claim or inventory/,
    ],
    [{ files: [file, fact("npm.json")] }, /one paid access inventory/],
    [{ files: [{ ...file, extra: true }] }, /Unexpected receipt field/],
    [{ files: [{ ...file, path: "npm.json" }] }, /inventory path/],
    [{ platforms: ["linux"] }, /paid access platforms/],
    [{ deployments: [{}] }, /paid access deployments/],
  ] as const)
    await rejectGate(t, encode({ ...valid, ...patch }), error);
});

test("original payload size and digest bind both claim and inventory", async (t) => {
  const sameSizeReplacement = encode({ ...paid, accountBindingSha256: "1".repeat(64) });
  assert.equal(sameSizeReplacement.length, payload.length);
  await rejectGate(t, gate, /payload digest differs/, sameSizeReplacement);
  await rejectGate(t, gate, /payload size differs/, Buffer.concat([payload, Buffer.from(" ")]));
});

test("receipt preserves the exact original time and cannot extend freshness", async (t) => {
  await rejectGate(
    t,
    encode({ ...receipt(), checkedAt: checkedAt.replace("Z", "+00:00") }),
    /original time/,
  );
  await rejectGate(
    t,
    encode({ ...receipt(), checkedAt: new Date(now + 1).toISOString() }),
    /original time/,
  );
  await rejectGate(t, gate, /Stale\/future proof/, payload, now + 86_400_001);
});

test("legacy v1 Cloudflare and npm still validate only through the legacy reader", async (t) => {
  const oldPayload = encode({ ...cloudflare, schemaVersion: 1 });
  const oldGate = { ...receipt(oldPayload), kind: "cloudflare-access" };
  assertGate(oldGate);
  const oldBytes = encode(oldGate);
  const oldZip = await archive(t, { "gate.json": oldBytes, "cloudflare.json": oldPayload });
  const probe = offline(t, oldZip.bytes);
  await assert.rejects(probe.read(sha256(oldBytes)), /Invalid paid access gate kind/);
  probe.checkRequests(1);
  assert.deepEqual(
    await readAccessGate({ receipt: oldGate, directory: oldZip.directory }, candidate(), now),
    { accountBindingSha256 },
  );

  await rejectGate(t, encode(receipt(oldPayload)), /version, kind or slot/, oldPayload);
  assert.throws(() => assertGate(receipt()));

  const npm = encode({
    schemaVersion: 1,
    kind: "npm",
    scope,
    checkedAt,
    checks: ["registry-identity", "publication-scope-configured"],
  });
  const npmRow = fact("npm.json", npm);
  const combined = {
    ...oldGate,
    kind: "access",
    claims: [...oldGate.claims, { id: "npm-read-access", outcome: "pass", result: npmRow }],
    files: [...oldGate.files, npmRow],
  };
  assertGate(combined);
  const combinedZip = await archive(t, {
    "gate.json": encode(combined),
    "cloudflare.json": oldPayload,
    "npm.json": npm,
  });
  assert.deepEqual(
    await readAccessGate({ receipt: combined, directory: combinedZip.directory }, candidate(), now),
    { accountBindingSha256 },
  );
});
