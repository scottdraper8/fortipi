import assert from "node:assert/strict";
import { test } from "node:test";
import {
  assertAccessResult,
  canonicalJson,
  decodePaidCloudflareAccessPayload,
} from "../../verify-release-gates.ts";

const now = Date.UTC(2026, 0, 2, 3, 4, 5, 678);
const accountBindingSha256 = "0123456789abcdef".repeat(4);
const checks = [
  "account-metadata",
  "workers-list",
  "workers-ai-catalog",
  "analytics-datasets-enabled",
  "workers-dev-subdomain",
];
const payload = {
  schemaVersion: 2,
  kind: "cloudflare",
  slot: "paid-validation",
  checkedAt: "2026-01-02T03:04:05.678Z",
  checks,
  accountBindingSha256,
};
const canonical =
  `{"accountBindingSha256":"${accountBindingSha256}","checkedAt":"2026-01-02T03:04:05.678Z",` +
  '"checks":["account-metadata","workers-list","workers-ai-catalog","analytics-datasets-enabled",' +
  '"workers-dev-subdomain"],"kind":"cloudflare","schemaVersion":2,"slot":"paid-validation"}\n';
const encode = (value: unknown) => Buffer.from(`${canonicalJson(value)}\n`);

test("decodes only the scoped projection from the exact offset and length of the byte view", () => {
  const member = Buffer.from(canonical);
  const backing = new Uint8Array(8193).fill(0xff);
  backing.set(member, 19);
  const view = backing.subarray(19, 19 + member.length);
  assert.deepEqual(decodePaidCloudflareAccessPayload(view, now), {
    slot: "paid-validation",
    accountBindingSha256,
    checkedAt: payload.checkedAt,
  });
});

test("admits 8192 bytes to validation but refuses 8193 bytes at the size boundary", () => {
  const member = Buffer.from(canonical);
  // No 8192-byte padded member can be canonical for this closed schema.
  const atLimit = Buffer.concat([member, Buffer.alloc(8192 - member.length, 0x20)]);
  assert.throws(() => decodePaidCloudflareAccessPayload(atLimit, now), /Noncanonical/);
  const aboveLimit = Buffer.concat([atLimit, Buffer.from(" ")]);
  assert.throws(() => decodePaidCloudflareAccessPayload(aboveLimit, now), /exceeds byte limit/);
});

test("requires every exact v2 field and rejects extras, legacy kinds and key aliases", () => {
  for (const field of Object.keys(payload)) {
    const entries = Object.entries(payload).filter(([key]) => key !== field);
    assert.throws(
      () => decodePaidCloudflareAccessPayload(encode(Object.fromEntries(entries)), now),
      field,
    );
  }
  const { accountBindingSha256: account, slot, ...remaining } = payload;
  for (const value of [
    { ...payload, schemaVersion: 1 },
    { ...payload, schemaVersion: "2" },
    { ...payload, kind: "cloudflare-access" },
    { ...payload, kind: "paid-cloudflare-access" },
    { ...payload, kind: "npm" },
    { ...payload, scope: "fortipi-ci-test" },
    { ...remaining, slot, accountBindingSHA256: account },
    { ...remaining, accountBindingSha256: account, targetSlot: slot },
  ]) {
    assert.throws(() => decodePaidCloudflareAccessPayload(encode(value), now));
  }
});

test("requires the literal paid slot and a 64-character lowercase account SHA-256", () => {
  for (const slot of ["production", "Paid-validation", "paid-validation ", "paid-validation\n"]) {
    assert.throws(
      () => decodePaidCloudflareAccessPayload(encode({ ...payload, slot }), now),
      /slot/,
    );
  }
  for (const account of [
    accountBindingSha256.toUpperCase(),
    accountBindingSha256.slice(1),
    `${accountBindingSha256}0`,
    `g${accountBindingSha256.slice(1)}`,
    `sha256:${accountBindingSha256}`,
    `${accountBindingSha256} `,
    `${accountBindingSha256}\n`,
  ]) {
    const bytes = encode({ ...payload, accountBindingSha256: account });
    assert.throws(() => decodePaidCloudflareAccessPayload(bytes, now), /account binding/);
  }
});

test("requires the original ordered Cloudflare checks without omission, replacement or duplication", () => {
  for (const value of [
    checks.slice(1),
    [...checks].reverse(),
    [...checks, checks[0]],
    [checks[1], ...checks.slice(1)],
    ["registry-identity", ...checks.slice(1)],
    checks.join(","),
  ]) {
    assert.throws(
      () => decodePaidCloudflareAccessPayload(encode({ ...payload, checks: value }), now),
      /access checks/,
    );
  }
});

test("rejects equivalent JSON spellings and duplicate fields instead of normalizing the bytes", () => {
  for (const text of [
    canonical.trimEnd(),
    `${canonical}\n`,
    canonical.replace("\n", "\r\n"),
    ` ${canonical}`,
    `${JSON.stringify(payload)}\n`,
    canonical.replace('"schemaVersion":2', '"schemaVersion":2e0'),
    canonical.replace('"slot"', '"s\\u006cot"'),
    canonical.replace('"paid-validation"', '"paid\\u002dvalidation"'),
    canonical.replace('"slot":', '"slot":"production","slot":'),
    canonical.replace('"slot":', '"s\\u006cot":"paid-validation","slot":'),
    canonical.replace(
      '"accountBindingSha256":',
      '"accountBindingSha256":"","accountBindingSha256":',
    ),
  ]) {
    assert.throws(() => decodePaidCloudflareAccessPayload(Buffer.from(text), now), /Noncanonical/);
  }
});

test("rejects malformed JSON, UTF-8 BOM, non-UTF-8 writes and malformed UTF-8", () => {
  for (const bytes of [
    Buffer.alloc(0),
    Buffer.from("["),
    Buffer.from("[]\n"),
    Buffer.from("null\n"),
    Buffer.from(`\uFEFF${canonical}`),
    Buffer.from(canonical, "utf16le"),
  ]) {
    assert.throws(() => decodePaidCloudflareAccessPayload(bytes, now));
  }
  const malformed = Buffer.from(canonical);
  malformed[canonical.indexOf("paid-validation")] = 0xff;
  assert.throws(() => decodePaidCloudflareAccessPayload(malformed, now), TypeError);
});

test("requires canonical UTC time and preserves the inclusive 24-hour / 60-second clock boundaries", (t) => {
  for (const checkedAt of [
    "2026-01-02T04:04:05.678+01:00",
    "2026-01-02T03:04:05.678+00:00",
    "2026-01-02T03:04:05Z",
    "2026-01-02T03:04:05.678z",
    "2026-01-02",
    "2026-01-02T03:04:05.678Z\n",
    "not a timestamp",
  ]) {
    assert.throws(() => decodePaidCloudflareAccessPayload(encode({ ...payload, checkedAt }), now));
  }
  const rollover = encode({ ...payload, checkedAt: "2026-02-30T03:04:05.678Z" });
  assert.throws(
    () => decodePaidCloudflareAccessPayload(rollover, Date.UTC(2026, 2, 2, 3, 4, 5, 678)),
    /timestamp/,
  );
  const member = Buffer.from(canonical);
  for (const clock of [now - 60_000, now + 86_400_000]) {
    assert.equal(decodePaidCloudflareAccessPayload(member, clock).checkedAt, payload.checkedAt);
  }
  for (const clock of [now - 60_001, now + 86_400_001, NaN]) {
    assert.throws(() => decodePaidCloudflareAccessPayload(member, clock), /Stale\/future proof/);
  }
  const clock = t.mock.method(Date, "now", () => now);
  assert.equal(decodePaidCloudflareAccessPayload(member).checkedAt, payload.checkedAt);
  clock.mock.mockImplementation(() => now + 86_400_001);
  assert.throws(() => decodePaidCloudflareAccessPayload(member), /Stale\/future proof/);
});

test("keeps v1 Cloudflare and npm validation distinct with no v2 or v1 fallback", () => {
  const { slot, ...unscoped } = payload;
  const scope = "fortipi-ci-test";
  const free = { ...unscoped, schemaVersion: 1, checkedAt: "2026-01-02T04:04:05.678+01:00" };
  const npm = {
    schemaVersion: 1,
    kind: "npm",
    checkedAt: payload.checkedAt,
    checks: ["registry-identity", "publication-scope-configured"],
    scope,
  };
  assert.doesNotThrow(() => assertAccessResult(free, "cloudflare", scope, now));
  assert.doesNotThrow(() => assertAccessResult(npm, "npm", scope, now));
  assert.throws(() => assertAccessResult(npm, "npm", "foreign-scope", now), /npm scope/);
  assert.throws(() => assertAccessResult(payload, "cloudflare", scope, now));
  assert.throws(() => assertAccessResult(unscoped, "cloudflare", scope, now));
  assert.throws(() => assertAccessResult(payload, "npm", scope, now));
  assert.throws(() =>
    decodePaidCloudflareAccessPayload(encode({ ...unscoped, schemaVersion: 1 }), now),
  );
  assert.throws(() => decodePaidCloudflareAccessPayload(encode({ ...free, slot }), now));
  assert.throws(() => decodePaidCloudflareAccessPayload(encode(npm), now));
});
