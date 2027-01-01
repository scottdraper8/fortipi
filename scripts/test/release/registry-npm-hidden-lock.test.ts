import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";
import { compareRegistryNpmHiddenLock } from "../../registry-npm-hidden-lock.ts";

const externalPath = "node_modules/fixture-external";
const foreignPath = "node_modules/fixture-foreign";
const ownerPath = "node_modules/fixture-owner";
const bundlePath = `${ownerPath}/node_modules/fixture-embedded`;
const version = "1.0.0";
const hash = (bytes: Uint8Array | string) => createHash("sha256").update(bytes).digest("hex");
const sri = (label: string) => `sha512-${createHash("sha512").update(label).digest("base64")}`;
const encode = (value: unknown) => Buffer.from(`${JSON.stringify(value, null, 2)}\n`);

function fixture() {
  // Synthetic mirror of the offline npm 11.21.3 Darwin/arm64 probe: no Linux, registry,
  // archive-content or installed-inventory claim. The placement split is an independent input.
  const locator = (name: string) => `file:../packs/${name}-${version}.tgz`;
  const archive = (name: string) => ({
    name,
    version,
    locator: locator(name),
    integrity: sri(name),
    sha256: hash(name),
  });
  const external = archive("fixture-external");
  const owner = archive("fixture-owner");
  const foreign = archive("fixture-foreign");
  const top = { name: "project", lockfileVersion: 3, requires: true };
  const packages = {
    "": {
      dependencies: { "fixture-external": external.locator, "fixture-owner": owner.locator },
      optionalDependencies: { "fixture-foreign": foreign.locator },
    },
    [externalPath]: { version, resolved: external.locator, integrity: external.integrity },
    [foreignPath]: {
      version,
      resolved: foreign.locator,
      integrity: foreign.integrity,
      optional: true,
      os: ["freebsd"],
    },
    [ownerPath]: {
      version,
      resolved: owner.locator,
      integrity: owner.integrity,
      bundleDependencies: ["fixture-embedded"],
      dependencies: { "fixture-embedded": version },
      bin: { "fixture-owner": "index.js" },
    },
    [bundlePath]: { version, inBundle: true },
  };
  const discovery = { ...top, packages };
  const hidden = {
    ...top,
    packages: {
      [externalPath]: packages[externalPath],
      [ownerPath]: packages[ownerPath],
      [bundlePath]: packages[bundlePath],
    },
  };
  const bundle = {
    kind: "bundled" as const,
    path: bundlePath,
    name: "fixture-embedded",
    version,
    ownerAddress: ownerPath,
    bundlePath: "node_modules/fixture-embedded",
  };
  const externalAt = (path: string, fact: ReturnType<typeof archive>) => ({
    address: { kind: "external" as const, path, archive: fact },
  });
  const plan = {
    retained: [
      externalAt(externalPath, external),
      externalAt(ownerPath, owner),
      { address: bundle },
    ],
    lockOnly: [externalAt(foreignPath, foreign)],
    lockSha256: hash(encode(discovery)),
  };
  return { discovery, hidden, plan, bundle };
}

type Input = Parameters<typeof compareRegistryNpmHiddenLock>[0];

function input(f = fixture()): Input {
  return { plan: f.plan, discoveryLock: encode(f.discovery), hiddenLock: encode(f.hidden) };
}

test("synthetic pinned npm shape: retain exact archive and bundle rows, not the root or cut row", () => {
  const f = fixture();
  const original = input(f);
  const receipt = compareRegistryNpmHiddenLock(original);
  assert.deepEqual(receipt, {
    lockSha256: hash(encode(f.discovery)),
    hiddenLockSha256: hash(encode(f.hidden)),
    retainedCount: 3,
    lockOnlyCount: 1,
  });
  assert.ok(Object.isFrozen(receipt));
  assert.deepEqual(original.discoveryLock, encode(f.discovery));
  assert.deepEqual(original.hiddenLock, encode(f.hidden));

  const { packages, ...top } = f.hidden;
  const reordered = Buffer.from(
    `\t${JSON.stringify({
      packages: Object.fromEntries(
        Object.entries(packages)
          .reverse()
          .map(([path, row]) => [path, Object.fromEntries(Object.entries(row).reverse())]),
      ),
      ...top,
    }).replace('"version"', '"\\u0076ersion"')}\r\n`,
  );
  assert.deepEqual(compareRegistryNpmHiddenLock({ ...original, hiddenLock: reordered }), {
    ...receipt,
    hiddenLockSha256: hash(reordered),
  });
  assert.notEqual(hash(reordered), receipt.hiddenLockSha256);
});

test("unchanged discovery bytes and a unique complete placement partition are required", () => {
  const f = fixture();
  const original = input(f);
  const { plan } = original;
  const { [foreignPath]: foreign, ...remaining } = f.discovery.packages;
  const replaced = encode({
    ...f.discovery,
    packages: { ...remaining, "node_modules/unplanned": foreign },
  });
  const [first, ...more] = plan.retained;
  assert.ok(first);
  for (const [change, error] of [
    [
      { discoveryLock: Buffer.concat([original.discoveryLock, Buffer.from("\n")]) },
      /discovery npm lock digest differs/i,
    ],
    [{ plan: { ...plan, lockSha256: "0".repeat(64) } }, /discovery npm lock digest differs/i],
    [{ plan: { ...plan, lockOnly: [] } }, /discovery npm address coverage differs/i],
    [
      { discoveryLock: replaced, plan: { ...plan, lockSha256: hash(replaced) } },
      /missing planned discovery npm record/i,
    ],
    [{ plan: { ...plan, retained: [first, ...plan.retained] } }, /duplicate planned npm address/i],
    [{ plan: { ...plan, lockOnly: [first] } }, /duplicate planned npm address/i],
    [
      { plan: { ...plan, retained: [...plan.lockOnly, ...more], lockOnly: [first] } },
      /unexpected lock-only|missing retained hidden npm record/i,
    ],
  ] as const) {
    assert.throws(() => compareRegistryNpmHiddenLock({ ...original, ...change }), error);
  }
});

test("hidden addresses must be exact even when an extra row preserves the total count", () => {
  const f = fixture();
  const original = input(f);
  const { [externalPath]: leaf, ...withoutLeaf } = f.hidden.packages;
  const hiddenWith = (packages: object) =>
    compareRegistryNpmHiddenLock({ ...original, hiddenLock: encode({ ...f.hidden, packages }) });
  assert.throws(() => hiddenWith(withoutLeaf), /missing retained hidden npm record/i);
  assert.throws(
    () => hiddenWith({ ...withoutLeaf, "node_modules/unplanned": leaf }),
    /missing retained hidden npm record/i,
  );
  assert.throws(
    () => hiddenWith({ ...f.hidden.packages, "node_modules/unplanned": leaf }),
    /unexpected hidden npm address/i,
  );
  assert.throws(
    () => hiddenWith({ ...f.hidden.packages, [foreignPath]: f.discovery.packages[foreignPath] }),
    /unexpected lock-only hidden npm record/i,
  );
  assert.throws(
    () => hiddenWith({ ...f.hidden.packages, "": f.discovery.packages[""] }),
    /unexpected hidden npm root record/i,
  );
});

test("record comparison preserves all original fields, including nested admitted metadata", () => {
  const f = fixture();
  const original = input(f);
  const packages = f.hidden.packages;
  for (const [path, change] of [
    [externalPath, { resolved: "file:../different-location.tgz" }],
    [externalPath, { integrity: sri("different bytes") }],
    [externalPath, { version: "1.0.1" }],
    [externalPath, { optional: true }],
    [ownerPath, { dependencies: { "fixture-embedded": "2.0.0" } }],
    [ownerPath, { bin: undefined }],
    [bundlePath, { inBundle: false }],
    [bundlePath, { resolved: packages[externalPath].resolved }],
  ] as const) {
    const hiddenLock = encode({
      ...f.hidden,
      packages: { ...packages, [path]: { ...packages[path], ...change } },
    });
    assert.throws(
      () => compareRegistryNpmHiddenLock({ ...original, hiddenLock }),
      /retained hidden npm record differs/i,
    );
  }
});

test("matching lock bytes cannot substitute for the independently admitted package kind and provenance", () => {
  const f = fixture();
  const original = input(f);
  for (const [path, change, error] of [
    [externalPath, { resolved: "file:../substitute.tgz" }, /external provenance differs/i],
    [foreignPath, { integrity: sri("substitute") }, /external provenance differs/i],
    [externalPath, { inBundle: false }, /external provenance differs/i],
    [externalPath, { link: false }, /package identity differs/i],
    [externalPath, { name: "other" }, /package identity differs/i],
    [bundlePath, { version: "1.0.1" }, /package identity differs/i],
    [bundlePath, { inBundle: undefined }, /bundle provenance differs/i],
    [bundlePath, { integrity: sri("bundle") }, /bundle provenance differs/i],
    [bundlePath, { resolved: "file:../own-archive.tgz" }, /bundle provenance differs/i],
  ] as const) {
    const row = { ...f.discovery.packages[path], ...change };
    const discoveryLock = encode({
      ...f.discovery,
      packages: { ...f.discovery.packages, [path]: row },
    });
    const hiddenLock =
      path === foreignPath
        ? original.hiddenLock
        : encode({ ...f.hidden, packages: { ...f.hidden.packages, [path]: row } });
    const plan = { ...f.plan, lockSha256: hash(discoveryLock) };
    assert.throws(() => compareRegistryNpmHiddenLock({ plan, discoveryLock, hiddenLock }), error);
  }
  for (const bundle of [
    { ...f.bundle, ownerAddress: externalPath },
    { ...f.bundle, bundlePath: "node_modules/other" },
  ]) {
    const plan = { ...f.plan, retained: [...f.plan.retained.slice(0, 2), { address: bundle }] };
    assert.throws(
      () => compareRegistryNpmHiddenLock({ ...original, plan }),
      /bundle owner or member path differs/i,
    );
  }
});

test("duplicates are rejected after decoding keys at every level, not collapsed by JSON.parse", () => {
  const original = input();
  const hidden = original.hiddenLock.toString();
  const discovery = original.discoveryLock.toString();
  for (const [lock, text] of [
    ["hiddenLock", hidden.replace('"requires": true', '"requires": false, "requires": true')],
    [
      "hiddenLock",
      hidden.replace('"packages": {', '"packages": { "node_modules\\/fixture-external": {},'),
    ],
    [
      "discoveryLock",
      discovery.replace(
        '"fixture-owner": "index.js"',
        '"fixture-\\u006fwner": "wrong.js", "fixture-owner": "index.js"',
      ),
    ],
  ] as const) {
    const bytes = Buffer.from(text);
    const plan =
      lock === "discoveryLock" ? { ...original.plan, lockSha256: hash(bytes) } : original.plan;
    assert.throws(
      () => compareRegistryNpmHiddenLock({ ...original, plan, [lock]: bytes }),
      /duplicate JSON key/i,
    );
  }
});

test("unsupported document shapes and ambiguous or unbounded JSON fail closed", () => {
  const f = fixture();
  const original = input(f);
  const hidden = original.hiddenLock.toString();
  for (const [hiddenLock, error] of [
    [encode({ ...f.hidden, version }), /unsupported top-level format/i],
    [encode({ ...f.hidden, lockfileVersion: 2 }), /unsupported top-level format/i],
    [encode({ ...f.hidden, requires: false }), /unsupported top-level format/i],
    [encode({ ...f.hidden, name: "other" }), /project name differs/i],
    [encode({ ...f.hidden, packages: [] }), /unsupported top-level format/i],
    [Buffer.from(`${hidden}{}`), /invalid JSON/i],
    [Buffer.from(`\uFEFF${hidden}`), /invalid JSON/i],
    [Buffer.from(hidden.replace('"project"', '"\\ud800"')), /invalid JSON/i],
    [Buffer.from(hidden.replace(": 3,", ": 3.0000000000000001,")), /invalid JSON/i],
    [Buffer.from(hidden.replace(": 3,", ": 9007199254740993,")), /unsupported JSON number/i],
    [
      Buffer.concat([Buffer.from('"'), Buffer.from([0xc0, 0xaf]), Buffer.from('"')]),
      /invalid UTF-8/i,
    ],
    [Buffer.from(`${"[".repeat(32)}null${"]".repeat(32)}`), /JSON bound exceeded/i],
    [Buffer.from(`[${"null,".repeat(262_144)}null]`), /JSON bound exceeded/i],
    [Buffer.alloc(16 * 1024 * 1024 + 1), /invalid npm lock byte input/i],
    [new Uint8Array(new SharedArrayBuffer(10)), /invalid npm lock byte input/i],
  ] as const) {
    assert.throws(() => compareRegistryNpmHiddenLock({ ...original, hiddenLock }), error);
  }
  const { "": _root, ...packages } = f.discovery.packages;
  const discoveryLock = encode({ ...f.discovery, packages });
  const plan = { ...original.plan, lockSha256: hash(discoveryLock) };
  assert.throws(
    () => compareRegistryNpmHiddenLock({ ...original, discoveryLock, plan }),
    /missing discovery npm root record/i,
  );
});
