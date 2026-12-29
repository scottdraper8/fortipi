import assert from "node:assert/strict";
import { registerHooks } from "node:module";
import test from "node:test";
import type {
  RegistryOwnerCoordinates,
  RegistryOwnerProjection,
} from "../../registry-owner-closure.ts";
import type { RuntimeClosure } from "../../runtime-closure.ts";

const hooks = registerHooks({
  resolve(specifier, context, nextResolve) {
    const result = nextResolve(specifier, context);
    const repository = new URL("../../../", import.meta.url).href;
    if (result.url.startsWith(repository)) {
      const path = result.url.slice(repository.length);
      assert.doesNotMatch(path, /^(packages|apps)\/[^/]+\/dist\//);
      assert.doesNotMatch(
        path,
        /^scripts\/(?:prepare-release|registry-handoff|registry-npm-lock|verify-release-gates)\.ts$/,
      );
    }
    return result;
  },
});
const { assertRegistryOwnerProjection, deriveRegistryOwnerClosure, projectRegistryOwnerClosure } =
  await import("../../registry-owner-closure.ts").finally(() => hooks.deregister());

const client = "@demo/fortipi-client";
const contract = "@demo/fortipi-contract";
const tui = "@demo/fortipi-tui";
const cli = "@demo/fortipi-cli";
const executor = "@demo/fortipi-executor";
const first = "plug@1.0.0(peer-addon@4.0.0(peer-support@1.0.0))(peer-api@2.0.0)";
const second = "plug@1.0.0(peer-api@3.0.0)";
const addonContext = "peer-addon@4.0.0(peer-support@1.0.0)";
const version = "4.5.6";
const candidate = {
  sourceCommit: "a".repeat(40),
  scope: "demo",
  version,
  hashes: { lock: "b".repeat(64), toolchainPolicy: "c".repeat(64) },
  packages: [
    { sourceName: "fortipi-contract", name: contract, version },
    { sourceName: "fortipi-client", name: client, version },
    { sourceName: "fortipi-tui", name: tui, version },
    { sourceName: "fortipi-cli", name: cli, version },
    { sourceName: "fortipi-executor", name: executor, version },
  ] as const,
} satisfies RegistryOwnerCoordinates;

function archive(name: string, version: string, mark: string, externalNative = false) {
  return {
    id: `${name}@${version}`,
    name,
    version,
    integrity: `fixture-sri-${mark}`,
    archiveSha256: mark.repeat(64),
    manifestSha256: "8".repeat(64),
    externalNative,
  };
}
const plug = archive("plug", "1.0.0", "1");
const carrier = archive("carrier", "5.0.0", "2", true);
const peer2 = archive("peer-api", "2.0.0", "3");
const peer3 = archive("peer-api", "3.0.0", "4");
const native = archive("native-addon", "3.0.0", "5", true);
const helper = archive("helper", "3.0.0", "6");
const addon = archive("peer-addon", "4.0.0", "7");
const support = archive("peer-support", "1.0.0", "9");

const source = {
  sourceCommit: "a".repeat(40),
  inputs: { lockSha256: "b".repeat(64), reviewSha256: "c".repeat(64) },
  owners: [
    { sourceName: "fortipi-contract", roots: {}, ownDependencies: [], contexts: [] },
    {
      sourceName: "fortipi-client",
      roots: { carrier: "carrier@5.0.0" },
      ownDependencies: ["fortipi-contract"],
      contexts: [
        "carrier@5.0.0",
        first,
        "peer-api@2.0.0",
        addonContext,
        "peer-support@1.0.0",
        "native-addon@3.0.0",
        "helper@3.0.0",
      ],
    },
    {
      sourceName: "fortipi-tui",
      roots: { plug: second },
      ownDependencies: ["fortipi-client"],
      contexts: [second, "peer-api@3.0.0"],
    },
    {
      sourceName: "fortipi-cli",
      roots: {},
      ownDependencies: ["fortipi-tui", "fortipi-executor"],
      contexts: [],
    },
    { sourceName: "fortipi-executor", roots: {}, ownDependencies: [], contexts: [] },
  ],
  contexts: [
    {
      key: "carrier@5.0.0",
      archiveId: "carrier@5.0.0",
      dependencies: {
        plug: "1.0.0(peer-addon@4.0.0(peer-support@1.0.0))(peer-api@2.0.0)",
        "peer-api": "2.0.0",
      },
      optionalDependencies: {},
      transitivePeerDependencies: [],
    },
    {
      key: first,
      archiveId: "plug@1.0.0",
      dependencies: { "peer-api": "2.0.0" },
      optionalDependencies: {
        "native-addon": "3.0.0",
        "peer-addon": "4.0.0(peer-support@1.0.0)",
      },
      transitivePeerDependencies: ["peer-support"],
    },
    {
      key: second,
      archiveId: "plug@1.0.0",
      dependencies: { "peer-api": "3.0.0" },
      optionalDependencies: {},
      transitivePeerDependencies: ["peer-addon"],
    },
    {
      key: addonContext,
      archiveId: "peer-addon@4.0.0",
      dependencies: { "peer-support": "1.0.0" },
      optionalDependencies: {},
      transitivePeerDependencies: ["peer-support"],
    },
    {
      key: "native-addon@3.0.0",
      archiveId: "native-addon@3.0.0",
      dependencies: { helper: "3.0.0" },
      optionalDependencies: {},
      transitivePeerDependencies: [],
    },
    ...["peer-api@2.0.0", "peer-api@3.0.0", "helper@3.0.0", "peer-support@1.0.0"].map((key) => ({
      key,
      archiveId: key,
      dependencies: {},
      optionalDependencies: {},
      transitivePeerDependencies: [],
    })),
  ],
  archives: [
    {
      ...plug,
      manifest: {
        peerDependencies: { "peer-api": "^2.0.0 || ^3.0.0", "peer-addon": "^4.0.0" },
        peerDependenciesMeta: { "peer-addon": { optional: true } },
      },
    },
    { ...native, manifest: null },
    ...[carrier, peer2, peer3, helper, addon, support].map((row) => ({ ...row, manifest: {} })),
  ],
  externalSubtrees: [
    {
      context: "carrier@5.0.0",
      exactDependencies: { plug: "1.0.0", "peer-api": "2.0.0" },
      peerBindings: { "plug@1.0.0:peer-api": "peer-api@2.0.0" },
    },
  ],
} satisfies Parameters<typeof projectRegistryOwnerClosure>[1];

const verifiedEmpty = { kind: "verified", declarations: {} } as const;
const unavailable = { kind: "unavailable" } as const;
const leaf = (archive: typeof plug) => ({
  archive,
  required: {},
  optional: {},
  peers: verifiedEmpty,
  transitivePeerDependencies: [],
  externalSubtree: null,
});
const firstPeers = {
  kind: "verified",
  declarations: {
    "peer-api": {
      range: "^2.0.0 || ^3.0.0",
      optional: false,
      resolution: { kind: "resolved", context: "peer-api@2.0.0" },
    },
    "peer-addon": {
      range: "^4.0.0",
      optional: true,
      resolution: { kind: "resolved", context: addonContext },
    },
  },
} as const;
const secondPeers = {
  kind: "verified",
  declarations: {
    "peer-api": {
      range: "^2.0.0 || ^3.0.0",
      optional: false,
      resolution: { kind: "resolved", context: "peer-api@3.0.0" },
    },
    "peer-addon": { range: "^4.0.0", optional: true, resolution: { kind: "unresolved" } },
  },
} as const;
const owned = (required = {}) => ({ required, optional: {}, peer: {} });
const empty = { ownedEdges: owned(), roots: {}, contexts: {} };
const plugContexts = {
  [first]: {
    archive: plug,
    required: { "peer-api": "peer-api@2.0.0" },
    optional: { "native-addon": "native-addon@3.0.0", "peer-addon": addonContext },
    peers: firstPeers,
    transitivePeerDependencies: ["peer-support"],
    externalSubtree: null,
  },
  "peer-api@2.0.0": leaf(peer2),
  [addonContext]: {
    ...leaf(addon),
    required: { "peer-support": "peer-support@1.0.0" },
    transitivePeerDependencies: ["peer-support"],
  },
  "peer-support@1.0.0": leaf(support),
  "native-addon@3.0.0": {
    ...leaf(native),
    required: { helper: "helper@3.0.0" },
    peers: unavailable,
  },
  "helper@3.0.0": leaf(helper),
};
const clientOwner = {
  ownedEdges: owned({ [contract]: version }),
  roots: { carrier: "carrier@5.0.0" },
  contexts: {
    ...plugContexts,
    "carrier@5.0.0": {
      archive: carrier,
      required: { plug: first, "peer-api": "peer-api@2.0.0" },
      optional: {},
      peers: verifiedEmpty,
      transitivePeerDependencies: [],
      externalSubtree: {
        context: "carrier@5.0.0",
        exactDependencies: { plug: "1.0.0", "peer-api": "2.0.0" },
        peerBindings: { "plug@1.0.0:peer-api": "peer-api@2.0.0" },
      },
    },
  },
};
const combined = {
  scope: "demo",
  version,
  roots: {
    [contract]: version,
    [client]: version,
    [tui]: version,
    [cli]: version,
    [executor]: version,
  },
  owners: {
    [contract]: empty,
    [client]: clientOwner,
    [tui]: {
      ownedEdges: owned({ [client]: version }),
      roots: { plug: second },
      contexts: {
        [second]: {
          ...leaf(plug),
          required: { "peer-api": "peer-api@3.0.0" },
          peers: secondPeers,
          transitivePeerDependencies: ["peer-addon"],
        },
        "peer-api@3.0.0": leaf(peer3),
      },
    },
    [cli]: { ...empty, ownedEdges: owned({ [tui]: version, [executor]: version }) },
    [executor]: empty,
  },
} satisfies RegistryOwnerProjection;

function projectCombined() {
  return projectRegistryOwnerClosure(candidate, source, { kind: "combined" });
}

function observeClient(owner: RegistryOwnerProjection["owners"][string]): RegistryOwnerProjection {
  return { ...combined, owners: { ...combined.owners, [client]: owner } };
}

test("cold passive import and five single-root projections use only reachable scoped owners", () => {
  for (const [root, owners] of [
    [contract, { [contract]: empty }],
    [client, { [client]: clientOwner, [contract]: empty }],
    [tui, { [tui]: combined.owners[tui], [client]: clientOwner, [contract]: empty }],
    [cli, combined.owners],
    [executor, { [executor]: empty }],
  ] as const) {
    assert.deepEqual(projectRegistryOwnerClosure(candidate, source, { kind: "single", root }), {
      scope: "demo",
      version,
      roots: { [root]: version },
      owners,
    });
  }
  for (const root of ["fortipi-client", "@foreign/fortipi-client", "@demo/not-an-owner"])
    assert.throws(
      () => projectRegistryOwnerClosure(candidate, source, { kind: "single", root }),
      /Unknown scoped registry owner/,
    );
});

test("combined projection keeps both same-archive peer contexts under their own importer", () => {
  const expected = projectCombined();
  assert.deepEqual(expected, combined);
  assertRegistryOwnerProjection(combined, expected);
});

test("independent scoped owners can both reach the exact same full context", () => {
  const shared = {
    ...source,
    owners: source.owners.map((owner) =>
      owner.sourceName === "fortipi-executor"
        ? {
            ...owner,
            roots: { plug: first },
            contexts: [
              first,
              "peer-api@2.0.0",
              addonContext,
              "peer-support@1.0.0",
              "native-addon@3.0.0",
              "helper@3.0.0",
            ],
          }
        : owner,
    ),
  };
  const executorOwner = {
    ...empty,
    roots: { plug: first },
    contexts: plugContexts,
  };
  assert.deepEqual(projectRegistryOwnerClosure(candidate, shared, { kind: "combined" }), {
    ...combined,
    owners: { ...combined.owners, [executor]: executorOwner },
  });
  assert.deepEqual(
    projectRegistryOwnerClosure(candidate, shared, { kind: "single", root: executor }),
    {
      scope: "demo",
      version,
      roots: { [executor]: version },
      owners: { [executor]: executorOwner },
    },
  );
});

test("a same-owner edge cannot switch between peer variants even when both remain reachable", () => {
  const alternate = archive("alternate", "1.0.0", "0");
  const both = {
    ...source,
    owners: source.owners.map((owner) =>
      owner.sourceName === "fortipi-client"
        ? {
            ...owner,
            roots: { ...owner.roots, plug: first, alternate: "alternate@1.0.0" },
            contexts: [...owner.contexts, "alternate@1.0.0", second, "peer-api@3.0.0"],
          }
        : owner,
    ),
    archives: [...source.archives, { ...alternate, manifest: {} }],
    contexts: [
      ...source.contexts,
      {
        key: "alternate@1.0.0",
        archiveId: "alternate@1.0.0",
        dependencies: { plug: "1.0.0(peer-api@3.0.0)" },
        optionalDependencies: {},
        transitivePeerDependencies: [],
      },
    ],
  };
  const owner = {
    ...clientOwner,
    roots: { ...clientOwner.roots, plug: first, alternate: "alternate@1.0.0" },
    contexts: {
      ...clientOwner.contexts,
      ...combined.owners[tui].contexts,
      "alternate@1.0.0": { ...leaf(alternate), required: { plug: second } },
    },
  };
  const expected = projectRegistryOwnerClosure(candidate, both, { kind: "combined" });
  assert.deepEqual(expected, observeClient(owner));
  const anchor = clientOwner.contexts["carrier@5.0.0"];
  const swapped = observeClient({
    ...owner,
    contexts: {
      ...owner.contexts,
      "carrier@5.0.0": { ...anchor, required: { ...anchor.required, plug: second } },
    },
  });
  assert.throws(() => assertRegistryOwnerProjection(swapped, expected), /Reviewed contexts differ/);
});

test("peer metadata distinguishes resolved optional, unresolved optional, empty and unavailable", () => {
  const { owners } = projectCombined();
  assert.deepEqual(owners[client]?.contexts[first]?.peers, firstPeers);
  assert.deepEqual(owners[tui]?.contexts[second]?.peers, secondPeers);
  assert.deepEqual(owners[client]?.contexts[addonContext]?.peers, verifiedEmpty);
  assert.deepEqual(owners[client]?.contexts["native-addon@3.0.0"]?.peers, unavailable);
});

test("an optional peer binds only via a direct snapshot edge regardless of edge kind", () => {
  for (const hasRequiredEdge of [false, true]) {
    const peerAtRoot = {
      ...source,
      owners: source.owners.map((owner) =>
        owner.sourceName === "fortipi-client"
          ? { ...owner, roots: { ...owner.roots, "peer-addon": addonContext } }
          : owner,
      ),
      contexts: source.contexts.map((context) =>
        context.key === first
          ? {
              ...context,
              dependencies: hasRequiredEdge
                ? { ...context.dependencies, "peer-addon": "4.0.0(peer-support@1.0.0)" }
                : context.dependencies,
              optionalDependencies: { "native-addon": "3.0.0" },
            }
          : context,
      ),
    };
    const actual = projectRegistryOwnerClosure(candidate, peerAtRoot, { kind: "combined" });
    const plugContext = clientOwner.contexts[first];
    assert.deepEqual(actual.owners[client]?.contexts[first], {
      ...plugContext,
      required: hasRequiredEdge
        ? { ...plugContext.required, "peer-addon": addonContext }
        : plugContext.required,
      optional: { "native-addon": "native-addon@3.0.0" },
      peers: {
        kind: "verified",
        declarations: {
          "peer-api": firstPeers.declarations["peer-api"],
          "peer-addon": hasRequiredEdge
            ? firstPeers.declarations["peer-addon"]
            : secondPeers.declarations["peer-addon"],
        },
      },
    });
  }
});

test("peer claims cannot change independently of the reviewed manifest and snapshot", () => {
  const expected = projectCombined();
  const plugContext = clientOwner.contexts[first];
  const optionalPeer = firstPeers.declarations["peer-addon"];
  for (const claimedPeer of [
    { ...optionalPeer, range: ">=4.0.0" },
    { ...optionalPeer, optional: false },
    { ...optionalPeer, resolution: { kind: "resolved", context: "peer-addon@4.0.0" } } as const,
    secondPeers.declarations["peer-addon"],
  ]) {
    const peers = {
      ...firstPeers,
      declarations: { ...firstPeers.declarations, "peer-addon": claimedPeer },
    };
    const observed = observeClient({
      ...clientOwner,
      contexts: { ...clientOwner.contexts, [first]: { ...plugContext, peers } },
    });
    assert.throws(
      () => assertRegistryOwnerProjection(observed, expected),
      /Reviewed contexts differ/,
    );
  }
  const inventedBinding = {
    ...combined,
    owners: {
      ...combined.owners,
      [tui]: {
        ...combined.owners[tui],
        contexts: {
          ...combined.owners[tui].contexts,
          [second]: {
            ...combined.owners[tui].contexts[second],
            peers: {
              ...secondPeers,
              declarations: { ...secondPeers.declarations, "peer-addon": optionalPeer },
            },
          },
        },
      },
    },
  } satisfies RegistryOwnerProjection;
  const guessedEmpty = observeClient({
    ...clientOwner,
    contexts: {
      ...clientOwner.contexts,
      "native-addon@3.0.0": { ...clientOwner.contexts["native-addon@3.0.0"], peers: verifiedEmpty },
    },
  });
  for (const observed of [inventedBinding, guessedEmpty])
    assert.throws(
      () => assertRegistryOwnerProjection(observed, expected),
      /Reviewed contexts differ/,
    );
});

test("absent or added edges, wrong edge kind, and altered reviewed identities or peer bindings refuse", () => {
  const expected = projectCombined();
  const plugContext = clientOwner.contexts[first];
  for (const changed of [
    { ...plugContext, archive: { ...plug, integrity: peer2.integrity } },
    { ...plugContext, required: {} },
    { ...plugContext, required: { ...plugContext.required, helper: "helper@3.0.0" } },
    { ...plugContext, optional: {} },
    {
      ...plugContext,
      optional: {},
      required: { ...plugContext.required, ...plugContext.optional },
    },
  ]) {
    const observed = observeClient({
      ...clientOwner,
      contexts: { ...clientOwner.contexts, [first]: changed },
    });
    assert.throws(
      () => assertRegistryOwnerProjection(observed, expected),
      /Reviewed contexts differ/,
    );
  }
  const anchor = clientOwner.contexts["carrier@5.0.0"];
  for (const externalSubtree of [
    null,
    { ...anchor.externalSubtree, peerBindings: { "plug@1.0.0:peer-api": "peer-api@3.0.0" } },
    { ...anchor.externalSubtree, exactDependencies: { plug: "^1.0.0", "peer-api": "2.0.0" } },
  ]) {
    const observed = observeClient({
      ...clientOwner,
      contexts: { ...clientOwner.contexts, "carrier@5.0.0": { ...anchor, externalSubtree } },
    });
    assert.throws(
      () => assertRegistryOwnerProjection(observed, expected),
      /Reviewed contexts differ/,
    );
  }
});

test("combined leaves no authority to borrow another owner's root, context or scoped edge", () => {
  const expected = projectCombined();
  for (const mutation of [
    { ...clientOwner, roots: { ...clientOwner.roots, plug: second } },
    { ...clientOwner, contexts: { ...clientOwner.contexts, ...combined.owners[tui].contexts } },
    { ...clientOwner, ownedEdges: owned() },
    { ...clientOwner, ownedEdges: owned({ [contract]: "4.5.7" }) },
    { ...clientOwner, ownedEdges: owned({ [contract]: version, [tui]: version }) },
    { ...clientOwner, ownedEdges: owned({ "@foreign/fortipi-contract": version }) },
    { ...clientOwner, ownedEdges: { ...owned(), optional: { [contract]: version } } },
    { ...clientOwner, ownedEdges: { ...owned(), peer: { [contract]: version } } },
  ])
    assert.throws(() => assertRegistryOwnerProjection(observeClient(mutation), expected), /differ/);
  assert.throws(
    () => assertRegistryOwnerProjection({ ...combined, roots: { [client]: version } }, expected),
    /projection roots differ/,
  );
  const graft = {
    ...source,
    owners: source.owners.map((owner) =>
      owner.sourceName === "fortipi-client"
        ? { ...owner, contexts: [...owner.contexts, second] }
        : owner,
    ),
  };
  assert.throws(
    () => projectRegistryOwnerClosure(candidate, graft, { kind: "combined" }),
    /context inventory differs/,
  );
});

test("source, lock, review and every candidate package's scoped release identity must agree", () => {
  for (const [identity, diagnostic] of [
    [{ ...candidate, sourceCommit: "f".repeat(40) }, /source differs/],
    [{ ...candidate, hashes: { ...candidate.hashes, lock: "f".repeat(64) } }, /lock differs/],
    [
      { ...candidate, hashes: { ...candidate.hashes, toolchainPolicy: "f".repeat(64) } },
      /review differs/,
    ],
    [{ ...candidate, scope: "foreign" }, /scope\/version differs/],
    [{ ...candidate, version: "4.5.7" }, /scope\/version differs/],
    [{ ...candidate, packages: candidate.packages.slice(1) }, /all five registry owners/],
    [
      { ...candidate, packages: [...candidate.packages.slice(1), candidate.packages[1]] },
      /Duplicate candidate owner/,
    ],
    [
      {
        ...candidate,
        packages: candidate.packages.map((row) =>
          row.name === client ? { ...row, name: tui } : row,
        ),
      },
      /scope\/version differs/,
    ],
  ] as const) {
    assert.throws(
      () => projectRegistryOwnerClosure(identity, source, { kind: "combined" }),
      diagnostic,
    );
  }
});

test("fixture projection cannot mint source authority at the production boundary", () => {
  const copied: RuntimeClosure = structuredClone({
    ...source,
    schemaVersion: 1,
    inputs: {
      ...source.inputs,
      patchReviewSha256: "0".repeat(64),
      rootPackageSha256: "0".repeat(64),
      licensePolicySha256: "0".repeat(64),
      rootLicenseSha256: "0".repeat(64),
      embeddedFreezeSha256: "0".repeat(64),
      packageManifests: {},
      patches: {},
    },
    archives: source.archives.map((archive) => ({
      ...archive,
      platform: null,
      nativeFiles: [],
      files: [],
      sourceAliases: [],
      blockedConveyancePaths: [],
      patch: null,
    })),
  });
  assert.deepEqual(projectRegistryOwnerClosure(candidate, copied, { kind: "combined" }), combined);
  assert.throws(
    () =>
      deriveRegistryOwnerClosure({ candidate, hash: "d".repeat(64) }, Object.freeze(copied), {
        kind: "combined",
      }),
    /not derived from trusted checkout inputs/,
  );
});
