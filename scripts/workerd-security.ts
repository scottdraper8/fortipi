import assert from "node:assert/strict";
import { readdir, readFile } from "node:fs/promises";
import { resolve } from "node:path";
import { parse } from "@babel/parser";
import { parseAllDocuments } from "yaml";
import { dependencyPatches } from "./dependency-patches.ts";

const mitigationFlag = "no_web_socket_compression";
const enableFlag = "web_socket_compression";
const expected = {
  installed: {
    workerdVersion: "1.20261207.1",
    workerdGitHead: "39a8328857fc2ae9eee64e9f8301861d4098cab8",
    npmIntegrity:
      "sha512-vOuf9okxAHmCPuWjlH1sb/iM/1K/GWMOv9IKXujErf8fSoZ/Gt7MEHmTBG8cMQImEVECo4yd9jPfaCgm3lRZwA==",
    capnprotoCommit: "50307c3a7b0b2d332460fbea062dbfd27c7b2559",
    capnprotoArchiveSha256: "13355c90077156e0aa4b2ba6d4927e39b725f9e7c42d4015e77ed8c13f9e75cf",
    nativePackageIntegrities: {
      "@cloudflare/workerd-darwin-64":
        "sha512-qu50Q/S1Mu0cNsMIyTWNkivDJGw/qtKDwAxAAFqtpDJg8Lkr89Ju+jTHA6t00h3YurWGlddAImvXZ0ULUWPCig==",
      "@cloudflare/workerd-darwin-arm64":
        "sha512-cq+QaA2PwSBqY9EKo64Bol0L7pph5+qZb1vA4i/piMjRHZ02ZoQ0Xyg/Ta4cLvUkuuYeRHzrTfMiYIWgjU14RQ==",
      "@cloudflare/workerd-linux-64":
        "sha512-Qd+FSYICDSqzPAQZ0MZFD1zlItH9WFq8fA37sHAQeeqqk/wHF+1FFNHHpYooS7bep8UkYcRCWedI7Yv18ghXtQ==",
      "@cloudflare/workerd-linux-arm64":
        "sha512-Eu69QZ6Ul9Y2dLcNssadWDyQsQfYjmlRFD2FAIzaozyF6xGJJK2sRAWW9xUStnfRn48YswK04G5heCx3a4BKCA==",
      "@cloudflare/workerd-windows-64":
        "sha512-0YR5+B8FxK+f6sM9XqSHB0mlS+51pCVfWnnX+wOk2rElwDjU/NbrMX6ftuRsBErup/nFnpQpqhgxGSR7o76oIA==",
    },
  },
  latestReviewed: {
    workerdVersion: "1.20261209.1",
    workerdGitHead: "db9389200ce743c21176e2f6987a8740657a5bc0",
    npmIntegrity:
      "sha512-wq8GE25XkBN+wC0aWPsFcfkAiSaCJiNVrQYnIIPFp/2vlnIu7g5YNMcrs+CJuKNYDM2izsmzmu58hUK02Fc/tQ==",
    capnprotoCommit: "efb67cb70a1703449c83f6a2e8abdd4a001e7112",
    capnprotoArchiveSha256: "430e9bb40b5e22e6afaf55b5413127e0a17eb4df004b8cfb1d7cc9aaffe210f8",
  },
  exposure: {
    deployedRuntime: "cloudflare-provider-runtime",
    installedNpmRuntime: "development-and-test-only",
    productStartsLocalRuntime: false,
    localListenersMustBeLoopback: true,
    untrustedBinarySchemasAccepted: false,
    capnpByteStreamFactoryExposed: false,
    forwardsWebSocketExtensionsToAgentSession: false,
  },
  disposition: {
    "GHSA-4595-5542-72c5": {
      schemaLoader: "not-reachable-from-worker-js",
      webSocketRsv1: "compression-disabled-and-exact-public-proof-required",
      listBuilderReader: "not-reachable-from-worker-js",
    },
    "GHSA-6gc6-qj5v-2x7h": {
      webSocketInterleavedControlFrame: "compression-disabled-and-exact-public-proof-required",
      zlibCountTruncation: "compression-disabled-and-worker-memory-bounded",
      byteStreamPathProber: "api-not-exposed-to-worker-js",
      asyncPipeAdapters: "provider-runtime-contract-and-provider-patch",
      asyncTeeBranch: "provider-runtime-contract-and-provider-patch",
    },
  },
  providerStatements: {
    "GHSA-4595-5542-72c5": false,
    "GHSA-6gc6-qj5v-2x7h": true,
  },
  proofs: {
    "GHSA-4595-5542-72c5": "malformed-rsv1-ping-close-1002",
    "GHSA-6gc6-qj5v-2x7h": "permessage-deflate-not-negotiated",
  },
  fixes: {
    "GHSA-4595-5542-72c5": [
      "a630c55a89ebea41279effa8597119472d16dcc9",
      "b31e88cd86f64382ee64abaf838b5a8f9dcf62c3",
      "756282d2316590a21fb6c2aaf632c3f530c69af2",
    ],
    "GHSA-6gc6-qj5v-2x7h": [
      "63d960924895fcc90d0b418475241eec214ec756",
      "d777d1aa14d63c4d7727414e037955fb79286081",
      "921ca6b737fe4e0e1e06f760e4e2ee2c84b8b7d9",
      "66b29258b92fdd0d5e06db7b4b965e01faadf64b",
      "4848ba599bd3b34c5282fca9eb5215844ca90de6",
    ],
  },
} as const;

export function assertWorkerdCompatibilityFlags(flags: unknown): asserts flags is string[] {
  assert.ok(Array.isArray(flags) && flags.every((flag) => typeof flag === "string"));
  assert.ok(flags.includes(mitigationFlag), "WebSocket compression mitigation is required");
  assert.ok(!flags.includes(enableFlag), "WebSocket compression cannot be enabled");
  assert.equal(new Set(flags).size, flags.length, "Duplicate compatibility flag");
}

export interface WorkerdSecurityPolicy {
  schemaVersion: 1;
  state: "mitigation-required";
  compatibilityFlag: typeof mitigationFlag;
  installed: typeof expected.installed;
  latestReviewed: typeof expected.latestReviewed;
  exposure: typeof expected.exposure;
  advisories: Record<
    keyof typeof expected.fixes,
    {
      severity: "high";
      providerDeploymentStatement: boolean;
      requiredV2FixCommits: string[];
      issueDisposition: (typeof expected.disposition)[keyof typeof expected.disposition];
      publicProof: string;
    }
  >;
  retirement: {
    requiresAllFixes: true;
    allowsEquivalentPatchReview: true;
    requiresAuthenticatedWorkerdRelease: true;
    requiresCompatibilityReview: true;
    requiresExactCandidatePublicProof: true;
  };
}

async function sourceFiles(directory: string): Promise<string[]> {
  const files: string[] = [];
  for (const entry of await readdir(directory, { withFileTypes: true })) {
    const path = resolve(directory, entry.name);
    if (entry.isDirectory()) files.push(...(await sourceFiles(path)));
    else if (entry.isFile() && /\.[cm]?[jt]sx?$/.test(entry.name)) files.push(path);
  }
  return files;
}

const localRuntimeModule = /^(?:miniflare|workerd|wrangler)(?:\/|$)/i;
const localRuntimeToken = /\b(?:miniflare|workerd|unstable_dev|unstable_startWorker)\b/i;
const launchApis = new Set([
  "spawn",
  "spawnSync",
  "exec",
  "execSync",
  "execFile",
  "execFileSync",
  "fork",
]);
const childProcessBoundaries = {
  "packages/fortipi-cli/src/profiles.ts": { api: "execFile", wrapper: "promisify" },
  "packages/fortipi-cli/src/tui.ts": { api: "spawn", wrapper: undefined },
  "packages/fortipi-cli/src/wrangler.ts": { api: "spawn", wrapper: undefined },
} as const;
interface AstNode {
  type: string;
  [key: string]: unknown;
}

function isAstNode(value: unknown): value is AstNode {
  return typeof value === "object" && value !== null && typeof (value as AstNode).type === "string";
}

function walkAst(
  node: AstNode,
  parent: AstNode | undefined,
  visit: (node: AstNode, parent: AstNode | undefined) => void,
): void {
  visit(node, parent);
  for (const value of Object.values(node)) {
    if (isAstNode(value)) walkAst(value, node, visit);
    else if (Array.isArray(value))
      for (const entry of value) if (isAstNode(entry)) walkAst(entry, node, visit);
  }
}

function identifier(node: unknown): string | undefined {
  return isAstNode(node) && node.type === "Identifier" && typeof node.name === "string"
    ? node.name
    : undefined;
}

function staticString(node: unknown): string | undefined {
  if (!isAstNode(node)) return undefined;
  if (node.type === "StringLiteral" && typeof node.value === "string") return node.value;
  if (
    node.type === "TemplateLiteral" &&
    Array.isArray(node.expressions) &&
    node.expressions.length === 0
  ) {
    const quasi = Array.isArray(node.quasis) ? node.quasis[0] : undefined;
    if (isAstNode(quasi) && isAstNode(quasi.value) && typeof quasi.value.cooked === "string")
      return quasi.value.cooked;
  }
  if (node.type === "BinaryExpression" && node.operator === "+") {
    const left = staticString(node.left);
    const right = staticString(node.right);
    return left === undefined || right === undefined ? undefined : left + right;
  }
}

function memberName(node: unknown): string | undefined {
  if (!isAstNode(node) || node.type !== "MemberExpression") return undefined;
  return node.computed ? staticString(node.property) : identifier(node.property);
}

export function assertNoLocalWorkerdRuntime(source: string, path: string): void {
  const tree = parse(source, {
    sourceType: "module",
    plugins: ["typescript"],
  }) as unknown as AstNode;
  const normalizedPath = path.replaceAll("\\", "/");
  const owner = Object.entries(childProcessBoundaries).find(([name]) =>
    normalizedPath.endsWith(name),
  )?.[1];
  const childImports: AstNode[] = [];
  const ownerReferences: Array<{ node: AstNode; parent: AstNode | undefined }> = [];
  walkAst(tree, undefined, (node, parent) => {
    const name = identifier(node);
    if (name) {
      assert.ok(
        !localRuntimeToken.test(name),
        `Product source cannot name or call a local runtime: ${path}`,
      );
      assert.notEqual(
        name,
        "getBuiltinModule",
        `Product source cannot access process built-ins dynamically: ${path}`,
      );
    }
    if (node.type === "StringLiteral" && typeof node.value === "string") {
      assert.ok(
        !localRuntimeToken.test(node.value),
        `Product source cannot name or call a local runtime: ${path}`,
      );
      assert.notEqual(
        node.value,
        "getBuiltinModule",
        `Product source cannot access process built-ins dynamically: ${path}`,
      );
    }
    if (node.type === "MemberExpression")
      assert.notEqual(
        memberName(node),
        "getBuiltinModule",
        `Product source cannot access process built-ins dynamically: ${path}`,
      );
    if (
      node.type === "ImportDeclaration" ||
      node.type === "ExportNamedDeclaration" ||
      node.type === "ExportAllDeclaration"
    ) {
      const specifier = staticString(node.source);
      assert.ok(
        specifier === undefined || !localRuntimeModule.test(specifier),
        `Product source cannot import a local runtime module: ${path}`,
      );
      if (/^(?:node:)?child_process$/.test(specifier ?? "")) childImports.push(node);
    }
    if (node.type === "ImportExpression") {
      const specifier = staticString(node.source);
      assert.ok(specifier, `Product dynamic imports must be statically bound: ${path}`);
      assert.ok(
        !localRuntimeModule.test(specifier),
        `Product source cannot import a local runtime module: ${path}`,
      );
      if (/^(?:node:)?child_process$/.test(specifier)) childImports.push(node);
    }
    if (node.type === "CallExpression") {
      const calleeName = identifier(node.callee);
      assert.notEqual(calleeName, "require", `Product source cannot use require(): ${path}`);
      if (isAstNode(node.callee) && node.callee.type === "Import") {
        const argument = Array.isArray(node.arguments) ? node.arguments[0] : undefined;
        const specifier = staticString(argument);
        assert.ok(specifier, `Product dynamic imports must be statically bound: ${path}`);
        assert.ok(
          !localRuntimeModule.test(specifier),
          `Product source cannot import a local runtime module: ${path}`,
        );
        if (/^(?:node:)?child_process$/.test(specifier)) childImports.push(node);
      }
    }
    if (
      owner &&
      name === owner.api &&
      parent?.type !== "ImportSpecifier" &&
      parent?.type !== "ImportDefaultSpecifier"
    )
      ownerReferences.push({ node, parent });
    if (
      owner &&
      name &&
      launchApis.has(name) &&
      name !== owner.api &&
      parent?.type !== "ImportSpecifier"
    )
      assert.fail(`Product process boundary API changed: ${path}`);
  });

  if (!owner) {
    assert.equal(
      childImports.length,
      0,
      `Product process creation is outside a reviewed boundary: ${path}`,
    );
    return;
  }
  assert.equal(
    childImports.length,
    1,
    `Product process boundary module ownership changed: ${path}`,
  );
  const declaration = childImports[0] as AstNode;
  assert.equal(declaration.type, "ImportDeclaration", `Product process import changed: ${path}`);
  assert.equal(staticString(declaration.source), "node:child_process");
  assert.ok(Array.isArray(declaration.specifiers) && declaration.specifiers.length === 1);
  const specifier = declaration.specifiers[0];
  assert.ok(isAstNode(specifier) && specifier.type === "ImportSpecifier");
  assert.equal(identifier(specifier.imported), owner.api);
  assert.equal(identifier(specifier.local), owner.api);
  assert.equal(
    ownerReferences.length,
    1,
    `Product process boundary must contain one launch: ${path}`,
  );
  const reference = ownerReferences[0] as { node: AstNode; parent: AstNode | undefined };
  if (owner.wrapper) {
    assert.equal(reference.parent?.type, "CallExpression");
    assert.equal(identifier(reference.parent?.callee), owner.wrapper);
  } else {
    assert.equal(reference.parent?.type, "CallExpression");
    assert.equal(reference.parent?.callee, reference.node);
  }
}

export function assertAgentSessionStreamBoundary(
  controlPlaneSource: string,
  boundarySource: string,
): void {
  const declaration = boundarySource.match(
    /agentSessionForwardedHeaders\s*=\s*\[([\s\S]*?)\]\s*as const/,
  );
  assert.ok(declaration?.[1], "Missing forwarded stream header declaration");
  const headers = [...declaration[1].matchAll(/["']([^"']+)["']/g)].map((match) => match[1]);
  assert.equal(
    declaration[1].replace(/["'][^"']+["']/g, "").replace(/[\s,]/g, ""),
    "",
    "Forwarded stream headers must be closed literals",
  );
  assert.deepEqual(headers, [
    "Upgrade",
    "Connection",
    "Sec-WebSocket-Key",
    "Sec-WebSocket-Version",
    "Origin",
  ]);

  const marker = 'if (url.pathname === "/v1/stream")';
  const nextMarker = 'if (url.pathname === "/v1/executor/session")';
  const start = controlPlaneSource.indexOf(marker);
  const end = controlPlaneSource.indexOf(nextMarker, start + marker.length);
  assert.ok(start >= 0 && end > start, "Missing or ambiguous public stream branch");
  const branch = controlPlaneSource.slice(start, end);
  assert.equal(
    [...branch.matchAll(/agentSessionStreamHeaders\s*\(\s*request\s*,/g)].length,
    1,
    "Public stream branch must use exactly one closed header boundary",
  );
  assert.ok(!/new\s+Headers\s*\(/.test(branch), "Public stream branch cannot construct headers");
  assert.ok(
    !/request\s*\.\s*headers/.test(branch),
    "Public stream branch cannot access request headers outside the closed boundary",
  );
}

export function assertWorkerdSecurityPolicy(
  policy: unknown,
): asserts policy is WorkerdSecurityPolicy {
  const candidate = policy as WorkerdSecurityPolicy;
  assert.equal(candidate.schemaVersion, 1);
  assert.equal(candidate.state, "mitigation-required");
  assert.equal(candidate.compatibilityFlag, mitigationFlag);
  assert.deepEqual(candidate.installed, expected.installed);
  assert.deepEqual(candidate.latestReviewed, expected.latestReviewed);
  assert.deepEqual(candidate.exposure, expected.exposure);
  assert.deepEqual(Object.keys(candidate.advisories).sort(), Object.keys(expected.fixes).sort());
  for (const [advisory, fixes] of Object.entries(expected.fixes)) {
    const record = candidate.advisories[advisory as keyof typeof expected.fixes];
    assert.equal(record.severity, "high");
    assert.equal(
      record.providerDeploymentStatement,
      expected.providerStatements[advisory as keyof typeof expected.providerStatements],
    );
    assert.deepEqual(record.requiredV2FixCommits, fixes);
    assert.deepEqual(
      record.issueDisposition,
      expected.disposition[advisory as keyof typeof expected.disposition],
    );
    assert.equal(record.publicProof, expected.proofs[advisory as keyof typeof expected.proofs]);
  }
  assert.deepEqual(candidate.retirement, {
    requiresAllFixes: true,
    allowsEquivalentPatchReview: true,
    requiresAuthenticatedWorkerdRelease: true,
    requiresCompatibilityReview: true,
    requiresExactCandidatePublicProof: true,
  });
}

export async function verifyWorkerdSecurity(root: string): Promise<WorkerdSecurityPolicy> {
  const policy: unknown = JSON.parse(
    await readFile(resolve(root, "apps/worker/workerd-security.json"), "utf8"),
  );
  assertWorkerdSecurityPolicy(policy);
  type LockRecord = {
    resolution?: { integrity?: string };
    dependencies?: Record<string, string>;
    optionalDependencies?: Record<string, string>;
  };
  type LockImporter = {
    dependencies?: Record<string, { version: string }>;
    devDependencies?: Record<string, { version: string }>;
  };
  type LockDocument = {
    importers?: Record<string, LockImporter>;
    packages?: Record<string, LockRecord>;
    snapshots?: Record<string, LockRecord>;
  };
  const documents = parseAllDocuments(await readFile(resolve(root, "pnpm-lock.yaml"), "utf8"));
  assert.equal(documents.length, 2);
  assert.ok(documents.every(({ errors }) => errors.length === 0));
  const lock = documents[1]?.toJSON() as LockDocument;
  assert.ok(
    lock?.packages?.[`workerd@${policy.installed.workerdVersion}`],
    "Installed workerd package is absent from the authenticated lockfile",
  );
  assert.equal(
    lock.packages?.[`workerd@${policy.installed.workerdVersion}`]?.resolution?.integrity,
    policy.installed.npmIntegrity,
    "Installed workerd identity differs from reviewed security policy",
  );
  for (const [name, integrity] of Object.entries(policy.installed.nativePackageIntegrities)) {
    assert.equal(
      lock.packages?.[`${name}@${policy.installed.workerdVersion}`]?.resolution?.integrity,
      integrity,
      `Installed native workerd package differs from reviewed security policy: ${name}`,
    );
  }
  const patches = await dependencyPatches(root);
  const exactRef = (name: string, version: string) => {
    const id = `${name}@${version}`;
    const reviewed = patches[id];
    assert.ok(
      reviewed?.files["package.json"],
      `Required workerd cohort manifest patch missing: ${id}`,
    );
    return `${version}(patch_hash=${reviewed.sha256})(@types/node@26.6.7)`;
  };
  const wranglerRef = exactRef("wrangler", "4.172.1");
  const miniflareRef = exactRef("miniflare", "5.20261207.1");
  assert.equal(lock.importers?.["apps/worker"]?.devDependencies?.wrangler?.version, wranglerRef);
  assert.equal(
    lock.importers?.["packages/fortipi-cli"]?.dependencies?.wrangler?.version,
    wranglerRef,
  );
  const workerd = lock.snapshots?.[`workerd@${policy.installed.workerdVersion}`];
  assert.deepEqual(
    workerd?.optionalDependencies,
    Object.fromEntries(
      Object.keys(policy.installed.nativePackageIntegrities).map((name) => [
        name,
        policy.installed.workerdVersion,
      ]),
    ),
    "workerd native optional dependencies differ from the reviewed cohort",
  );
  const wrangler = lock.snapshots?.[`wrangler@${wranglerRef}`];
  const miniflare = lock.snapshots?.[`miniflare@${miniflareRef}`];
  assert.equal(
    wrangler?.dependencies?.workerd,
    policy.installed.workerdVersion,
    "Wrangler does not resolve the reviewed workerd cohort",
  );
  assert.equal(
    wrangler?.dependencies?.miniflare,
    miniflareRef,
    "Wrangler does not resolve the reviewed Miniflare cohort",
  );
  assert.equal(
    miniflare?.dependencies?.workerd,
    policy.installed.workerdVersion,
    "Miniflare does not resolve the reviewed workerd cohort",
  );
  const config = JSON.parse(
    await readFile(resolve(root, "apps/worker/wrangler.jsonc"), "utf8"),
  ) as {
    compatibility_flags?: unknown;
  };
  const container = JSON.parse(
    await readFile(resolve(root, "apps/worker/wrangler.container.template.json"), "utf8"),
  ) as { compatibility_flags?: unknown };
  assertWorkerdCompatibilityFlags(config.compatibility_flags);
  assertWorkerdCompatibilityFlags(container.compatibility_flags);
  assert.deepEqual(container.compatibility_flags, config.compatibility_flags);
  const controlPlane = await readFile(
    resolve(root, "apps/worker/src/control/control-plane.ts"),
    "utf8",
  );
  const streamBoundary = await readFile(
    resolve(root, "apps/worker/src/control/stream-boundary.ts"),
    "utf8",
  );
  assertAgentSessionStreamBoundary(controlPlane, streamBoundary);
  const productSources = [
    ...(await sourceFiles(resolve(root, "packages/fortipi-cli/src"))),
    ...(await sourceFiles(resolve(root, "apps/worker/src"))),
  ];
  for (const path of productSources) {
    try {
      assertNoLocalWorkerdRuntime(await readFile(path, "utf8"), path);
    } catch (error) {
      throw new Error(`Invalid product runtime boundary source: ${path}`, { cause: error });
    }
  }
  for (const path of ["apps/worker/package.json", "packages/fortipi-cli/package.json"]) {
    const manifest = JSON.parse(await readFile(resolve(root, path), "utf8")) as {
      dependencies?: Record<string, string>;
    };
    assert.ok(
      !manifest.dependencies?.miniflare && !manifest.dependencies?.workerd,
      `Product manifest cannot depend directly on the local runtime: ${path}`,
    );
  }
  return policy;
}
