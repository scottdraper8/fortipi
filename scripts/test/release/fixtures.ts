// API fixtures are synthetic. actualCapsule separately retains real compiled/package/image bytes.

import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { once } from "node:events";
import type { Dirent } from "node:fs";
import {
  chmod,
  copyFile,
  lstat,
  mkdir,
  mkdtemp,
  readdir,
  readFile,
  realpath,
  rm,
  rmdir,
  unlink,
  writeFile,
} from "node:fs/promises";
import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { tmpdir } from "node:os";
import { dirname, resolve } from "node:path";
import type { TestContext } from "node:test";
import { promisify } from "node:util";
import type {
  ApplicationRecoveryAfter,
  ApplicationRecoveryBefore,
} from "../../../tests/clients/platform-recovery.ts";
import { repository } from "../../build-workspaces.ts";
import { childEnvironment, generateSbom, stageAndPack } from "../../prepare-release.ts";
import {
  type ArtifactReference,
  type CandidateManifest,
  canonicalJson,
  type DeploymentIdentity,
  type FileRecord,
  type GateReceipt,
  githubRequest,
  inventory,
  object,
  packageOrder,
  REPOSITORY,
  REPOSITORY_ID,
  readJson,
  regularBytes,
  saveJson,
  sha256,
  sha512,
} from "../../verify-release-gates.ts";

export const source = "a".repeat(40);
export const workflow = "fixture workflow source\n";
export const deviceProducerJobs = [
  "initial-installed-deployment",
  "live-device-a",
  "live-device-b",
  "live-device-cleanup",
  "operate",
];
export function fact(path = "result.json", bytes: Uint8Array = Buffer.from("{}")): FileRecord {
  return { path, size: bytes.length, mode: 0o600, sha256: sha256(bytes) };
}
export function candidate(): CandidateManifest {
  const files = packageOrder.map((p) =>
    fact(`packs/${p}.tgz`, Buffer.from(`registry fixture ${p}`)),
  );
  return {
    schemaVersion: 1,
    repository: REPOSITORY,
    repositoryId: REPOSITORY_ID,
    branch: "main",
    sourceCommit: source,
    version: "0.1.0",
    tag: "v0.1.0",
    scope: "release-fixture",
    publishable: true,
    createdAt: new Date().toISOString(),
    producer: {
      workflowPath: ".github/workflows/release.yml",
      workflowSha256: sha256(workflow),
      workflowId: 1,
      runId: 10,
      runAttempt: 2,
    },
    hashes: {
      lock: sha256("lock"),
      publishNames: sha256("names"),
      toolchainPolicy: sha256("policy"),
    },
    assetManifestSha256: sha256("assets"),
    image: {
      sourceCommit: source,
      metadataSha256: sha256("image"),
      imageId: `sha256:${sha256("imageId")}`,
      builtManifestDigest: `sha256:${sha256("built")}`,
      sourceKitSha256: sha256("sourcekit"),
    },
    packages: packageOrder.map((p, i) => ({
      name: `@release-fixture/fortipi-${p}`,
      sourceName: `fortipi-${p}`,
      version: "0.1.0",
      tarball: `packs/${p}.tgz`,
      sha256: files[i]?.sha256 ?? "",
      integrity: sha512(Buffer.from(`registry fixture ${p}`)),
      entries: [fact("package.json")],
    })),
    files: [...files, fact("sbom.json"), fact("image/sources-and-notices.tar")],
  };
}
export async function temporary(prefix: string): Promise<string> {
  return mkdtemp(resolve(await realpath(tmpdir()), prefix));
}
/** Sequential fixture scope: hosting identity is synthetic; no credential role is inherited. */
export function fixtureEnvironment(context: TestContext, extra: NodeJS.ProcessEnv): void {
  const original = process.env;
  const environment = childEnvironment();
  for (const key of Object.keys(environment))
    if (key.startsWith("GITHUB_")) delete environment[key];
  process.env = { ...environment, ...extra };
  context.after(() => {
    process.env = original;
  });
}
export async function fixtureFiles(root: string, _c: CandidateManifest): Promise<void> {
  await mkdir(resolve(root, "packs"));
  for (const p of packageOrder)
    await writeFile(resolve(root, "packs", `${p}.tgz`), Buffer.from(`registry fixture ${p}`));
}
export async function metadataArchive(
  c: CandidateManifest,
  members: Readonly<Record<string, Buffer>> = {},
): Promise<{ bytes: Buffer; metadataSha256: string; close: () => Promise<void> }> {
  const directory = await temporary("fortipi-api-zip-");
  const payload = resolve(directory, "payload");
  await mkdir(payload);
  for (const entry of c.files) {
    await mkdir(dirname(resolve(payload, entry.path)), { recursive: true });
    await writeFile(
      resolve(payload, entry.path),
      members[entry.path] ??
        (entry.path.startsWith("packs/")
          ? Buffer.from(`registry fixture ${entry.path.slice(6, -4)}`)
          : Buffer.from("{}")),
    );
  }
  const metadata = `${canonicalJson(c)}\n`;
  await writeFile(resolve(payload, "candidate.json"), metadata);
  await promisify(execFile)("/usr/bin/zip", ["-q", "-r", resolve(directory, "archive.zip"), "."], {
    cwd: payload,
    timeout: 10000,
  });
  return {
    bytes: await readFile(resolve(directory, "archive.zip")),
    metadataSha256: sha256(metadata),
    close: () => rm(directory, { recursive: true, force: true }),
  };
}
export async function httpFixture(
  handler: (req: IncomingMessage, res: ServerResponse) => Promise<void> | void,
): Promise<{ origin: string; transport: typeof fetch; close: () => Promise<void> }> {
  const server = createServer((request, response) => {
    Promise.resolve(handler(request, response)).catch(() => {
      response.statusCode = 500;
      response.end("fixture error");
    });
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address();
  if (!address || typeof address === "string") throw new Error("Missing fixture address");
  const origin = `http://127.0.0.1:${address.port}`;
  const fetchLoopback = fetch;
  const transport: typeof fetch = (input, options) => {
    const url = new URL(input instanceof Request ? input.url : String(input));
    return fetchLoopback(`${origin}${url.pathname}${url.search}`, options);
  };
  return {
    origin,
    transport,
    close: async () => {
      server.closeAllConnections();
      await new Promise<void>((accept, reject) =>
        server.close((error) => (error ? reject(error) : accept())),
      );
    },
  };
}
export async function directoryArchive(
  directory: string,
): Promise<{ bytes: Buffer; close: () => Promise<void> }> {
  const scratch = await temporary("fortipi-directory-zip-");
  await promisify(execFile)("/usr/bin/zip", ["-q", "-r", resolve(scratch, "archive.zip"), "."], {
    cwd: directory,
    timeout: 10000,
  });
  return {
    bytes: await readFile(resolve(scratch, "archive.zip")),
    close: () => rm(scratch, { recursive: true, force: true }),
  };
}
export async function completedLiveArchive(
  directory: string,
  gate: GateReceipt,
  badDigest: boolean,
) {
  const zip = await directoryArchive(directory);
  const { runId, runAttempt, workflowId, workflowPath } = gate.producer;
  const { sourceCommit, scope, candidateSha256 } = gate;
  const artifactId = 83;
  const reference: ArtifactReference = {
    runId,
    runAttempt,
    artifactId,
    artifactName: `live-${sourceCommit}-${scope}-${runId}-${runAttempt}`,
    artifactDigest: `sha256:${sha256(badDigest ? "different ZIP" : zip.bytes)}`,
    candidateSha256,
  };
  const source = await regularBytes(resolve(repository, workflowPath));
  const now = Date.now();
  let downloads = 0;
  const server = await httpFixture((req, res) => {
    assert.equal(req.method, "GET");
    assert.equal(req.headers.authorization, undefined);
    const route = req.url ?? "";
    if (route.endsWith(`/actions/artifacts/${artifactId}/zip`)) {
      res.writeHead(302, { location: "https://fixture.blob.core.windows.net/proof.zip" });
      res.end();
      return;
    }
    if (route === "/proof.zip") {
      downloads++;
      res.end(zip.bytes);
      return;
    }
    const common = {
      id: runId,
      run_attempt: runAttempt,
      workflow_id: workflowId,
      head_sha: sourceCommit,
      head_branch: "main",
      event: "workflow_dispatch",
      path: workflowPath,
      repository: { id: REPOSITORY_ID },
      head_repository: { id: REPOSITORY_ID },
      status: "completed",
      conclusion: "success",
      run_started_at: new Date(now - 10000).toISOString(),
      updated_at: new Date(now - 1000).toISOString(),
    };
    let value: unknown;
    if (route === `/repos/${REPOSITORY}`) value = { id: REPOSITORY_ID, full_name: REPOSITORY };
    else if (route.endsWith("/git/ref/heads/main")) value = { object: { sha: sourceCommit } };
    else if (route.includes("/git/matching-refs/tags/")) value = [];
    else if (route.endsWith(`/actions/workflows/${workflowId}`))
      value = { id: workflowId, path: workflowPath, state: "active" };
    else if (route.includes("/contents/"))
      value = { encoding: "base64", content: source.toString("base64") };
    else if (route.includes("/jobs?"))
      value = {
        total_count: deviceProducerJobs.length,
        jobs: deviceProducerJobs.map((name, index) => ({
          id: 91 + index,
          name,
          status: "completed",
          conclusion: "success",
          started_at: new Date(now - 5000).toISOString(),
          completed_at: common.updated_at,
        })),
      };
    else if (route.endsWith(`/actions/artifacts/${artifactId}`))
      value = {
        id: artifactId,
        name: reference.artifactName,
        digest: reference.artifactDigest,
        expired: false,
        created_at: new Date(now - 2000).toISOString(),
        expires_at: new Date(now + 60000).toISOString(),
        workflow_run: {
          id: runId,
          repository_id: REPOSITORY_ID,
          head_repository_id: REPOSITORY_ID,
          head_sha: sourceCommit,
          head_branch: "main",
        },
      };
    else if (route.includes(`/actions/runs/${runId}`)) value = common;
    else {
      res.statusCode = 404;
      res.end();
      return;
    }
    res.setHeader("content-type", "application/json");
    res.end(JSON.stringify(value));
  });
  return {
    reference,
    transport: server.transport,
    request: githubRequest(undefined, server.transport),
    downloads: () => downloads,
    async close() {
      await server.close();
      await zip.close();
    },
  };
}

export function recoveryCanary(before: DeploymentIdentity): ApplicationRecoveryBefore {
  const target = { kind: "executor" as const, executorId: "offline-executor", generation: 1 };
  return {
    schemaVersion: 1,
    candidateSha256: before.candidateSha256,
    sourceCommit: before.sourceCommit,
    deploymentId: before.deploymentId,
    workerVersionId: before.workerVersionId,
    capturedAt: before.checkedAt,
    agentId: "original-agent",
    conversationId: "original-conversation",
    requestId: "original-request",
    jobId: "original-job",
    admission: {
      operationId: "send-operation",
      taskId: "original-task",
      messageId: "original-message",
      revision: "r1",
      eventSeq: 1,
    },
    approval: {
      approvalId: "original-approval",
      jobId: "original-job",
      agentId: "original-agent",
      conversationId: "original-conversation",
      requestingPrincipalId: "original-principal",
      version: 1,
      state: "pending",
      operation: {
        operationId: "dispatch-operation",
        operationDigest: sha256("dispatch"),
        tool: "shell",
        arguments: { command: "echo seed1010-recovery-no-start" },
        workspaceId: "original-workspace",
        baseRevision: "r1",
        target,
        trust: "host",
        capabilities: ["shell"],
        policyVersion: 1,
        grantVersion: 1,
        expiresAt: Date.parse(before.checkedAt) + 600_000,
      },
    },
    target,
    eventThrough: 1,
    eventPrefixSha256: sha256("retained-event-prefix"),
    snapshotSha256: sha256("snapshot"),
    workspace: {
      binding: {
        workspaceId: "original-workspace",
        bindingVersion: 1,
        revision: "r1",
        manifestHash: sha256("manifest"),
        config: { kind: "computer" },
        availability: "available",
      },
      files: [{ path: "canary.txt", size: 6, sha256: sha256("canary") }],
    },
  };
}

export function continuedCanary(
  before: ApplicationRecoveryBefore,
  beforeSha256: string,
  versionId: string,
  checkedAt: string,
): ApplicationRecoveryAfter {
  return {
    schemaVersion: 1,
    candidateSha256: before.candidateSha256,
    sourceCommit: before.sourceCommit,
    beforeCheckpointSha256: beforeSha256,
    workerVersionId: versionId,
    originalTaskId: before.admission.taskId,
    originalJobId: before.jobId,
    originalReceiptRetained: true,
    originalEventPrefixSha256: before.eventPrefixSha256,
    actualWorkspaceHashes: before.workspace.files,
    continuation: "public-approval-rejection",
    taskState: "completed",
    executionIdentityAbsentBeforeAndAfter: true,
    checkedAt,
  };
}

export async function jsonArchive(
  value: unknown,
  member: string,
): Promise<{ bytes: Buffer; close: () => Promise<void> }> {
  const directory = await temporary("fortipi-json-zip-");
  await writeFile(resolve(directory, member), `${canonicalJson(value)}\n`);
  await promisify(execFile)("/usr/bin/zip", ["-q", resolve(directory, "archive.zip"), member], {
    cwd: directory,
    timeout: 10000,
  });
  return {
    bytes: await readFile(resolve(directory, "archive.zip")),
    close: () => rm(directory, { recursive: true, force: true }),
  };
}

/** Real retained bytes for staging/install checks; no source-build or release authorization claim. */
export async function actualCapsule(directory: string): Promise<string> {
  await mkdir(directory);
  const scope = "fortipi-ci-test";
  const packed = await stageAndPack(repository, resolve(directory, "packs"), scope, "0.1.0");
  await generateSbom(repository, directory, scope, "0.1.0", packed.runtimeNotices);
  await mkdir(resolve(directory, "image"));
  for (const file of ["image-metadata.json", "sources-and-notices.tar"])
    await copyFile(
      resolve(repository, "apps/worker/dist/container", file),
      resolve(directory, "image", file),
      1,
    );
  await mkdir(resolve(directory, "supply-chain"), { recursive: true });
  await copyFile(
    resolve(repository, "dist/supply-chain/inventory.json"),
    resolve(directory, "supply-chain/inventory.json"),
    1,
  );
  const image = object(await readJson(resolve(directory, "image/image-metadata.json")));
  const assets = object(
    await readJson(resolve(repository, "packages/fortipi-cli/worker-assets/asset-manifest.json")),
  );
  const c = candidate();
  c.scope = scope;
  c.publishable = false;
  c.sourceCommit = String(assets.sourceCommit);
  c.producer = {
    ...c.producer,
    workflowSha256: sha256(
      await regularBytes(resolve(repository, ".github/workflows/release.yml")),
    ),
    workflowId: 0,
    runId: 0,
    runAttempt: 0,
  };
  c.hashes = {
    lock: sha256(await regularBytes(resolve(repository, "pnpm-lock.yaml"))),
    publishNames: sha256(
      canonicalJson(
        object(object(await readJson(resolve(repository, "package.json"))).fortipi).publishNames,
      ),
    ),
    toolchainPolicy: sha256(
      await regularBytes(resolve(repository, "tools/unstale/supply-chain.json")),
    ),
  };
  c.assetManifestSha256 = packed.assetManifestSha256;
  c.image = {
    sourceCommit: String(image.sourceCommit),
    metadataSha256: sha256(await regularBytes(resolve(directory, "image/image-metadata.json"))),
    imageId: String(image.imageId),
    builtManifestDigest: String(image.builtManifestDigest),
    sourceKitSha256: String(image.sourceKitSha256),
  };
  c.packages = packed.packages;
  c.files = await inventory(directory);
  await saveJson(resolve(directory, "candidate.json"), c);
  return resolve(directory, "candidate.json");
}
/** Remove a private fixture tree after its writers have stopped. */
export async function discard(directory: string): Promise<void> {
  async function remove(
    path: string,
    type?: Pick<Dirent, "isDirectory" | "isFile">,
  ): Promise<void> {
    try {
      const entry = type ?? (await lstat(path));
      if (entry.isDirectory()) {
        await chmod(path, 0o700);
        for (const child of await readdir(path, { withFileTypes: true }))
          await remove(resolve(path, child.name), child);
        await rmdir(path);
      } else {
        // POSIX unlink needs write access to the parent, not the file.
        if (process.platform === "win32" && entry.isFile()) await chmod(path, 0o600);
        await unlink(path);
      }
    } catch (error) {
      if (!(error instanceof Error && "code" in error && error.code === "ENOENT")) throw error;
    }
  }
  await remove(directory);
}
