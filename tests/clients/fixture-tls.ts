import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { createHash, createPrivateKey, createPublicKey, X509Certificate } from "node:crypto";
import {
  type BigIntStats,
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  openSync,
  readSync,
  realpathSync,
} from "node:fs";
import { chmod, mkdtemp, readFile, realpath, rm, writeFile } from "node:fs/promises";
import type { Server } from "node:https";
import { tmpdir } from "node:os";
import { resolve } from "node:path";
import { promisify } from "node:util";

export interface FixtureTLS {
  directory: string;
  ca: string;
  key: string;
  cert: string;
  leafSpki: string;
  openssl: string;
  readonly nativeStartupTrust?: NativeFixtureTrust;
}
export const syntheticWorkersHostname = "fortipi-selection-proof.example.workers.dev";

declare const nativeFixtureTrustBrand: unique symbol;
export type NativeFixtureTrust = { readonly [nativeFixtureTrustBrand]: true };
type FixtureCA = { directory: string; path: string; parent: BigIntStats; file: BigIntStats };
const nativeFixtureTrust = new WeakMap<
  NativeFixtureTrust,
  FixtureCA & { pemSha256: string; validFrom: number; validTo: number }
>();
const sameEntry = (a: BigIntStats, b: BigIntStats) =>
  a.dev === b.dev && a.ino === b.ino && a.birthtimeNs === b.birthtimeNs;
const fingerprint = (bytes: Buffer) => createHash("sha256").update(bytes).digest("hex");

function readFixtureCA(directory: string, path: string, original?: FixtureCA) {
  assert.ok(constants.O_NOFOLLOW && constants.O_NONBLOCK);
  const parent = lstatSync(directory, { bigint: true });
  assert.ok(parent.isDirectory() && (parent.mode & 0o077n) === 0n);
  assert.equal(realpathSync(directory), directory);
  const file = lstatSync(path, { bigint: true });
  assert.ok(file.isFile() && file.nlink === 1n && file.size > 0n && file.size <= 4096n);
  if (original) assert.ok(sameEntry(parent, original.parent) && sameEntry(file, original.file));
  const unchanged = (actual: BigIntStats) =>
    assert.ok(
      sameEntry(actual, file) &&
        actual.size === file.size &&
        actual.nlink === file.nlink &&
        actual.mtimeNs === file.mtimeNs &&
        actual.ctimeNs === file.ctimeNs,
    );
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    unchanged(fstatSync(fd, { bigint: true }));
    const buffer = Buffer.alloc(Number(file.size) + 1);
    let length = 0;
    while (length < buffer.length) {
      const count = readSync(fd, buffer, length, buffer.length - length, null);
      if (count === 0) break;
      length += count;
    }
    assert.equal(length, Number(file.size));
    unchanged(fstatSync(fd, { bigint: true }));
    unchanged(lstatSync(path, { bigint: true }));
    assert.ok(sameEntry(lstatSync(directory, { bigint: true }), parent));
    assert.equal(realpathSync(directory), directory);
    return { parent, file, pem: buffer.subarray(0, length) };
  } finally {
    closeSync(fd);
  }
}

function bindNativeFixtureTrust(directory: string, path: string, caSha256: string) {
  const { parent, file, pem } = readFixtureCA(directory, path);
  const ca = new X509Certificate(pem);
  assert.equal(fingerprint(ca.raw), caSha256);
  // Node loads the entire PEM bundle, not just the first certificate.
  assert.ok(pem.equals(Buffer.from(ca.toString())));
  const trust = Object.freeze({}) as NativeFixtureTrust;
  nativeFixtureTrust.set(trust, {
    directory,
    path,
    parent,
    file,
    pemSha256: fingerprint(pem),
    validFrom: Date.parse(ca.validFrom),
    validTo: Date.parse(ca.validTo),
  });
  return trust;
}

/** The optional test authority is checked at every spawn, not when an environment is cached. */
export function selectionNativeChildEnvironment(
  directory: string,
  endpoint: string,
  trust?: NativeFixtureTrust,
) {
  const environment = {
    PATH: process.env.PATH,
    LANG: "C.UTF-8",
    XDG_STATE_HOME: resolve(directory, "xdg-state"),
  };
  if (trust === undefined) return environment;
  try {
    assert.equal(endpoint, `https://${syntheticWorkersHostname}`);
    const original = nativeFixtureTrust.get(trust);
    assert.ok(original);
    const now = Date.now();
    assert.ok(original.validFrom <= now && now < original.validTo);
    const { pem } = readFixtureCA(original.directory, original.path, original);
    assert.equal(fingerprint(pem), original.pemSha256);
    return { ...environment, NODE_EXTRA_CA_CERTS: original.path };
  } catch {
    throw new Error("Selection native fixture trust refused");
  }
}

/** Disposable synthetic loopback identity. No system trust, real key, auth file
 * or certificate-ignore setting is read or changed. */
export async function fixtureTLS(
  mode: "loopback" | "synthetic-workers-origin" = "loopback",
  server?: Server,
): Promise<FixtureTLS> {
  assert.ok(mode === "loopback" || mode === "synthetic-workers-origin");
  assert.ok(server === undefined || mode === "synthetic-workers-origin");
  const directory = await realpath(await mkdtemp(resolve(tmpdir(), "fortipi-evidence-tls-")));
  await chmod(directory, 0o700);
  const ca = resolve(directory, "ca.pem"),
    caKey = resolve(directory, "ca.key"),
    key = resolve(directory, "leaf.key"),
    cert = resolve(directory, "leaf.pem");
  const execute = promisify(execFile);
  const configuration = resolve(directory, "openssl.cnf");
  await writeFile(configuration, "openssl_conf = initialization\n[initialization]\n", {
    flag: "wx",
    mode: 0o600,
  });
  const env = {
    PATH: process.env.PATH,
    LANG: "C",
    OPENSSL_CONF: configuration,
    RANDFILE: resolve(directory, "random-state"),
    ...(process.platform === "win32" ? { SystemRoot: process.env.SystemRoot } : {}),
  };
  const tool = async (...args: string[]) =>
    execute("openssl", args, {
      cwd: directory,
      env,
      timeout: 20000,
      maxBuffer: 32768,
      windowsHide: true,
    });
  try {
    const openssl = (await tool("version")).stdout.trim();
    await tool(
      "req",
      "-x509",
      "-newkey",
      "rsa:2048",
      "-nodes",
      "-sha256",
      "-days",
      "1",
      "-addext",
      "basicConstraints=critical,CA:TRUE",
      "-addext",
      "keyUsage=critical,keyCertSign,cRLSign",
      "-subj",
      "/CN=FortiPi disposable fixture CA",
      "-keyout",
      caKey,
      "-out",
      ca,
    );
    await tool(
      "req",
      "-new",
      "-newkey",
      "rsa:2048",
      "-nodes",
      "-sha256",
      "-subj",
      "/CN=127.0.0.1",
      "-keyout",
      key,
      "-out",
      "leaf.csr",
    );
    const names = `IP:127.0.0.1,DNS:localhost${mode === "synthetic-workers-origin" ? `,DNS:${syntheticWorkersHostname}` : ""}`;
    await writeFile(
      resolve(directory, "leaf.ext"),
      `basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=${names}\n`,
      { flag: "wx", mode: 0o600 },
    );
    await tool(
      "x509",
      "-req",
      "-in",
      "leaf.csr",
      "-CA",
      ca,
      "-CAkey",
      caKey,
      "-set_serial",
      "1010",
      "-days",
      "1",
      "-sha256",
      "-extfile",
      "leaf.ext",
      "-out",
      cert,
    );
    await chmod(caKey, 0o600);
    await chmod(key, 0o600);
    const synthetic = mode === "synthetic-workers-origin";
    const identity = await verifyFixtureIdentity({ directory, ca, key, cert }, synthetic, server);
    const fixture = { directory, ca, key, cert, leafSpki: identity.leafSpki, openssl };
    if (!synthetic || !constants.O_NOFOLLOW || !constants.O_NONBLOCK) return fixture;
    return {
      ...fixture,
      nativeStartupTrust: bindNativeFixtureTrust(directory, ca, identity.caSha256),
    };
  } catch {
    await rm(directory, { recursive: true, force: true });
    throw new Error("Disposable loopback TLS identity generation failed");
  }
}
type FixtureFiles = Pick<FixtureTLS, "directory" | "ca" | "key" | "cert">;
export function verifyFixtureTLS(input: FixtureFiles) {
  return verifyFixtureIdentity(input);
}

async function verifyFixtureIdentity(input: FixtureFiles, synthetic = false, server?: Server) {
  const ca = new X509Certificate(await readFile(input.ca));
  const certificate = await readFile(input.cert);
  const leaf = new X509Certificate(certificate);
  assert.equal(ca.ca, true);
  assert.equal(leaf.ca, false);
  assert.ok(ca.verify(ca.publicKey));
  assert.ok(leaf.checkIssued(ca) && leaf.verify(ca.publicKey));
  assert.equal(leaf.checkIP("127.0.0.1"), "127.0.0.1");
  assert.equal(leaf.checkHost("localhost"), "localhost");
  if (synthetic)
    assert.equal(
      leaf.checkHost(syntheticWorkersHostname, { wildcards: false, subject: "never" }),
      syntheticWorkersHostname,
    );
  for (const cert of [ca, leaf]) {
    assert.ok(Date.parse(cert.validFrom) <= Date.now() && Date.parse(cert.validTo) > Date.now());
    assert.ok(Date.parse(cert.validTo) - Date.parse(cert.validFrom) <= 2 * 86400000);
  }
  const spki = leaf.publicKey.export({ type: "spki", format: "der" });
  const key = await readFile(input.key);
  assert.deepEqual(
    createPublicKey(createPrivateKey(key)).export({
      type: "spki",
      format: "der",
    }),
    spki,
  );
  if (server) {
    assert.ok(!server.listening);
    server.setSecureContext({ key, cert: certificate });
  }
  return {
    leafSpki: createHash("sha256").update(spki).digest("base64"),
    leafSha256: createHash("sha256").update(leaf.raw).digest("hex"),
    caSha256: createHash("sha256").update(ca.raw).digest("hex"),
  };
}
