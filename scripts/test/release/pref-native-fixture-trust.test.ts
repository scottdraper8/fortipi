import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { X509Certificate } from "node:crypto";
import { once } from "node:events";
import { constants } from "node:fs";
import {
  appendFile,
  link,
  readFile,
  rename,
  rm,
  symlink,
  unlink,
  writeFile,
} from "node:fs/promises";
import { createServer } from "node:https";
import { resolve } from "node:path";
import { test } from "node:test";
import type { TLSSocket } from "node:tls";
import { promisify } from "node:util";
import {
  fixtureTLS,
  type NativeFixtureTrust,
  selectionNativeChildEnvironment,
  syntheticWorkersHostname,
} from "../../../tests/clients/fixture-tls.ts";

const execute = promisify(execFile);
const origin = `https://${syntheticWorkersHostname}`;
const refusal = { message: "Selection native fixture trust refused" };
const probe = `
  const { get } = require('node:https');
  const [port, servername] = process.argv.slice(1);
  get({
    hostname: '127.0.0.1', port: Number(port), servername, path: '/fixture',
    headers: { host: servername }, agent: false, rejectUnauthorized: true,
    signal: AbortSignal.timeout(3000),
  }, (response) => {
    response.resume();
    response.once('end', () => process.stdout.write(String(response.statusCode)));
  }).once('error', (error) => process.stdout.write(error.code ?? 'unexpected-error'));
`;

test("selection child accepts only the original synthetic fixture CA at startup", {
  skip: !constants.O_NOFOLLOW || !constants.O_NONBLOCK,
  timeout: 60_000,
}, async (t) => {
  let requests = 0;
  const server = createServer((request, response) => {
    requests++;
    const matches =
      (request.socket as TLSSocket).servername === syntheticWorkersHostname &&
      request.headers.host === syntheticWorkersHostname &&
      request.headers.authorization === undefined &&
      request.url === "/fixture" &&
      request.method === "GET";
    response.writeHead(matches ? 204 : 400).end();
  });
  const fixture = await fixtureTLS("synthetic-workers-origin", server);
  t.after(() => rm(fixture.directory, { force: true, recursive: true }));
  const trust = fixture.nativeStartupTrust;
  assert.ok(trust);
  const foreign = await fixtureTLS();
  t.after(() => rm(foreign.directory, { force: true, recursive: true }));
  assert.equal(foreign.nativeStartupTrust, undefined);
  const environment = (endpoint: string, authority?: NativeFixtureTrust) =>
    selectionNativeChildEnvironment(fixture.directory, endpoint, authority);

  for (const endpoint of [
    "https://example.invalid",
    `http://${syntheticWorkersHostname}`,
    `${origin}:443`,
    `${origin}:8443`,
    `${origin}/`,
    `${origin}?fixture`,
    `https://user@${syntheticWorkersHostname}`,
  ])
    assert.throws(() => environment(endpoint, trust), refusal);
  assert.throws(() => environment(origin, { ...trust }), refusal);
  assert.throws(() => environment(origin, foreign as unknown as NativeFixtureTrust), refusal);

  const expected = {
    PATH: process.env.PATH,
    LANG: "C.UTF-8",
    XDG_STATE_HOME: resolve(fixture.directory, "xdg-state"),
  };
  const previous = process.env.NODE_EXTRA_CA_CERTS;
  let baseline: NodeJS.ProcessEnv;
  let trusted: NodeJS.ProcessEnv;
  try {
    process.env.NODE_EXTRA_CA_CERTS = fixture.ca;
    assert.deepEqual(environment("https://example.invalid"), expected);
    baseline = environment(origin);
    assert.deepEqual(baseline, expected);
    assert.equal(process.env.NODE_EXTRA_CA_CERTS, fixture.ca);
    process.env.NODE_EXTRA_CA_CERTS = foreign.ca;
    trusted = environment(origin, trust);
    assert.deepEqual(trusted, { ...expected, NODE_EXTRA_CA_CERTS: fixture.ca });
    assert.equal(process.env.NODE_EXTRA_CA_CERTS, foreign.ca);
  } finally {
    if (previous === undefined) delete process.env.NODE_EXTRA_CA_CERTS;
    else process.env.NODE_EXTRA_CA_CERTS = previous;
  }

  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  try {
    const address = server.address();
    assert.ok(address && typeof address !== "string" && address.address === "127.0.0.1");
    const request = async (env: NodeJS.ProcessEnv, name = syntheticWorkersHostname) => {
      const { stdout, stderr } = await execute(
        process.execPath,
        ["-e", probe, String(address.port), name],
        { env, cwd: fixture.directory, timeout: 5000, maxBuffer: 4096 },
      );
      assert.equal(stderr, "");
      return stdout;
    };
    assert.match(
      await request(baseline),
      /^(UNABLE_TO_VERIFY_LEAF_SIGNATURE|UNABLE_TO_GET_ISSUER_CERT_LOCALLY|SELF_SIGNED_CERT_IN_CHAIN)$/,
    );
    assert.equal(await request(trusted, "wrong.example.invalid"), "ERR_TLS_CERT_ALTNAME_INVALID");
    assert.equal(requests, 0);
    assert.equal(await request(trusted), "204");
    assert.equal(requests, 1);
  } finally {
    const closed = once(server, "close");
    server.close();
    server.closeAllConnections();
    await closed;
  }

  const original = await readFile(fixture.ca);
  t.mock.timers.enable({ apis: ["Date"], now: Date.parse(new X509Certificate(original).validTo) });
  try {
    assert.throws(() => environment(origin, trust), refusal);
  } finally {
    t.mock.timers.reset();
  }
  const alias = resolve(fixture.directory, "ca-alias.pem");
  await link(fixture.ca, alias);
  assert.throws(() => environment(origin, trust), refusal);
  await unlink(alias);
  assert.equal(original.at(-1), 0x0a);
  const changedPem = Buffer.from(original);
  changedPem[changedPem.length - 1] = 0x20;
  await writeFile(fixture.ca, changedPem);
  assert.throws(() => environment(origin, trust), refusal);
  await writeFile(fixture.ca, original);
  assert.deepEqual(environment(origin, trust), trusted);
  await appendFile(fixture.ca, await readFile(foreign.ca));
  assert.throws(() => environment(origin, trust), refusal);
  await writeFile(fixture.ca, original);
  const retired = resolve(fixture.directory, "retired-ca.pem");
  await rename(fixture.ca, retired);
  assert.throws(() => environment(origin, trust), refusal);
  await symlink(retired, fixture.ca);
  assert.throws(() => environment(origin, trust), refusal);
  await unlink(fixture.ca);
  await writeFile(fixture.ca, original, { flag: "wx" });
  assert.throws(() => environment(origin, trust), refusal);
});
