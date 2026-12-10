import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { connect, type TLSSocket } from "node:tls";

const maximumHandshakeBytes = 16_384;
const maximumFrameBytes = 4096;

function headerMap(lines: string[]): Map<string, string[]> {
  const result = new Map<string, string[]>();
  for (const line of lines) {
    const separator = line.indexOf(":");
    assert.ok(separator > 0, "Malformed WebSocket handshake header");
    const name = line.slice(0, separator).trim().toLowerCase();
    const value = line.slice(separator + 1).trim();
    const values = result.get(name) ?? [];
    values.push(value);
    result.set(name, values);
  }
  return result;
}

function frame(bytes: Buffer): { opcode: number; payload: Buffer; consumed: number } | undefined {
  if (bytes.length < 2) return;
  const first = bytes.readUInt8(0);
  const second = bytes.readUInt8(1);
  const opcode = first & 0x0f;
  const control = opcode >= 0x08;
  assert.equal(first & 0x70, 0, "Server frame set an RSV bit");
  assert.equal(second & 0x80, 0, "Server frame must not be masked");
  if (control) {
    assert.notEqual(first & 0x80, 0, "Server sent a fragmented control frame");
    assert.ok((second & 0x7f) <= 125, "Server control frame exceeded 125 bytes");
  }
  let length = second & 0x7f;
  let offset = 2;
  if (length === 126) {
    if (bytes.length < 4) return;
    length = bytes.readUInt16BE(2);
    offset = 4;
  } else if (length === 127) {
    assert.fail("Security probe received an oversized WebSocket frame");
  }
  assert.ok(length <= maximumFrameBytes, "Security probe frame exceeded its bound");
  if (bytes.length < offset + length) return;
  return {
    opcode,
    payload: bytes.subarray(offset, offset + length),
    consumed: offset + length,
  };
}

async function open(
  endpoint: string,
  ticket: string,
): Promise<{
  socket: TLSSocket;
  buffered: Buffer;
  status: number;
  headers: Map<string, string[]>;
}> {
  const url = new URL(endpoint);
  assert.equal(url.protocol, "https:");
  const key = randomBytes(16).toString("base64");
  const path = new URL("/v1/stream", url);
  path.searchParams.set("ticket", ticket);
  const socket = connect({
    host: url.hostname,
    port: Number(url.port || 443),
    servername: url.hostname,
    ALPNProtocols: ["http/1.1"],
  });
  let response: Buffer;
  try {
    response = await new Promise<Buffer>((resolve, reject) => {
      let bytes = Buffer.alloc(0);
      const timer = setTimeout(
        () => reject(new Error("WebSocket security handshake timed out")),
        10_000,
      );
      const fail = (error: unknown) => {
        clearTimeout(timer);
        reject(error);
      };
      socket.once("error", fail);
      socket.once("secureConnect", () => {
        try {
          assert.equal(socket.alpnProtocol || "http/1.1", "http/1.1");
          socket.write(
            [
              `GET ${path.pathname}${path.search} HTTP/1.1`,
              `Host: ${url.host}`,
              "Upgrade: websocket",
              "Connection: Upgrade",
              `Sec-WebSocket-Key: ${key}`,
              "Sec-WebSocket-Version: 13",
              "Sec-WebSocket-Extensions: permessage-deflate",
              "\r\n",
            ].join("\r\n"),
          );
        } catch (error) {
          fail(error);
        }
      });
      socket.on("data", (chunk) => {
        bytes = Buffer.concat([bytes, Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)]);
        if (bytes.length > maximumHandshakeBytes) {
          fail(new Error("WebSocket security handshake exceeded its bound"));
          return;
        }
        if (bytes.indexOf("\r\n\r\n") >= 0) {
          clearTimeout(timer);
          socket.removeListener("error", fail);
          socket.removeAllListeners("data");
          resolve(bytes);
        }
      });
    });
  } catch (error) {
    socket.destroy();
    throw error;
  }
  try {
    const boundary = response.indexOf("\r\n\r\n");
    assert.ok(boundary >= 0);
    const lines = response.subarray(0, boundary).toString("latin1").split("\r\n");
    const statusLine = lines.shift();
    assert.match(statusLine ?? "", /^HTTP\/1\.1 \d{3}(?: |$)/);
    const status = Number(statusLine?.slice(9, 12));
    const headers = headerMap(lines);
    const expectedAccept = createHash("sha1")
      .update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
      .digest("base64");
    assert.equal(status, 101);
    assert.deepEqual(headers.get("upgrade"), ["websocket"]);
    assert.ok(headers.get("connection")?.some((value) => /(^|,)\s*upgrade\s*(,|$)/i.test(value)));
    assert.deepEqual(headers.get("sec-websocket-accept"), [expectedAccept]);
    return { socket, buffered: response.subarray(boundary + 4), status, headers };
  } catch (error) {
    socket.destroy();
    throw error;
  }
}

function maskedControlFrame(opcode: number, payload: Buffer): Buffer {
  assert.ok(opcode >= 0x08 && opcode <= 0x0f);
  assert.ok(payload.length <= 125);
  const mask = randomBytes(4);
  const masked = Buffer.alloc(payload.length);
  for (let index = 0; index < payload.length; index++)
    masked[index] = payload.readUInt8(index) ^ mask.readUInt8(index % mask.length);
  return Buffer.concat([Buffer.from([0x80 | opcode, 0x80 | payload.length]), mask, masked]);
}

async function protocolClose(
  socket: TLSSocket,
  initial: Buffer,
): Promise<{
  closeCode: number;
  pongObserved: boolean;
}> {
  const malformedPing = maskedControlFrame(0x09, Buffer.from([0x41]));
  malformedPing.writeUInt8(malformedPing.readUInt8(0) | 0x40, 0);
  socket.write(malformedPing);
  return new Promise((resolve, reject) => {
    let bytes = initial;
    let pongObserved = false;
    let closeCode: number | undefined;
    let closeAcknowledged = false;
    let settled = false;
    const timer = setTimeout(
      () => finish(new Error("Malformed RSV1 Ping was not rejected and closed")),
      10_000,
    );
    const finish = (error?: unknown) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.removeAllListeners("data");
      socket.removeAllListeners("error");
      socket.removeAllListeners("end");
      socket.removeAllListeners("close");
      if (error) reject(error);
      else {
        assert.ok(closeCode !== undefined, "Connection ended without a protocol close");
        resolve({ closeCode, pongObserved });
      }
    };
    const consume = () => {
      for (;;) {
        const parsed = frame(bytes);
        if (!parsed) return;
        bytes = bytes.subarray(parsed.consumed);
        if (parsed.opcode === 0x0a) {
          pongObserved = true;
          finish(new Error("Malformed RSV1 Ping produced a Pong"));
          return;
        }
        if (parsed.opcode === 0x08) {
          assert.ok(parsed.payload.length >= 2, "Protocol close omitted its status code");
          closeCode = parsed.payload.readUInt16BE(0);
          if (!closeAcknowledged) {
            closeAcknowledged = true;
            socket.write(maskedControlFrame(0x08, parsed.payload.subarray(0, 2)));
          }
        }
      }
    };
    socket.on("data", (chunk) => {
      bytes = Buffer.concat([bytes, Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)]);
      if (bytes.length > maximumFrameBytes) {
        finish(new Error("WebSocket security response exceeded its bound"));
        return;
      }
      try {
        consume();
      } catch (error) {
        finish(error);
      }
    });
    socket.once("error", (error) => finish(error));
    socket.once("end", () => finish());
    socket.once("close", () => finish());
    try {
      consume();
    } catch (error) {
      finish(error);
    }
  });
}

export async function verifyPublicWebSocketSecurity(input: {
  endpoint: string;
  ticket: string;
  candidateSha256: string;
  runtimeConfigSha256: string;
  providerDeploymentId: string;
  logicalApplicationId: string;
}) {
  const opened = await open(input.endpoint, input.ticket);
  try {
    assert.equal(opened.headers.has("sec-websocket-extensions"), false);
    const rejected = await protocolClose(opened.socket, opened.buffered);
    assert.equal(rejected.closeCode, 1002);
    assert.equal(rejected.pongObserved, false);
    return {
      offeredExtension: "permessage-deflate",
      status: opened.status,
      negotiatedExtension: false,
      malformedRsv1PingRejected: true,
      closeCode: rejected.closeCode,
      pongObserved: rejected.pongObserved,
      candidateSha256: input.candidateSha256,
      runtimeConfigSha256: input.runtimeConfigSha256,
      providerDeploymentId: input.providerDeploymentId,
      logicalApplicationId: input.logicalApplicationId,
    };
  } finally {
    opened.socket.destroy();
  }
}
