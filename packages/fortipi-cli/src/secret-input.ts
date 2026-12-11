import type { Readable } from "node:stream";
import { CliError } from "./errors.js";

const MAX_SECRET_INPUT_BYTES = 16384;

function isTrimWhitespace(codePoint: number): boolean {
  return (
    (codePoint >= 0x0009 && codePoint <= 0x000d) ||
    codePoint === 0x0020 ||
    codePoint === 0x00a0 ||
    codePoint === 0x1680 ||
    (codePoint >= 0x2000 && codePoint <= 0x200a) ||
    codePoint === 0x2028 ||
    codePoint === 0x2029 ||
    codePoint === 0x202f ||
    codePoint === 0x205f ||
    codePoint === 0x3000 ||
    codePoint === 0xfeff
  );
}

function containsNonWhitespace(bytes: Buffer, length: number): boolean | null {
  let content = false;
  for (let index = 0; index < length; ) {
    const first = bytes[index] ?? 0;
    let codePoint: number;
    let width: number;
    if (first <= 0x7f) {
      codePoint = first;
      width = 1;
    } else if (first >= 0xc2 && first <= 0xdf) {
      const second = bytes[index + 1];
      if (second === undefined || (second & 0xc0) !== 0x80) return null;
      codePoint = ((first & 0x1f) << 6) | (second & 0x3f);
      width = 2;
    } else if (first >= 0xe0 && first <= 0xef) {
      const second = bytes[index + 1];
      const third = bytes[index + 2];
      if (
        second === undefined ||
        third === undefined ||
        (second & 0xc0) !== 0x80 ||
        (third & 0xc0) !== 0x80 ||
        (first === 0xe0 && second < 0xa0) ||
        (first === 0xed && second >= 0xa0)
      )
        return null;
      codePoint = ((first & 0x0f) << 12) | ((second & 0x3f) << 6) | (third & 0x3f);
      width = 3;
    } else if (first >= 0xf0 && first <= 0xf4) {
      const second = bytes[index + 1];
      const third = bytes[index + 2];
      const fourth = bytes[index + 3];
      if (
        second === undefined ||
        third === undefined ||
        fourth === undefined ||
        (second & 0xc0) !== 0x80 ||
        (third & 0xc0) !== 0x80 ||
        (fourth & 0xc0) !== 0x80 ||
        (first === 0xf0 && second < 0x90) ||
        (first === 0xf4 && second >= 0x90)
      )
        return null;
      codePoint =
        ((first & 0x07) << 18) | ((second & 0x3f) << 12) | ((third & 0x3f) << 6) | (fourth & 0x3f);
      width = 4;
    } else {
      return null;
    }
    if (!isTrimWhitespace(codePoint)) content = true;
    index += width;
  }
  return content;
}

export function readSecretInput(
  stream: Readable,
  signal: AbortSignal,
  timeoutMs: number,
): Promise<Buffer> {
  const timeoutSignal = AbortSignal.timeout(timeoutMs);
  const combinedSignal = AbortSignal.any([signal, timeoutSignal]);
  return new Promise((resolve, reject) => {
    const bytes = Buffer.alloc(MAX_SECRET_INPUT_BYTES);
    let length = 0;
    let settled = false;

    const cleanup = () => {
      stream.removeListener("data", onData);
      stream.removeListener("end", onEnd);
      stream.removeListener("error", onError);
      stream.removeListener("close", onClose);
      combinedSignal.removeEventListener("abort", onAbort);
    };
    const fail = (error: CliError) => {
      if (settled) return;
      settled = true;
      cleanup();
      bytes.fill(0);
      if (!stream.destroyed) stream.pause();
      reject(error);
    };
    const onData = (chunk: unknown) => {
      try {
        if (typeof chunk === "string") {
          const size = Buffer.byteLength(chunk);
          if (size > bytes.length - length) {
            fail(new CliError("secret_input_too_large", 3));
            return;
          }
          length += bytes.write(chunk, length, size, "utf8");
          return;
        }
        if (!Buffer.isBuffer(chunk) || chunk.length > bytes.length - length) {
          fail(
            new CliError(
              Buffer.isBuffer(chunk) ? "secret_input_too_large" : "secret_input_invalid",
              3,
            ),
          );
          return;
        }
        chunk.copy(bytes, length);
        length += chunk.length;
      } catch {
        fail(new CliError("secret_input_invalid", 3));
      }
    };
    const onEnd = () => {
      if (settled) return;
      const content = containsNonWhitespace(bytes, length);
      if (content === null) {
        fail(new CliError("secret_input_invalid", 3));
        return;
      }
      if (!content) {
        fail(new CliError("secret_input_empty", 3));
        return;
      }
      settled = true;
      cleanup();
      resolve(bytes.subarray(0, length));
    };
    const onError = () => fail(new CliError("secret_input_read_failed", 3));
    const onClose = () => {
      if (stream.readableEnded) onEnd();
      else fail(new CliError("secret_input_read_failed", 3));
    };
    const onAbort = () =>
      fail(
        new CliError(
          signal.aborted ? "cancelled" : "secret_input_timed_out",
          signal.aborted ? 130 : 3,
        ),
      );

    stream.once("end", onEnd);
    stream.once("error", onError);
    stream.once("close", onClose);
    combinedSignal.addEventListener("abort", onAbort, { once: true });
    if (combinedSignal.aborted) {
      onAbort();
      return;
    }
    if (stream.readableEnded) {
      onEnd();
      return;
    }
    if (stream.destroyed) {
      onClose();
      return;
    }
    stream.on("data", onData);
  });
}
