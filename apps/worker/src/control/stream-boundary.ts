export const agentSessionForwardedHeaders = [
  "Upgrade",
  "Connection",
  "Sec-WebSocket-Key",
  "Sec-WebSocket-Version",
  "Origin",
] as const;

export function agentSessionStreamHeaders(
  request: Request,
  socketEnvelope: string,
  authEnvelope: string,
): { headers: Headers; validUpgrade: boolean; authorityWithinBound: boolean } {
  const headers = new Headers();
  for (const name of agentSessionForwardedHeaders) {
    const value = request.headers.get(name);
    if (value !== null) headers.set(name, value);
  }
  headers.set("X-Fortipi-Socket", socketEnvelope);
  headers.set("X-Fortipi-Context", authEnvelope);
  return {
    headers,
    validUpgrade:
      request.method === "GET" &&
      request.headers.get("Upgrade")?.toLowerCase() === "websocket" &&
      !request.headers.has("Sec-WebSocket-Protocol"),
    authorityWithinBound:
      new TextEncoder().encode(socketEnvelope).length +
        new TextEncoder().encode(authEnvelope).length <=
      65536,
  };
}
