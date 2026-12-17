import { DurableObject } from "cloudflare:workers";
import type { Env } from "../boundary/env.js";

/** Inert handler for the preserved pre-v0.1 control namespace. */
export class RetiredControlPlane extends DurableObject<Env> {
  async fetch(): Promise<Response> {
    return new Response(null, { status: 410 });
  }

  async alarm(): Promise<void> {}

  webSocketMessage(socket: WebSocket): void {
    socket.close(1012, "Control namespace retired");
  }

  webSocketClose(): void {}

  webSocketError(socket: WebSocket): void {
    socket.close(1012, "Control namespace retired");
  }
}
