import { DurableObject } from "cloudflare:workers";
import type { Env } from "../boundary/env.js";

class RetiredControlPlaneHandler extends DurableObject<Env> {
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

/** Inert handler for the preserved pre-v0.1 control namespace. */
export class RetiredControlPlane extends RetiredControlPlaneHandler {}

/** Inert handler for the preserved v0.1 preview control namespace. */
export class RetiredControlPlanePreview extends RetiredControlPlaneHandler {}
