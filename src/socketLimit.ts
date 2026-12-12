/**
 * A cap on the sockets one network address may hold open, counted before any request on
 * them is read. `maxConnections` bounds the whole server, so without this one host could
 * open every connection with half-sent headers and leave none for other callers, `/healthz`
 * included. Behind a reverse proxy every socket comes from the proxy, so the caller only
 * applies this when no proxy is trusted.
 */

import type { Server, Socket } from "node:net";
import { addressKey } from "./tokenCheck.js";

/** Close any socket that would take its address (an IPv6 one by its /64) past `maxPerAddress`. */
export function limitSocketsPerAddress(server: Server, maxPerAddress: number): void {
  const open = new Map<string, number>();
  server.on("connection", (socket: Socket) => {
    const key = addressKey(socket.remoteAddress);
    const held = open.get(key) ?? 0;
    if (held >= maxPerAddress) {
      socket.destroy();
      return;
    }
    open.set(key, held + 1);
    socket.once("close", () => {
      const left = (open.get(key) ?? 1) - 1;
      if (left > 0) open.set(key, left);
      else open.delete(key);
    });
  });
}
