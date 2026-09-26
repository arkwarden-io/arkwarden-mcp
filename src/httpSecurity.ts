/**
 * Pure helpers for the Streamable HTTP transport's access control. Kept out of
 * http.ts (which boots a listener on import) so they can be unit-tested.
 *
 * The hosted /mcp endpoint is a proxy to infraweaver Cloud under this server's
 * single org token, shared across every session. If it binds a non-loopback
 * interface, anyone who can reach the port would otherwise get that proxy for
 * free — so a non-loopback bind REQUIRES a bearer token.
 */

import { timingSafeEqual } from "node:crypto";

/**
 * Is `addr` a loopback bind — i.e. the server is reachable only from the same
 * host? Loopback binds are safe to run without auth; anything else exposes the
 * shared org token to the network.
 */
export function isLoopbackBind(addr: string): boolean {
  const a = addr.trim().toLowerCase();
  // 127.0.0.0/8 is entirely loopback; ::1 is its IPv6 counterpart; "localhost"
  // resolves to one of them. 0.0.0.0 / :: (all interfaces) are NOT loopback.
  return a === "localhost" || a === "::1" || a.startsWith("127.");
}

/**
 * Reduce a Host allow-list entry to the bare hostname the SDK compares. The SDK
 * reads a request's Host header as `new URL("http://" + host).hostname` — port
 * dropped, lowercased, IPv6 kept in brackets — so an entry written the older
 * `host:port` way (`mcp.example.com:3010`) never matched and 403'd every
 * request. Running the entry through the same parser gives the same spelling.
 */
export function allowedHostname(entry: string): string {
  const e = entry.trim();
  // A bare IPv6 literal (`::1`) is not a valid URL authority; bracket it first.
  const authority =
    !e.startsWith("[") && e.indexOf(":") !== e.lastIndexOf(":") ? `[${e}]` : e;
  try {
    return new URL(`http://${authority}`).hostname;
  } catch {
    // Unparseable: kept as written, so it matches nothing — fails closed.
    return e.toLowerCase();
  }
}

/**
 * Refuse to expose the server without auth. Throws when `bindAddress` is
 * non-loopback and no `authToken` is configured — the one combination that
 * turns /mcp into an open proxy. Returns silently otherwise.
 */
export function assertBindIsSafe(
  bindAddress: string,
  authToken: string | null,
): void {
  if (!isLoopbackBind(bindAddress) && !authToken) {
    throw new Error(
      `Refusing to start: INFRAWEAVER_MCP_BIND_ADDRESS="${bindAddress}" is not loopback but ` +
        "INFRAWEAVER_MCP_AUTH_TOKEN is unset. /mcp would be an open proxy to infraweaver Cloud " +
        "under this server's org token. Set a bearer token to expose it, or bind 127.0.0.1.",
    );
  }
}

/**
 * Constant-time bearer check: true iff `authorization` is exactly
 * `Bearer <expected>`. A length mismatch short-circuits to false (timingSafeEqual
 * throws on unequal lengths); the length is already implied by the scheme, so this
 * leaks nothing an attacker couldn't infer from the header shape.
 */
export function bearerMatches(
  authorization: string | undefined,
  expected: string,
): boolean {
  if (!authorization) return false;
  const prefix = "Bearer ";
  if (!authorization.startsWith(prefix)) return false;
  const presented = Buffer.from(authorization.slice(prefix.length));
  const secret = Buffer.from(expected);
  if (presented.length !== secret.length) return false;
  return timingSafeEqual(presented, secret);
}
