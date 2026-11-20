/**
 * Pure helpers for the Streamable HTTP transport's access control. Kept out of
 * http.ts (which boots a listener on import) so they can be unit-tested.
 *
 * The hosted /mcp endpoint is a proxy to infraweaver Cloud under this server's
 * single org token, shared across every session. If it binds a non-loopback
 * interface, anyone who can reach the port would otherwise get that proxy for
 * free — so a non-loopback bind REQUIRES a bearer token and an origin allow-list.
 */

import { timingSafeEqual } from "node:crypto";
import { isIP } from "node:net";

/** A bearer token shorter than this is guessable; required whenever /mcp is exposed. */
export const MIN_EXPOSED_TOKEN_LENGTH = 32;

/**
 * Is `addr` a loopback bind — i.e. the server is reachable only from the same
 * host? Loopback binds are safe to run without auth; anything else exposes the
 * shared org token to the network.
 */
export function isLoopbackBind(addr: string): boolean {
  const a = addr.trim().toLowerCase().replace(/^\[(.*)\]$/, "$1");
  if (a === "localhost" || a === "::1") return true;
  // 127.0.0.0/8 is entirely loopback, but only as a real IPv4 literal: a HOSTNAME
  // that merely begins "127." ("127.evil.example") resolves wherever its owner says.
  if (isIP(a) === 4) return a.startsWith("127.");
  // An IPv4-mapped IPv6 loopback ("::ffff:127.0.0.1").
  const mapped = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(a);
  return mapped?.[1] !== undefined && isIP(mapped[1]) === 4 && mapped[1].startsWith("127.");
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
 * Refuse to expose the server without auth and an origin allow-list. Throws when
 * `bindAddress` is non-loopback and either no `authToken` is configured — the
 * combination that turns /mcp into an open proxy — or no `allowedOrigins` are, so
 * a browser page on any origin could drive an exposed server. Returns silently
 * otherwise.
 */
export function assertBindIsSafe(
  bindAddress: string,
  authToken: string | null,
  allowedOrigins: readonly string[],
): void {
  if (isLoopbackBind(bindAddress)) return;
  if (authToken && authToken.length < MIN_EXPOSED_TOKEN_LENGTH) {
    throw new Error(
      `Refusing to start: INFRAWEAVER_MCP_AUTH_TOKEN is ${authToken.length} characters; ` +
        `a token that exposes /mcp off loopback must be at least ${MIN_EXPOSED_TOKEN_LENGTH} ` +
        "(for example `openssl rand -hex 32`).",
    );
  }
  if (!authToken) {
    throw new Error(
      `Refusing to start: INFRAWEAVER_MCP_BIND_ADDRESS="${bindAddress}" is not loopback but ` +
        "INFRAWEAVER_MCP_AUTH_TOKEN is unset. /mcp would be an open proxy to infraweaver Cloud " +
        "under this server's org token. Set a bearer token to expose it, or bind 127.0.0.1.",
    );
  }
  if (allowedOrigins.length === 0) {
    throw new Error(
      `Refusing to start: INFRAWEAVER_MCP_BIND_ADDRESS="${bindAddress}" is not loopback but ` +
        "INFRAWEAVER_MCP_ALLOWED_ORIGINS is unset. Name the browser origins allowed to call /mcp " +
        "(comma-separated, e.g. https://ide.example.com), or bind 127.0.0.1.",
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
  // The scheme name is case-insensitive (RFC 7235); the token is not.
  const match = /^bearer +(\S.*)$/i.exec(authorization);
  if (!match?.[1]) return false;
  const presented = Buffer.from(match[1]);
  const secret = Buffer.from(expected);
  if (presented.length !== secret.length) return false;
  return timingSafeEqual(presented, secret);
}
