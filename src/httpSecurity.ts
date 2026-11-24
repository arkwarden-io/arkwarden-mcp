/**
 * Pure helpers for the Streamable HTTP transport's access control. Kept out of
 * http.ts (which boots a listener on import) so they can be unit-tested.
 *
 * The hosted /mcp endpoint forwards each caller's own infraweaver token (sent as
 * the bearer) to infraweaver Cloud; it holds no token of its own, so a caller
 * without one is refused and there is nothing for an exposed port to lend out. A
 * non-loopback bind still REQUIRES an origin allow-list.
 */

import { isIP } from "node:net";

/**
 * Is `addr` a loopback bind — i.e. the server is reachable only from the same
 * host? Anything else is reachable from the network, which is what the origin
 * allow-list is required for.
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
 * Refuse to expose the server without an origin allow-list. Throws when
 * `bindAddress` is non-loopback and no `allowedOrigins` are configured, so a
 * browser page on any origin could drive an exposed server. Returns silently
 * otherwise.
 *
 * There is no token to require here: every /mcp request must carry the caller's own
 * infraweaver token, which is what the Cloud is then asked with, so the endpoint is
 * never a proxy under a token of the server's.
 */
export function assertBindIsSafe(
  bindAddress: string,
  allowedOrigins: readonly string[],
): void {
  if (isLoopbackBind(bindAddress)) return;
  if (allowedOrigins.length === 0) {
    throw new Error(
      `Refusing to start: INFRAWEAVER_MCP_BIND_ADDRESS="${bindAddress}" is not loopback but ` +
        "INFRAWEAVER_MCP_ALLOWED_ORIGINS is unset. Name the browser origins allowed to call /mcp " +
        "(comma-separated, e.g. https://ide.example.com), or bind 127.0.0.1.",
    );
  }
}

/**
 * Off loopback the server must be told how many reverse proxies are in front of it, in
 * `INFRAWEAVER_MCP_TRUSTED_PROXY_HOPS`, even when the answer is 0. Unset, the per-address
 * limits count the connection's own address, and behind a platform proxy or load balancer
 * that is the proxy's: every caller shares one bucket (30 new token checks a minute and a
 * quarter of the check slots for the whole deployment), so one anonymous client posting
 * made-up tokens locks everyone out. No default is right for every platform, so an unset
 * value is refused rather than guessed. 0 is allowed only when written down.
 */
export function assertTrustedProxyHopsSet(
  bindAddress: string,
  rawHops: string | undefined,
): void {
  if (isLoopbackBind(bindAddress)) return;
  if ((rawHops?.trim() ?? "") !== "") return;
  throw new Error(
    `Refusing to start: INFRAWEAVER_MCP_BIND_ADDRESS="${bindAddress}" is not loopback but ` +
      "INFRAWEAVER_MCP_TRUSTED_PROXY_HOPS is unset. Set it to the number of reverse proxies in " +
      "front of this server (1 behind a single platform proxy such as Railway), or to 0 if clients " +
      "connect directly. Left out, every caller behind a proxy would share one rate-limit bucket.",
  );
}

/**
 * What an infraweaver token looks like: the `iwvr_` prefix and a URL-safe body. It is
 * checked before the token is forwarded anywhere, so a header that is not one (an
 * injected line break, a space, an unrelated credential) never reaches the Cloud and
 * never becomes part of a cache key or a log line.
 */
const TOKEN_SHAPE = /^iwvr_[A-Za-z0-9_-]{8,256}$/;

/**
 * The caller's own infraweaver token from an `Authorization` header, or null when the
 * header is absent, is not a Bearer credential, or carries something that is not shaped
 * like a token. The scheme name is case-insensitive (RFC 7235); the token is not.
 */
export function bearerToken(authorization: string | undefined): string | null {
  if (!authorization) return null;
  const match = /^bearer +(\S+)$/i.exec(authorization);
  const token = match?.[1];
  return token !== undefined && TOKEN_SHAPE.test(token) ? token : null;
}

/** The most proxies in front of the server that the setting may name. */
const MAX_TRUSTED_PROXY_HOPS = 10;

/**
 * `INFRAWEAVER_MCP_TRUSTED_PROXY_HOPS`: how many reverse proxies sit in front of the
 * server, as a whole number from 0 to `MAX_TRUSTED_PROXY_HOPS`. Unset or empty is 0: no
 * forwarded header is read (off loopback {@link assertTrustedProxyHopsSet} refuses unset first). Anything else throws, so a typo fails at start-up instead of
 * quietly trusting (or ignoring) the header.
 */
export function parseTrustedProxyHops(raw: string | undefined): number {
  const text = raw?.trim() ?? "";
  if (text === "") return 0;
  const hops = /^\d{1,3}$/.test(text) ? Number(text) : Number.NaN;
  if (!Number.isInteger(hops) || hops > MAX_TRUSTED_PROXY_HOPS) {
    throw new Error(
      `INFRAWEAVER_MCP_TRUSTED_PROXY_HOPS must be a whole number from 0 to ${MAX_TRUSTED_PROXY_HOPS} ` +
        `(the number of reverse proxies in front of this server); got "${text.slice(0, 40)}".`,
    );
  }
  return hops;
}

/**
 * The address a request's per-address limits are counted against. With no trusted proxy
 * it is the socket's own. With `trustedProxyHops` = N it is the Nth entry from the RIGHT of
 * `X-Forwarded-For`: the address the closest trusted proxy saw connect to it. Entries to
 * its left were supplied by the client or an earlier hop and can say anything, so the
 * leftmost entry is never used. A header with fewer than N entries, or an entry that is not
 * an IP address, falls back to the socket's address.
 */
export function clientAddress(
  socketAddress: string | undefined,
  forwardedFor: string | string[] | undefined,
  trustedProxyHops: number,
): string {
  const fallback = socketAddress ?? "";
  if (trustedProxyHops <= 0 || forwardedFor === undefined) return fallback;
  const header = Array.isArray(forwardedFor) ? forwardedFor.join(",") : forwardedFor;
  const entries = header.split(",").map((entry) => entry.trim());
  const entry = entries[entries.length - trustedProxyHops];
  return entry !== undefined && isIP(entry) !== 0 ? entry : fallback;
}
