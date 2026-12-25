#!/usr/bin/env node
/**
 * Streamable HTTP entrypoint — a hostable transport for remote or browser-based
 * MCP clients. The application itself lives in `httpApp.ts`; this file resolves
 * its options from the environment, refuses an unsafe bind, and listens.
 *
 * Security posture:
 *   - Every /mcp request must carry the caller's OWN ArkWarden token as the
 *     bearer, and that token is what the Cloud is asked with. The server holds no
 *     token of its own (ARKWARDEN_API_TOKEN is ignored here, and so is the retired
 *     ARKWARDEN_MCP_AUTH_TOKEN), so there is no shared identity to fall back on and
 *     a request without one is refused 401.
 *   - A new token is checked against the Cloud before any body is read or any tool
 *     runs (the answer is cached briefly): one the Cloud does not accept is refused
 *     401, and while the Cloud cannot be asked the request is refused 503. An address
 *     that tries too many new tokens in a minute is refused 429. Nothing,
 *     the token-free tools included, runs for a caller the Cloud has not vouched for.
 *   - Binds 127.0.0.1 by default. Exposing it (ARKWARDEN_MCP_BIND_ADDRESS=0.0.0.0)
 *     REQUIRES an origin allow-list (ARKWARDEN_MCP_ALLOWED_ORIGINS), so an exposed
 *     server names who may call it; the server refuses to boot without one.
 *   - DNS-rebinding protection (Host allow-list) is ON by default so a
 *     malicious web page can't drive a localhost server via a rebound DNS name.
 *     Off loopback, ARKWARDEN_MCP_ALLOWED_HOSTS names the hosts clients dial.
 *   - CORS is OFF on loopback unless an origin allow-list is set — a local IDE
 *     doesn't need cross-origin browser access. Off loopback the list is required.
 *   - New tokens are rate-limited per network address, so a flood of made-up ones
 *     from one address cannot crowd out other callers' real tokens.
 *   - With no trusted proxy, one address may hold only an eighth of the open sockets,
 *     so a host trickling headers cannot take every connection.
 *   - In-flight requests are capped so a flood can't exhaust memory, and one token
 *     may hold only a share of the slots. A request that holds a slot must send its
 *     whole body within ARKWARDEN_MCP_BODY_TIMEOUT_MS (10 s), or it is cut off.
 */

import { bootOrExit } from "./boot.js";
import { loadConfig, parsePositiveInt } from "./config.js";
import { createHttpApp } from "./httpApp.js";
import {
  assertBindIsSafe,
  assertTrustedProxyHopsSet,
  isLoopbackBind,
  parseTrustedProxyHops,
} from "./httpSecurity.js";
import { logger } from "./logger.js";
import { shutdownGracefully } from "./shutdown.js";
import { limitSocketsPerAddress } from "./socketLimit.js";

const config = bootOrExit("invalid configuration", () => loadConfig());
const PORT = parsePositiveInt(process.env.PORT, 3010, "PORT");

/** Interface to bind. Loopback by default; opt into 0.0.0.0 for hosting. */
const BIND_ADDRESS =
  process.env.ARKWARDEN_MCP_BIND_ADDRESS?.trim() || "127.0.0.1";

function csv(raw: string | undefined): string[] {
  return (raw ?? "")
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

const allowedHosts = csv(process.env.ARKWARDEN_MCP_ALLOWED_HOSTS);
const allowedOrigins = csv(process.env.ARKWARDEN_MCP_ALLOWED_ORIGINS);

// A token configured on the server is never used here; say so rather than let an
// operator believe it is. Only the variable NAMES are logged.
for (const name of ["ARKWARDEN_API_TOKEN", "ARKWARDEN_MCP_AUTH_TOKEN"]) {
  if (process.env[name]?.trim()) {
    logger.warn(`${name} is ignored by the HTTP transport: each client sends its own token`);
  }
}

// Fail fast rather than silently exposing the server to the network.
try {
  assertBindIsSafe(BIND_ADDRESS, allowedOrigins);
  assertTrustedProxyHopsSet(BIND_ADDRESS, process.env.ARKWARDEN_MCP_TRUSTED_PROXY_HOPS);
} catch (err) {
  logger.error("unsafe HTTP transport configuration", {
    error: err instanceof Error ? err.message : String(err),
  });
  process.exit(1);
}
const MAX_INFLIGHT = parsePositiveInt(
  process.env.ARKWARDEN_MCP_MAX_INFLIGHT,
  64,
  "ARKWARDEN_MCP_MAX_INFLIGHT",
);
// One token's share of those slots (default a quarter, at least one).
const MAX_INFLIGHT_PER_CLIENT = parsePositiveInt(
  process.env.ARKWARDEN_MCP_MAX_INFLIGHT_PER_CLIENT,
  Math.max(1, Math.ceil(MAX_INFLIGHT / 4)),
  "ARKWARDEN_MCP_MAX_INFLIGHT_PER_CLIENT",
);

// One address's share of those slots, whatever tokens it holds (default half, at least one).
const MAX_INFLIGHT_PER_ADDRESS = parsePositiveInt(
  process.env.ARKWARDEN_MCP_MAX_INFLIGHT_PER_ADDRESS,
  Math.max(1, Math.ceil(MAX_INFLIGHT / 2)),
  "ARKWARDEN_MCP_MAX_INFLIGHT_PER_ADDRESS",
);

// One organisation's share, whatever tokens and addresses it uses (default half, at least one).
const MAX_INFLIGHT_PER_ORGANISATION = parsePositiveInt(
  process.env.ARKWARDEN_MCP_MAX_INFLIGHT_PER_ORGANISATION,
  Math.max(1, Math.ceil(MAX_INFLIGHT / 2)),
  "ARKWARDEN_MCP_MAX_INFLIGHT_PER_ORGANISATION",
);

// Time a request has to send its whole body once it holds a slot (default 10 s).
const BODY_TIMEOUT_MS = parsePositiveInt(
  process.env.ARKWARDEN_MCP_BODY_TIMEOUT_MS,
  10_000,
  "ARKWARDEN_MCP_BODY_TIMEOUT_MS",
);

// New tokens one address may put to the Cloud in a minute (cached answers are free).
const MAX_TOKEN_CHECKS_PER_ADDRESS_PER_MINUTE = parsePositiveInt(
  process.env.ARKWARDEN_MCP_MAX_TOKEN_CHECKS_PER_MINUTE,
  30,
  "ARKWARDEN_MCP_MAX_TOKEN_CHECKS_PER_MINUTE",
);

// Reverse proxies in front of this server: 0 reads no forwarded header. Off loopback the
// setting was required above, so a hosted deployment never defaults into one shared bucket.
const TRUSTED_PROXY_HOPS = bootOrExit("invalid HTTP transport configuration", () =>
  parseTrustedProxyHops(process.env.ARKWARDEN_MCP_TRUSTED_PROXY_HOPS),
);

// Every open socket counts against this, authenticated or not.
const MAX_CONNECTIONS = Math.max(256, MAX_INFLIGHT * 8);
// One address's share of those sockets, applied only when no proxy is trusted: behind one,
// every socket is the proxy's and a cap would throttle all callers together.
const MAX_SOCKETS_PER_ADDRESS = TRUSTED_PROXY_HOPS === 0 ? Math.ceil(MAX_CONNECTIONS / 8) : null;

const { app, close } = bootOrExit("invalid HTTP transport configuration", () =>
  createHttpApp({
    config,
    host: BIND_ADDRESS,
    allowedHosts,
    allowedOrigins,
    maxInflight: MAX_INFLIGHT,
    maxInflightPerClient: MAX_INFLIGHT_PER_CLIENT,
    maxInflightPerAddress: MAX_INFLIGHT_PER_ADDRESS,
    maxInflightPerOrganisation: MAX_INFLIGHT_PER_ORGANISATION,
    bodyTimeoutMs: BODY_TIMEOUT_MS,
    trustedProxyHops: TRUSTED_PROXY_HOPS,
    tokenCheck: { maxChecksPerAddressPerMinute: MAX_TOKEN_CHECKS_PER_ADDRESS_PER_MINUTE },
  }),
);

const httpServer = app.listen(PORT, BIND_ADDRESS, () => {
  logger.info("streamable-http server ready", {
    url: `http://${BIND_ADDRESS}:${PORT}/mcp`,
    bind: BIND_ADDRESS,
    protocol: "2026-07-28, and 2025-era initialize",
    auth: "each client's own ArkWarden token as the bearer",
    apiUrl: config.apiUrl,
    allowedHosts:
      allowedHosts.length > 0
        ? allowedHosts
        : isLoopbackBind(BIND_ADDRESS)
          ? "loopback defaults"
          : "none (no Host validation; set ARKWARDEN_MCP_ALLOWED_HOSTS)",
    cors: allowedOrigins.length > 0 ? allowedOrigins : "disabled",
    maxInflight: MAX_INFLIGHT,
    maxInflightPerClient: Math.min(MAX_INFLIGHT, MAX_INFLIGHT_PER_CLIENT),
    maxInflightPerAddress: Math.min(MAX_INFLIGHT, MAX_INFLIGHT_PER_ADDRESS),
    maxInflightPerOrganisation: Math.min(MAX_INFLIGHT, MAX_INFLIGHT_PER_ORGANISATION),
    bodyTimeoutMs: BODY_TIMEOUT_MS,
    maxTokenChecksPerAddressPerMinute: MAX_TOKEN_CHECKS_PER_ADDRESS_PER_MINUTE,
    trustedProxyHops: TRUSTED_PROXY_HOPS,
    maxSocketsPerAddress: MAX_SOCKETS_PER_ADDRESS ?? "off (behind a trusted proxy)",
  });
});

// Bound what a connection may cost before it has authenticated: a header read and
// a whole request each get a deadline (Node's defaults allow five minutes), and the
// socket count is limited so stalled connections cannot pile up past the in-flight cap, nor
// one address hold all of them.
httpServer.headersTimeout = 15_000;
httpServer.requestTimeout = 60_000;
httpServer.maxConnections = MAX_CONNECTIONS;
if (MAX_SOCKETS_PER_ADDRESS !== null) limitSocketsPerAddress(httpServer, MAX_SOCKETS_PER_ADDRESS);

function shutdown(signal: string): void {
  shutdownGracefully({ server: httpServer, release: close, signal });
}
process.on("SIGINT", () => shutdown("SIGINT"));
process.on("SIGTERM", () => shutdown("SIGTERM"));
