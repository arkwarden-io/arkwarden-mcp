#!/usr/bin/env node
/**
 * Streamable HTTP entrypoint — a hostable transport for remote or browser-based
 * MCP clients. The application itself lives in `httpApp.ts`; this file resolves
 * its options from the environment, refuses an unsafe bind, and listens.
 *
 * Security posture:
 *   - Binds 127.0.0.1 by default. Exposing it (INFRAWEAVER_MCP_BIND_ADDRESS=0.0.0.0)
 *     REQUIRES a bearer token (INFRAWEAVER_MCP_AUTH_TOKEN) — /mcp is a proxy to
 *     infraweaver Cloud under this server's single org token, so an unauthenticated
 *     non-loopback bind is an open proxy. The server refuses to boot in that state.
 *     It also refuses to boot off loopback without an origin allow-list
 *     (INFRAWEAVER_MCP_ALLOWED_ORIGINS), so an exposed server names who may call it.
 *   - DNS-rebinding protection (Host allow-list) is ON by default so a
 *     malicious web page can't drive a localhost server via a rebound DNS name.
 *     Off loopback, INFRAWEAVER_MCP_ALLOWED_HOSTS names the hosts clients dial.
 *   - CORS is OFF on loopback unless an origin allow-list is set — a local IDE
 *     doesn't need cross-origin browser access. Off loopback the list is required.
 *   - In-flight requests are capped so a flood can't exhaust memory.
 */

import { bootOrExit } from "./boot.js";
import { loadConfig, parsePositiveInt } from "./config.js";
import { createHttpApp } from "./httpApp.js";
import { assertBindIsSafe, isLoopbackBind } from "./httpSecurity.js";
import { logger } from "./logger.js";
import { shutdownGracefully } from "./shutdown.js";

const config = bootOrExit("invalid configuration", () => loadConfig());
const PORT = parsePositiveInt(process.env.PORT, 3010, "PORT");

/** Interface to bind. Loopback by default; opt into 0.0.0.0 for hosting. */
const BIND_ADDRESS =
  process.env.INFRAWEAVER_MCP_BIND_ADDRESS?.trim() || "127.0.0.1";
/** Bearer token gating /mcp. Required for a non-loopback bind; optional (extra
 * hardening) on loopback. */
const AUTH_TOKEN = process.env.INFRAWEAVER_MCP_AUTH_TOKEN?.trim() || null;

function csv(raw: string | undefined): string[] {
  return (raw ?? "")
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

const allowedHosts = csv(process.env.INFRAWEAVER_MCP_ALLOWED_HOSTS);
const allowedOrigins = csv(process.env.INFRAWEAVER_MCP_ALLOWED_ORIGINS);

// Fail fast rather than silently serving an open proxy to the network.
try {
  assertBindIsSafe(BIND_ADDRESS, AUTH_TOKEN, allowedOrigins);
} catch (err) {
  logger.error("unsafe HTTP transport configuration", {
    error: err instanceof Error ? err.message : String(err),
  });
  process.exit(1);
}
const MAX_INFLIGHT = parsePositiveInt(
  process.env.INFRAWEAVER_MCP_MAX_INFLIGHT,
  64,
  "INFRAWEAVER_MCP_MAX_INFLIGHT",
);

const { app, close } = bootOrExit("invalid HTTP transport configuration", () =>
  createHttpApp({
    config,
    host: BIND_ADDRESS,
    authToken: AUTH_TOKEN,
    allowedHosts,
    allowedOrigins,
    maxInflight: MAX_INFLIGHT,
  }),
);

const httpServer = app.listen(PORT, BIND_ADDRESS, () => {
  logger.info("streamable-http server ready", {
    url: `http://${BIND_ADDRESS}:${PORT}/mcp`,
    bind: BIND_ADDRESS,
    protocol: "2026-07-28",
    auth: AUTH_TOKEN
      ? "bearer required"
      : `disabled (loopback: ${isLoopbackBind(BIND_ADDRESS)})`,
    apiUrl: config.apiUrl,
    authenticated: config.apiToken !== null,
    allowedHosts:
      allowedHosts.length > 0
        ? allowedHosts
        : isLoopbackBind(BIND_ADDRESS)
          ? "loopback defaults"
          : "none (no Host validation; set INFRAWEAVER_MCP_ALLOWED_HOSTS)",
    cors: allowedOrigins.length > 0 ? allowedOrigins : "disabled",
    maxInflight: MAX_INFLIGHT,
  });
});

// Bound what a connection may cost before it has authenticated: a header read and
// a whole request each get a deadline (Node's defaults allow five minutes), and the
// socket count is limited so stalled connections cannot pile up past the in-flight cap.
httpServer.headersTimeout = 15_000;
httpServer.requestTimeout = 60_000;
httpServer.maxConnections = Math.max(256, MAX_INFLIGHT * 8);

function shutdown(signal: string): void {
  shutdownGracefully({ server: httpServer, release: close, signal });
}
process.on("SIGINT", () => shutdown("SIGINT"));
process.on("SIGTERM", () => shutdown("SIGTERM"));
