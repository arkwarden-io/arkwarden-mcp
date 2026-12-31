#!/usr/bin/env node
/**
 * stdio entrypoint — the transport an IDE (Claude Code, Cursor, Windsurf) spawns.
 *
 * stdout is the JSON-RPC channel; all diagnostics go to stderr (see logger.ts).
 * Install it once, from a folder outside your repository:
 *   npm install --global @arkwarden/mcp
 * Then register the server as `arkwarden` in an MCP client with:
 *   claude mcp add arkwarden -e ARKWARDEN_API_TOKEN=akw_… -- arkwarden-mcp
 *
 * Serves the 2026-07-28 protocol revision and, for clients that still open with
 * `initialize`, the 2025 revisions the SDK supports (`legacy: "serve"`). The first
 * message of a connection decides which.
 */

import { serveStdio } from "@modelcontextprotocol/server/stdio";
import { bootOrExit } from "./boot.js";
import { loadConfig } from "./config.js";
import { logger } from "./logger.js";
import { createServer } from "./server.js";

const config = bootOrExit("invalid configuration", () => loadConfig());
// `onerror` is where the SDK reports every request it refuses (a malformed envelope,
// an unknown version) and every write failure; without it stderr, which an IDE shows as the
// server log, stays empty while a client is being turned away.
const handle = serveStdio(() => createServer({ config }), {
  legacy: "serve",
  onerror: (error) => logger.warn("mcp request refused", { error: error.message }),
});

// Debug, not info: the client already knows the server is up, so on stderr in
// an IDE's server-log pane this is pure noise. What it actually answers — which
// API URL, was a token seen — is a troubleshooting question, so it belongs
// behind ARKWARDEN_MCP_LOG_LEVEL=debug.
logger.debug("stdio server ready", {
  apiUrl: config.apiUrl,
  authenticated: config.apiToken !== null,
});

function shutdown(signal: string): void {
  logger.info(`received ${signal}, shutting down`);
  void handle.close().finally(() => process.exit(0));
}
process.on("SIGINT", () => shutdown("SIGINT"));
process.on("SIGTERM", () => shutdown("SIGTERM"));
