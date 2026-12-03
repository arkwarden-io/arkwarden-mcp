#!/usr/bin/env node
/**
 * stdio entrypoint — the transport an IDE (Claude Code, Cursor, Windsurf) spawns.
 *
 * stdout is the JSON-RPC channel; all diagnostics go to stderr (see logger.ts).
 * Register the server as `infraweaver` in an MCP client with:
 *   claude mcp add infraweaver -e INFRAWEAVER_API_TOKEN=iwvr_… -- npx -y -p @arkwarden/mcp infraweaver-mcp
 *
 * Speaks the 2026-07-28 protocol revision only (`legacy: "reject"`): there is no
 * `initialize` handshake to serve, every request carries its own protocol
 * version and client identity in `_meta`, and a 2025-era client is refused with
 * a diagnosable error rather than half-served.
 */

import { serveStdio } from "@modelcontextprotocol/server/stdio";
import { bootOrExit } from "./boot.js";
import { loadConfig } from "./config.js";
import { logger } from "./logger.js";
import { createServer } from "./server.js";

const config = bootOrExit("invalid configuration", () => loadConfig());
const handle = serveStdio(() => createServer({ config }), { legacy: "reject" });

// Debug, not info: the client already knows the server is up, so on stderr in
// an IDE's server-log pane this is pure noise. What it actually answers — which
// API URL, was a token seen — is a troubleshooting question, so it belongs
// behind INFRAWEAVER_MCP_LOG_LEVEL=debug.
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
