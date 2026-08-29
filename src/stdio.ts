#!/usr/bin/env node
/**
 * stdio entrypoint — the transport an IDE (Claude Code, Cursor, Windsurf) spawns.
 *
 * stdout is the JSON-RPC channel; all diagnostics go to stderr (see logger.ts).
 * Register the server as `infraweaver` in an MCP client with:
 *   claude mcp add infraweaver -e INFRAWEAVER_API_TOKEN=iwvr_… -- npx -y infraweaver-mcp
 */

import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { loadConfig } from "./config.js";
import { logger } from "./logger.js";
import { createServer } from "./server.js";

async function main(): Promise<void> {
  const config = loadConfig();
  const server = createServer({ config });
  const transport = new StdioServerTransport();

  await server.connect(transport);
  // Debug, not info: the client already knows the server is up (the MCP
  // handshake completed), so on stderr in an IDE's server-log pane this is pure
  // noise. What it actually answers — which API URL, was a token seen — is a
  // troubleshooting question, so it belongs behind INFRAWEAVER_MCP_LOG_LEVEL=debug.
  logger.debug("stdio server ready", {
    apiUrl: config.apiUrl,
    authenticated: config.apiToken !== null,
  });

  const shutdown = (signal: string) => {
    logger.info(`received ${signal}, shutting down`);
    void server.close().finally(() => process.exit(0));
  };
  process.on("SIGINT", () => shutdown("SIGINT"));
  process.on("SIGTERM", () => shutdown("SIGTERM"));
}

main().catch((error) => {
  logger.error("fatal", {
    error: error instanceof Error ? error.message : String(error),
  });
  process.exit(1);
});
