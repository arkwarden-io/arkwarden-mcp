/**
 * Graceful shutdown with a deadline. `server.close()` waits for every open
 * connection, and a request in flight against the Cloud can take the whole API
 * timeout (30 s by default), longer than a container platform waits before it
 * kills the process (Docker: 10 s). So: stop accepting, drop idle connections,
 * give in-flight requests a few seconds, then cut the rest and exit.
 */

import type { Server } from "node:http";
import { logger } from "./logger.js";

export const SHUTDOWN_DEADLINE_MS = 5_000;

export function shutdownGracefully(opts: {
  server: Pick<Server, "close" | "closeIdleConnections" | "closeAllConnections">;
  /** Releases the MCP handler's resources. */
  release: () => Promise<void>;
  signal: string;
  deadlineMs?: number;
  exit?: (code: number) => void;
}): void {
  const { server, release, signal, deadlineMs = SHUTDOWN_DEADLINE_MS } = opts;
  const exit = opts.exit ?? ((code: number) => process.exit(code));
  logger.info(`received ${signal}, shutting down`);

  const timer = setTimeout(() => {
    logger.warn("in-flight requests did not finish in time; closing them", { deadlineMs });
    server.closeAllConnections();
    void release().finally(() => exit(1));
  }, deadlineMs);

  server.close(() => {
    clearTimeout(timer);
    void release().finally(() => exit(0));
  });
  server.closeIdleConnections();
}
