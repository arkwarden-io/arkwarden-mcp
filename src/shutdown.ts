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

/** How long `release()` may take before the process exits without it. */
const RELEASE_DEADLINE_MS = 2_000;

/** Run `release`, but never wait on it longer than `ms`: a release that hangs must not
 *  hold the process until the platform kills it. Errors are swallowed too, because
 *  shutdown has nowhere left to report them. */
async function releaseWithin(release: () => Promise<void>, ms: number): Promise<void> {
  let timer: NodeJS.Timeout | undefined;
  const expired = new Promise<void>((resolve) => {
    timer = setTimeout(() => {
      logger.warn("releasing resources did not finish in time; exiting without it", { deadlineMs: ms });
      resolve();
    }, ms);
  });
  try {
    await Promise.race([release().catch(() => undefined), expired]);
  } finally {
    clearTimeout(timer);
  }
}

export function shutdownGracefully(opts: {
  server: Pick<Server, "close" | "closeIdleConnections" | "closeAllConnections">;
  /** Releases the MCP handler's resources. */
  release: () => Promise<void>;
  signal: string;
  deadlineMs?: number;
  /** The longest `release()` may take; default {@link RELEASE_DEADLINE_MS}. */
  releaseDeadlineMs?: number;
  exit?: (code: number) => void;
}): void {
  const { server, signal, deadlineMs = SHUTDOWN_DEADLINE_MS, releaseDeadlineMs = RELEASE_DEADLINE_MS } = opts;
  const release = () => releaseWithin(opts.release, releaseDeadlineMs);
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
