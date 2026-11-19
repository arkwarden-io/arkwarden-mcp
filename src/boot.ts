/**
 * Start-up helpers shared by both entrypoints, kept out of them because an
 * entrypoint binds a listener or a stdio stream the moment it is imported.
 */

import { logger } from "./logger.js";

/**
 * Run a start-up step; if it throws (a bad `INFRAWEAVER_API_URL`, a non-URL entry
 * in `INFRAWEAVER_MCP_ALLOWED_ORIGINS`) log ONE line naming the cause and exit 1,
 * instead of ending in an uncaught exception and a stack trace.
 */
export function bootOrExit<T>(
  what: string,
  step: () => T,
  exit: (code: number) => never = (code) => process.exit(code),
): T {
  try {
    return step();
  } catch (error) {
    logger.error(`${what}: ${error instanceof Error ? error.message : String(error)}`);
    return exit(1);
  }
}
