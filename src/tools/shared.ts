/**
 * Shared building blocks for tool handlers: result constructors and a guard that
 * turns any thrown error into a well-formed `isError` MCP result (never a
 * transport crash).
 */

import { z } from "zod";
import { infraweaverApiError } from "../api/errors.js";
import { logger } from "../logger.js";

/** owner/repo appear on every repo-scoped tool; validate shape once. */
export const repoInputShape = {
  owner: z
    .string()
    .min(1)
    .describe('The repository owner (GitHub user or org login), e.g. "acme".'),
  repo: z
    .string()
    .min(1)
    .describe('The repository name (without the owner), e.g. "platform-core".'),
} as const;

export interface ToolResult {
  content: Array<{ type: "text"; text: string }>;
  structuredContent?: Record<string, unknown>;
  isError?: boolean;
  // The SDK's CallToolResult carries an open index signature; mirror it so our
  // handlers are assignable to registerTool's callback return type.
  [key: string]: unknown;
}

/** A success result: a human-readable summary plus machine-readable structure. */
export function ok(
  summary: string,
  structuredContent: Record<string, unknown>,
): ToolResult {
  return { content: [{ type: "text", text: summary }], structuredContent };
}

/** An error result the agent can read and act on. */
export function fail(message: string): ToolResult {
  return { content: [{ type: "text", text: message }], isError: true };
}

/**
 * Wrap a handler so a thrown `infraweaverApiError` becomes a clean message and any
 * other throw is logged and reported generically (no stack leak to the client).
 */
export function guard<Args>(
  toolName: string,
  handler: (args: Args) => Promise<ToolResult>,
): (args: Args) => Promise<ToolResult> {
  return async (args: Args) => {
    try {
      return await handler(args);
    } catch (error) {
      if (error instanceof infraweaverApiError) {
        return fail(error.message);
      }
      logger.error(`tool ${toolName} threw`, {
        error: error instanceof Error ? error.message : String(error),
      });
      return fail(
        `The ${toolName} tool failed unexpectedly: ${
          error instanceof Error ? error.message : String(error)
        }`,
      );
    }
  };
}
