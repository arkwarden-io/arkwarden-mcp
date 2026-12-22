/**
 * Shared building blocks for tool handlers: result constructors and a guard that
 * turns any thrown error into a well-formed `isError` MCP result (never a
 * transport crash).
 */

import type { InputRequiredResult } from "@modelcontextprotocol/server";
import { z } from "zod";
import { arkwardenApiError } from "../api/errors.js";
import { logger } from "../logger.js";
import { withCallerSignal } from "../requestContext.js";

/**
 * owner, repo and remediation id go into the request PATH, so they are limited to
 * the alphabets GitHub (and the Cloud) use. `encodeURIComponent` leaves `.` alone
 * and `fetch` resolves `..`, so without this an agent steered by injected text could
 * send the org token to `/api/repo/../../…`. A dot is allowed inside a repo name
 * but `.` and `..` themselves are not names.
 */
const OWNER_PATTERN = /^[A-Za-z0-9_-]{1,100}$/;
const REPO_PATTERN = /^(?!\.{1,2}$)[A-Za-z0-9._-]{1,100}$/;
const ID_PATTERN = /^[A-Za-z0-9_-]{1,100}$/;

/** owner/repo appear on every repo-scoped tool; validate shape once. */
export const repoInputShape = {
  owner: z
    .string()
    .regex(OWNER_PATTERN, "an owner is letters, digits, hyphens and underscores only")
    .describe('The repository owner (GitHub user or org login), e.g. "acme".'),
  repo: z
    .string()
    .regex(REPO_PATTERN, "a repo is letters, digits, dots, hyphens and underscores, and not . or ..")
    .describe('The repository name (without the owner), e.g. "platform-core".'),
} as const;

/** The id the Cloud returns for a dispatched remediation. */
export const remediationIdSchema = z
  .string()
  .regex(ID_PATTERN, "a remediation id is letters, digits, hyphens and underscores only");

export interface ToolResult {
  content: Array<{ type: "text"; text: string }>;
  structuredContent?: Record<string, unknown>;
  isError?: boolean;
  // The SDK's CallToolResult carries an open index signature; mirror it so our
  // handlers are assignable to registerTool's callback return type.
  [key: string]: unknown;
}

/** The parts of the SDK's per-request context a tool handler reads. */
export interface ToolContext {
  mcpReq?: {
    signal?: AbortSignal;
    /** The request's reserved `_meta` keys, the client's declared capabilities among them. */
    envelope?: unknown;
    /** The client's answers to the input this tool asked for on an earlier round. */
    inputResponses?: Record<string, unknown>;
  };
}

/**
 * Parse a Cloud response with a local schema. A body of the wrong shape (a proxy,
 * a mis-set ARKWARDEN_API_URL, an API change) must surface as an error: every
 * tool reads its fields with defaults, so unparsed it would read as "0 findings"
 * or "0 controls", a clean result for a repo nobody looked at.
 */
export function parseCloudResponse<S extends z.ZodType>(
  schema: S,
  data: unknown,
  what: string,
): z.output<S> {
  const parsed = schema.safeParse(data);
  if (parsed.success) return parsed.data;
  const issue = parsed.error.issues[0];
  const where = issue?.path.length ? ` at ${issue.path.join(".")}` : "";
  throw new arkwardenApiError(
    502,
    `ArkWarden Cloud returned an unrecognised ${what} response${where}. The result is unknown, not clean: check ARKWARDEN_API_URL and retry.`,
  );
}

/**
 * A tool's output schema: its own fields after the `message` that {@link ok} puts first.
 *
 * A client that finds structured content may give the model only that and drop the text (Claude
 * Code does), so the caveats in the text have to be in the structure as well.
 */
export function outputSchemaOf<Shape extends z.ZodRawShape>(shape: Shape) {
  return z.object({
    message: z.string().describe("The answer in words, with what limits it. Read it before the other fields."),
    ...shape,
  });
}

/** A success result: a human-readable summary, as text and as `message`, plus machine-readable structure. */
export function ok(
  summary: string,
  structuredContent: Record<string, unknown>,
): ToolResult {
  return {
    content: [{ type: "text", text: summary }],
    structuredContent: { message: summary, ...structuredContent },
  };
}

/** An error result the agent can read and act on. */
export function fail(message: string): ToolResult {
  return { content: [{ type: "text", text: message }], isError: true };
}

/**
 * Wrap a handler so a thrown `arkwardenApiError` becomes a clean message and any
 * other throw is logged and reported generically (no stack leak, and none of the
 * runtime's own message text, to the client).
 *
 * The request's abort signal (the SDK passes it as `ctx.mcpReq.signal`) is made current for
 * the handler, so a Cloud call it starts stops when the caller cancels or disconnects. The
 * context itself is handed on, for a handler that asks the user for input first.
 */
export function guard<Args, R extends ToolResult | InputRequiredResult = ToolResult>(
  toolName: string,
  handler: (args: Args, ctx?: ToolContext) => Promise<R>,
): (args: Args, ctx?: ToolContext) => Promise<R | ToolResult> {
  return async (args: Args, ctx) => {
    const started = Date.now();
    // One info line per call (tool, repo, outcome, duration), so a remediation
    // dispatched through the hosted transport can be traced. Arguments other than
    // owner/repo are not logged: they can carry finding text or a whole bundle.
    const done = (outcome: string): void => {
      const { owner, repo } = (args ?? {}) as { owner?: unknown; repo?: unknown };
      logger.info("tool call", {
        tool: toolName,
        ...(typeof owner === "string" && typeof repo === "string"
          ? { repo: `${owner.slice(0, 100)}/${repo.slice(0, 100)}` }
          : {}),
        outcome,
        ms: Date.now() - started,
      });
    };
    try {
      const result = await withCallerSignal(ctx?.mcpReq?.signal, () => handler(args, ctx));
      done("resultType" in result && result.resultType === "input_required" ? "input required" : result.isError ? "error" : "ok");
      return result;
    } catch (error) {
      if (error instanceof arkwardenApiError) {
        done(`error ${error.status}`);
        return fail(error.message);
      }
      done("failed");
      logger.error(`tool ${toolName} threw`, {
        error: error instanceof Error ? error.message : String(error),
      });
      return fail(`The ${toolName} tool failed unexpectedly. The details are in the server log.`);
    }
  };
}
