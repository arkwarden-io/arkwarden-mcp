/**
 * Runtime configuration, resolved once from the environment.
 *
 * The token is OPTIONAL at boot: the server always starts so the public
 * health-score tool and the offline verify tool remain usable, and the
 * authenticated tools fail with a clear "set INFRAWEAVER_API_TOKEN" message only
 * when actually invoked. That keeps `infraweaver-mcp` a friendly default-connect
 * in an IDE even before a token is pasted in.
 */

import { isLoopbackBind } from "./httpSecurity.js";
import { logger } from "./logger.js";

// infraweaver Cloud is served from the main domain; the API lives under /api.
// This matches the engine's own DEFAULT_API_URL (infraweaver-action/src/brand.ts).
export const DEFAULT_API_URL = "https://infraweaver.io";
const DEFAULT_TIMEOUT_MS = 30_000;

export interface Config {
  /** Base URL of infraweaver Cloud, no trailing slash. */
  apiUrl: string;
  /** The iwvr_… org token, or null when unset. */
  apiToken: string | null;
  /** Per-request timeout in milliseconds. */
  timeoutMs: number;
  /** Expose the tools that change state in the Cloud. Off unless explicitly enabled. */
  enableWriteTools: boolean;
  /** Set by the HTTP transport, where each client sends its own token: messages that
   *  would tell an operator to set a server variable then tell the client to send its
   *  own token instead. */
  hosted?: boolean;
}

/**
 * An explicit opt-in: only `1` or `true` (any case) enables. Unset, empty, `0` and
 * `false` stay off; anything else is refused with a warning and stays off, so a
 * typo can never switch a write tool on.
 */
function parseEnableFlag(raw: string | undefined, name: string): boolean {
  const text = raw?.trim().toLowerCase();
  if (!text || text === "0" || text === "false") return false;
  if (text === "1" || text === "true") return true;
  logger.warn(`${name} must be 1 or true to enable; write tools stay off`, {
    value: text.slice(0, 40),
  });
  return false;
}

/** The URL with any credentials removed, for an error message. */
function redactUrl(raw: string): string {
  try {
    const u = new URL(raw);
    u.username = "";
    u.password = "";
    return u.toString();
  } catch {
    return raw.replace(/\/\/[^/@]*@/, "//");
  }
}

function stripTrailingSlash(url: string): string {
  return url.replace(/\/+$/, "");
}

/**
 * A positive integer from the environment, written as digits only. `parseInt`
 * would read "30s" as 30 and "1e4" as 1, so a value meant as seconds or as 10000
 * became a 30 ms timeout; anything but plain digits is refused with a warning and
 * the default is used instead.
 */
export function parsePositiveInt(
  raw: string | undefined,
  fallback: number,
  name?: string,
): number {
  if (!raw) return fallback;
  const text = raw.trim();
  const n = /^\d{1,15}$/.test(text) ? Number(text) : 0;
  if (Number.isSafeInteger(n) && n > 0) return n;
  logger.warn(`${name ?? "a numeric setting"} must be a positive whole number; using the default`, {
    value: text.slice(0, 40),
    default: fallback,
  });
  return fallback;
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): Config {
  const rawUrl = env.INFRAWEAVER_API_URL?.trim();
  const apiUrl = stripTrailingSlash(
    rawUrl && rawUrl.length > 0 ? rawUrl : DEFAULT_API_URL,
  );

  // Validate eagerly so a typo'd URL fails at boot with a precise message rather
  // than as an opaque fetch error on the first tool call.
  let parsed: URL;
  try {
    parsed = new URL(apiUrl);
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
      throw new Error("must be http(s)");
    }
  } catch {
    throw new Error(
      `Invalid INFRAWEAVER_API_URL: "${redactUrl(apiUrl)}". Expected an absolute http(s) URL, e.g. ${DEFAULT_API_URL}.`,
    );
  }
  // The request path is appended to this string, so a query or fragment would swallow
  // it, and credentials would be echoed in error text returned to the agent.
  if (parsed.search || parsed.hash || parsed.username || parsed.password) {
    throw new Error(
      "Invalid INFRAWEAVER_API_URL: it must be a bare origin (and optional path), with no query, fragment or credentials.",
    );
  }
  // The org token is sent as a bearer on every call. Plain http is for a Cloud on
  // this machine only.
  if (parsed.protocol !== "https:" && !isLoopbackBind(parsed.hostname)) {
    throw new Error(
      `Invalid INFRAWEAVER_API_URL: "${apiUrl}" is plain http to a non-loopback host, which would send the org token unencrypted. Use https.`,
    );
  }

  const token = env.INFRAWEAVER_API_TOKEN?.trim();

  return {
    apiUrl,
    apiToken: token && token.length > 0 ? token : null,
    timeoutMs: parsePositiveInt(
      env.INFRAWEAVER_API_TIMEOUT_MS,
      DEFAULT_TIMEOUT_MS,
      "INFRAWEAVER_API_TIMEOUT_MS",
    ),
    enableWriteTools: parseEnableFlag(
      env.INFRAWEAVER_MCP_ENABLE_WRITE_TOOLS,
      "INFRAWEAVER_MCP_ENABLE_WRITE_TOOLS",
    ),
  };
}
