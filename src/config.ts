/**
 * Runtime configuration, resolved once from the environment.
 *
 * The token is OPTIONAL at boot: the server always starts so the public
 * health-score tool and the offline verify tool remain usable, and the
 * authenticated tools fail with a clear "set INFRAWEAVER_API_TOKEN" message only
 * when actually invoked. That keeps `infraweaver-mcp` a friendly default-connect
 * in an IDE even before a token is pasted in.
 */

// infraweaver Cloud is served from the main domain; the API lives under /api.
// This matches the engine's own DEFAULT_API_URL (infraweaver/src/utils/cloudFetchCore.ts).
export const DEFAULT_API_URL = "https://infraweaver.dev";
const DEFAULT_TIMEOUT_MS = 30_000;

export interface Config {
  /** Base URL of infraweaver Cloud, no trailing slash. */
  apiUrl: string;
  /** The iwvr_… org token, or null when unset. */
  apiToken: string | null;
  /** Per-request timeout in milliseconds. */
  timeoutMs: number;
}

function stripTrailingSlash(url: string): string {
  return url.replace(/\/+$/, "");
}

export function parsePositiveInt(
  raw: string | undefined,
  fallback: number,
): number {
  if (!raw) return fallback;
  const n = Number.parseInt(raw, 10);
  return Number.isFinite(n) && n > 0 ? n : fallback;
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): Config {
  const rawUrl = env.INFRAWEAVER_API_URL?.trim();
  const apiUrl = stripTrailingSlash(
    rawUrl && rawUrl.length > 0 ? rawUrl : DEFAULT_API_URL,
  );

  // Validate eagerly so a typo'd URL fails at boot with a precise message rather
  // than as an opaque fetch error on the first tool call.
  try {
    const parsed = new URL(apiUrl);
    if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
      throw new Error("must be http(s)");
    }
  } catch {
    throw new Error(
      `Invalid INFRAWEAVER_API_URL: "${apiUrl}". Expected an absolute http(s) URL, e.g. ${DEFAULT_API_URL}.`,
    );
  }

  const token = env.INFRAWEAVER_API_TOKEN?.trim();

  return {
    apiUrl,
    apiToken: token && token.length > 0 ? token : null,
    timeoutMs: parsePositiveInt(
      env.INFRAWEAVER_API_TIMEOUT_MS,
      DEFAULT_TIMEOUT_MS,
    ),
  };
}
