/**
 * Thin, typed client over the ArkWarden Cloud Action-backend API.
 *
 * Only the READ endpoints an IDE agent needs are exposed here — this client is
 * deliberately incapable of the write/ingest routes (report, learnings, tokens).
 * Every call is timeout-bounded (AbortController) and maps non-2xx into a
 * `arkwardenApiError` with an actionable message.
 */

import { createHash } from "node:crypto";
import type { Config } from "../config.js";
import { currentCallerSignal } from "../requestContext.js";
import { SERVER_VERSION } from "../version.js";
import { describeApiFailure, arkwardenApiError } from "./errors.js";

interface RequestOptions {
  /** Absolute path beginning with `/api/…`. */
  path: string;
  /** HTTP method (default GET). */
  method?: "GET" | "POST";
  /** JSON body for a POST; serialized and sent as `application/json`. */
  body?: unknown;
  /** Whether the endpoint requires the org token (default true). */
  authenticated?: boolean;
  /** Context used to phrase 404s ("… for owner/repo"). */
  owner?: string;
  repo?: string;
  /** `application/json` (default) or `text` for the SVG badge. */
  accept?: "json" | "text";
  /** Send `If-None-Match` with this entity tag; a 304 is then an answer, not a redirect. */
  ifNoneMatch?: string;
}

/** What a conditional GET came back with. */
export type ConditionalJson<T> =
  | { notModified: true }
  | {
      notModified: false;
      body: T;
      /** The response's `ETag`, or null when the Cloud sent none (so nothing to revalidate with). */
      etag: string | null;
      /** Size of the body as read, for bounding a cache by memory. */
      bytes: number;
    };

interface RequestResult {
  notModified: boolean;
  body: unknown;
  etag: string | null;
  bytes: number;
}

/** The largest successful response body that is read. The biggest legitimate one is
 *  a repository's CycloneDX export; anything past this is a mis-set URL or a hostile
 *  server, and reading it to the end is what turned `limit: 1` into 1.2 GB of memory. */
export const MAX_RESPONSE_BYTES = 32 * 1024 * 1024;

/** An error body is only ever read to put a sentence in a message. */
const MAX_ERROR_BODY_BYTES = 64 * 1024;

/** Read a body, refusing to buffer more than `maxBytes`. Cancels the stream when the
 *  declared or actual size is over. Returns the text, or `null` when it was too big. */
async function readCapped(response: Response, maxBytes: number): Promise<string | null> {
  const declared = Number(response.headers.get("content-length"));
  if (Number.isFinite(declared) && declared > maxBytes) {
    await response.body?.cancel().catch(() => {});
    return null;
  }
  if (!response.body) return "";
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let size = 0;
  let text = "";
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > maxBytes) {
      await reader.cancel().catch(() => {});
      return null;
    }
    text += decoder.decode(value, { stream: true });
  }
  return text + decoder.decode();
}

export class arkwardenClient {
  constructor(private readonly config: Config) {}

  get apiUrl(): string {
    return this.config.apiUrl;
  }

  /**
   * Names the Cloud and the token a response was read with, without holding the token:
   * a cached answer is only ever served to a client that would have asked the same
   * question as the same caller.
   */
  get cacheScope(): string {
    return createHash("sha256")
      .update(`${this.config.apiUrl}\0${this.config.apiToken}`)
      .digest("hex")
      .slice(0, 32);
  }

  /** GET a JSON endpoint, returning the parsed body typed as `T`. */
  async getJson<T>(
    options: Omit<RequestOptions, "accept" | "method" | "body">,
  ): Promise<T> {
    return (await this.request({
      ...options,
      method: "GET",
      accept: "json",
    })) as T;
  }

  /**
   * GET a JSON endpoint that may be revalidated. With `ifNoneMatch` set the Cloud may
   * answer 304, which comes back as `{ notModified: true }` and costs no body. A Cloud
   * that sends no `ETag` simply never gives a 304, and the caller gets the full body.
   */
  async getJsonConditional<T>(
    options: Omit<RequestOptions, "accept" | "method" | "body">,
  ): Promise<ConditionalJson<T>> {
    const result = await this.send({ ...options, method: "GET", accept: "json" });
    if (result.notModified) return { notModified: true };
    return { notModified: false, body: result.body as T, etag: result.etag, bytes: result.bytes };
  }

  /** POST a JSON body to an endpoint, returning the parsed JSON response typed as
   *  `T`. The one write path the MCP exposes (remediation dispatch). */
  async postJson<T>(
    options: Omit<RequestOptions, "accept" | "method"> & { body: unknown },
  ): Promise<T> {
    return (await this.request({
      ...options,
      method: "POST",
      accept: "json",
    })) as T;
  }

  /** GET a text endpoint (the health badge SVG). */
  async getText(
    options: Omit<RequestOptions, "accept" | "method" | "body">,
  ): Promise<string> {
    return (await this.request({
      ...options,
      method: "GET",
      accept: "text",
    })) as string;
  }

  private async request(options: RequestOptions): Promise<unknown> {
    return (await this.send(options)).body;
  }

  private async send(options: RequestOptions): Promise<RequestResult> {
    const authenticated = options.authenticated ?? true;
    if (authenticated && !this.config.apiToken) {
      throw new arkwardenApiError(
        401,
        this.config.hosted
          ? "No token reached ArkWarden Cloud. Send your own akw_… token (Dashboard → Settings → Tokens) as the bearer in the Authorization header."
          : "No ARKWARDEN_API_TOKEN configured. Paste an akw_… org token from Dashboard → Settings → Tokens into the server's environment.",
        "missing_token",
      );
    }

    const url = `${this.config.apiUrl}${options.path}`;
    assertConfined(url, this.config.apiUrl);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.config.timeoutMs);
    // The MCP caller going away (a cancel, a closed connection) stops the call too, rather than
    // leaving it to run to its timeout and hold its response in memory.
    const caller = currentCallerSignal();
    const signal = caller ? AbortSignal.any([controller.signal, caller]) : controller.signal;

    const method = options.method ?? "GET";
    const headers: Record<string, string> = {
      "user-agent": `arkwarden-mcp/${SERVER_VERSION}`,
      accept:
        options.accept === "text"
          ? "image/svg+xml, text/plain"
          : "application/json",
    };
    if (authenticated && this.config.apiToken) {
      headers.authorization = `Bearer ${this.config.apiToken}`;
    }
    const hasBody = method !== "GET" && options.body !== undefined;
    if (hasBody) headers["content-type"] = "application/json";
    if (options.ifNoneMatch) headers["if-none-match"] = options.ifNoneMatch;

    // The timeout must cover BOTH the header round-trip AND the body read — a
    // server can send headers promptly then stall the body. So the timer is
    // cleared only after the body is fully consumed (or on any error), not the
    // moment fetch() resolves.
    try {
      const response = await fetch(url, {
        method,
        headers,
        signal,
        // The bearer must go to the configured host and nowhere else, and an answer
        // from another host is not the Cloud's. Refuse a redirect instead of following it.
        redirect: "manual",
        ...(hasBody ? { body: JSON.stringify(options.body) } : {}),
      });

      if (response.status === 304 && options.ifNoneMatch) {
        await response.body?.cancel().catch(() => undefined);
        return { notModified: true, body: undefined, etag: null, bytes: 0 };
      }

      if (response.status >= 300 && response.status < 400) {
        // The body is never read; release the connection instead of holding it.
        await response.body?.cancel().catch(() => undefined);
        throw new arkwardenApiError(
          502,
          `ArkWarden Cloud answered ${options.path} with a redirect (${response.status}), which is not followed. Check ARKWARDEN_API_URL: it should be the final address, not one that redirects.`,
          "redirect",
        );
      }

      if (!response.ok) {
        const body = await safeReadBody(response);
        throw describeApiFailure(response.status, body, {
          ...(options.owner ? { owner: options.owner } : {}),
          ...(options.repo ? { repo: options.repo } : {}),
          ...(this.config.hosted ? { hosted: true } : {}),
          path: options.path,
        });
      }

      const text = await readCapped(response, MAX_RESPONSE_BYTES);
      if (text === null) {
        throw new arkwardenApiError(
          502,
          `ArkWarden Cloud's response for ${options.path} is larger than ${MAX_RESPONSE_BYTES / (1024 * 1024)} MB and was not read.`,
          "too_large",
        );
      }
      const etag = response.headers.get("etag");
      const bytes = text.length;
      if (options.accept === "text") return { notModified: false, body: text, etag, bytes };

      try {
        return { notModified: false, body: JSON.parse(text), etag, bytes };
      } catch {
        throw new arkwardenApiError(
          502,
          `ArkWarden Cloud returned a non-JSON body for ${options.path}.`,
          "bad_json",
        );
      }
    } catch (error) {
      // A arkwardenApiError (e.g. a 4xx we already mapped) passes through as-is.
      if (error instanceof arkwardenApiError) throw error;
      if (caller?.aborted) {
        throw new arkwardenApiError(499, "The request was cancelled before ArkWarden Cloud answered.", "cancelled");
      }
      if (error instanceof Error && error.name === "AbortError") {
        throw new arkwardenApiError(
          504,
          `Request to ArkWarden Cloud timed out after ${this.config.timeoutMs}ms (${url}).`,
          "timeout",
        );
      }
      throw new arkwardenApiError(
        502,
        `Could not reach ArkWarden Cloud at ${this.config.apiUrl}. Check ARKWARDEN_API_URL and connectivity. (${redactToken(
          error instanceof Error ? error.message : String(error),
          this.config.apiToken,
        )})`,
        "network",
      );
    } finally {
      clearTimeout(timer);
    }
  }
}

/**
 * The runtime's own error text, with the bearer token taken out of it. fetch rejects a
 * header value it cannot send (a token with an embedded newline) with a message that quotes
 * the whole `Authorization` value, and this text goes back to the agent.
 */
function redactToken(text: string, token: string | null): string {
  return token ? text.split(token).join("[redacted]") : text;
}

async function safeReadBody(response: Response): Promise<unknown> {
  const contentType = response.headers.get("content-type") ?? "";
  try {
    const text = await readCapped(response, MAX_ERROR_BODY_BYTES);
    if (text === null) return undefined;
    if (contentType.includes("application/json")) return JSON.parse(text);
    return text;
  } catch {
    return undefined;
  }
}

/**
 * The request must stay under `<apiUrl>/api/`. The path is built from tool input,
 * and `fetch` resolves `..` segments (also written `%2e%2e`), so a path that looks
 * confined can resolve elsewhere. Checked on the URL the way `fetch` will read it.
 */
function assertConfined(url: string, apiUrl: string): void {
  const base = new URL(apiUrl).pathname.replace(/\/+$/, "");
  const resolved = new URL(url);
  if (resolved.origin !== new URL(apiUrl).origin || !resolved.pathname.startsWith(`${base}/api/`)) {
    throw new arkwardenApiError(
      400,
      "The request path resolved outside the Cloud's /api/ routes and was not sent.",
      "path_escape",
    );
  }
}

/** Percent-encode a path segment so an owner/repo can't smuggle `/` or `?`. */
export function encodeSegment(value: string): string {
  return encodeURIComponent(value);
}
