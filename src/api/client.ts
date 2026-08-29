/**
 * Thin, typed client over the infraweaver Cloud Action-backend API.
 *
 * Only the READ endpoints an IDE agent needs are exposed here — this client is
 * deliberately incapable of the write/ingest routes (report, learnings, tokens).
 * Every call is timeout-bounded (AbortController) and maps non-2xx into a
 * `infraweaverApiError` with an actionable message.
 */

import type { Config } from "../config.js";
import { SERVER_VERSION } from "../version.js";
import { describeApiFailure, infraweaverApiError } from "./errors.js";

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
}

export class infraweaverClient {
  constructor(private readonly config: Config) {}

  get apiUrl(): string {
    return this.config.apiUrl;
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
    const authenticated = options.authenticated ?? true;
    if (authenticated && !this.config.apiToken) {
      throw new infraweaverApiError(
        401,
        "No INFRAWEAVER_API_TOKEN configured. Paste an iwvr_… org token from Dashboard → Settings → Tokens into the server's environment.",
        "missing_token",
      );
    }

    const url = `${this.config.apiUrl}${options.path}`;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.config.timeoutMs);

    const method = options.method ?? "GET";
    const headers: Record<string, string> = {
      "user-agent": `infraweaver-mcp/${SERVER_VERSION}`,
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

    // The timeout must cover BOTH the header round-trip AND the body read — a
    // server can send headers promptly then stall the body. So the timer is
    // cleared only after the body is fully consumed (or on any error), not the
    // moment fetch() resolves.
    try {
      const response = await fetch(url, {
        method,
        headers,
        signal: controller.signal,
        ...(hasBody ? { body: JSON.stringify(options.body) } : {}),
      });

      if (!response.ok) {
        const body = await safeReadBody(response);
        throw describeApiFailure(response.status, body, {
          ...(options.owner ? { owner: options.owner } : {}),
          ...(options.repo ? { repo: options.repo } : {}),
          path: options.path,
        });
      }

      if (options.accept === "text") return await response.text();

      try {
        return await response.json();
      } catch {
        throw new infraweaverApiError(
          502,
          `infraweaver Cloud returned a non-JSON body for ${options.path}.`,
          "bad_json",
        );
      }
    } catch (error) {
      // A infraweaverApiError (e.g. a 4xx we already mapped) passes through as-is.
      if (error instanceof infraweaverApiError) throw error;
      if (error instanceof Error && error.name === "AbortError") {
        throw new infraweaverApiError(
          504,
          `Request to infraweaver Cloud timed out after ${this.config.timeoutMs}ms (${url}).`,
          "timeout",
        );
      }
      throw new infraweaverApiError(
        502,
        `Could not reach infraweaver Cloud at ${this.config.apiUrl}. Check INFRAWEAVER_API_URL and connectivity. (${
          error instanceof Error ? error.message : String(error)
        })`,
        "network",
      );
    } finally {
      clearTimeout(timer);
    }
  }
}

async function safeReadBody(response: Response): Promise<unknown> {
  const contentType = response.headers.get("content-type") ?? "";
  try {
    if (contentType.includes("application/json")) return await response.json();
    return await response.text();
  } catch {
    return undefined;
  }
}

/** Percent-encode a path segment so an owner/repo can't smuggle `/` or `?`. */
export function encodeSegment(value: string): string {
  return encodeURIComponent(value);
}
