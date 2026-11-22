/**
 * Does infraweaver Cloud accept this token? The hosted transport asks once per token,
 * before it reads a body or builds a server, so a made-up `iwvr_…` string never gets
 * to run a tool.
 *
 * The question is put to `GET /api/crosswalk` (the manifest form, no framework): it
 * is the cheapest route that authenticates a bearer and does nothing else, it is not
 * tied to a repository, and it answers from static data. The Cloud authenticates
 * BEFORE it checks scope, so the status says what is needed:
 *   - 200: the token is real.
 *   - 403 "Token missing required scope": the token is real but was minted without
 *     `read` (a report-only CI token). The tools that need a scope say so themselves;
 *     the token is still the caller's own, so it passes.
 *   - 401: the Cloud does not know the token (unknown, revoked or expired).
 *   - anything else (a 5xx, a timeout, a redirect, a refused connection, a 429, a body
 *     that is not the Cloud's): the question was not answered. That is NOT "valid":
 *     the caller is refused with a 503, so an outage fails closed.
 * A route made for the purpose (`GET /api/v1/whoami`: authenticate, return the org id
 * and scopes, no scope required, no data) would be cheaper and would not need the 403
 * rule; until the Cloud has one this is the closest existing route.
 *
 * Answers are cached by a hash of the token (never the token): a positive for a
 * minute, a negative for a few seconds, each in its own bounded table so a flood of
 * made-up tokens can evict nothing a real user has earned. Concurrent checks of one
 * token share one Cloud call, and the number of Cloud calls in flight is capped.
 */

import { createHash } from "node:crypto";
import { infraweaverClient } from "./api/client.js";
import { infraweaverApiError } from "./api/errors.js";
import type { Config } from "./config.js";

/** What the Cloud said about a token, or why it could not say. */
type TokenVerdict =
  /** The Cloud accepts the token. */
  | "valid"
  /** The Cloud does not know the token. */
  | "rejected"
  /** The Cloud could not be asked, or did not answer as itself: fail closed. */
  | "unavailable"
  /** Too many checks are already in flight; try again shortly. */
  | "busy";

export interface TokenVerifierOptions {
  /** Where the Cloud is and how long to wait for it. Its `apiToken` is not used. */
  config: Config;
  /** How long a positive answer is reused. Default one minute. */
  positiveTtlMs?: number;
  /** How long a negative answer is reused. Default five seconds. */
  negativeTtlMs?: number;
  /** Most answers held in each table. Default 1024. */
  maxEntries?: number;
  /** Most Cloud calls in flight at once. Default 16. */
  maxConcurrentChecks?: number;
  /** Longest one check waits for the Cloud. Default five seconds, or the Cloud timeout if shorter. */
  checkTimeoutMs?: number;
  /** The clock, for a test. */
  now?: () => number;
}

export interface TokenVerifier {
  /** The Cloud's verdict on `token`, from cache when a recent one is held. */
  verify(token: string): Promise<TokenVerdict>;
}

/** A stable, non-reversible handle for a token: what caches and limits are keyed by. */
export function tokenKey(token: string): string {
  return createHash("sha256").update(token).digest("hex").slice(0, 32);
}

/** A table of expiring answers, bounded by count: the oldest goes first. */
class AnswerTable {
  private readonly entries = new Map<string, number>();

  constructor(
    private readonly maxEntries: number,
    private readonly now: () => number,
  ) {}

  has(key: string): boolean {
    const expires = this.entries.get(key);
    if (expires === undefined) return false;
    if (expires <= this.now()) {
      this.entries.delete(key);
      return false;
    }
    return true;
  }

  set(key: string, ttlMs: number): void {
    this.entries.delete(key);
    this.entries.set(key, this.now() + ttlMs);
    while (this.entries.size > this.maxEntries) {
      const oldest = this.entries.keys().next();
      if (oldest.done) break;
      this.entries.delete(oldest.value);
    }
  }
}

const DEFAULT_CHECK_TIMEOUT_MS = 5000;

export function createTokenVerifier(options: TokenVerifierOptions): TokenVerifier {
  const {
    config,
    positiveTtlMs = 60_000,
    negativeTtlMs = 5_000,
    maxEntries = 1024,
    maxConcurrentChecks = 16,
    checkTimeoutMs = DEFAULT_CHECK_TIMEOUT_MS,
    now = Date.now,
  } = options;
  const accepted = new AnswerTable(maxEntries, now);
  const refused = new AnswerTable(maxEntries, now);
  const inFlight = new Map<string, Promise<TokenVerdict>>();
  const timeoutMs = Math.min(config.timeoutMs, checkTimeoutMs);

  async function ask(token: string): Promise<TokenVerdict> {
    const client = new infraweaverClient({ ...config, apiToken: token, timeoutMs });
    try {
      await client.getJson<unknown>({ path: "/api/crosswalk" });
      return "valid";
    } catch (error) {
      if (!(error instanceof infraweaverApiError)) return "unavailable";
      if (error.status === 401) return "rejected";
      // Authenticated, but minted without the `read` scope: the Cloud checks the
      // bearer first and the scope second, so this answer proves the token is real.
      if (error.status === 403 && error.code?.startsWith("Token missing required scope")) {
        return "valid";
      }
      return "unavailable";
    }
  }

  return {
    async verify(token) {
      const key = `${config.apiUrl}\0${tokenKey(token)}`;
      if (accepted.has(key)) return "valid";
      if (refused.has(key)) return "rejected";
      const pending = inFlight.get(key);
      if (pending) return pending;
      if (inFlight.size >= maxConcurrentChecks) return "busy";

      const check = ask(token).then((verdict) => {
        if (verdict === "valid") accepted.set(key, positiveTtlMs);
        else if (verdict === "rejected") refused.set(key, negativeTtlMs);
        return verdict;
      });
      inFlight.set(key, check);
      try {
        return await check;
      } finally {
        inFlight.delete(key);
      }
    },
  };
}
