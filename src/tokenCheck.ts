/**
 * Does ArkWarden Cloud accept this token? The hosted transport asks once per token,
 * before it reads a body or builds a server, so a made-up `akw_…` string never gets
 * to run a tool.
 *
 * The question is put to `GET /api/v1/whoami`, the route the Cloud keeps for exactly
 * this: it authenticates the bearer, requires no scope, reads no data, and answers
 * `{ org_id, scopes, kind }`. A token minted with any scope, however narrow, passes.
 *   - 200 with that body: the token is real.
 *   - 401: the Cloud does not know the token (unknown, revoked or expired).
 *   - anything else (a 5xx, a timeout, a redirect, a refused connection, a 404 from an
 *     older Cloud, a 403, a 429, a 200 whose body is not a whoami answer): the question
 *     was not answered. That is NOT "valid": the caller is refused with a 503, so an
 *     outage fails closed. A 403 in particular is never read as proof of a real token.
 * The `org_id` of an accepted token is kept with its cached answer, so the transport can
 * count a request against its organisation without asking again. The scopes the Cloud
 * reports are checked for shape and then dropped: nothing here
 * uses them (each tool states its own scope error), and a verdict that carried them
 * would be one more place a token's detail could end up in a log.
 *
 * Answers are cached by a hash of the token (never the token): a positive for a
 * minute, a negative for a few seconds, each in its own bounded table so a flood of
 * made-up tokens can evict nothing a real user has earned. Concurrent checks of one
 * token share one Cloud call, and the number of Cloud calls in flight is capped.
 *
 * A flood of made-up tokens is also met at the source. Each uncached check is charged
 * to the caller's network address: one address may have only a quarter of the check
 * slots in use at once and only so many new checks a minute, past which it is told
 * to wait (`limited`) and the Cloud is not asked. That leaves the other slots for the
 * real tokens of other addresses. Cached answers cost the Cloud nothing and are not
 * charged. The address is the socket's: behind a reverse proxy every caller shares
 * the proxy's, so size the per-minute limit for the whole deployment.
 */

import { createHash } from "node:crypto";
import { arkwardenClient } from "./api/client.js";
import { arkwardenApiError } from "./api/errors.js";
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
  | "busy"
  /** This address has used up its share of new checks; wait (see `retryAfterSeconds`). */
  | "limited";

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
  /** Most of those one address may hold at once. Default a quarter, at least one. */
  maxConcurrentChecksPerAddress?: number;
  /** Most new (uncached) checks one address may start in a minute. Default 30. */
  maxChecksPerAddressPerMinute?: number;
  /** Most addresses whose counts are held; the oldest go first. Default 4096. */
  maxAddresses?: number;
  /** Longest one check waits for the Cloud. Default five seconds, or the Cloud timeout if shorter. */
  checkTimeoutMs?: number;
  /** The clock, for a test. */
  now?: () => number;
}

export interface TokenVerifier {
  /**
   * The Cloud's verdict on `token`, from cache when a recent one is held. `address` is
   * who is asking (see `addressKey`): a check that needs the Cloud is charged to it. A
   * call without one is not limited per address.
   */
  verify(token: string, address?: string): Promise<TokenVerdict>;
  /** The organisation the Cloud named for a token it accepted. No Cloud call. */
  organisationOf(token: string): string | undefined;
  /** Whole seconds `address` should wait after a `limited` verdict. At least one. */
  retryAfterSeconds(address: string): number;
}

/** A stable, non-reversible handle for a token: what caches and limits are keyed by. */
export function tokenKey(token: string): string {
  return createHash("sha256").update(token).digest("hex").slice(0, 32);
}

/**
 * What a caller's network address is counted as. An IPv4-mapped IPv6 address is the
 * IPv4 one it carries, and an IPv6 address is counted by its /64, the smallest block
 * a network hands one subscriber: one host cannot dodge the limit by cycling through
 * the addresses of its own prefix. No address at all counts as one shared "unknown".
 */
export function addressKey(address: string | undefined): string {
  if (!address) return "unknown";
  const zone = address.indexOf("%");
  const bare = (zone === -1 ? address : address.slice(0, zone)).toLowerCase();
  const mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/.exec(bare);
  if (mapped?.[1]) return mapped[1];
  if (!bare.includes(":")) return bare;
  const [head = "", tail] = bare.split("::");
  const front = head === "" ? [] : head.split(":");
  const back = tail === undefined || tail === "" ? [] : tail.split(":");
  const groups =
    tail === undefined
      ? front
      : [...front, ...Array<string>(Math.max(0, 8 - front.length - back.length)).fill("0"), ...back];
  return groups
    .slice(0, 4)
    .map((group) => group.replace(/^0+(?=.)/, ""))
    .join(":");
}

/** The route the Cloud keeps for "is this bearer valid?". */
const WHOAMI_PATH = "/api/v1/whoami";

/** The kinds of credential the Cloud's whoami answer names. */
export const WHOAMI_KINDS: readonly string[] = ["oidc", "run_token", "org_token", "dev"];

/** Is `body` the Cloud's whoami answer, `{ org_id, scopes, kind }`? Anything else came from
 *  something that is not the Cloud (a gateway's page, an older release's other route). */
export function isWhoamiAnswer(body: unknown): boolean {
  if (typeof body !== "object" || body === null || Array.isArray(body)) return false;
  const { org_id: orgId, scopes, kind } = body as Record<string, unknown>;
  return (
    typeof orgId === "string" &&
    orgId.length > 0 &&
    Array.isArray(scopes) &&
    scopes.every((scope) => typeof scope === "string") &&
    typeof kind === "string" &&
    WHOAMI_KINDS.includes(kind)
  );
}

/** A table of expiring answers, bounded by count: the oldest goes first. */
class AnswerTable {
  private readonly entries = new Map<string, { expires: number; orgId?: string }>();

  constructor(
    private readonly maxEntries: number,
    private readonly now: () => number,
  ) {}

  has(key: string): boolean {
    const expires = this.entries.get(key)?.expires;
    if (expires === undefined) return false;
    if (expires <= this.now()) {
      this.entries.delete(key);
      return false;
    }
    return true;
  }

  /** The organisation held with an answer, expired or not: read just after `has` or `set`. */
  orgId(key: string): string | undefined {
    return this.entries.get(key)?.orgId;
  }

  set(key: string, ttlMs: number, orgId?: string): void {
    this.entries.delete(key);
    this.entries.set(key, { expires: this.now() + ttlMs, ...(orgId ? { orgId } : {}) });
    while (this.entries.size > this.maxEntries) {
      const oldest = this.entries.keys().next();
      if (oldest.done) break;
      this.entries.delete(oldest.value);
    }
  }
}

const DEFAULT_CHECK_TIMEOUT_MS = 5000;
const WINDOW_MS = 60_000;

/** How many new checks one address has started in its current minute. */
interface AddressWindow {
  startedAt: number;
  count: number;
}

export function createTokenVerifier(options: TokenVerifierOptions): TokenVerifier {
  const {
    config,
    positiveTtlMs = 60_000,
    negativeTtlMs = 5_000,
    maxEntries = 1024,
    maxConcurrentChecks = 16,
    maxChecksPerAddressPerMinute = 30,
    maxAddresses = 4096,
    checkTimeoutMs = DEFAULT_CHECK_TIMEOUT_MS,
    now = Date.now,
  } = options;
  const maxConcurrentChecksPerAddress =
    options.maxConcurrentChecksPerAddress ?? Math.max(1, Math.ceil(maxConcurrentChecks / 4));
  const accepted = new AnswerTable(maxEntries, now);
  const refused = new AnswerTable(maxEntries, now);
  const inFlight = new Map<string, Promise<TokenVerdict>>();
  const keyOf = (token: string): string => `${config.apiUrl}\0${tokenKey(token)}`;
  const inFlightByAddress = new Map<string, number>();
  const windows = new Map<string, AddressWindow>();
  const timeoutMs = Math.min(config.timeoutMs, checkTimeoutMs);

  async function ask(token: string): Promise<{ verdict: TokenVerdict; orgId?: string }> {
    const client = new arkwardenClient({ ...config, apiToken: token, timeoutMs });
    try {
      const body = await client.getJson<unknown>({ path: WHOAMI_PATH });
      return isWhoamiAnswer(body)
        ? { verdict: "valid", orgId: (body as { org_id: string }).org_id }
        : { verdict: "unavailable" };
    } catch (error) {
      if (error instanceof arkwardenApiError && error.status === 401) return { verdict: "rejected" };
      return { verdict: "unavailable" };
    }
  }

  /** The address's count for the minute it is in, started afresh when the last one ended. */
  function windowFor(address: string): AddressWindow {
    const current = windows.get(address);
    if (current && now() - current.startedAt < WINDOW_MS) return current;
    const fresh: AddressWindow = { startedAt: now(), count: 0 };
    // Re-inserted, so the table's order is the order windows began and the oldest goes first.
    windows.delete(address);
    windows.set(address, fresh);
    while (windows.size > maxAddresses) {
      const oldest = windows.keys().next();
      if (oldest.done) break;
      windows.delete(oldest.value);
    }
    return fresh;
  }

  function overShare(address: string): boolean {
    return (
      (inFlightByAddress.get(address) ?? 0) >= maxConcurrentChecksPerAddress ||
      windowFor(address).count >= maxChecksPerAddressPerMinute
    );
  }

  return {
    async verify(token, address) {
      const key = keyOf(token);
      if (accepted.has(key)) return "valid";
      if (refused.has(key)) return "rejected";
      const pending = inFlight.get(key);
      if (pending) return pending;
      const who = address === undefined ? undefined : addressKey(address);
      if (who !== undefined && overShare(who)) return "limited";
      if (inFlight.size >= maxConcurrentChecks) return "busy";

      if (who !== undefined) {
        windowFor(who).count += 1;
        inFlightByAddress.set(who, (inFlightByAddress.get(who) ?? 0) + 1);
      }
      const check = ask(token).then(({ verdict, orgId }) => {
        if (verdict === "valid") accepted.set(key, positiveTtlMs, orgId);
        else if (verdict === "rejected") refused.set(key, negativeTtlMs);
        return verdict;
      });
      inFlight.set(key, check);
      try {
        return await check;
      } finally {
        inFlight.delete(key);
        if (who !== undefined) {
          const left = (inFlightByAddress.get(who) ?? 1) - 1;
          if (left > 0) inFlightByAddress.set(who, left);
          else inFlightByAddress.delete(who);
        }
      }
    },

    organisationOf(token) {
      return accepted.orgId(keyOf(token));
    },

    retryAfterSeconds(address) {
      const who = addressKey(address);
      const window = windows.get(who);
      const spent = window !== undefined && window.count >= maxChecksPerAddressPerMinute;
      if (!window || !spent) return 1;
      return Math.max(1, Math.ceil((window.startedAt + WINDOW_MS - now()) / 1000));
    },
  };
}
