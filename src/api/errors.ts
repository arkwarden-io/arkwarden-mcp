/**
 * A user-facing error carrying an HTTP-ish status and an actionable message.
 * Tool handlers catch this and turn it into an `isError` MCP result rather than
 * crashing the transport.
 */
import { cleanText, MAX_IDENTIFIER_CHARS, MAX_MESSAGE_CHARS } from "../sanitize.js";

export class infraweaverApiError extends Error {
  readonly status: number;
  readonly code: string | undefined;

  constructor(status: number, message: string, code?: string) {
    super(message);
    this.name = "infraweaverApiError";
    this.status = status;
    this.code = code;
  }
}

/**
 * Map a Cloud API status/body into a concrete, actionable message. The Cloud
 * routes return `{ error, message? }` on failure; surface the friendliest thing
 * we can so an agent (or its human) knows exactly what to fix.
 */
export function describeApiFailure(
  status: number,
  body: unknown,
  context: { owner?: string; repo?: string; path?: string; hosted?: boolean },
): infraweaverApiError {
  const parsed = parseErrorBody(body);
  const target =
    context.owner && context.repo
      ? ` for ${context.owner}/${context.repo}`
      : "";

  switch (status) {
    case 400:
      return new infraweaverApiError(
        400,
        parsed.message ?? "The request was rejected as invalid.",
        parsed.code,
      );
    case 401:
      return new infraweaverApiError(
        401,
        context.hosted
          ? "Unauthorized. infraweaver Cloud did not accept the token this client sent as its bearer. Send a valid iwvr_… token (Dashboard → Settings → Tokens) in the Authorization header."
          : "Unauthorized. Set INFRAWEAVER_API_TOKEN to a valid iwvr_… org token (Dashboard → Settings → Tokens).",
        parsed.code,
      );
    case 402:
      return new infraweaverApiError(
        402,
        parsed.message ??
          "Payment required — this repository or compliance framework needs a paid infraweaver plan.",
        parsed.code,
      );
    case 403:
      return new infraweaverApiError(
        403,
        parsed.message ?? describeMissingScope(context.path),
        parsed.code,
      );
    case 404:
      // Path-aware, like describeMissingScope: the crosswalk route's 404 means
      // "unknown framework id", and telling that user to check their repository
      // connection sends them debugging the wrong thing entirely.
      return new infraweaverApiError(
        404,
        context.path?.includes("/crosswalk") && parsed.code === "unknown_framework"
          ? `Unknown compliance framework${target}. Call infraweaver_crosswalk without a framework id to list the frameworks this org's plan carries.`
          : context.path?.includes("/remediations/")
            ? `Remediation not found${target}. The id may be wrong, or belong to another repository: use the remediationId infraweaver_remediate returned for this repo.`
            : `Not found${target}. The repository may not be connected to this infraweaver org yet, or its first report hasn't landed.`,
        parsed.code,
      );
    case 429:
      return new infraweaverApiError(
        429,
        "Rate limited by infraweaver Cloud. Retry shortly.",
        parsed.code,
      );
    default:
      if (status >= 500) {
        return new infraweaverApiError(
          status,
          `infraweaver Cloud returned a server error (${status}). ${parsed.message ?? "Try again later."}`,
          parsed.code,
        );
      }
      return new infraweaverApiError(
        status,
        parsed.message ??
          `Unexpected response (${status}) from infraweaver Cloud.`,
        parsed.code,
      );
  }
}

/**
 * Name the scope the FAILED call actually needed. A 403 here is reachable from
 * two different scopes, and quoting the wrong one sends the reader off to re-mint
 * a token that already had what they were missing. The Cloud's own 403 body only
 * says "Token missing required scope: …" under `error`, which lands in `code` and
 * never in the user-facing message — so this text is what a human reads in their
 * editor. Derived from the request path; falls back to both when unrecognized.
 */
const REMINT = "Re-mint the token at Dashboard → Settings → Tokens.";

function describeMissingScope(path: string | undefined): string {
  if (path?.includes("/remediations")) {
    return `Forbidden. infraweaver_remediate and infraweaver_remediation_status need an org token carrying the remediate:write scope — human-minted org tokens have it, machine/CI tokens deliberately don't. ${REMINT}`;
  }
  if (path?.includes("/evidence-export")) {
    // infraweaver_findings reads the same route (?format=cyclonedx), so name
    // both — a findings 403 must not blame a tool the user never called.
    return `Forbidden. infraweaver_findings and infraweaver_evidence_export need an org token carrying the evidence:read scope. ${REMINT}`;
  }
  return `Forbidden. The token lacks the scope for this call: infraweaver_evidence_export needs evidence:read, and infraweaver_remediate / infraweaver_remediation_status need remediate:write. ${REMINT}`;
}

function parseErrorBody(body: unknown): { message?: string; code?: string } {
  if (body && typeof body === "object") {
    const record = body as Record<string, unknown>;
    // Bounded and stripped: this text is returned to an agent as a tool result.
    const message =
      typeof record.message === "string"
        ? cleanText(record.message, MAX_MESSAGE_CHARS)
        : undefined;
    const code =
      typeof record.error === "string"
        ? cleanText(record.error, MAX_IDENTIFIER_CHARS)
        : undefined;
    return { ...(message ? { message } : {}), ...(code ? { code } : {}) };
  }
  if (typeof body === "string" && body.trim().length > 0)
    return { message: cleanText(body.trim(), MAX_MESSAGE_CHARS) };
  return {};
}
