/**
 * A user-facing error carrying an HTTP-ish status and an actionable message.
 * Tool handlers catch this and turn it into an `isError` MCP result rather than
 * crashing the transport.
 */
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
  context: { owner?: string; repo?: string },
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
        "Unauthorized. Set INFRAWEAVER_API_TOKEN to a valid iwvr_… org token (Dashboard → Settings → Tokens).",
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
        parsed.message ??
          "Forbidden. The token lacks the scope for this call (evidence_export needs the evidence:read scope).",
        parsed.code,
      );
    case 404:
      return new infraweaverApiError(
        404,
        `Not found${target}. The repository may not be connected to this infraweaver org yet, or its first report hasn't landed.`,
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

function parseErrorBody(body: unknown): { message?: string; code?: string } {
  if (body && typeof body === "object") {
    const record = body as Record<string, unknown>;
    const message =
      typeof record.message === "string" ? record.message : undefined;
    const code = typeof record.error === "string" ? record.error : undefined;
    return { ...(message ? { message } : {}), ...(code ? { code } : {}) };
  }
  if (typeof body === "string" && body.trim().length > 0)
    return { message: body.trim() };
  return {};
}
