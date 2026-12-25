/**
 * Diagnostics logger.
 *
 * In the stdio transport, stdout is the JSON-RPC channel — a stray `console.log`
 * there corrupts the protocol stream and the client disconnects. So every
 * diagnostic goes to **stderr**, which the host surfaces as server logs. The HTTP
 * transport shares the same sink for consistency.
 */

type Level = "debug" | "info" | "warn" | "error";

// The full ladder: these names are also the accepted values of
// ARKWARDEN_MCP_LOG_LEVEL. `warn` is what a refused request logs at (an unknown
// protocol version, a stray GET — the caller's fault, answered with a JSON-RPC error), and
// it is how `scripts/smoke.mjs` silences the startup lines without hiding a real
// failure.
const LEVEL_ORDER: Record<Level, number> = {
  debug: 10,
  info: 20,
  warn: 30,
  error: 40,
};

function threshold(): number {
  const raw = process.env.ARKWARDEN_MCP_LOG_LEVEL?.toLowerCase();
  if (raw && raw in LEVEL_ORDER) return LEVEL_ORDER[raw as Level];
  return LEVEL_ORDER.info;
}

function emit(
  level: Level,
  message: string,
  meta?: Record<string, unknown>,
): void {
  if (LEVEL_ORDER[level] < threshold()) return;
  const line =
    meta && Object.keys(meta).length > 0
      ? `${level.toUpperCase()} ${message} ${safeJson(meta)}`
      : `${level.toUpperCase()} ${message}`;
  process.stderr.write(`[arkwarden-mcp] ${line}\n`);
}

function safeJson(value: unknown): string {
  try {
    return JSON.stringify(value);
  } catch {
    return "[unserializable]";
  }
}

export const logger = {
  debug: (m: string, meta?: Record<string, unknown>) => emit("debug", m, meta),
  info: (m: string, meta?: Record<string, unknown>) => emit("info", m, meta),
  warn: (m: string, meta?: Record<string, unknown>) => emit("warn", m, meta),
  error: (m: string, meta?: Record<string, unknown>) => emit("error", m, meta),
};
