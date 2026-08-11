#!/usr/bin/env node
/**
 * Streamable HTTP entrypoint — a hostable transport for remote or browser-based
 * MCP clients.
 *
 * STATELESS by design: every POST /mcp builds a fresh server + transport, answers
 * the one request, and tears both down. There is no session map, no
 * `Mcp-Session-Id`, and no server→client SSE stream.
 *
 * Why stateless (changed 2026-07-31):
 *   - This server is a pure read proxy over infraweaver Cloud. No tool carries
 *     state between calls, so a session only ever held a server instance we
 *     could rebuild for free — it bought nothing and cost an eviction sweep, a
 *     capacity cap, and a whole class of "unknown session" failure modes.
 *   - It is where the protocol is going. The 2026-07-28 MCP specification
 *     REMOVES protocol-level sessions and the `Mcp-Session-Id` header outright
 *     (SEP-2567), along with the initialize handshake and SSE resumability.
 *     Running stateless on the current SDK means the eventual move to SDK v2 is
 *     a dependency swap, not a rearchitecture.
 *   - Stateless requests scale horizontally: any replica can answer any request,
 *     so this can sit behind a load balancer without sticky routing.
 *
 * Security posture:
 *   - Binds 127.0.0.1 by default. Exposing it (INFRAWEAVER_MCP_BIND_ADDRESS=0.0.0.0)
 *     REQUIRES a bearer token (INFRAWEAVER_MCP_AUTH_TOKEN) — /mcp is a proxy to
 *     infraweaver Cloud under this server's single org token, so an unauthenticated
 *     non-loopback bind is an open proxy. The server refuses to boot in that state.
 *   - DNS-rebinding protection (Host header allow-list) is ON by default so a
 *     malicious web page can't drive a localhost server via a rebound DNS name.
 *   - CORS is OFF unless an origin allow-list is set — a local IDE doesn't need
 *     cross-origin browser access, and opening it by default is a foot-gun.
 *   - In-flight requests are capped so a flood can't exhaust memory.
 */

import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import express, { type Request, type Response } from "express";
import { loadConfig } from "./config.js";
import {
  assertBindIsSafe,
  bearerMatches,
  isLoopbackBind,
} from "./httpSecurity.js";
import { logger } from "./logger.js";
import { createServer } from "./server.js";

const config = loadConfig();
const PORT = parsePositiveInt(process.env.PORT, 3010);

/** Interface to bind. Loopback by default; opt into 0.0.0.0 for hosting. */
const BIND_ADDRESS =
  process.env.INFRAWEAVER_MCP_BIND_ADDRESS?.trim() || "127.0.0.1";
/** Bearer token gating /mcp. Required for a non-loopback bind; optional (extra
 * hardening) on loopback. */
const AUTH_TOKEN = process.env.INFRAWEAVER_MCP_AUTH_TOKEN?.trim() || null;

// Fail fast rather than silently serving an open proxy to the network.
try {
  assertBindIsSafe(BIND_ADDRESS, AUTH_TOKEN);
} catch (err) {
  logger.error("unsafe HTTP transport configuration", {
    error: err instanceof Error ? err.message : String(err),
  });
  process.exit(1);
}

function csv(raw: string | undefined): string[] {
  return (raw ?? "")
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

function parsePositiveInt(raw: string | undefined, fallback: number): number {
  if (!raw) return fallback;
  const n = Number.parseInt(raw, 10);
  return Number.isFinite(n) && n > 0 ? n : fallback;
}

const allowedHosts = csv(process.env.INFRAWEAVER_MCP_ALLOWED_HOSTS);
const defaultHosts = [
  `127.0.0.1:${PORT}`,
  `localhost:${PORT}`,
  "127.0.0.1",
  "localhost",
];
const hosts = allowedHosts.length > 0 ? allowedHosts : defaultHosts;
const allowedOrigins = csv(process.env.INFRAWEAVER_MCP_ALLOWED_ORIGINS);

/** Cap simultaneous in-flight requests so a flood can't exhaust memory. Replaces
 * the old session cap: with no sessions, concurrency is the only thing to bound. */
const MAX_INFLIGHT = parsePositiveInt(
  process.env.INFRAWEAVER_MCP_MAX_INFLIGHT,
  64,
);
let inflight = 0;

const app = express();
app.use(express.json({ limit: "4mb" }));

// Opt-in CORS for browser clients.
if (allowedOrigins.length > 0) {
  app.use((req, res, next) => {
    const origin = req.headers.origin;
    const allowed = Boolean(origin && allowedOrigins.includes(origin));
    if (allowed && origin) {
      res.setHeader("Access-Control-Allow-Origin", origin);
      res.setHeader("Vary", "Origin");
      // Stateless: no Mcp-Session-Id and no Last-Event-ID (SSE resumability is
      // gone), so neither is allowed or exposed. The protocol-version echo stays.
      res.setHeader(
        "Access-Control-Allow-Headers",
        "Content-Type, Accept, MCP-Protocol-Version",
      );
      res.setHeader("Access-Control-Allow-Methods", "POST, OPTIONS");
    }
    if (req.method === "OPTIONS") {
      // Only answer the preflight affirmatively for an allowed origin; otherwise let
      // it fall through (no CORS headers set → the browser blocks it anyway).
      res.sendStatus(allowed ? 204 : 403);
      return;
    }
    next();
  });
}

// Bearer auth on the MCP endpoint whenever a token is configured (required for a
// non-loopback bind; optional hardening on loopback). Registered on the /mcp path
// only so /healthz stays reachable by a container platform's healthcheck.
if (AUTH_TOKEN) {
  app.use("/mcp", (req, res, next) => {
    // CORS preflight carries no Authorization header by design — let it through
    // (the CORS middleware above already answered it for allowed origins).
    if (req.method === "OPTIONS") return next();
    if (!bearerMatches(req.headers.authorization, AUTH_TOKEN)) {
      res.status(401).json({
        jsonrpc: "2.0",
        error: {
          code: -32001,
          message: "Unauthorized: missing or invalid bearer token.",
        },
        id: null,
      });
      return;
    }
    next();
  });
}

// Liveness probe (for a container platform's healthcheck).
app.get("/healthz", (_req, res) => {
  res.json({
    status: "ok",
    service: "infraweaver-mcp",
    authenticated: config.apiToken !== null,
  });
});

app.post("/mcp", async (req: Request, res: Response) => {
  if (inflight >= MAX_INFLIGHT) {
    res.status(503).json({
      jsonrpc: "2.0",
      error: { code: -32000, message: "Server at capacity; try again later." },
      id: null,
    });
    return;
  }

  inflight += 1;
  // One server + transport per request. Both are disposable: the tools are
  // stateless reads, so there is nothing to carry across calls.
  const server = createServer({ config });
  const transport = new StreamableHTTPServerTransport({
    // undefined ⇒ stateless: no session id is minted, none is validated, and no
    // Mcp-Session-Id header is emitted.
    sessionIdGenerator: undefined,
    // Answer with a plain JSON body rather than an SSE stream. Simpler for
    // clients and proxies, and the direction the 2026-07-28 spec takes.
    enableJsonResponse: true,
    enableDnsRebindingProtection: true,
    allowedHosts: hosts,
  });

  try {
    await server.connect(transport);
    await transport.handleRequest(req, res, req.body);
  } finally {
    // Tear down once the response is finished, whatever the outcome.
    const cleanup = (): void => {
      inflight -= 1;
      void transport.close();
      void server.close();
    };
    if (res.writableEnded) cleanup();
    else res.once("close", cleanup);
  }
});

// Sessions are gone, so the endpoints that only existed to serve them are too:
// GET opened the server→client SSE stream, DELETE terminated a session. Answer
// 405 with an explicit reason rather than a bare Express 404, so a client built
// against the old stateful contract gets a diagnosable error.
function methodNotAllowed(_req: Request, res: Response): void {
  res
    .status(405)
    .set("Allow", "POST")
    .json({
      jsonrpc: "2.0",
      error: {
        code: -32000,
        message:
          "This server is stateless: only POST /mcp is supported. There are no sessions to stream from (GET) or terminate (DELETE).",
      },
      id: null,
    });
}
app.get("/mcp", methodNotAllowed);
app.delete("/mcp", methodNotAllowed);

// Express 5 auto-forwards rejected async handlers here. Return a JSON-RPC-shaped
// error rather than Express's default HTML 500, and never leak a stack trace.
app.use(
  (err: unknown, _req: Request, res: Response, _next: express.NextFunction) => {
    logger.error("unhandled request error", {
      error: err instanceof Error ? err.message : String(err),
    });
    if (res.headersSent) return;
    res.status(500).json({
      jsonrpc: "2.0",
      error: { code: -32603, message: "Internal server error." },
      id: null,
    });
  },
);

const httpServer = app.listen(PORT, BIND_ADDRESS, () => {
  logger.info("streamable-http server ready", {
    url: `http://${BIND_ADDRESS}:${PORT}/mcp`,
    bind: BIND_ADDRESS,
    mode: "stateless",
    auth: AUTH_TOKEN
      ? "bearer required"
      : `disabled (loopback: ${isLoopbackBind(BIND_ADDRESS)})`,
    apiUrl: config.apiUrl,
    authenticated: config.apiToken !== null,
    allowedHosts: hosts,
    cors: allowedOrigins.length > 0 ? allowedOrigins : "disabled",
    maxInflight: MAX_INFLIGHT,
  });
});

function shutdown(signal: string): void {
  logger.info(`received ${signal}, shutting down`);
  httpServer.close(() => process.exit(0));
}
process.on("SIGINT", () => shutdown("SIGINT"));
process.on("SIGTERM", () => shutdown("SIGTERM"));
