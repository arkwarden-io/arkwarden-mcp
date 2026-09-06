/**
 * The Streamable HTTP application, built from explicit options so the transport's
 * security posture — bearer gate, Host/Origin validation, in-flight cap — can be
 * exercised by a test on an ephemeral port. `http.ts` resolves the same options
 * from the environment and listens; nothing here reads `process.env` or binds a
 * socket.
 *
 * Protocol: 2026-07-28 only (`legacy: "reject"`). Every request is
 * self-contained — the SDK's per-request handler builds a fresh server for each
 * one, there is no session and no handshake — so any replica can answer any
 * request and the server scales horizontally with no sticky routing.
 *
 * What the SDK owns and what stays here:
 *   - `createMcpExpressApp` validates `Host` (DNS-rebinding protection) and
 *     `Origin`, and parses JSON bodies. `allowedHosts` must be spelled out for a
 *     non-loopback bind; the loopback defaults cover local use.
 *   - `createMcpHandler` answers every verb on the endpoint and refuses 2025-era
 *     traffic, so the hand-written 405s and session plumbing are gone.
 *   - The bearer gate, CORS response headers and the in-flight cap are product
 *     decisions the SDK does not make, and remain plain middleware.
 */

import { createMcpExpressApp } from "@modelcontextprotocol/express";
import { toNodeHandler } from "@modelcontextprotocol/node";
import { createMcpHandler } from "@modelcontextprotocol/server";
import type { Express } from "express";
import type { Config } from "./config.js";
import { bearerMatches } from "./httpSecurity.js";
import { logger } from "./logger.js";
import { createServer } from "./server.js";

export interface HttpAppOptions {
  config: Config;
  /** Interface the caller will bind; drives the SDK's Host validation defaults. */
  host: string;
  /** Bearer token gating /mcp; null leaves the endpoint open (loopback only). */
  authToken: string | null;
  /** Host allow-list for DNS-rebinding protection (required off loopback). */
  allowedHosts: string[];
  /** CORS origin allow-list; empty keeps CORS off. */
  allowedOrigins: string[];
  /** Cap on simultaneous in-flight /mcp requests. */
  maxInflight: number;
}

export interface HttpApp {
  app: Express;
  /** Releases the handler's resources; call on shutdown. */
  close: () => Promise<void>;
}

export function createHttpApp(options: HttpAppOptions): HttpApp {
  const { config, host, authToken, allowedHosts, allowedOrigins, maxInflight } = options;

  // The SDK validates Origin by HOSTNAME; the CORS echo below needs the full
  // origin. One env var, two spellings.
  const allowedOriginHostnames = allowedOrigins.map((origin) => new URL(origin).hostname);
  const app = createMcpExpressApp({
    host,
    ...(allowedHosts.length > 0 ? { allowedHosts } : {}),
    ...(allowedOriginHostnames.length > 0 ? { allowedOrigins: allowedOriginHostnames } : {}),
    jsonLimit: "4mb",
  });

  // Opt-in CORS for browser clients. The SDK validates Origin; it does not emit
  // the response headers a browser needs, so those stay here.
  if (allowedOrigins.length > 0) {
    app.use((req, res, next) => {
      const origin = req.headers.origin;
      const allowed = Boolean(origin && allowedOrigins.includes(origin));
      if (allowed && origin) {
        res.setHeader("Access-Control-Allow-Origin", origin);
        res.setHeader("Vary", "Origin");
        res.setHeader(
          "Access-Control-Allow-Headers",
          "Content-Type, Accept, Authorization, MCP-Protocol-Version, Mcp-Method, Mcp-Name",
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
  if (authToken) {
    app.use("/mcp", (req, res, next) => {
      // CORS preflight carries no Authorization header by design — let it through
      // (the CORS middleware above already answered it for allowed origins).
      if (req.method === "OPTIONS") return next();
      if (!bearerMatches(req.headers.authorization, authToken)) {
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

  // Cap simultaneous in-flight requests so a flood can't exhaust memory. With
  // no sessions, concurrency is the only thing to bound.
  let inflight = 0;
  app.use("/mcp", (req, res, next) => {
    if (req.method === "OPTIONS") return next();
    if (inflight >= maxInflight) {
      res.status(503).json({
        jsonrpc: "2.0",
        error: { code: -32000, message: "Server at capacity; try again later." },
        id: null,
      });
      return;
    }
    inflight += 1;
    res.once("close", () => {
      inflight -= 1;
    });
    next();
  });

  // One server per request; the tools are stateless reads, so there is nothing
  // to carry across calls.
  // `onerror` fires for every request the handler refuses — a 2025-era client,
  // a stray GET — as well as for genuine faults. Those refusals are the caller's
  // problem, answered with a diagnosable JSON-RPC error, so they are a warning
  // here rather than an error that would page someone.
  const handler = createMcpHandler(() => createServer({ config }), {
    legacy: "reject",
    onerror: (error) => logger.warn("mcp request refused", { error: error.message }),
  });
  const node = toNodeHandler(handler, {
    onerror: (error) => logger.error("request adapter error", { error: error.message }),
  });
  // `createMcpExpressApp` already parsed the JSON body; hand it over rather than
  // re-reading a consumed stream.
  app.all("/mcp", (req, res) => void node(req, res, req.body));

  return { app, close: () => handler.close() };
}
