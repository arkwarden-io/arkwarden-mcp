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
 *
 * Identity: the bearer is the caller's OWN infraweaver token, and it is what each
 * request's server asks the Cloud with. The app holds no token of its own, so a
 * request without one is refused (401) rather than answered under a shared one.
 */

import { createMcpExpressApp } from "@modelcontextprotocol/express";
import { toNodeHandler } from "@modelcontextprotocol/node";
import {
  type AuthInfo,
  createMcpHandler,
  localhostAllowedHostnames,
} from "@modelcontextprotocol/server";
import express, {
  type ErrorRequestHandler,
  type Express,
  type Request,
} from "express";
import type { Config } from "./config.js";
import { allowedHostname, bearerToken, isLoopbackBind } from "./httpSecurity.js";
import { logger } from "./logger.js";
import { createServer } from "./server.js";

/** What a request body may be. Tool calls are small; the largest input is an
 *  evidence bundle handed to `infraweaver_verify_evidence`. */
const JSON_LIMIT = "4mb";

/** An Express request carrying the caller's token for the Node adapter to forward. */
type AuthedRequest = Request & { auth?: AuthInfo };

export interface HttpAppOptions {
  /** Cloud URL, timeout and write-tool switch. Its `apiToken` is ignored: each
   *  request is served with the token its own client sent. */
  config: Config;
  /** Interface the caller will bind; drives the SDK's Host validation defaults. */
  host: string;
  /** Host allow-list for DNS-rebinding protection (required off loopback).
   *  Hostnames; a `:port` suffix is ignored, as the SDK compares hostnames only. */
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
  const { config, host, allowedHosts, allowedOrigins, maxInflight } = options;

  // The SDK only turns on its own localhost Host/Origin validation for a bind of
  // exactly 127.0.0.1, localhost or ::1. Any other loopback bind (127.0.0.2,
  // LOCALHOST) would get NO DNS-rebinding protection, so for loopback the lists
  // are always spelled out: the localhost names plus the bind address a client
  // actually dials.
  const loopbackHostnames = isLoopbackBind(host)
    ? [...new Set([...localhostAllowedHostnames(), allowedHostname(host)])]
    : [];
  // An explicit list ALSO keeps the loopback names: the container's own
  // healthcheck dials 127.0.0.1, and a Host of "localhost" cannot be a rebound
  // attacker's name, so keeping them costs nothing and keeps the container healthy.
  const hostnames =
    allowedHosts.length > 0
      ? [...new Set([...allowedHosts.map(allowedHostname), ...localhostAllowedHostnames()])]
      : loopbackHostnames;
  // The SDK validates Origin by HOSTNAME; the CORS echo below needs the full
  // origin. One env var, two spellings.
  const allowedOriginHostnames =
    allowedOrigins.length > 0
      ? allowedOrigins.map((origin) => new URL(origin).hostname)
      : loopbackHostnames;
  // The SDK app owns Host/Origin validation and the JSON body parser. It is
  // mounted LAST, behind `app` below, so CORS, the bearer gate and the in-flight
  // cap all run before a single byte of a body is read or parsed.
  const sdkApp = createMcpExpressApp({
    host,
    ...(hostnames.length > 0 ? { allowedHosts: hostnames } : {}),
    ...(allowedOriginHostnames.length > 0 ? { allowedOrigins: allowedOriginHostnames } : {}),
    jsonLimit: JSON_LIMIT,
  });
  sdkApp.disable("x-powered-by");
  const app = express();
  app.disable("x-powered-by");

  // Opt-in CORS for browser clients, and the ONLY place an OPTIONS request is
  // answered. The SDK validates Origin; it does not emit the response headers a
  // browser needs, so those stay here. A preflight is never passed on: the SDK app
  // would read and parse its body before answering, ahead of the bearer gate and
  // the in-flight cap. It is answered 204 for a configured origin and 403 for
  // anyone else (including every caller when CORS is off), with no CORS headers
  // and no detail, and the connection is closed when a body was announced.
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
      const hasBody =
        req.headers["transfer-encoding"] !== undefined ||
        (req.headers["content-length"] !== undefined && req.headers["content-length"] !== "0");
      if (hasBody) res.set("Connection", "close");
      res.status(allowed ? 204 : 403).end();
      return;
    }
    next();
  });

  // The caller's own infraweaver token is the bearer, and is what the Cloud is asked
  // with: there is no token of the server's to fall back on, so a request without a
  // well-formed one is refused here, before its body is read. Registered on the /mcp
  // path only so /healthz stays reachable by a container platform's healthcheck. The
  // token is handed on as `req.auth`, which the Node adapter forwards to the server
  // factory below; the refusal never says what was presented.
  app.use("/mcp", (req, res, next) => {
    const token = bearerToken(req.headers.authorization);
    if (token === null) {
      // `Connection: close`: the unread body is not drained for a caller that
      // has not authenticated.
      res.set("Connection", "close");
      res.set("WWW-Authenticate", 'Bearer realm="infraweaver-mcp"');
      res.status(401).json({
        jsonrpc: "2.0",
        error: {
          code: -32001,
          message: "Unauthorized: send your own infraweaver token (iwvr_…) as the bearer.",
        },
        id: null,
      });
      return;
    }
    (req as AuthedRequest).auth = { token, clientId: "infraweaver-token", scopes: [] };
    next();
  });

  // Liveness probe (for a container platform's healthcheck).
  // Says nothing about configuration: an unauthenticated caller learns only that
  // the process is up.
  sdkApp.get("/healthz", (_req, res) => {
    res.json({ status: "ok", service: "infraweaver-mcp" });
  });

  // Cap simultaneous in-flight requests so a flood can't exhaust memory. With
  // no sessions, concurrency is the only thing to bound.
  let inflight = 0;
  app.use("/mcp", (_req, res, next) => {
    if (inflight >= maxInflight) {
      res.set("Connection", "close");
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

  // One server per request, built with THAT request's token; the tools are
  // stateless reads, so there is nothing to carry across calls and no way for one
  // caller's token to be seen by another's server. The configured `apiToken` is
  // never used here: a hosted server holds none.
  // `onerror` fires for every request the handler refuses — a 2025-era client,
  // a stray GET — as well as for genuine faults. Those refusals are the caller's
  // problem, answered with a diagnosable JSON-RPC error, so they are a warning
  // here rather than an error that would page someone.
  const handler = createMcpHandler(
    (ctx) => {
      const token = ctx.authInfo?.token;
      // Unreachable behind the gate; a server without the caller's token must not be
      // built, or it would answer as nobody.
      if (!token) throw new Error("no per-request token: refusing to build a server");
      return createServer({ config: { ...config, apiToken: token } });
    },
    {
      legacy: "reject",
      onerror: (error) => logger.warn("mcp request refused", { error: error.message }),
    },
  );
  const node = toNodeHandler(handler, {
    onerror: (error) => logger.error("request adapter error", { error: error.message }),
  });
  // `createMcpExpressApp` already parsed the JSON body; hand it over rather than
  // re-reading a consumed stream.
  sdkApp.all("/mcp", (req, res) => void node(req, res, req.body));

  // Last in the chain. Without it Express answers a thrown error — most often a
  // malformed JSON body rejected by the SDK's parser — with its HTML error page,
  // stack trace included. A JSON-RPC client gets a JSON-RPC error instead.
  const onError: ErrorRequestHandler = (error, _req, res, next) => {
    if (res.headersSent) return next(error);
    const e = error as { type?: unknown; status?: unknown; message?: unknown };
    const parseError = e.type === "entity.parse.failed";
    const status =
      typeof e.status === "number" && e.status >= 400 && e.status < 600 ? e.status : 500;
    logger.warn("http request failed", { status, error: String(e.message) });
    res.status(status).json({
      jsonrpc: "2.0",
      error: parseError
        ? { code: -32700, message: "Parse error: the request body is not valid JSON." }
        : { code: -32603, message: "Internal error." },
      id: null,
    });
  };
  sdkApp.use(onError);

  // Everything above this line ran before the parser; the SDK app comes last.
  app.use(sdkApp);

  return { app, close: () => handler.close() };
}
