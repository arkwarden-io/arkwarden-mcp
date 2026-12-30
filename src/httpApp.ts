/**
 * The Streamable HTTP application, built from explicit options so the transport's
 * security posture — bearer gate, Host/Origin validation, in-flight cap — can be
 * exercised by a test on an ephemeral port. `http.ts` resolves the same options
 * from the environment and listens; nothing here reads `process.env` or binds a
 * socket.
 *
 * Protocol: 2026-07-28, and the 2025 revisions for clients that still open with
 * `initialize` (`legacy: "stateless"`). Either way the SDK builds a fresh server
 * for each request and keeps no session, so any replica can answer any request and
 * the server scales horizontally with no sticky routing. A 2025-era request cannot
 * be asked anything back, so the write tool refuses it.
 *
 * What the SDK owns and what stays here:
 *   - `createMcpExpressApp` validates `Host` (DNS-rebinding protection) and
 *     `Origin`, and parses JSON bodies. `allowedHosts` must be spelled out for a
 *     non-loopback bind; the loopback defaults cover local use.
 *   - `createMcpHandler` answers every verb on the endpoint, so there are no
 *     hand-written 405s and no session plumbing.
 *   - The bearer gate, CORS response headers and the in-flight cap are product
 *     decisions the SDK does not make, and remain plain middleware.
 *
 * Identity: the bearer is the caller's OWN ArkWarden token, and it is what each
 * request's server asks the Cloud with. The app holds no token of its own, so a
 * request without one is refused (401) rather than answered under a shared one.
 * A token's shape is not proof of anything, so each new token is put to the Cloud
 * once (see `tokenCheck.ts`) before any body is read or any tool runs; one the Cloud
 * does not accept is refused 401, and when the Cloud cannot be asked the request is
 * refused 503, never served on trust. One address may start only so many new checks, so a
 * flood of made-up tokens from it is refused 429 and leaves the Cloud-check slots to others.
 */

import {
  createMcpExpressApp,
  hostHeaderValidation,
  originValidation,
} from "@modelcontextprotocol/express";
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
  type Response,
} from "express";
import type { Config } from "./config.js";
import { allowedHostname, bearerToken, clientAddress, isLoopbackBind } from "./httpSecurity.js";
import { logger } from "./logger.js";
import { createServer } from "./server.js";
import { addressKey, createTokenVerifier, type TokenVerifierOptions, tokenKey } from "./tokenCheck.js";

/** What a request body may be. Tool calls are small; the largest input is an
 *  evidence bundle handed to `arkwarden_verify_evidence`. */
const JSON_LIMIT = "4mb";

/** How long a request has to deliver its whole body once it holds an in-flight slot. A tool call
 *  is a few hundred bytes (the largest, an evidence bundle, is capped at JSON_LIMIT), so this is
 *  generous, and what it prevents is a slot held for the full request timeout by a body that is
 *  trickled a byte at a time. */
const DEFAULT_BODY_TIMEOUT_MS = 10_000;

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
  /** Cap on simultaneous in-flight /mcp requests for ONE token, so one caller cannot
   *  take every slot. Default a quarter of `maxInflight`, at least one. */
  maxInflightPerClient?: number;
  /** Cap on simultaneous in-flight /mcp requests from ONE address (see `trustedProxyHops`),
   *  whatever tokens it sends, so a caller holding several valid tokens cannot take every
   *  slot either. Default half of `maxInflight`, at least one. */
  maxInflightPerAddress?: number;
  /** Cap on simultaneous in-flight /mcp requests for ONE organisation (the `org_id` the Cloud
   *  names for the token), however many tokens and addresses it uses. Default half of
   *  `maxInflight`, at least one. */
  maxInflightPerOrganisation?: number;
  /** Reverse proxies in front of this server (default 0: no forwarded header is read).
   *  With N > 0 a request's address for the per-address token-check limit is the Nth entry
   *  from the right of `X-Forwarded-For`; see `clientAddress`. */
  trustedProxyHops?: number;
  /** Milliseconds a request may take to send its whole body after its headers, before it is
   *  answered 408 and its connection dropped, freeing the in-flight slot it holds. Default 10 s. */
  bodyTimeoutMs?: number;
  /** How the Cloud is asked about a token: cache lifetimes and bounds. For a test. */
  tokenCheck?: Omit<TokenVerifierOptions, "config">;
}

export interface HttpApp {
  app: Express;
  /** Releases the handler's resources; call on shutdown. */
  close: () => Promise<void>;
}

export function createHttpApp(options: HttpAppOptions): HttpApp {
  const { config, host, allowedHosts, allowedOrigins, maxInflight } = options;
  const maxInflightPerClient = Math.min(
    maxInflight,
    options.maxInflightPerClient ?? Math.max(1, Math.ceil(maxInflight / 4)),
  );
  const maxInflightPerAddress = Math.min(
    maxInflight,
    options.maxInflightPerAddress ?? Math.max(1, Math.ceil(maxInflight / 2)),
  );
  const maxInflightPerOrganisation = Math.min(
    maxInflight,
    options.maxInflightPerOrganisation ?? Math.max(1, Math.ceil(maxInflight / 2)),
  );
  const trustedProxyHops = options.trustedProxyHops ?? 0;
  const bodyTimeoutMs = options.bodyTimeoutMs ?? DEFAULT_BODY_TIMEOUT_MS;
  const verifier = createTokenVerifier({ ...options.tokenCheck, config });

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
  // The SDK app owns the JSON body parser (and repeats Host/Origin validation). It is
  // mounted LAST, behind `app` below, and only for /mcp, so Host/Origin validation, CORS,
  // the bearer gate and the in-flight cap all run before a single byte of a body is read
  // or parsed, and no other path reaches the parser at all.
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

  // Host and Origin (DNS-rebinding protection) are the first decision for every request
  // after the preflight answer above: a rebound page must not cost a Cloud token check,
  // an address's check budget or an in-flight slot, and gets no body read. The lists are the
  // ones the SDK app is given below; an empty list means no validation, as there.
  if (hostnames.length > 0) app.use(hostHeaderValidation(hostnames));
  if (allowedOriginHostnames.length > 0) app.use(originValidation(allowedOriginHostnames));

  // Liveness probe (for a container platform's healthcheck). Answered here, ahead of the
  // SDK app, so a body sent to it is never parsed.
  // Says nothing about configuration: an unauthenticated caller learns only that
  // the process is up.
  app.get("/healthz", (_req, res) => {
    res.json({ status: "ok", service: "arkwarden-mcp" });
  });

  // A refusal before any body is read: the unread body is not drained for a caller
  // that has not got through, so the connection is closed.
  const refuse = (
    res: Response,
    status: number,
    code: number,
    message: string,
    headers: Record<string, string> = {},
  ): void => {
    res.set("Connection", "close");
    for (const [name, value] of Object.entries(headers)) res.set(name, value);
    res.status(status).json({ jsonrpc: "2.0", error: { code, message }, id: null });
  };

  // The caller's own ArkWarden token is the bearer, and is what the Cloud is asked
  // with: there is no token of the server's to fall back on. A request without a
  // well-formed one is refused here, and so is one whose token the Cloud does not
  // accept, both before its body is read. A made-up `akw_` string is well-formed
  // and nothing more, so each new token is put to the Cloud once and the answer is
  // kept briefly (`tokenCheck.ts`), with each address limited in how many new tokens it may try. When the Cloud cannot be asked the request is
  // refused 503: an outage fails closed, it never serves on trust. Registered on the
  // /mcp path only so /healthz stays reachable by a container platform's healthcheck.
  // The token is handed on as `req.auth`, which the Node adapter forwards to the
  // server factory below; a refusal never says what was presented.
  app.use("/mcp", async (req, res, next) => {
    const token = bearerToken(req.headers.authorization);
    const challenge = { "WWW-Authenticate": 'Bearer realm="arkwarden-mcp"' };
    if (token === null) {
      refuse(res, 401, -32001, "Unauthorized: send your own ArkWarden token (akw_…) as the bearer.", challenge);
      return;
    }
    // Counted by the socket's address, or, behind that many trusted proxies, by the
    // address the nearest one saw (see `clientAddress`): never by a header's leftmost entry.
    const address = clientAddress(req.socket.remoteAddress, req.headers["x-forwarded-for"], trustedProxyHops);
    const verdict = await verifier.verify(token, address);
    if (verdict === "rejected") {
      refuse(
        res,
        401,
        -32001,
        "Unauthorized: ArkWarden Cloud did not accept the token you sent. Send a valid akw_… token (Dashboard → Settings → Tokens) as the bearer.",
        challenge,
      );
      return;
    }
    if (verdict === "unavailable") {
      refuse(
        res,
        503,
        -32000,
        "Cannot confirm your token: ArkWarden Cloud is not answering. Nothing was run; try again shortly.",
        { "Retry-After": "5" },
      );
      return;
    }
    if (verdict === "limited") {
      refuse(
        res,
        429,
        -32000,
        "Too many new tokens have been tried from this address; wait before trying another.",
        { "Retry-After": String(verifier.retryAfterSeconds(address)) },
      );
      return;
    }
    if (verdict === "busy") {
      refuse(res, 503, -32000, "Server at capacity; try again later.", { "Retry-After": "2" });
      return;
    }
    (req as AuthedRequest).auth = { token, clientId: "arkwarden-token", scopes: [] };
    next();
  });

  // Cap simultaneous in-flight requests so a flood can't exhaust memory. With
  // no sessions, concurrency is the only thing to bound. One token may hold only a
  // share of the slots, so a single caller (or a script gone wrong) cannot starve
  // the others; the share is counted by a hash of the token, never the token.
  // The same goes for one address, however many tokens it holds: a principal with several
  // valid tokens would otherwise take every slot with stalled bodies. And for one
  // organisation, however many tokens it has made and wherever it calls from.
  let inflight = 0;
  const inflightByClient = new Map<string, number>();
  const inflightByAddress = new Map<string, number>();
  const inflightByOrganisation = new Map<string, number>();
  const release = (map: Map<string, number>, key: string): void => {
    const left = (map.get(key) ?? 1) - 1;
    if (left > 0) map.set(key, left);
    else map.delete(key);
  };
  app.use("/mcp", (req, res, next) => {
    const token = (req as AuthedRequest).auth?.token ?? "";
    const client = tokenKey(token);
    // Held with the accepted answer the gate above has just read or written.
    const organisation = verifier.organisationOf(token) ?? client;
    const ours = inflightByOrganisation.get(organisation) ?? 0;
    const mine = inflightByClient.get(client) ?? 0;
    // A caller that hung up while its token was being checked has already had its
    // 'close' event, which would never fire again: counting it would hold a slot for
    // good. It is dropped here, with nothing counted. This runs synchronously after the
    // check, so no 'close' can slip in between this test and the listener below.
    if (res.closed || res.destroyed || req.socket.destroyed) return;
    // Counted as the token check counts it: an IPv4-mapped address is the IPv4 one, and
    // an IPv6 one is its /64, so one host cannot take a fresh share per source address.
    const address = addressKey(clientAddress(req.socket.remoteAddress, req.headers["x-forwarded-for"], trustedProxyHops));
    const fromAddress = inflightByAddress.get(address) ?? 0;
    if (inflight >= maxInflight) {
      refuse(res, 503, -32000, "Server at capacity; try again later.");
      return;
    }
    if (fromAddress >= maxInflightPerAddress) {
      refuse(res, 429, -32000, "Too many concurrent requests from this address; wait for one to finish.", {
        "Retry-After": "1",
      });
      return;
    }
    if (mine >= maxInflightPerClient) {
      refuse(res, 429, -32000, "Too many concurrent requests for this token; wait for one to finish.", {
        "Retry-After": "1",
      });
      return;
    }
    if (ours >= maxInflightPerOrganisation) {
      refuse(res, 429, -32000, "Too many concurrent requests for this organisation; wait for one to finish.", {
        "Retry-After": "1",
      });
      return;
    }
    inflight += 1;
    inflightByClient.set(client, mine + 1);
    inflightByAddress.set(address, fromAddress + 1);
    inflightByOrganisation.set(organisation, ours + 1);
    // A slot costs the same whether or not the body ever arrives, so the body gets a deadline
    // of its own: a caller that trickles it (or declares a large one and stops) is answered
    // 408 and cut off, rather than holding the slot until the request timeout.
    const bodyTimer = setTimeout(() => {
      if (req.complete || res.headersSent) return;
      refuse(res, 408, -32000, "The request body was not received in time.");
      res.once("finish", () => req.destroy());
    }, bodyTimeoutMs);
    bodyTimer.unref();
    res.once("close", () => {
      clearTimeout(bodyTimer);
      inflight -= 1;
      release(inflightByClient, client);
      release(inflightByAddress, address);
      release(inflightByOrganisation, organisation);
    });
    next();
  });

  // One server per request, built with THAT request's token; the tools are
  // stateless reads, so there is nothing to carry across calls and no way for one
  // caller's token to be seen by another's server. The configured `apiToken` is
  // never used here: a hosted server holds none.
  // `onerror` fires for every request the handler refuses — an unknown version,
  // a stray GET — as well as for genuine faults. Those refusals are the caller's
  // problem, answered with a diagnosable JSON-RPC error, so they are a warning
  // here rather than an error that would page someone.
  const handler = createMcpHandler(
    (ctx) => {
      const token = ctx.authInfo?.token;
      // Unreachable behind the gate; a server without the caller's token must not be
      // built, or it would answer as nobody.
      if (!token) throw new Error("no per-request token: refusing to build a server");
      return createServer({ config: { ...config, apiToken: token, hosted: true } });
    },
    {
      legacy: "stateless",
      // This server publishes no notifications, and an open subscriptions/listen stream would
      // hold its in-flight slot for as long as the caller liked.
      maxSubscriptions: 0,
      onerror: (error) => logger.warn("mcp request refused", { error: error.message }),
    },
  );
  const node = toNodeHandler(handler, {
    onerror: (error) => logger.error("request adapter error", { error: error.message }),
  });
  // `createMcpExpressApp` already parsed the JSON body; hand it over rather than
  // re-reading a consumed stream.
  sdkApp.all("/mcp", (req, res) => {
    // The 2025 path would run every message of a JSON-RPC batch at once, all in the one
    // in-flight slot the request holds, so the caps above would no longer bound the work.
    if (Array.isArray(req.body)) {
      refuse(res, 400, -32600, "Batched requests are not accepted; send one message per request.");
      return;
    }
    void node(req, res, req.body);
  });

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

  // Everything above this line ran before the parser; the SDK app comes last, and is
  // reached by /mcp alone (the gate above covers it and everything under it). Any other
  // path is refused here with its body unread, so nothing unauthenticated is buffered or
  // parsed on a path that has no use for a body.
  app.use((req, res, next) => {
    if (req.path === "/mcp" || req.path.startsWith("/mcp/")) {
      next();
      return;
    }
    res.set("Connection", "close");
    res.status(404).json({ jsonrpc: "2.0", error: { code: -32000, message: "Not found." }, id: null });
  });
  app.use(sdkApp);

  return { app, close: () => handler.close() };
}
