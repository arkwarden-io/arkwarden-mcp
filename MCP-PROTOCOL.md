# MCP protocol posture

Where this server sits against the Model Context Protocol specification.
Reviewed **2026-12-25**.

## TL;DR

| | |
| --- | --- |
| **Protocol revision we speak** | **`2026-07-28`** |
| **SDK** | `@modelcontextprotocol/server` **2.3.x** / `express` **2.0.x** / `node` **2.1.x** (the v2 packages; exact versions are in `package.json`) |
| **2025-era clients** | **Served** (`legacy: "serve"` on stdio, `"stateless"` on HTTP) through the SDK, with the revisions it supports |
| **Why both eras** | Mainstream clients still open with `initialize` in some versions or settings; refusing them meant they could not connect |

## "Is MCP 2 a thing?"

Half a thing, and the naming is genuinely confusing:

- **The protocol** is versioned by date, not by major number. There is no "MCP 2".
  The current revision is **`2026-07-28`**, superseding `2025-11-25`.
- **The TypeScript SDK** *does* have a v2 — but it is not one package. The v1
  package `@modelcontextprotocol/sdk` (frozen at `1.30.0`, bug fixes only) was
  split into scoped packages: `@modelcontextprotocol/server`, `/client`, `/core`,
  `/node`, `/express`, `/fastify`, `/hono`, `/codemod`, first released together as `2.0.0`
  and now versioned separately (see the table above). Those v2 packages are what
  implement the `2026-07-28` revision.

So "MCP 2" usually means *SDK v2*, which implements the *2026-07-28 protocol
revision*. We are on both, as of 2026-09-05.

## What 2026-07-28 changed, and where it landed here

| Change | Here |
| --- | --- |
| Protocol-level sessions and `Mcp-Session-Id` **removed** (SEP-2567) | `createMcpHandler` builds a fresh server per request; nothing is held between calls |
| `initialize`/`notifications/initialized` **removed**; every request carries its protocol version and client identity in `_meta` (SEP-2575) | The SDK validates the envelope; a request without it is refused, not served as legacy |
| `server/discover` RPC that servers **MUST** implement | Answered by the SDK from the registered tool set |
| Method and tool names travel in `Mcp-Method` / `Mcp-Name` HTTP headers | Allowed through CORS (`src/httpApp.ts`); nothing else to do |
| HTTP GET endpoint + `resources/subscribe` replaced by `subscriptions/listen` | No resources, no subscriptions. The HTTP server refuses `subscriptions/listen` (`maxSubscriptions: 0`) |
| SSE resumability (`Last-Event-ID`) **removed** | No impact — no server→client stream |
| `ping`, `logging/setLevel`, `notifications/roots/list_changed` **removed** | No impact — none used |
| Results carry a required `resultType`; `tools/list` carries `ttlMs` + `cacheScope` | Emitted by the SDK |
| Multi Round-Trip Requests replace server-initiated requests | No impact — we never initiate |
| Tasks moved to the `io.modelcontextprotocol/tasks` extension | No impact — fast reads only |
| **Deprecated:** Roots, Sampling, Logging (12-month window) | No impact — none used |
| **Deprecated:** OAuth Dynamic Client Registration, in favour of CIMD | No impact — static bearer token: on the HTTP transport, the caller's own ArkWarden token (see Authentication below) |

Source: [Key Changes — 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/changelog).

## 2025-era clients

- The same factory, tools and HTTP bearer gate serve both eras.
- HTTP keeps no session: each request gets a fresh server, `GET`/`DELETE` are `405`, and the
  server cannot ask the client anything. JSON-RPC batch arrays are refused, because the SDK
  would run every message at once inside one in-flight slot.
- `arkwarden_remediate` reads the client's capabilities from the `2026-07-28` request envelope,
  so on an older connection (either transport) it refuses and dispatches nothing.
- `test/httpApp.test.ts` and `test/stdio.test.ts` cover both eras.

## How the migration was done (2026-09-05)

`@modelcontextprotocol/sdk@1.30.0` → the v2 packages. What actually changed:

- **`src/server.ts`** — unchanged in shape: one `createServer({ config })` factory
  that registers every tool. Both transports hand that factory to the SDK, which
  calls it once per request (HTTP) or once per process (stdio).
- **`src/stdio.ts`** — `serveStdio(factory, { legacy: "reject" })`.
- **`src/httpApp.ts`** — `createMcpExpressApp` (Host/Origin validation, JSON body)
  + `createMcpHandler(factory, { legacy: "reject" })` + `toNodeHandler`, mounted
  with `app.all("/mcp")`. The hand-written 405s for `GET`/`DELETE`, the session
  plumbing and the JSON-vs-SSE switch are gone; the SDK owns all three. The
  bearer gate, the CORS response headers and the in-flight cap stay as plain
  middleware — they are product decisions the SDK does not make.
- **Every tool** — `inputSchema`/`outputSchema` are `z.object(...)` schemas rather
  than raw shapes (v2 accepts any Standard Schema with JSON output; raw shapes
  are the deprecated overload).
- **`scripts/smoke.mjs` and `test/httpApp.test.ts`** — drive the built server
  through `@modelcontextprotocol/client` pinned to `2026-07-28`
  (`versionNegotiation: { mode: { pin } }`). The client's default negotiation is
  the 2025 connect sequence, which this server refuses — the test asserts that
  refusal explicitly so a silently re-enabled legacy path cannot pass. (Older clients have
  been served again since 2026-12-25; see above.)

Nothing from the v1 line remains: no `StreamableHTTPServerTransport`, no
`StdioServerTransport`, no `sessionIdGenerator`, no `/server-legacy` shim.

## Authentication

- **HTTP transport:** the `Authorization: Bearer akw_…` header on `/mcp` is the caller's
  own ArkWarden token. The gate checks the scheme and the token's shape, then asks the
  Cloud about a token it has not seen (`GET /api/v1/whoami`, answers cached for one
  minute and, for a refusal, five seconds). A missing, malformed or rejected token is
  answered `401` (JSON-RPC error `-32001`, `WWW-Authenticate: Bearer`), a Cloud that
  cannot be asked `503` with `Retry-After` (the gate fails closed: an outage refuses
  everyone, the token-free tools included), and an address that tries too many new tokens
  `429` — all before the body is read. Only then is the token handed to the per-request
  server factory (`req.auth` → the SDK's `authInfo`), and that server asks the Cloud with
  that token and no other. The server holds no token of its own and has no shared-token
  fallback. This is a static bearer, not the spec's OAuth authorization flow; the SDK
  does no verification of it, the gate in `src/httpApp.ts` and `src/tokenCheck.ts` does.
  See [the README](./README.md#run-the-hosted-http-transport) for the cache lifetimes and limits.
- **stdio transport:** one local user, so the token configured in
  `ARKWARDEN_API_TOKEN` is used, as before.
- Per-request servers share nothing but the findings cache, whose key starts with a hash of
  the Cloud URL and the caller's token. Tokens are never logged or echoed.

## Conformance notes

Things worth not regressing:

- **Every tool declares `outputSchema` and returns `structuredContent`** as well
  as a human-readable text summary; `test/httpApp.test.ts` asserts both over the
  wire for every registered tool.
- **Every tool carries annotations** (`readOnlyHint`, `openWorldHint`, and
  `destructiveHint` on the one write tool, `arkwarden_remediate`, which is only
  registered, and so only listed, when `ARKWARDEN_MCP_ENABLE_WRITE_TOOLS` is set).
- **Tool order is deterministic** — fixed registration order in
  `src/tools/index.ts`. Keep it stable; append new tools at the end of their
  group rather than inserting.
- **Errors are actionable results, not transport crashes** — `guard()` in
  `src/tools/shared.ts` converts any throw into an `isError` result.
- **We expose no resources, prompts, roots, sampling or logging** — which is why
  most of the 2026-07-28 removals and deprecations pass us by entirely.
