# MCP protocol posture

Where this server sits against the Model Context Protocol specification, and what
the plan is for the next revision. Reviewed **2026-07-31**.

## TL;DR

| | |
| --- | --- |
| **Protocol revision we speak** | `2025-11-25` (plus older, via SDK negotiation) |
| **SDK** | `@modelcontextprotocol/sdk` **1.30.0** (the v1 line) |
| **Latest published revision** | **`2026-07-28`** — released 2026-07-28 |
| **Do we adopt it now?** | **No — deliberately deferred.** See [Why not yet](#why-not-yet-2026-07-28) |
| **Have we adopted its direction?** | **Yes.** The HTTP transport is already stateless |

## "Is MCP 2 a thing?"

Half a thing, and the naming is genuinely confusing:

- **The protocol** is versioned by date, not by major number. There is no "MCP 2".
  The current revision is **`2026-07-28`**, superseding `2025-11-25`.
- **The TypeScript SDK** *does* have a v2 — but it is not one package. The v1
  package `@modelcontextprotocol/sdk` (currently `1.30.0`) was split into scoped
  packages: `@modelcontextprotocol/server`, `/client`, `/core`, `/node`,
  `/express`, `/fastify`, `/hono`, `/codemod`, `/server-legacy`, all at `2.0.0`.
  Those v2 packages are what implement the `2026-07-28` revision.

So "MCP 2" usually means *SDK v2*, which implements the *2026-07-28 protocol
revision*. Both are real; neither is something we should be on today.

## What changed in 2026-07-28

The headline is that **MCP became stateless**. The changes that actually bear on
this server:

| Change | Effect here |
| --- | --- |
| Protocol-level sessions and `Mcp-Session-Id` **removed** (SEP-2567) | **Already done** — we went stateless on 2026-07-31, ahead of the migration |
| `initialize`/`notifications/initialized` handshake **removed**; every request carries its protocol version and client capabilities in `_meta` (SEP-2575) | Needs SDK v2 |
| New `server/discover` RPC that servers **MUST** implement | Needs SDK v2 |
| HTTP GET endpoint + `resources/subscribe` replaced by `subscriptions/listen` | No impact — we expose no resources and no subscriptions |
| SSE stream resumability (`Last-Event-ID`) **removed** | **Already done** — no SSE stream at all now |
| `ping`, `logging/setLevel`, `notifications/roots/list_changed` **removed** | No impact — we use none of them |
| All results carry a required `resultType` field | Needs SDK v2 |
| Multi Round-Trip Requests replace server-initiated requests | No impact — we never initiate requests |
| Tasks moved to the `io.modelcontextprotocol/tasks` extension | No impact — our tools are fast reads (the SDK already marks them `taskSupport: "forbidden"`) |
| `ttlMs` + `cacheScope` **required** on `tools/list` results | Needs SDK v2 |
| Servers **SHOULD** return `tools/list` in a deterministic order | **Already true** — registration order is fixed in `src/tools/index.ts` |
| **Deprecated:** Roots, Sampling, Logging (12-month window) | No impact — we use none of them |
| **Deprecated:** OAuth Dynamic Client Registration, in favour of CIMD | No impact — we use a bearer token, not OAuth |

Source: [Key Changes — 2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/changelog).

## Why not yet (2026-07-28)

Adopting the new revision today would **cost compatibility and buy nothing**:

1. **The SDK is three days old and beta-labelled.** The v2 packages were
   published 2026-07-28; the upstream release notes call it the *"first beta
   release of SDK v2"*. This package is published to npm and installed by real
   users — it is the wrong place to be an early adopter.
2. **No client speaks it yet.** The documented consumers (Claude Code, Cursor,
   Windsurf) negotiate `2025-11-25` or older. A server that only spoke
   `2026-07-28` would be unusable by every one of them today.
3. **There is no deadline.** The new feature-lifecycle policy guarantees a
   **minimum twelve-month** window between deprecation and removal, and nothing
   we use is even deprecated.
4. **The expensive half is already done.** The architectural change in this
   revision is statelessness, and we took that on the v1 SDK (below). What
   remains is mechanical: an SDK swap plus `server/discover`.

**Re-evaluate when** the v2 packages drop the beta framing *and* a mainstream
client ships `2026-07-28` negotiation — whichever is later. Upstream publishes a
`@modelcontextprotocol/codemod` package to automate most of the migration.

## What we did adopt now (2026-07-31)

### Stateless Streamable HTTP

`src/http.ts` was rewritten from one-server-per-session to one-server-per-request:

- **Removed:** the session map, `Mcp-Session-Id` handling, the idle-eviction
  sweep, `INFRAWEAVER_MCP_MAX_SESSIONS`, `INFRAWEAVER_MCP_SESSION_TTL_MS`, the
  `GET /mcp` SSE stream and the `DELETE /mcp` teardown. `GET`/`DELETE` now
  answer `405` with an explanatory JSON-RPC error rather than a bare 404, so a
  client built against the old contract fails diagnosably.
- **Added:** `sessionIdGenerator: undefined` (stateless) + `enableJsonResponse`
  (plain JSON body instead of an SSE frame), and `INFRAWEAVER_MCP_MAX_INFLIGHT` to
  bound concurrency now that there are no sessions to cap.
- **Kept:** every security control — bind safety, bearer auth, DNS-rebinding
  Host allow-list, closed-by-default CORS.

This is correct on its own merits, independent of the spec: no tool in this
server carries state between calls, so a session only ever held a server instance
we can rebuild for free. It also removes a class of "unknown or expired session"
failures and lets the server scale horizontally with no sticky routing.

Verified end-to-end: `tools/list` answers with no prior handshake and no session
header; `GET /mcp` returns 405.

### SDK 1.29.0 → 1.30.0

Latest of the v1 line. Same protocol revision, so no client-visible change.

## Conformance notes (current revision)

Things worth not regressing:

- **Every tool declares `outputSchema` and returns `structuredContent`** as well
  as a human-readable text summary.
- **Every tool carries annotations** (`readOnlyHint`, `openWorldHint`, and
  `destructiveHint` on the one write tool, `infraweaver_remediate`).
- **Tool order is deterministic** — fixed registration order in
  `src/tools/index.ts`. The new spec asks for this to improve client-side caching
  and LLM prompt-cache hit rates; keep the order stable and append new tools at
  the end of their group rather than inserting.
- **Errors are actionable results, not transport crashes** — `guard()` in
  `src/tools/shared.ts` converts any throw into an `isError` result.
- **We expose no resources, prompts, roots, sampling or logging** — which is why
  most of the 2026-07-28 removals and deprecations pass us by entirely.
