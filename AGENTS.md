# arkwarden-mcp — the ArkWarden MCP server

TypeScript ESM MCP server (SDK v2: `@modelcontextprotocol/server` + `/express` + `/node`,
express, zod 4, @sigstore verify) that gives an agent **read-only** access to a repo's ArkWarden
Cloud posture. Two transports: stdio (`src/stdio.ts`, the published `bin`) and streamable HTTP
(`src/http.ts`). AGPL-3.0-or-later. Published to npm as `@arkwarden/mcp` (it replaces the old `infraweaver-mcp` package, which is no longer on npm). Tool surface and
env vars: [README.md](README.md).

**Protocol `2026-07-28` only, `legacy: "reject"` on both transports** — a decision, recorded in
[MCP-PROTOCOL.md](MCP-PROTOCOL.md). Don't flip it to `"stateless"` to placate a client that has
not upgraded; that re-adds a second era to test. Tool schemas are `z.object(...)` (any Standard
Schema with JSON output works; raw shapes are the deprecated v1 overload). The SDK's own
`Client` defaults to the 2025 connect sequence, so tests and `scripts/smoke.mjs` pin it:
`versionNegotiation: { mode: { pin: "2026-07-28" } }`.

**Not to be confused with the ArkWarden Refactor's local `arkwarden mcp` command** in
`../arkwarden-refactor`. That one runs the Terraform scanners on a working tree. This one reads
posture the Cloud has already recorded. Same protocol, different product surface — a change here
is not a change there.

**Package manager is npm, and the lockfile is `npm-shrinkwrap.json`, not `package-lock.json`.**
That is deliberate: shrinkwrap is listed in `files`, so it **ships to consumers** and pins their
transitive graph for a server that verifies signatures. Regenerate it by running `npm install`
and committing the result; never hand-edit it, and never rename it to a plain lockfile.

## Gates

```bash
npm run typecheck:all && npm run knip && npm run lint && npm run test:coverage && npm run build
```

That mirrors CI (`.github/workflows/ci.yml`, which also runs `lint:lockfile` and the smoke test).
`npm test` is the same suite without the coverage floors. `npm run lint` is `biome lint .` (rules
in `biome.json`); there is **no formatter** (it is disabled there) and no ESLint. Style is whatever
the surrounding file does; don't introduce a formatter as a side effect of another change.

`npm run smoke` builds and boots the server for real (`scripts/smoke.mjs`) — worth running after
anything that touches `src/server.ts`, a transport entrypoint, or the tool registration in
`src/tools/index.ts`. `npm run inspector` opens the MCP Inspector against the stdio transport.

**`engines.node` is `>=20.10`, but CI runs 24.** The floor is low on purpose: MCP clients embed
whatever Node they ship with. Don't raise it to match the other repos, and don't use a syntax or
API that needs 22+ without checking it against the floor.

## `DEFAULT_EVIDENCE_FINGERPRINTS` is security-critical and currently EMPTY

`src/evidence/fingerprints.ts` holds the built-in pin set of ArkWarden Cloud's published
evidence-signing SPKI fingerprints. An empty list is **safe** — every zero-config verification
falls back to "provenance unconfirmed". A *wrong* entry is not: it would confirm an attacker's
key as authentic.

Only add a fingerprint verified out-of-band against the published key. Leave the list empty
rather than guessing. `ARKWARDEN_EVIDENCE_FINGERPRINTS` and the tool's `expectedFingerprint`
argument EXTEND this set — they never replace it — so a self-hosted deployment adds its own key
without losing the public pin. Derive one with `npm run fingerprint`.

## One write path, and it must stay one

Every tool is read-only **except `arkwarden_remediate`**, which dispatches a fix run that
OPENS a PR for a human — it never merges. It needs an org token carrying `remediate:write` plus
the GitHub App installed on the org. `arkwarden_remediation_status` polls it.

Write tools are **off by default**: `registerAllTools` registers `arkwarden_remediate` (so it is
not listed and cannot be called) only when `ARKWARDEN_MCP_ENABLE_WRITE_TOOLS` is `1` or `true`
(`Config.enableWriteTools`). Any new tool that changes state in the Cloud goes behind the same
flag; read tools, `arkwarden_remediation_status` included, are always registered.

Keep it a thin, credential-light POST: this server holds no GitHub App token and no cloud
credential of its own, and the moment a tool here can do more than ask the Cloud to open a PR,
the threat model of handing an agent an `akw_` token changes. If you add a tool, the default is
read-only; a second write path is a design decision, not an implementation detail.

## The HTTP transport fails closed — keep it that way

`src/httpSecurity.ts` holds the access-control predicates (loopback, bind safety, bearer token
extraction) and `test/httpSecurity.test.ts` pins them.
`src/httpApp.ts` builds the Express app from explicit options (`http.ts` only resolves those
from the environment and listens): `createMcpExpressApp` owns Host/Origin validation and the
JSON body, `createMcpHandler` owns the endpoint (every verb, per-request server, legacy
refusal), and the bearer gate, CORS response headers and in-flight cap are ours as plain
middleware. `test/httpApp.test.ts` drives it on a real loopback socket with the v2 `Client` —
bearer gate, forged Host, in-flight cap, CORS, a `tools/list` naming every tool, the
explicit refusal of a 2025-era `initialize`, and two clients with different tokens against a
stand-in Cloud. Keep the app free of `process.env` so that test
stays possible. `npm run test:coverage` is the suite with coverage floors. It runs under c8
`--all`, so a file no test loads counts as 0% rather than vanishing from the total — that is
why `http.ts` and `stdio.ts`, the two untested entrypoints, show up there.

- **Hosted mode has no token of its own.** The bearer on every `/mcp` request is the caller's
  OWN `akw_…` token (`bearerToken`: Bearer scheme + token shape, else 401 before the body is
  read), and a well-shaped token is then checked against the Cloud (`tokenCheck.ts`:
  `GET /api/v1/whoami`, a yes cached a minute and a no five seconds by token hash, both tables
  bounded; only a 200 with a whoami body is a yes and only a 401 a no, anything else, a 403
  included, is an unanswered check: a 503, never a pass; `test/whoami-contract.test.ts` pins the
  route and its answer against the sibling `arkwarden-cloud`) before the body is read or any tool,
  the token-free ones included, can run. An uncached check is also charged to the connection's
  address (`req.socket.remoteAddress`; with `ARKWARDEN_MCP_TRUSTED_PROXY_HOPS` = N > 0, the Nth
  entry from the RIGHT of `X-Forwarded-For`, never the leftmost, falling back to the socket when
  the header is short or the entry is not an IP; default 0 reads no header, so behind a proxy the
  limit is then shared; validated at start-up, 0 to 10, in `parseTrustedProxyHops`; a non-loopback bind refuses to start with it unset, `0` allowed only when explicit, in `assertTrustedProxyHopsSet`): a quarter of the check slots in flight and 30 new checks a minute per address (IPv6 by
  /64), past which the request is a 429 and the Cloud is not asked, so a flood of made-up tokens
  from one address leaves the slots to others; held answers are free and uncounted. The gate puts it on `req.auth`, the Node adapter hands it to the `createMcpHandler`
  factory as `ctx.authInfo`, and each request's server is built with `{ ...config, apiToken }`
  from it. `Config.apiToken` is IGNORED on this transport and there is **no shared-token
  fallback** — do not add one, and do not read a token from anywhere but the request. Stdio
  keeps `ARKWARDEN_API_TOKEN`. There is no `ARKWARDEN_MCP_AUTH_TOKEN` any more.
- **A token never leaves the request it came with.** It is not logged (log lines carry only
  tool, repo, outcome), not put in an error or tool result, and not in a cache key as itself:
  `arkwardenClient.cacheScope` is a hash of Cloud URL + token, and the findings cache key
  starts with it, so two callers never share an entry. If you add a cache, key it the same
  way. `test/httpApp.test.ts` greps stderr, results and refusals for every token with debug
  logging on; keep that passing.
- A non-loopback bind (`ARKWARDEN_MCP_BIND_ADDRESS=0.0.0.0`) **requires**
  `ARKWARDEN_MCP_ALLOWED_ORIGINS`; the server refuses to boot without it, and there is no
  allow-any-origin escape hatch. Do not soften that to a warning. Loopback needs neither.
- `ARKWARDEN_MCP_ALLOWED_HOSTS` is a DNS-rebinding Host allow-list, defaulting to loopback.
- `/healthz` stays open; `/mcp` does not.
- The transport is stateless, so `ARKWARDEN_MCP_MAX_INFLIGHT` bounds concurrency overall and
  `ARKWARDEN_MCP_MAX_INFLIGHT_PER_CLIENT` bounds it per token hash.
- Cloud text that reaches a tool result goes through `cleanText` (`src/sanitize.ts`), which
  also removes invisible and direction-changing characters. Objects passed through whole
  (the evidence bundle above all) are NOT cleaned: they must stay byte for byte for the verifier.

## Wire shapes are hand-written here, and nothing catches drift

This repo does **not** depend on `@arkwarden/report-contract`. `src/tools/findings.ts`
declares its own `findingShape` and its own severity enum. `findings`, `evidence_export` and
`remediate` parse Cloud responses with local zod schemas (`parseCloudResponse` in
`src/tools/shared.ts`); `health_score` and `run_context` hand-check only the fields they read, and
`crosswalk` passes the pack through unparsed. That is a deliberate consequence of shipping a standalone npm package to
third-party MCP clients — but it means a Cloud API change reaches this server as a runtime parse
failure in a customer's editor, with no build or test failing first.

So: **when you change a response shape in `arkwarden-cloud`'s `/api/repo/*`, `/api/badge/*`,
`/api/crosswalk` or `/api/evidence/*`, check this repo's parser too.** Widening (a new optional
field, a new enum member the client tolerates) is safe; renaming or removing is not.

**Named pair: `src/tools/findings.ts` <=> `arkwarden-cloud/src/domain/evidence/cyclonedx.ts`
`analysisFor`.** Since 2026-08-29 `arkwarden_findings` returns only `analysis.state ===
"in_triage"` — the Cloud emits `not_affected` for a suppressed finding and `resolved` for one the
scanner now reports as passing, and returning those while calling them open was contract drift against the
Cloud AND a trap for `arkwarden_remediate`, whose dispatch route re-filters server-side. A
FOURTH state added on the Cloud side would silently stop being reported here, so the tool counts
anything it does not recognise into `excluded.other` rather than dropping it, and
`test/findings.test.ts` pins that bucket. If you add a state in `analysisFor`, decide here
whether it is open and give it its own counter.

Wording is part of that pair: the Cloud's `resolved` states only that "the scanner reports this check as passing". It
does not record a before/after, so this tool must never say "verified fixed" or "re-scan verified" for it (the
summary, the tool description and the README say "resolved" and "the scanner reports the check as passing").

"Open" is `in_triage` AND `arkwarden:assessability` of `fail` (or absent, from an older Cloud): the
dispatch route takes only `fail`, and `not-applicable`, `inconclusive` and `not-code-verifiable` are
counted in `excluded` (`inconclusive` and `not-code-verifiable` as `notAssessed`: unknown, never clean).
Every tool parses the Cloud body with `parseCloudResponse` before reading it, so a body of the wrong
shape is an error, not "0 findings".

**Named pair: `src/evidence/verify.ts` `canonicalize` <=> `@arkwarden/core/contentHash`.**
The offline verifier's canonicaliser is a deliberate fork of the Cloud signer's (same reason: no
package dependency). Drift makes every genuine bundle fail to verify. Pinned by
`contracts/content-hash.json` — a fixture bundle, its exact canonical bytes and digest — committed
here and in `arkwarden-packages/contracts/`, asserted by `test/content-hash-contract.test.ts`
and the package's `contentHash.contract.test.ts`; each side byte-compares the sibling's copy when
checked out. The package is authoritative: reconcile this side to it, never the reverse.

## Releases

`release-please` owns `version` in `package.json`, `CHANGELOG.md` and
`.release-please-manifest.json` — never hand-edit any of the three. Conventional-Commit prefixes
derive the version; merging the release PR on `main` cuts the tag and publishes.
`prepublishOnly` cleans and rebuilds, so `dist/` is never published stale.

<!-- gitnexus:start -->
<!-- gitnexus:keep -->
## GitNexus

Indexed as **arkwarden-mcp**, and a member of the `arkwarden` cross-repo group (see
`~/.gitnexus/groups/`). The MCP tools (`query`, `context`, `impact`, `trace`, `explain`,
`rename`, `detect_changes`) and the `gitnexus-*` skills are available; use them when a question
is about call graphs, blast radius or execution flow rather than text. For cross-repo analysis
pass `repo: "@arkwarden"` or `"@arkwarden/<memberPath>"`.

Worth reaching for `impact({target, direction: "upstream"})` before editing a symbol with many
callers, and `rename` instead of find-and-replace. Index stale? `npx gitnexus analyze`.
<!-- gitnexus:end -->
