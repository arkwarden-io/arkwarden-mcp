<picture>
  <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/arkwarden-io/.github/main/brand/logo-white.svg">
  <img alt="ArkWarden" src="https://raw.githubusercontent.com/arkwarden-io/.github/main/brand/logo-black.svg" width="240">
</picture>

# @arkwarden/mcp

A [Model Context Protocol](https://modelcontextprotocol.io) server that gives an AI coding agent (Claude Code, Cursor, Windsurf, …) **read-only** access to a repository's [ArkWarden Cloud](https://arkwarden.io) posture — its open Terraform findings, public health score, and signed compliance evidence — without ever writing to the repo or holding a cloud credential.

> This is the **ArkWarden MCP server**: it reads posture ArkWarden already recorded in your Cloud account. It is complementary to the ArkWarden Refactor's local `arkwarden refactor mcp` command, which runs the Terraform scanners on your working tree. Use this one to ask *"what did ArkWarden find, and is it compliant?"*; use `arkwarden refactor mcp` to *scan/validate/plan* right now.

## Tools

| Tool | Auth | What it does |
| --- | --- | --- |
| `arkwarden_health_score` | none | Public Terraform Health Score (0–100) + posture for a **public** repo. |
| `arkwarden_verify_evidence` | none (offline) | Recompute a **Cloud** bundle's hash and check its embedded Ed25519 signature — no network. (Action bundles use a detached `.sig`; see below.) |
| `arkwarden_verify_keyless` | none (network, stdio only) | Verify a **signed evidence bundle**, a directory written by the ArkWarden Refactor (Refactor or Import) with keyless signing on: the Sigstore message signature over `SHA256SUMS` (a DSSE attestation is refused), the signing workflow's repository (and workflow file and ref when given, matched exactly), the certificate's commit and workflow run against `manifest.json`, and every file re-hashed, with missing, extra and changed files named. No key to distribute. Reads a directory on the machine the server runs on, inside `ARKWARDEN_MCP_BUNDLE_ROOT`, so the hosted HTTP server does not offer it. |
| `arkwarden_run_context` | org token | The repo's run settings, the org's managed-models plan and its required compliance controls. Not whether the repo is connected or scanned: `arkwarden_findings` says that. |
| `arkwarden_policy_rules` | org token | The organisation's own approved policy rules, so an agent can follow them **before** it writes Terraform: resource type, attribute, required value, severity and the standard behind each. `resourceType` narrows it; `limit` and `offset` page it. Custom rules are part of the Business and Enterprise plans: below that `status` is `not_on_plan`, never "no rules". Rules in draft and policy files kept in the repository are not included. |
| `arkwarden_findings` | org token (`evidence:read`) | Open findings: severity, scanner, rule id, `file:line`, remediation state. Suppressed findings and ones the scanner now reports as passing are excluded but counted, so a mostly-suppressed repo does not read as clean. A repo that was never scanned says so (`scanStatus`), and a scanned one names the last scan's commit and time. Use `limit` and `offset` to page a long list; the result says when more follow. |
| `arkwarden_evidence_export` | org token (`evidence:read`) | Immutable, signed compliance evidence bundle for a framework. |
| `arkwarden_crosswalk` | org token | The maintained finding→framework-control crosswalk (CE / ISO 27001 / NCSC Cloud Security Principles). |
| `arkwarden_remediate` | org token (`remediate:write`) | **Write, off by default** (set `ARKWARDEN_MCP_ENABLE_WRITE_TOOLS=1`). Dispatch a fix run for up to 20 chosen findings (one per call on the Free plan). A call sends at most one finding per file, the most severe, and none for a file whose fix is still in progress; the result names the others, which nothing queues, so ask again after that file's PR is merged or closed. The run may open a PR for each finding sent, for review (never merges), within the repository's open pull request limit. The status follows the first PR only. Asks the user to confirm first; refused by a client that cannot ask. |
| `arkwarden_remediation_status` | org token (`remediate:write`) | Poll a dispatched remediation's lifecycle (requested → open → merged/…). |

All tools are read-only **except `arkwarden_remediate`**, the single write path — it triggers an ArkWarden fix run that OPENS a PR for a human (it never merges), and needs a token carrying the `remediate:write` scope plus the ArkWarden GitHub App installed on the org. The two token-free tools work the moment the server starts; the rest need a token.

**Write tools are off by default.** Until you set `ARKWARDEN_MCP_ENABLE_WRITE_TOOLS=1` (or `true`), `arkwarden_remediate` is not registered: it does not appear in the tool listing and a call to it is refused as an unknown tool. `arkwarden_remediation_status` only reads, so it is always listed.

**The user confirms every dispatch.** Before `arkwarden_remediate` dispatches anything, it asks the user — through MCP elicitation, a form the client shows — to confirm the repository and the number of findings, and dispatches nothing unless the box is ticked. A client that does not declare form elicitation is refused outright, as is a declined or cancelled form. A call takes at most 20 concern ids. Enabling write tools still means that a model steered by injected text (a finding description, a file it read) can *propose* fix runs on any repo the token reaches; the confirmation is what stands between that proposal and the Cloud's remediation quota, CI minutes and bot PRs, so read the repository and count before you confirm.

**Migrating:** an existing setup that relies on `arkwarden_remediate` must add `ARKWARDEN_MCP_ENABLE_WRITE_TOOLS=1` to the server's environment, for example in the `env` block of your `mcp.json`. Read tools are unchanged.

## Requirements

- Node.js ≥ 20.10 — except `arkwarden_verify_keyless`, which loads the `@sigstore` verify packages on first use (sigstore-js, against the Sigstore trusted root, falling back to the one shipped with it when the live one cannot be fetched) and needs a Node their `engines` range accepts (currently ^22.22.2, ^24.15.0 or ≥ 26). On an older Node that one tool returns an error; the rest work.
- An MCP client. The server speaks the **`2026-07-28`** protocol revision and also answers the older `initialize` handshake (`2025-11-25`, `2025-06-18`, `2025-03-26` and the other revisions the SDK supports), over stdio and HTTP. `arkwarden_remediate` needs `2026-07-28`: on an older connection it refuses. See [Client support](#client-support).
- An ArkWarden Cloud org token (`akw_…`) for the authenticated tools — mint one in **Dashboard → API tokens** (Admins only). `arkwarden_findings` and `arkwarden_evidence_export` additionally need the `evidence:read` scope; `arkwarden_remediate` needs the `remediate:write` scope (carried by human-minted tokens — re-mint if an older token predates it) and the ArkWarden GitHub App installed on the org.

### Client support

As checked on 25 December 2026:

| Client | What we know |
| --- | --- |
| Claude Code 2.1.357 | Tested against this server (`claude mcp list`, signed out), stdio and HTTP: connects with `2026-07-28`, and with `2025-11-25` when `MCP_PROTOCOL_NEGOTIATION=legacy`. No tool call was made from it. |
| Cursor | Not tested by us. Cursor staff wrote on [21 September 2026](https://forum.cursor.com/t/mcp-client-cannot-connect-to-modern-only-2026-07-28-streamable-http-servers-legacy-initialize-rejected/172536) that it supports `2025-11-25` and earlier for remote servers, and on 18 December 2026 that 3.30 and later also reaches `2026-07-28` servers that refuse `initialize`, without `input_required` prompts. This server answers `initialize`, so expect the older revision. |
| Windsurf (now Devin Desktop) | Not tested by us. Its [changelog](https://docs.devin.ai/desktop/changelog) adds `2026-07-28` in 3.10.67 (12 October 2026). Earlier versions use the older handshake, which this server answers. |

## Configuration

Set via environment variables (see [`.env.example`](./.env.example)):

| Variable | Default | Notes |
| --- | --- | --- |
| `ARKWARDEN_API_URL` | `https://arkwarden.io` | Your Cloud base URL, no trailing slash (API served under `/api`). https, or http for a loopback host only; no query, fragment or credentials. |
| `ARKWARDEN_API_TOKEN` | — | The `akw_…` org token for the **stdio** transport. Optional at boot; required per-call for authenticated tools. **Ignored by the HTTP transport**, where each client sends its own token (see below). |
| `ARKWARDEN_API_TIMEOUT_MS` | `30000` | Per-request timeout (covers body read). Digits only: `30s` or `1e4` is refused with a warning and the default is used. |
| `ARKWARDEN_EVIDENCE_FINGERPRINTS` | *(none)* | The signing-key fingerprint(s) you trust, to confirm evidence provenance. The server has no built-in pin: set this to the key ArkWarden Cloud publishes (see [Where the fingerprint comes from](#use-it-in-an-mcp-client-stdio)), or to a self-hosted deployment's key. |
| `ARKWARDEN_MCP_LOG_LEVEL` | `info` | Diagnostics threshold on **stderr** (`debug`, `info`, `warn`, `error`). `debug` adds the resolved API URL and whether a token was seen; `warn` or above silences the startup and shutdown lines. |
| `ARKWARDEN_MCP_ENABLE_WRITE_TOOLS` | *(off)* | Set to `1` or `true` to register the tools that change state in the Cloud (currently `arkwarden_remediate`). Unset, empty, `0` and `false` keep them off; any other value is refused with a warning and also keeps them off. Applies to both transports. |
| `ARKWARDEN_MCP_BUNDLE_ROOT` | the directory the server was started in | `arkwarden_verify_keyless` (stdio) reads only a bundle directory inside this folder. A directory reached through a symbolic link below it is refused. A directory the agent names outside it, or a network-share or device path, is refused without saying what is there. |
| `PORT` | `3010` | HTTP transport only. |
| `ARKWARDEN_MCP_BIND_ADDRESS` | `127.0.0.1` | HTTP transport bind interface. Set `0.0.0.0` to expose — but then `ARKWARDEN_MCP_ALLOWED_ORIGINS` is **required** (the server refuses to boot without it). |
| `ARKWARDEN_MCP_ALLOWED_HOSTS` | *(loopback defaults)* | HTTP transport DNS-rebinding Host allow-list, as comma-separated **hostnames** (`mcp.example.com`, `[::1]`). Set it to the hostnames clients dial when binding off loopback. Matching ignores the port, so a `:port` suffix is accepted and dropped. |
| `ARKWARDEN_MCP_ALLOWED_ORIGINS` | *(off on loopback)* | HTTP transport CORS origin allow-list (browser clients), as comma-separated full origins e.g. `https://ide.example`. Also drives the SDK's `Origin` validation. **Required** for a non-loopback bind: the server refuses to boot without it. |
| `ARKWARDEN_MCP_MAX_INFLIGHT` | `64` | HTTP transport concurrent in-flight request cap (the transport is stateless, so concurrency is the only thing to bound). |
| `ARKWARDEN_MCP_MAX_INFLIGHT_PER_CLIENT` | a quarter of the cap, at least 1 | HTTP transport: the most in-flight requests one token may hold, so a single caller cannot fill every slot. Over it, a request is refused `429`. |
| `ARKWARDEN_MCP_MAX_INFLIGHT_PER_ADDRESS` | half the cap, at least 1 | HTTP transport: the most in-flight requests one client address may hold whatever tokens it sends (see `ARKWARDEN_MCP_TRUSTED_PROXY_HOPS`). Over it, a request is refused `429`. |
| `ARKWARDEN_MCP_MAX_INFLIGHT_PER_ORGANISATION` | half the cap, at least 1 | HTTP transport: the most in-flight requests one organisation may hold whatever tokens and addresses it uses. The organisation is the `org_id` the Cloud gives when it checks the token, so no extra call is made. On a server that only one organisation uses, set it to `ARKWARDEN_MCP_MAX_INFLIGHT`. Over it, a request is refused `429`. |
| `ARKWARDEN_MCP_BODY_TIMEOUT_MS` | `10000` | HTTP transport: the time a request has to send its whole body once it holds an in-flight slot. Over it, the request is answered `408` and its connection dropped, so a body trickled a byte at a time cannot hold the slot. |
| `ARKWARDEN_MCP_MAX_TOKEN_CHECKS_PER_MINUTE` | `30` | HTTP transport: the most new tokens one network address may have put to the Cloud in a minute, so a flood of made-up tokens from one address cannot fill the Cloud-check slots. Over it, a request is refused `429` with `Retry-After`. Counted by the connection's own address unless `ARKWARDEN_MCP_TRUSTED_PROXY_HOPS` is set, so behind a proxy it is otherwise shared by every client. |
| `ARKWARDEN_MCP_TRUSTED_PROXY_HOPS` | `0` on loopback; **required** otherwise | HTTP transport: how many reverse proxies sit in front of the server, a whole number from 0 to 10. A non-loopback bind refuses to start unless it is set, `0` included. `0` reads no forwarded header. With N > 0 the client address for the token-check limit is the Nth entry from the right of `X-Forwarded-For` (the address the closest trusted proxy saw), never the leftmost; it falls back to the connection's address when the header has fewer entries or the entry is not an IP address. Set it to `1` behind a single platform proxy such as Railway. Anything else refuses to start. **Set it to the real count behind a proxy, not `0`:** with `0` every client looks like the proxy's one address, so the per-address limits (in-flight requests, token checks) are shared by all of them, and the per-address socket cap lets the whole service hold only an eighth of its open sockets (64 of 512 with the default `ARKWARDEN_MCP_MAX_INFLIGHT`). |

## Install & build

```bash
npm install
npm run build
```

## Use it in an MCP client (stdio)

Install the server once, from a folder outside your repository. It needs Node.js 20.10 or later:

```bash
npm install --global @arkwarden/mcp
```

Do not start it with `npx` inside a repository, because `npx` can pick up a package or `.npmrc` planted there.

To update, run this from a folder outside your repository, then restart your MCP client:

```bash
npm install --global @arkwarden/mcp@latest
```

The install adds `arkwarden-mcp` for stdio and `arkwarden-mcp-http` for [HTTP](#run-the-hosted-http-transport).

**Claude Code:**

```bash
claude mcp add arkwarden \
  -e ARKWARDEN_API_TOKEN=akw_your_token \
  -- arkwarden-mcp
```

**Cursor / Windsurf / any `mcp.json`** — see [`examples/mcp.json`](./examples/mcp.json):

```json
{
  "mcpServers": {
    "arkwarden": {
      "command": "arkwarden-mcp",
      "env": { "ARKWARDEN_API_TOKEN": "akw_your_token" }
    }
  }
}
```

Then ask your agent things like:

- *"What's the Terraform health score for `hashicorp/terraform`?"* → `arkwarden_health_score`
- *"List the critical and high findings for `acme/platform-core`."* → `arkwarden_findings`
- *"Export the Cyber Essentials evidence and verify it offline."* → `arkwarden_evidence_export` → `arkwarden_verify_evidence`

> **Authenticity vs. integrity.** `arkwarden_verify_evidence` recomputes the hash and checks the Ed25519 signature, but a valid signature only proves the bundle was signed by *whatever key it embeds*. To prove it is genuinely **ArkWarden's**, its fingerprint must match one the operator sets in `ARKWARDEN_EVIDENCE_FINGERPRINTS`. The server has no built-in pin, so until you set one the best result is "signed, provenance unconfirmed". When one matches, the tool reports `provenanceConfirmed: true` and `verified: true`; with no pin at all it returns `provenanceConfirmed: null` and `verified: false` (a self-signed bundle is only `integrityVerified: true`) and flags the gap. A bundle whose `fingerprint_sha256` claim is not the fingerprint of its own embedded key fails outright, and the `fingerprintSha256` the tool reports is always the one derived from the key (`claimedFingerprintSha256` echoes the claim). The per-call `expectedFingerprint` argument is checked too, but it arrives alongside the bundle, so a match on it alone is reported as "matches the fingerprint the caller supplied" (`pinSource: "caller"`, `provenanceConfirmed: false`) — never as ArkWarden provenance. `pinSource` always says which pin matched.
>
> **Where the fingerprint comes from.** ArkWarden Cloud serves its current evidence signing key at `/.well-known/arkwarden-evidence-keys.json` on the Cloud origin — each entry's `fingerprint_sha256` is the value to pin in `ARKWARDEN_EVIDENCE_FINGERPRINTS`. Fetch it yourself over HTTPS from the origin you trust; this server never fetches pins.
>
> **`key_id` and `signed_at` are unsigned.** Only `content_hash` is covered by the signature. The `signature.keyId` and `signature.signedAt` the tool returns are copied from the bundle as-is, so anyone holding it can rewrite them without breaking the signature — they identify, they do not authenticate, and the tool never uses them for a verdict.

**Cloud bundles only — there are two signing schemes.** `arkwarden_verify_evidence` verifies a **Cloud** bundle: the signature is *embedded* under `signature.signature` and covers the UTF-8 bytes of the `content_hash` string, so the bundle is self-contained. A bundle produced by the **ArkWarden Refactor** (in CI or via the CLI) is signed the other way: a *detached* `.sig` file beside it, over the artefact file's **exact bytes**, with the bundle embedding only signature metadata (`signature.detached_signature`) and no `content_hash` at all.

Handing an Action bundle to this tool therefore reports a verification **failure** — missing signature bytes, missing content hash — which is a scheme mismatch, **not** a tampered artefact. The tool says so explicitly in its output when it recognises one. Verify engine bundles with the standalone verifier instead:

```bash
arkwarden refactor verify-evidence <bundle> <bundle>.sig <pubkey>
```

## Run the hosted HTTP transport

For remote or browser-based clients, run the Streamable HTTP transport:

```bash
npm run start:http          # listens on http://127.0.0.1:3010/mcp
```

It binds **loopback only** by default, ships with DNS-rebinding protection on by default, and keeps CORS off until you set `ARKWARDEN_MCP_ALLOWED_ORIGINS`. A `Dockerfile` is included for hosting.

The transport speaks the [2026-07-28 MCP specification](https://modelcontextprotocol.io/specification/2026-07-28/changelog), which has no protocol-level sessions, and serves older clients statelessly too: there is no `Mcp-Session-Id`, and the SDK builds a fresh server per request. JSON-RPC batches are refused. Any replica can serve any request, so it scales horizontally behind a load balancer with no sticky routing. See [MCP-PROTOCOL.md](./MCP-PROTOCOL.md).

**Each client sends its own ArkWarden token.** In hosted mode the bearer on every `/mcp` request is the caller's own `akw_…` token, and the server forwards *that* token to ArkWarden Cloud. The server holds no token of its own, so there is no shared identity: a request with no `Authorization: Bearer akw_…` header, or one that is not shaped like an ArkWarden token, is refused with `401` (and a `WWW-Authenticate: Bearer` header) before its body is read and without a call to the Cloud.

**A token is checked against the Cloud before anything runs.** A well-formed `akw_…` string proves nothing, so the first request carrying a new token is put to the Cloud (`GET /api/v1/whoami`, the route the Cloud keeps for this: it authenticates the bearer, needs no scope and reads no data, and answers `{ org_id, scopes, kind }`) and nothing else happens until the Cloud answers. The token-free tools (`arkwarden_verify_evidence`, `arkwarden_health_score`) therefore run only for a caller the Cloud has vouched for:

- The Cloud accepts it (`200` with a whoami answer; a token holding any scope, however narrow, passes): the request is served. The answer is kept for **one minute**, keyed by a hash of the token, so a token revoked in the Cloud stops working here within a minute.
- The Cloud does not know it (`401`): refused `401` before the body is read. That answer is kept for **five seconds**, so a flood of one made-up token costs one Cloud call.
- The Cloud cannot be asked (an outage, a timeout, a redirect, any status that is not a clear yes or no, a `403` and a `200` whose body is not a whoami answer included): refused `503` with `Retry-After`. It fails closed, and the outage itself is not remembered.

Both tables are bounded (1,024 entries each, oldest out first, so made-up tokens cannot push out a real user's entry), concurrent checks of one token share one Cloud call, and at most 16 checks are in flight at once (a new token past that is told `503` to retry). Each token may also hold only a share of the in-flight slots (`ARKWARDEN_MCP_MAX_INFLIGHT_PER_CLIENT`), and so may each organisation (`ARKWARDEN_MCP_MAX_INFLIGHT_PER_ORGANISATION`).

**A flood of made-up tokens from one address cannot crowd out everyone else.** A check that has to ask the Cloud is charged to the caller's network address: one address may have only a quarter of the 16 check slots in use at once, and may start only 30 new checks a minute (`ARKWARDEN_MCP_MAX_TOKEN_CHECKS_PER_MINUTE`). Past either, the request is refused `429` with `Retry-After` and the Cloud is not asked; answers already held (an accepted token, or a refusal from the last five seconds) cost nothing and are not counted. An IPv6 address counts as its `/64`, and an IPv4-mapped one as the IPv4 address. With `ARKWARDEN_MCP_TRUSTED_PROXY_HOPS=0` the address is the connection's own: the server reads no `X-Forwarded-For`, so behind a reverse proxy or load balancer every caller shares the proxy's address and the limit applies to the deployment as a whole. That is why a non-loopback bind will not start with the setting left out: it must be written down, `0` only for clients that connect directly. Set `ARKWARDEN_MCP_TRUSTED_PROXY_HOPS` to the number of proxies in front of the server (`1` behind a single platform proxy such as Railway) and the address becomes the one the closest proxy saw, taken as that many entries from the right of `X-Forwarded-For`; a client cannot choose it, because entries it adds sit to the left. Set it only when that many proxies really do append to the header, since otherwise the entry is one a client wrote. Raise `ARKWARDEN_MCP_MAX_TOKEN_CHECKS_PER_MINUTE` to suit how many new tokens a minute your clients really present. Two clients with different tokens get their own Cloud calls and their own cached answers; the Cloud's scopes and plan limits apply to each caller as they would anywhere else. With `ARKWARDEN_MCP_TRUSTED_PROXY_HOPS=0` one address (an IPv6 one by its `/64`) may also hold at most an eighth of the server's open connections (64 by default, a share of `max(256, 8 × ARKWARDEN_MCP_MAX_INFLIGHT)`); a socket past that is closed before anything on it is read, so one host trickling headers cannot take every connection, `/healthz`'s included. Behind a trusted proxy every connection is the proxy's, so this cap is off and the proxy's own connection limits apply. `/healthz` stays open and reports only that the process is up.

```jsonc
// An HTTP-capable MCP client's configuration: the token is the caller's own.
{ "url": "https://mcp.example.com/mcp", "headers": { "Authorization": "Bearer akw_your_token" } }
```

To expose it (containers, remote clients), set `ARKWARDEN_MCP_BIND_ADDRESS=0.0.0.0` **and** an origin allow-list — the server refuses to boot exposed without naming which origins may call it — **and** `ARKWARDEN_MCP_TRUSTED_PROXY_HOPS` (`1` behind a single platform proxy such as Railway, `0` only when clients connect directly). Put TLS in front of it: the token travels in a header.

```bash
ARKWARDEN_MCP_BIND_ADDRESS=0.0.0.0 \
ARKWARDEN_MCP_ALLOWED_ORIGINS=https://ide.example.com \
ARKWARDEN_MCP_TRUSTED_PROXY_HOPS=1 \
  npm run start:http
```

Tokens are never logged, never put in an error or a tool result, and the findings cache is keyed by a hash of the caller's token and the Cloud's address, so one caller never reads another's answer. That cache is the one piece of state shared between callers within a process: it is a single table for every caller (16 entries, 64 MB), so a busy caller can push another's entries out (they are fetched again, nothing more), and an answer is served for up to 30 seconds after the Cloud would refuse it.

The **stdio** transport is unchanged: it keeps using `ARKWARDEN_API_TOKEN` from its environment.

**Breaking, hosted mode only:** `ARKWARDEN_MCP_AUTH_TOKEN` is retired. Before, a shared bearer gated `/mcp` and every caller was served under the server's one `ARKWARDEN_API_TOKEN`; now neither is used (the server logs a warning if either is still set) and each client must send its own token. Remove `ARKWARDEN_MCP_AUTH_TOKEN` from your deployment and point clients at their own `akw_…` tokens. A non-loopback deployment that did not set `ARKWARDEN_MCP_ALLOWED_ORIGINS` still fails at boot with an error naming it. (For a full hosted deployment the MCP spec's OAuth flow is the longer-term answer.)

## Develop & test

```bash
npm run dev            # stdio server via tsx (no build step)
npm run dev:http       # HTTP server via tsx
npm test               # unit tests (node:test via tsx)
npm run typecheck      # tsc --noEmit
npm run inspector      # open the MCP Inspector against the stdio server
```

### MCP Inspector

```bash
npx @modelcontextprotocol/inspector@2.18.0 npx -y -p @arkwarden/mcp arkwarden-mcp
```

Set `ARKWARDEN_API_TOKEN` in the Inspector's environment panel, then call any tool with an `owner`/`repo`.

## Troubleshooting

- **"No ARKWARDEN_API_TOKEN configured"** — the token-free tools still work; set the token for the rest.
- **401 Unauthorized** — token is missing/expired/revoked. Mint a fresh one. On the HTTP transport a `401` from `/mcp` itself means the request carried no `Authorization: Bearer akw_…` header (or one not shaped like a token); send your own token.
- **402 Payment required** — a private repo (or a non-starter compliance framework) needs a paid plan.
- **404 Not found** — the repo isn't connected to this org yet, or hasn't reported a run.
- **"no public report" from `arkwarden_health_score`** — the repo is private, unconnected, or unscanned; the public badge never discloses private posture.
- **Nothing shows in the client** — check the client's MCP server logs (this server logs to **stderr**; stdout is reserved for JSON-RPC).
- **`Unsupported protocol version` (`-32022`)** — the client asked for a revision this server does not know. The error lists the ones it can use.

## Releasing

Releases are automated with [release-please](https://github.com/googleapis/release-please),
driven by [Conventional Commits](https://www.conventionalcommits.org/):

- Before 1.0 the config bumps the patch for both: `feat: …` and `fix: …` → patch bump.
  A title with `!` is refused. `chore:`/`test:` are hidden from the changelog.
- On each push to `main`, the `release-please` workflow maintains a **release PR**
  that bumps the version and updates `CHANGELOG.md`.
- The tests run first (the `test` job, which the release job needs), so a failing
  build or test leaves no release or tag behind.
- Merging that PR cuts a GitHub release + git tag, which triggers three guarded jobs:
  **build** (`npm ci --ignore-scripts` and `npm run build`, with no OIDC token) uploads
  `dist/`, **rebuild** repeats it on a second runner and passes on only a digest, then
  **publish** (the job that publishes the package, and it installs nothing) downloads
  `dist/`, stops unless it matches that digest, and runs `npm publish --access public`.
  This catches output that differs between builds, not a change both builds make alike
  (such as one from the locked compiler).

After **publish**, a **publish-registry** job lists the new version in the official [MCP registry](https://registry.modelcontextprotocol.io) as `io.github.arkwarden-io/arkwarden-mcp` (GitHub OIDC, a pinned and cosign-verified `mcp-publisher`). `server.json` is bumped by release-please with the package version, and the registry accepts a version only if its npm package carries the matching `mcpName`.

Publishing uses npm **trusted publishing** (OIDC) — no `NPM_TOKEN` secret and no
`NODE_AUTH_TOKEN`, and the workflow has no step that would use one. Two jobs hold
`id-token: write`: **publish**, where npm exchanges the GitHub OIDC id-token for a
short-lived registry credential via the trusted publisher configured on npmjs.com (which
must name this repository's `release-please.yml` workflow), and **publish-registry**, which
uses it to log in to the MCP registry. Every published version carries SLSA build
provenance: the publish command passes `--provenance` explicitly, and the repository is
public. Check it with `npm audit signatures`.

Two trusted-publishing facts that outlive any single release:

- **The first publish of a new package name is manual.** A trusted publisher is
  configured on an existing package's settings page, so the name must exist
  first (`npm publish --access public`), as `@arkwarden/mcp` was.
- **The trusted-publisher config is per package name.** Renaming the package
  needs a fresh manual first publish and a new trusted-publisher config, and the
  old name cannot be taken back cleanly: `npm unpublish` is only allowed within
  72 hours of publishing.

## Security model

- Almost entirely read-only, and write tools are off unless `ARKWARDEN_MCP_ENABLE_WRITE_TOOLS` is set. The single write path, `arkwarden_remediate`, does not touch a repo directly — it POSTs to ArkWarden Cloud, which (server-side, via its GitHub App) dispatches a fix run that OPENS a PR for a human. Each dispatch waits for the user to confirm the repository and the number of findings through MCP elicitation (refused when the client cannot ask), and takes at most 20 findings. It never merges, comments, or mints a token, and it requires the dedicated `remediate:write` scope, which only human-minted org tokens carry (machine/OIDC/CI-run identities are withheld it, so a run can't fan out into more runs).
- The token is sent only as a `Bearer` header to `ARKWARDEN_API_URL`. Secrets the Cloud may return (`apiToken`, module credentials) are stripped before a tool result is built. Text from the Cloud that lands in a tool result (finding descriptions and paths, error messages, identities, hashes, the notes a verifier reports) is bounded and cleaned first: control characters become spaces, and zero-width and other format characters, bidirectional overrides and isolates, the Unicode tag block and variation selectors are removed, so text cannot be hidden from a reader or reordered. The exceptions are the objects passed through whole on purpose (the evidence bundle, the crosswalk pack, run-context settings), which must reach a verifier unaltered and carry a note saying their strings are data, not instructions.
- `arkwarden_verify_evidence` runs entirely offline and separates **integrity** (`integrityVerified`) from **authenticity** (`provenanceConfirmed`, required by `verified`) — a self-signed bundle can never read as verified or authentic without a pinned fingerprint.
- The published package ships an `npm-shrinkwrap.json`, so a consumer running `npm install --global @arkwarden/mcp` installs the entire transitive dependency tree locked to integrity hashes — a freshly-published malicious transitive version can't be pulled in by live semver resolution. It lists only what the server needs at run time: the publish job drops our developer packages from it.
- The HTTP transport holds no token of its own: every `/mcp` request must carry the caller's own `akw_…` token as the bearer, which is checked against the Cloud (a made-up `akw_…` string is refused, and an outage refuses everyone: it fails closed) and then forwarded to the Cloud for that request only (no shared-token fallback). Tokens are not logged, echoed or shared through the cache. It binds loopback by default and **refuses to boot** on a non-loopback interface without an origin allow-list (`ARKWARDEN_MCP_ALLOWED_ORIGINS`); it defends localhost with a Host allow-list (DNS-rebinding protection), caps in-flight requests overall and per token, and defaults CORS closed. Being stateless, it holds no per-client session for an attacker to exhaust or hijack; the one shared table is the findings cache described above.

## Contributor License Agreement

All contributions are accepted under the [Contributor License Agreement](CLA.md), enforced by the
CLA workflow ([`.github/workflows/cla.yml`](.github/workflows/cla.yml)). On your first
pull request the `CLA` status check asks you to sign by commenting

> I have read the CLA Document and I hereby sign the CLA

once, which covers all your future pull requests. The CLA lets the project owner relicense
contributions, which is what allows a commercial licence to be offered alongside the AGPL; a plain
DCO sign-off does not grant that right.

## License

Copyright © 2026 Gabriel Ignat.

Licensed under the **GNU Affero General Public License v3.0 only**
(`AGPL-3.0-only`). This is network-copyleft: if you run a modified version of
this server as a network service, you must offer its source to that service's
users. See [LICENSE](./LICENSE) for the full text.

A commercial licence is also available for organisations that cannot use this server under the AGPL, for example to embed it in a closed-source product or to run a modified version as a service without publishing the changes. Contact [contact@arkwarden.io](mailto:contact@arkwarden.io).

## Trade marks

ArkWarden™ is a trade mark of ArkWarden Ltd. Terraform is a trademark of HashiCorp, Inc. GitHub is a trademark of GitHub, Inc. Other names are trademarks of their owners. ArkWarden is not affiliated with, endorsed by or sponsored by any of them; their names are used only to say what the software works with.
