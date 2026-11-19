# Changelog

This file is maintained by [release-please](https://github.com/googleapis/release-please)
from [Conventional Commits](https://www.conventionalcommits.org/). Manual edits above
the seeded entry below will be preserved.

The 0.1.1 and 0.1.2 sections below were written in the repository this one was
split from. Neither was ever published to npm: the only version released so far
is 0.1.0, and the next one is 0.2.0, which removes support for the 2025 protocol
revision and changes what `verified` means in `infraweaver_verify_evidence`.

## [0.1.2](https://github.com/infraweaver/infraweaver-mcp/compare/v0.1.1...v0.1.2) (2026-07-10)

### Features

* **examples:** :sparkles: add example environment and remediation documentation ([02cda53](https://github.com/infraweaver/infraweaver-mcp/commit/02cda53b672f05c61b920b8b14902757453f2c15))
* **security:** :sparkles: add HTTP transport access control helpers ([6ee2e02](https://github.com/infraweaver/infraweaver-mcp/commit/6ee2e0265782f45fdcda783efa3f72eb090c7acb))
* **tools:** :sparkles: introduce remediation tool for handling findings ([6ee2e02](https://github.com/infraweaver/infraweaver-mcp/commit/6ee2e0265782f45fdcda783efa3f72eb090c7acb))
* **verify:** :sparkles: add keyless verification for Sigstore attestations ([6ee2e02](https://github.com/infraweaver/infraweaver-mcp/commit/6ee2e0265782f45fdcda783efa3f72eb090c7acb))

### Bug Fixes

* **package:** :bug: update package name to match repository structure ([87e2d1a](https://github.com/infraweaver/infraweaver-mcp/commit/87e2d1a4d3c56f79d20bdd35677920631a5c204c))
* **workflow:** :bug: enhance npm publishing with OIDC trusted publishing ([87e2d1a](https://github.com/infraweaver/infraweaver-mcp/commit/87e2d1a4d3c56f79d20bdd35677920631a5c204c))

## [0.1.1](https://github.com/infraweaver/infraweaver-mcp/compare/v0.1.0...v0.1.1) (2026-07-07)

### Features

* **tools:** :sparkles: initial commit of infraweaver-mcp server ([b42c687](https://github.com/infraweaver/infraweaver-mcp/commit/b42c687cd08d10b7975c05d8633d51726de8e01c))

## 0.1.0

### Features

* Initial infraweaver Cloud MCP server on the official `@modelcontextprotocol/sdk`.
* Tools: `infraweaver_health_score`, `infraweaver_verify_evidence`, `infraweaver_run_context`,
  `infraweaver_findings`, `infraweaver_evidence_export`, `infraweaver_crosswalk`.
* stdio transport (`infraweaver-mcp`) and Streamable HTTP transport (`infraweaver-mcp-http`)
  with session management, DNS-rebinding protection, and opt-in CORS.
* Offline Ed25519 evidence verification (hash recompute + signature check).
* Unit tests for the verifier, findings flattening, badge parsing, and config.
