# Security Policy

`infraweaver-mcp` is published to npm and runs as an MCP server with tool access,
so it is covered by the same policy, the same contact and the same timelines as
the Infraweaver Action.

## Reporting a vulnerability

**Do not open a public issue for security vulnerabilities.**

Report privately via GitHub's [private vulnerability reporting](https://github.com/infraweaver-io/infraweaver-mcp/security/advisories/new),
or email <security@infraweaver.io>. Please say that the report concerns
`infraweaver-mcp` and give the affected version.

## What to expect

Acknowledgement within 3 working days, triage within 10 working days, a
coordinated disclosure timeline agreed with you, and severity-keyed remediation
targets. The full policy — including the **safe-harbour terms for good-faith
research** — is the Infraweaver Action's
[`SECURITY.md`](https://github.com/infraweaver-io/infraweaver-action/blob/main/SECURITY.md),
which governs this package too.

## Scope

In scope: the MCP server itself — tool registration and the read/write split,
transport and authentication (`infraweaver-mcp-http`), argument handling and path
confinement, and anything that would let a caller reach a tool it was not
granted.

Out of scope: vulnerabilities in the MCP client or host application, in the
model provider, or in third-party scanners invoked downstream. Report those
upstream — though we do want a heads-up if our use amplifies them.

## Supported versions and support period

Security fixes target the latest published minor line. Support period and
update availability match the Infraweaver Action: **5 years** of support per minor line and
**10 years** of update availability, per
[`SECURITY.md`](https://github.com/infraweaver-io/infraweaver-action/blob/main/SECURITY.md).

⚠️ This package is pre-1.0. Pin an exact version in production.
