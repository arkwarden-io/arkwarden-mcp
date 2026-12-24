# Security Policy

`@arkwarden/mcp` is published to npm and runs as an MCP server with tool access,
so it is covered by the same policy, the same contact and the same timelines as
the ArkWarden Refactor.

## Reporting a vulnerability

**Do not open a public issue for security vulnerabilities.**

Report privately via GitHub's [private vulnerability reporting](https://github.com/arkwarden-io/arkwarden-mcp/security/advisories/new),
or email <security@arkwarden.io>. Please say that the report concerns
`@arkwarden/mcp` and give the affected version.

## What to expect

- **Acknowledgement** within 3 working days.
- **Triage and initial assessment** within 10 working days of the report.
- **Coordinated disclosure**: a fix in a new release and a GitHub security advisory, with a CVE where one
  applies, on a timeline agreed with you. Reporters are credited unless they ask not to be.

Once triaged, we aim to ship a fix within:

| Severity | Target |
| --- | --- |
| Critical: actively exploited, or exploitable without authentication | 7 days |
| High | 30 days |
| Medium | 90 days |
| Low | the next scheduled release |

These are targets from triage, not guarantees; if we are going to miss one, we tell you rather than let the
date pass quietly.

How a security fix is released without waiting for the normal cadence is in
[EMERGENCY-RELEASE.md](EMERGENCY-RELEASE.md).

The full policy is ArkWarden Refactor's [`SECURITY.md`](https://github.com/arkwarden-io/arkwarden-refactor/blob/main/SECURITY.md), which governs this package too.

## Safe harbour

If you make a good-faith effort to follow this policy while researching a vulnerability, we will not
pursue or support legal action against you, and we will work with you to understand and resolve the issue
quickly. Good faith means: only test against your own repositories and installations, do not access,
modify or retain data that is not yours, give us reasonable time to fix before public disclosure, and
stop as soon as you have enough to write the report. If you are unsure whether something is in bounds,
ask first at <security@arkwarden.io>. Asking is always in bounds.

This is not a bug-bounty programme; we pay no monetary rewards.

## Scope

In scope: the MCP server itself — tool registration and the read/write split,
transport and authentication (`arkwarden-mcp-http`), argument handling and path
confinement, and anything that would let a caller reach a tool it was not
granted.

Out of scope: vulnerabilities in the MCP client or host application, in the
model provider, or in third-party scanners invoked downstream. Report those
upstream — though we do want a heads-up if our use amplifies them.

## Supported versions and support period

Security fixes target the latest published minor line. Support period and
update availability match the ArkWarden Refactor: **5 years** of support per minor line and
**10 years** of update availability, per
[`SECURITY.md`](https://github.com/arkwarden-io/arkwarden-refactor/blob/main/SECURITY.md).

⚠️ This package is pre-1.0. Pin an exact version in production.
