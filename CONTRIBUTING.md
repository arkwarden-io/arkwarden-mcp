# Contributing to the ArkWarden MCP server

By participating in this project you agree to abide by the
[Code of Conduct](CODE_OF_CONDUCT.md).

## Contributor License Agreement (required)

All contributions are accepted under the [Contributor License Agreement](CLA.md).
The server is **AGPL-3.0-or-later today, with a commercial licence available** —
that model only holds if the Project Owner can relicense every contribution, which
is exactly the right the CLA grants. A plain DCO sign-off is _not_ sufficient: it
attests you had the right to submit, but does not grant the relicensing rights.

Signing is automated by the **CLA Assistant** workflow
([`.github/workflows/cla.yml`](.github/workflows/cla.yml)): on your first PR the
`CLA Assistant` status check asks you to sign by commenting

> I have read the CLA Document and I hereby sign the CLA

once — that covers all your future PRs, and the check can't go green (so the PR
can't merge) until you do. See [`CLA.md`](CLA.md) for the full agreement.

## Development setup

The package manager is **npm**; CI runs Node 24, but `engines.node` is `>=20.10`
on purpose, because MCP clients embed whatever Node they ship with. Don't use a
syntax or API that needs a newer Node without checking it against that floor.

```bash
npm ci
npm run dev            # stdio server via tsx, no build step
npm run dev:http       # HTTP server via tsx
```

See the [README](README.md) for the tool surface and the environment variables.

## Submitting a change

1. Fork the repo and create a feature branch.
2. Make your change. Match the surrounding code and keep the diff minimal and
   scoped to one concern. There is no formatter here; style is whatever the
   surrounding file does.
3. Ship new behaviour with a test. Don't weaken or delete a test to go green.
4. Run the same checks CI does:

   ```bash
   npm run typecheck:all
   npm run knip
   npm run lint
   npm run test:coverage
   npm run build
   ```

   CI also runs `npm run lint:lockfile` and the smoke test (`npm run smoke`),
   which builds and boots the server for real. Run the smoke test after anything
   that touches `src/server.ts`, a transport entrypoint or the tool registration.
5. Use a [Conventional Commits](https://www.conventionalcommits.org) prefix on your
   commits and PR title. [`.github/COMMIT_CONVENTION.md`](.github/COMMIT_CONVENTION.md)
   has the details and the scopes used here.
6. Open the PR and sign the CLA when prompted.

Those checks are enforced in CI on every PR. Two gates that aren't a command:
**never commit credentials, tokens, or customer data** (in code, tests, or
fixtures), and **never weaken a guardrail to make a feature work**. Three things
in particular are security-critical and explained in [`AGENTS.md`](AGENTS.md):
the empty set of built-in evidence fingerprints (only add one verified
out-of-band), the single write tool behind its off-by-default flag, and the HTTP
transport that fails closed.

## Releases and the changelog

Releases are automated. release-please reads the Conventional Commit subjects on
`main` and opens a release PR that bumps `package.json` and `CHANGELOG.md`;
merging it cuts the tag and publishes `@arkwarden/mcp` to npm. So your prefix
decides both the changelog section and the version bump, and the PR-title check
enforces the format.

**Don't hand-edit `version`, `CHANGELOG.md` or `.release-please-manifest.json`
in a feature PR.** release-please owns them.

## The lockfile

The lockfile is `npm-shrinkwrap.json`, not `package-lock.json`. That is
deliberate: it ships to consumers and pins their transitive dependencies for a
server that verifies signatures. Regenerate it by running `npm install` and
committing the result; never hand-edit it and never rename it.

## Pinning GitHub Actions

Pin every third-party action to a **full commit SHA** with a trailing version
comment, never a moving tag:

```yaml
- uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
```

A SHA can't be force-moved; a tag can.

## Reporting security issues

Don't open a public issue. Follow [`SECURITY.md`](SECURITY.md).
