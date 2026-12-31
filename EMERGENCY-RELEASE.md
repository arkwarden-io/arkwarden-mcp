# Emergency release

How a security fix ships from this repository without waiting for the normal release cadence. Response targets and
how to report a vulnerability are in [SECURITY.md](SECURITY.md).

1. **Keep it private.** Open a draft security advisory for the report in this repository (**Security → Advisories →
   New draft security advisory**), and request a CVE from it if one applies. Prepare the fix in the advisory's
   temporary private fork. Actions don't run there, so run the tests locally.
2. **Fix PR.** When the fix is ready, open it against `main` as a `fix:` commit (never `fix!:`, which the
   title check refuses; if it changes behaviour users rely on, say in the pull request what they must change). release-please makes the next release a patch release. Every required check runs, as on any pull request; none is skipped. Merge it as soon as
   they pass, to keep the window between the public fix and the release short.
3. **Dependency cooldowns don't hold a fix back.** The cooldowns in `.github/dependabot.yml` delay only
   Dependabot's version updates. Dependabot security updates ignore them, and the fix PR can bump any
   dependency by hand.
4. **An upstream fix less than 24 hours old.** If `.npmrc` sets a minimum release age, an install refuses a
   version younger than that. Take the upstream fix as an exact version, record the exception and its expiry in
   the fix PR, and remove the exception once the version has aged past the gate.
5. **Release.** Merge the release pull request release-please opens. `release-please.yml` runs the tests,
   cuts the tag, publishes `@arkwarden/mcp` to npm with provenance (job `publish`, environment `npm`) and
   publishes the server's new version to the MCP registry.
6. **Check what shipped.** npm shows provenance for the new version, `npm audit signatures` passes on an
   install of it, and the MCP registry lists the new version.
7. **Publish the advisory.** Publish the draft advisory, naming the fixed version. Published advisories reach
   the GitHub Advisory Database, which drives Dependabot alerts for everyone who depends on `@arkwarden/mcp`.
8. **Tell users to update.** A global install, and an MCP client configured with an exact version (`npx @arkwarden/mcp@x.y.z`), both keep the old one. The advisory names the fixed version. For a global install it gives `npm install --global @arkwarden/mcp@x.y.z`, run from a folder outside the repository, followed by a client restart. For a pinned client it names the line to change.
