<!--
Thanks for contributing to the ArkWarden MCP server! Please keep the diff minimal
and scoped to one concern. See CONTRIBUTING.md for the full guide.
-->

## What & why

<!-- What does this change do, and why? Link any related issue: "Fixes #123". -->

## Type of change

- [ ] Bug fix
- [ ] New feature
- [ ] Refactor / tech debt
- [ ] Documentation
- [ ] CI / tooling

## Checklist

- [ ] Title follows [Conventional Commits](https://www.conventionalcommits.org/) (e.g. `fix(tools): ...`). The release changelog generator relies on it.
- [ ] `npm run typecheck:all`, `npm run knip`, `npm run lint` and `npm run test:coverage` pass.
- [ ] New behaviour has a test, and no test was weakened or deleted to go green.
- [ ] For changes to the HTTP transport, token handling, evidence verification or a tool that writes, I considered the adversarial case.
- [ ] I did not edit `npm-shrinkwrap.json`, a `version` or `CHANGELOG.md` by hand.
- [ ] I have read and signed the [CLA](../CLA.md) (the CLA Assistant check will prompt on first PR).
