/**
 * The cross-repo App token reads private sibling repositories, so the job that mints it must
 * never run code a pull request supplies. This reads `.github/workflows/ci.yml` as text (no YAML
 * parser is a dependency) and pins that: any job holding that token runs on a push to the
 * default branch only and does not run the repository's own test suite, and no pull-request job
 * mints it.
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";

// Comments dropped: a block above a job would otherwise be counted as the end of the one before.
const workflow = readFileSync(new URL("../.github/workflows/ci.yml", import.meta.url), "utf8").replace(
  /^\s*#.*$/gm,
  "",
);

/** The text of each job under `jobs:`, by name: from its two-space key to the next one. */
function jobs(): Map<string, string> {
  const start = workflow.indexOf("\njobs:\n");
  assert.ok(start >= 0, "ci.yml has a jobs: block");
  const found = new Map<string, string>();
  const keys = [...workflow.slice(start).matchAll(/^ {2}([A-Za-z0-9_-]+):\s*$/gm)];
  const body = workflow.slice(start);
  keys.forEach((match, i) => {
    const from = match.index ?? 0;
    const to = keys[i + 1]?.index ?? body.length;
    found.set(match[1] as string, body.slice(from, to));
  });
  return found;
}

describe("ci.yml and the private sibling token", () => {
  it("has jobs to look at", () => {
    assert.ok(jobs().size >= 3);
  });

  it("mints the token only in a job that runs on a push", () => {
    for (const [name, text] of jobs()) {
      if (!text.includes("create-github-app-token")) continue;
      assert.match(
        text,
        /^ {4}if:.*github\.event_name == 'push'/ms,
        `${name} mints the sibling token but is not limited to a push`,
      );
      assert.doesNotMatch(text, /github\.event_name != 'push'|pull_request/, `${name} must not run for a pull request`);
    }
  });

  it("does not run the full test suite in a job that holds the token", () => {
    for (const [name, text] of jobs()) {
      if (!text.includes("create-github-app-token")) continue;
      assert.doesNotMatch(text, /npm run test|npm test|test:coverage/, `${name} runs the whole suite beside the siblings`);
    }
  });

  it("keeps the token out of the job that runs the pull request's tests", () => {
    for (const [name, text] of jobs()) {
      if (!/npm run test|test:coverage/.test(text)) continue;
      assert.doesNotMatch(text, /CROSS_REPO_APP_KEY|CROSS_REPO_APP_CLIENT_ID|\.siblings/, `${name} runs tests and touches the siblings`);
    }
  });

  it("installs and runs nothing on the runner of a job that holds the token", () => {
    for (const [name, text] of jobs()) {
      if (!text.includes("create-github-app-token")) continue;
      assert.doesNotMatch(text, /actions\/setup-node|pnpm\/action-setup/, `${name} sets up a toolchain on the runner`);
      // what `docker run ... sh -c '...'` is given runs inside the container
      const onRunner = text.replace(/ sh -ceu '[^']*'/g, "");
      assert.doesNotMatch(onRunner, /\b(npm|npx|pnpm|yarn|corepack|node|pip)\s+(?!siblings)[a-z-]/, `${name} runs on the runner`);
    }
  });

  it("still has a job that mints the token, so the contract tests run somewhere", () => {
    assert.ok([...jobs().values()].some((text) => text.includes("create-github-app-token")));
  });
});
