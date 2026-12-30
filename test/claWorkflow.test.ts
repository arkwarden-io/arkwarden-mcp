// SPDX-License-Identifier: AGPL-3.0-only
// The CLA status must not rest on what a commit says about itself: the pull
// request's opener and every commit author has to have signed. This runs the
// script in .github/workflows/cla.yml against a stand-in for the GitHub API.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";

const workflow = readFileSync(new URL("../.github/workflows/cla.yml", import.meta.url), "utf8").replaceAll("\r\n", "\n");
const source = workflow
  .slice(workflow.indexOf("script: |\n") + "script: |\n".length)
  .replace(/^ {12}/gm, "");
const AsyncFunction = Object.getPrototypeOf(async () => {}).constructor as new (...args: string[]) => (...args: unknown[]) => Promise<void>;
const holder = { login: "IgnatG", id: 6107088 };
const stranger = { login: "stranger", id: 1 };

async function status(opener: typeof holder, authors: (typeof holder | null)[]) {
  let state = "";
  const commits = authors.map((author) => ({ sha: "c", author, commit: { author: { name: "IgnatG" } } }));
  const rest = {
    pulls: {
      get: async () => ({ data: { user: opener, head: { sha: "h" }, commits: commits.length } }),
      listCommits: () => commits,
    },
    repos: {
      // No signature store yet: nobody has signed.
      getContent: async () => {
        throw Object.assign(new Error("not found"), { status: 404 });
      },
      createCommitStatus: async (args: { state: string }) => {
        state = args.state;
      },
    },
    issues: { listComments: () => [], createComment: async () => {}, updateComment: async () => {} },
  };
  const github = { rest, paginate: async (list: () => unknown) => list() };
  const context = {
    eventName: "pull_request_target",
    repo: { owner: "o", repo: "r" },
    payload: { pull_request: { number: 1 } },
  };
  await new AsyncFunction("github", "context", "core", source)(github, context, { info: () => {} });
  return state;
}

describe("cla.yml", () => {
  it("fails a stranger's pull request whose commits all name a holder", async () => {
    assert.equal(await status(stranger, [holder]), "failure");
  });

  it("fails a commit no GitHub account matches, whatever name it gives", async () => {
    assert.equal(await status(stranger, [null]), "failure");
  });

  it("passes a holder's own pull request", async () => {
    assert.equal(await status(holder, [holder]), "success");
  });

  it("uses no action that is not pinned by full commit", () => {
    const uses = [...workflow.matchAll(/^\s*(?:- )?uses: (\S+)/gm)].map((m) => m[1]);
    assert.ok(uses.length > 0);
    for (const use of uses) assert.match(use ?? "", /@[0-9a-f]{40}$/);
  });

  it("has docs and lint settings that match the workflow", () => {
    for (const file of ["CLA.md", "CONTRIBUTING.md", "README.md", ".github/pull_request_template.md", ".github/zizmor.yml"]) {
      const text = readFileSync(new URL(`../${file}`, import.meta.url), "utf8");
      assert.doesNotMatch(text, /CLA Assistant|archived-uses/, file);
    }
  });
});
