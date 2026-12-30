/**
 * The contract tests read private sibling repositories, and their log is public. A failing one may
 * say that it failed and how to fix it, never what the sibling file holds. Each is run here against
 * a drifted dummy sibling that carries a marker.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cpSync, mkdirSync, readFileSync, symlinkSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { tempDir } from "./bundleFixture.ts";

const REPO = fileURLToPath(new URL("..", import.meta.url));
const MARKER = "DUMMY_PRIVATE_MARKER";

/** Path under the sibling folder, and its drifted content. */
const CASES: Array<[contractTest: string, sibling: string, drifted: () => string]> = [
  [
    "whoami-contract.test.ts",
    "arkwarden-cloud/src/app/api/v1/whoami/route.ts",
    () => `export const GET = other({ scope: "${MARKER}" });\n`,
  ],
  [
    "evidence-signature-contract.test.ts",
    "arkwarden-cloud/contracts/evidence-signature.json",
    () => `${readFileSync(join(REPO, "contracts/evidence-signature.json"), "utf8")}${MARKER}\n`,
  ],
  [
    "content-hash-contract.test.ts",
    "arkwarden-packages/contracts/content-hash.json",
    () => `${readFileSync(join(REPO, "contracts/content-hash.json"), "utf8")}${MARKER}\n`,
  ],
];

for (const [contractTest, sibling, drifted] of CASES) {
  test(`${contractTest} fails on a drifted sibling without printing it`, () => {
    const tmp = tempDir();
    try {
      const repo = join(tmp.dir, "repo");
      for (const part of ["src", "test", "contracts", "package.json", "tsconfig.json"]) {
        cpSync(join(REPO, part), join(repo, part), { recursive: true });
      }
      symlinkSync(join(REPO, "node_modules"), join(repo, "node_modules"), "junction");
      mkdirSync(dirname(join(tmp.dir, sibling)), { recursive: true });
      writeFileSync(join(tmp.dir, sibling), drifted());
      // Without this the child reports to this test runner instead of printing.
      const { NODE_TEST_CONTEXT: _context, ...env } = process.env;
      const run = spawnSync(
        process.execPath,
        ["--import", "tsx", "--test", "--test-reporter=spec", `test/${contractTest}`],
        { cwd: repo, encoding: "utf8", env: { ...env, CROSS_REPO_REQUIRED: "" } },
      );
      const output = `${run.stdout}${run.stderr}`;
      assert.equal(run.status, 1, output);
      assert.match(output, /AssertionError/);
      // A boolean, so that this test does not print the output it is about.
      assert.ok(!output.includes(MARKER), "the failure printed the sibling file");
    } finally {
      tmp.cleanup();
    }
  });
}
