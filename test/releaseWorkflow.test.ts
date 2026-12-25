/**
 * The publish job holds the npm publish credential and installs nothing, so what it publishes was
 * made by the `build` job. This reads the release workflow as text (no YAML parser is a
 * dependency) and pins that a second build without the credential has to reproduce that `dist/`.
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";

// Comments dropped: a block above a job would otherwise be counted as the end of the one before.
const workflow = readFileSync(new URL("../.github/workflows/release-please.yml", import.meta.url), "utf8").replace(
  /^\s*#.*\n/gm,
  "",
);

/** The text of one job under `jobs:`: from its two-space key to the next one. */
function job(name: string): string {
  const found = new RegExp(`^  ${name}:\\n((?: {4}.*\\n|\\n)*)`, "m").exec(workflow);
  assert.ok(found, `release-please.yml has a ${name} job`);
  return found[1] as string;
}

/** The job's steps without the artifact upload, which only `build` does. */
const builds = (name: string) =>
  job(name)
    .slice(job(name).indexOf("    steps:\n"))
    .replace(/^ {6}- uses: actions\/upload-artifact@[\s\S]*?(?=^ {6}- |(?![\s\S]))/m, "")
    .trim();

describe("release-please.yml publishes only a reproduced build", () => {
  it("rebuilds with the same steps, without the credential and without the first build", () => {
    assert.equal(builds("rebuild"), builds("build"));
    assert.doesNotMatch(job("rebuild"), /id-token|environment:/);
    assert.match(job("rebuild"), /^ {4}needs: release-please$/m);
  });

  it("compares the downloaded dist/ with the rebuild's digest before publishing", () => {
    const publish = job("publish");
    assert.match(publish, /^ {4}needs: \[release-please, build, rebuild\]$/m);
    assert.match(publish, /REBUILT_DIST_SHA256: \$\{\{ needs\.rebuild\.outputs\.dist_sha256 \}\}/);
    const compare = publish.indexOf('"$actual" != "$REBUILT_DIST_SHA256"');
    assert.ok(compare > publish.indexOf("actions/download-artifact@"));
    assert.ok(compare < publish.indexOf("npm publish"));
  });
});
