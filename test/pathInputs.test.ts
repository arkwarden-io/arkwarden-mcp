/**
 * owner, repo and remediation id go into the request path, so the tool schemas
 * refuse anything that is not a name. The dot-segment cases are the ones that
 * `encodeURIComponent` lets through.
 */
import assert from "node:assert/strict";
import { test } from "node:test";
import { z } from "zod";
import { remediationIdSchema, repoInputShape } from "../src/tools/shared.ts";

const repoInput = z.object(repoInputShape);

test("an ordinary owner and repo pass, including dots, hyphens and underscores in a repo", () => {
  for (const [owner, repo] of [
    ["acme", "platform-core"],
    ["Acme-Corp", "infra.v2_stack"],
    ["octo_cat", ".github"],
    ["a", "b"],
  ] as const) {
    assert.equal(repoInput.safeParse({ owner, repo }).success, true, `${owner}/${repo}`);
  }
});

test("dot segments, separators and empty names are refused", () => {
  const bad = ["", ".", "..", "../x", "a/b", "a?b", "a#b", "a%2e", "a b", "a\\b", "\u0000", "x".repeat(101)];
  for (const value of bad) {
    assert.equal(repoInput.safeParse({ owner: value, repo: "ok" }).success, false, `owner ${JSON.stringify(value)}`);
  }
  for (const value of ["", ".", "..", "../x", "a/b", "a?b", "a#b", "a b", "x".repeat(101)]) {
    assert.equal(repoInput.safeParse({ owner: "ok", repo: value }).success, false, `repo ${JSON.stringify(value)}`);
  }
});

test("a remediation id is a plain token: a UUID passes, a dot segment does not", () => {
  assert.equal(remediationIdSchema.safeParse("3f2b8c1e-9d4a-4b6e-8f1a-2c7d5e9a0b13").success, true);
  for (const value of ["", ".", "..", "a/b", "../x", "a.b", "x".repeat(101)]) {
    assert.equal(remediationIdSchema.safeParse(value).success, false, JSON.stringify(value));
  }
});
