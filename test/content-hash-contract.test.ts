/**
 * Content-hash contract (contracts/content-hash.json).
 *
 * `src/evidence/verify.ts` forks the canonicaliser on purpose: this server
 * publishes publicly to npm and cannot depend on `@infraweaver-io/core`, whose
 * `contentHash` is the Cloud SIGNER's route to the same bytes. Nothing builds or
 * fails when the two drift — every genuine bundle just stops verifying, and an
 * auditor holding a real artefact is told it is not real.
 *
 * So the fork is pinned here instead: both sides must reduce the fixture bundle
 * to exactly `canonical` and digest it to exactly `content_hash`.
 */

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { canonicalize, computeContentHash } from "../src/evidence/verify.ts";
import { siblingMissing } from "./siblings.ts";

interface ContentHashContract {
  bundle: Record<string, unknown>;
  canonical: string;
  content_hash: string;
}

const ownUrl = new URL("../contracts/content-hash.json", import.meta.url);
const own = readFileSync(ownUrl, "utf8");
const contract = JSON.parse(own) as ContentHashContract;

const FIX =
  "Either src/evidence/verify.ts canonicalize or contracts/content-hash.json changed without " +
  "the other. The signer (infraweaver-packages/packages/core/src/contentHash.ts) is " +
  "authoritative — reconcile this verifier to it and regenerate the fixture from the package.";

test("canonicalises the fixture body to exactly the fixture bytes", () => {
  const { content_hash: _hash, signature: _sig, ...body } = contract.bundle;
  // JSON cannot carry `undefined`; add one so the dropped-not-null rule is
  // exercised against the pinned bytes rather than only self-consistently.
  const withUndefined = {
    ...body,
    nested: { ...(body.nested as object), dropped: undefined },
  };
  assert.equal(canonicalize(withUndefined), contract.canonical, FIX);
});

test("digests the fixture bundle to exactly the fixture content_hash", () => {
  assert.equal(computeContentHash(contract.bundle), contract.content_hash, FIX);
});

test("matches the sibling repo's copy byte-for-byte", (t) => {
  // Skips when ../infraweaver-packages isn't checked out (CI, and any consumer
  // who cloned only this repo) — the same honest-limit pattern the severity
  // contract uses.
  const siblingUrl = new URL(
    "../../infraweaver-packages/contracts/content-hash.json",
    import.meta.url,
  );
  let sibling: string;
  try {
    sibling = readFileSync(siblingUrl, "utf8");
  } catch {
    return siblingMissing(t, "infraweaver-packages is not checked out beside this repo");
  }
  assert.equal(sibling, own);
});
