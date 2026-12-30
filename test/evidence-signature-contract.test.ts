/**
 * Evidence signature contract (contracts/evidence-signature.json).
 *
 * The Cloud (`arkwarden-cloud/src/domain/evidence/evidence.ts`) signs; this
 * module verifies. The two repos share no dependency, so nothing builds or
 * fails when they drift — and they did drift: the signer emitted only
 * `{algorithm, key_id, signature, signed_at}` while this verifier requires
 * `public_key` and `fingerprint_sha256` and refuses without them. Every genuine
 * Cloud-signed bundle failed to verify, and the failure was indistinguishable
 * from a forged one.
 *
 * So the pair is pinned: the signer's exact output block, fed to this verifier.
 * The body comes from the content-hash contract, whose canonical digest IS this
 * fixture's `content_hash` — the two contracts compose rather than each
 * inventing a bundle.
 */

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { verifyEvidenceBundle } from "../src/evidence/verify.ts";
import { siblingMissing } from "./siblings.ts";

interface SignatureContract {
  content_hash: string;
  signature: {
    algorithm: string;
    key_id: string;
    public_key: string;
    fingerprint_sha256: string;
    signature: string;
    signed_at: string;
  };
}

const ownUrl = new URL("../contracts/evidence-signature.json", import.meta.url);
const own = readFileSync(ownUrl, "utf8");
const contract = JSON.parse(own) as SignatureContract;

const hashContract = JSON.parse(
  readFileSync(new URL("../contracts/content-hash.json", import.meta.url), "utf8"),
) as { bundle: Record<string, unknown> };

const FIX =
  "Either src/evidence/verify.ts or contracts/evidence-signature.json changed without the other. " +
  "The signer (arkwarden-cloud/src/domain/evidence/evidence.ts signEvidenceBundle) is authoritative " +
  "— reconcile this verifier to it, because a drift makes every genuine bundle unverifiable.";

/** The content-hash fixture body, restamped with the hash it actually digests to
 *  and carrying the signer's block. `computeContentHash` drops `content_hash`
 *  and `signature`, so this recomputes to exactly the pinned hash. */
const signedBundle = () => ({
  ...hashContract.bundle,
  content_hash: contract.content_hash,
  signature: contract.signature,
});

test("verifies a bundle carrying the signer's exact signature block", () => {
  const result = verifyEvidenceBundle(signedBundle());
  assert.equal(result.hashMatches, true, FIX);
  assert.equal(result.signatureValid, true, FIX);
  assert.deepEqual(result.issues.filter((i) => /public_key|signature bytes/.test(i)), [], FIX);
});

test("self-consistency: the embedded fingerprint matches the embedded key", () => {
  const result = verifyEvidenceBundle(signedBundle());
  assert.equal(result.signature?.fingerprintMatches, true, FIX);
  assert.equal(
    result.signature?.fingerprintSha256,
    contract.signature.fingerprint_sha256,
    FIX,
  );
});

test("provenance is confirmed only against a pin, never by the embedded key alone", () => {
  // The distinction the whole tool rests on: an attacker can sign with their own
  // key and embed it, so a valid signature is not authenticity.
  const unpinned = verifyEvidenceBundle(signedBundle());
  assert.equal(unpinned.provenanceConfirmed, null);

  const pinned = verifyEvidenceBundle(signedBundle(), {
    pinnedFingerprints: [contract.signature.fingerprint_sha256],
  });
  assert.equal(pinned.provenanceConfirmed, true, FIX);

  const wrongPin = verifyEvidenceBundle(signedBundle(), {
    pinnedFingerprints: ["00".repeat(32)],
  });
  assert.equal(wrongPin.provenanceConfirmed, false);
});

test("a signer that omits public_key is refused — the regression this pins", () => {
  const { public_key: _dropped, ...withoutKey } = contract.signature;
  const result = verifyEvidenceBundle({
    ...hashContract.bundle,
    content_hash: contract.content_hash,
    signature: withoutKey,
  });
  assert.equal(result.signatureValid, false);
  assert.ok(
    result.issues.some((i) => i.includes("public_key")),
    "the refusal must name the missing field",
  );
});

test("matches the sibling repo's copy byte-for-byte", (t) => {
  // Skips when ../arkwarden-cloud isn't checked out (CI, and any consumer who
  // cloned only this repo) — the same honest-limit pattern the content-hash
  // contract uses.
  const siblingUrl = new URL(
    "../../arkwarden-cloud/contracts/evidence-signature.json",
    import.meta.url,
  );
  let sibling: string;
  try {
    sibling = readFileSync(siblingUrl, "utf8");
  } catch {
    return siblingMissing(t, "arkwarden-cloud is not checked out beside this repo");
  }
  // A boolean: the sibling is a private repository and this log is public.
  assert.ok(sibling === own, "the sibling's copy of contracts/evidence-signature.json differs from this one");
});
