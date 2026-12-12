import assert from "node:assert/strict";
import {
  createHash,
  createPublicKey,
  generateKeyPairSync,
  sign as edSign,
} from "node:crypto";
import { test } from "node:test";
import { DEFAULT_EVIDENCE_FINGERPRINTS } from "../src/evidence/fingerprints.ts";
import {
  canonicalize,
  computeContentHash,
  verifyEvidenceBundle,
} from "../src/evidence/verify.ts";

/**
 * Build + sign a bundle exactly as the Cloud signer does, so these tests pin the
 * verifier to the real wire format (any canonicalize drift fails here).
 */
function fingerprintOf(bundle: ReturnType<typeof buildSignedBundle>): string {
  const der = createPublicKey(bundle.signature.public_key).export({
    type: "spki",
    format: "der",
  });
  return createHash("sha256").update(der).digest("hex");
}

function buildSignedBundle(overrides: Record<string, unknown> = {}) {
  const body = {
    schema: "arkwarden.evidence/v1",
    generated_at: "2026-07-06T00:00:00.000Z",
    org: "acme",
    residencyRegion: "uk",
    framework: {
      id: "cyber-essentials",
      name: "Cyber Essentials",
      authority: "NCSC",
      revision: "2025",
    },
    crosswalkVersion: "1.0.0",
    repositories: ["acme/platform-core"],
    controls: [
      {
        id: "A2.1",
        name: "Secure configuration",
        verdict: "pass",
        evidence: [],
      },
      {
        id: "A8.24",
        name: "Use of cryptography",
        verdict: "fail",
        evidence: [],
      },
    ],
    summary: {
      pass: 1,
      fail: 1,
      "not-applicable": 0,
      inconclusive: 0,
      "not-code-verifiable": 0,
    },
    immutable: true as const,
    ...overrides,
  };
  const contentHash = `sha256:${createHash("sha256").update(canonicalize(body)).digest("hex")}`;

  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const signature = edSign(null, Buffer.from(contentHash), privateKey).toString(
    "base64",
  );
  const spkiDer = publicKey.export({ type: "spki", format: "der" });

  return {
    ...body,
    content_hash: contentHash,
    signature: {
      algorithm: "ed25519",
      key_id: "test-key",
      signature,
      signed_at: "2026-07-06T00:00:00.000Z",
      public_key: publicKey.export({ type: "spki", format: "pem" }).toString(),
      fingerprint_sha256: createHash("sha256").update(spkiDer).digest("hex"),
    },
  };
}

test("baked-in default fingerprints are well-formed sha256 hex (or empty)", () => {
  // Guards against a malformed paste: a wrong default silently downgrades every
  // zero-config verification (or could confirm a bogus key). Empty is allowed.
  for (const fp of DEFAULT_EVIDENCE_FINGERPRINTS) {
    assert.match(
      fp.replace(/[:\s]/g, ""),
      /^[0-9a-fA-F]{64}$/,
      `malformed default fingerprint: ${fp}`,
    );
  }
});

test("a pinned default fingerprint confirms provenance without any caller input", () => {
  // Prove the mechanism end-to-end using an explicit pin (stands in for a baked
  // default, which ships empty until the maintainer pastes the real published key).
  const bundle = buildSignedBundle();
  const result = verifyEvidenceBundle(bundle, {
    pinnedFingerprints: [fingerprintOf(bundle)],
  });
  assert.equal(result.integrityVerified, true);
  assert.equal(result.provenanceConfirmed, true);
  assert.equal(result.verified, true);
});

test("canonicalize sorts keys and drops undefined", () => {
  assert.equal(canonicalize({ b: 1, a: 2 }), '{"a":2,"b":1}');
  assert.equal(canonicalize({ a: undefined, b: 2 }), '{"b":2}');
  assert.equal(canonicalize([3, { z: 1, a: 2 }]), '[3,{"a":2,"z":1}]');
  assert.equal(canonicalize(null), "null");
});

test("canonicalize refuses a non-finite number instead of writing it as null", () => {
  for (const value of [Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY, Number.NaN]) {
    assert.throws(() => canonicalize({ expires: value }), /non-finite/);
    assert.throws(() => canonicalize([value]), /non-finite/);
  }
  // 1e999 is what a JSON decoder turns into Infinity: it must not hash like the null it replaced.
  const edited = JSON.parse('{"schema":"arkwarden.evidence/v1","expires":1e999}');
  assert.equal(edited.expires, Number.POSITIVE_INFINITY);
  assert.throws(() => computeContentHash(edited), /non-finite/);
});

test("computeContentHash ignores content_hash and signature fields", () => {
  const bundle = buildSignedBundle();
  const recomputed = computeContentHash(bundle);
  assert.equal(recomputed, bundle.content_hash);
});

test("a genuine signed bundle is integrity-valid but provenance-unconfirmed without a pin", () => {
  const result = verifyEvidenceBundle(buildSignedBundle());
  // Anyone could have produced it, so it is intact but NOT verified.
  assert.equal(result.integrityVerified, true);
  assert.equal(result.verified, false);
  assert.equal(result.hashMatches, true);
  assert.equal(result.signatureValid, true);
  assert.equal(result.signature?.fingerprintMatches, true);
  // No pin supplied → authenticity cannot be confirmed, and that is flagged.
  assert.equal(result.provenanceConfirmed, null);
  assert.ok(result.issues.some((i) => /provenance is UNCONFIRMED/i.test(i)));
});

test("a matching pinned fingerprint confirms provenance (authentic)", () => {
  const bundle = buildSignedBundle();
  const result = verifyEvidenceBundle(bundle, {
    pinnedFingerprints: [fingerprintOf(bundle)],
  });
  assert.equal(result.verified, true);
  assert.equal(result.provenanceConfirmed, true);
  assert.deepEqual(result.issues, []);
});

test("a valid signature from an UNPINNED key is untrusted, not verified", () => {
  // The forge-and-resign attack: attacker signs with their own key and embeds it.
  const forged = buildSignedBundle();
  const result = verifyEvidenceBundle(forged, {
    pinnedFingerprints: ["00".repeat(32)],
  });
  assert.equal(result.signatureValid, true); // self-consistent…
  assert.equal(result.provenanceConfirmed, false); // …but not ArkWarden's key
  assert.equal(result.integrityVerified, false);
  assert.equal(result.verified, false); // so NOT verified
  assert.ok(result.issues.some((i) => /NOT in the pinned set/i.test(i)));
});

test("fingerprint pins are matched case/colon-insensitively", () => {
  const bundle = buildSignedBundle();
  const fp = fingerprintOf(bundle).toUpperCase().match(/../g)!.join(":");
  const result = verifyEvidenceBundle(bundle, { pinnedFingerprints: [fp] });
  assert.equal(result.provenanceConfirmed, true);
});

test("a tampered body fails the hash check", () => {
  const bundle = buildSignedBundle();
  bundle.org = "attacker"; // change content without recomputing the hash
  const result = verifyEvidenceBundle(bundle);
  assert.equal(result.hashMatches, false);
  assert.equal(result.verified, false);
});

test("a forged signature fails the signature check", () => {
  const bundle = buildSignedBundle();
  bundle.signature.signature = Buffer.from("not-a-real-signature").toString(
    "base64",
  );
  const result = verifyEvidenceBundle(bundle);
  assert.equal(result.signatureValid, false);
  assert.equal(result.verified, false);
});

test("an unsigned bundle is intact but not verified-as-signed", () => {
  const bundle = buildSignedBundle() as Record<string, unknown>;
  delete bundle.signature;
  const result = verifyEvidenceBundle(bundle);
  assert.equal(result.hashMatches, true);
  assert.equal(result.signatureValid, null);
  // Integrity holds (hashMatches) but there is NO signature, so `verified` must be
  // false — downstream code branching on the boolean can't mistake an unsigned
  // bundle for a signed, verified one.
  assert.equal(result.verified, false);
  assert.ok(result.issues.some((i) => /unsigned/i.test(i)));
});

test("a non-Ed25519 key labelled ed25519 is refused, even with a signature valid under its own scheme", () => {
  // `crypto.verify(null, …)` picks the scheme from the KEY. An RSA key signs
  // `null`-digest PKCS#1 happily, so without a key-type check this bundle's
  // signature verified while it claimed to be Ed25519.
  const bundle = buildSignedBundle();
  const { publicKey, privateKey } = generateKeyPairSync("rsa", {
    modulusLength: 2048,
  });
  const spkiDer = publicKey.export({ type: "spki", format: "der" });
  bundle.signature.public_key = publicKey
    .export({ type: "spki", format: "pem" })
    .toString();
  bundle.signature.fingerprint_sha256 = createHash("sha256")
    .update(spkiDer)
    .digest("hex");
  bundle.signature.signature = edSign(
    null,
    Buffer.from(bundle.content_hash),
    privateKey,
  ).toString("base64");

  const result = verifyEvidenceBundle(bundle, {
    pinnedFingerprints: [fingerprintOf(bundle)],
  });
  assert.equal(result.hashMatches, true);
  assert.equal(result.signatureValid, false);
  assert.equal(result.verified, false);
  assert.ok(
    result.issues.some((i) => /rsa key, but the bundle claims ed25519/.test(i)),
    JSON.stringify(result.issues),
  );
});

test("a self-signed bundle with no pin is not verified, only integrity-verified", () => {
  const result = verifyEvidenceBundle(buildSignedBundle());
  assert.equal(result.signatureValid, true);
  assert.equal(result.provenanceConfirmed, null);
  assert.equal(result.integrityVerified, true);
  assert.equal(result.verified, false);
});

test("a claimed fingerprint that is not the key's own fails verification and is not reported as the key's", () => {
  // A forger signs with a fresh key but claims ArkWarden's genuine fingerprint,
  // so anyone comparing the reported field with the published value would be fooled.
  const genuine = fingerprintOf(buildSignedBundle());
  const forged = buildSignedBundle();
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  forged.signature.public_key = publicKey
    .export({ type: "spki", format: "pem" })
    .toString();
  forged.signature.signature = edSign(
    null,
    Buffer.from(forged.content_hash),
    privateKey,
  ).toString("base64");
  forged.signature.fingerprint_sha256 = genuine;

  const result = verifyEvidenceBundle(forged, { pinnedFingerprints: [genuine] });
  assert.equal(result.signatureValid, true);
  assert.equal(result.signature?.fingerprintMatches, false);
  assert.notEqual(result.signature?.fingerprintSha256, genuine);
  assert.equal(result.signature?.fingerprintSha256, fingerprintOf(forged));
  assert.equal(result.signature?.claimedFingerprintSha256, genuine);
  assert.equal(result.integrityVerified, false);
  assert.equal(result.verified, false);
  assert.ok(result.issues.some((i) => /does not match the embedded public_key/.test(i)));
});
