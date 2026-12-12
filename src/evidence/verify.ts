/**
 * Offline verification of an ArkWarden evidence bundle.
 *
 * A bundle is self-contained: it embeds `content_hash` (sha256 over a canonical
 * serialization of the body) and, when signed, `signature.public_key` (SPKI PEM).
 * This module re-derives the hash and checks the Ed25519 signature with **zero
 * network calls**.
 *
 * PROVENANCE, READ THIS: a valid signature only proves the bundle was signed by
 * *whoever's public key it embeds*. An attacker can fabricate a bundle, sign it
 * with their OWN key, and embed that key + a matching fingerprint — every
 * self-consistency check then passes. Authenticity ("this is really ArkWarden's")
 * is established ONLY by comparing the embedded `fingerprint_sha256` against
 * ArkWarden's PUBLISHED fingerprint. So `provenanceConfirmed` is true only when
 * the key's fingerprint is in a caller-supplied pin set, and `verified` requires
 * it: a self-signed bundle is only `integrityVerified`. This mirrors the Cloud `/verify` page, which
 * likewise leaves the out-of-band fingerprint comparison to the auditor.
 *
 * The `canonicalize` here is a byte-for-byte port of the Cloud signer's
 * (`arkwarden-cloud/src/domain/evidence/evidence.ts`, whose canonicaliser comes
 * from `@arkwarden/core/contentHash`): stable key ordering, dropped
 * `undefined`, arrays preserved. Any drift would make valid bundles fail, so the
 * two are pinned by `contracts/content-hash.json`, and the signature block the
 * Cloud emits is pinned by `contracts/evidence-signature.json`.
 */

import { createHash, createPublicKey, verify as edVerify } from "node:crypto";

export interface VerificationResult {
  /** Authentic AND intact: `integrityVerified` AND the signing key matches a pinned
   *  ArkWarden fingerprint (`provenanceConfirmed === true`). A bundle anyone could
   *  have produced — signed with their own key, with no pin to contradict it — is
   *  `verified: false`, so code branching on this boolean cannot take a self-signed
   *  bundle for ArkWarden's. */
  verified: boolean;
  /** Cryptographically sound, authenticity aside: the hash recomputes, a valid
   *  Ed25519 signature is present, the embedded fingerprint is the key's own, and no
   *  supplied pin contradicted it. An UNSIGNED bundle is `false` even when its hash
   *  matches (hash-only integrity is `hashMatches`). Does NOT prove authenticity. */
  integrityVerified: boolean;
  /** the bundle recomputed its own content_hash. */
  hashMatches: boolean;
  /** true when a signature was present and valid; false when present-and-invalid;
   *  null when the bundle carries no signature (hash-only integrity). */
  signatureValid: boolean | null;
  /** true only when the embedded fingerprint is in the caller's pin set (proves it
   *  is genuinely ArkWarden's key); false when a pin set was given but didn't match;
   *  null when no pin set was supplied (authenticity unverifiable here). */
  provenanceConfirmed: boolean | null;
  contentHash: string | null;
  recomputedHash: string;
  signature: {
    algorithm: string;
    /** `signature.key_id` as the bundle states it. UNSIGNED metadata: only
     *  `content_hash` is covered by the signature, so this identifies a key but
     *  authenticates nothing — never base a trust decision on it. */
    keyId: string;
    /** `signature.signed_at` as the bundle states it. UNSIGNED metadata, like
     *  `keyId`: anyone holding the bundle can rewrite it without breaking the
     *  signature. */
    signedAt: string;
    /** sha256 of the SPKI DER of the embedded key, DERIVED here from the key — the
     *  handle to compare against ArkWarden's published fingerprint. Never the
     *  bundle's own claim. */
    fingerprintSha256: string;
    /** `signature.fingerprint_sha256` as the bundle states it. UNSIGNED metadata: a
     *  forger can claim any value, so it is never used for a verdict. */
    claimedFingerprintSha256: string;
    /** the embedded fingerprint claim equals the fingerprint derived from the key.
     *  A mismatch fails verification: a genuine bundle never has one. */
    fingerprintMatches: boolean;
  } | null;
  /** human-readable notes on anything that failed or was skipped. */
  issues: string[];
}

/** The embedded key parsed, but is not the Ed25519 key the bundle claims. */
class NotEd25519Error extends Error {
  constructor(keyType: string) {
    super(
      `Embedded public_key is a ${keyType} key, but the bundle claims ed25519 — the signature was not checked.`,
    );
  }
}

/** Normalize a fingerprint for comparison: lowercase hex, colons/whitespace stripped. */
export function normalizeFingerprint(value: string): string {
  return value.toLowerCase().replace(/[^0-9a-f]/g, "");
}

/** A value the canonical form cannot represent, so the bundle has no honest digest. */
export class CanonicalizeError extends Error {}

/** Stable, key-sorted serialization — must match the Cloud signer exactly. */
export function canonicalize(value: unknown): string {
  // JSON.stringify writes NaN and ±Infinity as null, so an edit from `"expires":null` to
  // `"expires":1e999` (which a JSON decoder reads as Infinity) would keep the digest, and the
  // signature over it, while changing what a reader of the JSON sees.
  if (typeof value === "number" && !Number.isFinite(value))
    throw new CanonicalizeError("a non-finite number (NaN, Infinity) has no JSON form to hash");
  if (value === null || typeof value !== "object")
    return JSON.stringify(value) ?? "null";
  if (Array.isArray(value)) return `[${value.map(canonicalize).join(",")}]`;
  const entries = Object.entries(value as Record<string, unknown>)
    .filter(([, v]) => v !== undefined)
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  return `{${entries.map(([k, v]) => `${JSON.stringify(k)}:${canonicalize(v)}`).join(",")}}`;
}

/** Recompute `sha256:…` over the bundle body (everything but hash + signature). */
export function computeContentHash(bundle: Record<string, unknown>): string {
  const { content_hash: _ch, signature: _sig, ...body } = bundle;
  return `sha256:${createHash("sha256").update(canonicalize(body)).digest("hex")}`;
}

export interface VerifyOptions {
  /** ArkWarden's PUBLISHED SPKI fingerprint(s) (sha256 hex). When supplied, a bundle
   *  whose embedded fingerprint matches one of these is `provenanceConfirmed: true`. */
  pinnedFingerprints?: string[];
}

export function verifyEvidenceBundle(
  bundle: Record<string, unknown>,
  options: VerifyOptions = {},
): VerificationResult {
  const issues: string[] = [];
  const pins = new Set(
    (options.pinnedFingerprints ?? [])
      .map(normalizeFingerprint)
      .filter(Boolean),
  );

  const claimedHash =
    typeof bundle.content_hash === "string" ? bundle.content_hash : null;
  const recomputedHash = computeContentHash(bundle);
  const hashMatches = claimedHash !== null && claimedHash === recomputedHash;
  if (claimedHash === null)
    issues.push("Bundle has no content_hash — cannot verify integrity.");
  else if (!hashMatches)
    issues.push(
      "content_hash does not match the recomputed hash — the bundle was altered.",
    );

  const sig = bundle.signature;
  let signatureValid: boolean | null = null;
  let provenanceConfirmed: boolean | null = null;
  let signatureInfo: VerificationResult["signature"] = null;

  if (sig && typeof sig === "object") {
    const s = sig as Record<string, unknown>;
    const algorithm = String(s.algorithm ?? "");
    const publicKeyPem = typeof s.public_key === "string" ? s.public_key : null;
    const signatureB64 = typeof s.signature === "string" ? s.signature : null;
    const claimedFingerprint =
      typeof s.fingerprint_sha256 === "string" ? s.fingerprint_sha256 : "";

    if (algorithm !== "ed25519") {
      signatureValid = false;
      issues.push(
        `Unsupported signature algorithm "${algorithm}" (expected ed25519).`,
      );
    } else if (!publicKeyPem || !signatureB64) {
      signatureValid = false;
      issues.push("Signature is missing its public_key or signature bytes.");
    } else if (claimedHash === null) {
      signatureValid = false;
      issues.push(
        "Signature present but bundle has no content_hash to verify it against.",
      );
    } else {
      try {
        const publicKey = createPublicKey(publicKeyPem);
        // `edVerify(null, …)` takes its scheme from the KEY, not the bundle's
        // label: an RSA or ECDSA key would be checked under its own algorithm
        // while the bundle still claims ed25519. Refuse anything but Ed25519.
        if (publicKey.asymmetricKeyType !== "ed25519")
          throw new NotEd25519Error(publicKey.asymmetricKeyType ?? "unknown");
        const spkiDer = publicKey.export({ type: "spki", format: "der" });
        const derivedFingerprint = createHash("sha256")
          .update(spkiDer)
          .digest("hex");
        const fingerprintMatches = derivedFingerprint === claimedFingerprint;
        if (!fingerprintMatches)
          issues.push(
            "Embedded fingerprint_sha256 does not match the embedded public_key, so the bundle is NOT verified: a genuine bundle never has this mismatch. The fingerprint reported here is the one derived from the key.",
          );

        // The Cloud signer signs the UTF-8 bytes of the `content_hash` STRING.
        signatureValid = edVerify(
          null,
          Buffer.from(claimedHash),
          publicKey,
          Buffer.from(signatureB64, "base64"),
        );
        if (!signatureValid)
          issues.push("Ed25519 signature is invalid for this content_hash.");

        // Authenticity: only a match against a PUBLISHED, pinned fingerprint proves
        // the signing key is genuinely ArkWarden's. A valid self-embedded signature
        // does not — an attacker can sign with their own key and embed it.
        if (pins.size === 0) {
          provenanceConfirmed = null;
          issues.push(
            "Signature is valid against its OWN embedded key, but provenance is UNCONFIRMED — no pinned fingerprint supplied. Compare fingerprint_sha256 to ArkWarden's published key (served at /.well-known/arkwarden-evidence-keys.json on the ArkWarden Cloud origin), or pass expectedFingerprint / set ARKWARDEN_EVIDENCE_FINGERPRINTS.",
          );
        } else if (pins.has(normalizeFingerprint(derivedFingerprint))) {
          provenanceConfirmed = true;
        } else {
          provenanceConfirmed = false;
          issues.push(
            "Embedded key's fingerprint is NOT in the pinned set — this bundle was NOT signed by a known ArkWarden key.",
          );
        }

        signatureInfo = {
          algorithm,
          keyId: String(s.key_id ?? ""),
          signedAt: String(s.signed_at ?? ""),
          fingerprintSha256: derivedFingerprint,
          claimedFingerprintSha256: claimedFingerprint,
          fingerprintMatches,
        };
      } catch (error) {
        signatureValid = false;
        issues.push(
          error instanceof NotEd25519Error
            ? error.message
            : `Could not parse the embedded public key: ${
                error instanceof Error ? error.message : String(error)
              }`,
        );
      }
    }
  } else {
    issues.push(
      "Bundle is unsigned — integrity is hash-only, with no non-repudiation.",
    );
  }

  // Integrity requires a VALID signature (signatureValid === true), not merely
  // "not invalid" — an unsigned bundle (signatureValid === null) has none — and
  // a fingerprint claim that is the key's own: a bundle claiming a fingerprint
  // its key does not have is forged, whatever else holds. A false pin match is
  // never integrity either.
  const integrityVerified =
    hashMatches &&
    signatureValid === true &&
    signatureInfo?.fingerprintMatches === true &&
    provenanceConfirmed !== false;
  // `verified` is the authentic verdict: integrity AND a pinned key. With no pin
  // anyone could have produced the bundle, so the boolean callers branch on must
  // not say yes; the weaker answer is `integrityVerified`.
  const verified = integrityVerified && provenanceConfirmed === true;

  return {
    verified,
    integrityVerified,
    hashMatches,
    signatureValid,
    provenanceConfirmed,
    contentHash: claimedHash,
    recomputedHash,
    signature: signatureInfo,
    issues,
  };
}
