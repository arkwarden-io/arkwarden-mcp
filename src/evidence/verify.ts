/**
 * Offline verification of a infraweaver evidence bundle.
 *
 * A bundle is self-contained: it embeds `content_hash` (sha256 over a canonical
 * serialization of the body) and, when signed, `signature.public_key` (SPKI PEM).
 * This module re-derives the hash and checks the Ed25519 signature with **zero
 * network calls**.
 *
 * PROVENANCE, READ THIS: a valid signature only proves the bundle was signed by
 * *whoever's public key it embeds*. An attacker can fabricate a bundle, sign it
 * with their OWN key, and embed that key + a matching fingerprint — every
 * self-consistency check then passes. Authenticity ("this is really infraweaver's")
 * is established ONLY by comparing the embedded `fingerprint_sha256` against
 * infraweaver's PUBLISHED fingerprint. So `provenanceConfirmed` is true only when
 * the embedded fingerprint is in a caller-supplied pin set; `verified` never
 * implies authenticity on its own. This mirrors the Cloud `/verify` page, which
 * likewise leaves the out-of-band fingerprint comparison to the auditor.
 *
 * The `canonicalize` here is a byte-for-byte port of the Cloud signer's
 * (`infraweaver-ui/src/domain/evidence/evidence.ts`, whose canonicaliser comes
 * from `@infraweaver-io/core/contentHash`): stable key ordering, dropped
 * `undefined`, arrays preserved. Any drift would make valid bundles fail, so the
 * two are pinned by `contracts/content-hash.json`, and the signature block the
 * Cloud emits is pinned by `contracts/evidence-signature.json`.
 */

import { createHash, createPublicKey, verify as edVerify } from "node:crypto";

export interface VerificationResult {
  /** Cryptographically sound: the hash recomputes AND a valid Ed25519 signature is
   *  present (signatureValid === true) AND no supplied pin contradicted it. An
   *  UNSIGNED bundle is `verified: false` even when its hash matches — hash-only
   *  integrity is reported via `hashMatches`, so downstream code that branches on
   *  this boolean can't mistake an unsigned bundle for a signed, verified one.
   *  Does NOT prove authenticity — see `provenanceConfirmed`. */
  verified: boolean;
  /** the bundle recomputed its own content_hash. */
  hashMatches: boolean;
  /** true when a signature was present and valid; false when present-and-invalid;
   *  null when the bundle carries no signature (hash-only integrity). */
  signatureValid: boolean | null;
  /** true only when the embedded fingerprint is in the caller's pin set (proves it
   *  is genuinely infraweaver's key); false when a pin set was given but didn't match;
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
    /** sha256 of the SPKI DER of the embedded key — the handle to compare against
     *  infraweaver's published fingerprint. */
    fingerprintSha256: string;
    /** the embedded fingerprint matches the embedded key (self-consistency only). */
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
function normalizeFingerprint(value: string): string {
  return value.toLowerCase().replace(/[^0-9a-f]/g, "");
}

/** Stable, key-sorted serialization — must match the Cloud signer exactly. */
export function canonicalize(value: unknown): string {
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
  /** infraweaver's PUBLISHED SPKI fingerprint(s) (sha256 hex). When supplied, a bundle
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
            "Embedded fingerprint_sha256 does not match the embedded public_key — compare the key against infraweaver's published fingerprint out-of-band.",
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
        // the signing key is genuinely infraweaver's. A valid self-embedded signature
        // does not — an attacker can sign with their own key and embed it.
        if (pins.size === 0) {
          provenanceConfirmed = null;
          issues.push(
            "Signature is valid against its OWN embedded key, but provenance is UNCONFIRMED — no pinned fingerprint supplied. Compare fingerprint_sha256 to infraweaver's published key (served at /.well-known/infraweaver-evidence-keys.json on the infraweaver Cloud origin), or pass expectedFingerprint / set INFRAWEAVER_EVIDENCE_FINGERPRINTS.",
          );
        } else if (pins.has(normalizeFingerprint(derivedFingerprint))) {
          provenanceConfirmed = true;
        } else {
          provenanceConfirmed = false;
          issues.push(
            "Embedded key's fingerprint is NOT in the pinned set — this bundle was NOT signed by a known infraweaver key.",
          );
        }

        signatureInfo = {
          algorithm,
          keyId: String(s.key_id ?? ""),
          signedAt: String(s.signed_at ?? ""),
          fingerprintSha256: claimedFingerprint,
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

  // `verified` requires a VALID signature (signatureValid === true), not merely
  // "not invalid" — an unsigned bundle (signatureValid === null) is NOT verified,
  // so callers branching on the boolean can't treat hash-only integrity as a
  // signed, verified bundle. Authenticity still lives in `provenanceConfirmed`;
  // a false pin match must never read as verified.
  const verified =
    hashMatches && signatureValid === true && provenanceConfirmed !== false;

  return {
    verified,
    hashMatches,
    signatureValid,
    provenanceConfirmed,
    contentHash: claimedHash,
    recomputedHash,
    signature: signatureInfo,
    issues,
  };
}
