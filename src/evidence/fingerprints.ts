/**
 * Built-in pin set: infraweaver Cloud's PUBLISHED evidence-signing SPKI
 * fingerprint(s), as sha256 hex. Baking them in means a zero-config user gets
 * `provenanceConfirmed: true` for a genuine bundle without having to hunt down
 * and pass a fingerprint by hand — the difference between "signed by someone" and
 * "genuinely infraweaver's". Without a default pin, the strongest verdict a
 * zero-config verify can reach is "provenance unconfirmed", which undercuts the
 * whole signed-evidence guarantee.
 *
 * `INFRAWEAVER_EVIDENCE_FINGERPRINTS` (comma/space separated) and the tool's
 * `expectedFingerprint` argument EXTEND this set — they don't replace it — so a
 * self-hosted deployment can add its own signing key's fingerprint without losing
 * the public-Cloud pin.
 *
 * Derive a fingerprint from a signing key's PUBLIC half with:
 *   openssl pkey -in evidence.pem -pubout -outform der | openssl dgst -sha256
 * That value is the sha256 over the SPKI DER — exactly what the Cloud signer
 * embeds as `signature.fingerprint_sha256`.
 *
 * ⚠️ SECURITY-CRITICAL. A wrong value here silently downgrades every zero-config
 * verification to "provenance unconfirmed", or — far worse — could confirm an
 * attacker's key as authentic. Only add a fingerprint you have verified
 * out-of-band against infraweaver's published key. Leave the list EMPTY rather than
 * guessing: an empty default is safe (falls back to "unconfirmed"); a wrong entry
 * is not.
 */
export const DEFAULT_EVIDENCE_FINGERPRINTS: readonly string[] = [
  // infraweaver Cloud production evidence-signing key:
  // "<paste the sha256-hex SPKI fingerprint of the published EVIDENCE_SIGNING_KEY here>",
];
