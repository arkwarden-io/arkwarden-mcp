#!/usr/bin/env node
// Derive the SPKI sha256 fingerprint of an evidence-signing key — the exact value
// the Cloud signer embeds as `signature.fingerprint_sha256` and that
// infraweaver_verify_evidence pins against.
//
// Usage:
//   node scripts/derive-fingerprint.mjs <key.pem>       # public OR private PEM
//   node scripts/derive-fingerprint.mjs -                # read PEM from stdin
//   EVIDENCE_SIGNING_KEY="$(cat evidence.pem)" node scripts/derive-fingerprint.mjs
//
// Paste the printed hex into DEFAULT_EVIDENCE_FINGERPRINTS in
// src/evidence/fingerprints.ts to make it a zero-config default pin.

import { readFileSync } from "node:fs";
import { createHash, createPrivateKey, createPublicKey } from "node:crypto";

function loadPem() {
  const arg = process.argv[2];
  if (process.env.EVIDENCE_SIGNING_KEY && (!arg || arg === "-")) {
    return process.env.EVIDENCE_SIGNING_KEY;
  }
  if (!arg) {
    console.error("usage: node scripts/derive-fingerprint.mjs <key.pem | ->");
    process.exit(2);
  }
  return arg === "-" ? readFileSync(0, "utf8") : readFileSync(arg, "utf8");
}

/** Accept either a public or a private PEM and return the public key object. */
function toPublicKey(pem) {
  if (pem.includes("PRIVATE KEY"))
    return createPublicKey(createPrivateKey(pem));
  return createPublicKey(pem);
}

try {
  const publicKey = toPublicKey(loadPem().trim());
  const spkiDer = publicKey.export({ type: "spki", format: "der" });
  const fingerprint = createHash("sha256").update(spkiDer).digest("hex");
  // Print the bare hex on stdout (pipe-friendly); the colon-grouped form to stderr
  // for humans. verify.ts normalizes both, so either is a valid pin.
  process.stderr.write(`algorithm: ${publicKey.asymmetricKeyType}\n`);
  process.stderr.write(
    `fingerprint (grouped): ${fingerprint.match(/../g).join(":")}\n`,
  );
  process.stdout.write(`${fingerprint}\n`);
} catch (error) {
  console.error(
    `could not derive fingerprint: ${error instanceof Error ? error.message : error}`,
  );
  process.exit(1);
}
