/**
 * infraweaver_verify_evidence — verify an evidence bundle's integrity + signature
 * entirely OFFLINE. No network, no token: it recomputes the content hash and
 * checks the embedded Ed25519 signature against the bundle's embedded public key.
 *
 * Pair it with infraweaver_evidence_export: export a bundle, then prove it wasn't
 * tampered with — the same guarantee the Cloud `/verify` page gives an auditor.
 *
 * SCOPE — this verifies CLOUD bundles only. There are two signing schemes:
 *
 * - CLOUD (what this tool handles): the signature is EMBEDDED in the bundle under
 *   `signature.signature`, and it covers the UTF-8 bytes of the `content_hash`
 *   string. The bundle is self-contained.
 * - ENGINE (the GitHub Action / CLI): the signature is DETACHED into a sibling
 *   `.sig` file and covers the artefact FILE's exact bytes. The bundle embeds only
 *   signature METADATA (`signature.detached_signature` names the sibling file), and
 *   carries no `content_hash` at all.
 *
 * An auditor handing an engine bundle to this tool therefore gets a verification
 * FAILURE that reads like a tampered artefact. It isn't one — it is the wrong
 * verifier. `detachedSignatureNote` below says so in the tool's own output, because
 * that failure message is the only place the auditor is looking. Engine bundles are
 * verified with `infraweaver verify-evidence <bundle> <bundle>.sig <pubkey>`
 * (@infraweaver-io/attest), never here.
 */

import type { McpServer } from "@modelcontextprotocol/server";
import { z } from "zod";
import { DEFAULT_EVIDENCE_FINGERPRINTS } from "../evidence/fingerprints.js";
import { verifyEvidenceBundle } from "../evidence/verify.js";
import { fail, guard, ok } from "./shared.js";

const outputShape = {
  verified: z
    .boolean()
    .describe(
      "Hash intact AND a valid signature is present — false for unsigned bundles (see hashMatches). NOT proof of authenticity (see provenanceConfirmed).",
    ),
  hashMatches: z.boolean(),
  signatureValid: z.boolean().nullable(),
  provenanceConfirmed: z
    .boolean()
    .nullable()
    .describe(
      "true only when the key's fingerprint matches a pinned/published infraweaver fingerprint; null when none was supplied.",
    ),
  contentHash: z.string().nullable(),
  recomputedHash: z.string(),
  signature: z
    .object({
      algorithm: z.string(),
      keyId: z.string(),
      signedAt: z.string(),
      fingerprintSha256: z.string(),
      fingerprintMatches: z.boolean(),
    })
    .nullable(),
  issues: z.array(z.string()),
} as const;

const inputShape = {
  bundle: z
    .union([z.string(), z.record(z.string(), z.unknown())])
    .describe(
      "The evidence bundle to verify — either the JSON object (as returned by infraweaver_evidence_export under `bundle`) or its raw JSON string.",
    ),
  expectedFingerprint: z
    .string()
    .optional()
    .describe(
      "infraweaver's PUBLISHED SPKI sha256 fingerprint to confirm authenticity against. EXTENDS the server's built-in published pins and the INFRAWEAVER_EVIDENCE_FINGERPRINTS env allow-list. Without any pin, provenance stays UNCONFIRMED.",
    ),
} as const;

/**
 * Detect an ENGINE-produced bundle and explain the scheme mismatch, or "" when the
 * bundle is a normal Cloud one. The tell is unambiguous: engine signature metadata
 * names a sibling `.sig` file (`detached_signature`) and carries no embedded
 * signature bytes, so the verifier can only report "missing signature bytes" and a
 * missing `content_hash` — both of which read as tampering to an auditor who has no
 * reason to know two schemes exist.
 */
function detachedSignatureNote(bundle: Record<string, unknown>): string {
  const sig = bundle.signature;
  if (!sig || typeof sig !== "object") return "";
  const s = sig as Record<string, unknown>;
  if (typeof s.detached_signature !== "string") return "";
  if (typeof s.signature === "string") return "";
  return (
    " WRONG VERIFIER, NOT TAMPERING: this bundle carries `signature.detached_signature`, so it was" +
    " produced by the infraweaver ENGINE (the GitHub Action / CLI). Its Ed25519 signature is DETACHED —" +
    " it covers the artefact FILE's exact bytes and lives in the sibling" +
    ` \`${s.detached_signature}\` file. This tool verifies CLOUD bundles, whose signature is embedded` +
    " and covers the `content_hash` string, so it cannot check an engine bundle at all. Verify that one" +
    " with `infraweaver verify-evidence <bundle> <bundle>.sig <pubkey>` instead."
  );
}

/** Pinned fingerprints from the environment (comma/space separated), if any. */
function envFingerprints(): string[] {
  return (process.env.INFRAWEAVER_EVIDENCE_FINGERPRINTS ?? "")
    .split(/[,\s]+/)
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

export function registerVerifyEvidence(server: McpServer): void {
  server.registerTool(
    "infraweaver_verify_evidence",
    {
      title: "infraweaver: verify evidence (offline)",
      description:
        "Verify a infraweaver CLOUD evidence bundle offline: recompute its content hash and check the embedded " +
        "Ed25519 signature — no network, no token. IMPORTANT: a valid signature only proves the bundle " +
        "was signed by whatever key it embeds. To prove it is genuinely infraweaver's, pass infraweaver's " +
        "published fingerprint as expectedFingerprint (or set INFRAWEAVER_EVIDENCE_FINGERPRINTS); only then " +
        "is provenanceConfirmed true. Treat `verified` as integrity, `provenanceConfirmed` as authenticity. " +
        "SCOPE: this handles bundles from infraweaver_evidence_export / the Cloud, whose signature is EMBEDDED " +
        "and covers the content_hash string. A bundle from the infraweaver ENGINE (the GitHub Action / CLI) is " +
        "signed under a different scheme — a DETACHED .sig over the file's exact bytes — and cannot be verified " +
        "here; use `infraweaver verify-evidence <bundle> <bundle>.sig <pubkey>` for those.",
      inputSchema: z.object(inputShape),
      outputSchema: z.object(outputShape),
      annotations: { readOnlyHint: true, openWorldHint: false },
    },
    guard(
      "infraweaver_verify_evidence",
      async ({ bundle, expectedFingerprint }) => {
        let parsed: Record<string, unknown>;
        if (typeof bundle === "string") {
          try {
            parsed = JSON.parse(bundle) as Record<string, unknown>;
          } catch {
            return fail("The bundle string is not valid JSON.");
          }
        } else {
          parsed = bundle;
        }

        if (!parsed || typeof parsed !== "object") {
          return fail("The bundle must be a JSON object or JSON string.");
        }

        // Built-in published pins first, then the env allow-list, then the per-call
        // argument — all three EXTEND the pin set (none replaces the others), so a
        // zero-config caller still benefits from the baked-in infraweaver fingerprints.
        const pinnedFingerprints = [
          ...DEFAULT_EVIDENCE_FINGERPRINTS,
          ...envFingerprints(),
          ...(expectedFingerprint ? [expectedFingerprint] : []),
        ];
        const result = verifyEvidenceBundle(parsed, { pinnedFingerprints });

        const verdict = !result.hashMatches
          ? "FAILED — the bundle did not verify (hash mismatch)."
          : result.signatureValid === false
            ? "FAILED — signature invalid."
            : result.signatureValid === null
              ? "INTACT (UNSIGNED) — hash matches, but there is no signature (no non-repudiation)."
              : result.provenanceConfirmed === true
                ? "AUTHENTIC — hash intact, signature valid, and fingerprint matches a pinned infraweaver key."
                : result.provenanceConfirmed === false
                  ? "UNTRUSTED — signature is valid but the key is NOT a pinned infraweaver key."
                  : "SIGNED, PROVENANCE UNCONFIRMED — hash intact and signature valid against its own embedded key; authenticity NOT proven (no pinned fingerprint).";
        const detail =
          result.issues.length > 0 ? ` Issues: ${result.issues.join(" ")}` : "";

        return ok(`${verdict}${detail}${detachedSignatureNote(parsed)}`, {
          ...result,
        });
      },
    ),
  );
}
