/**
 * infraweaver_verify_evidence — verify an evidence bundle's integrity + signature
 * entirely OFFLINE. No network, no token: it recomputes the content hash and
 * checks the embedded Ed25519 signature against the bundle's embedded public key.
 *
 * Pair it with infraweaver_evidence_export: export a bundle, then prove it wasn't
 * tampered with — the same guarantee the Cloud `/verify` page gives an auditor.
 */

import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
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
        "Verify a infraweaver evidence bundle offline: recompute its content hash and check the embedded " +
        "Ed25519 signature — no network, no token. IMPORTANT: a valid signature only proves the bundle " +
        "was signed by whatever key it embeds. To prove it is genuinely infraweaver's, pass infraweaver's " +
        "published fingerprint as expectedFingerprint (or set INFRAWEAVER_EVIDENCE_FINGERPRINTS); only then " +
        "is provenanceConfirmed true. Treat `verified` as integrity, `provenanceConfirmed` as authenticity.",
      inputSchema: inputShape,
      outputSchema: outputShape,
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

        return ok(`${verdict}${detail}`, { ...result });
      },
    ),
  );
}
