/**
 * arkwarden_verify_evidence — verify an evidence bundle's integrity + signature
 * entirely OFFLINE. No network, no token: it recomputes the content hash and
 * checks the embedded Ed25519 signature against the bundle's embedded public key.
 *
 * Pair it with arkwarden_evidence_export: export a bundle, then prove it wasn't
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
 * verified with `arkwarden verify-evidence <bundle> <bundle>.sig <pubkey>`
 * (@arkwarden/attest), never here.
 */

import type { McpServer } from "@modelcontextprotocol/server";
import { z } from "zod";
import { DEFAULT_EVIDENCE_FINGERPRINTS } from "../evidence/fingerprints.js";
import {
  type BundleProblem,
  BundleTooLargeError,
  findBundleProblem,
  MAX_BUNDLE_NODES,
  parseStrictJson,
  StrictJsonError,
} from "../evidence/strictJson.js";
import {
  CanonicalizeError,
  normalizeFingerprint,
  type VerificationResult,
  verifyEvidenceBundle,
} from "../evidence/verify.js";
import { cleanText, MAX_IDENTIFIER_CHARS, MAX_MESSAGE_CHARS } from "../sanitize.js";
import { fail, guard, ok, outputSchemaOf } from "./shared.js";

/** The most verifier notes passed on. */
const MAX_ISSUES = 20;

const outputShape = {
  verified: z
    .boolean()
    .describe(
      "Authentic and intact: integrityVerified AND provenanceConfirmed is true (the key matches a pin in ARKWARDEN_EVIDENCE_FINGERPRINTS, or a published ArkWarden pin once the server ships one; it ships none yet). False for a bundle anyone could have signed with their own key, for unsigned bundles, and when the only match is the per-call expectedFingerprint.",
    ),
  integrityVerified: z
    .boolean()
    .describe(
      "Hash intact, a valid signature from the embedded key, and the bundle's fingerprint claim is that key's own. Says nothing about WHO signed: a self-signed bundle is integrityVerified but not verified.",
    ),
  hashMatches: z.boolean(),
  signatureValid: z.boolean().nullable(),
  provenanceConfirmed: z
    .boolean()
    .nullable()
    .describe(
      "true only when the key's fingerprint matches one set in ARKWARDEN_EVIDENCE_FINGERPRINTS (the server ships no published ArkWarden pin yet); false when it matches no pin, or ONLY the caller's expectedFingerprint (see pinSource); null when no pin exists at all.",
    ),
  pinSource: z
    .enum(["builtin", "env", "caller"])
    .nullable()
    .describe(
      "Which pin matched the key: the published ArkWarden pins (none ship yet), the operator's ARKWARDEN_EVIDENCE_FINGERPRINTS, or only the per-call expectedFingerprint (\"caller\" — a key match, not ArkWarden provenance). Null when nothing matched.",
    ),
  contentHash: z.string().nullable(),
  recomputedHash: z.string(),
  signature: z
    .object({
      algorithm: z.string(),
      keyId: z
        .string()
        .describe(
          "key_id as the bundle states it — UNSIGNED metadata: only content_hash is signed, so it is not authenticated. Never use it for a trust decision; compare fingerprintSha256 to a pin instead.",
        ),
      signedAt: z
        .string()
        .describe(
          "signed_at as the bundle states it — UNSIGNED metadata: it can be rewritten without breaking the signature, so it is not an authenticated signing time.",
        ),
      fingerprintSha256: z
        .string()
        .describe(
          "The fingerprint DERIVED from the embedded key (sha256 of its SPKI DER) — compare this one to ArkWarden's published key.",
        ),
      claimedFingerprintSha256: z
        .string()
        .describe(
          "signature.fingerprint_sha256 as the bundle states it — UNSIGNED metadata a forger can set to any value; never compare it to a pin.",
        ),
      fingerprintMatches: z.boolean(),
    })
    .nullable(),
  issues: z.array(z.string()),
} as const;

const inputShape = {
  bundle: z
    // Not z.record(): Zod builds a NEW object and drops an own `__proto__` key on the way, so the
    // handler would hash a document the caller never sent. This keeps the caller's own object, and
    // findBundleProblem then sees every key it carries. `.meta` keeps the advertised JSON Schema.
    .union([
      z.string(),
      z
        .any()
        .refine((v) => typeof v === "object" && v !== null && !Array.isArray(v), "must be a JSON object")
        .meta({ type: "object", additionalProperties: true }),
    ])
    .describe(
      "The evidence bundle to verify — either the JSON object (as returned by arkwarden_evidence_export under `bundle`) or its raw JSON string.",
    ),
  expectedFingerprint: z
    .string()
    .optional()
    .describe(
      "An SPKI sha256 fingerprint to check the signing key against. EXTENDS the server's published pins (none ship yet) and the ARKWARDEN_EVIDENCE_FINGERPRINTS env allow-list, but a match on this argument ALONE is reported as matching the fingerprint you supplied (pinSource \"caller\"), not as ArkWarden provenance — provenanceConfirmed stays false.",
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
  // Every field read here is part of the UNVERIFIED bundle, so a forger picks
  // both the trigger and the file name. Hedge the claim, and quote the name
  // bounded and inert: no backtick to break out of the code span, no newline.
  const fileName = cleanText(s.detached_signature, 80).replace(/`/g, "'");
  return (
    " POSSIBLY THE WRONG VERIFIER: this bundle carries `signature.detached_signature`, so it may be an" +
    " ArkWarden ENGINE bundle (the GitHub Action / CLI), whose Ed25519 signature is DETACHED —" +
    " it covers the artefact FILE's exact bytes and lives in a sibling file (this bundle names" +
    ` \`${fileName}\`). This tool verifies CLOUD bundles, whose signature is embedded` +
    " and covers the `content_hash` string, so it cannot check an engine bundle at all. If this is one," +
    " verify it with `arkwarden verify-evidence <bundle> <bundle>.sig <pubkey>` instead; the field" +
    " itself is unverified and proves nothing about who produced the bundle."
  );
}

/**
 * The verifier's strings that were read out of the bundle (its hash claim, key id,
 * signing time, fingerprint claim, and the notes that quote them) are forger-controlled
 * text on its way to an agent, so they are cleaned like any other Cloud text. The
 * checks themselves ran on the raw values before this point.
 */
function cleanVerification(result: VerificationResult): VerificationResult {
  return {
    ...result,
    contentHash:
      result.contentHash === null ? null : cleanText(result.contentHash, MAX_IDENTIFIER_CHARS),
    signature:
      result.signature === null
        ? null
        : {
            ...result.signature,
            algorithm: cleanText(result.signature.algorithm, MAX_IDENTIFIER_CHARS),
            keyId: cleanText(result.signature.keyId, MAX_IDENTIFIER_CHARS),
            signedAt: cleanText(result.signature.signedAt, MAX_IDENTIFIER_CHARS),
            claimedFingerprintSha256: cleanText(
              result.signature.claimedFingerprintSha256,
              MAX_IDENTIFIER_CHARS,
            ),
          },
    issues: result.issues.slice(0, MAX_ISSUES).map((issue) => cleanText(issue, MAX_MESSAGE_CHARS)),
  };
}

type PinSource = "builtin" | "env" | "caller";

/** Which pin source vouches for the bundle's key: the first whose pins ALONE
 *  confirm it, so a key pinned both built-in and by the caller counts as built-in.
 *  Read off the fingerprint the verifier already derived from the key, so the bundle is
 *  not canonicalised and hashed again for every source. */
function pinSourceOf(
  result: VerificationResult,
  sources: Array<[PinSource, string[]]>,
): PinSource | null {
  const derived = result.signature?.fingerprintSha256;
  if (!derived) return null;
  const key = normalizeFingerprint(derived);
  for (const [source, pins] of sources) {
    if (pins.some((pin) => normalizeFingerprint(pin) === key)) return source;
  }
  return null;
}

const BUNDLE_PROBLEMS: Record<BundleProblem, string> = {
  proto: 'The bundle carries a "__proto__" key and is not accepted.',
  deep: "The bundle is nested too deeply to be accepted.",
  large: `The bundle holds more than ${MAX_BUNDLE_NODES} values and is not accepted: it is hashed in full on this server's one thread. A bundle exported by ArkWarden Cloud is far smaller.`,
};

/** Pinned fingerprints from the environment (comma/space separated), if any. */
function envFingerprints(): string[] {
  return (process.env.ARKWARDEN_EVIDENCE_FINGERPRINTS ?? "")
    .split(/[,\s]+/)
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

export function registerVerifyEvidence(server: McpServer): void {
  server.registerTool(
    "arkwarden_verify_evidence",
    {
      title: "arkwarden: verify evidence (offline)",
      description:
        "Verify an ArkWarden CLOUD evidence bundle offline: recompute its content hash and check the embedded " +
        "Ed25519 signature — no network, no token. IMPORTANT: a valid signature only proves the bundle " +
        "was signed by whatever key it embeds. provenanceConfirmed is true only when the key matches a " +
        "pin the operator set in ARKWARDEN_EVIDENCE_FINGERPRINTS (the server ships no published pin yet). " +
        "expectedFingerprint checks the key against a fingerprint YOU supply; a match on it alone is " +
        "reported as such (pinSource \"caller\"), never as ArkWarden provenance. " +
        "`verified` is true only for an AUTHENTIC bundle (intact AND the key matches a pin); `integrityVerified` is intact-but-unattributed, " +
        "which is all a self-signed bundle can reach. A bundle whose fingerprint claim is not its key's own never verifies. " +
        "SCOPE: this handles bundles from arkwarden_evidence_export / the Cloud, whose signature is EMBEDDED " +
        "and covers the content_hash string. A bundle from the ArkWarden ENGINE (the GitHub Action / CLI) is " +
        "signed under a different scheme — a DETACHED .sig over the file's exact bytes — and cannot be verified " +
        "here; use `arkwarden verify-evidence <bundle> <bundle>.sig <pubkey>` for those.",
      inputSchema: z.object(inputShape),
      outputSchema: outputSchemaOf(outputShape),
      annotations: { readOnlyHint: true, openWorldHint: false },
    },
    guard(
      "arkwarden_verify_evidence",
      async ({ bundle, expectedFingerprint }) => {
        let parsed: Record<string, unknown>;
        if (typeof bundle === "string") {
          try {
            parsed = parseStrictJson(bundle) as Record<string, unknown>;
          } catch (error) {
            if (error instanceof BundleTooLargeError) return fail(BUNDLE_PROBLEMS.large);
            return fail(
              error instanceof StrictJsonError
                ? `The bundle string is not accepted: ${error.message}. A repeated or __proto__ key would verify on one value while a reader sees another.`
                : "The bundle string is not valid JSON.",
            );
          }
        } else {
          parsed = bundle;
        }

        if (!parsed || typeof parsed !== "object") {
          return fail("The bundle must be a JSON object or JSON string.");
        }
        // Both forms: what the string parser refuses (a `__proto__` key, nesting past its limit)
        // the object form must be refused for too, and the work below is bounded by the size.
        const problem = findBundleProblem(parsed);
        if (problem) return fail(BUNDLE_PROBLEMS[problem]);

        // Built-in published pins first, then the env allow-list, then the per-call
        // argument — all three EXTEND the pin set (none replaces the others), so a
        // zero-config caller still benefits from the baked-in ArkWarden fingerprints.
        const sources: Array<[PinSource, string[]]> = [
          ["builtin", [...DEFAULT_EVIDENCE_FINGERPRINTS]],
          ["env", envFingerprints()],
          ["caller", expectedFingerprint ? [expectedFingerprint] : []],
        ];
        const pinnedFingerprints = sources.flatMap(([, pins]) => pins);
        let verification: VerificationResult;
        try {
          verification = verifyEvidenceBundle(parsed, { pinnedFingerprints });
        } catch (error) {
          if (error instanceof CanonicalizeError)
            return fail(`The bundle is not accepted: ${error.message}, so its content hash cannot be checked.`);
          throw error;
        }
        const result = cleanVerification(verification);

        // Only a built-in or operator-configured pin is ArkWarden provenance.
        // `expectedFingerprint` arrives in the same call as the bundle — whoever
        // (or whatever prompt) chose the bundle can choose it too — so a match on
        // it alone proves "signed by the key you named", not "signed by
        // arkwarden", and must not read as AUTHENTIC.
        const pinSource = result.provenanceConfirmed === true ? pinSourceOf(result, sources) : null;
        const callerOnly = pinSource === "caller";

        const verdict = !result.hashMatches
          ? "FAILED — the bundle did not verify (hash mismatch)."
          : result.signatureValid === false
            ? "FAILED — signature invalid."
            : result.signatureValid === null
              ? "INTACT (UNSIGNED) — hash matches, but there is no signature (no non-repudiation)."
              : result.signature?.fingerprintMatches === false
                ? "FAILED — the bundle's fingerprint claim is not the fingerprint of its embedded key, so it is forged or corrupt. The fingerprint reported here is derived from the key."
                : callerOnly
                  ? "MATCHES THE SUPPLIED FINGERPRINT — hash intact, signature valid, and the key matches the expectedFingerprint the caller supplied. That is NOT a published ArkWarden pin: whether it is ArkWarden's key depends entirely on where that fingerprint came from, so provenanceConfirmed stays false."
                  : result.provenanceConfirmed === true
                    ? "AUTHENTIC — hash intact, signature valid, and fingerprint matches a pinned ArkWarden key."
                    : result.provenanceConfirmed === false
                      ? "UNTRUSTED — signature is valid but the key is NOT a pinned ArkWarden key."
                      : "SIGNED, PROVENANCE UNCONFIRMED — hash intact and signature valid against its own embedded key, so `verified` is false: anyone could have produced this bundle, and authenticity is NOT proven (no pinned fingerprint).";
        const detail =
          result.issues.length > 0 ? ` Issues: ${result.issues.join(" ")}` : "";
        // The values are deliberately not quoted: they are forger-controlled.
        const metadataNote = result.signature
          ? " Note: the bundle's key_id and signed_at are unsigned metadata (only content_hash is covered by the signature) — neither is authenticated."
          : "";

        return ok(`${verdict}${detail}${metadataNote}${detachedSignatureNote(parsed)}`, {
          ...result,
          ...(callerOnly ? { provenanceConfirmed: false, verified: false } : {}),
          pinSource,
        });
      },
    ),
  );
}
