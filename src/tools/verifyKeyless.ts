/**
 * infraweaver_verify_keyless — verify a KEYLESS (Sigstore) evidence attestation:
 * the `.sigstore.json` bundle the engine emits alongside its evidence / VEX when
 * keyless signing is on. Complements infraweaver_verify_evidence (Ed25519, offline,
 * fingerprint-pinned): this checks a workflow-identity + transparency-log proof.
 *
 * It verifies the DSSE signature against the Sigstore trust root (fetched via
 * TUF — this tool makes network calls, unlike the offline Ed25519 verify), pins
 * the GitHub Actions OIDC issuer, and — when you supply them — asserts the signing
 * workflow belongs to a repo and that the attestation's subject digest matches the
 * evidence file you hold.
 */

import type { McpServer } from "@modelcontextprotocol/server";
import { z } from "zod";
import type { SerializedBundle as Bundle } from "@sigstore/bundle";
import {
  type KeylessVerifyResult,
  KeylessUnavailableError,
  type SignatureVerifier,
  verifyKeylessBundle,
} from "../evidence/keylessVerify.js";
import { fail, guard, ok } from "./shared.js";

/**
 * The headline for a keyless result. Sigstore plus the pinned issuer only proves
 * SOME GitHub Actions workflow signed — any repo's. So "AUTHENTIC" is reserved
 * for a result where the caller asserted WHO (an owner, owner/repo or an exact
 * identity URI) and it held; without that, the verdict says what was proven and
 * no more.
 */
export function keylessVerdict(
  result: KeylessVerifyResult,
  identityAsserted: boolean,
): string {
  if (!result.verified) return "NOT VERIFIED — see issues.";
  const binds = result.digestMatches
    ? " and binds the supplied evidence"
    : "; NOT bound to any evidence file (pass the raw evidence bytes as artifact to bind one)";
  if (!identityAsserted) {
    return (
      `SIGNED BY A GITHUB ACTIONS WORKFLOW (identity not asserted) — ${result.identityUri ?? "an unidentified workflow"}` +
      `${binds}. Any GitHub workflow would have passed this check; pass owner (and repo) or expectedIdentityUri to assert who signed.`
    );
  }
  return `AUTHENTIC — signed by ${result.identityUri ?? "a GitHub Actions workflow"}${binds}.`;
}

const outputShape = {
  verified: z
    .boolean()
    .describe(
      "DSSE signature valid, cert chains to the Sigstore root, Rekor inclusion holds, and every requested assertion matched.",
    ),
  issuer: z.string().nullable(),
  identityUri: z
    .string()
    .nullable()
    .describe("The exact workflow that signed (the cert SAN)."),
  repoMatches: z.boolean().nullable(),
  identityAsserted: z
    .boolean()
    .describe(
      "Whether you asserted WHO signed (owner, owner/repo or expectedIdentityUri). When false, verified=true means only that SOME GitHub Actions workflow signed: any repository's would have passed.",
    ),
  bound: z
    .boolean()
    .describe(
      "Whether the attestation was bound to the evidence file you supplied as artifact. When false, verified=true says nothing about which file the attestation covers.",
    ),
  digestMatches: z.boolean().nullable(),
  attestedDigest: z.string().nullable(),
  artifactDigest: z.string().nullable(),
  predicateType: z.string().nullable(),
  issues: z.array(z.string()),
} as const;

const inputShape = {
  bundle: z
    .union([z.string(), z.record(z.string(), z.unknown())])
    .describe(
      "The Sigstore bundle to verify — the `.sigstore.json` file the engine wrote next to the evidence, as a JSON object or raw JSON string.",
    ),
  artifact: z
    .string()
    .optional()
    .describe(
      "The EXACT raw bytes of the evidence/VEX file the attestation covers (e.g. the contents of compliance/infraweaver-evidence.json). When supplied, the tool confirms the attestation's subject digest matches it.",
    ),
  owner: z
    .string()
    .optional()
    .describe(
      "Assert the signing workflow belongs to this repo owner. A prefix check on the certificate identity: ANY workflow file on ANY ref (a pull request included) under the owner passes. Use expectedIdentityUri to pin the workflow and branch.",
    ),
  repo: z
    .string()
    .optional()
    .describe(
      "Narrow the owner assertion to this repo name (requires owner). Same prefix check: any workflow and ref in that repo passes.",
    ),
  expectedIdentityUri: z
    .string()
    .optional()
    .describe(
      "Assert the EXACT signing identity (full cert SAN URI, e.g. https://github.com/acme/core/.github/workflows/infraweaver.yml@refs/heads/main). Stricter than owner/repo.",
    ),
} as const;

export function registerVerifyKeyless(
  server: McpServer,
  // Sigstore's own verifier by default; a test injects one so the tool runs offline.
  verifySignature?: SignatureVerifier,
): void {
  server.registerTool(
    "infraweaver_verify_keyless",
    {
      title: "infraweaver: verify keyless (Sigstore) attestation",
      description:
        "Verify a keyless Sigstore evidence attestation (the `.sigstore.json` the engine emits with keyless " +
        "signing on). Proves the evidence was signed by a GitHub Actions workflow's ephemeral OIDC identity " +
        "(Fulcio cert + Rekor transparency log) — no key or fingerprint to distribute. Pass owner/repo to assert " +
        "the signing workflow belongs to a repo, and the raw evidence bytes to bind the attestation to the file " +
        "you hold. Makes network calls (Sigstore TUF trust root). For the Ed25519 tier use infraweaver_verify_evidence.",
      inputSchema: z.object(inputShape),
      outputSchema: z.object(outputShape),
      annotations: { readOnlyHint: true, openWorldHint: true },
    },
    guard(
      "infraweaver_verify_keyless",
      async ({ bundle, artifact, owner, repo, expectedIdentityUri }) => {
        if (repo && !owner) {
          return fail(
            "repo needs owner: a repo name alone asserts nothing about who signed. Pass owner too, or expectedIdentityUri.",
          );
        }

        let parsed: Bundle;
        if (typeof bundle === "string") {
          try {
            parsed = JSON.parse(bundle) as Bundle;
          } catch {
            return fail("The bundle string is not valid JSON.");
          }
        } else {
          parsed = bundle as unknown as Bundle;
        }

        let result: KeylessVerifyResult;
        try {
          result = await verifyKeylessBundle(
            parsed,
            {
              ...(artifact !== undefined ? { artifactBytes: artifact } : {}),
              ...(owner ? { owner } : {}),
              ...(repo ? { repo } : {}),
              ...(expectedIdentityUri ? { expectedIdentityUri } : {}),
            },
            verifySignature,
          );
        } catch (error) {
          if (error instanceof KeylessUnavailableError) return fail(error.message);
          throw error;
        }

        const verdict = keylessVerdict(result, result.identityAsserted);
        const detail =
          result.issues.length > 0 ? ` Issues: ${result.issues.join(" ")}` : "";
        return ok(`${verdict}${detail}`, { ...result });
      },
    ),
  );
}
