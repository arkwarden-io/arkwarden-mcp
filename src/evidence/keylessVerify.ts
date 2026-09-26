/**
 * Verify a KEYLESS (Sigstore) evidence attestation — the second evidence tier the
 * engine produces via `terraform_emit_evidence` / `terraform_emit_vex` when
 * `INFRAWEAVER_KEYLESS_SIGNING=true`.
 *
 * Unlike the Ed25519 tier (offline, verified against a pinned fingerprint), a
 * keyless attestation is verified by CERTIFICATE IDENTITY: the Sigstore bundle
 * carries a short-lived Fulcio cert bound to the GitHub Actions workflow that
 * signed it, plus a Rekor transparency-log inclusion proof. Verification (network,
 * via the Sigstore TUF trust root) proves the DSSE signature is valid AND the
 * signing identity is a GitHub Actions OIDC identity — then we assert the cert's
 * SAN belongs to the expected repo and the in-toto subject digest matches the
 * evidence file you hold. That replaces "does this fingerprint match?" with
 * "was this signed by *this repo's* workflow, provably, in a public log?".
 *
 * The extraction helpers are pure (no network) so they unit-test without a live
 * TUF fetch; {@link verifyKeylessBundle} performs the actual Sigstore verify.
 */

import { createHash, X509Certificate } from "node:crypto";
import type { Bundle } from "sigstore";

/** Every GitHub Actions OIDC token is issued by this fixed issuer — safe to pin. */
const GITHUB_ACTIONS_OIDC_ISSUER =
  "https://token.actions.githubusercontent.com";

/** Thrown when the `sigstore` library cannot be loaded on this Node. */
export class KeylessUnavailableError extends Error {}

/**
 * `sigstore` is imported lazily, on the first keyless verify. Its dependency
 * graph needs a newer Node than this package's floor (one of its transitive
 * deps `require()`s an ESM-only module), so a static import made the WHOLE
 * server crash on load on an older Node. Loaded here, only this one tool
 * needs the newer Node, and it says so instead of taking every tool down.
 */
async function loadSigstore(): Promise<typeof import("sigstore")> {
  try {
    return await import("sigstore");
  } catch (error) {
    throw new KeylessUnavailableError(
      `Keyless (Sigstore) verification is unavailable on Node ${process.version}: the sigstore library failed to load (${
        error instanceof Error ? error.message : String(error)
      }). Upgrade to a Node that sigstore's own \`engines\` range accepts; every other tool works on this Node.`,
    );
  }
}

export interface KeylessVerifyResult {
  /** DSSE signature valid, cert chains to the Sigstore root, Rekor inclusion holds,
   *  and (when requested) the identity policy matched. False ⇒ do not trust. */
  verified: boolean;
  /** The signing certificate's OIDC issuer (should be GitHub Actions). */
  issuer: string | null;
  /** The cert SAN URI — the exact workflow identity that signed (e.g.
   *  `https://github.com/acme/core/.github/workflows/infraweaver.yml@refs/heads/main`). */
  identityUri: string | null;
  /** True when `identityUri` is under `https://github.com/{owner}/{repo}/` — or
   *  under `https://github.com/{owner}/` when only an owner was supplied. Null
   *  when no owner was supplied to check against. */
  repoMatches: boolean | null;
  /** True when the in-toto subject digest equals the sha256 of the supplied
   *  artifact bytes. Null when no artifact was supplied. */
  digestMatches: boolean | null;
  /** The sha256 the attestation binds (from the in-toto subject). */
  attestedDigest: string | null;
  /** The sha256 of the artifact the caller supplied, if any. */
  artifactDigest: string | null;
  /** The in-toto predicateType of the signed statement. */
  predicateType: string | null;
  issues: string[];
}

/** Pull the leaf signing certificate (PEM) out of a serialized Sigstore bundle,
 *  handling both the single-certificate and certificate-chain encodings. */
export function leafCertificatePem(bundle: Bundle): string | null {
  const material = (
    bundle as { verificationMaterial?: Record<string, unknown> }
  ).verificationMaterial;
  if (!material) return null;
  const single = (material.certificate as { rawBytes?: string } | undefined)
    ?.rawBytes;
  const chain = (
    material.x509CertificateChain as
      | { certificates?: Array<{ rawBytes?: string }> }
      | undefined
  )?.certificates?.[0]?.rawBytes;
  const rawBytes = single ?? chain;
  if (!rawBytes) return null;
  const der = Buffer.from(rawBytes, "base64");
  return new X509Certificate(der).toString();
}

/** The URI-type SAN of a signing cert (the workflow identity). node's
 *  `subjectAltName` is a comma-joined list like `URI:https://github.com/...`. */
export function certificateSanUri(pem: string): string | null {
  const san = new X509Certificate(pem).subjectAltName;
  if (!san) return null;
  for (const entry of san.split(",")) {
    const trimmed = entry.trim();
    if (trimmed.startsWith("URI:")) return trimmed.slice("URI:".length);
  }
  return null;
}

/** Does a workflow-identity SAN belong to `{owner}/{repo}`? GitHub encodes it as
 *  `https://github.com/{owner}/{repo}/.github/workflows/...@ref`, so a repo match
 *  is a case-insensitive prefix check on the repo path (with a `/` boundary so
 *  `acme/core` can't match `acme/core-secrets`). */
export function sanBelongsToRepo(
  uri: string,
  owner: string,
  repo: string,
): boolean {
  const prefix = `https://github.com/${owner}/${repo}/`.toLowerCase();
  return uri.toLowerCase().startsWith(prefix);
}

/** Does a workflow-identity SAN belong to any repo of `owner`? Same prefix check
 *  as {@link sanBelongsToRepo}, one path segment shorter (the `/` boundary keeps
 *  `acme` from matching `acme-evil`). */
export function sanBelongsToOwner(uri: string, owner: string): boolean {
  const prefix = `https://github.com/${owner}/`.toLowerCase();
  return uri.toLowerCase().startsWith(prefix);
}

/** The in-toto Statement carried in the bundle's DSSE envelope payload (base64). */
export function inTotoStatementOf(bundle: Bundle): {
  predicateType?: string;
  subject?: Array<{ digest?: { sha256?: string } }>;
} | null {
  const payloadB64 = (bundle as { dsseEnvelope?: { payload?: string } })
    .dsseEnvelope?.payload;
  if (!payloadB64) return null;
  try {
    return JSON.parse(Buffer.from(payloadB64, "base64").toString("utf8"));
  } catch {
    return null;
  }
}

export interface KeylessVerifyOptions {
  /** The evidence artifact bytes, to bind the attestation to the file you hold. */
  artifactBytes?: string | Buffer;
  /** Assert the signing workflow belongs to this owner — and to `owner/repo`
   *  when `repo` is given too (SAN prefix check). `repo` alone asserts nothing. */
  owner?: string;
  repo?: string;
  /** Assert an EXACT signing identity (the full cert SAN URI). Stricter than the
   *  repo check; use when you know the exact workflow + ref. */
  expectedIdentityUri?: string;
}

/**
 * Verify a keyless attestation bundle. Performs the live Sigstore verification
 * (DSSE signature + Fulcio cert chain to the TUF-fetched trust root + Rekor
 * inclusion), pinning the GitHub Actions OIDC issuer, then layers the repo-SAN
 * and subject-digest assertions. NETWORK (TUF trust root; cached after first use).
 */
export async function verifyKeylessBundle(
  bundle: Bundle,
  options: KeylessVerifyOptions = {},
): Promise<KeylessVerifyResult> {
  const issues: string[] = [];

  // `new X509Certificate(...)` throws on bytes that are not a certificate, and
  // both helpers construct one. Unwrapped, a bundle carrying garbage in its
  // verificationMaterial threw straight out of here — so the tool answered "the
  // tool failed unexpectedly" for a bundle whose certificate is simply
  // unparseable. That is a verdict, not a crash: refusing to trust a malformed
  // bundle IS the verifier working, and it is the one answer this tool exists to
  // give. `verified` stays false either way; the difference is whether the
  // reader learns why.
  let pem: string | null = null;
  let identityUri: string | null = null;
  try {
    pem = leafCertificatePem(bundle);
    identityUri = pem ? certificateSanUri(pem) : null;
  } catch (error) {
    issues.push(
      `The bundle's signing certificate could not be parsed: ${
        error instanceof Error ? error.message : String(error)
      }`,
    );
  }
  const statement = inTotoStatementOf(bundle);
  const attestedDigest = statement?.subject?.[0]?.digest?.sha256 ?? null;
  const predicateType = statement?.predicateType ?? null;

  let artifactDigest: string | null = null;
  let digestMatches: boolean | null = null;
  if (options.artifactBytes !== undefined) {
    const data =
      typeof options.artifactBytes === "string"
        ? Buffer.from(options.artifactBytes, "utf8")
        : options.artifactBytes;
    artifactDigest = createHash("sha256").update(data).digest("hex");
    digestMatches =
      attestedDigest !== null && attestedDigest === artifactDigest;
    if (!digestMatches) {
      issues.push(
        "The attestation's subject digest does NOT match the supplied artifact — this bundle attests a different file.",
      );
    }
  }

  // An owner on its own is still an assertion: skipping it would let ANY
  // GitHub workflow pass for a caller who asked "was this signed by acme?".
  let repoMatches: boolean | null = null;
  if (options.owner && options.repo) {
    repoMatches =
      identityUri !== null &&
      sanBelongsToRepo(identityUri, options.owner, options.repo);
    if (!repoMatches) {
      issues.push(
        `The signing workflow identity (${identityUri ?? "none"}) is NOT under github.com/${options.owner}/${options.repo}.`,
      );
    }
  } else if (options.owner) {
    repoMatches =
      identityUri !== null && sanBelongsToOwner(identityUri, options.owner);
    if (!repoMatches) {
      issues.push(
        `The signing workflow identity (${identityUri ?? "none"}) is NOT under github.com/${options.owner}.`,
      );
    }
  }

  const sigstore = await loadSigstore();
  let signatureValid = false;
  try {
    await sigstore.verify(bundle, {
      certificateIssuer: GITHUB_ACTIONS_OIDC_ISSUER,
      ...(options.expectedIdentityUri
        ? { certificateIdentityURI: options.expectedIdentityUri }
        : {}),
    });
    signatureValid = true;
  } catch (error) {
    issues.push(
      `Sigstore verification failed: ${error instanceof Error ? error.message : String(error)}`,
    );
  }

  // `verified` requires the cryptographic proof AND every requested assertion.
  const verified =
    signatureValid && digestMatches !== false && repoMatches !== false;

  return {
    verified,
    issuer: signatureValid ? GITHUB_ACTIONS_OIDC_ISSUER : null,
    identityUri,
    repoMatches,
    digestMatches,
    attestedDigest,
    artifactDigest,
    predicateType,
    issues,
  };
}
