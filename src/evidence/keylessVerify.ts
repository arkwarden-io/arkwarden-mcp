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
import type { SerializedBundle as Bundle } from "@sigstore/bundle";
import { cleanText, MAX_IDENTIFIER_CHARS, MAX_MESSAGE_CHARS } from "../sanitize.js";

/** Every GitHub Actions OIDC token is issued by this fixed issuer — safe to pin. */
const GITHUB_ACTIONS_OIDC_ISSUER =
  "https://token.actions.githubusercontent.com";

/** Thrown when the Sigstore verification libraries cannot be loaded on this Node. */
export class KeylessUnavailableError extends Error {}

type SigstoreSigner = { identity?: { subjectAlternativeName?: string } };
type SigstorePolicy = {
  subjectAlternativeName?: string;
  extensions?: { issuer?: string };
};

/** The TUF fetch settings sigstore's own `verify` uses by default. */
const TUF_RETRY = { retries: 2 };
const TUF_TIMEOUT_MS = 5000;

/**
 * Sigstore's verify-only packages (`@sigstore/verify`, `@sigstore/tuf`,
 * `@sigstore/bundle`) are imported lazily, on the first keyless verify. Their
 * dependency graph needs a newer Node than this package's floor (one of the
 * transitive deps `require()`s an ESM-only module), so a static import made the
 * WHOLE server crash on load on an older Node. Loaded here, only this one tool
 * needs the newer Node, and it says so instead of taking every tool down.
 *
 * This is the same flow as the `sigstore` package's own `verify()` (trusted root
 * from TUF, then Verifier over the deserialized bundle) without that package's
 * signing stack, which verifying never uses.
 */
/** The three verify-only Sigstore packages, loaded together. */
type SigstoreLibs = [
  typeof import("@sigstore/bundle"),
  typeof import("@sigstore/tuf"),
  typeof import("@sigstore/verify"),
];

const loadSigstoreLibs = (): Promise<SigstoreLibs> =>
  Promise.all([import("@sigstore/bundle"), import("@sigstore/tuf"), import("@sigstore/verify")]);

export async function verifyWithSigstore(
  bundle: Bundle,
  policy: SigstorePolicy,
  // The packages themselves by default; a test hands in its own so the TUF fetch
  // (network) is not needed to run the real verifier over a bundle.
  load: () => Promise<SigstoreLibs> = loadSigstoreLibs,
): Promise<SigstoreSigner> {
  let libs: SigstoreLibs;
  try {
    libs = await load();
  } catch (error) {
    throw new KeylessUnavailableError(
      `Keyless (Sigstore) verification is unavailable on Node ${process.version}: the Sigstore verification libraries failed to load (${
        error instanceof Error ? error.message : String(error)
      }). Upgrade to a Node that the @sigstore packages' own \`engines\` range accepts; every other tool works on this Node.`,
    );
  }
  const [{ bundleFromJSON }, tuf, { Verifier, toSignedEntity, toTrustMaterial }] =
    libs;
  const trustedRoot = await tuf.getTrustedRoot({
    retry: TUF_RETRY,
    timeout: TUF_TIMEOUT_MS,
  });
  const verifier = new Verifier(toTrustMaterial(trustedRoot), {});
  return verifier.verify(toSignedEntity(bundleFromJSON(bundle)), policy);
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
  /** True when the caller asserted WHO signed (an owner, owner/repo or an exact
   *  identity URI). When false, `verified` says only that SOME GitHub Actions
   *  workflow signed: any repository's would have passed. */
  identityAsserted: boolean;
  /** True when the attestation was bound to the evidence file the caller holds
   *  (its subject digest matched the supplied artifact). When false, `verified`
   *  says nothing about which file the attestation covers. */
  bound: boolean;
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
 *  handling both the single-certificate and certificate-chain encodings. When
 *  both are present it reads the chain first, the way sigstore does, so the two
 *  parsers can never disagree about which certificate is the signer's (a bundle
 *  that carries both is refused outright by {@link ambiguousBundleReason}). */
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
  const rawBytes = chain ?? single;
  if (!rawBytes) return null;
  const der = Buffer.from(rawBytes, "base64");
  return new X509Certificate(der).toString();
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

/** Why a bundle is ambiguous about who signed it or what it signed, or null when
 *  it is not. Sigstore picks ONE signer and ONE payload when a bundle offers
 *  several, and prefers a different one than a naive reader would; trusting the
 *  tool's reading of one field and sigstore's check of another is how a bundle
 *  signed by an attacker can be shown with a victim's certificate. A genuine
 *  keyless bundle carries exactly one of each, so refusing the rest costs nothing. */
function ambiguousBundleReason(bundle: Bundle): string | null {
  const record = bundle as {
    verificationMaterial?: Record<string, unknown>;
    dsseEnvelope?: unknown;
    messageSignature?: unknown;
  };
  const material = record.verificationMaterial ?? {};
  const signers = ["certificate", "x509CertificateChain", "publicKey"].filter(
    (field) => material[field] !== undefined && material[field] !== null,
  );
  if (signers.length > 1) {
    return `The bundle names its signer more than once (${signers.join(", ")}); a genuine keyless bundle carries exactly one, and readers disagree about which one counts.`;
  }
  if (
    record.dsseEnvelope !== undefined &&
    record.dsseEnvelope !== null &&
    record.messageSignature !== undefined &&
    record.messageSignature !== null
  ) {
    return "The bundle carries both a dsseEnvelope and a messageSignature; a genuine keyless attestation carries only the envelope, and readers disagree about which one is signed.";
  }
  return null;
}

/** An anchored, fully escaped pattern that matches exactly `value`: sigstore
 *  tests the identity policy as an unanchored regular expression. */
function exactIdentityPattern(value: string): string {
  return `^${value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}$`;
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

/** The most notes passed on, and the longest of them. */
const MAX_ISSUES = 20;

/**
 * The result with every string that came from the bundle, the certificate or the
 * verification library cleaned and bounded: the signer's identity is whatever the
 * workflow's ref name was, and a library error can quote the bundle. The checks
 * ran on the raw values before this point.
 */
function cleaned(result: KeylessVerifyResult): KeylessVerifyResult {
  const clean = (value: string | null, max: number): string | null =>
    value === null ? null : cleanText(value, max);
  return {
    ...result,
    issuer: clean(result.issuer, MAX_IDENTIFIER_CHARS),
    identityUri: clean(result.identityUri, MAX_MESSAGE_CHARS),
    attestedDigest: clean(result.attestedDigest, MAX_IDENTIFIER_CHARS),
    predicateType: clean(result.predicateType, MAX_IDENTIFIER_CHARS),
    issues: result.issues.slice(0, MAX_ISSUES).map((issue) => cleanText(issue, MAX_MESSAGE_CHARS)),
  };
}

export interface KeylessVerifyOptions {
  /** The evidence artifact bytes, to bind the attestation to the file you hold. */
  artifactBytes?: string | Buffer;
  /** Assert the signing workflow belongs to this owner — and to `owner/repo`
   *  when `repo` is given too (SAN prefix check). `repo` alone asserts nothing. */
  owner?: string;
  repo?: string;
  /** Assert an EXACT signing identity (the full cert SAN URI), matched as a
   *  literal string, never as a pattern. Stricter than the repo check; use when
   *  you know the exact workflow + ref. */
  expectedIdentityUri?: string;
}

type SignaturePolicy = {
  certificateIssuer: string;
  certificateIdentityURI?: string;
};
export type SignatureVerifier = (
  bundle: Bundle,
  policy: SignaturePolicy,
) => Promise<SigstoreSigner>;

/**
 * Verify a keyless attestation bundle. Performs the live Sigstore verification
 * (DSSE signature + Fulcio cert chain to the TUF-fetched trust root + Rekor
 * inclusion), pinning the GitHub Actions OIDC issuer, then layers the repo-SAN
 * and subject-digest assertions. NETWORK (TUF trust root; cached after first use).
 */
export async function verifyKeylessBundle(
  bundle: Bundle,
  options: KeylessVerifyOptions = {},
  // Sigstore's own verifier by default; injectable so the verdict logic runs
  // in tests without the TUF trust root.
  verifySignature?: SignatureVerifier,
): Promise<KeylessVerifyResult> {
  const issues: string[] = [];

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

  const identityAsserted = Boolean(options.owner || options.expectedIdentityUri);
  const refuse = (): KeylessVerifyResult => cleaned({
    verified: false,
    issuer: null,
    identityUri: null,
    repoMatches: options.owner ? false : null,
    identityAsserted,
    bound: false,
    digestMatches,
    attestedDigest,
    artifactDigest,
    predicateType,
    issues,
  });

  // A bundle that offers more than one signer or payload is refused before any
  // identity is read: sigstore and a second reader would pick different ones.
  const ambiguity = ambiguousBundleReason(bundle);
  if (ambiguity) {
    issues.push(ambiguity);
    return refuse();
  }

  // `new X509Certificate(...)` throws on bytes that are not a certificate. A
  // bundle carrying garbage in its verificationMaterial is a verdict, not a
  // crash: refusing to trust a malformed bundle IS the verifier working, and it
  // is the one answer this tool exists to give. The certificate is parsed only
  // to say why; the identity the verdict rests on comes from sigstore below.
  try {
    leafCertificatePem(bundle);
  } catch (error) {
    issues.push(
      `The bundle's signing certificate could not be parsed: ${
        error instanceof Error ? error.message : String(error)
      }`,
    );
  }

  // The signer is whatever sigstore verified, not what this tool read from the
  // JSON, so a second certificate field cannot swap the identity reported.
  let signatureValid = false;
  let identityUri: string | null = null;
  try {
    const verifyWith =
      verifySignature ??
      ((b: Bundle, policy: SignaturePolicy) =>
        verifyWithSigstore(b, {
          // The mapping sigstore's verify applies to its public options.
          extensions: { issuer: policy.certificateIssuer },
          ...(policy.certificateIdentityURI
            ? { subjectAlternativeName: policy.certificateIdentityURI }
            : {}),
        }));
    const signer = await verifyWith(bundle, {
      certificateIssuer: GITHUB_ACTIONS_OIDC_ISSUER,
      // Sigstore tests this as an unanchored regular expression: anchor and
      // escape it so "exact" means exact, then compare the verified SAN again.
      ...(options.expectedIdentityUri
        ? {
            certificateIdentityURI: exactIdentityPattern(
              options.expectedIdentityUri,
            ),
          }
        : {}),
    });
    signatureValid = true;
    identityUri = signer.identity?.subjectAlternativeName ?? null;
  } catch (error) {
    if (error instanceof KeylessUnavailableError) throw error;
    issues.push(
      `Sigstore verification failed: ${error instanceof Error ? error.message : String(error)}`,
    );
  }

  let identityMatches = true;
  if (signatureValid && options.expectedIdentityUri) {
    identityMatches = identityUri === options.expectedIdentityUri;
    if (!identityMatches) {
      issues.push(
        `The signing workflow identity (${identityUri ?? "none"}) is NOT the expected identity.`,
      );
    }
  }

  // An owner on its own is still an assertion: skipping it would let ANY
  // GitHub workflow pass for a caller who asked "was this signed by acme?".
  // It is judged on the verified signer only; with no verified signer the
  // assertion cannot hold.
  let repoMatches: boolean | null = null;
  if (options.owner) {
    repoMatches =
      identityUri !== null &&
      (options.repo
        ? sanBelongsToRepo(identityUri, options.owner, options.repo)
        : sanBelongsToOwner(identityUri, options.owner));
    if (!repoMatches && signatureValid) {
      issues.push(
        `The signing workflow identity (${identityUri ?? "none"}) is NOT under github.com/${options.owner}${options.repo ? `/${options.repo}` : ""}.`,
      );
    }
  }

  // `verified` requires the cryptographic proof AND every requested assertion.
  const verified =
    signatureValid &&
    identityMatches &&
    digestMatches !== false &&
    repoMatches !== false;

  return cleaned({
    verified,
    issuer: signatureValid ? GITHUB_ACTIONS_OIDC_ISSUER : null,
    identityUri,
    repoMatches,
    identityAsserted,
    bound: verified && digestMatches === true,
    digestMatches,
    attestedDigest,
    artifactDigest,
    predicateType,
    issues,
  });
}
