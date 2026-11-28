/**
 * Verify the KEYLESS (Sigstore) signature of a signed evidence bundle: the message signature
 * over the exact bytes of `SHA256SUMS`, made by a GitHub Actions workflow's ephemeral OIDC
 * identity (a short-lived Fulcio certificate plus a Rekor transparency-log entry).
 *
 * With sigstore-js' verify-only packages this proves that the signature is valid over those bytes,
 * that the certificate chains to a Fulcio CA in the trusted root and was valid when the signature was
 * made, that its issuer is GitHub Actions' OIDC, and that a transparency log in the trusted root
 * recorded it. What it hands back is who signed: the certificate identity and the GitHub claims
 * Fulcio put in the certificate, for the caller to hold to the repository, the commit and the run.
 *
 * A DSSE envelope is refused before any of that: the library verifies an envelope's own payload and
 * never looks at the bytes it was given, so any attestation the repository's workflow ever signed
 * (build provenance, an SBOM) would "verify" over forged sums.
 *
 * TRUST ROOT. The Sigstore trusted root (Fulcio CAs, Rekor keys) comes through TUF from Sigstore's
 * public-good repository, which rotates keys, so the live copy is preferred and fetched with a short
 * timeout. If that cannot be done (no route out, a TUF error, a slow mirror) the root shipped inside
 * `@sigstore/tuf` is used with no network call at all, so a verification never fails because the
 * mirror is down. Against the shipped root a log or CA newer than this release verifies as failed
 * until the package is bumped or the mirror is reachable.
 */

import { createHash } from "node:crypto";
import { GITHUB_ACTIONS_ISSUER } from "./signedBundle.js";

/** Thrown when the Sigstore verification libraries cannot be loaded on this Node. */
export class KeylessUnavailableError extends Error {}

/** What a verified signature says about its signer. */
export interface SignerFacts {
  /** The certificate SAN: `https://github.com/<owner>/<repo>/.github/workflows/<file>@<ref>`. */
  identity: string;
  issuer: string;
  /** The Rekor log index of the first entry in the bundle. */
  logIndex: number;
  /** The GitHub claims in the certificate, each null when it does not carry one. */
  binding: {
    sourceRepositoryUri: string | null;
    sourceDigest: string | null;
    sourceRef: string | null;
    runInvocationUri: string | null;
  };
}

export type SignatureCheck =
  | ({ ok: true } & SignerFacts)
  | { ok: false; reason: string };

/** Checks `bundle` over `sums`; Sigstore's own verifier by default, a stand-in in tests. */
export type SumsSignatureVerifier = (bundle: unknown, sums: Buffer) => Promise<SignatureCheck>;

const TUF_TIMEOUT_MS = 4000;

/** Sigstore's verify-only packages, loaded together. */
type SigstoreLibs = [
  typeof import("@sigstore/bundle"),
  typeof import("@sigstore/tuf"),
  typeof import("@sigstore/verify"),
];

/**
 * The packages are imported lazily, on the first verify. Their dependency graph needs a newer Node
 * than this package's floor (one of the transitive deps `require()`s an ESM-only module), so a static
 * import made the WHOLE server crash on load on an older Node. Loaded here, only this one tool needs
 * the newer Node, and it says so instead of taking every tool down.
 */
const loadSigstoreLibs = (): Promise<SigstoreLibs> =>
  Promise.all([import("@sigstore/bundle"), import("@sigstore/tuf"), import("@sigstore/verify")]);

interface TrustedRootOptions {
  /** Where TUF keeps its cache; the library's own default when unset. */
  cachePath?: string;
  mirrorURL?: string;
}

/** The live trusted root, else the one shipped with `@sigstore/tuf`. */
export async function loadTrustedRoot(
  tuf: SigstoreLibs[1],
  options: TrustedRootOptions = {},
): ReturnType<SigstoreLibs[1]["getTrustedRoot"]> {
  try {
    return await tuf.getTrustedRoot({ ...options, retry: { retries: 0 }, timeout: TUF_TIMEOUT_MS });
  } catch {
    return await tuf.getTrustedRoot({ ...options, forceCache: true });
  }
}

const record = (value: unknown): value is Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value);

/** The v0.3 media types: the current one and the legacy parameterised form. */
const V03_MEDIA_TYPES = new Set([
  "application/vnd.dev.sigstore.bundle.v0.3+json",
  "application/vnd.dev.sigstore.bundle+json;version=0.3",
]);

/**
 * Why `bundle` is not a message signature over `sums`, or null when it is. A DSSE envelope is
 * refused whatever else the bundle holds (an envelope beside a valid message signature included),
 * and the digest the bundle records must be the SHA-256 of `sums`.
 */
export function messageSignatureProblem(bundle: unknown, sums: Buffer): string | null {
  if (!record(bundle)) return "The Sigstore bundle is not a JSON object.";
  if ("dsseEnvelope" in bundle) {
    return "The Sigstore bundle is a DSSE attestation, not a message signature over SHA256SUMS; it would be verified over its own payload, never over the sums. Refused.";
  }
  if (typeof bundle.mediaType !== "string" || !V03_MEDIA_TYPES.has(bundle.mediaType)) {
    return `The Sigstore bundle is not the v0.3 format (${String(bundle.mediaType)}).`;
  }
  const message = bundle.messageSignature;
  if (!record(message)) return "The Sigstore bundle has no messageSignature.";
  const digest = message.messageDigest;
  if (!record(digest) || digest.algorithm !== "SHA2_256" || typeof digest.digest !== "string") {
    return "The Sigstore bundle does not record a SHA-256 digest of what it signed.";
  }
  const expected = createHash("sha256").update(sums).digest();
  if (!Buffer.from(digest.digest, "base64").equals(expected)) {
    return "The Sigstore bundle signs a different SHA256SUMS than the one in the directory.";
  }
  return null;
}

/** Fulcio's GitHub claims in the certificate. */
const OID_SOURCE_REPOSITORY = "1.3.6.1.4.1.57264.1.12";
const OID_SOURCE_DIGEST = "1.3.6.1.4.1.57264.1.13";
const OID_SOURCE_REF = "1.3.6.1.4.1.57264.1.14";
const OID_RUN_INVOCATION = "1.3.6.1.4.1.57264.1.21";

/** The text of a DER UTF8String (tag 0x0c, short or one/two-byte long length) that fills `value` exactly, or null. */
function derUtf8String(value: Uint8Array): string | null {
  const bytes = Buffer.from(value);
  if (bytes[0] !== 0x0c || bytes.length < 2) return null;
  let length = bytes[1] as number;
  let offset = 2;
  if (length >= 0x80) {
    const width = length & 0x7f;
    if (width < 1 || width > 2 || bytes.length < 2 + width) return null;
    length = 0;
    for (let i = 0; i < width; i++) length = length * 256 + (bytes[2 + i] as number);
    offset += width;
  }
  return bytes.length - offset === length ? bytes.subarray(offset).toString("utf8") : null;
}

type CertificateOids = ReadonlyArray<{
  oid?: { id: readonly number[] } | undefined;
  value?: Uint8Array | undefined;
}>;

function bindingOf(oids: CertificateOids | undefined): SignerFacts["binding"] {
  const claim = (oid: string): string | null => {
    const found = (oids ?? []).find((entry) => entry.oid?.id?.join(".") === oid);
    return found?.value ? derUtf8String(found.value) : null;
  };
  return {
    sourceRepositoryUri: claim(OID_SOURCE_REPOSITORY),
    sourceDigest: claim(OID_SOURCE_DIGEST),
    sourceRef: claim(OID_SOURCE_REF),
    runInvocationUri: claim(OID_RUN_INVOCATION),
  };
}

/** The index of the first transparency-log entry in a bundle, or null. */
function logIndexOf(bundle: unknown): number | null {
  const entries = (bundle as { verificationMaterial?: { tlogEntries?: Array<{ logIndex?: unknown }> } })
    ?.verificationMaterial?.tlogEntries;
  const index = Number(entries?.[0]?.logIndex);
  return Number.isSafeInteger(index) && index >= 0 ? index : null;
}

/**
 * Sigstore's verification of `bundle` over `sums` against the trusted root, pinned to the GitHub
 * Actions issuer, with at least one transparency-log entry and one certificate-transparency SCT.
 * NETWORK for the live trusted root (cached on disk by TUF), none when it falls back to the shipped one.
 */
export async function verifySumsWithSigstore(
  bundle: unknown,
  sums: Buffer,
  // The packages and the trusted-root cache by default; a test hands in its own.
  load: () => Promise<SigstoreLibs> = loadSigstoreLibs,
  trustedRoot: TrustedRootOptions = {},
): Promise<SignatureCheck> {
  const problem = messageSignatureProblem(bundle, sums);
  if (problem) return { ok: false, reason: problem };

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
  const [{ bundleFromJSON }, tuf, { Verifier, toSignedEntity, toTrustMaterial }] = libs;

  let root: Awaited<ReturnType<typeof loadTrustedRoot>>;
  try {
    root = await loadTrustedRoot(tuf, trustedRoot);
  } catch (error) {
    return {
      ok: false,
      reason: `No Sigstore trusted root is available, live or shipped: ${
        error instanceof Error ? error.message : String(error)
      }`,
    };
  }

  try {
    const verifier = new Verifier(toTrustMaterial(root), { tlogThreshold: 1, ctlogThreshold: 1 });
    const signer = verifier.verify(toSignedEntity(bundleFromJSON(bundle), sums), {
      extensions: { issuer: GITHUB_ACTIONS_ISSUER },
    });
    const identity = signer.identity?.subjectAlternativeName;
    const issuer = signer.identity?.extensions?.issuer;
    const logIndex = logIndexOf(bundle);
    // A certificate with no identity, or a bundle with no log entry, is not a keyless GitHub signature.
    if (!identity || !issuer || logIndex === null) {
      return {
        ok: false,
        reason: "The Sigstore bundle carries no certificate identity or no transparency-log entry.",
      };
    }
    return { ok: true, identity, issuer, logIndex, binding: bindingOf(signer.identity?.oids) };
  } catch (error) {
    return {
      ok: false,
      reason: `Sigstore verification failed: ${error instanceof Error ? error.message : String(error)}`,
    };
  }
}
