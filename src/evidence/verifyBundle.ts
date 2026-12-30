/**
 * Verify a signed evidence bundle held in a directory (see `signedBundle.ts` for the format).
 *
 * Every check that fails adds one sentence to `issues`, and `verified` is true only when none did:
 *   1. the Sigstore bundle is a message signature (never a DSSE envelope) over the exact bytes of
 *      `SHA256SUMS`, valid against the trusted root, issued by GitHub Actions;
 *   2. its certificate identity is the repository the caller expects (and the workflow file and
 *      ref, when given), matched exactly;
 *   3. its certificate was issued for the manifest's commit and workflow run;
 *   4. `manifest.json` is the one `SHA256SUMS` lists, is a valid manifest of the same repository, and
 *      names exactly the other files the sums list, each with the size on disk;
 *   5. every file the sums list is present and hashes to its digest, and nothing else is there.
 *
 * Checks 4 and 5 are made even when the signature is refused, so the answer says everything that is
 * wrong with the directory at once, but none of it counts for anything unless the signature holds.
 */

import { cleanText, MAX_IDENTIFIER_CHARS, MAX_MESSAGE_CHARS } from "../sanitize.js";
import { listBundleDirectory, readBundleFile } from "./bundleDir.js";
import {
  type SignatureCheck,
  type SumsSignatureVerifier,
  verifySumsWithSigstore,
} from "./keylessVerify.js";
import {
  BUNDLE_FILE,
  checkCertificateBinding,
  checkManifestAgainstSums,
  checkSignerIdentity,
  type EvidenceManifest,
  type ExpectedSigner,
  LIMITS,
  MANIFEST_FILE,
  parseManifest,
  parseSha256Sums,
  SUMS_FILE,
  type SumsEntry,
} from "./signedBundle.js";

/** The longest of any list passed on, and of the notes. */
const MAX_LISTED = 50;
const MAX_ISSUES = 30;

export interface BundleVerification {
  /** Every check passed. False means do not trust the directory. */
  verified: boolean;
  /** The Sigstore signature over SHA256SUMS is valid, issued by GitHub Actions and logged. */
  signatureValid: boolean;
  /** The signing certificate's identity: the workflow that signed. */
  identity: string | null;
  issuer: string | null;
  /** Rekor log index of the signature's first transparency-log entry. */
  logIndex: number | null;
  /** The certificate identity is the expected repository (and workflow and ref, when given). */
  identityMatches: boolean;
  /** The certificate was issued for the manifest's commit and workflow run (and the expected repository). */
  certificateBound: boolean;
  /** The GitHub claims in the signing certificate. */
  certificate: {
    sourceRepository: string | null;
    sourceCommit: string | null;
    sourceRef: string | null;
    runInvocation: string | null;
  } | null;
  /** The manifest, when it is a valid one the sums list. */
  manifest: {
    kind: string;
    repository: string;
    runId: string;
    workflowRunId: string;
    commit: string;
    createdAt: string;
    files: number;
  } | null;
  files: {
    /** Files SHA256SUMS lists, manifest.json included. */
    listed: number;
    /** Of those, the ones present with the signed digest. */
    matching: number;
    /** Listed but not in the directory. */
    missing: string[];
    /** In the directory but not listed (SHA256SUMS and its signature aside). */
    extra: string[];
    /** Present with another digest than the one signed. */
    changed: string[];
    /** Present with another size than the manifest gives. */
    wrongSize: string[];
    /** Links, sub-directories, special files and files that could not be read: never opened. */
    unsafe: string[];
  };
  issues: string[];
}

export interface BundleDeps {
  /** Sigstore's own verifier by default; injectable so the rest runs in tests without a trust root. */
  verifySignature?: SumsSignatureVerifier;
  /** The folder the directory must be inside. Unset: no confinement (the tool always sets one). */
  root?: string;
}

/** Bounded, cleaned text: every name and claim here came from a directory or a certificate. */
const clean = (text: string, max = MAX_IDENTIFIER_CHARS): string => cleanText(text, max);
const cleanOrNull = (text: string | null, max = MAX_IDENTIFIER_CHARS): string | null =>
  text === null ? null : clean(text, max);

export async function verifyEvidenceBundle(
  directory: string,
  expected: ExpectedSigner,
  deps: BundleDeps = {},
): Promise<BundleVerification> {
  const verifySignature = deps.verifySignature ?? ((bundle, sums) => verifySumsWithSigstore(bundle, sums));
  const issues: string[] = [];
  const listing = await listBundleDirectory(directory, deps.root);

  const unsafe = new Set<string>();
  for (const [name, kind] of listing.entries) if (kind !== "file") unsafe.add(name);
  if (unsafe.size > 0) {
    issues.push(
      "The directory holds links, sub-directories or special files; a bundle is a flat directory of regular files, and these were not opened.",
    );
  }

  // --- the three files the bundle stands on ---------------------------------------------------
  const readWhole = async (name: string) => {
    const result = await readBundleFile(listing, name, LIMITS.maxMetadataBytes, true);
    if (!result.ok) {
      issues.push(
        listing.entries.has(name)
          ? `${name} could not be read: ${result.reason}.`
          : `${name} is not in the directory.`,
      );
      return null;
    }
    return result.data as Buffer;
  };
  const sumsBytes = await readWhole(SUMS_FILE);
  const bundleBytes = await readWhole(BUNDLE_FILE);

  // --- 1 and 2: the signature and who made it ------------------------------------------------
  let signature: SignatureCheck = { ok: false, reason: "There is nothing to verify." };
  if (sumsBytes && bundleBytes) {
    let bundleJson: unknown;
    try {
      bundleJson = JSON.parse(bundleBytes.toString("utf8"));
    } catch {
      bundleJson = undefined;
    }
    signature =
      bundleJson === undefined
        ? { ok: false, reason: `${BUNDLE_FILE} is not JSON.` }
        : await verifySignature(bundleJson, sumsBytes);
  }
  if (!signature.ok && sumsBytes && bundleBytes) issues.push(signature.reason);

  let identityMatches = false;
  if (signature.ok) {
    const identity = checkSignerIdentity(signature, expected);
    identityMatches = identity.ok;
    if (!identity.ok) issues.push(`${identity.reason}.`);
  }

  // --- the sums and the manifest ---------------------------------------------------------------
  let sums: SumsEntry[] = [];
  if (sumsBytes) {
    const parsed = parseSha256Sums(sumsBytes.toString("utf8"));
    if (parsed.ok) sums = parsed.entries;
    else issues.push(`${parsed.reason}.`);
  }

  let manifest: EvidenceManifest | null = null;
  const listsManifest = sums.some((entry) => entry.name === MANIFEST_FILE);
  if (sums.length > 0) {
    const manifestBytes = listsManifest ? await readWhole(MANIFEST_FILE) : null;
    if (!listsManifest) issues.push("SHA256SUMS does not list manifest.json.");
    if (manifestBytes) {
      const parsed = parseManifest(manifestBytes.toString("utf8"));
      if (!parsed.ok) {
        issues.push(`${parsed.reason}.`);
      } else {
        const consistent = checkManifestAgainstSums(parsed.manifest, manifestBytes, sums);
        if (!consistent.ok) issues.push(`${consistent.reason}.`);
        else if (parsed.manifest.repository.toLowerCase() !== expected.repository.toLowerCase()) {
          issues.push(
            `The manifest is for ${parsed.manifest.repository}, not ${expected.repository}.`,
          );
        } else {
          manifest = parsed.manifest;
        }
      }
    }
  }

  // --- 3: the certificate was issued to THIS run ------------------------------------------------
  let certificateBound = false;
  if (signature.ok && manifest) {
    const bound = checkCertificateBinding(signature.binding, {
      repository: expected.repository,
      commit: manifest.commit,
      workflowRunId: manifest.workflow_run_id,
      ref: expected.ref,
    });
    certificateBound = bound.ok;
    if (!bound.ok) issues.push(`${bound.reason}.`);
  }

  // --- 5 (and the sizes of 4): every listed file, re-hashed ---------------------------------------
  const missing: string[] = [];
  const changed: string[] = [];
  const wrongSize: string[] = [];
  let matching = 0;
  let total = 0;
  const sizes = new Map(manifest?.files.map((file) => [file.name, file.bytes]));
  for (const entry of sums) {
    if (listing.entries.get(entry.name) === undefined) {
      missing.push(entry.name);
      continue;
    }
    if (unsafe.has(entry.name)) continue;
    const read = await readBundleFile(listing, entry.name, LIMITS.maxFileBytes, false);
    if (!read.ok) {
      unsafe.add(entry.name);
      issues.push(`${entry.name} could not be read: ${read.reason}.`);
      continue;
    }
    total += read.bytes;
    if (total > LIMITS.maxTotalBytes) {
      issues.push(`The bundle is over ${LIMITS.maxTotalBytes} bytes; the rest was not read.`);
      break;
    }
    if (read.sha256 !== entry.sha256) {
      changed.push(entry.name);
      continue;
    }
    matching += 1;
    const declared = sizes.get(entry.name);
    if (entry.name !== MANIFEST_FILE && manifest && declared !== read.bytes) wrongSize.push(entry.name);
  }
  const listed = new Set(sums.map((entry) => entry.name));
  // Without a signed list there is nothing to compare the names with, so none is reported.
  const extra = [...listing.entries.keys()].filter(
    (name) => sums.length > 0 && !listed.has(name) && name !== SUMS_FILE && name !== BUNDLE_FILE && !unsafe.has(name),
  );
  if (sums.length > 0) {
    if (missing.length > 0) issues.push(`${missing.length} file(s) SHA256SUMS lists are missing.`);
    if (changed.length > 0) issues.push(`${changed.length} file(s) do not match the signed digest.`);
    if (wrongSize.length > 0) {
      issues.push(`${wrongSize.length} file(s) are not the size the manifest gives.`);
    }
    if (extra.length > 0) issues.push(`${extra.length} file(s) are not listed in SHA256SUMS.`);
  }

  const verified =
    issues.length === 0 &&
    signature.ok &&
    identityMatches &&
    certificateBound &&
    manifest !== null &&
    sums.length > 0;

  const names = (list: Iterable<string>): string[] =>
    [...list].slice(0, MAX_LISTED).map((name) => clean(name, 128));
  const binding = signature.ok ? signature.binding : null;
  // Without SHA256SUMS this is not a bundle, and its entry names are not the caller's to learn.
  const shownUnsafe =
    listing.entries.get(SUMS_FILE) === "file" ? unsafe : [...unsafe].filter((name) => name === SUMS_FILE);

  return {
    verified,
    signatureValid: signature.ok,
    identity: signature.ok ? clean(signature.identity, MAX_MESSAGE_CHARS) : null,
    issuer: signature.ok ? clean(signature.issuer) : null,
    logIndex: signature.ok ? signature.logIndex : null,
    identityMatches,
    certificateBound,
    certificate: binding && {
      sourceRepository: cleanOrNull(binding.sourceRepositoryUri),
      sourceCommit: cleanOrNull(binding.sourceDigest),
      sourceRef: cleanOrNull(binding.sourceRef),
      runInvocation: cleanOrNull(binding.runInvocationUri),
    },
    manifest: manifest && {
      kind: manifest.kind,
      repository: manifest.repository,
      runId: manifest.run_id,
      workflowRunId: manifest.workflow_run_id,
      commit: manifest.commit,
      createdAt: manifest.created_at,
      files: manifest.files.length,
    },
    files: {
      listed: sums.length,
      matching,
      missing: names(missing),
      extra: names(extra),
      changed: names(changed),
      wrongSize: names(wrongSize),
      unsafe: names(shownUnsafe),
    },
    issues: issues.slice(0, MAX_ISSUES).map((issue) => clean(issue, MAX_MESSAGE_CHARS)),
  };
}
