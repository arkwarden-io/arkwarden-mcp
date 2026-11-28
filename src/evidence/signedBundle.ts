/**
 * The rules a signed evidence bundle is read under (pure: no file, no network).
 *
 * A bundle is a flat directory of evidence files, a `manifest.json`, a `SHA256SUMS` that
 * lists every one of them by bare name (the manifest included) and a `SHA256SUMS.sigstore.json`,
 * a Sigstore bundle holding a message signature over the exact bytes of `SHA256SUMS`. The
 * manifest is covered by the signature because the sums list its digest, so what it says about
 * the repository, the run, the commit and each file's role and size is signed too.
 *
 * These are the rules Infraweaver Cloud applies to the same bundle when it is uploaded, written
 * again here so this verifier can be run on a copy of the files with no Cloud in the way.
 * Everything in a bundle is untrusted text: names are bare names from a short allow-list, never
 * a path.
 */

import { createHash } from "node:crypto";
import { z } from "zod";

const MANIFEST_SCHEMA = "infraweaver/evidence-manifest/v1";
export const MANIFEST_FILE = "manifest.json";
export const SUMS_FILE = "SHA256SUMS";
export const BUNDLE_FILE = "SHA256SUMS.sigstore.json";

/** The caps a bundle is read under; the file and total caps are the Cloud's own. */
export const LIMITS = {
  /** Files listed in SHA256SUMS, `manifest.json` included. */
  maxFiles: 200,
  maxFileBytes: 25 * 1024 * 1024,
  maxTotalBytes: 200 * 1024 * 1024,
  /** SHA256SUMS, the manifest and the Sigstore bundle are read whole. */
  maxMetadataBytes: 2_000_000,
} as const;

/** The roles the bundle gives its own files; an evidence file may not claim them. */
const RESERVED_ROLES = new Set(["manifest", "sums", "signature"]);

/** A bare file name: starts with a letter or digit, then letters, digits, `.`, `_`, `-`. No path, no `..`. */
const FILE_NAME = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const ROLE = /^[a-z][a-z0-9_-]{0,31}$/;
const HEX64 = /^[0-9a-fA-F]{64}$/;

/** A bare name an evidence file may have: not a path, and not one of the bundle's own files. */
export function isEvidenceFileName(name: string): boolean {
  const lower = name.toLowerCase();
  return (
    FILE_NAME.test(name) &&
    !name.includes("..") &&
    lower !== SUMS_FILE.toLowerCase() &&
    lower !== BUNDLE_FILE.toLowerCase()
  );
}

export type SumsEntry = { name: string; sha256: string };

/** `ok: false` carries why, as one sentence. */
export type Checked<T> = ({ ok: true } & T) | { ok: false; reason: string };

/**
 * Reads `SHA256SUMS` strictly. Each line is `<64 hex>  <name>` (or `<64 hex> *<name>`, the binary
 * form), the text is printable ASCII and ends with a newline, and there are no blank lines, comments
 * or carriage returns. A name is a bare name from the allow-list and appears once, also ignoring
 * case. Digests come back lower case.
 */
export function parseSha256Sums(text: string): Checked<{ entries: SumsEntry[] }> {
  if (text.length === 0) return { ok: false, reason: "SHA256SUMS is empty" };
  if (!/^[\x20-\x7e\n]*$/.test(text)) {
    return { ok: false, reason: "SHA256SUMS is not printable ASCII" };
  }
  if (!text.endsWith("\n")) return { ok: false, reason: "SHA256SUMS must end with a newline" };
  const lines = text.slice(0, -1).split("\n");
  if (lines.length > LIMITS.maxFiles) {
    return { ok: false, reason: `SHA256SUMS lists more than ${LIMITS.maxFiles} files` };
  }
  const entries: SumsEntry[] = [];
  const seen = new Set<string>();
  for (const [index, line] of lines.entries()) {
    const digest = line.slice(0, 64);
    const separator = line.slice(64, 66);
    const name = line.slice(66);
    if (!HEX64.test(digest) || (separator !== "  " && separator !== " *")) {
      return { ok: false, reason: `SHA256SUMS line ${index + 1} is not "<sha256>  <name>"` };
    }
    if (!isEvidenceFileName(name)) {
      return {
        ok: false,
        reason: `SHA256SUMS line ${index + 1} names a file that is not a bare, allowed file name`,
      };
    }
    const key = name.toLowerCase();
    if (seen.has(key)) return { ok: false, reason: `SHA256SUMS lists "${name}" more than once` };
    seen.add(key);
    entries.push({ name, sha256: digest.toLowerCase() });
  }
  return { ok: true, entries };
}

const manifestFile = z
  .object({
    name: z.string().refine(isEvidenceFileName),
    role: z
      .string()
      .regex(ROLE)
      .refine((role) => !RESERVED_ROLES.has(role)),
    bytes: z.number().int().min(0),
  })
  .strict();

const manifestSchema = z
  .object({
    schema: z.literal(MANIFEST_SCHEMA),
    kind: z.enum(["import", "review"]),
    /** `owner/name`. */
    repository: z.string().regex(/^[A-Za-z0-9._-]{1,100}\/[A-Za-z0-9._-]{1,100}$/),
    run_id: z.string().regex(/^[A-Za-z0-9._:-]{1,128}$/),
    workflow_run_id: z.string().regex(/^\d{1,20}$/),
    commit: z.string().regex(/^[0-9a-f]{40}(?:[0-9a-f]{24})?$/),
    created_at: z
      .string()
      .regex(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/)
      .refine((value) => !Number.isNaN(Date.parse(value))),
    /** Every file the sums list except `manifest.json` itself, whose size cannot be inside it. */
    files: z.array(manifestFile).max(LIMITS.maxFiles - 1),
  })
  .strict();

export type EvidenceManifest = z.infer<typeof manifestSchema>;

/** Reads the manifest text strictly: this schema id, no unknown field, names, roles and sizes within the caps. */
export function parseManifest(text: string): Checked<{ manifest: EvidenceManifest }> {
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    return { ok: false, reason: "The manifest is not valid JSON" };
  }
  const parsed = manifestSchema.safeParse(value);
  if (!parsed.success) {
    const where = parsed.error.issues[0]?.path.join(".") || "root";
    return { ok: false, reason: `The manifest is not an ${MANIFEST_SCHEMA} document (${where})` };
  }
  const manifest = parsed.data;
  if (manifest.files.some((file) => file.name.toLowerCase() === MANIFEST_FILE)) {
    return { ok: false, reason: "The manifest's files must not list manifest.json itself" };
  }
  if (manifest.files.some((file) => file.bytes > LIMITS.maxFileBytes)) {
    return { ok: false, reason: `A file is over ${LIMITS.maxFileBytes} bytes` };
  }
  const total =
    manifest.files.reduce((sum, file) => sum + file.bytes, 0) + Buffer.byteLength(text);
  if (total > LIMITS.maxTotalBytes) {
    return { ok: false, reason: `The bundle is over ${LIMITS.maxTotalBytes} bytes` };
  }
  return { ok: true, manifest };
}

export const sha256Hex = (data: Buffer | string): string =>
  createHash("sha256").update(data).digest("hex");

/**
 * The manifest and the sums must tell one story: the manifest text is the `manifest.json` the sums
 * list (so the signature covers it), and the files the manifest names are exactly the other files
 * the sums list, no more and no fewer.
 */
export function checkManifestAgainstSums(
  manifest: EvidenceManifest,
  manifestBytes: Buffer,
  sums: readonly SumsEntry[],
): { ok: true } | { ok: false; reason: string } {
  const listed = sums.find((entry) => entry.name === MANIFEST_FILE);
  if (!listed) return { ok: false, reason: "SHA256SUMS does not list manifest.json" };
  if (listed.sha256 !== sha256Hex(manifestBytes)) {
    return { ok: false, reason: "manifest.json is not the manifest SHA256SUMS lists" };
  }
  const others = new Set(sums.filter((entry) => entry.name !== MANIFEST_FILE).map((e) => e.name));
  const named = new Set(manifest.files.map((file) => file.name));
  if (
    named.size !== manifest.files.length ||
    named.size !== others.size ||
    [...named].some((name) => !others.has(name))
  ) {
    return { ok: false, reason: "The manifest's files are not the files SHA256SUMS lists" };
  }
  return { ok: true };
}

/** The only issuer a bundle's certificate may have: GitHub Actions' own OIDC. */
export const GITHUB_ACTIONS_ISSUER = "https://token.actions.githubusercontent.com";

const WORKFLOW_IDENTITY =
  /^https:\/\/github\.com\/([A-Za-z0-9._-]+\/[A-Za-z0-9._-]+)\/(\.github\/workflows\/[A-Za-z0-9._-]+\.ya?ml)@(refs\/[^\s]+)$/;

/** What the caller asserts about who signed. `repository` is `owner/name`. */
export interface ExpectedSigner {
  repository: string;
  /** A workflow file such as `.github/workflows/infraweaver.yml`. */
  workflow?: string | undefined;
  /** A full git ref such as `refs/heads/main`. */
  ref?: string | undefined;
}

/**
 * Whether the certificate identity Sigstore verified is the one the caller asked for: issued by
 * GitHub Actions and a `https://github.com/<repository>/<workflow>@<ref>` identity whose repository
 * equals the expected one (case aside, as GitHub does) and, when asked, whose workflow file and ref
 * are exactly the expected ones. Never a prefix: `acme/core` is not `acme/core-secrets`.
 */
export function checkSignerIdentity(
  signer: { identity: string; issuer: string },
  expected: ExpectedSigner,
): { ok: true } | { ok: false; reason: string } {
  if (signer.issuer !== GITHUB_ACTIONS_ISSUER) {
    return { ok: false, reason: "The signing certificate was not issued for GitHub Actions" };
  }
  const match = WORKFLOW_IDENTITY.exec(signer.identity);
  if (!match) {
    return { ok: false, reason: "The signing identity is not a GitHub Actions workflow" };
  }
  if ((match[1] as string).toLowerCase() !== expected.repository.toLowerCase()) {
    return {
      ok: false,
      reason: `The signing workflow belongs to ${match[1]}, not ${expected.repository}`,
    };
  }
  if (expected.workflow !== undefined && match[2] !== expected.workflow) {
    return {
      ok: false,
      reason: `The signing workflow is ${match[2]}, not ${expected.workflow}`,
    };
  }
  if (expected.ref !== undefined && match[3] !== expected.ref) {
    return { ok: false, reason: `The signing workflow ran on ${match[3]}, not ${expected.ref}` };
  }
  return { ok: true };
}

/** The GitHub claims Fulcio put in the signing certificate (each null when absent). */
export type CertificateBinding = {
  /** `https://github.com/<owner>/<repo>` (OID 1.3.6.1.4.1.57264.1.12). */
  sourceRepositoryUri: string | null;
  /** The commit the workflow ran on (OID ...1.13). */
  sourceDigest: string | null;
  /** The ref that triggered the workflow (OID ...1.14). */
  sourceRef: string | null;
  /** `https://github.com/<owner>/<repo>/actions/runs/<id>/attempts/<n>` (OID ...1.21). */
  runInvocationUri: string | null;
};

const RUN_INVOCATION =
  /^https:\/\/github\.com\/([A-Za-z0-9._-]+\/[A-Za-z0-9._-]+)\/actions\/runs\/(\d{1,20})\/attempts\/\d{1,6}$/;

/**
 * Whether the certificate was issued to THE run the manifest describes, not merely to some workflow
 * of the same repository (whose signature on other bytes could otherwise be replayed with a manifest
 * of any run or commit): its source repository is the expected one, its source digest is the
 * manifest's commit, and its run invocation URI names the manifest's workflow run in that repository.
 * Where the caller asserted a ref and the certificate carries one, they are equal. A claim the
 * certificate lacks is a refusal.
 */
export function checkCertificateBinding(
  binding: CertificateBinding,
  expected: { repository: string; commit: string; workflowRunId: string; ref?: string | undefined },
): { ok: true } | { ok: false; reason: string } {
  const repository = expected.repository.toLowerCase();
  if (!binding.sourceRepositoryUri || !binding.sourceDigest || !binding.runInvocationUri) {
    return {
      ok: false,
      reason: "The signing certificate does not say which repository, commit and run it was issued for",
    };
  }
  if (binding.sourceRepositoryUri.toLowerCase() !== `https://github.com/${repository}`) {
    return {
      ok: false,
      reason: `The signing certificate was issued for ${binding.sourceRepositoryUri}, not ${expected.repository}`,
    };
  }
  if (binding.sourceDigest.toLowerCase() !== expected.commit.toLowerCase()) {
    return {
      ok: false,
      reason: `The signing certificate was issued for commit ${binding.sourceDigest}, but the manifest says ${expected.commit}`,
    };
  }
  const run = RUN_INVOCATION.exec(binding.runInvocationUri);
  if (!run || (run[1] as string).toLowerCase() !== repository || run[2] !== expected.workflowRunId) {
    return {
      ok: false,
      reason: `The signing certificate was issued for ${binding.runInvocationUri}, which is not workflow run ${expected.workflowRunId} of ${expected.repository}`,
    };
  }
  if (expected.ref !== undefined && binding.sourceRef !== null && binding.sourceRef !== expected.ref) {
    return {
      ok: false,
      reason: `The signing certificate was issued for ${binding.sourceRef}, not ${expected.ref}`,
    };
  }
  return { ok: true };
}
