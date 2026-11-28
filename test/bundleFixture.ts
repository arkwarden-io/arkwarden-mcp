/**
 * A signed evidence bundle on disk, written the way the Infraweaver Action and the Import Action write
 * it (a flat directory, `manifest.json`, `SHA256SUMS` in sha256sum format), with a stand-in signature
 * verifier that answers like Sigstore would for a certificate issued to this run. The Sigstore
 * cryptography itself is tested against a real public bundle in sigstoreVerify.test.ts; here it is the
 * rules around it that are exercised, with whatever manifest and certificate a test crafts.
 */
import { createHash } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { SignerFacts, SumsSignatureVerifier } from "../src/evidence/keylessVerify.ts";

export const REPOSITORY = "acme/core";
export const COMMIT = "0123456789abcdef0123456789abcdef01234567";
export const WORKFLOW_RUN_ID = "4242";
export const WORKFLOW_FILE = ".github/workflows/infraweaver.yml";

export const sha256 = (data: string | Buffer): string => createHash("sha256").update(data).digest("hex");

/** The facts a verified signature over this bundle carries, with `over` changing any of them. */
export function signerFacts(
  over: Omit<Partial<SignerFacts>, "binding"> & { binding?: Partial<SignerFacts["binding"]> } = {},
): SignerFacts {
  return {
    identity: `https://github.com/${REPOSITORY}/${WORKFLOW_FILE}@refs/heads/main`,
    issuer: "https://token.actions.githubusercontent.com",
    logIndex: 123456,
    ...over,
    binding: {
      sourceRepositoryUri: `https://github.com/${REPOSITORY}`,
      sourceDigest: COMMIT,
      sourceRef: "refs/heads/main",
      runInvocationUri: `https://github.com/${REPOSITORY}/actions/runs/${WORKFLOW_RUN_ID}/attempts/1`,
      ...over.binding,
    },
  };
}

/** A verifier that accepts and says `facts` signed, recording what it was asked to check. */
export function acceptingVerifier(facts: SignerFacts = signerFacts()): SumsSignatureVerifier & {
  calls: Array<{ bundle: unknown; sums: Buffer }>;
} {
  const calls: Array<{ bundle: unknown; sums: Buffer }> = [];
  const verify = (async (bundle: unknown, sums: Buffer) => {
    calls.push({ bundle, sums });
    return { ok: true as const, ...facts };
  }) as SumsSignatureVerifier & { calls: typeof calls };
  verify.calls = calls;
  return verify;
}

export interface WriteOptions {
  files?: Record<string, string>;
  /** Merged over the manifest the files give; an `undefined` value drops the field. */
  manifest?: Record<string, unknown>;
  /** Replaces the manifest text (and so its digest in the sums) wholesale. */
  manifestText?: string;
  /** Leave `manifest.json` out of SHA256SUMS. */
  omitManifestFromSums?: boolean;
  /** Replaces SHA256SUMS wholesale. */
  sumsText?: string;
}

export interface WrittenFixture {
  dir: string;
  files: Record<string, string>;
  manifestText: string;
  sums: string;
}

export const DEFAULT_FILES: Record<string, string> = {
  "infraweaver-evidence.json": '{"controls":[]}\n',
  "report.md": "# Report\n",
};

/** A fresh temporary directory, removed by `cleanup()`. */
export function tempDir(): { dir: string; cleanup: () => void } {
  const dir = mkdtempSync(join(tmpdir(), "iw-bundle-"));
  return { dir, cleanup: () => rmSync(dir, { recursive: true, force: true }) };
}

/** Writes a bundle into `dir` (which exists) and returns what was written. */
export function writeBundle(dir: string, options: WriteOptions = {}): WrittenFixture {
  const files = options.files ?? DEFAULT_FILES;
  const manifest: Record<string, unknown> = {
    schema: "infraweaver/evidence-manifest/v1",
    kind: "review",
    repository: REPOSITORY,
    run_id: "11111111-2222-4333-8444-555555555555",
    workflow_run_id: WORKFLOW_RUN_ID,
    commit: COMMIT,
    created_at: "2026-11-28T10:00:00.000Z",
    files: Object.entries(files).map(([name, content]) => ({
      name,
      role: name.endsWith(".md") ? "document" : "evidence",
      bytes: Buffer.byteLength(content),
    })),
    ...options.manifest,
  };
  for (const key of Object.keys(manifest)) if (manifest[key] === undefined) delete manifest[key];
  const manifestText = options.manifestText ?? `${JSON.stringify(manifest, null, 2)}\n`;

  const listed: Array<[string, string]> = [...Object.entries(files)];
  if (!options.omitManifestFromSums) listed.push(["manifest.json", manifestText]);
  listed.sort(([a], [b]) => a.localeCompare(b));
  const sums = options.sumsText ?? listed.map(([name, content]) => `${sha256(content)}  ${name}\n`).join("");

  for (const [name, content] of Object.entries(files)) writeFileSync(join(dir, name), content);
  writeFileSync(join(dir, "manifest.json"), manifestText);
  writeFileSync(join(dir, "SHA256SUMS"), sums);
  // What the stand-in verifier is handed; a real bundle's content is tested in sigstoreVerify.test.ts.
  writeFileSync(join(dir, "SHA256SUMS.sigstore.json"), `${JSON.stringify({ mediaType: "stand-in" })}\n`);
  return { dir, files, manifestText, sums };
}

/** A sub-directory of `dir`. */
export function subdir(dir: string, name: string): string {
  const path = join(dir, name);
  mkdirSync(path);
  return path;
}
