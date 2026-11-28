/**
 * The pure rules of a signed evidence bundle, and the one function that opens a file of it. What
 * `verifyBundle.test.ts` reaches through a whole directory is pinned here one rule at a time, with the
 * edges a directory cannot be made to have (a name that is a path, a manifest past the size caps).
 */
import assert from "node:assert/strict";
import { rmSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { describe, it } from "node:test";
import { listBundleDirectory, readBundleFile } from "../src/evidence/bundleDir.ts";
import {
  checkCertificateBinding,
  checkManifestAgainstSums,
  isEvidenceFileName,
  parseManifest,
  parseSha256Sums,
  sha256Hex,
} from "../src/evidence/signedBundle.ts";
import { COMMIT, sha256, signerFacts, tempDir } from "./bundleFixture.ts";

const manifestOf = (over: Record<string, unknown> = {}) =>
  JSON.stringify({
    schema: "infraweaver/evidence-manifest/v1",
    kind: "import",
    repository: "acme/core",
    run_id: "run-1",
    workflow_run_id: "7",
    commit: COMMIT,
    created_at: "2026-11-28T10:00:00Z",
    files: [{ name: "a.json", role: "evidence", bytes: 2 }],
    ...over,
  });

describe("file names", () => {
  it("allows a bare name and refuses paths, dots and the bundle's own files, whatever the case", () => {
    for (const name of ["a.json", "A-b_c.1.md", "x".repeat(128)]) assert.equal(isEvidenceFileName(name), true, name);
    for (const name of ["", ".hidden", "../a", "a/b", "a\\b", "a..b", "-a", "x".repeat(129), "SHA256SUMS", "sha256sums", "SHA256SUMS.sigstore.json", "Sha256Sums.Sigstore.JSON", "a b", "é.json"]) {
      assert.equal(isEvidenceFileName(name), false, JSON.stringify(name));
    }
  });
});

describe("parseManifest", () => {
  it("reads a valid manifest, of either kind", () => {
    for (const kind of ["import", "review"]) {
      const parsed = parseManifest(manifestOf({ kind }));
      assert.equal(parsed.ok, true, kind);
    }
    assert.equal(parseManifest(manifestOf({ commit: "a".repeat(64) })).ok, true, "a sha-256 commit");
    assert.equal(parseManifest(manifestOf({ created_at: "2026-11-28T10:00:00.123+01:00" })).ok, true);
  });

  it("refuses a file over the cap and a bundle over the total cap", () => {
    const big = parseManifest(manifestOf({ files: [{ name: "a.json", role: "evidence", bytes: 25 * 1024 * 1024 + 1 }] }));
    assert.deepEqual(big, { ok: false, reason: "A file is over 26214400 bytes" });
    const files = Array.from({ length: 9 }, (_, i) => ({ name: `f${i}.json`, role: "evidence", bytes: 25 * 1024 * 1024 }));
    const total = parseManifest(manifestOf({ files }));
    assert.equal(total.ok, false);
    assert.match((total as { reason: string }).reason, /bundle is over 209715200 bytes/);
  });

  it("refuses a negative or fractional size, a bad role and a reserved or path name", () => {
    for (const file of [
      { name: "a.json", role: "evidence", bytes: -1 },
      { name: "a.json", role: "evidence", bytes: 1.5 },
      { name: "a.json", role: "Evidence", bytes: 1 },
      { name: "a.json", role: "", bytes: 1 },
      { name: "../a.json", role: "evidence", bytes: 1 },
      { name: "SHA256SUMS", role: "evidence", bytes: 1 },
      { name: "a.json", role: "evidence", bytes: 1, extra: 1 },
    ]) {
      assert.equal(parseManifest(manifestOf({ files: [file] })).ok, false, JSON.stringify(file));
    }
    assert.equal(parseManifest(manifestOf({ files: [{ name: "Manifest.JSON", role: "evidence", bytes: 1 }] })).ok, false);
  });

  it("refuses text that is not an object", () => {
    for (const text of ["", "[]", "null", "7", '"x"']) assert.equal(parseManifest(text).ok, false, text);
  });
});

describe("parseSha256Sums", () => {
  it("reads sha256sum's two forms and lower-cases the digest", () => {
    const upper = "A".repeat(64);
    const parsed = parseSha256Sums(`${upper}  a.json\n${"b".repeat(64)} *b.md\n`);
    assert.deepEqual(parsed, {
      ok: true,
      entries: [
        { name: "a.json", sha256: "a".repeat(64) },
        { name: "b.md", sha256: "b".repeat(64) },
      ],
    });
  });
});

describe("checkManifestAgainstSums", () => {
  const manifestText = manifestOf();
  const parsed = parseManifest(manifestText) as { ok: true; manifest: Parameters<typeof checkManifestAgainstSums>[0] };
  const bytes = Buffer.from(manifestText);
  const good = [
    { name: "a.json", sha256: sha256("{}") },
    { name: "manifest.json", sha256: sha256Hex(bytes) },
  ];

  it("accepts the manifest the sums list, with the files they list", () => {
    assert.deepEqual(checkManifestAgainstSums(parsed.manifest, bytes, good), { ok: true });
  });

  it("refuses sums without the manifest, with another manifest, or with other files", () => {
    assert.equal(checkManifestAgainstSums(parsed.manifest, bytes, [good[0]!]).ok, false);
    assert.equal(checkManifestAgainstSums(parsed.manifest, Buffer.from(`${manifestText} `), good).ok, false);
    assert.equal(checkManifestAgainstSums(parsed.manifest, bytes, [...good, { name: "b.json", sha256: sha256("") }]).ok, false);
    assert.equal(checkManifestAgainstSums(parsed.manifest, bytes, [{ name: "z.json", sha256: sha256("") }, good[1]!]).ok, false);
    const twice = { ...parsed.manifest, files: [parsed.manifest.files[0]!, parsed.manifest.files[0]!] };
    assert.equal(checkManifestAgainstSums(twice, bytes, good).ok, false, "a file named twice");
  });
});

describe("checkCertificateBinding", () => {
  const expected = { repository: "acme/core", commit: COMMIT, workflowRunId: "4242" };
  it("accepts a certificate issued for the repository, commit and run, whatever the case of hex and repository", () => {
    assert.deepEqual(checkCertificateBinding(signerFacts().binding, expected), { ok: true });
    assert.deepEqual(
      checkCertificateBinding(signerFacts({ binding: { sourceDigest: COMMIT.toUpperCase() } }).binding, { ...expected, repository: "ACME/core" }),
      { ok: true },
    );
  });

  it("refuses a run invocation that is not a run URL, or whose attempt is missing", () => {
    for (const runInvocationUri of [
      "https://github.com/acme/core/actions/runs/4242",
      "https://github.com/acme/core/actions/runs/4242/attempts/",
      "https://github.com/acme/core/actions/runs/4242/attempts/1/extra",
      "http://github.com/acme/core/actions/runs/4242/attempts/1",
      "https://example.com/acme/core/actions/runs/4242/attempts/1",
    ]) {
      assert.equal(checkCertificateBinding(signerFacts({ binding: { runInvocationUri } }).binding, expected).ok, false, runInvocationUri);
    }
  });

  it("does not hold a ref nobody asked for, and tolerates a certificate with no ref claim", () => {
    const other = signerFacts({ binding: { sourceRef: "refs/heads/dev" } }).binding;
    assert.equal(checkCertificateBinding(other, expected).ok, true);
    assert.equal(checkCertificateBinding(signerFacts({ binding: { sourceRef: null } }).binding, { ...expected, ref: "refs/heads/main" }).ok, true);
  });
});

describe("readBundleFile", () => {
  it("reads a file inside the directory once, hashing it, and refuses a name that is a path", async () => {
    const tmp = tempDir();
    try {
      writeFileSync(join(tmp.dir, "a.json"), "hello");
      const listing = await listBundleDirectory(tmp.dir);
      assert.deepEqual(await readBundleFile(listing, "a.json", 100, false), {
        ok: true,
        sha256: sha256("hello"),
        bytes: 5,
        data: null,
      });
      const kept = await readBundleFile(listing, "a.json", 100, true);
      assert.ok(kept.ok && kept.data?.toString() === "hello");
      assert.deepEqual(await readBundleFile(listing, "a.json", 4, false), { ok: false, reason: "over 4 bytes" });
      for (const name of ["../a.json", "sub/a.json", "/etc/passwd", "a\\b", "..", ".", "a\0"]) {
        assert.deepEqual(await readBundleFile(listing, name, 100, true), { ok: false, reason: "not a bare file name" }, name);
      }
      assert.deepEqual(await readBundleFile(listing, "absent.json", 100, true), { ok: false, reason: "not a regular file" });
    } finally {
      tmp.cleanup();
    }
  });

  it("refuses a file swapped for a link after the directory was listed", async () => {
    const tmp = tempDir();
    try {
      writeFileSync(join(tmp.dir, "a.json"), "hello");
      writeFileSync(join(tmp.dir, "target.json"), "hello");
      const listing = await listBundleDirectory(tmp.dir);
      rmSync(join(tmp.dir, "a.json"));
      symlinkSync(join(tmp.dir, "target.json"), join(tmp.dir, "a.json"));
      const result = await readBundleFile(listing, "a.json", 100, true);
      assert.equal(result.ok, false);
      assert.match((result as { reason: string }).reason, /unreadable \(ELOOP\)/);
    } finally {
      tmp.cleanup();
    }
  });
});
