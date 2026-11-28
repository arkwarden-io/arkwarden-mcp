/**
 * `verifyEvidenceBundle` over bundles written to a temporary directory. The Sigstore signature is a
 * stand-in that says what a certificate issued to a given run would say (the real cryptography is in
 * sigstoreVerify.test.ts), so every rule AROUND the signature runs here with whatever manifest and
 * certificate the test crafts: repository, workflow and ref, commit and run, the manifest, and the
 * files on disk, down to a link or a `..` in a place a path could be built from.
 */
import assert from "node:assert/strict";
import { chmodSync, mkdirSync, readFileSync, renameSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { afterEach, beforeEach, describe, it } from "node:test";
import { BundleDirectoryError } from "../src/evidence/bundleDir.ts";
import { type BundleVerification, verifyEvidenceBundle } from "../src/evidence/verifyBundle.ts";
import {
  acceptingVerifier,
  COMMIT,
  DEFAULT_FILES,
  REPOSITORY,
  sha256,
  signerFacts,
  subdir,
  tempDir,
  WORKFLOW_FILE,
  writeBundle,
} from "./bundleFixture.ts";

let tmp: ReturnType<typeof tempDir>;
beforeEach(() => {
  tmp = tempDir();
});
afterEach(() => tmp.cleanup());

const expected = { repository: REPOSITORY };
const check = (
  options: { expected?: Parameters<typeof verifyEvidenceBundle>[1]; verifier?: ReturnType<typeof acceptingVerifier> } = {},
): Promise<BundleVerification> =>
  verifyEvidenceBundle(tmp.dir, options.expected ?? expected, {
    verifySignature: options.verifier ?? acceptingVerifier(),
  });

describe("a good bundle", () => {
  it("verifies, and the signature is checked over the exact bytes of SHA256SUMS", async () => {
    const written = writeBundle(tmp.dir);
    const verifier = acceptingVerifier();
    const result = await check({ verifier });
    assert.deepEqual(result.issues, []);
    assert.equal(result.verified, true);
    assert.equal(result.signatureValid, true);
    assert.equal(result.identityMatches, true);
    assert.equal(result.certificateBound, true);
    assert.equal(result.manifest?.commit, COMMIT);
    assert.equal(result.manifest?.workflowRunId, "4242");
    assert.equal(result.manifest?.files, 2);
    assert.deepEqual(result.files, {
      listed: 3,
      matching: 3,
      missing: [],
      extra: [],
      changed: [],
      wrongSize: [],
      unsafe: [],
    });
    assert.equal(result.identity, `https://github.com/${REPOSITORY}/${WORKFLOW_FILE}@refs/heads/main`);
    assert.equal(result.logIndex, 123456);
    assert.equal(verifier.calls.length, 1);
    assert.equal(verifier.calls[0]!.sums.toString("utf8"), written.sums);
  });

  it("matches the repository without regard to case, as GitHub does", async () => {
    writeBundle(tmp.dir);
    assert.equal((await check({ expected: { repository: "ACME/Core" } })).verified, true);
  });

  it("accepts the expected workflow file and ref, exactly", async () => {
    writeBundle(tmp.dir);
    const result = await check({
      expected: { repository: REPOSITORY, workflow: WORKFLOW_FILE, ref: "refs/heads/main" },
    });
    assert.equal(result.verified, true);
  });

  it("reads the binary-mode sums form and an empty-ish file list", async () => {
    const written = writeBundle(tmp.dir, { files: { "a.json": "{}\n" } });
    const sums = written.sums.replace("  a.json", " *a.json");
    writeFileSync(join(tmp.dir, "SHA256SUMS"), sums);
    assert.equal((await check()).verified, true);
  });
});

describe("who signed", () => {
  it("refuses a signature from another repository, and a prefix of the expected one", async () => {
    writeBundle(tmp.dir);
    for (const other of ["acme/core-secrets", "acme/cor", "acme-evil/core", "evil/acme/core"]) {
      const verifier = acceptingVerifier(
        signerFacts({ identity: `https://github.com/${other}/${WORKFLOW_FILE}@refs/heads/main` }),
      );
      const result = await check({ verifier });
      assert.equal(result.verified, false, other);
      assert.equal(result.identityMatches, false, other);
      assert.equal(result.signatureValid, true, "the signature itself was valid");
    }
  });

  it("refuses an expected repository that is only a prefix of the signer's", async () => {
    writeBundle(tmp.dir);
    const verifier = acceptingVerifier(
      signerFacts({ identity: `https://github.com/acme/core-secrets/${WORKFLOW_FILE}@refs/heads/main` }),
    );
    const result = await check({ verifier, expected: { repository: "acme/core" } });
    assert.equal(result.identityMatches, false);
    assert.match(result.issues.join(" "), /belongs to acme\/core-secrets, not acme\/core/);
  });

  it("refuses another workflow file, and another ref, when they are pinned", async () => {
    writeBundle(tmp.dir);
    const pinned = { repository: REPOSITORY, workflow: WORKFLOW_FILE, ref: "refs/heads/main" };
    const otherWorkflow = acceptingVerifier(
      signerFacts({ identity: `https://github.com/${REPOSITORY}/.github/workflows/pr.yml@refs/heads/main` }),
    );
    const a = await check({ verifier: otherWorkflow, expected: pinned });
    assert.equal(a.verified, false);
    assert.match(a.issues.join(" "), /signing workflow is \.github\/workflows\/pr\.yml/);

    const pullRequest = acceptingVerifier(
      signerFacts({
        identity: `https://github.com/${REPOSITORY}/${WORKFLOW_FILE}@refs/pull/7/merge`,
        binding: { sourceRef: "refs/pull/7/merge" },
      }),
    );
    const b = await check({ verifier: pullRequest, expected: pinned });
    assert.equal(b.verified, false);
    assert.match(b.issues.join(" "), /ran on refs\/pull\/7\/merge, not refs\/heads\/main/);

    // a workflow that is a prefix of the pinned one is not it either
    const longer = acceptingVerifier(
      signerFacts({ identity: `https://github.com/${REPOSITORY}/.github/workflows/infraweaver.yml.yml@refs/heads/main` }),
    );
    assert.equal((await check({ verifier: longer, expected: pinned })).verified, false);
  });

  it("holds the ref alone when no workflow is pinned", async () => {
    writeBundle(tmp.dir);
    const onTag = acceptingVerifier(
      signerFacts({
        identity: `https://github.com/${REPOSITORY}/${WORKFLOW_FILE}@refs/tags/v1`,
        binding: { sourceRef: "refs/tags/v1" },
      }),
    );
    const refused = await check({ verifier: onTag, expected: { repository: REPOSITORY, ref: "refs/heads/main" } });
    assert.equal(refused.verified, false);
    assert.equal(refused.identityMatches, false);
    const allowed = await check({ verifier: onTag, expected: { repository: REPOSITORY, ref: "refs/tags/v1" } });
    assert.equal(allowed.verified, true);
  });

  it("refuses a certificate not issued for GitHub Actions or not a workflow identity", async () => {
    writeBundle(tmp.dir);
    const issuer = await check({ verifier: acceptingVerifier(signerFacts({ issuer: "https://accounts.google.com" })) });
    assert.equal(issuer.verified, false);
    assert.match(issuer.issues.join(" "), /not issued for GitHub Actions/);
    const email = await check({ verifier: acceptingVerifier(signerFacts({ identity: "someone@example.com" })) });
    assert.equal(email.verified, false);
    assert.match(email.issues.join(" "), /not a GitHub Actions workflow/);
  });

  it("refuses a manifest that is for another repository than the one expected", async () => {
    writeBundle(tmp.dir, { manifest: { repository: "acme/other" } });
    const result = await check();
    assert.equal(result.verified, false);
    assert.equal(result.manifest, null);
    assert.match(result.issues.join(" "), /manifest is for acme\/other, not acme\/core/);
  });
});

describe("the certificate was issued to THIS run", () => {
  it("refuses a certificate issued for another commit than the manifest's", async () => {
    writeBundle(tmp.dir);
    const other = "f".repeat(40);
    const result = await check({ verifier: acceptingVerifier(signerFacts({ binding: { sourceDigest: other } })) });
    assert.equal(result.verified, false);
    assert.equal(result.certificateBound, false);
    assert.equal(result.identityMatches, true);
    assert.match(result.issues.join(" "), new RegExp(`commit ${other}, but the manifest says ${COMMIT}`));
  });

  it("refuses a crafted manifest that names another commit than the certificate's", async () => {
    // A signature replayed under a manifest of another commit: the sums and the manifest are consistent.
    writeBundle(tmp.dir, { manifest: { commit: "a".repeat(40) } });
    const result = await check();
    assert.equal(result.verified, false);
    assert.equal(result.certificateBound, false);
    assert.match(result.issues.join(" "), /manifest says a{40}/);
  });

  it("refuses a certificate issued for another workflow run than the manifest's", async () => {
    writeBundle(tmp.dir, { manifest: { workflow_run_id: "9999" } });
    const result = await check();
    assert.equal(result.verified, false);
    assert.equal(result.certificateBound, false);
    assert.match(result.issues.join(" "), /not workflow run 9999/);
  });

  it("compares the run id exactly, not as a prefix of the certificate's", async () => {
    writeBundle(tmp.dir, { manifest: { workflow_run_id: "424" } });
    assert.equal((await check()).certificateBound, false);
    const longer = acceptingVerifier(
      signerFacts({ binding: { runInvocationUri: `https://github.com/${REPOSITORY}/actions/runs/42421/attempts/1` } }),
    );
    writeBundle(tmp.dir);
    assert.equal((await check({ verifier: longer })).certificateBound, false);
  });

  it("refuses a run invocation in another repository, and a certificate for another repository", async () => {
    writeBundle(tmp.dir);
    const otherRun = acceptingVerifier(
      signerFacts({ binding: { runInvocationUri: "https://github.com/evil/core/actions/runs/4242/attempts/1" } }),
    );
    assert.equal((await check({ verifier: otherRun })).certificateBound, false);
    const otherRepo = acceptingVerifier(signerFacts({ binding: { sourceRepositoryUri: "https://github.com/acme/core-secrets" } }));
    assert.equal((await check({ verifier: otherRepo })).certificateBound, false);
  });

  it("refuses a certificate that does not say which repository, commit and run it was issued for", async () => {
    writeBundle(tmp.dir);
    for (const claim of ["sourceRepositoryUri", "sourceDigest", "runInvocationUri"] as const) {
      const verifier = acceptingVerifier(signerFacts({ binding: { [claim]: null } }));
      const result = await check({ verifier });
      assert.equal(result.verified, false, claim);
      assert.match(result.issues.join(" "), /does not say which repository, commit and run/, claim);
    }
  });

  it("holds the certificate's trigger ref to the one asked for, when it carries one", async () => {
    writeBundle(tmp.dir);
    const verifier = acceptingVerifier(signerFacts({ binding: { sourceRef: "refs/heads/feature" } }));
    const result = await check({
      verifier,
      expected: { repository: REPOSITORY, workflow: WORKFLOW_FILE, ref: "refs/heads/main" },
    });
    assert.equal(result.certificateBound, false);
    assert.match(result.issues.join(" "), /issued for refs\/heads\/feature, not refs\/heads\/main/);
  });
});

describe("the files", () => {
  it("reports a tampered file as changed", async () => {
    writeBundle(tmp.dir);
    writeFileSync(join(tmp.dir, "report.md"), "# Report, edited\n");
    const result = await check();
    assert.equal(result.verified, false);
    assert.deepEqual(result.files.changed, ["report.md"]);
    assert.equal(result.files.matching, 2);
    assert.match(result.issues.join(" "), /do not match the signed digest/);
  });

  it("reports a tampered manifest, which the sums cover", async () => {
    writeBundle(tmp.dir);
    const path = join(tmp.dir, "manifest.json");
    writeFileSync(path, readFileSync(path, "utf8").replace("review", "import"));
    const result = await check();
    assert.equal(result.verified, false);
    assert.deepEqual(result.files.changed, ["manifest.json"]);
    assert.match(result.issues.join(" "), /manifest\.json is not the manifest SHA256SUMS lists/);
  });

  it("reports a listed file that is missing", async () => {
    writeBundle(tmp.dir);
    rmSync(join(tmp.dir, "report.md"));
    const result = await check();
    assert.equal(result.verified, false);
    assert.deepEqual(result.files.missing, ["report.md"]);
    assert.equal(result.files.matching, 2);
  });

  it("reports a file the sums do not list as extra, SHA256SUMS and its signature aside", async () => {
    writeBundle(tmp.dir);
    writeFileSync(join(tmp.dir, "injected.json"), "{}");
    const result = await check();
    assert.equal(result.verified, false);
    assert.deepEqual(result.files.extra, ["injected.json"]);
    assert.match(result.issues.join(" "), /not listed in SHA256SUMS/);
  });

  it("reports a file whose size is not the manifest's, even when the digest is the signed one", async () => {
    const files = { "a.json": "12345" };
    writeBundle(tmp.dir, {
      files,
      manifest: { files: [{ name: "a.json", role: "evidence", bytes: 4 }] },
    });
    const result = await check();
    assert.equal(result.verified, false);
    assert.deepEqual(result.files.wrongSize, ["a.json"]);
    assert.deepEqual(result.files.changed, []);
  });

  it("refuses a manifest that lists a file the sums do not, and the reverse", async () => {
    writeBundle(tmp.dir, {
      manifest: {
        files: [
          ...Object.keys(DEFAULT_FILES).map((name) => ({ name, role: "evidence", bytes: DEFAULT_FILES[name]!.length })),
          { name: "ghost.json", role: "evidence", bytes: 2 },
        ],
      },
    });
    const more = await check();
    assert.equal(more.verified, false);
    assert.match(more.issues.join(" "), /manifest's files are not the files SHA256SUMS lists/);

    writeBundle(tmp.dir, {
      manifest: { files: [{ name: "report.md", role: "document", bytes: DEFAULT_FILES["report.md"]!.length }] },
    });
    assert.match((await check()).issues.join(" "), /manifest's files are not the files SHA256SUMS lists/);
  });

  it("refuses a manifest file entry that claims a role the bundle keeps for itself", async () => {
    for (const role of ["manifest", "sums", "signature"]) {
      writeBundle(tmp.dir, {
        manifest: {
          files: Object.entries(DEFAULT_FILES).map(([name, content]) => ({ name, role, bytes: content.length })),
        },
      });
      const result = await check();
      assert.equal(result.verified, false, role);
      assert.match(result.issues.join(" "), /not an infraweaver\/evidence-manifest\/v1 document \(files\.0\.role\)/, role);
    }
  });

  it("refuses a manifest with an unknown field, another schema, a short commit or a missing field", async () => {
    for (const manifest of [
      { extra: true },
      { schema: "infraweaver/evidence-manifest/v2" },
      { commit: "abc123" },
      { workflow_run_id: "12ab" },
      { kind: "audit" },
      { created_at: "yesterday" },
      { run_id: undefined },
    ]) {
      writeBundle(tmp.dir, { manifest });
      const result = await check();
      assert.equal(result.verified, false, JSON.stringify(manifest));
      assert.equal(result.manifest, null);
      assert.match(result.issues.join(" "), /not an infraweaver\/evidence-manifest\/v1 document/);
    }
  });

  it("refuses a manifest that is not JSON, or that lists itself", async () => {
    writeBundle(tmp.dir, { manifestText: "not json\n" });
    assert.match((await check()).issues.join(" "), /manifest is not valid JSON/);
    writeBundle(tmp.dir, {
      manifest: { files: [{ name: "manifest.json", role: "evidence", bytes: 1 }] },
    });
    assert.match((await check()).issues.join(" "), /must not list manifest\.json itself/);
  });

  it("refuses sums that do not list the manifest, so that the signature would not cover it", async () => {
    writeBundle(tmp.dir, { omitManifestFromSums: true });
    const result = await check();
    assert.equal(result.verified, false);
    assert.match(result.issues.join(" "), /SHA256SUMS does not list manifest\.json/);
    assert.deepEqual(result.files.extra, ["manifest.json"]);
  });

  it("refuses malformed sums: no trailing newline, CRLF, blank line, duplicate, uppercase name clash", async () => {
    const good = `${sha256("x")}  a.json\n`;
    const cases: Array<[string, RegExp]> = [
      [good.slice(0, -1), /must end with a newline/],
      [good.replace("\n", "\r\n"), /not printable ASCII/],
      [`${good}\n`, /line 2 is not/],
      [`${good}${good}`, /more than once/],
      [`${good}${sha256("y")}  A.json\n`, /more than once/],
      [`${sha256("x")} a.json\n`, /line 1 is not/],
      ["", /is empty/],
      [`${sha256("x")}  sub/a.json\n`, /not a bare, allowed file name/],
      [`${sha256("x")}  ../a.json\n`, /not a bare, allowed file name/],
      [`${sha256("x")}  SHA256SUMS\n`, /not a bare, allowed file name/],
      [`${sha256("x")}  SHA256SUMS.sigstore.json\n`, /not a bare, allowed file name/],
    ];
    for (const [sumsText, pattern] of cases) {
      writeBundle(tmp.dir, { sumsText });
      const result = await check();
      assert.equal(result.verified, false, JSON.stringify(sumsText));
      assert.match(result.issues.join(" "), pattern, JSON.stringify(sumsText));
    }
  });

  it("refuses sums that list more files than any bundle holds", async () => {
    const lines = Array.from({ length: 201 }, (_, i) => `${sha256(String(i))}  f${i}.json\n`).join("");
    writeBundle(tmp.dir, { sumsText: lines });
    assert.match((await check()).issues.join(" "), /more than 200 files/);
  });

  it("names every kind of fault at once, and none of it counts without the signature", async () => {
    writeBundle(tmp.dir);
    writeFileSync(join(tmp.dir, "report.md"), "changed");
    writeFileSync(join(tmp.dir, "extra.json"), "{}");
    const failing = async () => ({ ok: false as const, reason: "Sigstore verification failed: bad" });
    const result = await verifyEvidenceBundle(tmp.dir, expected, { verifySignature: failing });
    assert.equal(result.verified, false);
    assert.equal(result.signatureValid, false);
    assert.equal(result.identity, null);
    assert.equal(result.certificate, null);
    assert.equal(result.logIndex, null);
    assert.deepEqual(result.files.changed, ["report.md"]);
    assert.deepEqual(result.files.extra, ["extra.json"]);
    assert.ok(result.issues.includes("Sigstore verification failed: bad"));
  });
});

describe("paths stay inside the directory", () => {
  it("never reads a listed name that is a path: traversal, absolute, nested", async () => {
    const outside = tempDir();
    try {
      writeFileSync(join(outside.dir, "secret.json"), "TOP SECRET");
      for (const name of [`../${outside.dir.split("/").pop()}/secret.json`, `${outside.dir}/secret.json`, "sub/a.json", "..", ".", "a\\b.json"]) {
        writeBundle(tmp.dir, { sumsText: `${sha256("TOP SECRET")}  ${name}\n` });
        const result = await check();
        assert.equal(result.verified, false, name);
        assert.match(result.issues.join(" "), /not a bare, allowed file name/, name);
        assert.equal(result.files.matching, 0, name);
        assert.deepEqual(result.files.changed, [], name);
      }
    } finally {
      outside.cleanup();
    }
  });

  it("does not open a symbolic link, to a file inside or outside the directory", async () => {
    const outside = tempDir();
    try {
      const secret = join(outside.dir, "secret.json");
      writeFileSync(secret, DEFAULT_FILES["report.md"]!);
      writeBundle(tmp.dir);
      // report.md is replaced by a link to a file with the very content that was signed
      rmSync(join(tmp.dir, "report.md"));
      symlinkSync(secret, join(tmp.dir, "report.md"));
      const result = await check();
      assert.equal(result.verified, false);
      assert.deepEqual(result.files.unsafe, ["report.md"]);
      assert.equal(result.files.matching, 2, "the linked file was not read as the signed one");
      assert.match(result.issues.join(" "), /links, sub-directories or special files/);

      // a link nobody listed is unsafe, not merely extra
      symlinkSync(secret, join(tmp.dir, "extra-link.json"));
      const again = await check();
      assert.ok(again.files.unsafe.includes("extra-link.json"));
      assert.deepEqual(again.files.extra, []);
    } finally {
      outside.cleanup();
    }
  });

  it("does not follow a link standing in for SHA256SUMS, the signature or the manifest", async () => {
    for (const name of ["SHA256SUMS", "SHA256SUMS.sigstore.json", "manifest.json"]) {
      writeBundle(tmp.dir);
      renameSync(join(tmp.dir, name), join(tmp.dir, "real-copy"));
      symlinkSync(join(tmp.dir, "real-copy"), join(tmp.dir, name));
      const verifier = acceptingVerifier();
      const result = await check({ verifier });
      assert.equal(result.verified, false, name);
      assert.ok(result.files.unsafe.includes(name), name);
      assert.match(result.issues.join(" "), new RegExp(`${name.replaceAll(".", "\\.")} could not be read: not a regular file`), name);
      if (name !== "manifest.json") assert.equal(verifier.calls.length, 0, `${name} was never handed to the verifier`);
      rmSync(join(tmp.dir, name));
      rmSync(join(tmp.dir, "real-copy"));
    }
  });

  it("does not descend into a sub-directory, even one named like a listed file", async () => {
    writeBundle(tmp.dir);
    rmSync(join(tmp.dir, "report.md"));
    const inner = subdir(tmp.dir, "report.md");
    writeFileSync(join(inner, "x"), "x");
    const result = await check();
    assert.equal(result.verified, false);
    assert.deepEqual(result.files.unsafe, ["report.md"]);
    assert.deepEqual(result.files.missing, []);
  });

  it("refuses a directory that is a link, is not a directory, does not exist, or names '..'", async () => {
    writeBundle(tmp.dir);
    const holder = tempDir();
    try {
      const link = join(holder.dir, "link");
      symlinkSync(tmp.dir, link);
      await assert.rejects(verifyEvidenceBundle(link, expected), BundleDirectoryError);
      await assert.rejects(verifyEvidenceBundle(link, expected), /symbolic link/);
      await assert.rejects(verifyEvidenceBundle(join(tmp.dir, "SHA256SUMS"), expected), /not a directory/);
      await assert.rejects(verifyEvidenceBundle(join(tmp.dir, "nope"), expected), /could not be read: ENOENT/);
      await assert.rejects(verifyEvidenceBundle(`${tmp.dir}/sub/../`, expected), /'\.\.' segment/);
      await assert.rejects(verifyEvidenceBundle("..", expected), /'\.\.' segment/);
      await assert.rejects(verifyEvidenceBundle("", expected), /empty/);
      await assert.rejects(verifyEvidenceBundle("a\0b", expected), /NUL/);
    } finally {
      holder.cleanup();
    }
  });

  it("refuses a directory with more entries than any bundle holds", async () => {
    for (let i = 0; i < 1001; i++) writeFileSync(join(tmp.dir, `f${i}`), "");
    await assert.rejects(verifyEvidenceBundle(tmp.dir, expected), /more than 1000 entries/);
  });

  it("reports an unreadable listed file instead of throwing", async (t) => {
    if (process.getuid?.() === 0) return t.skip("root reads everything");
    writeBundle(tmp.dir);
    chmodSync(join(tmp.dir, "report.md"), 0o000);
    const result = await check();
    assert.equal(result.verified, false);
    assert.deepEqual(result.files.unsafe, ["report.md"]);
    assert.match(result.issues.join(" "), /report\.md could not be read: unreadable \(EACCES\)/);
  });

  it("does not read a file over the size cap", async () => {
    writeBundle(tmp.dir);
    const big = Buffer.alloc(25 * 1024 * 1024 + 1);
    writeFileSync(join(tmp.dir, "report.md"), big);
    const result = await check();
    assert.equal(result.verified, false);
    assert.deepEqual(result.files.unsafe, ["report.md"]);
    assert.match(result.issues.join(" "), /over 26214400 bytes/);
  });

  it("does not read SHA256SUMS or the manifest past their cap", async () => {
    writeBundle(tmp.dir);
    writeFileSync(join(tmp.dir, "SHA256SUMS"), Buffer.alloc(2_000_001, "a"));
    const result = await check();
    assert.equal(result.verified, false);
    assert.match(result.issues.join(" "), /SHA256SUMS could not be read: over 2000000 bytes/);
  });
});

describe("a directory that is not a bundle", () => {
  it("says what is missing from an empty directory", async () => {
    mkdirSync(join(tmp.dir, "empty"));
    const result = await verifyEvidenceBundle(join(tmp.dir, "empty"), expected, {
      verifySignature: acceptingVerifier(),
    });
    assert.equal(result.verified, false);
    assert.equal(result.signatureValid, false);
    assert.match(result.issues.join(" "), /SHA256SUMS is not in the directory/);
    assert.match(result.issues.join(" "), /SHA256SUMS\.sigstore\.json is not in the directory/);
  });

  it("refuses a signature file that is not JSON without calling the verifier", async () => {
    writeBundle(tmp.dir);
    writeFileSync(join(tmp.dir, "SHA256SUMS.sigstore.json"), "{nope");
    const verifier = acceptingVerifier();
    const result = await check({ verifier });
    assert.equal(result.verified, false);
    assert.match(result.issues.join(" "), /SHA256SUMS\.sigstore\.json is not JSON/);
    assert.equal(verifier.calls.length, 0);
  });

  it("cleans names and notes it passes on: control and invisible characters never reach the agent", async () => {
    writeBundle(tmp.dir);
    writeFileSync(join(tmp.dir, "evil‮\n.json"), "{}");
    const result = await check();
    const shown = result.files.extra[0]!;
    assert.ok(!/[‮\n]/.test(shown), JSON.stringify(shown));
  });

  it("bounds the lists it reports", async () => {
    writeBundle(tmp.dir);
    for (let i = 0; i < 80; i++) writeFileSync(join(tmp.dir, `extra${i}.json`), "{}");
    const result = await check();
    assert.equal(result.files.extra.length, 50);
    assert.match(result.issues.join(" "), /80 file\(s\) are not listed/);
  });
});
