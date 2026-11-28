/**
 * The Sigstore check of a signed evidence bundle, against the real sigstore-js verifier and a REAL
 * public keyless bundle: the checksums file of a release (anchore/syft v1.57.2) and the
 * `.sigstore.json` its GitHub Actions release workflow signed it with. It is the same shape as the
 * evidence an engine signs (a SHA256SUMS text and a message-signature bundle over its exact bytes).
 * The fixtures are copies of the ones Infraweaver Cloud tests its own verifier with.
 *
 * Nothing here reaches the network: the trusted root is the one shipped inside `@sigstore/tuf`
 * (`forceCache`), read through a throwaway cache directory.
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import * as bundleLib from "@sigstore/bundle";
import * as tufLib from "@sigstore/tuf";
import * as verifyLib from "@sigstore/verify";
import {
  KeylessUnavailableError,
  loadTrustedRoot,
  messageSignatureProblem,
  verifySumsWithSigstore,
} from "../src/evidence/keylessVerify.ts";
import { checkSignerIdentity } from "../src/evidence/signedBundle.ts";
import { verifyEvidenceBundle } from "../src/evidence/verifyBundle.ts";

const fixture = (name: string): Buffer =>
  readFileSync(fileURLToPath(new URL(`./fixtures/evidence/${name}`, import.meta.url)));
const sums = fixture("syft_1.57.2_checksums.txt");
const bundle = JSON.parse(fixture("syft_1.57.2_checksums.txt.sigstore.json").toString("utf8"));
// A real DSSE attestation (SLSA provenance of sigstore-js 3.1.0, signed by its GitHub Actions release
// workflow, with a Rekor entry): the library verifies such a bundle without ever looking at the data.
const dsseBundle = JSON.parse(fixture("sigstore-js_3.1.0_provenance.sigstore.json").toString("utf8"));

const cache = mkdtempSync(join(tmpdir(), "iw-tuf-"));
after(() => rmSync(cache, { recursive: true, force: true }));

/** The real libraries, with a trusted root that is always the shipped one and never a fetch. */
const libs = async () =>
  [
    bundleLib,
    { ...tufLib, getTrustedRoot: (o?: object) => tufLib.getTrustedRoot({ ...o, cachePath: cache, forceCache: true }) },
    verifyLib,
  ] as unknown as Parameters<typeof verifySumsWithSigstore>[2] extends (() => Promise<infer L>) | undefined ? L : never;

const verify = (b: unknown, data: Buffer) => verifySumsWithSigstore(b, data, libs as never);

describe("verifySumsWithSigstore against a real GitHub Actions bundle, offline", () => {
  it("verifies the bundle over the exact bytes and says who signed it, with the GitHub claims", async () => {
    const result = await verify(bundle, sums);
    assert.ok(result.ok, JSON.stringify(result));
    assert.equal(result.issuer, "https://token.actions.githubusercontent.com");
    assert.match(result.identity, /^https:\/\/github\.com\/anchore\/syft\/\.github\/workflows\/[^@]+@refs\/heads\/main$/);
    assert.ok(Number.isSafeInteger(result.logIndex) && result.logIndex > 0);
    assert.deepEqual(result.binding, {
      sourceRepositoryUri: "https://github.com/anchore/syft",
      sourceDigest: "1a72047fd46c72e0a12ee77e24b23d2316753d08",
      sourceRef: "refs/heads/main",
      runInvocationUri: "https://github.com/anchore/syft/actions/runs/43944613936/attempts/1",
    });
    // what the verifier then holds the signer to
    assert.equal(checkSignerIdentity(result, { repository: "anchore/syft" }).ok, true);
    assert.equal(checkSignerIdentity(result, { repository: "anchore/sy" }).ok, false);
    assert.equal(checkSignerIdentity(result, { repository: "anchore/syft", ref: "refs/heads/dev" }).ok, false);
  });

  it("refuses the same bundle over any other bytes", async () => {
    for (const data of [
      Buffer.concat([sums, Buffer.from("\n")]),
      Buffer.from(sums.toString("utf8").replace("a", "b")),
      Buffer.alloc(0),
    ]) {
      const result = await verify(bundle, data);
      assert.equal(result.ok, false);
      assert.match((result as { reason: string }).reason, /different SHA256SUMS/);
    }
  });

  it("refuses a DSSE attestation signed by a GitHub Actions workflow, whatever the data", async () => {
    for (const data of [sums, Buffer.from("forged sums\n"), Buffer.alloc(0)]) {
      const result = await verify(dsseBundle, data);
      assert.equal(result.ok, false);
      assert.match((result as { reason: string }).reason, /DSSE attestation/);
    }
  });

  it("refuses an envelope slipped beside a valid message signature", async () => {
    const both = structuredClone(bundle);
    both.dsseEnvelope = dsseBundle.dsseEnvelope;
    const result = await verify(both, sums);
    assert.equal(result.ok, false);
    assert.match((result as { reason: string }).reason, /DSSE attestation/);
  });

  it("holds the recorded digest to the sha256 of the data, and refuses none or another algorithm", async () => {
    const forged = Buffer.from("forged sums\n");
    const redigested = structuredClone(bundle);
    redigested.messageSignature.messageDigest.digest = createHash("sha256").update(forged).digest("base64");
    // the digest now matches the forged bytes, so the signature (over the real ones) is what fails
    const result = await verify(redigested, forged);
    assert.equal(result.ok, false);
    assert.match((result as { reason: string }).reason, /Sigstore verification failed/);

    const noDigest = structuredClone(bundle);
    delete noDigest.messageSignature.messageDigest;
    assert.match((await verify(noDigest, sums) as { reason: string }).reason, /does not record a SHA-256 digest/);
    const sha512 = structuredClone(bundle);
    sha512.messageSignature.messageDigest.algorithm = "SHA2_512";
    assert.match((await verify(sha512, sums) as { reason: string }).reason, /does not record a SHA-256 digest/);
  });

  it("refuses a bundle with no transparency-log entry, a changed signature and a changed certificate", async () => {
    const without = structuredClone(bundle);
    without.verificationMaterial.tlogEntries = [];
    assert.equal((await verify(without, sums)).ok, false);

    const resigned = structuredClone(bundle);
    const signature = Buffer.from(resigned.messageSignature.signature, "base64");
    signature[signature.length - 1] = (signature[signature.length - 1] ?? 0) ^ 1;
    resigned.messageSignature.signature = signature.toString("base64");
    assert.equal((await verify(resigned, sums)).ok, false);

    const recert = structuredClone(bundle);
    const raw = Buffer.from(recert.verificationMaterial.certificate.rawBytes, "base64");
    raw[raw.length - 5] = (raw[raw.length - 5] ?? 0) ^ 1;
    recert.verificationMaterial.certificate.rawBytes = raw.toString("base64");
    assert.equal((await verify(recert, sums)).ok, false);
  });

  it("answers a bundle that is not one as a refusal, never by throwing", async () => {
    for (const junk of [{}, [], "text", null, 7, { mediaType: "application/vnd.dev.sigstore.bundle.v0.3+json" }]) {
      const result = await verify(junk, sums);
      assert.equal(result.ok, false, JSON.stringify(junk));
    }
    const notACertificate = structuredClone(bundle);
    notACertificate.verificationMaterial.certificate.rawBytes = Buffer.from("not a certificate").toString("base64");
    assert.equal((await verify(notACertificate, sums)).ok, false);
  });

  it("refuses a bundle that is not the v0.3 format", async () => {
    const old = structuredClone(bundle);
    old.mediaType = "application/vnd.dev.sigstore.bundle+json;version=0.2";
    assert.match((await verify(old, sums) as { reason: string }).reason, /not the v0\.3 format/);
    const legacy = structuredClone(bundle);
    legacy.mediaType = "application/vnd.dev.sigstore.bundle+json;version=0.3";
    assert.equal(messageSignatureProblem(legacy, sums), null);
    const noMedia = structuredClone(bundle);
    delete noMedia.mediaType;
    assert.match(messageSignatureProblem(noMedia, sums) ?? "", /not the v0\.3 format \(undefined\)/);
    const noMessage = structuredClone(bundle);
    delete noMessage.messageSignature;
    assert.match(messageSignatureProblem(noMessage, sums) ?? "", /no messageSignature/);
  });

  it("refuses a certificate whose issuer is not GitHub Actions' by pinning the issuer to it", async () => {
    // the release bundle's issuer is GitHub, so it passes; the policy the verifier applies is the issuer pin
    const seen: unknown[] = [];
    const spy = {
      ...verifyLib,
      Verifier: class extends verifyLib.Verifier {
        override verify(entity: never, policy?: never) {
          seen.push(policy);
          return super.verify(entity, policy);
        }
      },
    };
    const result = await verifySumsWithSigstore(
      bundle,
      sums,
      async () =>
        [
          bundleLib,
          { ...tufLib, getTrustedRoot: (o?: object) => tufLib.getTrustedRoot({ ...o, cachePath: cache, forceCache: true }) },
          spy,
        ] as never,
    );
    assert.ok(result.ok);
    assert.deepEqual(seen, [{ extensions: { issuer: "https://token.actions.githubusercontent.com" } }]);
  });
});

describe("the whole directory, through the real verifier", () => {
  it("verifies the signature of a real bundle laid out as a directory, and refuses it for want of a manifest", async () => {
    const dir = mkdtempSync(join(tmpdir(), "iw-real-"));
    try {
      cpSync(new URL("./fixtures/evidence/syft_1.57.2_checksums.txt", import.meta.url), join(dir, "SHA256SUMS"));
      cpSync(
        new URL("./fixtures/evidence/syft_1.57.2_checksums.txt.sigstore.json", import.meta.url),
        join(dir, "SHA256SUMS.sigstore.json"),
      );
      const result = await verifyEvidenceBundle(
        dir,
        { repository: "anchore/syft" },
        { verifySignature: (b, data) => verify(b, data) },
      );
      assert.equal(result.signatureValid, true);
      assert.equal(result.identityMatches, true);
      assert.match(result.identity ?? "", /^https:\/\/github\.com\/anchore\/syft\//);
      // the release's checksums list no manifest.json, so it is no evidence bundle
      assert.equal(result.verified, false);
      assert.match(result.issues.join(" "), /SHA256SUMS does not list manifest\.json/);
      assert.ok(result.files.missing.length > 0, "its release files are not in the directory");

      const other = await verifyEvidenceBundle(
        dir,
        { repository: "acme/core" },
        { verifySignature: (b, data) => verify(b, data) },
      );
      assert.equal(other.signatureValid, true);
      assert.equal(other.identityMatches, false);

      // a changed SHA256SUMS no longer carries the signature
      writeFileSync(join(dir, "SHA256SUMS"), `${sums.toString("utf8")}${"0".repeat(64)}  extra.json\n`);
      const forged = await verifyEvidenceBundle(dir, { repository: "anchore/syft" }, {
        verifySignature: (b, data) => verify(b, data),
      });
      assert.equal(forged.signatureValid, false);
      assert.match(forged.issues.join(" "), /different SHA256SUMS/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("the trusted root", () => {
  it("is the live one when it can be fetched, with a short timeout and no retry", async () => {
    const calls: object[] = [];
    const tuf = { getTrustedRoot: async (o: object) => {
        calls.push(o);
        return "live";
      },
    } as never;
    assert.equal(await loadTrustedRoot(tuf), "live" as never);
    assert.deepEqual(calls, [{ retry: { retries: 0 }, timeout: 4000 }]);
  });

  it("falls back to the root shipped with the package, with no fetch at all, when the live one cannot be had", async () => {
    const calls: Array<Record<string, unknown>> = [];
    const tuf = {
      getTrustedRoot: async (o: Record<string, unknown>) => {
        calls.push(o);
        if (!o.forceCache) throw new Error("no route to host");
        return "shipped";
      },
    } as never;
    assert.equal(await loadTrustedRoot(tuf, { cachePath: "/x" }), "shipped" as never);
    assert.equal(calls.length, 2);
    assert.equal(calls[1]!.forceCache, true);
    assert.equal(calls[1]!.cachePath, "/x");
  });

  it("is a refusal, not a throw, when neither root is available", async () => {
    const tuf = { getTrustedRoot: async () => { throw new Error("no root"); } };
    const result = await verifySumsWithSigstore(bundle, sums, async () => [bundleLib, tuf, verifyLib] as never);
    assert.equal(result.ok, false);
    assert.match((result as { reason: string }).reason, /No Sigstore trusted root is available.*no root/);
  });
});

describe("a Node that cannot load the Sigstore packages", () => {
  it("says so for this tool alone", async () => {
    await assert.rejects(
      verifySumsWithSigstore(bundle, sums, async () => {
        throw new Error("require() of ES Module");
      }),
      (error: unknown) => {
        assert.ok(error instanceof KeylessUnavailableError);
        assert.match(error.message, /unavailable on Node .*require\(\) of ES Module.*every other tool works/s);
        return true;
      },
    );
  });
});
