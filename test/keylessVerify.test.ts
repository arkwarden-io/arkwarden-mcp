import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { test } from "node:test";
import type { Bundle } from "sigstore";
import {
  certificateSanUri,
  inTotoStatementOf,
  leafCertificatePem,
  sanBelongsToOwner,
  sanBelongsToRepo,
  verifyKeylessBundle,
} from "../src/evidence/keylessVerify.ts";

// The live Sigstore verify (verifyKeylessBundle) fetches the TUF trust root and
// checks Rekor inclusion — network, exercised in CI. These cover the pure
// extraction + policy helpers offline, using a real cert (openssl-generated with
// a GitHub-workflow URI SAN) so the X.509 parsing path is genuinely tested.
const fixture = JSON.parse(
  readFileSync(new URL("./keyless-cert.fixture.json", import.meta.url), "utf8"),
) as { pem: string; derB64: string; san: string };

// Must match the SAN baked into the fixture cert (test/keyless-cert.fixture.json).
// Regenerate both together with openssl if the cert is ever reissued.
const WORKFLOW_URI =
  "https://github.com/acme/core/.github/workflows/infraweaver.yml@refs/heads/main";

test("leafCertificatePem extracts a single certificate's PEM", () => {
  const bundle = {
    verificationMaterial: { certificate: { rawBytes: fixture.derB64 } },
  } as unknown as Bundle;
  const pem = leafCertificatePem(bundle);
  assert.ok(pem?.includes("BEGIN CERTIFICATE"));
});

test("leafCertificatePem also handles the certificate-chain encoding", () => {
  const bundle = {
    verificationMaterial: {
      x509CertificateChain: { certificates: [{ rawBytes: fixture.derB64 }] },
    },
  } as unknown as Bundle;
  assert.ok(leafCertificatePem(bundle)?.includes("BEGIN CERTIFICATE"));
});

test("leafCertificatePem returns null when no cert is present", () => {
  assert.equal(
    leafCertificatePem({ verificationMaterial: {} } as unknown as Bundle),
    null,
  );
  assert.equal(leafCertificatePem({} as unknown as Bundle), null);
});

test("certificateSanUri reads the workflow-identity URI SAN", () => {
  assert.equal(certificateSanUri(fixture.pem), WORKFLOW_URI);
});

test("sanBelongsToRepo matches the owning repo and rejects look-alikes", () => {
  assert.equal(sanBelongsToRepo(WORKFLOW_URI, "acme", "core"), true);
  assert.equal(sanBelongsToRepo(WORKFLOW_URI, "ACME", "Core"), true); // case-insensitive
  assert.equal(sanBelongsToRepo(WORKFLOW_URI, "acme", "core-secrets"), false); // boundary
  assert.equal(sanBelongsToRepo(WORKFLOW_URI, "evil", "core"), false);
  assert.equal(
    sanBelongsToRepo("https://gitlab.com/acme/core/x", "acme", "core"),
    false,
  );
});

test("inTotoStatementOf decodes the DSSE payload's subject digest + predicateType", () => {
  const statement = {
    _type: "https://in-toto.io/Statement/v1",
    subject: [
      { name: "infraweaver-evidence.json", digest: { sha256: "abc123" } },
    ],
    predicateType: "https://infraweaver.dev/attestations/evidence/v1",
    predicate: { posture: "pass" },
  };
  const bundle = {
    dsseEnvelope: {
      payload: Buffer.from(JSON.stringify(statement)).toString("base64"),
    },
  } as unknown as Bundle;
  const decoded = inTotoStatementOf(bundle);
  assert.equal(
    decoded?.predicateType,
    "https://infraweaver.dev/attestations/evidence/v1",
  );
  assert.equal(decoded?.subject?.[0]?.digest?.sha256, "abc123");
});

test("inTotoStatementOf returns null for a missing or malformed payload", () => {
  assert.equal(inTotoStatementOf({} as unknown as Bundle), null);
  assert.equal(
    inTotoStatementOf({
      dsseEnvelope: { payload: "!!!not-base64-json" },
    } as unknown as Bundle),
    null,
  );
});

/* -------------------------------------------------------------------------- *
 * A malformed certificate is a VERDICT, not a crash.
 *
 * These three DO call `verifyKeylessBundle`, unlike the offline helper tests
 * above, so they reach the live Sigstore verify. That is deliberate and safe:
 * every assertion holds whichever way sigstore fails — the bundles are garbage,
 * so it refuses them with or without a trust root, and what is asserted is only
 * `verified === false` plus the presence or absence of OUR issue. Nothing here
 * depends on sigstore's own message or on reaching the network.
 *
 * `new X509Certificate(...)` throws on bytes that are not a certificate, and
 * both extraction helpers construct one. Unwrapped, that threw straight out of
 * `verifyKeylessBundle` — so a bundle carrying garbage in its
 * verificationMaterial made the tool report "failed unexpectedly" rather than
 * "this bundle's certificate is unparseable, so it is not trusted". Refusing a
 * malformed bundle IS this verifier working; the fix is that it says so.
 * -------------------------------------------------------------------------- */

test("the extraction helpers still reject garbage loudly — they are pure parsers", () => {
  const bundle = {
    verificationMaterial: {
      certificate: { rawBytes: Buffer.from("not a certificate").toString("base64") },
    },
  } as unknown as Bundle;
  // Unchanged on purpose: a parser handed non-certificate bytes has nothing
  // truthful to return. The guard belongs at the call site that owes the caller
  // a verdict, not here.
  assert.throws(() => leafCertificatePem(bundle));
});

test("verifyKeylessBundle reports an unparseable certificate instead of throwing", async () => {
  const bundle = {
    verificationMaterial: {
      certificate: { rawBytes: Buffer.from("not a certificate").toString("base64") },
    },
    dsseEnvelope: { payload: "", payloadType: "application/vnd.in-toto+json", signatures: [] },
  } as unknown as Bundle;

  const result = await verifyKeylessBundle(bundle);

  assert.equal(result.verified, false, "a bundle with no readable cert is never verified");
  assert.ok(
    result.issues.some((i) => i.includes("signing certificate could not be parsed")),
    `expected a certificate-parse issue, got: ${JSON.stringify(result.issues)}`,
  );
});

test("a bundle with no certificate material at all is refused without an error", async () => {
  // Distinct from unparseable: nothing to parse, so no parse issue — but still
  // not verified, and still an answer rather than an exception.
  const bundle = {
    verificationMaterial: {},
    dsseEnvelope: { payload: "", payloadType: "application/vnd.in-toto+json", signatures: [] },
  } as unknown as Bundle;

  const result = await verifyKeylessBundle(bundle);
  assert.equal(result.verified, false);
  assert.ok(
    !result.issues.some((i) => i.includes("could not be parsed")),
    "an absent certificate must not be reported as a malformed one",
  );
});

test("sanBelongsToOwner matches any repo of the owner and rejects look-alikes", () => {
  assert.equal(sanBelongsToOwner(WORKFLOW_URI, "acme"), true);
  assert.equal(sanBelongsToOwner(WORKFLOW_URI, "ACME"), true); // case-insensitive
  assert.equal(sanBelongsToOwner(WORKFLOW_URI, "acm"), false); // boundary
  assert.equal(sanBelongsToOwner(WORKFLOW_URI, "evil"), false);
});

/* -------------------------------------------------------------------------- *
 * An owner on its own is an assertion. It used to be judged only together with
 * a repo, so `owner: "acme"` alone let ANY GitHub workflow pass. These reach the
 * live Sigstore verify like the malformed-cert cases above, and likewise assert
 * nothing that depends on it: the fixture cert is real but not Fulcio-issued, so
 * `verified` is false either way, and `repoMatches` is judged before sigstore.
 * -------------------------------------------------------------------------- */

const fixtureBundle = {
  verificationMaterial: { certificate: { rawBytes: fixture.derB64 } },
  dsseEnvelope: { payload: "", payloadType: "application/vnd.in-toto+json", signatures: [] },
} as unknown as Bundle;

test("an owner-only assertion is judged: the right owner matches", async () => {
  const result = await verifyKeylessBundle(fixtureBundle, { owner: "acme" });
  assert.equal(result.identityUri, WORKFLOW_URI);
  assert.equal(result.repoMatches, true);
});

test("an owner-only assertion is judged: the wrong owner fails it", async () => {
  const result = await verifyKeylessBundle(fixtureBundle, { owner: "evil" });
  assert.equal(result.repoMatches, false);
  assert.equal(result.verified, false);
  assert.ok(
    result.issues.some((i) => i.includes("is NOT under github.com/evil.")),
    JSON.stringify(result.issues),
  );
});

test("sigstore is never imported statically — only the keyless verify loads it", () => {
  // sigstore's dependency graph needs a newer Node than this package's floor;
  // a static import anywhere on the server's import graph crashed EVERY tool on
  // load on the floor Node. `import type` is erased, so it stays allowed.
  const staticValueImport = /^\s*import\s+(?!type\b)[^;]*from\s+["']sigstore["']/m;
  const srcDir = new URL("../src/", import.meta.url);
  const files = readdirSync(srcDir, { recursive: true }).filter(
    (f): f is string => typeof f === "string" && f.endsWith(".ts"),
  );
  assert.ok(files.length > 0);
  for (const file of files) {
    const text = readFileSync(new URL(file.replaceAll("\\", "/"), srcDir), "utf8");
    assert.doesNotMatch(text, staticValueImport, `${file} imports sigstore statically`);
  }
});
