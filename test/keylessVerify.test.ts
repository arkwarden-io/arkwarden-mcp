import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import type { Bundle } from "sigstore";
import {
  certificateSanUri,
  inTotoStatementOf,
  leafCertificatePem,
  sanBelongsToRepo,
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
