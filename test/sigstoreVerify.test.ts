/**
 * The real Sigstore verification path — `verifyWithSigstore`, the code that replaced
 * the `sigstore` package's own `verify()` with its verify-only parts. Every other
 * keyless test injects a verifier and so never reaches it; this file does, offline:
 * the libraries are handed in with a stand-in for the one network step (the TUF
 * trusted root), and the rest is either the real library (a bundle that must be
 * refused) or a recording stand-in (how the policy and the TUF settings are mapped).
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { describe, it } from "node:test";
import * as bundleLib from "@sigstore/bundle";
import * as verifyLib from "@sigstore/verify";
import {
  KeylessUnavailableError,
  verifyKeylessBundle,
  verifyWithSigstore,
} from "../src/evidence/keylessVerify.ts";

type Libs = Awaited<ReturnType<NonNullable<Parameters<typeof verifyWithSigstore>[2]>>>;
type Bundle = Parameters<typeof verifyWithSigstore>[0];

const fixture = JSON.parse(
  readFileSync(new URL("./keyless-cert.fixture.json", import.meta.url), "utf8"),
) as { derB64: string };

const ISSUER = "https://token.actions.githubusercontent.com";

/** A bundle that deserialises: a certificate from the fixture and an envelope no log vouches for. */
const bundle = {
  mediaType: "application/vnd.dev.sigstore.bundle.v0.3+json",
  verificationMaterial: { certificate: { rawBytes: fixture.derB64 }, tlogEntries: [] },
  dsseEnvelope: {
    payload: Buffer.from("{}").toString("base64"),
    payloadType: "application/vnd.in-toto+json",
    signatures: [{ sig: "AAAA", keyid: "" }],
  },
} as unknown as Bundle;

/** A trusted root that trusts nothing: what a real fetch would be replaced by offline. */
const emptyRoot = {
  mediaType: "application/vnd.dev.sigstore.trustedroot+json;version=0.1",
  tlogs: [],
  certificateAuthorities: [],
  ctlogs: [],
  timestampAuthorities: [],
};

describe("verifyWithSigstore against the real verifier library", () => {
  it("refuses a bundle no transparency log or timestamp vouches for", async () => {
    const libs = [
      bundleLib,
      { getTrustedRoot: async () => emptyRoot },
      verifyLib,
    ] as unknown as Libs;
    await assert.rejects(
      verifyWithSigstore(bundle, { extensions: { issuer: ISSUER } }, async () => libs),
      /timestamps|verif/i,
    );
  });

  it("turns that refusal into an unverified result, never a verified one", async () => {
    // Through the public entry point, with the same real library underneath.
    const result = await verifyKeylessBundle(bundle, { owner: "acme" }, (b, policy) =>
      verifyWithSigstore(
        b,
        {
          extensions: { issuer: policy.certificateIssuer },
          ...(policy.certificateIdentityURI
            ? { subjectAlternativeName: policy.certificateIdentityURI }
            : {}),
        },
        async () =>
          [bundleLib, { getTrustedRoot: async () => emptyRoot }, verifyLib] as unknown as Libs,
      ),
    );
    assert.equal(result.verified, false);
    assert.equal(result.repoMatches, false);
    assert.ok(result.issues.some((i) => i.startsWith("Sigstore verification failed")));
  });

  it("refuses a bundle that does not deserialise", async () => {
    const libs = [
      bundleLib,
      { getTrustedRoot: async () => emptyRoot },
      verifyLib,
    ] as unknown as Libs;
    await assert.rejects(
      verifyWithSigstore({ mediaType: "nonsense" } as unknown as Bundle, {}, async () => libs),
    );
  });
});

describe("verifyWithSigstore's mapping onto the libraries", () => {
  /** Stand-ins that record what they were given, and accept. */
  function recording(signer: string) {
    const seen: {
      tuf?: unknown;
      material?: unknown;
      options?: unknown;
      policy?: unknown;
      json?: unknown;
    } = {};
    class Verifier {
      constructor(material: unknown, options: unknown) {
        seen.material = material;
        seen.options = options;
      }
      verify(_entity: unknown, policy: unknown) {
        seen.policy = policy;
        return { identity: { subjectAlternativeName: signer } };
      }
    }
    const libs = [
      {
        bundleFromJSON: (json: unknown) => {
          seen.json = json;
          return { deserialised: true };
        },
      },
      {
        getTrustedRoot: async (options: unknown) => {
          seen.tuf = options;
          return { root: true };
        },
      },
      {
        Verifier,
        toTrustMaterial: (root: unknown) => ({ trustMaterialOf: root }),
        toSignedEntity: (b: unknown) => ({ entityOf: b }),
      },
    ] as unknown as Libs;
    return { libs, seen };
  }

  it("fetches the trusted root with sigstore's own retry and timeout, and uses the default verifier thresholds", async () => {
    const { libs, seen } = recording("https://github.com/acme/core/.github/workflows/x.yml@refs/heads/main");
    const signer = await verifyWithSigstore(bundle, { extensions: { issuer: ISSUER } }, async () => libs);
    assert.deepEqual(seen.tuf, { retry: { retries: 2 }, timeout: 5000 });
    assert.deepEqual(seen.options, {}, "no thresholds are loosened or tightened");
    assert.deepEqual(seen.material, { trustMaterialOf: { root: true } });
    assert.deepEqual(seen.json, bundle);
    assert.equal(
      signer.identity?.subjectAlternativeName,
      "https://github.com/acme/core/.github/workflows/x.yml@refs/heads/main",
    );
  });

  it("passes the issuer and the exact identity as the policy", async () => {
    const { libs, seen } = recording("https://github.com/acme/core/.github/workflows/x.yml@refs/heads/main");
    const policy = { extensions: { issuer: ISSUER }, subjectAlternativeName: "^https://github\\.com/acme/core$" };
    await verifyWithSigstore(bundle, policy, async () => libs);
    assert.deepEqual(seen.policy, policy);
  });

  it("maps the public entry point's options onto that policy, pinning the GitHub Actions issuer", async () => {
    const identity = "https://github.com/acme/core/.github/workflows/x.yml@refs/heads/main";
    const { libs, seen } = recording(identity);
    const result = await verifyKeylessBundle(
      bundle,
      { expectedIdentityUri: identity },
      (b, policy) =>
        verifyWithSigstore(
          b,
          {
            extensions: { issuer: policy.certificateIssuer },
            ...(policy.certificateIdentityURI
              ? { subjectAlternativeName: policy.certificateIdentityURI }
              : {}),
          },
          async () => libs,
        ),
    );
    assert.equal(result.verified, true);
    assert.equal(result.identityAsserted, true);
    assert.equal(result.bound, false);
    assert.deepEqual(seen.policy, {
      extensions: { issuer: ISSUER },
      subjectAlternativeName: "^https://github\\.com/acme/core/\\.github/workflows/x\\.yml@refs/heads/main$",
    });
  });

  it("says the libraries are unavailable, rather than verified or failed, when they cannot be loaded", async () => {
    await assert.rejects(
      verifyWithSigstore(bundle, {}, async () => {
        throw new Error("require() of ES Module");
      }),
      (error: unknown) => {
        assert.ok(error instanceof KeylessUnavailableError);
        assert.match(error.message, /unavailable on Node/);
        assert.match(error.message, /require\(\) of ES Module/);
        return true;
      },
    );
  });
});
