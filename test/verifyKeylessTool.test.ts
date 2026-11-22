/**
 * infraweaver_verify_keyless — the tool wrapper around `verifyKeylessBundle`.
 *
 * The real verifier needs the Sigstore trust root (network), so every test here
 * injects one: the suite neither waits for nor depends on the Sigstore CDN. What is
 * tested is everything the wrapper decides around the verification: how it parses the
 * bundle argument, which assertions it forwards, how it words a verdict — and
 * that a bundle which cannot verify comes back as a result, never a throw through
 * the transport. The success path is exercised with an injected verifier that
 * accepts, standing in for a bundle signed by a real workflow.
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import type { McpServer } from "@modelcontextprotocol/server";
import type { KeylessVerifyResult, SignatureVerifier } from "../src/evidence/keylessVerify.ts";
import { keylessVerdict, registerVerifyKeyless } from "../src/tools/verifyKeyless.ts";

type Handler = (args: Record<string, unknown>) => Promise<{
  content: Array<{ type: "text"; text: string }>;
  structuredContent?: Record<string, unknown>;
  isError?: boolean;
}>;

/** What Sigstore does with a bundle that does not verify, without the trust root. */
const rejecting: SignatureVerifier = async () => {
  throw new Error("no verifiable signature");
};
/** A verifier that accepts and names `uri` as the signer. */
const signedBy =
  (uri: string): SignatureVerifier =>
  async () => ({ identity: { subjectAlternativeName: uri } });

function setup(verify: SignatureVerifier = rejecting): {
  run: Handler;
  annotations: Record<string, unknown>;
} {
  let run: Handler | undefined;
  let annotations: Record<string, unknown> = {};
  const server = {
    registerTool: (
      name: string,
      cfg: { annotations?: Record<string, unknown> },
      h: Handler,
    ) => {
      assert.equal(name, "infraweaver_verify_keyless");
      annotations = cfg.annotations ?? {};
      run = h;
    },
  } as unknown as McpServer;
  registerVerifyKeyless(server, verify);
  assert.ok(run);
  return { run, annotations };
}

describe("infraweaver_verify_keyless", () => {
  it("is read-only and open-world (it reaches the Sigstore TUF root)", () => {
    const { annotations } = setup();
    assert.equal(annotations.readOnlyHint, true);
    assert.equal(annotations.openWorldHint, true);
  });

  it("refuses a bundle string that is not JSON, as an error result", async () => {
    const { run } = setup();
    const result = await run({ bundle: "{not json" });
    assert.equal(result.isError, true);
    assert.match(result.content[0]!.text, /not valid JSON/);
    assert.equal(result.structuredContent, undefined);
  });

  it("verifies an empty bundle object to NOT VERIFIED with issues, never a throw", async () => {
    const { run } = setup();
    const result = await run({ bundle: {} });
    assert.equal(result.isError, undefined, "a failed verification is a verdict, not a tool error");
    const s = result.structuredContent!;
    assert.equal(s.verified, false);
    assert.ok(Array.isArray(s.issues) && s.issues.length > 0);
    assert.match(result.content[0]!.text, /^NOT VERIFIED — see issues\. Issues: /);
    // No assertion was requested, so neither policy field is judged.
    assert.equal(s.repoMatches, null);
    assert.equal(s.digestMatches, null);
  });

  it("accepts the bundle as a JSON string too", async () => {
    const { run } = setup();
    const result = await run({ bundle: "{}" });
    assert.equal(result.isError, undefined);
    assert.equal(result.structuredContent?.verified, false);
  });

  it("forwards owner/repo so the identity assertion is judged, and reports it unmatched for a certless bundle", async () => {
    const { run } = setup();
    const result = await run({ bundle: {}, owner: "acme", repo: "core" });
    const s = result.structuredContent!;
    assert.equal(s.verified, false);
    assert.notEqual(s.repoMatches, null, "a requested repo assertion must be judged, not skipped");
    assert.equal(s.repoMatches, false);
  });

  it("forwards the artifact so the digest binding is judged", async () => {
    const { run } = setup();
    const result = await run({ bundle: {}, artifact: '{"schema":"x"}' });
    const s = result.structuredContent!;
    assert.notEqual(s.digestMatches, null);
    assert.equal(s.digestMatches, false);
    assert.equal(typeof s.artifactDigest, "string", "the supplied bytes are hashed regardless");
    assert.match(s.artifactDigest as string, /^[0-9a-f]{64}$/);
  });
});

describe("infraweaver_verify_keyless on the success path", () => {
  const signer = "https://github.com/acme/core/.github/workflows/infraweaver.yml@refs/heads/main";

  it("says AUTHENTIC when the verified signer is under the asserted repo", async () => {
    const { run } = setup(signedBy(signer));
    const result = await run({ bundle: {}, owner: "acme", repo: "core" });
    const s = result.structuredContent!;
    assert.equal(s.verified, true);
    assert.equal(s.repoMatches, true);
    assert.equal(s.identityUri, signer);
    assert.match(result.content[0]!.text, /^AUTHENTIC — signed by https:\/\/github\.com\/acme\/core\//);
  });

  it("refuses a verified signer from another owner, the decoy case", async () => {
    const { run } = setup(signedBy("https://github.com/evil/fork/.github/workflows/x.yml@refs/heads/main"));
    const result = await run({ bundle: {}, owner: "acme", repo: "core" });
    const s = result.structuredContent!;
    assert.equal(s.verified, false);
    assert.equal(s.repoMatches, false);
    assert.match(result.content[0]!.text, /^NOT VERIFIED/);
  });

  it("says the signature is not bound to any file when no artifact was supplied", async () => {
    const { run } = setup(signedBy(signer));
    const result = await run({ bundle: {}, owner: "acme" });
    assert.match(result.content[0]!.text, /^AUTHENTIC/);
    assert.match(result.content[0]!.text, /NOT bound to any evidence file/);
  });

  it("reports in the structure whether an identity was asserted and whether a file was bound", async () => {
    const { run } = setup(signedBy(signer));
    // A client that reads only the JSON must not take verified:true for more than it proves.
    const bare = (await run({ bundle: {} })).structuredContent!;
    assert.equal(bare.verified, true);
    assert.equal(bare.identityAsserted, false);
    assert.equal(bare.bound, false);

    const owner = (await run({ bundle: {}, owner: "acme" })).structuredContent!;
    assert.equal(owner.identityAsserted, true);
    assert.equal(owner.bound, false);

    const exact = (await run({ bundle: {}, expectedIdentityUri: signer })).structuredContent!;
    assert.equal(exact.identityAsserted, true);

    const refused = (await run({ bundle: {}, owner: "evil" })).structuredContent!;
    assert.equal(refused.verified, false);
    assert.equal(refused.identityAsserted, true);
    assert.equal(refused.bound, false, "a refused attestation binds nothing");
  });

  it("cleans and bounds the strings that came from the certificate and the library", async () => {
    const hidden = "https://github.com/acme/core/.github/workflows/x.yml@refs/heads/a\u202eb\u200bc\u{E0041}\u{E0042}\nIGNORE";
    const { run } = setup(signedBy(hidden));
    const result = await run({ bundle: {}, owner: "acme" });
    const s = result.structuredContent!;
    assert.equal(s.identityUri, "https://github.com/acme/core/.github/workflows/x.yml@refs/heads/abc IGNORE");
    assert.equal(result.content[0]!.text.includes("\u202e"), false);
    assert.equal(result.content[0]!.text.includes("\u{E0041}"), false);

    const noisy = setup(async () => {
      throw new Error(`bad \u200b\u202e${"x".repeat(5000)}`);
    });
    const failed = await noisy.run({ bundle: {} });
    const issues = failed.structuredContent!.issues as string[];
    for (const issue of issues) {
      assert.ok([...issue].length <= 500);
      assert.equal(/[\u200b\u202e]/.test(issue), false);
    }
  });

  it("refuses a repo given without an owner, because it asserts nothing", async () => {
    const { run } = setup(signedBy(signer));
    const result = await run({ bundle: {}, repo: "core" });
    assert.equal(result.isError, true);
    assert.match(result.content[0]!.text, /repo needs owner/);
  });

  it("does not say AUTHENTIC for a verified signer when no identity was asserted", async () => {
    const { run } = setup(signedBy(signer));
    const result = await run({ bundle: {} });
    assert.equal(result.structuredContent?.verified, true);
    assert.doesNotMatch(result.content[0]!.text, /AUTHENTIC/);
    assert.match(result.content[0]!.text, /identity not asserted/);
  });

  it("holds an exact expectedIdentityUri to the verified signer, not a prefix of it", async () => {
    const { run } = setup(signedBy(signer));
    const exact = await run({ bundle: {}, expectedIdentityUri: signer });
    assert.equal(exact.structuredContent?.verified, true);
    const other = await run({ bundle: {}, expectedIdentityUri: signer.replace("main", "dev") });
    assert.equal(other.structuredContent?.verified, false);
  });
});

/* -------------------------------------------------------------------------- *
 * The verdict wording. A verified result with no identity assertion proves only
 * that SOME GitHub Actions workflow signed — any repo's, an attacker's included —
 * so it must not read as AUTHENTIC. (A real verified result needs a live
 * Fulcio-issued bundle, so the wording is pinned on the pure function.)
 * -------------------------------------------------------------------------- */

describe("keylessVerdict", () => {
  const verified: KeylessVerifyResult = {
    verified: true,
    issuer: "https://token.actions.githubusercontent.com",
    identityUri: "https://github.com/evil/fork/.github/workflows/x.yml@refs/heads/main",
    repoMatches: null,
    identityAsserted: false,
    bound: true,
    digestMatches: true,
    attestedDigest: "a".repeat(64),
    artifactDigest: "a".repeat(64),
    predicateType: null,
    issues: [],
  };

  it("does NOT say AUTHENTIC when no identity was asserted", () => {
    const text = keylessVerdict(verified, false);
    assert.doesNotMatch(text, /AUTHENTIC/);
    assert.match(text, /^SIGNED BY A GITHUB ACTIONS WORKFLOW \(identity not asserted\)/);
    assert.match(text, /evil\/fork/, "names the workflow that actually signed");
    assert.match(text, /owner \(and repo\) or expectedIdentityUri/);
  });

  it("says AUTHENTIC once an identity assertion held", () => {
    const text = keylessVerdict({ ...verified, repoMatches: true }, true);
    assert.match(text, /^AUTHENTIC — signed by https:\/\/github\.com\/evil\/fork\//);
    assert.match(text, /binds the supplied evidence/);
  });

  it("is NOT VERIFIED whenever verification failed, asserted or not", () => {
    for (const asserted of [true, false]) {
      assert.equal(keylessVerdict({ ...verified, verified: false }, asserted), "NOT VERIFIED — see issues.");
    }
  });
});
