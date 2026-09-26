/**
 * infraweaver_verify_keyless — the tool wrapper around `verifyKeylessBundle`.
 *
 * The verifier itself needs the Sigstore trust root (network) and is covered by
 * keylessVerify.test.ts's offline helpers. What is testable here without a
 * network is everything the wrapper decides BEFORE it verifies: how it parses the
 * bundle argument, which assertions it forwards, how it words a verdict — and
 * that a bundle which cannot possibly verify comes back as a result, never a
 * throw through the transport.
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import type { McpServer } from "@modelcontextprotocol/server";
import type { KeylessVerifyResult } from "../src/evidence/keylessVerify.ts";
import { keylessVerdict, registerVerifyKeyless } from "../src/tools/verifyKeyless.ts";

type Handler = (args: Record<string, unknown>) => Promise<{
  content: Array<{ type: "text"; text: string }>;
  structuredContent?: Record<string, unknown>;
  isError?: boolean;
}>;

function setup(): { run: Handler; annotations: Record<string, unknown> } {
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
  registerVerifyKeyless(server);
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
