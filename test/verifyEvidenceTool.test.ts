import assert from "node:assert/strict";
import { test } from "node:test";
import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { registerVerifyEvidence } from "../src/tools/verifyEvidence.ts";

/**
 * There are TWO evidence signing schemes: the Cloud's (signature embedded under
 * `signature.signature`, covering the `content_hash` string) and the engine's (a
 * detached `.sig` over the artefact FILE's exact bytes, with only metadata embedded).
 * This tool implements the Cloud's. An auditor holding an ENGINE bundle gets a
 * verification failure that reads exactly like a tampered artefact — so the failure
 * text has to say "wrong verifier", which is what these tests pin.
 */

type Handler = (args: Record<string, unknown>) => Promise<{
  content: Array<{ type: "text"; text: string }>;
  structuredContent?: Record<string, unknown>;
  isError?: boolean;
}>;

/** Capture the registered handler + its declared description, with no real server. */
function setup(): { run: Handler; description: string | undefined } {
  let run: Handler | undefined;
  let description: string | undefined;
  const server = {
    registerTool: (name: string, cfg: { description?: string }, h: Handler) => {
      assert.equal(name, "infraweaver_verify_evidence");
      description = cfg.description;
      run = h;
    },
  } as unknown as McpServer;
  registerVerifyEvidence(server);
  assert.ok(run, "infraweaver_verify_evidence must still register");
  return { run, description };
}

/** An engine-produced bundle: signature METADATA only, no content_hash. */
const engineBundle = {
  schema: "infraweaver.evidence/v1",
  org: "acme",
  signature: {
    algorithm: "ed25519",
    public_key:
      "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAGb9ECWmEzf6FQbrBZ9w7lshQhqowtrbLDFw4rXAxZuE=\n-----END PUBLIC KEY-----\n",
    fingerprint_sha256: "0".repeat(64),
    detached_signature: "infraweaver-evidence.json.sig",
  },
};

test("an engine bundle is explained as the wrong verifier, not as tampering", async () => {
  const result = await setup().run({ bundle: engineBundle });
  const text = result.content[0]?.text ?? "";

  assert.match(text, /WRONG VERIFIER, NOT TAMPERING/);
  assert.match(text, /detached/i);
  // Name the sibling file the auditor actually has on disk, and the tool that reads it.
  assert.match(text, /infraweaver-evidence\.json\.sig/);
  assert.match(text, /infraweaver verify-evidence/);
  // The note is guidance only — the verdict itself is untouched.
  assert.equal(result.structuredContent?.verified, false);
});

test("a Cloud-shaped bundle gets no scheme note", async () => {
  const { run } = setup();
  const cloudish = {
    schema: "infraweaver.evidence/v1",
    org: "acme",
    content_hash: "sha256:deadbeef",
    signature: {
      algorithm: "ed25519",
      public_key:
        "-----BEGIN PUBLIC KEY-----\nnot-a-key\n-----END PUBLIC KEY-----\n",
      signature: "AAAA",
      fingerprint_sha256: "0".repeat(64),
    },
  };
  assert.doesNotMatch(
    (await run({ bundle: cloudish })).content[0]?.text ?? "",
    /WRONG VERIFIER/,
  );
  // Nor does an unsigned bundle.
  assert.doesNotMatch(
    (await run({ bundle: { schema: "x", org: "acme" } })).content[0]?.text ?? "",
    /WRONG VERIFIER/,
  );
});

test("the tool description warns before the call that engine bundles are out of scope", () => {
  const { description } = setup();
  assert.ok(description, "the tool must carry a description");
  assert.match(description, /ENGINE/);
  assert.match(description, /infraweaver verify-evidence/);
});
