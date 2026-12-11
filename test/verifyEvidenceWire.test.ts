import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign as edSign } from "node:crypto";
import { test } from "node:test";
import { Client } from "@modelcontextprotocol/client";
import { InMemoryTransport, McpServer } from "@modelcontextprotocol/server";
import { canonicalize } from "../src/evidence/verify.ts";
import { registerVerifyEvidence } from "../src/tools/verifyEvidence.ts";

/**
 * The verify tool through a real MCP client and server, so the arguments go through the SDK's own
 * schema validation first. Calling the handler directly skips that step, and that step is where a
 * `__proto__` key in an object-form bundle used to be dropped before the tool could see it.
 */

function signedBundle(): { bundle: Record<string, unknown>; fingerprint: string } {
  const body = { schema: "arkwarden.evidence/v1", org: "acme" };
  const contentHash = `sha256:${createHash("sha256").update(canonicalize(body)).digest("hex")}`;
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const fingerprint = createHash("sha256")
    .update(publicKey.export({ type: "spki", format: "der" }))
    .digest("hex");
  return {
    fingerprint,
    bundle: {
      ...body,
      content_hash: contentHash,
      signature: {
        algorithm: "ed25519",
        key_id: "k",
        signed_at: "2026-09-01T00:00:00.000Z",
        public_key: publicKey.export({ type: "spki", format: "pem" }).toString(),
        fingerprint_sha256: fingerprint,
        signature: edSign(null, Buffer.from(contentHash), privateKey).toString("base64"),
      },
    },
  };
}

async function connect(): Promise<{ client: Client; close: () => Promise<void> }> {
  const server = new McpServer({ name: "wire-test", version: "0.0.0" });
  registerVerifyEvidence(server);
  const [clientSide, serverSide] = InMemoryTransport.createLinkedPair();
  await server.connect(serverSide);
  // The default (2025-era) handshake is what an in-memory pair speaks; the schema step is the same.
  const client = new Client({ name: "wire-test-client", version: "0.0.0" });
  await client.connect(clientSide);
  return { client, close: () => client.close() };
}

async function verify(args: Record<string, unknown>) {
  const { client, close } = await connect();
  try {
    const result = await client.callTool({ name: "arkwarden_verify_evidence", arguments: args });
    const text = (result.content as Array<{ text?: string }>)[0]?.text ?? "";
    return {
      isError: result.isError === true,
      text,
      structured: (result.structuredContent ?? {}) as Record<string, unknown>,
    };
  } finally {
    await close();
  }
}

test("a signed bundle given as an object verifies through a real client", async () => {
  const { bundle, fingerprint } = signedBundle();
  const out = await verify({ bundle, expectedFingerprint: fingerprint });
  assert.equal(out.isError, false);
  assert.equal(out.structured.integrityVerified, true);
});

test("an object bundle with a top-level __proto__ key is refused, not verified without it", async () => {
  const { bundle } = signedBundle();
  // JSON.parse leaves __proto__ as an OWN key, as a client's JSON decoder does.
  const doctored = JSON.parse(
    `${JSON.stringify(bundle).slice(0, -1)},"__proto__":{"controls":[{"id":"x","verdict":"pass"}]}}`,
  );
  assert.ok(Object.hasOwn(doctored, "__proto__"));
  const out = await verify({ bundle: doctored });
  assert.equal(out.isError, true);
  assert.match(out.text, /__proto__/);
  assert.notEqual(out.structured.integrityVerified, true);
});

test("an object bundle with a nested __proto__ key is refused", async () => {
  const { bundle } = signedBundle();
  const doctored = JSON.parse(`${JSON.stringify(bundle).slice(0, -1)},"extra":{"a":{"__proto__":{"x":1}}}}`);
  const out = await verify({ bundle: doctored });
  assert.equal(out.isError, true);
  assert.match(out.text, /__proto__/);
});

test("an object bundle nested past the depth limit is refused, not verified on its top level", async () => {
  const { bundle } = signedBundle();
  let deep: unknown = { __proto__x: 1 };
  for (let i = 0; i < 150; i++) deep = { n: deep };
  const out = await verify({ bundle: { ...bundle, deep } });
  assert.equal(out.isError, true);
  assert.match(out.text, /too deep|nest/i);
});

test("a signed bundle edited from null to 1e999 is refused, in both forms", async () => {
  const body = { schema: "arkwarden.evidence/v1", org: "acme", expires: null };
  const contentHash = `sha256:${createHash("sha256").update(canonicalize(body)).digest("hex")}`;
  const text = JSON.stringify({ ...body, content_hash: contentHash }).replace(
    '"expires":null',
    '"expires":1e999',
  );
  assert.match(text, /1e999/);
  for (const bundle of [text, JSON.parse(text)]) {
    const out = await verify({ bundle });
    assert.equal(out.isError, true, typeof bundle);
    assert.match(out.text, /non-finite/);
    assert.notEqual(out.structured.integrityVerified, true);
  }
});

test("a 4 MB string bundle is refused for its size", async () => {
  const bundle = `{"schema":"arkwarden.evidence/v1","pad":[${new Array(2_000_000).fill(0).join(",")}]}`;
  assert.ok(bundle.length > 3_900_000);
  const out = await verify({ bundle });
  assert.equal(out.isError, true);
  assert.match(out.text, /more than 100000 values/);
});

test("the tool still advertises an object-or-string bundle input", async () => {
  const { client, close } = await connect();
  try {
    const { tools } = await client.listTools();
    const schema = JSON.stringify(tools[0]?.inputSchema);
    assert.match(schema, /"bundle"/);
  } finally {
    await close();
  }
});
