// End-to-end smoke test: spawn the built stdio server via a real 2026-07-28 MCP
// client, list its tools, and call the offline verify tool. No network, no token.
import { Client } from "@modelcontextprotocol/client";
import { StdioClientTransport } from "@modelcontextprotocol/client/stdio";

const transport = new StdioClientTransport({
  command: process.execPath,
  args: ["dist/stdio.js"],
  // Write tools pinned off: the default, whatever the caller's environment holds.
  env: {
    ...process.env,
    INFRAWEAVER_MCP_LOG_LEVEL: "warn",
    INFRAWEAVER_MCP_ENABLE_WRITE_TOOLS: "0",
  },
});

// Pinned to the revision the server speaks: the client's default negotiation
// is the 2025 connect sequence, which `legacy: "reject"` refuses.
const client = new Client(
  { name: "smoke", version: "0.0.0" },
  { versionNegotiation: { mode: { pin: "2026-07-28" } } },
);
await client.connect(transport);

const { tools } = await client.listTools();
console.log(
  "tools:",
  tools
    .map((t) => t.name)
    .sort()
    .join(", "),
);
if (tools.length !== 8)
  throw new Error(`expected 8 tools, got ${tools.length}`);
if (tools.some((t) => t.name === "infraweaver_remediate"))
  throw new Error("the write tool must not be listed by default");

// Unsigned bundle → should verify (hash-only intact) offline.
const bundle = { schema: "x", org: "acme", immutable: true };
// The built server's own hash function, not a third copy of the canonicaliser: the two
// real copies are pinned by contracts/content-hash.json, and a hand-written one here
// would pass this smoke test while disagreeing with them.
const { computeContentHash } = await import("../dist/evidence/verify.js");
bundle.content_hash = computeContentHash(bundle);

const res = await client.callTool({
  name: "infraweaver_verify_evidence",
  arguments: { bundle },
});
console.log("verify text:", res.content[0].text);
if (res.structuredContent?.hashMatches !== true)
  throw new Error("hash should match");
if (res.structuredContent?.provenanceConfirmed !== null)
  throw new Error("unsigned bundle should have null provenance");

// A tool needing a token but with none set → graceful isError, not a crash.
const noTok = await client.callTool({
  name: "infraweaver_findings",
  arguments: { owner: "acme", repo: "x" },
});
console.log(
  "findings(no token) isError:",
  noTok.isError,
  "→",
  noTok.content[0].text.slice(0, 60),
);
if (noTok.isError !== true) throw new Error("expected graceful auth error");

await client.close();
console.log("SMOKE OK");
