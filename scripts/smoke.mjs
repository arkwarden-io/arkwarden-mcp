// End-to-end smoke test: spawn the built stdio server via a real MCP client,
// list its tools, and call the offline verify tool. No network, no token.
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

const transport = new StdioClientTransport({
  command: process.execPath,
  args: ["dist/stdio.js"],
  env: { ...process.env, INFRAWEAVER_MCP_LOG_LEVEL: "warn" },
});

const client = new Client({ name: "smoke", version: "0.0.0" });
await client.connect(transport);

const { tools } = await client.listTools();
console.log(
  "tools:",
  tools
    .map((t) => t.name)
    .sort()
    .join(", "),
);
if (tools.length !== 9)
  throw new Error(`expected 9 tools, got ${tools.length}`);

// Unsigned bundle → should verify (hash-only intact) offline.
const bundle = { schema: "x", org: "acme", immutable: true };
const { createHash } = await import("node:crypto");
const canon = (v) =>
  v === null || typeof v !== "object"
    ? (JSON.stringify(v) ?? "null")
    : Array.isArray(v)
      ? `[${v.map(canon).join(",")}]`
      : `{${Object.entries(v)
          .filter(([, x]) => x !== undefined)
          .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
          .map(([k, x]) => `${JSON.stringify(k)}:${canon(x)}`)
          .join(",")}}`;
bundle.content_hash = `sha256:${createHash("sha256").update(canon(bundle)).digest("hex")}`;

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
