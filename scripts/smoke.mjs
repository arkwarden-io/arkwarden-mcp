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
    ARKWARDEN_MCP_LOG_LEVEL: "warn",
    ARKWARDEN_MCP_ENABLE_WRITE_TOOLS: "0",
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
if (tools.length !== 9)
  throw new Error(`expected 9 tools, got ${tools.length}`);
// A client may give the model only the structured content, so every tool repeats its words there.
const wordless = tools.filter((t) => !t.outputSchema?.required?.includes("message"));
if (wordless.length > 0)
  throw new Error(`no message in the output of ${wordless.map((t) => t.name).join(", ")}`);
if (tools.some((t) => t.name === "arkwarden_remediate"))
  throw new Error("the write tool must not be listed by default");

// Unsigned bundle → should verify (hash-only intact) offline.
const bundle = { schema: "x", org: "acme", immutable: true };
// The built server's own hash function, not a third copy of the canonicaliser: the two
// real copies are pinned by contracts/content-hash.json, and a hand-written one here
// would pass this smoke test while disagreeing with them.
const { computeContentHash } = await import("../dist/evidence/verify.js");
bundle.content_hash = computeContentHash(bundle);

const res = await client.callTool({
  name: "arkwarden_verify_evidence",
  arguments: { bundle },
});
console.log("verify text:", res.content[0].text);
if (res.structuredContent?.hashMatches !== true)
  throw new Error("hash should match");
if (res.structuredContent?.provenanceConfirmed !== null)
  throw new Error("unsigned bundle should have null provenance");

// A tool needing a token but with none set → graceful isError, not a crash.
const noTok = await client.callTool({
  name: "arkwarden_findings",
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

// The HTTP entrypoint (the Docker CMD) is where the environment is mapped onto the transport's
// safety checks, and nothing else runs it. Boot the built file: an unsafe bind must refuse to start,
// and a safe one must answer /healthz and refuse /mcp without a bearer.
const { spawn } = await import("node:child_process");
const { once } = await import("node:events");

const httpEnv = (extra) => ({
  ...process.env,
  ARKWARDEN_MCP_LOG_LEVEL: "warn",
  ARKWARDEN_MCP_ENABLE_WRITE_TOOLS: "0",
  ...extra,
});

// Exposed on every interface with no origin allow-list: it must exit non-zero, not listen.
const unsafe = spawn(process.execPath, ["dist/http.js"], {
  env: httpEnv({ ARKWARDEN_MCP_BIND_ADDRESS: "0.0.0.0", PORT: "0" }),
  stdio: "ignore",
});
const [unsafeCode] = await Promise.race([
  once(unsafe, "exit"),
  new Promise((_, reject) =>
    setTimeout(() => {
      unsafe.kill();
      reject(new Error("an unsafe HTTP bind did not exit within 10 s"));
    }, 10_000),
  ),
]);
if (unsafeCode === 0 || unsafeCode === null)
  throw new Error(`an unsafe HTTP bind must exit non-zero, got ${unsafeCode}`);
console.log("http unsafe bind refused, exit", unsafeCode);

// A loopback boot on a free port.
const { createServer } = await import("node:net");
const port = await new Promise((resolve, reject) => {
  const probe = createServer();
  probe.on("error", reject);
  probe.listen(0, "127.0.0.1", () => {
    const { port: free } = probe.address();
    probe.close(() => resolve(free));
  });
});
const http = spawn(process.execPath, ["dist/http.js"], {
  env: httpEnv({ ARKWARDEN_MCP_BIND_ADDRESS: "127.0.0.1", PORT: String(port) }),
  stdio: "ignore",
});
try {
  let health;
  for (let attempt = 0; attempt < 50 && !health?.ok; attempt += 1) {
    health = await fetch(`http://127.0.0.1:${port}/healthz`).catch(() => undefined);
    if (!health?.ok) await new Promise((r) => setTimeout(r, 200));
  }
  if (!health?.ok) throw new Error("dist/http.js did not serve /healthz");
  const mcp = await fetch(`http://127.0.0.1:${port}/mcp`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: "{}",
  });
  if (mcp.status !== 401) throw new Error(`/mcp without a bearer must be 401, got ${mcp.status}`);
  console.log("http boot ok: /healthz 200, /mcp without a bearer 401");
} finally {
  http.kill();
}

console.log("HTTP SMOKE OK");
