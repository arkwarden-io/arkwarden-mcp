/**
 * The stdio entry point as a client meets it: a real process, both protocol eras.
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { Client, type ClientOptions } from "@modelcontextprotocol/client";
import { StdioClientTransport } from "@modelcontextprotocol/client/stdio";

async function connect(options?: ClientOptions): Promise<Client> {
  const client = new Client({ name: "stdio-test", version: "0" }, options);
  await client.connect(
    new StdioClientTransport({
      command: process.execPath,
      args: ["--import", "tsx", fileURLToPath(new URL("../src/stdio.ts", import.meta.url))],
      env: { PATH: process.env.PATH ?? "", ARKWARDEN_MCP_LOG_LEVEL: "warn" },
    }),
  );
  return client;
}

describe("stdio", () => {
  const eras: [string, ClientOptions | undefined][] = [
    ["2025-11-25", undefined],
    ["2026-07-28", { versionNegotiation: { mode: { pin: "2026-07-28" } } }],
  ];
  for (const [version, options] of eras) {
    it(`serves a ${version} client`, async () => {
      const client = await connect(options);
      try {
        assert.equal(client.getNegotiatedProtocolVersion(), version);
        const { tools } = await client.listTools();
        assert.ok(tools.some((t) => t.name === "arkwarden_verify_evidence"));
      } finally {
        await client.close();
      }
    });
  }
});
