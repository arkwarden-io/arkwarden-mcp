import assert from "node:assert/strict";
import { test } from "node:test";
import { Client } from "@modelcontextprotocol/client";
import { InMemoryTransport, McpServer } from "@modelcontextprotocol/server";
import { z } from "zod";
import { currentCallerSignal } from "../src/requestContext.ts";
import { guard, ok } from "../src/tools/shared.ts";

/** The SDK's own request signal reaches the code a handler calls, through a real client and server. */
test("a client that cancels a tool call aborts the signal the Cloud client reads", async () => {
  let seen: AbortSignal | undefined;
  let aborted: () => void = () => {};
  const abortedSeen = new Promise<void>((resolve) => {
    aborted = resolve;
  });
  const server = new McpServer({ name: "guard-signal", version: "0.0.0" });
  server.registerTool(
    "wait",
    { inputSchema: z.object({}) },
    guard("wait", async () => {
      seen = currentCallerSignal();
      await new Promise<void>((resolve) => seen?.addEventListener("abort", () => resolve()));
      aborted();
      return ok("done", {});
    }),
  );
  const [clientSide, serverSide] = InMemoryTransport.createLinkedPair();
  await server.connect(serverSide);
  const client = new Client({ name: "guard-signal-client", version: "0.0.0" });
  await client.connect(clientSide);

  const cancel = new AbortController();
  const call = client.callTool({ name: "wait", arguments: {} }, { signal: cancel.signal });
  call.catch(() => {});
  await new Promise((r) => setTimeout(r, 50));
  assert.ok(seen, "the handler saw a caller signal");
  assert.equal(seen.aborted, false);
  cancel.abort();
  await abortedSeen;
  assert.equal(seen.aborted, true);
  await client.close();
});
