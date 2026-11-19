import assert from "node:assert/strict";
import { test } from "node:test";
import type { McpServer } from "@modelcontextprotocol/server";
import type { infraweaverClient } from "../src/api/client.ts";
import { registerRunContext } from "../src/tools/runContext.ts";

type Handler = (args: Record<string, unknown>) => Promise<{
  content: Array<{ type: "text"; text: string }>;
  structuredContent?: Record<string, unknown>;
  isError?: boolean;
}>;

/** Loosened client surface for stubs: the real methods are generic (`Promise<T>`),
 *  which a stub returning a concrete payload can never satisfy. */
type ClientStub = {
  getJson?: (options: { path: string }) => Promise<unknown>;
};

function setup(client: ClientStub) {
  const handlers = new Map<string, Handler>();
  const server = {
    registerTool: (name: string, _cfg: unknown, handler: Handler) =>
      handlers.set(name, handler),
  } as unknown as McpServer;
  registerRunContext(server, client as infraweaverClient);
  return handlers;
}

test("infraweaver_run_context maps the Cloud payload into structured context", async () => {
  const handlers = setup({
    getJson: async () => ({
      settings: { profile: "strict" },
      oss: false,
      plan: "team",
      requiredControls: ["AC-2"],
    }),
  });

  const result = await handlers.get("infraweaver_run_context")!({
    owner: "acme",
    repo: "core",
  });

  assert.equal(result.isError, undefined);
  assert.equal(result.structuredContent?.managed, true);
  assert.equal(result.structuredContent?.plan, "team");
  assert.deepEqual(result.structuredContent?.requiredControls, ["AC-2"]);
});

test("infraweaver_run_context reports a null plan (org with no billing plan) as none", async () => {
  const handlers = setup({
    getJson: async () => ({
      settings: null,
      oss: false,
      plan: null,
      requiredControls: [],
    }),
  });

  const result = await handlers.get("infraweaver_run_context")!({
    owner: "acme",
    repo: "core",
  });

  assert.equal(result.isError, undefined);
  assert.equal(result.structuredContent?.plan, "none");
  const [message] = result.content;
  assert.ok(message);
  assert.match(message.text, /plan: none/);
});

test("infraweaver_run_context still fails a payload with no plan field", async () => {
  const handlers = setup({
    getJson: async () => ({ settings: null, oss: false }),
  });

  const result = await handlers.get("infraweaver_run_context")!({
    owner: "acme",
    repo: "core",
  });

  assert.equal(result.isError, true);
  const [message] = result.content;
  assert.ok(message);
  assert.match(message.text, /unrecognized run-context payload/);
});

test("infraweaver_run_context fails a payload with no oss flag instead of calling the repo plain OSS", async () => {
  const handlers = setup({
    getJson: async () => ({ settings: null, plan: "team", requiredControls: [] }),
  });
  const result = await handlers.get("infraweaver_run_context")!({ owner: "acme", repo: "core" });
  assert.equal(result.isError, true);
});
