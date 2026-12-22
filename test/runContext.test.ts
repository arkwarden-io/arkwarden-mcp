import assert from "node:assert/strict";
import { test } from "node:test";
import type { McpServer } from "@modelcontextprotocol/server";
import type { arkwardenClient } from "../src/api/client.ts";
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
  registerRunContext(server, client as arkwardenClient);
  return handlers;
}

test("arkwarden_run_context maps the Cloud payload into structured context", async () => {
  const handlers = setup({
    getJson: async () => ({
      settings: { profile: "strict" },
      oss: false,
      plan: "team",
      requiredControls: ["AC-2"],
    }),
  });

  const result = await handlers.get("arkwarden_run_context")!({
    owner: "acme",
    repo: "core",
  });

  assert.equal(result.isError, undefined);
  assert.equal(result.structuredContent?.managed, true);
  assert.equal(result.structuredContent?.plan, "team");
  assert.deepEqual(result.structuredContent?.requiredControls, ["AC-2"]);
});

test("arkwarden_run_context reports a null plan (org with no billing plan) as none", async () => {
  const handlers = setup({
    getJson: async () => ({
      settings: null,
      oss: false,
      plan: null,
      requiredControls: [],
    }),
  });

  const result = await handlers.get("arkwarden_run_context")!({
    owner: "acme",
    repo: "core",
  });

  assert.equal(result.isError, undefined);
  assert.equal(result.structuredContent?.plan, "none");
  const [message] = result.content;
  assert.ok(message);
  assert.match(message.text, /plan: none/);
});

test("arkwarden_run_context does not call an unmanaged repo disconnected", async () => {
  const handlers = setup({ getJson: async () => ({ settings: null, oss: true, plan: null }) });
  const text = (await handlers.get("arkwarden_run_context")!({ owner: "acme", repo: "core" })).content[0]!.text;
  assert.doesNotMatch(text, /not connected|plain OSS/);
  assert.match(text, /does not say whether it is connected or scanned/);
});

test("arkwarden_run_context still fails a payload with no plan field", async () => {
  const handlers = setup({
    getJson: async () => ({ settings: null, oss: false }),
  });

  const result = await handlers.get("arkwarden_run_context")!({
    owner: "acme",
    repo: "core",
  });

  assert.equal(result.isError, true);
  const [message] = result.content;
  assert.ok(message);
  assert.match(message.text, /unrecognised run-context response/);
});

test("arkwarden_run_context fails a payload with no oss flag instead of calling the repo plain OSS", async () => {
  const handlers = setup({
    getJson: async () => ({ settings: null, plan: "team", requiredControls: [] }),
  });
  const result = await handlers.get("arkwarden_run_context")!({ owner: "acme", repo: "core" });
  assert.equal(result.isError, true);
});

test("arkwarden_run_context cleans every string and key in settings, and bounds them", async () => {
  const tag = String.fromCodePoint(0xe0041);
  const handlers = setup({
    getJson: async () => ({
      settings: { profile: `str${tag}ict`, nested: { [`a${tag}`]: ["x\u202ey", "z".repeat(50_000)] } },
      oss: false,
      plan: "team",
      requiredControls: [],
    }),
  });
  const result = await handlers.get("arkwarden_run_context")!({ owner: "acme", repo: "core" });
  assert.doesNotMatch(JSON.stringify(result.structuredContent), /\u{e0041}|\u202e/u);
  const settings = result.structuredContent?.settings as {
    profile: string;
    nested: { a: string[] };
  };
  assert.equal(settings.profile, "strict");
  assert.equal(settings.nested.a[0], "xy");
  assert.ok((settings.nested.a[1]?.length ?? 0) <= 4_000);
});

test("arkwarden_run_context says when settings were cut for size, and not when they were not", async () => {
  const cut = setup({
    getJson: async () => ({ settings: { note: "z".repeat(50_000) }, oss: false, plan: "team", requiredControls: [] }),
  });
  const cutResult = await cut.get("arkwarden_run_context")!({ owner: "acme", repo: "core" });
  assert.equal(cutResult.structuredContent?.truncated, true);
  assert.match(cutResult.content[0]!.text, /truncated: true/);

  const whole = setup({
    getJson: async () => ({ settings: { note: "fine" }, oss: false, plan: "team", requiredControls: [] }),
  });
  const wholeResult = await whole.get("arkwarden_run_context")!({ owner: "acme", repo: "core" });
  assert.equal(wholeResult.structuredContent?.truncated, false);
  assert.doesNotMatch(wholeResult.content[0]!.text, /truncated/);
});

test("arkwarden_run_context reports a null body as an unrecognised response, not a TypeError", async () => {
  for (const body of [null, [], "text", 7]) {
    const handlers = setup({ getJson: async () => body });
    const result = await handlers.get("arkwarden_run_context")!({ owner: "acme", repo: "core" });
    assert.equal(result.isError, true);
    const text = result.content[0]?.text ?? "";
    assert.match(text, /unrecognised run-context response/);
    assert.match(text, /ARKWARDEN_API_URL/);
    assert.doesNotMatch(text, /Cannot read properties/);
  }
});
