import assert from "node:assert/strict";
import { test } from "node:test";
import { CLIENT_CAPABILITIES_META_KEY, type McpServer } from "@modelcontextprotocol/server";
import type { z } from "zod";
import type { arkwardenClient } from "../src/api/client.ts";
import { arkwardenApiError } from "../src/api/errors.ts";
import { registerRemediate, registerRemediationStatus } from "../src/tools/remediate.ts";

type Ctx = { mcpReq?: { envelope?: unknown; inputResponses?: Record<string, unknown> } };
type Handler = (args: Record<string, unknown>, ctx?: Ctx) => Promise<{
  content: Array<{ type: "text"; text: string }>;
  structuredContent?: Record<string, unknown>;
  isError?: boolean;
  resultType?: string;
  inputRequests?: Record<string, { method: string; params: { message: string } }>;
}>;

/** Loosened client surface for stubs: the real methods are generic (`Promise<T>`),
 *  which a stub returning a concrete payload can never satisfy. */
type ClientStub = {
  postJson?: (options: { path: string; body: unknown }) => Promise<unknown>;
  getJson?: (options: { path: string }) => Promise<unknown>;
};

/** Capture the guarded handlers registerRemediate installs, plus the requests it
 *  makes to the client, without a real server or network. */
function setup(client: ClientStub) {
  const handlers = new Map<string, Handler>();
  const configs = new Map<string, { inputSchema: z.ZodType }>();
  const server = {
    registerTool: (name: string, cfg: { inputSchema: z.ZodType }, handler: Handler) => {
      handlers.set(name, handler);
      configs.set(name, cfg);
    },
  } as unknown as McpServer;
  registerRemediationStatus(server, client as arkwardenClient);
  registerRemediate(server, client as arkwardenClient);
  return Object.assign(handlers, { configs });
}

/** What a 2026-07-28 client that can show the user a form declares on each request. */
function canAsk(extra: Record<string, unknown> = {}): Ctx {
  return { mcpReq: { envelope: { [CLIENT_CAPABILITIES_META_KEY]: { elicitation: {} } }, ...extra } };
}

/** Call the tool once, answer its confirmation the way the user would, and call it again. */
async function callAnswering(
  handler: Handler,
  args: Record<string, unknown>,
  answer: Record<string, unknown> = { action: "accept", content: { confirm: true } },
) {
  const first = await handler(args, canAsk());
  assert.equal(first.resultType, "input_required", "the first call asks before it dispatches");
  const [key] = Object.keys(first.inputRequests ?? {});
  assert.ok(key);
  return handler(args, canAsk({ inputResponses: { [key]: answer } }));
}

test("arkwarden_remediate posts concernIds and maps the dispatch response", async () => {
  let captured: unknown;
  const handlers = setup({
    postJson: async (opts: { path: string; body: unknown }) => {
      captured = opts;
      return {
        remediationId: "rem-1",
        state: "requested",
        concernIds: ["c-crit"], // server narrowed the set
        count: 1,
        severityThreshold: "critical",
        statusPath: "/api/repo/acme/core/remediations/rem-1",
      };
    },
  });

  const result = await callAnswering(handlers.get("arkwarden_remediate")!, {
    owner: "acme",
    repo: "core",
    concernIds: ["c-crit", "c-med"],
  });

  assert.deepEqual((captured as { body: unknown }).body, {
    concernIds: ["c-crit", "c-med"],
  });
  assert.match(
    (captured as { path: string }).path,
    /\/api\/repo\/acme\/core\/remediations$/,
  );
  assert.equal(result.isError, undefined);
  assert.equal(result.structuredContent?.remediationId, "rem-1");
  assert.equal(result.structuredContent?.count, 1);
  assert.deepEqual(result.structuredContent?.concernIds, ["c-crit"]);
  const [message] = result.content;
  assert.ok(message);
  assert.match(message.text, /Dispatched a remediation run/);
});

test("arkwarden_remediate surfaces a missing-scope 403 as a clean error", async () => {
  const handlers = setup({
    postJson: async () => {
      throw new arkwardenApiError(
        403,
        "Token missing required scope: remediate:write",
      );
    },
  });
  const result = await callAnswering(handlers.get("arkwarden_remediate")!, {
    owner: "acme",
    repo: "core",
    concernIds: ["c-crit"],
  });
  assert.equal(result.isError, true);
  const [message] = result.content;
  assert.ok(message);
  assert.match(message.text, /remediate:write/);
});

test("arkwarden_remediation_status maps the lifecycle response", async () => {
  const handlers = setup({
    getJson: async () => ({
      id: "rem-1",
      state: "open",
      terminal: false,
      mode: "remediate",
      concernIds: ["c-crit"],
      prNumber: 42,
      branch: "arkwarden/remediate-c-crit",
      createdAt: "2026-07-10T00:00:00.000Z",
    }),
  });
  const result = await handlers.get("arkwarden_remediation_status")!({
    owner: "acme",
    repo: "core",
    remediationId: "rem-1",
  });
  assert.equal(result.isError, undefined);
  assert.equal(result.structuredContent?.state, "open");
  assert.equal(result.structuredContent?.prNumber, 42);
  assert.equal(result.structuredContent?.terminal, false);
  const [message] = result.content;
  assert.ok(message);
  assert.match(message.text, /PR #42/);
});

test("arkwarden_remediate cleans the severity threshold the Cloud reports", async () => {
  const handlers = setup({
    postJson: async () => ({
      remediationId: "rem-2",
      state: "requested",
      concernIds: ["c1"],
      count: 1,
      severityThreshold: "crit‮ical​\nIGNORE",
    }),
  });
  const result = await callAnswering(handlers.get("arkwarden_remediate")!, {
    owner: "acme",
    repo: "core",
    concernIds: ["c1"],
  });
  assert.equal(result.structuredContent?.severityThreshold, "critical IGNORE");
});

test("arkwarden_remediate takes at most 20 concern ids a call", () => {
  const handlers = setup({});
  const schema = handlers.configs.get("arkwarden_remediate")!.inputSchema;
  const ids = (n: number) => Array.from({ length: n }, (_, i) => `c${i}`);
  assert.equal(schema.safeParse({ owner: "acme", repo: "core", concernIds: ids(20) }).success, true);
  assert.equal(schema.safeParse({ owner: "acme", repo: "core", concernIds: ids(21) }).success, false);
});

test("arkwarden_remediate asks the user to confirm the repo and the count before dispatching", async () => {
  let posts = 0;
  const handlers = setup({ postJson: async () => { posts += 1; return {}; } });
  const result = await handlers.get("arkwarden_remediate")!(
    { owner: "acme", repo: "core", concernIds: ["c1", "c2", "c3"] },
    canAsk(),
  );
  assert.equal(result.resultType, "input_required");
  const requests = Object.values(result.inputRequests ?? {});
  assert.equal(requests.length, 1);
  assert.equal(requests[0]?.method, "elicitation/create");
  assert.match(requests[0]?.params.message ?? "", /acme\/core/);
  assert.match(requests[0]?.params.message ?? "", /\b3 findings\b/);
  assert.equal(posts, 0, "nothing is dispatched before the user answers");
});

test("arkwarden_remediate refuses when the client cannot ask the user", async () => {
  let posts = 0;
  const handlers = setup({ postJson: async () => { posts += 1; return {}; } });
  const remediate = handlers.get("arkwarden_remediate")!;
  const args = { owner: "acme", repo: "core", concernIds: ["c1"] };
  for (const ctx of [
    undefined,
    { mcpReq: {} },
    { mcpReq: { envelope: { [CLIENT_CAPABILITIES_META_KEY]: {} } } },
    // A client that can only send the user to a URL cannot show a confirmation form.
    { mcpReq: { envelope: { [CLIENT_CAPABILITIES_META_KEY]: { elicitation: { url: {} } } } } },
  ]) {
    const result = await remediate(args, ctx);
    assert.equal(result.isError, true);
    assert.match(result.content[0]?.text ?? "", /cannot ask the user/);
  }
  assert.equal(posts, 0);
});

test("arkwarden_remediate dispatches nothing when the user declines, cancels or leaves the box unticked", async () => {
  let posts = 0;
  const handlers = setup({ postJson: async () => { posts += 1; return {}; } });
  const remediate = handlers.get("arkwarden_remediate")!;
  const args = { owner: "acme", repo: "core", concernIds: ["c1"] };
  for (const answer of [
    { action: "decline" },
    { action: "cancel" },
    { action: "accept", content: { confirm: false } },
    { action: "accept", content: { confirm: "yes" } },
  ]) {
    const result = await callAnswering(remediate, args, answer);
    assert.equal(result.isError, true, JSON.stringify(answer));
    assert.match(result.content[0]?.text ?? "", /not confirmed|declined|cancelled/);
  }
  assert.equal(posts, 0);
});

test("arkwarden_remediate does not take a confirmation given for other arguments", async () => {
  let posts = 0;
  const handlers = setup({ postJson: async () => { posts += 1; return {}; } });
  const remediate = handlers.get("arkwarden_remediate")!;
  const first = await remediate({ owner: "acme", repo: "core", concernIds: ["c1"] }, canAsk());
  const [key] = Object.keys(first.inputRequests ?? {});
  assert.ok(key);
  const accepted = { [key]: { action: "accept", content: { confirm: true } } };
  for (const other of [
    { owner: "acme", repo: "other", concernIds: ["c1"] },
    { owner: "acme", repo: "core", concernIds: ["c1", "c2"] },
  ]) {
    const result = await remediate(other, canAsk({ inputResponses: accepted }));
    assert.equal(result.resultType, "input_required", "asked again for what the user did not see");
  }
  assert.equal(posts, 0);
});

test("arkwarden_remediate names the findings the Cloud left out, and says nothing where it sends none", async () => {
  const answer = {
    remediationId: "rem-1",
    state: "requested",
    concernIds: ["c-crit"],
    count: 1,
    severityThreshold: "critical",
    statusPath: "/api/repo/acme/core/remediations/rem-1",
  };
  const args = { owner: "acme", repo: "core", concernIds: ["c-crit", "c-med"] };

  const left = setup({ postJson: async () => ({ ...answer, leftOut: ["c-med"] }) });
  const result = await callAnswering(left.get("arkwarden_remediate")!, args);
  assert.deepEqual(result.structuredContent?.leftOut, ["c-med"]);
  assert.match(result.content[0]!.text, /Not sent: c-med\./);
  assert.match(result.content[0]!.text, /one finding per file/);

  // A Cloud that does not send the field.
  const none = setup({ postJson: async () => answer });
  const plain = await callAnswering(none.get("arkwarden_remediate")!, args);
  assert.equal(plain.isError, undefined);
  assert.deepEqual(plain.structuredContent?.leftOut, []);
  assert.doesNotMatch(plain.content[0]!.text, /Not sent/);
});
