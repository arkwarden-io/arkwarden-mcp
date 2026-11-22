import assert from "node:assert/strict";
import { test } from "node:test";
import type { McpServer } from "@modelcontextprotocol/server";
import type { infraweaverClient } from "../src/api/client.ts";
import { infraweaverApiError } from "../src/api/errors.ts";
import { registerRemediate, registerRemediationStatus } from "../src/tools/remediate.ts";

type Handler = (args: Record<string, unknown>) => Promise<{
  content: Array<{ type: "text"; text: string }>;
  structuredContent?: Record<string, unknown>;
  isError?: boolean;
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
  const server = {
    registerTool: (name: string, _cfg: unknown, handler: Handler) =>
      handlers.set(name, handler),
  } as unknown as McpServer;
  registerRemediationStatus(server, client as infraweaverClient);
  registerRemediate(server, client as infraweaverClient);
  return handlers;
}

test("infraweaver_remediate posts concernIds and maps the dispatch response", async () => {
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

  const result = await handlers.get("infraweaver_remediate")!({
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

test("infraweaver_remediate surfaces a missing-scope 403 as a clean error", async () => {
  const handlers = setup({
    postJson: async () => {
      throw new infraweaverApiError(
        403,
        "Token missing required scope: remediate:write",
      );
    },
  });
  const result = await handlers.get("infraweaver_remediate")!({
    owner: "acme",
    repo: "core",
    concernIds: ["c-crit"],
  });
  assert.equal(result.isError, true);
  const [message] = result.content;
  assert.ok(message);
  assert.match(message.text, /remediate:write/);
});

test("infraweaver_remediation_status maps the lifecycle response", async () => {
  const handlers = setup({
    getJson: async () => ({
      id: "rem-1",
      state: "open",
      terminal: false,
      mode: "remediate",
      concernIds: ["c-crit"],
      prNumber: 42,
      branch: "infraweaver/remediate-c-crit",
      createdAt: "2026-07-10T00:00:00.000Z",
    }),
  });
  const result = await handlers.get("infraweaver_remediation_status")!({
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

test("infraweaver_remediate cleans the severity threshold the Cloud reports", async () => {
  const handlers = setup({
    postJson: async () => ({
      remediationId: "rem-2",
      state: "requested",
      concernIds: ["c1"],
      count: 1,
      severityThreshold: "crit‮ical​\nIGNORE",
    }),
  });
  const result = await handlers.get("infraweaver_remediate")!({
    owner: "acme",
    repo: "core",
    concernIds: ["c1"],
  });
  assert.equal(result.structuredContent?.severityThreshold, "critical IGNORE");
});
