/**
 * The Streamable HTTP transport, end to end on a real socket, speaking the
 * 2026-07-28 revision through the official client.
 *
 * `httpSecurity.test.ts` pins the three predicates (loopback, bind safety, bearer
 * comparison). This pins what the APPLICATION does with them — the bearer gate is
 * mounted on /mcp and not on /healthz, a rebound Host is refused, the in-flight
 * cap 503s, CORS stays closed — and that the SDK's per-request handler is wired
 * to the real server factory: a `tools/list` over the wire names every tool.
 *
 * Both eras are asserted: the modern client, and the 2025-era `initialize`
 * handshake that some clients still open with, which goes through the same gate.
 */
import assert from "node:assert/strict";
import { createServer as createHttpServer, request as httpRequest } from "node:http";
import { type AddressInfo, createServer as createNetServer } from "node:net";
import { after, describe, it } from "node:test";
import { Client, StreamableHTTPClientTransport } from "@modelcontextprotocol/client";
import { createHttpApp, type HttpAppOptions } from "../src/httpApp.ts";

const config = {
  apiUrl: "https://cloud.example",
  apiToken: null,
  timeoutMs: 1000,
  enableWriteTools: false,
};

/** Two different callers' tokens, and one the Cloud rejects. */
const TOKEN_A = "akw_clientA_0123456789abcdef";
const TOKEN_B = "akw_clientB_fedcba9876543210";
const TOKEN_REJECTED = "akw_rejected_aaaaaaaaaaaaaaaa";
/** A well-formed token the Cloud has never heard of: the gate must refuse it. */
const TOKEN_UNKNOWN = "akw_unknown_bbbbbbbbbbbbbbbb";
/** A real token minted with one narrow scope and no `read`: whoami needs no scope, so it is valid. */
const TOKEN_NO_READ = "akw_noreadscope_cccccccccccc";
/** What the server's own config holds in one test: it must never be used. */
const TOKEN_SERVER = "akw_serverown_zzzzzzzzzzzzzzzz";

function bearer(token: string): Record<string, string> {
  return { authorization: `Bearer ${token}` };
}

type Running = { url: string; port: number; close: () => Promise<void> };
const running: Running[] = [];

/** A free loopback port. The SDK's Host validation compares the full
 *  `host:port` a client sends, so the app needs its port before it is built. */
async function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const probe = createNetServer();
    probe.on("error", reject);
    probe.listen(0, "127.0.0.1", () => {
      const { port } = probe.address() as AddressInfo;
      probe.close(() => resolve(port));
    });
  });
}

/** The Cloud every app below asks about its callers' tokens, unless a test brings its own. */
let sharedCloud: Promise<{ url: string }> | undefined;

async function start(overrides: Partial<HttpAppOptions> = {}): Promise<Running> {
  const port = await freePort();
  sharedCloud ??= startCloud();
  // A config that names no Cloud of its own is pointed at the shared one.
  const given = overrides.config ?? config;
  const resolved = given.apiUrl === config.apiUrl ? { ...given, apiUrl: (await sharedCloud).url } : given;
  const { app, close } = createHttpApp({
    host: "127.0.0.1",
    allowedHosts: [],
    allowedOrigins: [],
    maxInflight: 8,
    ...overrides,
    config: resolved,
  });
  const server = await new Promise<ReturnType<typeof app.listen>>((resolve) => {
    const s = app.listen(port, "127.0.0.1", () => resolve(s));
  });
  const handle: Running = {
    url: `http://127.0.0.1:${port}`,
    port,
    close: async () => {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      await close();
    },
  };
  running.push(handle);
  return handle;
}

after(async () => {
  await Promise.all(running.map((r) => r.close()));
});

/** A real 2026-07-28 client against the running app. Pinned to the revision,
 *  not `auto`: the client's default negotiation is the 2025 connect sequence,
 *  covered by its own cases below. */
async function connect(
  url: string,
  headers: Record<string, string> = bearer(TOKEN_A),
): Promise<Client> {
  const client = new Client(
    { name: "httpApp-test", version: "0.0.0" },
    { versionNegotiation: { mode: { pin: "2026-07-28" } } },
  );
  await client.connect(
    new StreamableHTTPClientTransport(new URL(`${url}/mcp`), { requestInit: { headers } }),
  );
  return client;
}

/**
 * What a hosted server lists with write tools off, which is the default. It does not list
 * arkwarden_verify_keyless: that tool reads a directory of the machine the server runs on, which a
 * remote caller must not be able to name.
 */
const ALL_TOOLS = [
  "arkwarden_crosswalk",
  "arkwarden_evidence_export",
  "arkwarden_findings",
  "arkwarden_health_score",
  "arkwarden_policy_rules",
  "arkwarden_remediation_status",
  "arkwarden_run_context",
  "arkwarden_verify_evidence",
];

describe("healthz", () => {
  it("is open and reports only that the service is up", async () => {
    const { url } = await start();
    const res = await fetch(`${url}/healthz`);
    assert.equal(res.status, 200);
    assert.deepEqual(await res.json(), { status: "ok", service: "arkwarden-mcp" });
  });

  it("does not tell an unauthenticated caller whether an org token is configured", async () => {
    const { url } = await start({ config: { ...config, apiToken: "akw_real" } });
    const body = (await (await fetch(`${url}/healthz`)).json()) as Record<string, unknown>;
    assert.deepEqual(body, { status: "ok", service: "arkwarden-mcp" });
  });

  it("stays reachable on the loopback names when ALLOWED_HOSTS names only the public host", async () => {
    // The Dockerfile's healthcheck dials 127.0.0.1; an explicit list used to 403 it.
    const { url } = await start({ allowedHosts: ["mcp.example.com"] });
    assert.equal((await fetch(`${url}/healthz`)).status, 200);
  });
});

describe("/mcp — the 2026-07-28 surface", () => {
  it("lists every registered tool, in registration order, for a modern client", async () => {
    const { url } = await start();
    const client = await connect(url);
    try {
      const { tools } = await client.listTools();
      assert.deepEqual(
        tools.map((t) => t.name).sort(),
        [...ALL_TOOLS].sort(),
      );
      // Every tool ships an output schema and annotations — the conformance
      // notes in MCP-PROTOCOL.md.
      for (const tool of tools) {
        assert.ok(tool.outputSchema, `${tool.name} has no outputSchema`);
        assert.ok(tool.annotations, `${tool.name} has no annotations`);
      }
    } finally {
      await client.close();
    }
  });

  it("does not offer the directory-reading verify tool to a remote caller", async () => {
    const { url } = await start();
    const client = await connect(url);
    try {
      const { tools } = await client.listTools();
      assert.ok(!tools.some((t) => t.name === "arkwarden_verify_keyless"));
    } finally {
      await client.close();
    }
  });

  it("does not list the write tool unless write tools are enabled", async () => {
    const { url } = await start();
    const client = await connect(url);
    try {
      const { tools } = await client.listTools();
      assert.ok(!tools.some((t) => t.name === "arkwarden_remediate"));
    } finally {
      await client.close();
    }
  });

  it("lists the write tool when write tools are enabled", async () => {
    const { url } = await start({ config: { ...config, enableWriteTools: true } });
    const client = await connect(url);
    try {
      const { tools } = await client.listTools();
      assert.deepEqual(
        tools.map((t) => t.name).sort(),
        [...ALL_TOOLS, "arkwarden_remediate"].sort(),
      );
    } finally {
      await client.close();
    }
  });

  it("refuses to call the write tool when write tools are off", async () => {
    const { url } = await start();
    const client = await connect(url);
    try {
      const result = await client
        .callTool({
          name: "arkwarden_remediate",
          arguments: { owner: "acme", repo: "core", concernIds: ["c1"] },
        })
        .catch((e: unknown) => e);
      const refused =
        result instanceof Error || (result as { isError?: boolean }).isError === true;
      assert.ok(refused, "an unlisted write tool must not run");
    } finally {
      await client.close();
    }
  });

  it("calls a tool end to end — the offline verifier — and returns structured content", async () => {
    const { url } = await start();
    const client = await connect(url);
    try {
      const result = await client.callTool({
        name: "arkwarden_verify_evidence",
        arguments: { bundle: { schema: "x", org: "acme" } },
      });
      assert.equal(result.isError, undefined);
      assert.ok(result.structuredContent);
      assert.equal(typeof (result.structuredContent as { hashMatches?: unknown }).hashMatches, "boolean");
    } finally {
      await client.close();
    }
  });

  it("answers GET and DELETE /mcp with a JSON-RPC 405 — there are no sessions to stream or end", async () => {
    const { url } = await start();
    for (const method of ["GET", "DELETE"]) {
      const res = await fetch(`${url}/mcp`, { method, headers: bearer(TOKEN_A) });
      assert.equal(res.status, 405, method);
      const body = (await res.json()) as { error: { code: number; message: string } };
      assert.equal(body.error.code, -32000);
      assert.match(body.error.message, /Method not allowed/);
    }
  });

  it("refuses a rebound Host header (DNS-rebinding protection)", async () => {
    const { port } = await start();
    // `fetch` will not let a caller forge Host; node:http will. The same app
    // answers a modern client for its real host (above), so only the forged
    // Host explains the refusal.
    const status = await new Promise<number>((resolve, reject) => {
      const req = httpRequest(
        {
          host: "127.0.0.1",
          port,
          method: "POST",
          path: "/mcp",
          headers: {
            "content-type": "application/json",
            accept: "application/json, text/event-stream",
            host: "evil.example",
            ...bearer(TOKEN_A),
          },
        },
        (res) => {
          res.resume();
          res.on("end", () => resolve(res.statusCode ?? 0));
        },
      );
      req.on("error", reject);
      req.end(JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }));
    });
    assert.equal(status, 403);
  });

  it("503s once the in-flight cap is reached, with a JSON-RPC error", async () => {
    const { url } = await start({ maxInflight: 0 });
    const res = await fetch(`${url}/mcp`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
        ...bearer(TOKEN_A),
      },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });
    assert.equal(res.status, 503);
    const body = (await res.json()) as { error: { code: number; message: string } };
    assert.equal(body.error.code, -32000);
    assert.match(body.error.message, /capacity/);
  });

  it("ends a subscriptions/listen request at once, so it holds no in-flight slot", async () => {
    const { url } = await start({ maxInflight: 1 });
    const res = await fetch(`${url}/mcp`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
        "mcp-protocol-version": "2026-07-28",
        "mcp-method": "subscriptions/listen",
        ...bearer(TOKEN_A),
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "subscriptions/listen",
        params: {
          notifications: { toolsListChanged: true },
          _meta: {
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientInfo": { name: "listener", version: "0" },
            "io.modelcontextprotocol/clientCapabilities": {},
          },
        },
      }),
      // A stream left open fails here instead of hanging the suite.
      signal: AbortSignal.timeout(3000),
    });
    assert.match(await res.text(), /Subscription limit reached/);
    const client = await connect(url);
    const { tools } = await client.listTools();
    assert.equal(tools.length, ALL_TOOLS.length);
    await client.close();
  });

  it("releases the in-flight slot when a request completes", async () => {
    const { url } = await start({ maxInflight: 1 });
    for (let i = 0; i < 3; i += 1) {
      const client = await connect(url);
      const { tools } = await client.listTools();
      assert.equal(tools.length, ALL_TOOLS.length, `request ${i + 1} was refused`);
      await client.close();
    }
  });
});

/** One raw JSON-RPC POST, as a 2025-era client sends it. */
async function post(url: string, body: unknown, headers: Record<string, string> = bearer(TOKEN_A)) {
  const res = await fetch(`${url}/mcp`, {
    method: "POST",
    headers: { "content-type": "application/json", accept: "application/json, text/event-stream", ...headers },
    body: JSON.stringify(body),
  });
  const text = await res.text();
  const data = text.split("\n").find((line) => line.startsWith("data:"));
  return { status: res.status, body: JSON.parse(data ? data.slice(5) : text) };
}

function initialize(protocolVersion: string) {
  return {
    jsonrpc: "2.0",
    id: 1,
    method: "initialize",
    params: { protocolVersion, capabilities: { elicitation: {} }, clientInfo: { name: "older", version: "0" } },
  };
}

describe("/mcp — 2025-era clients", () => {
  for (const version of ["2025-11-25", "2025-06-18", "2025-03-26"]) {
    it(`answers a ${version} handshake with that version`, async () => {
      const { url } = await start();
      const res = await post(url, initialize(version));
      assert.equal(res.status, 200);
      assert.equal(res.body.result.protocolVersion, version);
    });
  }

  it("lists and calls tools for the SDK client's default 2025 handshake", async () => {
    const { url } = await start();
    const client = new Client({ name: "older", version: "0" });
    await client.connect(
      new StreamableHTTPClientTransport(new URL(`${url}/mcp`), { requestInit: { headers: bearer(TOKEN_A) } }),
    );
    try {
      assert.equal(client.getNegotiatedProtocolVersion(), "2025-11-25");
      const { tools } = await client.listTools();
      assert.deepEqual(tools.map((t) => t.name).sort(), [...ALL_TOOLS].sort());
      const result = await client.callTool({
        name: "arkwarden_verify_evidence",
        arguments: { bundle: { schema: "x", org: "acme" } },
      });
      assert.ok(result.structuredContent);
    } finally {
      await client.close();
    }
  });

  it("asks a 2025-era caller for a token like any other", async () => {
    const { url } = await start();
    assert.equal((await post(url, initialize("2025-11-25"), {})).status, 401);
    assert.equal((await post(url, initialize("2025-11-25"), bearer(TOKEN_UNKNOWN))).status, 401);
  });

  it("refuses a batch, which would run many calls in one in-flight slot", async () => {
    const { url } = await start();
    const call = (id: number) => ({ jsonrpc: "2.0", id, method: "tools/list" });
    const res = await post(url, [call(1), call(2)]);
    assert.equal(res.status, 400);
    assert.equal(res.body.error.code, -32600);
  });

  it("does not dispatch a fix run it cannot ask the user about", async () => {
    const { url } = await start({ config: { ...config, enableWriteTools: true } });
    const res = await post(url, {
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: { name: "arkwarden_remediate", arguments: { owner: "acme", repo: "core", concernIds: ["c1"] } },
    });
    assert.equal(res.body.result.isError, true);
    assert.match(res.body.result.content[0].text, /cannot ask the user/);
  });
});

describe("bearer gate", () => {
  it("401s /mcp without a token, with a mis-shaped token, and with a non-Bearer scheme", async () => {
    const { url } = await start();
    const attempts: Record<string, string>[] = [
      {},
      { authorization: "Bearer wrong-token" },
      { authorization: "Bearer akw_short" },
      { authorization: `Basic ${TOKEN_A}` },
      { authorization: TOKEN_A },
    ];
    for (const headers of attempts) {
      const res = await fetch(`${url}/mcp`, {
        method: "POST",
        headers: { "content-type": "application/json", ...headers },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
      });
      assert.equal(res.status, 401, JSON.stringify(headers));
      assert.match(res.headers.get("www-authenticate") ?? "", /^Bearer /);
      const body = (await res.json()) as { error: { code: number }; id: unknown };
      assert.equal(body.error.code, -32001);
      assert.equal(body.id, null);
    }
  });

  it("serves a modern client that sends a well-formed token", async () => {
    const { url } = await start();
    const client = await connect(url, bearer(TOKEN_A));
    try {
      const { tools } = await client.listTools();
      assert.equal(tools.length, ALL_TOOLS.length);
    } finally {
      await client.close();
    }
  });

  it("refuses a client with no token even when the server's own config holds one", async () => {
    const { url } = await start({ config: { ...config, apiToken: TOKEN_SERVER } });
    const res = await fetch(`${url}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });
    assert.equal(res.status, 401);
  });

  it("leaves /healthz reachable without the token — a container healthcheck has none", async () => {
    const { url } = await start();
    assert.equal((await fetch(`${url}/healthz`)).status, 200);
  });
});

describe("CORS", () => {
  it("is OFF by default — no origin is ever echoed", async () => {
    const { url } = await start();
    const res = await fetch(`${url}/healthz`, { headers: { origin: "https://ide.example" } });
    assert.equal(res.headers.get("access-control-allow-origin"), null);
  });

  it("answers a preflight 204 for an allowed origin and 403 for any other", async () => {
    const { url } = await start({ allowedOrigins: ["https://ide.example"] });

    const ok = await fetch(`${url}/mcp`, {
      method: "OPTIONS",
      headers: { origin: "https://ide.example", "access-control-request-method": "POST" },
    });
    assert.equal(ok.status, 204);
    assert.equal(ok.headers.get("access-control-allow-origin"), "https://ide.example");
    assert.equal(ok.headers.get("vary"), "Origin");
    assert.equal(ok.headers.get("access-control-allow-methods"), "POST, OPTIONS");
    // The 2026-07-28 request headers are allowed; the session-era one is not.
    const allowHeaders = ok.headers.get("access-control-allow-headers")?.toLowerCase() ?? "";
    assert.ok(allowHeaders.includes("mcp-method"));
    assert.ok(allowHeaders.includes("mcp-protocol-version"));
    assert.equal(allowHeaders.includes("mcp-session-id"), false);

    const denied = await fetch(`${url}/mcp`, {
      method: "OPTIONS",
      headers: { origin: "https://evil.example", "access-control-request-method": "POST" },
    });
    assert.equal(denied.status, 403);
    assert.equal(denied.headers.get("access-control-allow-origin"), null);
  });

  it("answers an OPTIONS request 403 when CORS is off, before the body parser and the bearer gate", async () => {
    const { url } = await start();
    // A malformed 3 MB body: were it parsed, the answer would be the JSON parse error (400).
    const res = await fetch(`${url}/mcp`, {
      method: "OPTIONS",
      headers: { "content-type": "application/json", origin: "https://ide.example" },
      body: `{"x":${"a".repeat(3_000_000)}`,
    });
    assert.equal(res.status, 403);
    assert.equal(res.headers.get("access-control-allow-origin"), null);
    assert.equal(await res.text(), "");
  });

  it("answers an OPTIONS request from an unlisted origin 403 even with CORS on, and without a token", async () => {
    const { url } = await start({ allowedOrigins: ["https://ide.example"] });
    const res = await fetch(`${url}/mcp`, {
      method: "OPTIONS",
      headers: { "content-type": "application/json", origin: "https://evil.example" },
      body: "{not json",
    });
    assert.equal(res.status, 403);
    assert.equal(res.headers.get("access-control-allow-origin"), null);
  });

  it("lets an allowed origin's preflight past the bearer gate — a preflight carries no Authorization", async () => {
    const { url } = await start({ allowedOrigins: ["https://ide.example"] });
    const res = await fetch(`${url}/mcp`, {
      method: "OPTIONS",
      headers: { origin: "https://ide.example", "access-control-request-method": "POST" },
    });
    assert.equal(res.status, 204);
  });
});

/** A raw POST to /mcp through node:http, which — unlike `fetch` — lets the
 *  caller forge Host and Origin. */
async function rawPost(
  port: number,
  headers: Record<string, string>,
  body = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
): Promise<{ status: number; contentType: string; text: string }> {
  return new Promise((resolve, reject) => {
    const req = httpRequest(
      {
        host: "127.0.0.1",
        port,
        method: "POST",
        path: "/mcp",
        headers: {
          "content-type": "application/json",
          accept: "application/json, text/event-stream",
          ...bearer(TOKEN_A),
          ...headers,
        },
      },
      (res) => {
        let text = "";
        res.setEncoding("utf8");
        res.on("data", (chunk: string) => {
          text += chunk;
        });
        res.on("end", () =>
          resolve({
            status: res.statusCode ?? 0,
            contentType: String(res.headers["content-type"] ?? ""),
            text,
          }),
        );
      },
    );
    req.on("error", reject);
    req.end(body);
  });
}

describe("DNS-rebinding protection on any loopback bind", () => {
  // The SDK only applies its localhost validation to a bind of exactly
  // 127.0.0.1, localhost or ::1. Every other address in 127.0.0.0/8 is just as
  // loopback — and used to get no Host/Origin validation at all.
  it("refuses a forged Host when bound to 127.0.0.2", async () => {
    const { port } = await start({ host: "127.0.0.2" });
    const res = await rawPost(port, { host: "evil.example" });
    assert.equal(res.status, 403);
  });

  it("refuses a forged Origin when bound to 127.0.0.2", async () => {
    const { port } = await start({ host: "127.0.0.2" });
    const res = await rawPost(port, { host: `127.0.0.2:${port}`, origin: "https://evil.example" });
    assert.equal(res.status, 403);
  });

  it("still serves the address it is bound to", async () => {
    const { port } = await start({ host: "127.0.0.2" });
    for (const host of [`127.0.0.2:${port}`, `localhost:${port}`]) {
      const res = await rawPost(port, { host });
      assert.notEqual(res.status, 403, host);
    }
  });
});

describe("ARKWARDEN_MCP_ALLOWED_HOSTS entries", () => {
  // The SDK compares hostnames only; a `host:port` entry used to 403 everything.
  it("accept a host:port entry, matching on the hostname", async () => {
    const { port } = await start({
      host: "0.0.0.0",
      allowedHosts: ["mcp.example.com:3010", "[::1]:3010"],
    });
    for (const host of ["mcp.example.com:3010", "mcp.example.com", "[::1]:3010"]) {
      const res = await rawPost(port, { host });
      assert.notEqual(res.status, 403, host);
    }
    assert.equal((await rawPost(port, { host: "evil.example" })).status, 403);
  });
});

describe("errors are JSON-RPC, never Express's HTML page", () => {
  it("answers a malformed JSON body with a -32700 parse error and no stack", async () => {
    const { port } = await start();
    const res = await rawPost(port, { host: `127.0.0.1:${port}` }, '{"jsonrpc": "2.0", "id": 1,');
    assert.equal(res.status, 400);
    assert.match(res.contentType, /^application\/json/);
    const body = JSON.parse(res.text) as { jsonrpc: string; error: { code: number }; id: unknown };
    assert.equal(body.jsonrpc, "2.0");
    assert.equal(body.error.code, -32700);
    assert.equal(body.id, null);
    assert.equal(/\bat .*\(.*:\d+:\d+\)/.test(res.text), false, "no stack frame leaks");
    assert.equal(res.text.includes("node_modules"), false);
  });

  it("answers an oversized body with a JSON-RPC error, keeping the 413", async () => {
    const { port } = await start();
    const res = await rawPost(port, { host: `127.0.0.1:${port}` }, JSON.stringify({ pad: "x".repeat(5 * 1024 * 1024) }));
    assert.equal(res.status, 413);
    assert.match(res.contentType, /^application\/json/);
    assert.equal((JSON.parse(res.text) as { error: { code: number } }).error.code, -32603);
  });
});

describe("nothing is read before the bearer check", () => {
  /** Send headers and part of a body, then stall: the shape of the flood. */
  function stalledPost(
    port: number,
    headers: Record<string, string>,
    declared: number,
  ): Promise<{ status: number; sentBeforeAnswer: number }> {
    return new Promise((resolve, reject) => {
      let sent = 0;
      const req = httpRequest(
        {
          host: "127.0.0.1",
          port,
          path: "/mcp",
          method: "POST",
          headers: { "content-type": "application/json", "content-length": String(declared), ...headers },
        },
        (res) => {
          res.resume();
          resolve({ status: res.statusCode ?? 0, sentBeforeAnswer: sent });
          req.destroy();
        },
      );
      req.on("error", () => {});
      const chunk = Buffer.alloc(64 * 1024, 0x20);
      req.write(chunk, () => {
        sent += chunk.length;
      });
      setTimeout(() => reject(new Error("no answer while the body stalled")), 3000).unref();
    });
  }

  it("answers 401 to a stalled, unauthenticated body without waiting for it", async () => {
    const { port } = await start();
    const result = await stalledPost(port, {}, 3_900_000);
    assert.equal(result.status, 401);
  });

  it("answers a malformed unauthenticated body with 401, not a parse error", async () => {
    const { url } = await start();
    const res = await fetch(`${url}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: "{not json",
    });
    assert.equal(res.status, 401);
  });

  it("counts a request against the in-flight cap before its body is read", async () => {
    const { port } = await start({ maxInflight: 1 });
    // Two stalled bodies: the first holds the only slot, the second is refused at once.
    const first = new Promise<void>((resolve) => {
      const req = httpRequest(
        {
          host: "127.0.0.1",
          port,
          path: "/mcp",
          method: "POST",
          headers: {
            "content-type": "application/json",
            "content-length": "1000000",
            ...bearer(TOKEN_A),
          },
        },
        (res) => res.resume(),
      );
      req.on("error", () => {});
      req.write(" ", () => resolve());
      after(() => void req.destroy());
    });
    await first;
    await new Promise((r) => setTimeout(r, 50));
    const second = await stalledPost(port, bearer(TOKEN_A), 1_000_000);
    assert.equal(second.status, 503);
  });
});

describe("a body that does not arrive", () => {
  const toolsList = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" });
  const mcpHeaders = { "content-type": "application/json", accept: "application/json, text/event-stream" };

  /** Headers plus a first byte of a large declared body, then silence: a slot held by a trickle. */
  function trickle(port: number, token: string): Promise<{ status: number; req: ReturnType<typeof httpRequest> }> {
    return new Promise((resolve, reject) => {
      const req = httpRequest(
        {
          host: "127.0.0.1",
          port,
          path: "/mcp",
          method: "POST",
          headers: { "content-type": "application/json", "content-length": "4000000", ...bearer(token) },
        },
        (res) => {
          res.resume();
          resolve({ status: res.statusCode ?? 0, req });
        },
      );
      req.on("error", () => {});
      req.write(" ");
      after(() => void req.destroy());
      setTimeout(() => reject(new Error("no answer while the body stalled")), 3000).unref();
    });
  }

  it("is answered 408 once its deadline passes, whichever token holds the slot", async () => {
    const { port } = await start({ bodyTimeoutMs: 150 });
    const [a, b] = await Promise.all([trickle(port, TOKEN_A), trickle(port, TOKEN_B)]);
    assert.equal(a.status, 408);
    assert.equal(b.status, 408);
  });

  it("frees its in-flight slot at the deadline, so the next caller is served", async () => {
    const { url, port } = await start({ maxInflight: 1, bodyTimeoutMs: 150 });
    const held = trickle(port, TOKEN_A);
    // Until the deadline the only slot is taken, and the next caller is told so.
    await new Promise((r) => setTimeout(r, 40));
    const refused = await fetch(`${url}/mcp`, { method: "POST", headers: { ...mcpHeaders, ...bearer(TOKEN_B) }, body: toolsList });
    assert.equal(refused.status, 503);
    assert.equal((await held).status, 408);
    await new Promise((r) => setTimeout(r, 50));
    const client = await connect(url, bearer(TOKEN_B));
    assert.ok((await client.listTools()).tools.length > 0);
    await client.close();
  });

  it("does not touch a request whose body arrived in time, however long its tool call runs", async () => {
    const { url } = await start({ bodyTimeoutMs: 50 });
    const client = await connect(url, bearer(TOKEN_A));
    await new Promise((r) => setTimeout(r, 120));
    const { tools } = await client.listTools();
    assert.ok(tools.length > 0);
    await client.close();
  });
});

/** A stand-in Cloud on a loopback port: it records which token each call carried and
 *  answers with a finding named for the caller, so a leak between callers shows up in
 *  the result. */
async function startCloud(): Promise<{
  url: string;
  calls: Array<{ path: string; authorization?: string }>;
  probes: Array<string | undefined>;
}> {
  const calls: Array<{ path: string; authorization?: string }> = [];
  const probes: Array<string | undefined> = [];
  const server = createHttpServer((req, res) => {
    const authorization = req.headers.authorization;
    // The route the server asks about a token before it serves it.
    if (req.url === "/api/v1/whoami") {
      probes.push(authorization);
      if (authorization === `Bearer ${TOKEN_UNKNOWN}`) {
        res.writeHead(401, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: "Invalid token" }));
      } else {
        const scopes = authorization === `Bearer ${TOKEN_NO_READ}` ? ["scim:write"] : ["read"];
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ org_id: "org-1", scopes, kind: "org_token" }));
      }
      return;
    }
    calls.push({ path: req.url ?? "", ...(authorization ? { authorization } : {}) });
    if (authorization === `Bearer ${TOKEN_REJECTED}`) {
      res.writeHead(401, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: "unauthorized" }));
      return;
    }
    const rule =
      authorization === `Bearer ${TOKEN_A}`
        ? "ruleOfA"
        : authorization === `Bearer ${TOKEN_B}`
          ? "ruleOfB"
          : "ruleOfSomeoneElse";
    res.writeHead(200, { "content-type": "application/json" });
    res.end(
      JSON.stringify({
        bomFormat: "CycloneDX",
        vulnerabilities: [
          {
            "bom-ref": `arkwarden:finding:${rule}`,
            id: rule,
            ratings: [{ severity: "high" }],
            analysis: { state: "in_triage" },
            properties: [{ name: "arkwarden:assessability", value: "fail" }],
          },
        ],
      }),
    );
  });
  const port = await new Promise<number>((resolve) => {
    server.listen(0, "127.0.0.1", () => resolve((server.address() as AddressInfo).port));
  });
  running.push({
    url: `http://127.0.0.1:${port}`,
    port,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  });
  return { url: `http://127.0.0.1:${port}`, calls, probes };
}

async function findingsFor(client: Client, repo: string) {
  const result = await client.callTool({
    name: "arkwarden_findings",
    arguments: { owner: "acme", repo },
  });
  return {
    result,
    rules: ((result.structuredContent as { findings?: Array<{ ruleId: string }> } | undefined)
      ?.findings ?? []).map((f) => f.ruleId),
  };
}

describe("each client's own token reaches the Cloud", () => {
  it("asks the Cloud with the caller's token and keeps a cache entry per token", async () => {
    const cloud = await startCloud();
    // The server's own config holds a token too: it must never be the one sent.
    const { url } = await start({ config: { ...config, apiUrl: cloud.url, apiToken: TOKEN_SERVER } });
    const a = await connect(url, bearer(TOKEN_A));
    const b = await connect(url, bearer(TOKEN_B));
    try {
      const first = await findingsFor(a, "isolation");
      assert.deepEqual(first.rules, ["ruleOfA"]);
      assert.deepEqual(
        cloud.calls.map((c) => c.authorization),
        [`Bearer ${TOKEN_A}`],
      );

      // The same repository for a different caller is its own Cloud call and its own
      // answer: A's cached copy is not served to B.
      const second = await findingsFor(b, "isolation");
      assert.deepEqual(second.rules, ["ruleOfB"]);
      assert.deepEqual(
        cloud.calls.map((c) => c.authorization),
        [`Bearer ${TOKEN_A}`, `Bearer ${TOKEN_B}`],
      );

      // Each caller's repeat is served from that caller's own entry, with no new call.
      assert.deepEqual((await findingsFor(a, "isolation")).rules, ["ruleOfA"]);
      assert.deepEqual((await findingsFor(b, "isolation")).rules, ["ruleOfB"]);
      assert.equal(cloud.calls.length, 2);

      assert.ok(
        cloud.calls.every((c) => c.authorization !== `Bearer ${TOKEN_SERVER}`),
        "the server's own token is never forwarded",
      );
    } finally {
      await a.close();
      await b.close();
    }
  });

  it("tells a hosted client whose token the Cloud turns down to send a valid one, not to set a server variable", async () => {
    const cloud = await startCloud();
    const { url } = await start({ config: { ...config, apiUrl: cloud.url } });
    // Accepted at the gate, then refused by the data route (revoked in between).
    const client = await connect(url, bearer(TOKEN_REJECTED));
    try {
      const { result } = await findingsFor(client, "revoked");
      assert.equal(result.isError, true);
      const text = JSON.stringify(result.content);
      assert.doesNotMatch(text, /ARKWARDEN_API_TOKEN/);
      assert.match(text, /Send a valid akw_… token/);
    } finally {
      await client.close();
    }
  });

  it("sends no Cloud call for a request without a token", async () => {
    const cloud = await startCloud();
    const { url } = await start({ config: { ...config, apiUrl: cloud.url, apiToken: TOKEN_SERVER } });
    const res = await fetch(`${url}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json, text/event-stream" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "arkwarden_findings", arguments: { owner: "acme", repo: "anon" } },
      }),
    });
    assert.equal(res.status, 401);
    assert.equal(cloud.calls.length, 0);
  });
});

describe("a token never appears in a log line, a response or an error", () => {
  it("keeps every token out of stderr, tool results and refusals, with debug logging on", async () => {
    const cloud = await startCloud();
    const { url } = await start({ config: { ...config, apiUrl: cloud.url, apiToken: TOKEN_SERVER } });

    const written: string[] = [];
    const realWrite = process.stderr.write;
    const realLevel = process.env.ARKWARDEN_MCP_LOG_LEVEL;
    process.env.ARKWARDEN_MCP_LOG_LEVEL = "debug";
    process.stderr.write = ((chunk: string | Uint8Array) => {
      written.push(String(chunk));
      return true;
    }) as typeof process.stderr.write;

    const seen: string[] = [];
    // A credential that is not shaped like a token is refused, and is not echoed back.
    const bogus = "akw_bogus!with!bangs_0123456789";
    try {
      const a = await connect(url, bearer(TOKEN_A));
      const rejected = await connect(url, bearer(TOKEN_REJECTED));
      try {
        seen.push(JSON.stringify((await findingsFor(a, "logs")).result));
        // The Cloud turns this token down: the tool says so, and does not repeat it.
        const refused = await findingsFor(rejected, "logs");
        assert.equal(refused.result.isError, true);
        seen.push(JSON.stringify(refused.result));
      } finally {
        await a.close();
        await rejected.close();
      }
      const gate = await fetch(`${url}/mcp`, {
        method: "POST",
        headers: { "content-type": "application/json", authorization: `Bearer ${bogus}` },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
      });
      assert.equal(gate.status, 401);
      seen.push(await gate.text(), JSON.stringify([...gate.headers]));
    } finally {
      process.stderr.write = realWrite;
      if (realLevel === undefined) delete process.env.ARKWARDEN_MCP_LOG_LEVEL;
      else process.env.ARKWARDEN_MCP_LOG_LEVEL = realLevel;
    }

    assert.ok(written.length > 0, "the run did log, so the check below means something");
    const everything = [...written, ...seen].join("\n");
    for (const secret of [TOKEN_A, TOKEN_B, TOKEN_REJECTED, TOKEN_SERVER, bogus]) {
      assert.equal(everything.includes(secret), false, `${secret.slice(0, 14)}… leaked`);
    }
  });
});

describe("a token is checked against the Cloud before anything runs", () => {
  const toolsList = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" });
  const mcpHeaders = { "content-type": "application/json", accept: "application/json, text/event-stream" };

  /** A Cloud that answers every call with `status`: an outage when it is a 5xx. */
  async function startBrokenCloud(status: number): Promise<{ url: string; hits: () => number }> {
    let hits = 0;
    const server = createHttpServer((_req, res) => {
      hits += 1;
      res.writeHead(status, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: "down" }));
    });
    const port = await new Promise<number>((resolve) => {
      server.listen(0, "127.0.0.1", () => resolve((server.address() as AddressInfo).port));
    });
    running.push({
      url: `http://127.0.0.1:${port}`,
      port,
      close: () => new Promise<void>((resolve) => server.close(() => resolve())),
    });
    return { url: `http://127.0.0.1:${port}`, hits: () => hits };
  }

  it("refuses a well-formed token the Cloud does not know, without running a tool or reading the body", async () => {
    const cloud = await startCloud();
    const { url } = await start({ config: { ...config, apiUrl: cloud.url } });
    // The token-free tools are the ones a stranger wanted: none may run.
    const res = await fetch(`${url}/mcp`, {
      method: "POST",
      headers: { ...mcpHeaders, ...bearer(TOKEN_UNKNOWN) },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "arkwarden_verify_evidence", arguments: { bundle: { schema: "x" } } },
      }),
    });
    assert.equal(res.status, 401);
    assert.match(res.headers.get("www-authenticate") ?? "", /^Bearer /);
    const body = (await res.json()) as { error: { code: number; message: string } };
    assert.equal(body.error.code, -32001);
    assert.match(body.error.message, /did not accept/);
    assert.equal(body.error.message.includes(TOKEN_UNKNOWN), false);
    assert.deepEqual(cloud.probes, [`Bearer ${TOKEN_UNKNOWN}`]);
    assert.equal(cloud.calls.length, 0);
  });

  it("answers 401 to an unknown token whose body never arrives", async () => {
    const cloud = await startCloud();
    const { port } = await start({ config: { ...config, apiUrl: cloud.url } });
    const status = await new Promise<number>((resolve, reject) => {
      const req = httpRequest(
        {
          host: "127.0.0.1",
          port,
          path: "/mcp",
          method: "POST",
          headers: { "content-type": "application/json", "content-length": "3900000", ...bearer(TOKEN_UNKNOWN) },
        },
        (res) => {
          res.resume();
          resolve(res.statusCode ?? 0);
          req.destroy();
        },
      );
      req.on("error", () => {});
      req.write(Buffer.alloc(64 * 1024, 0x20));
      setTimeout(() => reject(new Error("no answer while the body stalled")), 3000).unref();
    });
    assert.equal(status, 401);
  });

  it("asks the Cloud once per token and serves the repeats from its answer", async () => {
    const cloud = await startCloud();
    const { url } = await start({ config: { ...config, apiUrl: cloud.url } });
    for (let i = 0; i < 3; i += 1) {
      const client = await connect(url, bearer(TOKEN_A));
      await client.listTools();
      await client.close();
    }
    assert.deepEqual(cloud.probes, [`Bearer ${TOKEN_A}`]);
  });

  it("remembers a refusal only briefly, and an acceptance for longer", async () => {
    const cloud = await startCloud();
    const clock = { t: 1_000_000 };
    const { url } = await start({
      config: { ...config, apiUrl: cloud.url },
      tokenCheck: { now: () => clock.t, positiveTtlMs: 60_000, negativeTtlMs: 5_000 },
    });
    const post = (token: string) =>
      fetch(`${url}/mcp`, { method: "POST", headers: { ...mcpHeaders, ...bearer(token) }, body: toolsList });

    assert.equal((await post(TOKEN_UNKNOWN)).status, 401);
    assert.equal((await post(TOKEN_UNKNOWN)).status, 401);
    assert.equal(cloud.probes.length, 1, "the second refusal came from memory");
    clock.t += 5_001;
    assert.equal((await post(TOKEN_UNKNOWN)).status, 401);
    assert.equal(cloud.probes.length, 2, "a refusal is asked again once its few seconds are up");

    assert.notEqual((await post(TOKEN_A)).status, 401);
    clock.t += 30_000;
    assert.notEqual((await post(TOKEN_A)).status, 401);
    assert.equal(cloud.probes.filter((p) => p === `Bearer ${TOKEN_A}`).length, 1);
    clock.t += 31_000;
    assert.notEqual((await post(TOKEN_A)).status, 401);
    assert.equal(
      cloud.probes.filter((p) => p === `Bearer ${TOKEN_A}`).length,
      2,
      "an acceptance is asked again after a minute, so a revoked token stops working",
    );
  });

  it("serves a real token whatever scopes it holds, because whoami needs none", async () => {
    const cloud = await startCloud();
    const { url } = await start({ config: { ...config, apiUrl: cloud.url } });
    const res = await fetch(`${url}/mcp`, {
      method: "POST",
      headers: { ...mcpHeaders, ...bearer(TOKEN_NO_READ) },
      body: toolsList,
    });
    assert.notEqual(res.status, 401);
    assert.notEqual(res.status, 503);
  });

  it("fails closed with a 503 while the Cloud is down, and serves again when it is back", async () => {
    const broken = await startBrokenCloud(502);
    const clock = { t: 1_000_000 };
    const { url } = await start({
      config: { ...config, apiUrl: broken.url },
      tokenCheck: { now: () => clock.t },
    });
    const res = await fetch(`${url}/mcp`, {
      method: "POST",
      headers: { ...mcpHeaders, ...bearer(TOKEN_A) },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/call",
        params: { name: "arkwarden_verify_evidence", arguments: { bundle: { schema: "x" } } },
      }),
    });
    assert.equal(res.status, 503);
    assert.equal(res.headers.get("retry-after"), "5");
    const body = (await res.json()) as { error: { code: number; message: string } };
    assert.match(body.error.message, /Cannot confirm your token/);
    assert.equal(body.error.message.includes(TOKEN_A), false);

    // An outage is not remembered: the next request asks again.
    await fetch(`${url}/mcp`, { method: "POST", headers: { ...mcpHeaders, ...bearer(TOKEN_A) }, body: toolsList });
    assert.equal(broken.hits(), 2);
  });

  it("fails closed when the Cloud cannot be reached at all", async () => {
    const dead = await freePort();
    const { url } = await start({ config: { ...config, apiUrl: `http://127.0.0.1:${dead}` } });
    const res = await fetch(`${url}/mcp`, {
      method: "POST",
      headers: { ...mcpHeaders, ...bearer(TOKEN_A) },
      body: toolsList,
    });
    assert.equal(res.status, 503);
  });

  it("does not treat a 200 that is not a whoami answer as an acceptance", async () => {
    const odd = await startBrokenCloud(200);
    const { url } = await start({ config: { ...config, apiUrl: odd.url } });
    const res = await fetch(`${url}/mcp`, {
      method: "POST",
      headers: { ...mcpHeaders, ...bearer(TOKEN_A) },
      body: toolsList,
    });
    assert.equal(res.status, 503);
  });

  it("does not treat a redirect or an unexpected status from the Cloud as an acceptance", async () => {
    for (const status of [302, 403, 404, 429]) {
      const odd = await startBrokenCloud(status);
      const { url } = await start({ config: { ...config, apiUrl: odd.url } });
      const res = await fetch(`${url}/mcp`, {
        method: "POST",
        headers: { ...mcpHeaders, ...bearer(TOKEN_A) },
        body: toolsList,
      });
      assert.equal(res.status, 503, `Cloud answered ${status}`);
    }
  });

  it("refuses an address 429 once it has tried too many new tokens, and still answers from memory", async () => {
    const cloud = await startBrokenCloud(401);
    const { url } = await start({
      config: { ...config, apiUrl: cloud.url },
      tokenCheck: { maxChecksPerAddressPerMinute: 2 },
    });
    const post = (token: string) =>
      fetch(`${url}/mcp`, { method: "POST", headers: { ...mcpHeaders, ...bearer(token) }, body: toolsList });
    const made = (i: number) => `akw_madeup${i}_aaaaaaaaaaaaaaaa`;

    assert.equal((await post(made(0))).status, 401);
    assert.equal((await post(made(1))).status, 401);
    const limited = await post(made(2));
    assert.equal(limited.status, 429);
    assert.match(limited.headers.get("retry-after") ?? "", /^[1-9]\d*$/);
    assert.equal(limited.headers.get("connection"), "close");
    const body = (await limited.json()) as { error: { message: string } };
    assert.match(body.error.message, /this address/);
    assert.equal(body.error.message.includes(made(2)), false);
    assert.equal(cloud.hits(), 2, "the third token was never put to the Cloud");
    assert.equal((await post(made(0))).status, 401, "a token already refused is answered from memory");
    assert.equal(cloud.hits(), 2);
  });

  describe("behind trusted proxies", () => {
    const made = (i: number) => `akw_madeup${i}_aaaaaaaaaaaaaaaa`;
    const run = async (hops: number | undefined) => {
      const cloud = await startBrokenCloud(401);
      const { url } = await start({
        config: { ...config, apiUrl: cloud.url },
        tokenCheck: { maxChecksPerAddressPerMinute: 1 },
        ...(hops === undefined ? {} : { trustedProxyHops: hops }),
      });
      return (token: string, forwardedFor?: string) =>
        fetch(`${url}/mcp`, {
          method: "POST",
          headers: {
            ...mcpHeaders,
            ...bearer(token),
            ...(forwardedFor === undefined ? {} : { "x-forwarded-for": forwardedFor }),
          },
          body: toolsList,
        });
    };

    it("counts the entry the nearest proxy saw, so a spoofed leftmost entry changes nothing", async () => {
      const post = await run(1);
      assert.equal((await post(made(0), "1.1.1.1, 203.0.113.7")).status, 401);
      assert.equal((await post(made(1), "2.2.2.2, 203.0.113.7")).status, 429, "same client, a new spoof");
      assert.equal((await post(made(2), "203.0.113.7")).status, 429, "same client, no spoof");
      assert.equal((await post(made(3), "1.1.1.1, 203.0.113.8")).status, 401, "another client has its own count");
    });

    it("reads no forwarded header when no proxy is trusted", async () => {
      for (const hops of [undefined, 0]) {
        const post = await run(hops);
        assert.equal((await post(made(0), "203.0.113.7")).status, 401);
        assert.equal((await post(made(1), "203.0.113.8")).status, 429, `hops ${hops}`);
      }
    });

    it("falls back to the connection's address when the entry is missing or not an address", async () => {
      for (const header of ["not-an-ip", "1.1.1.1, ", "1.1.1.1:8080, [::1", ""]) {
        const post = await run(1);
        assert.equal((await post(made(0), header)).status, 401);
        assert.equal((await post(made(1))).status, 429, `header ${JSON.stringify(header)} counted as the socket`);
      }
      const post = await run(2);
      assert.equal((await post(made(0), "203.0.113.7")).status, 401);
      assert.equal((await post(made(1))).status, 429, "fewer entries than hops");
    });
  });

  it("lets one token hold only its share of the in-flight slots", async () => {
    const { port } = await start({ maxInflight: 4, maxInflightPerClient: 1 });
    // A's first request holds a slot: its body never finishes.
    await new Promise<void>((resolve) => {
      const req = httpRequest(
        {
          host: "127.0.0.1",
          port,
          path: "/mcp",
          method: "POST",
          headers: { "content-type": "application/json", "content-length": "1000000", ...bearer(TOKEN_A) },
        },
        (res) => res.resume(),
      );
      req.on("error", () => {});
      req.write(" ", () => resolve());
      after(() => void req.destroy());
    });
    await new Promise((r) => setTimeout(r, 50));

    const again = await rawPost(port, { host: `127.0.0.1:${port}` });
    assert.equal(again.status, 429, "the same token is over its share");
    assert.match(again.text, /this token/);

    const other = await rawPost(port, { host: `127.0.0.1:${port}`, ...bearer(TOKEN_B) });
    assert.notEqual(other.status, 429, "another token still has slots");
    assert.notEqual(other.status, 503);
  });

  it("gives a slot back, so a token's share is not used up by finished requests", async () => {
    const { url } = await start({ maxInflight: 4, maxInflightPerClient: 1 });
    for (let i = 0; i < 4; i += 1) {
      const client = await connect(url, bearer(TOKEN_A));
      await client.listTools();
      await client.close();
    }
  });
});

describe("the API contract of the outer app", () => {
  it("does not advertise Express", async () => {
    const { url } = await start();
    assert.equal((await fetch(`${url}/healthz`)).headers.get("x-powered-by"), null);
  });
});

/** One request to any path and method, with any headers (Host included). */
function rawRequest(
  port: number,
  method: string,
  path: string,
  headers: Record<string, string>,
  body?: string,
): Promise<{ status: number; text: string; connection: string }> {
  return new Promise((resolve, reject) => {
    const req = httpRequest({ host: "127.0.0.1", port, method, path, headers }, (res) => {
      let text = "";
      res.setEncoding("utf8");
      res.on("data", (chunk: string) => {
        text += chunk;
      });
      res.on("end", () =>
        resolve({ status: res.statusCode ?? 0, text, connection: String(res.headers.connection ?? "") }),
      );
    });
    req.on("error", reject);
    req.end(body);
  });
}

describe("a request that is not for /mcp never reaches the body parser", () => {
  it("answers 404 to a malformed JSON body on an unknown path, not a -32700 parse error", async () => {
    const { port } = await start();
    const res = await rawRequest(
      port,
      "POST",
      "/nope",
      { host: `127.0.0.1:${port}`, "content-type": "application/json" },
      "{not json",
    );
    assert.equal(res.status, 404);
    assert.doesNotMatch(res.text, /-32700|Parse error/);
    assert.equal(res.connection, "close");
  });

  it("answers an over-limit JSON body posted to /healthz 404 without parsing it", async () => {
    const { port } = await start();
    const res = await rawRequest(
      port,
      "POST",
      "/healthz",
      { host: `127.0.0.1:${port}`, "content-type": "application/json" },
      JSON.stringify({ pad: "x".repeat(5 * 1024 * 1024) }),
    );
    assert.equal(res.status, 404);
    assert.doesNotMatch(res.text, /entity|too large|-32603/);
  });

  it("still answers GET /healthz", async () => {
    const { url } = await start();
    assert.equal((await fetch(`${url}/healthz`)).status, 200);
  });
});

describe("Host and Origin are checked before the token is put to the Cloud", () => {
  it("answers a rebound Host 403 without asking the Cloud about the token", async () => {
    const cloud = await startCloud();
    const { port } = await start({ config: { ...config, apiUrl: cloud.url } });
    const res = await rawRequest(
      port,
      "POST",
      "/mcp",
      {
        host: "evil.example",
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
        ...bearer(TOKEN_B),
      },
      JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    );
    assert.equal(res.status, 403);
    assert.equal(cloud.probes.length, 0, "no whoami call for a refused Host");
  });

  it("answers a disallowed Origin 403 without asking the Cloud about the token", async () => {
    const cloud = await startCloud();
    const { port } = await start({ config: { ...config, apiUrl: cloud.url } });
    const res = await rawRequest(
      port,
      "POST",
      "/mcp",
      {
        host: `127.0.0.1:${port}`,
        origin: "https://evil.example",
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
        ...bearer(TOKEN_B),
      },
      JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    );
    assert.equal(res.status, 403);
    assert.equal(cloud.probes.length, 0, "no whoami call for a refused Origin");
  });
});

describe("one address holds only its share of the in-flight slots", () => {
  it("refuses a request once the address has used its share, whatever tokens it sends", async () => {
    const { port } = await start({ maxInflight: 6, maxInflightPerClient: 6, maxInflightPerAddress: 2 });
    for (const token of [TOKEN_A, TOKEN_B]) {
      await new Promise<void>((resolve) => {
        const req = httpRequest(
          {
            host: "127.0.0.1",
            port,
            path: "/mcp",
            method: "POST",
            headers: { "content-type": "application/json", "content-length": "1000000", ...bearer(token) },
          },
          (res) => res.resume(),
        );
        req.on("error", () => {});
        req.write(" ", () => resolve());
        after(() => void req.destroy());
      });
    }
    await new Promise((r) => setTimeout(r, 50));
    const third = await rawPost(port, { host: `127.0.0.1:${port}`, ...bearer(TOKEN_NO_READ) });
    assert.equal(third.status, 429, "a third token from the same address is over the address's share");
    assert.match(third.text, /address/);
  });
});

describe("one organisation holds only its share of the in-flight slots", () => {
  it("refuses a further request whatever token and address it uses, and serves another organisation", async () => {
    const cloud = createHttpServer((req, res) => {
      const org = req.headers.authorization === `Bearer ${TOKEN_NO_READ}` ? "org-2" : "org-1";
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ org_id: org, scopes: ["read"], kind: "org_token" }));
    });
    await new Promise<void>((resolve) => cloud.listen(0, "127.0.0.1", resolve));
    after(() => {
      cloud.closeAllConnections();
      cloud.close();
    });
    const apiUrl = `http://127.0.0.1:${(cloud.address() as AddressInfo).port}`;
    const { port } = await start({
      maxInflight: 6,
      maxInflightPerOrganisation: 1,
      trustedProxyHops: 1,
      config: { ...config, apiUrl },
    });
    const req = httpRequest({
      host: "127.0.0.1",
      port,
      path: "/mcp",
      method: "POST",
      headers: {
        "content-type": "application/json",
        "content-length": "1000000",
        "x-forwarded-for": "198.51.100.1",
        ...bearer(TOKEN_A),
      },
    });
    req.on("error", () => {});
    after(() => void req.destroy());
    await new Promise<void>((resolve) => req.write(" ", () => resolve()));
    await new Promise((r) => setTimeout(r, 100));
    const same = await rawPost(port, { "x-forwarded-for": "198.51.100.2", ...bearer(TOKEN_B) });
    assert.equal(same.status, 429, "a second token of the same organisation is over its share");
    assert.match(same.text, /organisation/);
    const other = await rawPost(port, { "x-forwarded-for": "198.51.100.3", ...bearer(TOKEN_NO_READ) });
    assert.ok(other.status !== 429 && other.status !== 503, "another organisation has its own share");
  });
});

describe("a slot is never held by a caller that is gone", () => {
  /** A Cloud whose whoami answer takes `delayMs`, so a caller can hang up during the check. */
  async function startSlowCloud(delayMs: number): Promise<{ url: string }> {
    const server = createHttpServer((_req, res) => {
      setTimeout(() => {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ org_id: "org-1", scopes: ["read"], kind: "org_token" }));
      }, delayMs);
    });
    const port = await new Promise<number>((resolve) => {
      server.listen(0, "127.0.0.1", () => resolve((server.address() as AddressInfo).port));
    });
    running.push({
      url: `http://127.0.0.1:${port}`,
      port,
      close: () =>
        new Promise<void>((resolve) => {
          server.closeAllConnections();
          server.close(() => resolve());
        }),
    });
    return { url: `http://127.0.0.1:${port}` };
  }

  it("frees the slot of a request aborted while its token is being checked", async () => {
    const cloud = await startSlowCloud(300);
    const { port } = await start({ maxInflight: 1, config: { ...config, apiUrl: cloud.url, timeoutMs: 2000 } });
    const aborted = httpRequest({
      host: "127.0.0.1",
      port,
      path: "/mcp",
      method: "POST",
      headers: { "content-type": "application/json", ...bearer(TOKEN_A) },
    });
    aborted.on("error", () => {});
    aborted.end("{}");
    await new Promise((r) => setTimeout(r, 100));
    aborted.destroy();
    await new Promise((r) => setTimeout(r, 500));
    const later = await rawPost(port, { host: `127.0.0.1:${port}`, ...bearer(TOKEN_B) });
    assert.notEqual(later.status, 503, "the aborted request's slot was given back");
    assert.notEqual(later.status, 429);
    assert.ok(later.status < 500 && later.status !== 401, `passed the gate, got ${later.status}`);
  });

  it("counts an address as the token check does: its /64, and an IPv4-mapped one as IPv4", async () => {
    const { port } = await start({
      maxInflight: 8,
      maxInflightPerClient: 8,
      maxInflightPerAddress: 1,
      trustedProxyHops: 1,
    });
    const hold = (token: string, forwardedFor: string) =>
      new Promise<void>((resolve) => {
        const req = httpRequest(
          {
            host: "127.0.0.1",
            port,
            path: "/mcp",
            method: "POST",
            headers: {
              "content-type": "application/json",
              "content-length": "1000000",
              "x-forwarded-for": forwardedFor,
              ...bearer(token),
            },
          },
          (res) => res.resume(),
        );
        req.on("error", () => {});
        req.write(" ", () => resolve());
        after(() => void req.destroy());
      });
    await hold(TOKEN_A, "2001:db8:1:2::1");
    await hold(TOKEN_B, "198.51.100.9");
    await new Promise((r) => setTimeout(r, 50));
    const sameSlash64 = await rawPost(port, { "x-forwarded-for": "2001:db8:1:2:ffff::7", ...bearer(TOKEN_NO_READ) });
    assert.equal(sameSlash64.status, 429, "another address in the same /64 shares the address's budget");
    const mapped = await rawPost(port, { "x-forwarded-for": "::ffff:198.51.100.9", ...bearer(TOKEN_NO_READ) });
    assert.equal(mapped.status, 429, "an IPv4-mapped address is the IPv4 one");
    const other = await rawPost(port, { "x-forwarded-for": "2001:db8:1:3::1", ...bearer(TOKEN_NO_READ) });
    assert.ok(other.status !== 429 && other.status !== 503, "a different /64 has its own budget");
  });
});

/** A stand-in Cloud that vouches for every token and records each remediation dispatch. */
async function startRemediationCloud(): Promise<{ url: string; dispatches: unknown[] }> {
  const dispatches: unknown[] = [];
  const server = createHttpServer((req, res) => {
    res.setHeader("content-type", "application/json");
    if (req.url === "/api/v1/whoami") {
      res.end(JSON.stringify({ org_id: "org-1", scopes: ["read", "remediate:write"], kind: "org_token" }));
      return;
    }
    let body = "";
    req.on("data", (chunk) => {
      body += chunk;
    });
    req.on("end", () => {
      dispatches.push(JSON.parse(body));
      res.end(JSON.stringify({ remediationId: "rem-1", state: "requested", concernIds: ["c1"], count: 1 }));
    });
  });
  const port = await new Promise<number>((resolve) => {
    server.listen(0, "127.0.0.1", () => resolve((server.address() as AddressInfo).port));
  });
  running.push({
    url: `http://127.0.0.1:${port}`,
    port,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  });
  return { url: `http://127.0.0.1:${port}`, dispatches };
}

describe("the write tool asks the user first", () => {
  const args = { owner: "acme", repo: "core", concernIds: ["c1", "c2"] };

  it("dispatches after the user confirms through the client's form", async () => {
    const cloud = await startRemediationCloud();
    const { url } = await start({ config: { ...config, apiUrl: cloud.url, enableWriteTools: true } });
    const client = new Client(
      { name: "httpApp-test", version: "0.0.0" },
      { versionNegotiation: { mode: { pin: "2026-07-28" } }, capabilities: { elicitation: {} } },
    );
    const asked: string[] = [];
    client.setRequestHandler("elicitation/create", async (request) => {
      asked.push(request.params.message);
      return { action: "accept", content: { confirm: true } };
    });
    await client.connect(
      new StreamableHTTPClientTransport(new URL(`${url}/mcp`), { requestInit: { headers: bearer(TOKEN_A) } }),
    );
    try {
      const result = await client.callTool({ name: "arkwarden_remediate", arguments: args });
      assert.equal(result.isError, undefined);
      assert.equal(asked.length, 1);
      assert.match(asked[0] ?? "", /acme\/core for 2 findings/);
      assert.deepEqual(cloud.dispatches, [{ concernIds: ["c1", "c2"] }]);
    } finally {
      await client.close();
    }
  });

  it("dispatches nothing when the user declines", async () => {
    const cloud = await startRemediationCloud();
    const { url } = await start({ config: { ...config, apiUrl: cloud.url, enableWriteTools: true } });
    const client = new Client(
      { name: "httpApp-test", version: "0.0.0" },
      { versionNegotiation: { mode: { pin: "2026-07-28" } }, capabilities: { elicitation: {} } },
    );
    client.setRequestHandler("elicitation/create", async () => ({ action: "decline" }));
    await client.connect(
      new StreamableHTTPClientTransport(new URL(`${url}/mcp`), { requestInit: { headers: bearer(TOKEN_A) } }),
    );
    try {
      const result = await client.callTool({ name: "arkwarden_remediate", arguments: args });
      assert.equal(result.isError, true);
      assert.match((result.content as Array<{ text: string }>)[0]?.text ?? "", /declined/);
      assert.deepEqual(cloud.dispatches, []);
    } finally {
      await client.close();
    }
  });

  it("refuses a client that cannot ask the user, and dispatches nothing", async () => {
    const cloud = await startRemediationCloud();
    const { url } = await start({ config: { ...config, apiUrl: cloud.url, enableWriteTools: true } });
    const client = await connect(url);
    try {
      const result = await client.callTool({ name: "arkwarden_remediate", arguments: args });
      assert.equal(result.isError, true);
      assert.match((result.content as Array<{ text: string }>)[0]?.text ?? "", /cannot ask the user/);
      assert.deepEqual(cloud.dispatches, []);
    } finally {
      await client.close();
    }
  });
});
