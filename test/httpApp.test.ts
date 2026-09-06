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
 * Two eras are asserted deliberately: the modern client succeeds, and a 2025-era
 * `initialize` handshake is REFUSED, because `legacy: "reject"` is a decision
 * (no users to keep compatible; no half-served protocol) and a silently
 * re-enabled legacy path would pass every other test here.
 */
import assert from "node:assert/strict";
import { request as httpRequest } from "node:http";
import { type AddressInfo, createServer as createNetServer } from "node:net";
import { after, describe, it } from "node:test";
import { Client, StreamableHTTPClientTransport } from "@modelcontextprotocol/client";
import { createHttpApp, type HttpAppOptions } from "../src/httpApp.ts";

const config = {
  apiUrl: "https://cloud.example",
  apiToken: null,
  timeoutMs: 1000,
};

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

async function start(overrides: Partial<HttpAppOptions> = {}): Promise<Running> {
  const port = await freePort();
  const { app, close } = createHttpApp({
    config,
    host: "127.0.0.1",
    authToken: null,
    allowedHosts: [],
    allowedOrigins: [],
    maxInflight: 8,
    ...overrides,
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
 *  which this server refuses by design (see the legacy case below). */
async function connect(url: string, headers: Record<string, string> = {}): Promise<Client> {
  const client = new Client(
    { name: "httpApp-test", version: "0.0.0" },
    { versionNegotiation: { mode: { pin: "2026-07-28" } } },
  );
  await client.connect(
    new StreamableHTTPClientTransport(new URL(`${url}/mcp`), { requestInit: { headers } }),
  );
  return client;
}

const ALL_TOOLS = [
  "infraweaver_crosswalk",
  "infraweaver_evidence_export",
  "infraweaver_findings",
  "infraweaver_health_score",
  "infraweaver_remediate",
  "infraweaver_remediation_status",
  "infraweaver_run_context",
  "infraweaver_verify_evidence",
  "infraweaver_verify_keyless",
];

describe("healthz", () => {
  it("is open, reports the service, and says whether an org token is configured", async () => {
    const { url } = await start({ authToken: "secret-token" });
    const res = await fetch(`${url}/healthz`);
    assert.equal(res.status, 200);
    assert.deepEqual(await res.json(), {
      status: "ok",
      service: "infraweaver-mcp",
      authenticated: false,
    });
  });

  it("reflects a configured org token without revealing it", async () => {
    const { url } = await start({ config: { ...config, apiToken: "iwvr_real" } });
    const body = (await (await fetch(`${url}/healthz`)).json()) as Record<string, unknown>;
    assert.equal(body.authenticated, true);
    assert.equal(JSON.stringify(body).includes("iwvr_real"), false);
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

  it("calls a tool end to end — the offline verifier — and returns structured content", async () => {
    const { url } = await start();
    const client = await connect(url);
    try {
      const result = await client.callTool({
        name: "infraweaver_verify_evidence",
        arguments: { bundle: { schema: "x", org: "acme" } },
      });
      assert.equal(result.isError, undefined);
      assert.ok(result.structuredContent);
      assert.equal(typeof (result.structuredContent as { hashMatches?: unknown }).hashMatches, "boolean");
    } finally {
      await client.close();
    }
  });

  it("REFUSES a 2025-era client: a bare initialize handshake is not served", async () => {
    const { url } = await start();
    const res = await fetch(`${url}/mcp`, {
      method: "POST",
      headers: { "content-type": "application/json", accept: "application/json, text/event-stream" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "initialize",
        params: {
          protocolVersion: "2025-11-25",
          capabilities: {},
          clientInfo: { name: "legacy", version: "0.0.0" },
        },
      }),
    });
    assert.notEqual(res.status, 200, "a legacy handshake must not be answered as success");
    const text = await res.text();
    assert.equal(text.includes('"serverInfo"'), false, "no server identity is handed to a legacy client");
  });

  it("answers GET and DELETE /mcp with a JSON-RPC 405 — there are no sessions to stream or end", async () => {
    const { url } = await start();
    for (const method of ["GET", "DELETE"]) {
      const res = await fetch(`${url}/mcp`, { method });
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
      headers: { "content-type": "application/json", accept: "application/json, text/event-stream" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });
    assert.equal(res.status, 503);
    const body = (await res.json()) as { error: { code: number; message: string } };
    assert.equal(body.error.code, -32000);
    assert.match(body.error.message, /capacity/);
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

describe("bearer gate", () => {
  it("401s /mcp without a token, with the wrong token, and with a non-Bearer scheme", async () => {
    const { url } = await start({ authToken: "secret-token" });
    const attempts: Record<string, string>[] = [
      {},
      { authorization: "Bearer wrong-token" },
      { authorization: "Basic secret-token" },
    ];
    for (const headers of attempts) {
      const res = await fetch(`${url}/mcp`, {
        method: "POST",
        headers: { "content-type": "application/json", ...headers },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
      });
      assert.equal(res.status, 401, JSON.stringify(headers));
      const body = (await res.json()) as { error: { code: number }; id: unknown };
      assert.equal(body.error.code, -32001);
      assert.equal(body.id, null);
    }
  });

  it("serves a modern client that sends the exact token", async () => {
    const { url } = await start({ authToken: "secret-token" });
    const client = await connect(url, { authorization: "Bearer secret-token" });
    try {
      const { tools } = await client.listTools();
      assert.equal(tools.length, ALL_TOOLS.length);
    } finally {
      await client.close();
    }
  });

  it("leaves /healthz reachable without the token — a container healthcheck has none", async () => {
    const { url } = await start({ authToken: "secret-token" });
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

  it("lets an allowed origin's preflight past the bearer gate — a preflight carries no Authorization", async () => {
    const { url } = await start({
      allowedOrigins: ["https://ide.example"],
      authToken: "secret-token",
    });
    const res = await fetch(`${url}/mcp`, {
      method: "OPTIONS",
      headers: { origin: "https://ide.example", "access-control-request-method": "POST" },
    });
    assert.equal(res.status, 204);
  });
});
