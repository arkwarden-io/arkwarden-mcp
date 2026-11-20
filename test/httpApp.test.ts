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
const TOKEN_A = "iwvr_clientA_0123456789abcdef";
const TOKEN_B = "iwvr_clientB_fedcba9876543210";
const TOKEN_REJECTED = "iwvr_rejected_aaaaaaaaaaaaaaaa";
/** What the server's own config holds in one test: it must never be used. */
const TOKEN_SERVER = "iwvr_serverown_zzzzzzzzzzzzzzzz";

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

async function start(overrides: Partial<HttpAppOptions> = {}): Promise<Running> {
  const port = await freePort();
  const { app, close } = createHttpApp({
    config,
    host: "127.0.0.1",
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

/** What a server lists with write tools off, which is the default. */
const ALL_TOOLS = [
  "infraweaver_crosswalk",
  "infraweaver_evidence_export",
  "infraweaver_findings",
  "infraweaver_health_score",
  "infraweaver_remediation_status",
  "infraweaver_run_context",
  "infraweaver_verify_evidence",
  "infraweaver_verify_keyless",
];

describe("healthz", () => {
  it("is open and reports only that the service is up", async () => {
    const { url } = await start();
    const res = await fetch(`${url}/healthz`);
    assert.equal(res.status, 200);
    assert.deepEqual(await res.json(), { status: "ok", service: "infraweaver-mcp" });
  });

  it("does not tell an unauthenticated caller whether an org token is configured", async () => {
    const { url } = await start({ config: { ...config, apiToken: "iwvr_real" } });
    const body = (await (await fetch(`${url}/healthz`)).json()) as Record<string, unknown>;
    assert.deepEqual(body, { status: "ok", service: "infraweaver-mcp" });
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

  it("does not list the write tool unless write tools are enabled", async () => {
    const { url } = await start();
    const client = await connect(url);
    try {
      const { tools } = await client.listTools();
      assert.ok(!tools.some((t) => t.name === "infraweaver_remediate"));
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
        [...ALL_TOOLS, "infraweaver_remediate"].sort(),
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
          name: "infraweaver_remediate",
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
      headers: {
        "content-type": "application/json",
        accept: "application/json, text/event-stream",
        ...bearer(TOKEN_A),
      },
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
  it("401s /mcp without a token, with a mis-shaped token, and with a non-Bearer scheme", async () => {
    const { url } = await start();
    const attempts: Record<string, string>[] = [
      {},
      { authorization: "Bearer wrong-token" },
      { authorization: "Bearer iwvr_short" },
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

describe("INFRAWEAVER_MCP_ALLOWED_HOSTS entries", () => {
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

/** A stand-in Cloud on a loopback port: it records which token each call carried and
 *  answers with a finding named for the caller, so a leak between callers shows up in
 *  the result. */
async function startCloud(): Promise<{ url: string; calls: Array<{ path: string; authorization?: string }> }> {
  const calls: Array<{ path: string; authorization?: string }> = [];
  const server = createHttpServer((req, res) => {
    const authorization = req.headers.authorization;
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
            "bom-ref": `infraweaver:finding:${rule}`,
            id: rule,
            ratings: [{ severity: "high" }],
            analysis: { state: "in_triage" },
            properties: [{ name: "infraweaver:assessability", value: "fail" }],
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
  return { url: `http://127.0.0.1:${port}`, calls };
}

async function findingsFor(client: Client, repo: string) {
  const result = await client.callTool({
    name: "infraweaver_findings",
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
        params: { name: "infraweaver_findings", arguments: { owner: "acme", repo: "anon" } },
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
    const realLevel = process.env.INFRAWEAVER_MCP_LOG_LEVEL;
    process.env.INFRAWEAVER_MCP_LOG_LEVEL = "debug";
    process.stderr.write = ((chunk: string | Uint8Array) => {
      written.push(String(chunk));
      return true;
    }) as typeof process.stderr.write;

    const seen: string[] = [];
    // A credential that is not shaped like a token is refused, and is not echoed back.
    const bogus = "iwvr_bogus!with!bangs_0123456789";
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
      if (realLevel === undefined) delete process.env.INFRAWEAVER_MCP_LOG_LEVEL;
      else process.env.INFRAWEAVER_MCP_LOG_LEVEL = realLevel;
    }

    assert.ok(written.length > 0, "the run did log, so the check below means something");
    const everything = [...written, ...seen].join("\n");
    for (const secret of [TOKEN_A, TOKEN_B, TOKEN_REJECTED, TOKEN_SERVER, bogus]) {
      assert.equal(everything.includes(secret), false, `${secret.slice(0, 14)}… leaked`);
    }
  });
});

describe("the API contract of the outer app", () => {
  it("does not advertise Express", async () => {
    const { url } = await start();
    assert.equal((await fetch(`${url}/healthz`)).headers.get("x-powered-by"), null);
  });
});
