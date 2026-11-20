/**
 * `infraweaver_findings` used to download and parse the whole BOM on every call.
 * It now keeps the normalized result per Cloud + token + repository, serves it for a
 * short time, and revalidates it with the Cloud's ETag when there is one. These
 * tests pin the three things that make that safe: the bounds hold, a changed BOM is
 * never answered with the old one, and one caller's data is never another's.
 */
import assert from "node:assert/strict";
import { afterEach, describe, it } from "node:test";
import type { McpServer } from "@modelcontextprotocol/server";
import { BoundedCache } from "../src/api/cache.ts";
import { infraweaverClient } from "../src/api/client.ts";
import { type NormalizedFindings, registerFindings } from "../src/tools/findings.ts";

describe("BoundedCache", () => {
  const limits = { maxEntries: 2, maxBytes: 100, ttlMs: 1000, maxAgeMs: 5000 };

  function cacheWithClock() {
    let t = 0;
    const cache = new BoundedCache<string>(limits, () => t);
    return { cache, advance: (ms: number) => (t += ms) };
  }

  it("serves a young entry as fresh", () => {
    const { cache } = cacheWithClock();
    cache.set("a", "A", null, 10);
    assert.deepEqual(cache.get("a"), { value: "A", etag: null, fresh: true });
  });

  it("drops a stale entry that has no tag, since it cannot be revalidated", () => {
    const { cache, advance } = cacheWithClock();
    cache.set("a", "A", null, 10);
    advance(1000);
    assert.equal(cache.get("a"), undefined);
  });

  it("keeps a stale entry that has a tag, marked not fresh, until the max age", () => {
    const { cache, advance } = cacheWithClock();
    cache.set("a", "A", '"v1"', 10);
    advance(2000);
    assert.deepEqual(cache.get("a"), { value: "A", etag: '"v1"', fresh: false });
    advance(3000);
    assert.equal(cache.get("a"), undefined);
  });

  it("renew makes a stale entry fresh again", () => {
    const { cache, advance } = cacheWithClock();
    cache.set("a", "A", '"v1"', 10);
    advance(2000);
    cache.renew("a");
    assert.equal(cache.get("a")?.fresh, true);
  });

  it("evicts the least recently used entry past the entry limit", () => {
    const { cache } = cacheWithClock();
    cache.set("a", "A", null, 1);
    cache.set("b", "B", null, 1);
    cache.get("a");
    cache.set("c", "C", null, 1);
    assert.equal(cache.get("b"), undefined);
    assert.equal(cache.get("a")?.value, "A");
    assert.equal(cache.get("c")?.value, "C");
  });

  it("evicts to stay under the byte limit, and does not store one entry that exceeds it", () => {
    const { cache } = cacheWithClock();
    cache.set("a", "A", null, 60);
    cache.set("b", "B", null, 60);
    assert.equal(cache.get("a"), undefined);
    assert.equal(cache.get("b")?.value, "B");
    cache.set("huge", "H", null, 101);
    assert.equal(cache.get("huge"), undefined);
    assert.equal(cache.get("b")?.value, "B");
  });

  it("replacing a key does not double count its bytes", () => {
    const { cache } = cacheWithClock();
    cache.set("a", "A1", null, 60);
    cache.set("a", "A2", null, 60);
    cache.set("b", "B", null, 40);
    assert.equal(cache.get("a")?.value, "A2");
    assert.equal(cache.get("b")?.value, "B");
  });
});

type Handler = (args: Record<string, unknown>) => Promise<{
  content: Array<{ type: "text"; text: string }>;
  structuredContent?: Record<string, unknown>;
  isError?: boolean;
}>;

function bom(...ruleIds: string[]) {
  return {
    bomFormat: "CycloneDX",
    vulnerabilities: ruleIds.map((id) => ({
      "bom-ref": `infraweaver:finding:${id}`,
      id,
      ratings: [{ severity: "high" }],
      analysis: { state: "in_triage" },
      properties: [{ name: "infraweaver:assessability", value: "fail" }],
    })),
  };
}

interface Call {
  ifNoneMatch?: string;
}

/** A findings tool over a scripted `getJsonConditional`, with its own clock and cache. */
function harness(
  respond: (call: Call) => unknown,
  scope = "scope-a",
) {
  let t = 0;
  const cache = new BoundedCache<NormalizedFindings>(
    { maxEntries: 4, maxBytes: 1_000_000, ttlMs: 1000, maxAgeMs: 10_000 },
    () => t,
  );
  const calls: Call[] = [];
  const client = {
    cacheScope: scope,
    getJsonConditional: async (options: Call) => {
      calls.push(options);
      return respond(options);
    },
  } as unknown as infraweaverClient;
  let handler: Handler | undefined;
  const server = {
    registerTool: (_name: string, _cfg: unknown, h: Handler) => {
      handler = h;
    },
  } as unknown as McpServer;
  registerFindings(server, client, cache);
  return {
    calls,
    advance: (ms: number) => (t += ms),
    cache,
    register: (otherScope: string) => {
      const other = { ...client, cacheScope: otherScope, getJsonConditional: client.getJsonConditional } as infraweaverClient;
      let h2: Handler | undefined;
      registerFindings(
        { registerTool: (_n: string, _c: unknown, h: Handler) => (h2 = h) } as unknown as McpServer,
        other,
        cache,
      );
      return h2 as Handler;
    },
    call: (args: Record<string, unknown> = {}) =>
      (handler as Handler)({ owner: "acme", repo: "core", ...args }),
  };
}

const fresh = (body: unknown, etag: string | null) => ({ notModified: false, body, etag, bytes: 100 });

describe("infraweaver_findings caching", () => {
  it("serves a second call inside the TTL without asking the Cloud", async () => {
    const h = harness(() => fresh(bom("r1"), '"v1"'));
    await h.call();
    const second = await h.call({ minSeverity: "critical" });
    assert.equal(h.calls.length, 1);
    // The cached copy is the unfiltered one: a different minSeverity is applied to it.
    assert.match(second.content[0]!.text, /0 open findings/);
    assert.match(second.content[0]!.text, /1 below minSeverity=critical/);
  });

  it("revalidates with the ETag after the TTL and reuses the copy on a 304", async () => {
    const h = harness((call) => (call.ifNoneMatch ? { notModified: true } : fresh(bom("r1"), '"v1"')));
    await h.call();
    h.advance(1500);
    const second = await h.call();
    assert.deepEqual(
      h.calls.map((c) => c.ifNoneMatch),
      [undefined, '"v1"'],
    );
    assert.match(second.content[0]!.text, /1 open finding/);
    // Renewed: the next call inside the TTL does not ask again.
    await h.call();
    assert.equal(h.calls.length, 2);
  });

  it("never answers a changed BOM with the old one", async () => {
    let version = 1;
    const h = harness((call) => {
      if (call.ifNoneMatch === '"v1"' && version === 1) return { notModified: true };
      return version === 1 ? fresh(bom("r1"), '"v1"') : fresh(bom("r1", "r2"), '"v2"');
    });
    await h.call();
    version = 2;
    h.advance(1500);
    const second = await h.call();
    assert.match(second.content[0]!.text, /2 open findings/);
  });

  it("fetches again after the TTL when the Cloud sent no ETag", async () => {
    const h = harness(() => fresh(bom("r1"), null));
    await h.call();
    h.advance(1500);
    await h.call();
    assert.equal(h.calls.length, 2);
    assert.equal(h.calls[1]?.ifNoneMatch, undefined);
  });

  it("does not share an entry between tokens or repositories", async () => {
    const h = harness(() => fresh(bom("r1"), '"v1"'));
    await h.call();
    await h.register("scope-b")({ owner: "acme", repo: "core" });
    await h.call({ repo: "other" });
    assert.equal(h.calls.length, 3);
  });

  it("does not cache a body that is not a BOM", async () => {
    const h = harness(() => fresh({ unexpected: true }, '"v1"'));
    const first = await h.call();
    await h.call();
    assert.equal(first.isError, true);
    assert.equal(h.calls.length, 2);
  });

  it("refuses a 304 it did not ask for", async () => {
    const h = harness(() => ({ notModified: true }));
    const result = await h.call();
    assert.equal(result.isError, true);
  });
});

describe("infraweaverClient.getJsonConditional", () => {
  const realFetch = globalThis.fetch;
  afterEach(() => {
    globalThis.fetch = realFetch;
  });

  function client() {
    return new infraweaverClient({
      apiUrl: "https://cloud.example",
      apiToken: "iwvr_test-token",
      timeoutMs: 500,
    } as never);
  }

  function stub(impl: (init: RequestInit) => Response) {
    const seen: RequestInit[] = [];
    globalThis.fetch = (async (_url: string | URL | Request, init: RequestInit = {}) => {
      seen.push(init);
      return impl(init);
    }) as typeof fetch;
    return seen;
  }

  it("returns the body, its ETag and its size", async () => {
    stub(() => new Response('{"a":1}', { status: 200, headers: { etag: '"x"', "content-type": "application/json" } }));
    const result = await client().getJsonConditional({ path: "/api/x" });
    assert.deepEqual(result, { notModified: false, body: { a: 1 }, etag: '"x"', bytes: 7 });
  });

  it("sends If-None-Match and reports a 304 as not modified", async () => {
    const seen = stub(() => new Response(null, { status: 304 }));
    const result = await client().getJsonConditional({ path: "/api/x", ifNoneMatch: '"x"' });
    assert.deepEqual(result, { notModified: true });
    const headers = (seen[0]?.headers ?? {}) as Record<string, string>;
    assert.equal(headers["if-none-match"], '"x"');
  });

  it("still treats a 304 as a redirect error when nothing conditional was sent", async () => {
    stub(() => new Response(null, { status: 304 }));
    await assert.rejects(client().getJsonConditional({ path: "/api/x" }), /redirect/);
  });

  it("names the Cloud and token without exposing the token", () => {
    const scope = client().cacheScope;
    assert.match(scope, /^[0-9a-f]{32}$/);
    assert.ok(!scope.includes("iwvr_"));
  });

  it("gives each token, and each Cloud, its own scope — the findings cache key is built from it", () => {
    const scopeOf = (apiUrl: string, apiToken: string) =>
      new infraweaverClient({ apiUrl, apiToken, timeoutMs: 500 } as never).cacheScope;
    const a = scopeOf("https://cloud.example", "iwvr_clientA_0123456789abcdef");
    assert.equal(a, scopeOf("https://cloud.example", "iwvr_clientA_0123456789abcdef"));
    assert.notEqual(a, scopeOf("https://cloud.example", "iwvr_clientB_fedcba9876543210"));
    assert.notEqual(a, scopeOf("https://other.example", "iwvr_clientA_0123456789abcdef"));
  });
});
