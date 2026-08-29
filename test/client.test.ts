/**
 * The client's failure mapping — the part of it an operator actually reads.
 *
 * Every tool in this server reaches the Cloud through `infraweaverClient`, so
 * these three lines decide what an agent is told when a call does not work:
 * a timeout is 504, an unreachable host is 502, and a 200 carrying something
 * that is not JSON is also 502 rather than an opaque `SyntaxError`. Untested
 * until now, and each is a `catch` branch — the code paths least likely to be
 * exercised by hand and most likely to be read in an incident.
 *
 * `fetch` is a global, which is the seam: no network, no fixtures.
 */
import assert from "node:assert/strict";
import { afterEach, describe, it } from "node:test";

import { infraweaverClient } from "../src/api/client.ts";
import { infraweaverApiError } from "../src/api/errors.ts";

const realFetch = globalThis.fetch;
afterEach(() => {
  globalThis.fetch = realFetch;
});

function client(overrides: Record<string, unknown> = {}) {
  return new infraweaverClient({
    apiUrl: "https://cloud.example",
    apiToken: "iwvr_test-token",
    timeoutMs: 50,
    ...overrides,
  } as never);
}

/** Install a fake `fetch`, returning the calls it recorded. */
function stubFetch(impl: (url: string, init: RequestInit) => Promise<Response> | Response) {
  const calls: Array<{ url: string; init: RequestInit }> = [];
  globalThis.fetch = (async (url: string | URL | Request, init: RequestInit = {}) => {
    calls.push({ url: String(url), init });
    return impl(String(url), init);
  }) as typeof fetch;
  return calls;
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json" },
  });
}

describe("infraweaverClient — the happy path it maps failures against", () => {
  it("returns the parsed body and sends the org token", async () => {
    const calls = stubFetch(() => jsonResponse({ ok: true }));
    const result = await client().getJson({ path: "/api/thing" });

    assert.deepEqual(result, { ok: true });
    assert.equal(calls[0]?.url, "https://cloud.example/api/thing");
    const headers = calls[0]?.init.headers as Record<string, string>;
    assert.equal(headers.authorization, "Bearer iwvr_test-token");
    assert.match(headers["user-agent"] ?? "", /^infraweaver-mcp\//);
  });

  it("refuses before the network when no token is configured", async () => {
    // The failure an operator hits first, and the only one that must not cost a
    // round trip — nor leak that the endpoint exists.
    let called = false;
    stubFetch(() => {
      called = true;
      return jsonResponse({});
    });

    await assert.rejects(
      () => client({ apiToken: "" }).getJson({ path: "/api/thing" }),
      (err: unknown) => {
        assert.ok(err instanceof infraweaverApiError);
        assert.equal(err.status, 401);
        return true;
      },
    );
    assert.equal(called, false, "a missing token must not reach the network");
  });
});

describe("infraweaverClient — failure mapping", () => {
  it("maps a timeout to 504, naming the budget that elapsed", async () => {
    // The AbortController fires; the raw symptom is an AbortError, which tells
    // the reader nothing about which knob to turn.
    stubFetch(
      (_url, init) =>
        new Promise((_resolve, reject) => {
          init.signal?.addEventListener("abort", () => {
            const err = new Error("aborted");
            err.name = "AbortError";
            reject(err);
          });
        }),
    );

    await assert.rejects(
      () => client({ timeoutMs: 20 }).getJson({ path: "/api/slow" }),
      (err: unknown) => {
        assert.ok(err instanceof infraweaverApiError);
        assert.equal(err.status, 504);
        assert.match(err.message, /timed out after 20ms/);
        return true;
      },
    );
  });

  it("maps an unreachable host to 502, naming the env var to check", async () => {
    stubFetch(() => {
      throw new TypeError("fetch failed");
    });

    await assert.rejects(
      () => client().getJson({ path: "/api/thing" }),
      (err: unknown) => {
        assert.ok(err instanceof infraweaverApiError);
        assert.equal(err.status, 502);
        // The message has to point somewhere: a bare "network error" leaves the
        // reader guessing between a typo'd URL and a real outage.
        assert.match(err.message, /INFRAWEAVER_API_URL/);
        assert.match(err.message, /fetch failed/);
        return true;
      },
    );
  });

  it("maps a 200 with a non-JSON body to 502, not an opaque SyntaxError", async () => {
    // The shape of a misdirected request landing on an HTML error page or a
    // proxy's login form. `response.json()` throws a SyntaxError about
    // character positions, which reads like a bug in this server.
    stubFetch(
      () =>
        new Response("<html>proxy login</html>", {
          status: 200,
          headers: { "content-type": "text/html" },
        }),
    );

    await assert.rejects(
      () => client().getJson({ path: "/api/thing" }),
      (err: unknown) => {
        assert.ok(err instanceof infraweaverApiError);
        assert.equal(err.status, 502);
        assert.match(err.message, /non-JSON body for \/api\/thing/);
        return true;
      },
    );
  });

  it("passes an already-mapped API error straight through", async () => {
    // A 404 has been phrased for the caller by `describeApiFailure`; re-wrapping
    // it as a network 502 would replace a diagnosis with a guess.
    stubFetch(() => jsonResponse({ error: "not found" }, 404));

    await assert.rejects(
      () => client().getJson({ path: "/api/repo/acme/core/x", owner: "acme", repo: "core" }),
      (err: unknown) => {
        assert.ok(err instanceof infraweaverApiError);
        assert.equal(err.status, 404);
        return true;
      },
    );
  });

  it("does not attempt to JSON-parse a text endpoint", async () => {
    // The badge is SVG. Routing it through the JSON branch would turn every
    // successful badge fetch into a 502.
    stubFetch(
      () =>
        new Response("<svg/>", {
          status: 200,
          headers: { "content-type": "image/svg+xml" },
        }),
    );
    assert.equal(await client().getText({ path: "/api/badge/acme/core" }), "<svg/>");
  });
});
