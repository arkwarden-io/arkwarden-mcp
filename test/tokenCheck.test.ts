/**
 * The hosted transport's question to the Cloud: is this token real? What matters
 * here is what is cached and for how long, how the answers are bounded, that one
 * token's concurrent checks share one Cloud call, and that anything but a clear yes
 * or no fails closed. `httpApp.test.ts` covers the same logic over the wire.
 */
import assert from "node:assert/strict";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { after, describe, it } from "node:test";
import { createTokenVerifier, tokenKey } from "../src/tokenCheck.ts";

type Seen = { auth?: string; path?: string };

/** A Cloud whose answer to the probe is decided per call. */
async function cloud(
  answer: (auth: string | undefined, hit: number) => { status: number; body?: unknown; delayMs?: number },
): Promise<{ url: string; seen: Seen[] }> {
  const seen: Seen[] = [];
  const server = createServer((req, res) => {
    seen.push({ ...(req.headers.authorization ? { auth: req.headers.authorization } : {}), ...(req.url ? { path: req.url } : {}) });
    const { status, body, delayMs } = answer(req.headers.authorization, seen.length);
    setTimeout(() => {
      res.writeHead(status, { "content-type": "application/json" });
      res.end(JSON.stringify(body ?? {}));
    }, delayMs ?? 0);
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  after(() => new Promise<void>((resolve) => server.close(() => resolve())));
  return { url: `http://127.0.0.1:${(server.address() as AddressInfo).port}`, seen };
}

const configFor = (apiUrl: string, timeoutMs = 2000) => ({
  apiUrl,
  apiToken: null,
  timeoutMs,
  enableWriteTools: false,
});

const GOOD = "iwvr_good_0123456789abcdef";
const BAD = "iwvr_bad_0123456789abcdef";

describe("createTokenVerifier", () => {
  it("asks the cheapest authenticated route, with the caller's token as the bearer", async () => {
    const c = await cloud(() => ({ status: 200, body: { version: "1" } }));
    const verifier = createTokenVerifier({ config: configFor(c.url) });
    assert.equal(await verifier.verify(GOOD), "valid");
    assert.deepEqual(c.seen, [{ auth: `Bearer ${GOOD}`, path: "/api/crosswalk" }]);
  });

  it("maps 200 and a scope-only 403 to valid, 401 to rejected, and everything else to unavailable", async () => {
    const cases: Array<[number, unknown, string]> = [
      [200, {}, "valid"],
      [403, { error: "Token missing required scope: read" }, "valid"],
      [403, { error: "Forbidden by a gateway" }, "unavailable"],
      [401, { error: "Invalid token" }, "rejected"],
      [402, {}, "unavailable"],
      [404, {}, "unavailable"],
      [429, {}, "unavailable"],
      [500, {}, "unavailable"],
      [503, {}, "unavailable"],
      [302, {}, "unavailable"],
    ];
    for (const [status, body, expected] of cases) {
      const c = await cloud(() => ({ status, body }));
      const verifier = createTokenVerifier({ config: configFor(c.url) });
      assert.equal(await verifier.verify(GOOD), expected, `${status} ${JSON.stringify(body)}`);
    }
  });

  it("is unavailable, not valid, when the Cloud cannot be reached or does not answer in time", async () => {
    const dead = createTokenVerifier({ config: configFor("http://127.0.0.1:1") });
    assert.equal(await dead.verify(GOOD), "unavailable");
    const slow = await cloud(() => ({ status: 200, delayMs: 400 }));
    const verifier = createTokenVerifier({ config: configFor(slow.url, 50) });
    assert.equal(await verifier.verify(GOOD), "unavailable");
  });

  it("does not hold up a caller for longer than the check timeout, even with a long Cloud timeout", async () => {
    const slow = await cloud(() => ({ status: 200, delayMs: 600 }));
    const verifier = createTokenVerifier({ config: configFor(slow.url, 30_000), checkTimeoutMs: 40 });
    const started = Date.now();
    assert.equal(await verifier.verify(GOOD), "unavailable");
    assert.ok(Date.now() - started < 500);
  });

  it("remembers a yes for the positive lifetime and a no for the negative one", async () => {
    const c = await cloud((auth) => (auth === `Bearer ${GOOD}` ? { status: 200 } : { status: 401 }));
    const clock = { t: 0 };
    const verifier = createTokenVerifier({
      config: configFor(c.url),
      now: () => clock.t,
      positiveTtlMs: 60_000,
      negativeTtlMs: 5_000,
    });
    await verifier.verify(GOOD);
    await verifier.verify(BAD);
    await verifier.verify(GOOD);
    await verifier.verify(BAD);
    assert.equal(c.seen.length, 2);
    clock.t = 5_000;
    assert.equal(await verifier.verify(BAD), "rejected");
    assert.equal(c.seen.length, 3, "the no has expired");
    assert.equal(await verifier.verify(GOOD), "valid");
    assert.equal(c.seen.length, 3, "the yes has not");
    clock.t = 60_000;
    assert.equal(await verifier.verify(GOOD), "valid");
    assert.equal(c.seen.length, 4, "the yes has");
  });

  it("does not remember an outage", async () => {
    let up = false;
    const c = await cloud(() => (up ? { status: 200 } : { status: 500 }));
    const verifier = createTokenVerifier({ config: configFor(c.url) });
    assert.equal(await verifier.verify(GOOD), "unavailable");
    up = true;
    assert.equal(await verifier.verify(GOOD), "valid");
  });

  it("bounds each table, so a flood of made-up tokens costs memory for no more than maxEntries of them", async () => {
    const c = await cloud((auth) => (auth?.includes("good") ? { status: 200 } : { status: 401 }));
    const verifier = createTokenVerifier({ config: configFor(c.url), maxEntries: 3 });
    assert.equal(await verifier.verify("iwvr_good_aaaaaaaaaa"), "valid");
    for (let i = 0; i < 50; i += 1) {
      assert.equal(await verifier.verify(`iwvr_fake_${String(i).padStart(10, "0")}`), "rejected");
    }
    const before = c.seen.length;
    // The earned yes survived the flood: it sits in its own table.
    assert.equal(await verifier.verify("iwvr_good_aaaaaaaaaa"), "valid");
    assert.equal(c.seen.length, before, "no new Cloud call for a token that was already vouched for");
    // The oldest refusals were let go, so asking again asks the Cloud again.
    await verifier.verify("iwvr_fake_0000000000");
    assert.equal(c.seen.length, before + 1);
    // The newest refusals are still held.
    await verifier.verify("iwvr_fake_0000000049");
    assert.equal(c.seen.length, before + 1);
  });

  it("shares one Cloud call between concurrent checks of one token", async () => {
    const c = await cloud(() => ({ status: 200, delayMs: 50 }));
    const verifier = createTokenVerifier({ config: configFor(c.url) });
    const answers = await Promise.all(Array.from({ length: 20 }, () => verifier.verify(GOOD)));
    assert.deepEqual(new Set(answers), new Set(["valid"]));
    assert.equal(c.seen.length, 1);
  });

  it("caps the Cloud calls in flight, answering busy rather than queueing", async () => {
    const c = await cloud(() => ({ status: 401, delayMs: 100 }));
    const verifier = createTokenVerifier({ config: configFor(c.url), maxConcurrentChecks: 2 });
    const answers = await Promise.all(
      ["iwvr_one_00000000", "iwvr_two_00000000", "iwvr_three_000000", "iwvr_four_0000000"].map((t) =>
        verifier.verify(t),
      ),
    );
    assert.deepEqual(answers, ["rejected", "rejected", "busy", "busy"]);
    assert.equal(c.seen.length, 2);
    // Nothing was left held: a later check goes through.
    assert.equal(await verifier.verify("iwvr_three_000000"), "rejected");
  });
});

describe("tokenKey", () => {
  it("is a short hex handle that does not contain the token", () => {
    const key = tokenKey(GOOD);
    assert.match(key, /^[0-9a-f]{32}$/);
    assert.equal(key.includes("good"), false);
    assert.notEqual(tokenKey(BAD), key);
    assert.equal(tokenKey(GOOD), key);
  });
});
