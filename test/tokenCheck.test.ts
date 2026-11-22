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
import { addressKey, createTokenVerifier, tokenKey } from "../src/tokenCheck.ts";

type Seen = { auth?: string; path?: string };

/** A Cloud whose answer to the probe is decided per call. */
async function cloud(
  answer: (auth: string | undefined, hit: number) => { status: number; body?: unknown; delayMs?: number },
): Promise<{ url: string; seen: Seen[] }> {
  const seen: Seen[] = [];
  const server = createServer((req, res) => {
    seen.push({ ...(req.headers.authorization ? { auth: req.headers.authorization } : {}), ...(req.url ? { path: req.url } : {}) });
    const reply = answer(req.headers.authorization, seen.length);
    // A success is the whoami answer unless the case says otherwise (a null body is a case).
    const body = "body" in reply ? reply.body : reply.status === 200 ? WHOAMI : {};
    setTimeout(() => {
      res.writeHead(reply.status, { "content-type": "application/json" });
      res.end(JSON.stringify(body));
    }, reply.delayMs ?? 0);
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

/** What the Cloud's `GET /api/v1/whoami` answers for a real token. */
const WHOAMI = { org_id: "org-1", scopes: ["read"], kind: "org_token" };

const GOOD = "iwvr_good_0123456789abcdef";
const BAD = "iwvr_bad_0123456789abcdef";

describe("createTokenVerifier", () => {
  it("asks the whoami route, with the caller's token as the bearer", async () => {
    const c = await cloud(() => ({ status: 200, body: WHOAMI }));
    const verifier = createTokenVerifier({ config: configFor(c.url) });
    assert.equal(await verifier.verify(GOOD), "valid");
    assert.deepEqual(c.seen, [{ auth: `Bearer ${GOOD}`, path: "/api/v1/whoami" }]);
  });

  it("maps a whoami answer to valid, 401 to rejected, and everything else to unavailable", async () => {
    const cases: Array<[number, unknown, string]> = [
      [200, WHOAMI, "valid"],
      [200, { org_id: "org-2", scopes: [], kind: "oidc" }, "valid"],
      [200, { org_id: "org-2", scopes: ["scim:write"], kind: "run_token", extra: 1 }, "valid"],
      // The old probe's rule: a scope refusal is not proof of a real token any more.
      [403, { error: "Token missing required scope: read" }, "unavailable"],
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

  it("does not take a 200 that is not a whoami answer for a real token", async () => {
    const bodies: unknown[] = [
      {},
      [],
      null,
      "ok",
      { version: "1", frameworks: [] },
      { org_id: "", scopes: [], kind: "org_token" },
      { org_id: 7, scopes: [], kind: "org_token" },
      { org_id: "org-1", scopes: "read", kind: "org_token" },
      { org_id: "org-1", scopes: [1], kind: "org_token" },
      { org_id: "org-1", scopes: [], kind: "admin" },
      { org_id: "org-1", scopes: [] },
    ];
    for (const body of bodies) {
      const c = await cloud(() => ({ status: 200, body }));
      const verifier = createTokenVerifier({ config: configFor(c.url) });
      assert.equal(await verifier.verify(GOOD), "unavailable", JSON.stringify(body));
    }
    const notJson = createServer((_req, res) => {
      res.writeHead(200, { "content-type": "text/html" });
      res.end("<html>a gateway</html>");
    });
    await new Promise<void>((resolve) => notJson.listen(0, "127.0.0.1", resolve));
    after(() => new Promise<void>((resolve) => notJson.close(() => resolve())));
    const verifier = createTokenVerifier({
      config: configFor(`http://127.0.0.1:${(notJson.address() as AddressInfo).port}`),
    });
    assert.equal(await verifier.verify(GOOD), "unavailable");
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

describe("one address's share of the Cloud checks", () => {
  const fake = (i: number) => `iwvr_fake_${String(i).padStart(10, "0")}`;
  const answerByToken = (auth: string | undefined) =>
    auth?.includes("good") ? { status: 200, delayMs: 100 } : { status: 401, delayMs: 100 };

  it("keeps another address's real token checkable while one address floods made-up ones", async () => {
    const c = await cloud(answerByToken);
    const verifier = createTokenVerifier({ config: configFor(c.url), maxConcurrentChecks: 8 });
    const flood = Array.from({ length: 20 }, (_, i) => verifier.verify(fake(i), "203.0.113.7"));
    const real = verifier.verify("iwvr_good_aaaaaaaaaa", "198.51.100.9");
    const answers = await Promise.all(flood);
    assert.equal(await real, "valid", "the other address's token was not turned away");
    // A quarter of the eight slots: two checks went to the Cloud, the rest were told to wait.
    assert.equal(answers.filter((a) => a === "rejected").length, 2);
    assert.equal(answers.filter((a) => a === "limited").length, 18);
    assert.equal(answers.includes("busy"), false);
    assert.equal(c.seen.length, 3, "the flood cost the Cloud two calls, not twenty");
  });

  it("without the share, the same flood does turn the other address away", async () => {
    const c = await cloud(answerByToken);
    const verifier = createTokenVerifier({
      config: configFor(c.url),
      maxConcurrentChecks: 8,
      maxConcurrentChecksPerAddress: 8,
    });
    const flood = Array.from({ length: 8 }, (_, i) => verifier.verify(fake(i), "203.0.113.7"));
    assert.equal(await verifier.verify("iwvr_good_aaaaaaaaaa", "198.51.100.9"), "busy");
    await Promise.all(flood);
  });

  it("gives the slots back when the checks end", async () => {
    const c = await cloud(answerByToken);
    const verifier = createTokenVerifier({ config: configFor(c.url), maxConcurrentChecks: 8 });
    await Promise.all(Array.from({ length: 4 }, (_, i) => verifier.verify(fake(i), "203.0.113.7")));
    assert.equal(await verifier.verify(fake(99), "203.0.113.7"), "rejected");
  });

  it("limits the new checks an address starts in a minute, not the answers it reads from memory", async () => {
    const c = await cloud((auth) => (auth?.includes("good") ? { status: 200 } : { status: 401 }));
    const clock = { t: 1_000_000 };
    const verifier = createTokenVerifier({
      config: configFor(c.url),
      now: () => clock.t,
      maxChecksPerAddressPerMinute: 3,
    });
    const me = "203.0.113.7";
    for (let i = 0; i < 3; i += 1) assert.equal(await verifier.verify(fake(i), me), "rejected");
    assert.equal(await verifier.verify(fake(3), me), "limited");
    assert.equal(c.seen.length, 3, "the limited check never reached the Cloud");
    assert.equal(await verifier.verify(fake(0), me), "rejected", "a held answer is free, however spent the address");

    clock.t += 20_000;
    assert.equal(verifier.retryAfterSeconds(me), 40);
    clock.t += 40_000;
    assert.equal(await verifier.verify(fake(3), me), "rejected", "a new minute, a new allowance");
    assert.equal(c.seen.length, 4);
  });

  it("counts addresses apart, and counts one host's IPv6 prefix and IPv4-mapped form as one", async () => {
    const c = await cloud(() => ({ status: 401 }));
    const verifier = createTokenVerifier({ config: configFor(c.url), maxChecksPerAddressPerMinute: 1 });
    assert.equal(await verifier.verify(fake(0), "203.0.113.7"), "rejected");
    assert.equal(await verifier.verify(fake(1), "::ffff:203.0.113.7"), "limited");
    assert.equal(await verifier.verify(fake(2), "203.0.113.8"), "rejected");
    assert.equal(await verifier.verify(fake(3), "2001:db8:1:2:aaaa::1"), "rejected");
    assert.equal(await verifier.verify(fake(4), "2001:db8:1:2:bbbb::2"), "limited");
    assert.equal(await verifier.verify(fake(5), "2001:db8:1:3::1"), "rejected");
  });

  it("holds a bounded table of addresses, the oldest going first", async () => {
    const c = await cloud(() => ({ status: 401 }));
    const verifier = createTokenVerifier({
      config: configFor(c.url),
      maxChecksPerAddressPerMinute: 1,
      maxAddresses: 2,
    });
    assert.equal(await verifier.verify(fake(0), "203.0.113.1"), "rejected");
    assert.equal(await verifier.verify(fake(1), "203.0.113.1"), "limited");
    assert.equal(await verifier.verify(fake(2), "203.0.113.2"), "rejected");
    assert.equal(await verifier.verify(fake(3), "203.0.113.3"), "rejected");
    assert.equal(await verifier.verify(fake(4), "203.0.113.1"), "rejected", "the oldest address was let go");
  });

  it("does not limit a check made with no address", async () => {
    const c = await cloud(() => ({ status: 401 }));
    const verifier = createTokenVerifier({ config: configFor(c.url), maxChecksPerAddressPerMinute: 1 });
    for (let i = 0; i < 5; i += 1) assert.equal(await verifier.verify(fake(i)), "rejected");
  });

  it("tells a limited address to wait at least a second", async () => {
    const c = await cloud(() => ({ status: 401, delayMs: 50 }));
    const verifier = createTokenVerifier({ config: configFor(c.url), maxConcurrentChecks: 4 });
    const held = verifier.verify(fake(0), "203.0.113.7");
    assert.equal(await verifier.verify(fake(1), "203.0.113.7"), "limited");
    assert.equal(verifier.retryAfterSeconds("203.0.113.7"), 1);
    await held;
  });
});

describe("addressKey", () => {
  it("names a caller by IPv4 address or IPv6 /64, and an unknown one as one shared caller", () => {
    assert.equal(addressKey("203.0.113.7"), "203.0.113.7");
    assert.equal(addressKey("::ffff:203.0.113.7"), "203.0.113.7");
    assert.equal(addressKey("2001:DB8:0001:0002:aaaa:bbbb:cccc:dddd"), "2001:db8:1:2");
    assert.equal(addressKey("2001:db8::1"), "2001:db8:0:0");
    assert.equal(addressKey("::1"), "0:0:0:0");
    assert.equal(addressKey("fe80::1%eth0"), "fe80:0:0:0");
    assert.equal(addressKey(undefined), "unknown");
    assert.equal(addressKey(""), "unknown");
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
