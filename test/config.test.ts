import assert from "node:assert/strict";
import { test } from "node:test";
import { DEFAULT_API_URL, loadConfig, parsePositiveInt } from "../src/config.ts";

test("defaults the API URL and reads no token", () => {
  const cfg = loadConfig({});
  assert.equal(cfg.apiUrl, DEFAULT_API_URL);
  assert.equal(cfg.apiToken, null);
  assert.equal(cfg.timeoutMs, 30_000);
});

test("write tools are off by default and only an explicit 1 or true enables them", () => {
  assert.equal(loadConfig({}).enableWriteTools, false);
  for (const raw of ["", " ", "0", "false", "no", "yes", "on", "enabled"]) {
    assert.equal(
      loadConfig({ ARKWARDEN_MCP_ENABLE_WRITE_TOOLS: raw }).enableWriteTools,
      false,
      raw,
    );
  }
  for (const raw of ["1", "true", "TRUE", " True "]) {
    assert.equal(
      loadConfig({ ARKWARDEN_MCP_ENABLE_WRITE_TOOLS: raw }).enableWriteTools,
      true,
      raw,
    );
  }
});

test("strips a trailing slash from the API URL", () => {
  const cfg = loadConfig({ ARKWARDEN_API_URL: "https://cloud.example.com/" });
  assert.equal(cfg.apiUrl, "https://cloud.example.com");
});

test("reads and trims the token", () => {
  const cfg = loadConfig({ ARKWARDEN_API_TOKEN: "  akw_abc  " });
  assert.equal(cfg.apiToken, "akw_abc");
});

test("refuses a token that cannot be sent as a header value, without echoing it", () => {
  for (const raw of ["akw_abc\ndef_secret", "akw_abc def_secret", "akw_abc\u0100secret", "akw_abc\0secret"]) {
    assert.throws(
      () => loadConfig({ ARKWARDEN_API_TOKEN: raw }),
      (err: unknown) => {
        assert.ok(err instanceof Error);
        assert.match(err.message, /ARKWARDEN_API_TOKEN/);
        assert.doesNotMatch(err.message, /secret|akw_abc/);
        return true;
      },
      JSON.stringify(raw),
    );
  }
});

test("falls back to the default timeout on garbage input", () => {
  assert.equal(
    loadConfig({ ARKWARDEN_API_TIMEOUT_MS: "abc" }).timeoutMs,
    30_000,
  );
  assert.equal(
    loadConfig({ ARKWARDEN_API_TIMEOUT_MS: "-5" }).timeoutMs,
    30_000,
  );
  assert.equal(
    loadConfig({ ARKWARDEN_API_TIMEOUT_MS: "5000" }).timeoutMs,
    5000,
  );
});

test("rejects a non-http(s) API URL", () => {
  assert.throws(
    () => loadConfig({ ARKWARDEN_API_URL: "ftp://nope" }),
    /Invalid ARKWARDEN_API_URL/,
  );
  assert.throws(
    () => loadConfig({ ARKWARDEN_API_URL: "not a url" }),
    /Invalid ARKWARDEN_API_URL/,
  );
});

test("a numeric setting must be plain digits: 30s and 1e4 fall back instead of becoming 30 ms and 1 ms", () => {
  for (const raw of ["30s", "1e4", "-5", "0", "1.5", "0x10", " ", "abc"]) {
    assert.equal(loadConfig({ ARKWARDEN_API_TIMEOUT_MS: raw }).timeoutMs, 30_000, raw);
  }
  assert.equal(loadConfig({ ARKWARDEN_API_TIMEOUT_MS: "5000" }).timeoutMs, 5000);
  assert.equal(parsePositiveInt("8080", 1), 8080);
  assert.equal(parsePositiveInt(undefined, 3010), 3010);
});

test("ARKWARDEN_API_URL: no query, fragment or credentials, and https unless loopback", () => {
  for (const url of [
    "https://cloud.example?x=1",
    "https://cloud.example/#frag",
    "https://user:pw@cloud.example",
    "https://user@cloud.example",
  ]) {
    assert.throws(() => loadConfig({ ARKWARDEN_API_URL: url }), /no query, fragment or credentials/, url);
  }
  assert.throws(() => loadConfig({ ARKWARDEN_API_URL: "http://cloud.example" }), /plain http to a non-loopback host/);
  assert.equal(loadConfig({ ARKWARDEN_API_URL: "http://localhost:3000" }).apiUrl, "http://localhost:3000");
  assert.equal(loadConfig({ ARKWARDEN_API_URL: "http://127.0.0.1:3000" }).apiUrl, "http://127.0.0.1:3000");
});

test("a rejected URL's credentials are not echoed in the error", () => {
  assert.throws(
    () => loadConfig({ ARKWARDEN_API_URL: "ftp://user:hunter2@cloud.example" }),
    (e: unknown) => e instanceof Error && !e.message.includes("hunter2"),
  );
});
