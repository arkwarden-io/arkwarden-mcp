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
      loadConfig({ INFRAWEAVER_MCP_ENABLE_WRITE_TOOLS: raw }).enableWriteTools,
      false,
      raw,
    );
  }
  for (const raw of ["1", "true", "TRUE", " True "]) {
    assert.equal(
      loadConfig({ INFRAWEAVER_MCP_ENABLE_WRITE_TOOLS: raw }).enableWriteTools,
      true,
      raw,
    );
  }
});

test("strips a trailing slash from the API URL", () => {
  const cfg = loadConfig({ INFRAWEAVER_API_URL: "https://cloud.example.com/" });
  assert.equal(cfg.apiUrl, "https://cloud.example.com");
});

test("reads and trims the token", () => {
  const cfg = loadConfig({ INFRAWEAVER_API_TOKEN: "  iwvr_abc  " });
  assert.equal(cfg.apiToken, "iwvr_abc");
});

test("falls back to the default timeout on garbage input", () => {
  assert.equal(
    loadConfig({ INFRAWEAVER_API_TIMEOUT_MS: "abc" }).timeoutMs,
    30_000,
  );
  assert.equal(
    loadConfig({ INFRAWEAVER_API_TIMEOUT_MS: "-5" }).timeoutMs,
    30_000,
  );
  assert.equal(
    loadConfig({ INFRAWEAVER_API_TIMEOUT_MS: "5000" }).timeoutMs,
    5000,
  );
});

test("rejects a non-http(s) API URL", () => {
  assert.throws(
    () => loadConfig({ INFRAWEAVER_API_URL: "ftp://nope" }),
    /Invalid INFRAWEAVER_API_URL/,
  );
  assert.throws(
    () => loadConfig({ INFRAWEAVER_API_URL: "not a url" }),
    /Invalid INFRAWEAVER_API_URL/,
  );
});

test("a numeric setting must be plain digits: 30s and 1e4 fall back instead of becoming 30 ms and 1 ms", () => {
  for (const raw of ["30s", "1e4", "-5", "0", "1.5", "0x10", " ", "abc"]) {
    assert.equal(loadConfig({ INFRAWEAVER_API_TIMEOUT_MS: raw }).timeoutMs, 30_000, raw);
  }
  assert.equal(loadConfig({ INFRAWEAVER_API_TIMEOUT_MS: "5000" }).timeoutMs, 5000);
  assert.equal(parsePositiveInt("8080", 1), 8080);
  assert.equal(parsePositiveInt(undefined, 3010), 3010);
});

test("INFRAWEAVER_API_URL: no query, fragment or credentials, and https unless loopback", () => {
  for (const url of [
    "https://cloud.example?x=1",
    "https://cloud.example/#frag",
    "https://user:pw@cloud.example",
    "https://user@cloud.example",
  ]) {
    assert.throws(() => loadConfig({ INFRAWEAVER_API_URL: url }), /no query, fragment or credentials/, url);
  }
  assert.throws(() => loadConfig({ INFRAWEAVER_API_URL: "http://cloud.example" }), /plain http to a non-loopback host/);
  assert.equal(loadConfig({ INFRAWEAVER_API_URL: "http://localhost:3000" }).apiUrl, "http://localhost:3000");
  assert.equal(loadConfig({ INFRAWEAVER_API_URL: "http://127.0.0.1:3000" }).apiUrl, "http://127.0.0.1:3000");
});

test("a rejected URL's credentials are not echoed in the error", () => {
  assert.throws(
    () => loadConfig({ INFRAWEAVER_API_URL: "ftp://user:hunter2@cloud.example" }),
    (e: unknown) => e instanceof Error && !e.message.includes("hunter2"),
  );
});
