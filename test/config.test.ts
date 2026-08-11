import assert from "node:assert/strict";
import { test } from "node:test";
import { DEFAULT_API_URL, loadConfig } from "../src/config.ts";

test("defaults the API URL and reads no token", () => {
  const cfg = loadConfig({});
  assert.equal(cfg.apiUrl, DEFAULT_API_URL);
  assert.equal(cfg.apiToken, null);
  assert.equal(cfg.timeoutMs, 30_000);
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
