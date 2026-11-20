import assert from "node:assert/strict";
import { test } from "node:test";
import {
  allowedHostname,
  assertBindIsSafe,
  bearerMatches,
  isLoopbackBind,
  MIN_EXPOSED_TOKEN_LENGTH,
} from "../src/httpSecurity.ts";

test("isLoopbackBind recognises loopback addresses", () => {
  for (const addr of ["127.0.0.1", "127.1.2.3", "::1", "localhost", "LOCALHOST", " 127.0.0.1 "]) {
    assert.equal(isLoopbackBind(addr), true, addr);
  }
});

test("isLoopbackBind rejects all-interfaces and public binds", () => {
  for (const addr of ["0.0.0.0", "::", "10.0.0.5", "192.168.1.20", "example.com"]) {
    assert.equal(isLoopbackBind(addr), false, addr);
  }
});

const ORIGINS = ["https://ide.example.com"];

test("assertBindIsSafe permits loopback without a token or an origin list", () => {
  assert.doesNotThrow(() => assertBindIsSafe("127.0.0.1", null, []));
});

test("assertBindIsSafe permits a non-loopback bind WITH a strong token and origins", () => {
  assert.doesNotThrow(() =>
    assertBindIsSafe("0.0.0.0", "a".repeat(MIN_EXPOSED_TOKEN_LENGTH), ORIGINS),
  );
});

test("assertBindIsSafe refuses a short token off loopback, and allows one on loopback", () => {
  assert.throws(() => assertBindIsSafe("0.0.0.0", "s3cret", ORIGINS), /at least 32/);
  assert.doesNotThrow(() => assertBindIsSafe("127.0.0.1", "s3cret", []));
});

test("assertBindIsSafe refuses a non-loopback bind without an origin allow-list", () => {
  const token = "a".repeat(MIN_EXPOSED_TOKEN_LENGTH);
  assert.throws(
    () => assertBindIsSafe("0.0.0.0", token, []),
    /INFRAWEAVER_MCP_ALLOWED_ORIGINS is unset/,
  );
});

test("isLoopbackBind is not fooled by a hostname that starts with 127.", () => {
  for (const addr of ["127.evil.example", "127.0.0.1.evil.example", "127.0.0.256"]) {
    assert.equal(isLoopbackBind(addr), false, addr);
  }
  for (const addr of ["[::1]", "::ffff:127.0.0.1"]) {
    assert.equal(isLoopbackBind(addr), true, addr);
  }
});

test("assertBindIsSafe refuses a non-loopback bind without a token", () => {
  assert.throws(() => assertBindIsSafe("0.0.0.0", null, ORIGINS), /open proxy/);
});

test("bearerMatches accepts the exact token and rejects everything else", () => {
  assert.equal(bearerMatches("Bearer s3cret", "s3cret"), true);
  assert.equal(bearerMatches("Bearer wrong", "s3cret"), false);
  assert.equal(bearerMatches("Bearer s3cre", "s3cret"), false); // length mismatch
  assert.equal(bearerMatches("s3cret", "s3cret"), false); // missing scheme
  assert.equal(bearerMatches("bearer s3cret", "s3cret"), true); // the scheme is case-insensitive
  assert.equal(bearerMatches("BEARER s3cret", "s3cret"), true);
  assert.equal(bearerMatches("bearer S3CRET", "s3cret"), false); // the token is not
  assert.equal(bearerMatches("Bearer ", "s3cret"), false);
  assert.equal(bearerMatches(undefined, "s3cret"), false);
  assert.equal(bearerMatches("", "s3cret"), false);
});

test("allowedHostname reduces an allow-list entry to the hostname the SDK compares", () => {
  // The SDK matches the Host header's HOSTNAME, so a `host:port` entry never
  // matched anything and 403'd every request.
  assert.equal(allowedHostname("mcp.example.com:3010"), "mcp.example.com");
  assert.equal(allowedHostname("mcp.example.com"), "mcp.example.com");
  assert.equal(allowedHostname(" MCP.Example.com "), "mcp.example.com");
  assert.equal(allowedHostname("127.0.0.1:3010"), "127.0.0.1");
  // IPv6 stays bracketed, the form the SDK derives from `Host: [::1]:3010`.
  assert.equal(allowedHostname("[::1]:3010"), "[::1]");
  assert.equal(allowedHostname("[::1]"), "[::1]");
  assert.equal(allowedHostname("::1"), "[::1]");
});
