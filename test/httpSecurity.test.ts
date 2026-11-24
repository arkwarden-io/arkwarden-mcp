import assert from "node:assert/strict";
import { test } from "node:test";
import {
  allowedHostname,
  assertBindIsSafe,
  assertTrustedProxyHopsSet,
  bearerToken,
  clientAddress,
  isLoopbackBind,
  parseTrustedProxyHops,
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

test("assertBindIsSafe permits loopback without an origin list", () => {
  assert.doesNotThrow(() => assertBindIsSafe("127.0.0.1", []));
});

test("assertBindIsSafe permits a non-loopback bind WITH an origin allow-list", () => {
  assert.doesNotThrow(() => assertBindIsSafe("0.0.0.0", ORIGINS));
});

test("assertBindIsSafe refuses a non-loopback bind without an origin allow-list", () => {
  assert.throws(
    () => assertBindIsSafe("0.0.0.0", []),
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

test("bearerToken returns a well-formed token and nothing else", () => {
  const token = "iwvr_Abc123-def_456XYZ";
  assert.equal(bearerToken(`Bearer ${token}`), token);
  assert.equal(bearerToken(`bearer ${token}`), token); // the scheme is case-insensitive
  assert.equal(bearerToken(`BEARER ${token}`), token);
  assert.equal(bearerToken(`Bearer   ${token}`), token);
});

test("bearerToken refuses a missing, mis-schemed or mis-shaped credential", () => {
  const token = "iwvr_Abc123-def_456XYZ";
  assert.equal(bearerToken(undefined), null);
  assert.equal(bearerToken(""), null);
  assert.equal(bearerToken("Bearer "), null);
  assert.equal(bearerToken(token), null); // no scheme
  assert.equal(bearerToken(`Basic ${token}`), null);
  assert.equal(bearerToken("Bearer s3cret"), null); // not an infraweaver token
  assert.equal(bearerToken("Bearer IWVR_Abc123-def_456XYZ"), null); // the prefix is exact
  assert.equal(bearerToken("Bearer iwvr_short"), null);
  assert.equal(bearerToken(`Bearer iwvr_${"a".repeat(257)}`), null);
  assert.equal(bearerToken(`Bearer ${token} extra`), null); // a second word
  assert.equal(bearerToken(`Bearer ${token}\nx-injected: 1`), null);
  assert.equal(bearerToken("Bearer iwvr_abcdefgh!ijkl"), null);
  assert.equal(bearerToken("Bearer iwvr_abcdefgh.ijkl"), null);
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

test("assertTrustedProxyHopsSet leaves loopback alone, set or not", () => {
  for (const raw of [undefined, "", "  ", "0", "1"]) {
    assert.doesNotThrow(() => assertTrustedProxyHopsSet("127.0.0.1", raw), String(raw));
  }
});

test("assertTrustedProxyHopsSet refuses a non-loopback bind with the setting unset or empty", () => {
  for (const raw of [undefined, "", "   "]) {
    assert.throws(
      () => assertTrustedProxyHopsSet("0.0.0.0", raw),
      /INFRAWEAVER_MCP_TRUSTED_PROXY_HOPS is unset/,
      String(raw),
    );
  }
});

test("assertTrustedProxyHopsSet accepts an explicit value off loopback, 0 included", () => {
  for (const raw of ["0", "1", " 2 "]) {
    assert.doesNotThrow(() => assertTrustedProxyHopsSet("0.0.0.0", raw), raw);
  }
});

test("parseTrustedProxyHops defaults to none and takes a small whole number", () => {
  assert.equal(parseTrustedProxyHops(undefined), 0);
  assert.equal(parseTrustedProxyHops(""), 0);
  assert.equal(parseTrustedProxyHops(" 1 "), 1);
  assert.equal(parseTrustedProxyHops("10"), 10);
  for (const bad of ["-1", "1.5", "1e1", "two", "11", "99999", "0x1"]) {
    assert.throws(() => parseTrustedProxyHops(bad), /INFRAWEAVER_MCP_TRUSTED_PROXY_HOPS/, bad);
  }
});

test("clientAddress takes the Nth entry from the right and never the leftmost", () => {
  assert.equal(clientAddress("10.0.0.1", "9.9.9.9, 203.0.113.7", 1), "203.0.113.7");
  assert.equal(clientAddress("10.0.0.1", "9.9.9.9, 198.51.100.2, 203.0.113.7", 2), "198.51.100.2");
  assert.equal(clientAddress("10.0.0.1", ["9.9.9.9", "203.0.113.7"], 1), "203.0.113.7");
  assert.equal(clientAddress("10.0.0.1", "9.9.9.9, 2001:db8::1", 1), "2001:db8::1");
});

test("clientAddress falls back to the socket when it cannot trust the header", () => {
  assert.equal(clientAddress("10.0.0.1", "203.0.113.7", 0), "10.0.0.1");
  assert.equal(clientAddress("10.0.0.1", undefined, 1), "10.0.0.1");
  assert.equal(clientAddress("10.0.0.1", "203.0.113.7", 2), "10.0.0.1");
  assert.equal(clientAddress("10.0.0.1", "9.9.9.9, nonsense", 1), "10.0.0.1");
  assert.equal(clientAddress("10.0.0.1", "9.9.9.9, ", 1), "10.0.0.1");
  assert.equal(clientAddress(undefined, undefined, 1), "");
});
