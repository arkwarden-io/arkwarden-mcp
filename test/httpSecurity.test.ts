import assert from "node:assert/strict";
import { test } from "node:test";
import { assertBindIsSafe, bearerMatches, isLoopbackBind } from "../src/httpSecurity.ts";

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

test("assertBindIsSafe permits loopback without a token", () => {
  assert.doesNotThrow(() => assertBindIsSafe("127.0.0.1", null));
});

test("assertBindIsSafe permits a non-loopback bind WITH a token", () => {
  assert.doesNotThrow(() => assertBindIsSafe("0.0.0.0", "s3cret"));
});

test("assertBindIsSafe refuses a non-loopback bind without a token", () => {
  assert.throws(() => assertBindIsSafe("0.0.0.0", null), /open proxy/);
});

test("bearerMatches accepts the exact token and rejects everything else", () => {
  assert.equal(bearerMatches("Bearer s3cret", "s3cret"), true);
  assert.equal(bearerMatches("Bearer wrong", "s3cret"), false);
  assert.equal(bearerMatches("Bearer s3cre", "s3cret"), false); // length mismatch
  assert.equal(bearerMatches("s3cret", "s3cret"), false); // missing scheme
  assert.equal(bearerMatches("bearer s3cret", "s3cret"), false); // wrong-case scheme
  assert.equal(bearerMatches(undefined, "s3cret"), false);
  assert.equal(bearerMatches("", "s3cret"), false);
});
