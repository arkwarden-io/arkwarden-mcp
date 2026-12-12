import assert from "node:assert/strict";
import { test } from "node:test";
import {
  BundleTooLargeError,
  findBundleProblem,
  MAX_BUNDLE_NODES,
  parseStrictJson,
  StrictJsonError,
} from "../src/evidence/strictJson.ts";

test("parses what JSON.parse parses, to the same value", () => {
  const samples = [
    '{"a":1,"b":[true,false,null,-1.5e3,"x\\n\\u00e9"],"c":{"d":{}}}',
    "  [ ]  ",
    '"just a string"',
    "0",
    '{"emoji":"\\ud83d\\ude00"}',
  ];
  for (const text of samples) assert.deepEqual(parseStrictJson(text), JSON.parse(text), text);
});

test("refuses a repeated key, at any depth", () => {
  for (const text of ['{"a":1,"a":2}', '{"x":{"a":1,"b":2,"a":3}}', '[{"k":1,"k":1}]']) {
    assert.throws(() => parseStrictJson(text), (e: unknown) => e instanceof StrictJsonError && /duplicate key/.test(e.message), text);
  }
  // The same key in sibling objects is fine.
  assert.deepEqual(parseStrictJson('[{"a":1},{"a":2}]'), [{ a: 1 }, { a: 2 }]);
});

test("refuses a __proto__ key, also when spelled with an escape", () => {
  assert.throws(() => parseStrictJson('{"__proto__":{"x":1}}'), StrictJsonError);
  assert.throws(() => parseStrictJson('{"\\u005f_proto__":1}'), StrictJsonError);
});

test("refuses malformed text and bounds nesting", () => {
  for (const text of ["", "{", '{"a"}', '{"a":1,}', "[1,]", "tru", '{"a":1} x', "01", "'x'", '{"a":"b'])
    assert.throws(() => parseStrictJson(text), StrictJsonError, text);
  assert.throws(() => parseStrictJson("[".repeat(500) + "]".repeat(500)), /nesting too deep/);
});

test("findBundleProblem finds an own __proto__ key in an object, not an inherited one", () => {
  const own = JSON.parse('{"a":{"__proto__":{"x":1}}}');
  assert.equal(findBundleProblem(own), "proto");
  assert.equal(findBundleProblem(JSON.parse('[{"b":{"__proto__":1}}]')), "proto");
  assert.equal(findBundleProblem(JSON.parse('{"__proto__":{"x":1}}')), "proto");
  assert.equal(findBundleProblem({ a: { b: 1 } }), null);
  assert.equal(findBundleProblem(null), null);
});

test("findBundleProblem fails closed past the nesting limit instead of ceasing to look", () => {
  let deep: unknown = JSON.parse('{"__proto__":1}');
  for (let i = 0; i < 150; i++) deep = { n: deep };
  assert.equal(findBundleProblem(deep), "deep");
  let ok: unknown = 1;
  for (let i = 0; i < 90; i++) ok = { n: ok };
  assert.equal(findBundleProblem(ok), null);
});

test("findBundleProblem bounds the number of values it will let through", () => {
  assert.equal(findBundleProblem(new Array(MAX_BUNDLE_NODES - 1).fill(0)), null);
  assert.equal(findBundleProblem(new Array(MAX_BUNDLE_NODES).fill(0)), "large");
  assert.equal(findBundleProblem({ a: new Array(MAX_BUNDLE_NODES).fill({}) }), "large");
});

test("parseStrictJson bounds the number of values as findBundleProblem does, and stops there", () => {
  const atCap = `[${new Array(MAX_BUNDLE_NODES - 1).fill(0).join(",")}]`;
  assert.equal((parseStrictJson(atCap) as unknown[]).length, MAX_BUNDLE_NODES - 1);
  const over = `[${new Array(MAX_BUNDLE_NODES).fill(0).join(",")}]`;
  assert.throws(() => parseStrictJson(over), BundleTooLargeError);
  // A 4 MB text is refused where the cap is reached, not after reading all of it.
  const huge = `[${new Array(2_000_000).fill(0).join(",")}]`;
  assert.ok(huge.length >= 3_999_999);
  assert.throws(
    () => parseStrictJson(huge),
    (error: unknown) => {
      assert.ok(error instanceof BundleTooLargeError);
      const at = Number(/position (\d+)/.exec(error.message)?.[1]);
      assert.ok(at > 0 && at < huge.length / 4, `stopped at ${at}`);
      return true;
    },
  );
});
