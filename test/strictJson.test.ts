import assert from "node:assert/strict";
import { test } from "node:test";
import { hasProtoKey, parseStrictJson, StrictJsonError } from "../src/evidence/strictJson.ts";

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

test("hasProtoKey finds an own __proto__ key in an object, not an inherited one", () => {
  const own = JSON.parse('{"a":{"__proto__":{"x":1}}}');
  assert.equal(hasProtoKey(own), true);
  assert.equal(hasProtoKey(JSON.parse('[{"b":{"__proto__":1}}]')), true);
  assert.equal(hasProtoKey({ a: { b: 1 } }), false);
  assert.equal(hasProtoKey(null), false);
});
