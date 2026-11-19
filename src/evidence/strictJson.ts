/**
 * A JSON parser that REFUSES what `JSON.parse` silently resolves: an object with a
 * repeated key (the last one wins, while a reader of the text sees the first) and
 * a `__proto__` key (which a later object copy or schema parse can drop, so the
 * same bundle hashes differently as text and as an object). The offline verifier
 * judges what a human or another tool will read in the text, so it must not
 * accept a text that means two things.
 */

const MAX_DEPTH = 100;

export class StrictJsonError extends Error {}

export function parseStrictJson(text: string): unknown {
  let i = 0;

  const fail = (why: string): never => {
    throw new StrictJsonError(`${why} at position ${i}`);
  };
  const skip = (): void => {
    while (i < text.length && " \t\n\r".includes(text[i] as string)) i += 1;
  };

  function string(): string {
    const start = i;
    i += 1; // opening quote
    while (i < text.length) {
      const c = text[i];
      if (c === "\\") i += 2;
      else if (c === '"') {
        i += 1;
        // The slice is a complete JSON string token: let JSON.parse unescape it.
        return JSON.parse(text.slice(start, i)) as string;
      } else i += 1;
    }
    return fail("unterminated string");
  }

  function value(depth: number): unknown {
    if (depth > MAX_DEPTH) fail("nesting too deep");
    skip();
    const c = text[i];
    if (c === "{") {
      i += 1;
      const out: Record<string, unknown> = {};
      const seen = new Set<string>();
      skip();
      if (text[i] === "}") {
        i += 1;
        return out;
      }
      for (;;) {
        skip();
        if (text[i] !== '"') fail("expected a string key");
        const key = string();
        if (key === "__proto__") fail('the key "__proto__" is not allowed');
        if (seen.has(key)) fail(`duplicate key ${JSON.stringify(key.slice(0, 40))}`);
        seen.add(key);
        skip();
        if (text[i] !== ":") fail("expected ':'");
        i += 1;
        out[key] = value(depth + 1);
        skip();
        if (text[i] === ",") i += 1;
        else if (text[i] === "}") {
          i += 1;
          return out;
        } else fail("expected ',' or '}'");
      }
    }
    if (c === "[") {
      i += 1;
      const out: unknown[] = [];
      skip();
      if (text[i] === "]") {
        i += 1;
        return out;
      }
      for (;;) {
        out.push(value(depth + 1));
        skip();
        if (text[i] === ",") i += 1;
        else if (text[i] === "]") {
          i += 1;
          return out;
        } else fail("expected ',' or ']'");
      }
    }
    if (c === '"') return string();
    const literal = /^(?:true|false|null|-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?)/.exec(text.slice(i, i + 64));
    if (!literal) return fail("unexpected character");
    i += literal[0].length;
    return JSON.parse(literal[0]);
  }

  const result = value(0);
  skip();
  if (i !== text.length) fail("unexpected trailing content");
  return result;
}

/** True when `value` (an already-parsed object) carries an own `__proto__` key anywhere. */
export function hasProtoKey(value: unknown, depth = 0): boolean {
  if (depth > MAX_DEPTH || value === null || typeof value !== "object") return false;
  if (Array.isArray(value)) return value.some((v) => hasProtoKey(v, depth + 1));
  if (Object.hasOwn(value, "__proto__")) return true;
  return Object.values(value).some((v) => hasProtoKey(v, depth + 1));
}
