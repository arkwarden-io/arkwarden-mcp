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

/** The text holds more than MAX_BUNDLE_NODES values; parsing stopped where the cap was reached. */
export class BundleTooLargeError extends StrictJsonError {}

export function parseStrictJson(text: string): unknown {
  let i = 0;
  let nodes = 0;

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
    // Counted as findBundleProblem counts, so the string form costs no more than the object form.
    nodes += 1;
    if (nodes > MAX_BUNDLE_NODES) throw new BundleTooLargeError(`more than ${MAX_BUNDLE_NODES} values at position ${i}`);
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

/**
 * The most values (every object, array, key's value and array element) an evidence bundle may
 * hold. The verifier canonicalises the whole bundle synchronously on the server's one thread, at
 * roughly 3 microseconds a value, so an unbounded bundle would hold every other caller up. A
 * Cloud bundle is far smaller than this.
 */
export const MAX_BUNDLE_NODES = 100_000;

/** Why an already-parsed bundle object is refused: it carries an own `__proto__` key, it nests
 *  deeper than the string parser allows, or it holds more than MAX_BUNDLE_NODES values. */
export type BundleProblem = "proto" | "deep" | "large";

/**
 * Walks an already-parsed bundle object once and returns the first reason to refuse it, or null.
 * An object has been through the caller's JSON decoder, which may have dropped a repeated key, so
 * only a `__proto__` key can still be seen here; what the string path refuses (see
 * parseStrictJson) the object path must refuse as well, and fail closed past the depth limit
 * rather than stop looking.
 */
export function findBundleProblem(value: unknown): BundleProblem | null {
  let nodes = 0;
  const walk = (v: unknown, depth: number): BundleProblem | null => {
    nodes += 1;
    if (nodes > MAX_BUNDLE_NODES) return "large";
    if (v === null || typeof v !== "object") return null;
    if (depth > MAX_DEPTH) return "deep";
    if (Array.isArray(v)) {
      for (const item of v) {
        const problem = walk(item, depth + 1);
        if (problem) return problem;
      }
      return null;
    }
    if (Object.hasOwn(v, "__proto__")) return "proto";
    for (const item of Object.values(v)) {
      const problem = walk(item, depth + 1);
      if (problem) return problem;
    }
    return null;
  };
  return walk(value, 0);
}
