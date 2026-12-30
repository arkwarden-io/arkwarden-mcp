/**
 * Whoami contract: `GET /api/v1/whoami`, the route the hosted transport asks "is this
 * bearer valid?" (`src/tokenCheck.ts`).
 *
 * The Cloud (`arkwarden-cloud/src/app/api/v1/whoami/route.ts`, answering with
 * `whoami()` from `src/application/api/auth-core.ts`) and this server share no
 * dependency, so nothing builds or fails when they drift. A drift is not quiet here:
 * if the Cloud renamed a field or added a credential kind this check does not know,
 * every real token would read as "unavailable" and the hosted server would refuse
 * everyone with a 503. So both ends are pinned: the sibling's route and its answer's
 * shape are read from source, and this server's reading of the answer is held to them.
 */

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { isWhoamiAnswer, WHOAMI_KINDS } from "../src/tokenCheck.ts";
import { siblingMissing } from "./siblings.ts";

const FIX =
  "Either src/tokenCheck.ts (isWhoamiAnswer, WHOAMI_KINDS) or the Cloud's " +
  "arkwarden-cloud/src/app/api/v1/whoami/route.ts and src/application/api/auth-core.ts changed " +
  "without the other. The Cloud is authoritative: reconcile this server to it, because a " +
  "drift makes the hosted transport refuse every token with a 503.";

/** What the Cloud answers for a real token, one per kind of credential. */
const ANSWERS = [
  { org_id: "org-1", scopes: [], kind: "oidc" },
  { org_id: "org-1", scopes: ["read", "evidence:read"], kind: "run_token" },
  { org_id: "org-1", scopes: ["read"], kind: "org_token" },
  { org_id: "org-1", scopes: ["scim:write"], kind: "dev" },
];

/** The sibling's source, comments and blank space aside, or null when it is not checked out. */
function sibling(path: string): string | null {
  try {
    return readFileSync(new URL(`../../arkwarden-cloud/${path}`, import.meta.url), "utf8")
      .replace(/\/\*[\s\S]*?\*\//g, "")
      .replace(/(^|[^:])\/\/.*$/gm, "$1");
  } catch {
    return null;
  }
}

test("accepts one answer of every kind the Cloud names, and nothing without all three fields", () => {
  for (const answer of ANSWERS) assert.equal(isWhoamiAnswer(answer), true, JSON.stringify(answer));
  assert.deepEqual(
    ANSWERS.map((a) => a.kind),
    [...WHOAMI_KINDS],
    "this fixture covers each kind, in the order this server lists them",
  );
  for (const field of ["org_id", "scopes", "kind"]) {
    const { [field]: _dropped, ...rest } = ANSWERS[0] as Record<string, unknown>;
    assert.equal(isWhoamiAnswer(rest), false, `without ${field}`);
  }
});

// The route is private source and this log is public, so these assert on a boolean: a failed
// assert.match prints the whole string it was given.
test("the Cloud serves whoami with authentication, no scope and a per-organisation limit", (t) => {
  const route = sibling("src/app/api/v1/whoami/route.ts");
  if (route === null) return siblingMissing(t, "arkwarden-cloud is not checked out beside this repo");
  assert.ok(/export const GET = withAuth\(/.test(route), FIX);
  // A scope here would turn a real, narrowly scoped token into a 403, which this server
  // reads as "could not be asked".
  assert.ok(!/\bscope:/.test(route), FIX);
  assert.ok(/apiJson\(whoami\(ctx\)\)/.test(route), FIX);
  assert.deepEqual(
    [...route.matchAll(/export const (GET|POST|PUT|PATCH|DELETE)\b/g)].map((m) => m[1]),
    ["GET"],
    FIX,
  );
});

test("the Cloud's answer has the fields and the kinds this server reads", (t) => {
  const core = sibling("src/application/api/auth-core.ts");
  if (core === null) return siblingMissing(t, "arkwarden-cloud is not checked out beside this repo");
  const kinds = /export type RunCredentialKind\s*=\s*([^;]+);/.exec(core)?.[1];
  assert.ok(kinds, `RunCredentialKind is not declared as a union of strings. ${FIX}`);
  assert.deepEqual(
    [...kinds.matchAll(/"([a-z_]+)"/g)].map((m) => m[1]),
    [...WHOAMI_KINDS],
    `The Cloud's credential kinds are not the ones this server accepts. ${FIX}`,
  );
  const signature = /export function whoami\(ctx: AuthContext\):\s*\{([^}]*)\}/.exec(core)?.[1];
  assert.ok(signature, `whoami() is not declared with an inline answer type. ${FIX}`);
  assert.deepEqual(
    signature
      .split(";")
      .map((field) => field.split(":")[0]?.trim())
      .filter(Boolean)
      .sort(),
    ["kind", "org_id", "scopes"],
    `The Cloud's whoami answer does not have exactly the fields this server checks. ${FIX}`,
  );
});
