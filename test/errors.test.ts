import assert from "node:assert/strict";
import { test } from "node:test";
import { describeApiFailure } from "../src/api/errors.ts";

/**
 * A 403 is reachable from two different scopes — `evidence:read` for the evidence
 * export and `remediate:write` for the remediation dispatch/poll. The Cloud's own
 * 403 body carries only `{ error: "Token missing required scope: …" }`, which this
 * module files under `code`, so the message below is the ONLY scope guidance a
 * human sees in their editor. Naming the wrong scope sends them to re-mint a token
 * that already had what they were missing.
 */

const evidencePath = "/api/repo/acme/infra/evidence-export?format=json";
const dispatchPath = "/api/repo/acme/infra/remediations";
const statusPath = "/api/repo/acme/infra/remediations/rem_123";

test("403 on the remediation routes names remediate:write", () => {
  for (const path of [dispatchPath, statusPath]) {
    const err = describeApiFailure(
      403,
      { error: "Token missing required scope: remediate:write" },
      { owner: "acme", repo: "infra", path },
    );
    assert.equal(err.status, 403);
    assert.match(err.message, /remediate:write/);
    assert.doesNotMatch(
      err.message,
      /evidence:read/,
      `${path} needs remediate:write — quoting evidence:read sends the reader to the wrong token setting`,
    );
    assert.match(err.message, /arkwarden_remediate/);
  }
});

test("403 on the evidence export names evidence:read", () => {
  const err = describeApiFailure(
    403,
    { error: "Token missing required scope: evidence:read" },
    { owner: "acme", repo: "infra", path: evidencePath },
  );
  assert.match(err.message, /evidence:read/);
  assert.doesNotMatch(err.message, /remediate:write/);
  assert.match(err.message, /arkwarden_evidence_export/);
});

test("403 for a token bound to another repository says so, and never asks for a scope it has", () => {
  for (const error of ["This token is bound to a different repository", "Run token is scoped to a different repository"]) {
    const err = describeApiFailure(
      403,
      { error },
      { path: "/api/repo/acme/web/evidence-export", owner: "acme", repo: "web" },
    );
    assert.match(err.message, /for acme\/web\. This token is bound to a different repository/);
    assert.doesNotMatch(err.message, /evidence:read|Re-mint/);
  }
});

test("403 on an unrecognized path lists both scopes and their operations", () => {
  const err = describeApiFailure(403, {}, { path: "/api/crosswalk" });
  assert.match(err.message, /evidence:read/);
  assert.match(err.message, /remediate:write/);
  assert.match(err.message, /arkwarden_evidence_export/);
  assert.match(err.message, /arkwarden_remediation_status/);
});

test("403 keeps the Cloud's own message when it sends one", () => {
  const err = describeApiFailure(
    403,
    { message: "Run token is scoped to a different repository" },
    { path: dispatchPath },
  );
  assert.equal(err.message, "Run token is scoped to a different repository");
});

test("the Cloud's scope error lands in `code`, not the message", () => {
  const err = describeApiFailure(
    403,
    { error: "Token missing required scope: remediate:write" },
    { path: dispatchPath },
  );
  assert.equal(err.code, "Token missing required scope: remediate:write");
});
