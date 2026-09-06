/**
 * `describeApiFailure` — every status the Cloud can answer with, mapped to the
 * message a human reads in their editor.
 *
 * errors.test.ts pins the 403 scope-naming logic. This covers the rest of the
 * switch: each branch is a distinct instruction ("set the token", "upgrade the
 * plan", "retry", "check the framework id") and a wrong one sends the reader
 * debugging the wrong thing — the exact failure the 404 crosswalk special-case
 * exists to prevent.
 */
import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { describeApiFailure, infraweaverApiError } from "../src/api/errors.ts";

describe("describeApiFailure — status → instruction", () => {
  it("400 keeps the Cloud's message and code; falls back to a generic rejection", () => {
    const withBody = describeApiFailure(400, { error: "bad_request", message: "owner is required" }, {});
    assert.ok(withBody instanceof infraweaverApiError);
    assert.equal(withBody.status, 400);
    assert.equal(withBody.message, "owner is required");
    assert.equal(withBody.code, "bad_request");

    assert.match(describeApiFailure(400, null, {}).message, /rejected as invalid/);
  });

  it("401 always tells the reader where the token comes from", () => {
    const err = describeApiFailure(401, { message: "nope" }, {});
    assert.match(err.message, /INFRAWEAVER_API_TOKEN/);
    assert.match(err.message, /Dashboard → Settings → Tokens/);
  });

  it("402 names the plan gate, preferring the Cloud's own wording", () => {
    assert.match(describeApiFailure(402, {}, {}).message, /paid infraweaver plan/);
    assert.equal(
      describeApiFailure(402, { message: "iso27001 needs the crosswalk add-on" }, {}).message,
      "iso27001 needs the crosswalk add-on",
    );
  });

  it("404 on the crosswalk route with unknown_framework points at the framework id, not the repo", () => {
    const err = describeApiFailure(
      404,
      { error: "unknown_framework" },
      { path: "/api/crosswalk?framework=bogus" },
    );
    assert.match(err.message, /Unknown compliance framework/);
    assert.match(err.message, /infraweaver_crosswalk without a framework id/);
    assert.doesNotMatch(err.message, /repository/);
  });

  it("404 elsewhere blames the repository connection, naming the repo when known", () => {
    const err = describeApiFailure(404, {}, { owner: "acme", repo: "core", path: "/api/repo/acme/core/evidence-export" });
    assert.match(err.message, /Not found for acme\/core/);
    assert.match(err.message, /not be connected/);

    const anonymous = describeApiFailure(404, {}, {});
    assert.match(anonymous.message, /^Not found\./);
  });

  it("404 on the crosswalk route WITHOUT the unknown_framework code is still a not-found", () => {
    const err = describeApiFailure(404, { error: "other" }, { path: "/api/crosswalk" });
    assert.match(err.message, /Not found/);
  });

  it("429 says retry", () => {
    assert.match(describeApiFailure(429, {}, {}).message, /Rate limited.*Retry/);
  });

  it("5xx carries the status and the Cloud's message when it sent one", () => {
    const bare = describeApiFailure(503, {}, {});
    assert.equal(bare.status, 503);
    assert.match(bare.message, /server error \(503\)\. Try again later\./);

    const explained = describeApiFailure(500, { message: "db down" }, {});
    assert.match(explained.message, /server error \(500\)\. db down/);
  });

  it("an unmapped status falls through to a generic message that still shows the number", () => {
    const err = describeApiFailure(418, {}, {});
    assert.equal(err.status, 418);
    assert.match(err.message, /Unexpected response \(418\)/);
    assert.equal(describeApiFailure(418, { message: "teapot" }, {}).message, "teapot");
  });
});

describe("describeApiFailure — body parsing", () => {
  it("reads a plain-text body as the message", () => {
    assert.equal(describeApiFailure(400, "  short circuit  ", {}).message, "short circuit");
  });

  it("ignores whitespace-only and non-object bodies", () => {
    assert.match(describeApiFailure(400, "   ", {}).message, /rejected as invalid/);
    assert.match(describeApiFailure(400, 42, {}).message, /rejected as invalid/);
    assert.match(describeApiFailure(400, ["x"], {}).message, /rejected as invalid/);
  });

  it("ignores non-string message/error fields rather than stringifying them", () => {
    const err = describeApiFailure(400, { message: { nested: true }, error: 7 }, {});
    assert.match(err.message, /rejected as invalid/);
    assert.equal(err.code, undefined);
  });

  it("is an Error with the right name, so a catch can tell it from a transport failure", () => {
    const err = describeApiFailure(500, {}, {});
    assert.ok(err instanceof Error);
    assert.equal(err.name, "infraweaverApiError");
  });
});
