import assert from "node:assert/strict";
import { test } from "node:test";
import { parseHealthBadge } from "../src/evidence/badge.ts";

function badge(value: string): string {
  return `<svg xmlns="http://www.w3.org/2000/svg" role="img" aria-label="terraform health: ${value}"><title>terraform health: ${value}</title></svg>`;
}

test("parses a scored, advisory badge", () => {
  const p = parseHealthBadge(badge("82 · advisory"));
  assert.equal(p.hasReport, true);
  assert.equal(p.score, 82);
  assert.equal(p.posture, "advisory");
});

test("maps 'action required' to the action-required posture id", () => {
  const p = parseHealthBadge(badge("40 · action required"));
  assert.equal(p.score, 40);
  assert.equal(p.posture, "action-required");
});

test("handles a found-but-unscored repo (posture only)", () => {
  const p = parseHealthBadge(badge("clean"));
  assert.equal(p.hasReport, true);
  assert.equal(p.score, null);
  assert.equal(p.posture, "clean");
});

test("treats 'no public report' as no report", () => {
  const p = parseHealthBadge(badge("no public report"));
  assert.equal(p.hasReport, false);
  assert.equal(p.score, null);
  assert.equal(p.posture, "unknown");
});

test("flags a body with no badge label as not a badge, rather than as no report", () => {
  const p = parseHealthBadge("<svg></svg>");
  assert.equal(p.isBadge, false);
  assert.equal(parseHealthBadge("<html>Bad gateway</html>").isBadge, false);
  assert.equal(parseHealthBadge(badge("no public report")).isBadge, true);
  assert.equal(p.hasReport, false);
  assert.equal(p.posture, "unknown");
});

test("maps 'not verified' to the not-verified posture id, never to a posture", () => {
  const p = parseHealthBadge(badge("not verified"));
  assert.equal(p.posture, "not-verified");
  assert.equal(p.score, null);
});
