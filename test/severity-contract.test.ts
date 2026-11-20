/**
 * Severity-vocabulary contract (contracts/report-severity.json).
 *
 * This repo forks the wire severity vocabulary on purpose: it publishes publicly
 * to npm and cannot depend on @infraweaver-io/report-contract, so
 * src/tools/findings.ts declares its own SEVERITY_ORDER. Nothing builds or fails
 * when the two drift — severity just starts meaning something slightly different
 * on each side of the wire, which is the quietest possible failure for a value
 * that is both a filter and a sort key.
 *
 * So the fork is pinned here instead: the shared values must match the Cloud's in
 * value AND order, and the extras must be exactly the two this repo documents.
 */

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { SEVERITY_ORDER } from "../src/tools/findings.ts";
import { siblingMissing } from "./siblings.ts";

interface SeverityContract {
  wire: string[];
  local_extras: string[];
}

const contract = JSON.parse(
  readFileSync(
    new URL("../contracts/report-severity.json", import.meta.url),
    "utf8",
  ),
) as SeverityContract;

const { wire, local_extras: extras } = contract;

/** Widened once: SEVERITY_ORDER is a literal tuple, and every check here is
 *  about the sequence of values rather than about their types. */
const order: readonly string[] = SEVERITY_ORDER;

const FIX =
  "Either src/tools/findings.ts SEVERITY_ORDER or contracts/report-severity.json changed " +
  "without the other. If the Cloud's vocabulary moved, update the fixture's `wire` from " +
  "infraweaver-packages/packages/report-contract/src/enums.ts (SEVERITIES) and then the " +
  "constant; if only this server's extras moved, update `local_extras`.";

test("the fixture declares a usable vocabulary", () => {
  assert.ok(wire.length > 0, "contract `wire` is empty");
  assert.ok(extras.length > 0, "contract `local_extras` is empty");
  const all = [...wire, ...extras];
  assert.equal(
    new Set(all).size,
    all.length,
    `contract declares a duplicate severity: ${all.join(", ")}`,
  );
});

test("SEVERITY_ORDER opens with the wire vocabulary, in wire order", () => {
  // Prefix, not set-membership: severityRank is the INDEX into SEVERITY_ORDER,
  // so a reordering that keeps every value would still re-rank every finding.
  assert.deepEqual(
    order.slice(0, wire.length),
    wire,
    `Severity vocabulary drift: this server's first ${wire.length} severities are ` +
      `[${order.slice(0, wire.length).join(", ")}] but the report wire declares ` +
      `[${wire.join(", ")}]. ${FIX}`,
  );
});

test("the only extras are the documented ones, ranked below the wire values", () => {
  assert.deepEqual(
    order.slice(wire.length),
    extras,
    `Severity vocabulary drift: this server carries ` +
      `[${order.slice(wire.length).join(", ")}] beyond the wire vocabulary, but only ` +
      `[${extras.join(", ")}] is documented. Extras are pinned exactly — a new one is a ` +
      `deliberate edit to contracts/report-severity.json, not a silent addition. ${FIX}`,
  );
});

test("every wire severity outranks every local extra", () => {
  // What severityRank actually promises: an unrecognised CycloneDX rating sorts
  // below `info` rather than above `critical`.
  const worstWire = Math.max(...wire.map((s) => order.indexOf(s)));
  for (const extra of extras) {
    assert.ok(
      order.indexOf(extra) > worstWire,
      `"${extra}" ranks at or above a wire severity — a finding this server could not ` +
        `classify would sort as if it were real. ${FIX}`,
    );
  }
});

test("the fixture still matches the report-contract package's SEVERITIES", (t) => {
  // Skips when ../infraweaver-packages isn't checked out (CI, and any consumer
  // who cloned only this repo) — the same honest-limit pattern the workspace's
  // other contract tests use. Local dev is the only place SEVERITIES is edited,
  // so it is the only place this check can run, and the only place it matters.
  const enumsUrl = new URL(
    "../../infraweaver-packages/packages/report-contract/src/enums.ts",
    import.meta.url,
  );
  let source: string;
  try {
    source = readFileSync(enumsUrl, "utf8");
  } catch {
    return siblingMissing(t, "infraweaver-packages is not checked out beside this repo");
  }

  const body = source.match(
    /export const SEVERITIES = \[([\s\S]*?)\] as const;/,
  )?.[1];
  assert.ok(
    body,
    "Could not find `export const SEVERITIES = [...] as const;` in " +
      "infraweaver-packages/packages/report-contract/src/enums.ts. If the declaration was " +
      "renamed or reshaped this check is now blind — fix the pattern rather than deleting it.",
  );

  const declared = (body.match(/"[^"]+"/g) ?? []).map((s) => s.slice(1, -1));
  assert.deepEqual(
    declared,
    wire,
    `The report wire's SEVERITIES is now [${declared.join(", ")}] but ` +
      `contracts/report-severity.json pins [${wire.join(", ")}]. Copy the new values into the ` +
      `fixture and reconcile src/tools/findings.ts SEVERITY_ORDER in the same change — the ` +
      `Cloud is authoritative here, this server is not.`,
  );
});
