import assert from "node:assert/strict";
import { test } from "node:test";
import { type CycloneDxBom, flattenFindings } from "../src/tools/findings.ts";

const BOM: CycloneDxBom = {
  metadata: { component: { version: "abc123" } },
  vulnerabilities: [
    {
      "bom-ref": "infraweaver:finding:c-low",
      id: "tflint:x",
      source: { name: "tflint" },
      ratings: [{ severity: "low" }],
      description: "minor",
      analysis: { state: "in_triage" },
      properties: [
        { name: "infraweaver:assessability", value: "fail" },
        { name: "infraweaver:location", value: "modules/net/main.tf:12" },
      ],
    },
    {
      "bom-ref": "infraweaver:finding:c-crit",
      id: "trivy:AVD-AWS-0088",
      source: { name: "trivy" },
      ratings: [{ severity: "critical" }],
      description: "S3 bucket not encrypted",
      analysis: { state: "in_triage" },
      properties: [{ name: "infraweaver:assessability", value: "fail" }],
    },
    {
      "bom-ref": "infraweaver:finding:c-med",
      id: "checkov:CKV_AWS_18",
      source: { name: "checkov" },
      ratings: [{ severity: "medium" }],
      description: "no access logging",
      properties: [{ name: "infraweaver:location", value: "main.tf" }],
    },
  ],
};

test("flattens, sorts most-severe-first, and counts by severity", () => {
  const flat = flattenFindings(BOM);
  assert.equal(flat.total, 3);
  assert.equal(flat.commitSha, "abc123");
  assert.deepEqual(
    flat.findings.map((f) => f.severity),
    ["critical", "medium", "low"],
  );
  assert.deepEqual(flat.bySeverity, { critical: 1, medium: 1, low: 1 });
});

test("strips the bom-ref prefix into a concern id", () => {
  const flat = flattenFindings(BOM);
  assert.equal(flat.findings[0]?.concernId, "c-crit");
});

test("parses file:line and bare file locations", () => {
  const flat = flattenFindings(BOM);
  const low = flat.findings.find((f) => f.concernId === "c-low");
  assert.equal(low?.file, "modules/net/main.tf");
  assert.equal(low?.line, 12);
  const med = flat.findings.find((f) => f.concernId === "c-med");
  assert.equal(med?.file, "main.tf");
  assert.equal(med?.line, null);
});

test("minSeverity filters out lower severities", () => {
  const flat = flattenFindings(BOM, { minSeverity: "high" });
  assert.equal(flat.total, 1);
  assert.equal(flat.findings[0]?.severity, "critical");
});

test("limit caps the returned list but not the total count", () => {
  const flat = flattenFindings(BOM, { limit: 1 });
  assert.equal(flat.total, 3);
  assert.equal(flat.findings.length, 1);
  assert.equal(flat.findings[0]?.severity, "critical");
});

test("normalizes mixed-case severities so none are silently dropped", () => {
  const flat = flattenFindings({
    vulnerabilities: [
      {
        "bom-ref": "infraweaver:finding:a",
        id: "r1",
        ratings: [{ severity: "HIGH" }],
      },
      {
        "bom-ref": "infraweaver:finding:b",
        id: "r2",
        ratings: [{ severity: "Critical" }],
      },
    ],
  });
  assert.deepEqual(
    flat.findings.map((f) => f.severity),
    ["critical", "high"],
  );
  assert.deepEqual(flat.bySeverity, { critical: 1, high: 1 });
  // And the minSeverity filter must respect the normalized casing.
  assert.equal(
    flattenFindings(
      {
        vulnerabilities: [
          {
            "bom-ref": "infraweaver:finding:a",
            id: "r1",
            ratings: [{ severity: "HIGH" }],
          },
        ],
      },
      { minSeverity: "high" },
    ).total,
    1,
  );
});

test("an empty BOM yields no findings", () => {
  const flat = flattenFindings({});
  assert.equal(flat.total, 0);
  assert.deepEqual(flat.findings, []);
  assert.equal(flat.commitSha, null);
});
