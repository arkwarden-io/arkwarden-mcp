/**
 * infraweaver_findings — the open Terraform findings for a connected repo.
 *
 * Sourced from the CycloneDX view of the evidence export
 * (`GET /api/repo/{owner}/{repo}/evidence-export?format=cyclonedx`), which is the
 * one authenticated endpoint that carries per-finding severity, rule id and
 * file:line. We flatten the BOM's `vulnerabilities[]` back into a finding list.
 */

import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import type { infraweaverClient } from "../api/client.js";
import { encodeSegment } from "../api/client.js";
import { guard, ok, repoInputShape } from "./shared.js";

export const SEVERITY_ORDER = [
  "critical",
  "high",
  "medium",
  "low",
  "info",
  "none",
  "unknown",
] as const;

export interface CycloneDxBom {
  vulnerabilities?: Array<{
    "bom-ref"?: string;
    id?: string;
    source?: { name?: string };
    ratings?: Array<{ severity?: string }>;
    description?: string;
    analysis?: { state?: string; detail?: string };
    properties?: Array<{ name?: string; value?: string }>;
  }>;
  metadata?: { component?: { version?: string } };
}

export interface Finding {
  concernId: string;
  ruleId: string;
  source: string;
  severity: string;
  file: string | null;
  line: number | null;
  assessability: string;
  analysisState: string;
  description: string;
}

export interface FlattenedFindings {
  commitSha: string | null;
  total: number;
  bySeverity: Record<string, number>;
  findings: Finding[];
}

/**
 * Flatten a CycloneDX evidence BOM into a filtered, severity-sorted finding list.
 * Pure and side-effect-free so it can be unit-tested without a live Cloud.
 */
export function flattenFindings(
  bom: CycloneDxBom,
  options: { minSeverity?: string; limit?: number } = {},
): FlattenedFindings {
  const maxRank = options.minSeverity
    ? severityRank(options.minSeverity)
    : SEVERITY_ORDER.length;
  const cap = options.limit ?? 100;

  const all: Finding[] = (bom.vulnerabilities ?? []).map((v) => {
    // Normalize case so the finding field, the bySeverity keys, and ranking agree.
    const severity = (v.ratings?.[0]?.severity ?? "unknown").toLowerCase();
    const { file, line } = parseLocation(
      propValue(v.properties, "infraweaver:location"),
    );
    return {
      concernId:
        (v["bom-ref"] ?? "").replace(/^infraweaver:finding:/, "") ||
        (v.id ?? "unknown"),
      ruleId: v.id ?? "unknown",
      source: v.source?.name ?? "unknown",
      severity,
      file,
      line,
      assessability:
        propValue(v.properties, "infraweaver:assessability") ?? "unknown",
      analysisState: v.analysis?.state ?? "in_triage",
      description: v.description ?? v.id ?? "",
    };
  });

  const filtered = all
    .filter((f) => severityRank(f.severity) <= maxRank)
    .sort((a, b) => severityRank(a.severity) - severityRank(b.severity));

  const bySeverity: Record<string, number> = {};
  for (const f of filtered)
    bySeverity[f.severity] = (bySeverity[f.severity] ?? 0) + 1;

  return {
    commitSha: bom.metadata?.component?.version ?? null,
    total: filtered.length,
    bySeverity,
    findings: filtered.slice(0, cap),
  };
}

const findingShape = z.object({
  concernId: z.string(),
  ruleId: z.string(),
  source: z.string(),
  severity: z.string(),
  file: z.string().nullable(),
  line: z.number().nullable(),
  assessability: z.string(),
  analysisState: z.string(),
  description: z.string(),
});

const outputShape = {
  owner: z.string(),
  repo: z.string(),
  commitSha: z.string().nullable(),
  total: z.number(),
  bySeverity: z.record(z.string(), z.number()),
  findings: z.array(findingShape),
} as const;

const inputShape = {
  ...repoInputShape,
  minSeverity: z
    .enum(["critical", "high", "medium", "low", "info"])
    .optional()
    .describe("Only return findings at or above this severity."),
  limit: z
    .number()
    .int()
    .positive()
    .max(500)
    .optional()
    .describe(
      "Cap the number of findings returned (default 100, ordered most-severe first).",
    ),
} as const;

function propValue(
  properties: Array<{ name?: string; value?: string }> | undefined,
  name: string,
): string | undefined {
  return properties?.find((p) => p.name === name)?.value;
}

function parseLocation(location: string | undefined): {
  file: string | null;
  line: number | null;
} {
  if (!location) return { file: null, line: null };
  const match = location.match(/^(.*?):(\d+)$/);
  if (match)
    return {
      file: match[1] ?? location,
      line: Number.parseInt(match[2] ?? "", 10),
    };
  return { file: location, line: null };
}

function severityRank(severity: string): number {
  // Scanners vary in casing ("Critical", "HIGH"); the CycloneDX table is lowercase.
  const index = SEVERITY_ORDER.indexOf(
    severity.toLowerCase() as (typeof SEVERITY_ORDER)[number],
  );
  return index === -1 ? SEVERITY_ORDER.length : index;
}

export function registerFindings(
  server: McpServer,
  client: infraweaverClient,
): void {
  server.registerTool(
    "infraweaver_findings",
    {
      title: "infraweaver: repo findings",
      description:
        "List the open Terraform findings infraweaver has recorded for a connected repository — each " +
        "with severity, scanner source, rule id, file:line and remediation state. Use this to answer " +
        '"what is wrong with this repo\'s infrastructure" or to pick what to fix next. Requires ' +
        "INFRAWEAVER_API_TOKEN with the evidence:read scope. Private repos need a paid plan.",
      inputSchema: inputShape,
      outputSchema: outputShape,
      annotations: { readOnlyHint: true, openWorldHint: true },
    },
    guard(
      "infraweaver_findings",
      async ({ owner, repo, minSeverity, limit }) => {
        const bom = await client.getJson<CycloneDxBom>({
          path: `/api/repo/${encodeSegment(owner)}/${encodeSegment(repo)}/evidence-export?format=cyclonedx`,
          owner,
          repo,
        });

        const flat = flattenFindings(bom, {
          ...(minSeverity ? { minSeverity } : {}),
          ...(limit ? { limit } : {}),
        });

        const structured = { owner, repo, ...flat };

        const severitySummary =
          SEVERITY_ORDER.filter((s) => flat.bySeverity[s])
            .map((s) => `${flat.bySeverity[s]} ${s}`)
            .join(", ") || "none";
        const shown = flat.findings.length;
        const truncated = flat.total > shown ? ` (showing ${shown})` : "";
        const summary = `${owner}/${repo}: ${flat.total} open finding${
          flat.total === 1 ? "" : "s"
        }${truncated} — ${severitySummary}.`;

        return ok(summary, structured);
      },
    ),
  );
}
