/**
 * infraweaver_findings — the open Terraform findings for a connected repo.
 *
 * Sourced from the CycloneDX view of the evidence export
 * (`GET /api/repo/{owner}/{repo}/evidence-export?format=cyclonedx`), which is the
 * one authenticated endpoint that carries per-finding severity, rule id and
 * file:line. We flatten the BOM's `vulnerabilities[]` back into a finding list.
 *
 * "OPEN" MEANS `in_triage`, and it did not always. The BOM carries three
 * `analysis.state` values — `not_affected` for a suppressed finding, `resolved`
 * for one the ✗→✓ re-scan verified as fixed, and `in_triage` for everything still
 * outstanding — and this tool used to return all three while calling them open.
 * Two things went wrong with that. An agent asked "what is wrong with this repo"
 * was handed findings that are, by the org's own decision or by a verified fix,
 * not wrong with it. And `infraweaver_remediate` tells the agent to pass concern
 * ids from here, while the dispatch route re-filters to genuinely-open findings
 * server-side — so an agent that picked a resolved one got a smaller `count` back
 * with no explanation, which reads as a partial failure of the remediation rather
 * than as a selection that was never actionable.
 *
 * What is filtered out is COUNTED, not silently dropped: a repo whose findings
 * are mostly suppressed should look like that, rather than looking clean.
 */

import type { McpServer } from "@modelcontextprotocol/server";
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

interface Finding {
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

/**
 * What was left out because it is not open, by reason.
 *
 * `other` exists so a state the Cloud starts emitting later shows up as a number
 * rather than vanishing: this tool and the Cloud's `analysisFor` are a hand-synced
 * pair with no test spanning them, so the drift has to be visible from this side.
 */
interface ExcludedCounts {
  suppressed: number;
  resolved: number;
  other: number;
}
// Not exported: nothing imports it by name, and it is reachable as
// `FlattenedFindings["excluded"]` for anyone who needs to.

export interface FlattenedFindings {
  commitSha: string | null;
  total: number;
  bySeverity: Record<string, number>;
  findings: Finding[];
  excluded: ExcludedCounts;
}

/** The one `analysis.state` that means a finding is still outstanding. */
const OPEN_STATE = "in_triage";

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

  // Openness is decided BEFORE severity, so `total` and `bySeverity` describe the
  // open set. Counting first and filtering second would report a severity
  // breakdown of findings the caller is not being shown.
  const excluded: ExcludedCounts = { suppressed: 0, resolved: 0, other: 0 };
  const open = all.filter((f) => {
    if (f.analysisState === OPEN_STATE) return true;
    if (f.analysisState === "not_affected") excluded.suppressed += 1;
    else if (f.analysisState === "resolved") excluded.resolved += 1;
    else excluded.other += 1;
    return false;
  });

  const filtered = open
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
    excluded,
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
  excluded: z.object({
    suppressed: z.number(),
    resolved: z.number(),
    other: z.number(),
  }),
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
        '"what is wrong with this repo\'s infrastructure" or to pick what to fix next. Suppressed ' +
        "findings and ones a re-scan has verified as fixed are NOT listed; `excluded` counts them, so " +
        "a repo whose findings are mostly suppressed does not read as clean. Concern ids from here are " +
        "the ones infraweaver_remediate can actually dispatch. Requires INFRAWEAVER_API_TOKEN with the " +
        "evidence:read scope. Private repos need a paid plan.",
      inputSchema: z.object(inputShape),
      outputSchema: z.object(outputShape),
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
        // Named in the prose too, not just the structured field: an agent that
        // reads only the summary would otherwise see "0 open findings" on a repo
        // whose findings are all suppressed and report it as clean.
        const notOpen = [
          flat.excluded.suppressed && `${flat.excluded.suppressed} suppressed`,
          flat.excluded.resolved && `${flat.excluded.resolved} verified fixed`,
          flat.excluded.other && `${flat.excluded.other} in another state`,
        ].filter(Boolean);
        const asideText = notOpen.length ? ` Not counted: ${notOpen.join(", ")}.` : "";
        const summary = `${owner}/${repo}: ${flat.total} open finding${
          flat.total === 1 ? "" : "s"
        }${truncated} — ${severitySummary}.${asideText}`;

        return ok(summary, structured);
      },
    ),
  );
}
