/**
 * infraweaver_health_score — the PUBLIC Terraform Health Score for a public repo.
 *
 * Reads the unauthenticated badge (`GET /api/badge/{owner}/{repo}`) and parses
 * its aggregate score + posture. No token needed; private repos deliberately
 * report "no public report" (the endpoint never discloses private posture).
 */

import type { McpServer } from "@modelcontextprotocol/server";
import { z } from "zod";
import type { infraweaverClient } from "../api/client.js";
import { encodeSegment } from "../api/client.js";
import { parseHealthBadge } from "../evidence/badge.js";
import { cleanText, MAX_IDENTIFIER_CHARS } from "../sanitize.js";
import { guard, ok, repoInputShape } from "./shared.js";

const outputShape = {
  owner: z.string(),
  repo: z.string(),
  hasPublicReport: z.boolean(),
  score: z
    .number()
    .nullable()
    .describe("0–100 Cyber Essentials health score, or null."),
  posture: z.string().describe("clean | advisory | action-required | unknown."),
  badgeUrl: z.string(),
} as const;

export function registerHealthScore(
  server: McpServer,
  client: infraweaverClient,
): void {
  server.registerTool(
    "infraweaver_health_score",
    {
      title: "infraweaver: public health score",
      description:
        "Get the PUBLIC Terraform Health Score (0–100) and posture for a public repository. No token " +
        "required. Great for a quick, unauthenticated read of any public repo's Terraform posture. " +
        "Private repositories always report 'no public report' — the badge never leaks private data.",
      inputSchema: z.object(repoInputShape),
      outputSchema: z.object(outputShape),
      annotations: { readOnlyHint: true, openWorldHint: true },
    },
    guard("infraweaver_health_score", async ({ owner, repo }) => {
      const path = `/api/badge/${encodeSegment(owner)}/${encodeSegment(repo)}`;
      const svg = await client.getText({
        path,
        authenticated: false,
        owner,
        repo,
      });
      const parsed = parseHealthBadge(svg);

      const structured = {
        owner,
        repo,
        hasPublicReport: parsed.hasReport,
        score: parsed.score,
        posture: parsed.posture,
        badgeUrl: `${client.apiUrl}${path}`,
      };

      const summary = parsed.hasReport
        ? `${owner}/${repo}: health score ${parsed.score ?? "n/a"} · ${cleanText(parsed.postureLabel, MAX_IDENTIFIER_CHARS)}.`
        : `${owner}/${repo}: no public infraweaver report (repo is private, unconnected, or not yet scanned).`;

      return ok(summary, structured);
    }),
  );
}
