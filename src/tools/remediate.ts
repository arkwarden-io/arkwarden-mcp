/**
 * infraweaver_remediate — the one WRITE tool, off unless the operator enables write
 * tools (`INFRAWEAVER_MCP_ENABLE_WRITE_TOOLS`). Dispatches a infraweaver remediation
 * run for a set of open findings (the IDE-native equivalent of the dashboard
 * "Remediate" button), then infraweaver_remediation_status polls its lifecycle.
 *
 * The MCP server holds only a `iwvr_…` org token; the actual GitHub
 * `repository_dispatch` is fired server-side by infraweaver Cloud (which mints a
 * GitHub App token). So this tool is a thin, credential-light POST — it can't
 * itself touch a repo. The run OPENS a PR for a human to review; it never merges.
 *
 * Requires an org token carrying the `remediate:write` scope (human-minted org
 * tokens have it; machine/CI tokens deliberately don't). Re-mint the token from
 * Dashboard → Settings → Tokens if the server reports the scope is missing.
 */

import type { McpServer } from "@modelcontextprotocol/server";
import { z } from "zod";
import type { infraweaverClient } from "../api/client.js";
import { encodeSegment } from "../api/client.js";
import { cleanText, MAX_IDENTIFIER_CHARS } from "../sanitize.js";
import { guard, ok, parseCloudResponse, remediationIdSchema, repoInputShape } from "./shared.js";

interface DispatchResponse {
  remediationId: string;
  state: string;
  concernIds: string[];
  count: number;
  severityThreshold: string | null;
  statusPath: string;
}

// Only the fields this tool consumes — the route also returns `mode` and
// `createdAt`-adjacent metadata the status summary deliberately drops.
interface StatusResponse {
  id: string;
  state: string;
  terminal: boolean;
  concernIds: string[];
  prNumber: number | null;
  branch: string | null;
  createdAt: string;
}

// A dispatch that came back without an id cannot be polled, and a status without a
// state is not "unknown", it is a response this tool does not understand.
const dispatchResponseSchema = z.looseObject({
  remediationId: z.string().min(1),
  state: z.string().min(1),
});
const statusResponseSchema = z.looseObject({
  id: z.string().min(1),
  state: z.string().min(1),
});

const dispatchInput = {
  ...repoInputShape,
  concernIds: z
    .array(z.string().min(1))
    .min(1)
    .max(100)
    .describe(
      "The concern ids to remediate — the `concernId` field from infraweaver_findings. Each becomes one focused fix PR. Server-side, only OPEN (failing, non-suppressed) findings with no run already in flight are actually dispatched.",
    ),
} as const;

const dispatchOutput = {
  owner: z.string(),
  repo: z.string(),
  remediationId: z
    .string()
    .describe("Poll this with infraweaver_remediation_status."),
  state: z.string(),
  concernIds: z
    .array(z.string())
    .describe("The concern ids actually dispatched (server-selected)."),
  count: z.number(),
  severityThreshold: z.string().nullable(),
} as const;

const statusInput = {
  ...repoInputShape,
  remediationId: remediationIdSchema.describe("The id returned by infraweaver_remediate."),
} as const;

const statusOutput = {
  owner: z.string(),
  repo: z.string(),
  remediationId: z.string(),
  state: z
    .string()
    .describe(
      "Lifecycle: requested → dispatched → open (PR opened) → merged | closed; or failed | timed_out.",
    ),
  terminal: z
    .boolean()
    .describe("true when the run has reached a final state (stop polling)."),
  prNumber: z.number().nullable(),
  branch: z.string().nullable(),
  concernIds: z.array(z.string()),
  createdAt: z.string(),
} as const;

/** The concern ids from the Cloud, each cleaned and bounded, at most 200. */
function cleanList(value: unknown): string[] {
  return Array.isArray(value)
    ? value.slice(0, 200).map((v) => cleanText(String(v), MAX_IDENTIFIER_CHARS))
    : [];
}

/**
 * The write half. Registered only when write tools are enabled
 * (`INFRAWEAVER_MCP_ENABLE_WRITE_TOOLS`); see `registerAllTools`.
 */
export function registerRemediate(
  server: McpServer,
  client: infraweaverClient,
): void {
  server.registerTool(
    "infraweaver_remediate",
    {
      title: "infraweaver: remediate findings (opens a PR)",
      description:
        "Dispatch a infraweaver remediation run for specific open findings — the IDE-native equivalent of " +
        "the dashboard Remediate button. Pass the concern ids from infraweaver_findings; infraweaver opens ONE " +
        "fix PR per concern for a human to review (it NEVER merges). Then poll infraweaver_remediation_status " +
        "with the returned id. Requires an org token with the remediate:write scope and the infraweaver " +
        "GitHub App installed on the org. Private repos need a paid plan.",
      inputSchema: z.object(dispatchInput),
      outputSchema: z.object(dispatchOutput),
      // A genuine mutation (triggers CI + opens a PR): not read-only.
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
        openWorldHint: true,
      },
    },
    guard("infraweaver_remediate", async ({ owner, repo, concernIds }) => {
      const raw = await client.postJson<unknown>({
        path: `/api/repo/${encodeSegment(owner)}/${encodeSegment(repo)}/remediations`,
        owner,
        repo,
        body: { concernIds },
      });
      parseCloudResponse(dispatchResponseSchema, raw, "remediation dispatch");
      const data = raw as DispatchResponse;

      const structured = {
        owner,
        repo,
        remediationId: cleanText(String(data.remediationId), MAX_IDENTIFIER_CHARS),
        state: cleanText(String(data.state), MAX_IDENTIFIER_CHARS),
        concernIds: cleanList(data.concernIds),
        count:
          typeof data.count === "number"
            ? data.count
            : (data.concernIds?.length ?? 0),
        severityThreshold:
          data.severityThreshold == null ? null : cleanText(String(data.severityThreshold), MAX_IDENTIFIER_CHARS),
      };
      const summary =
        `Dispatched a remediation run for ${owner}/${repo}: ${structured.count} finding` +
        `${structured.count === 1 ? "" : "s"} (id ${structured.remediationId}). ` +
        `It will open a PR for review — poll infraweaver_remediation_status with this id.`;
      return ok(summary, structured);
    }),
  );
}

/** The read-only poll half: never changes state, so it is always registered. */
export function registerRemediationStatus(
  server: McpServer,
  client: infraweaverClient,
): void {
  server.registerTool(
    "infraweaver_remediation_status",
    {
      title: "infraweaver: remediation status",
      description:
        "Poll the lifecycle of a remediation dispatched via infraweaver_remediate. Returns the current state " +
        "(requested → dispatched → open → merged/closed, or failed/timed_out), the PR number + branch once " +
        "a fix PR is opened, and a `terminal` flag telling you when to stop polling. Requires the " +
        "remediate:write scope.",
      inputSchema: z.object(statusInput),
      outputSchema: z.object(statusOutput),
      annotations: { readOnlyHint: true, openWorldHint: true },
    },
    guard(
      "infraweaver_remediation_status",
      async ({ owner, repo, remediationId }) => {
        const raw = await client.getJson<unknown>({
          path: `/api/repo/${encodeSegment(owner)}/${encodeSegment(repo)}/remediations/${encodeSegment(remediationId)}`,
          owner,
          repo,
        });
        parseCloudResponse(statusResponseSchema, raw, "remediation status");
        const data = raw as StatusResponse;

        const structured = {
          owner,
          repo,
          remediationId: cleanText(String(data.id), MAX_IDENTIFIER_CHARS),
          state: cleanText(String(data.state), MAX_IDENTIFIER_CHARS),
          terminal: Boolean(data.terminal),
          prNumber: data.prNumber ?? null,
          // Built by the Cloud from scanner output about repository content.
          branch: data.branch == null ? null : cleanText(String(data.branch), MAX_IDENTIFIER_CHARS),
          concernIds: cleanList(data.concernIds),
          createdAt: cleanText(String(data.createdAt ?? ""), MAX_IDENTIFIER_CHARS),
        };
        const pr =
          structured.prNumber != null
            ? ` — PR #${structured.prNumber} (${structured.branch ?? "?"})`
            : "";
        const summary = `${owner}/${repo} remediation ${structured.remediationId}: ${structured.state}${pr}${
          structured.terminal ? " [terminal]" : ""
        }.`;
        return ok(summary, structured);
      },
    ),
  );
}
