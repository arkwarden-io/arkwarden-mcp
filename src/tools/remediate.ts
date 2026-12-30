/**
 * arkwarden_remediate — the one WRITE tool, off unless the operator enables write
 * tools (`ARKWARDEN_MCP_ENABLE_WRITE_TOOLS`). Dispatches an ArkWarden remediation
 * run for a set of open findings (the IDE-native equivalent of the dashboard
 * "Remediate" button), then arkwarden_remediation_status polls its lifecycle.
 *
 * The MCP server holds only a `akw_…` org token; the actual GitHub
 * `repository_dispatch` is fired server-side by ArkWarden Cloud (which mints a
 * GitHub App token). So this tool is a thin, credential-light POST — it can't
 * itself touch a repo. The run OPENS a PR for a human to review; it never merges.
 *
 * Requires an org token carrying the `remediate:write` scope (human-minted org
 * tokens have it; machine/CI tokens deliberately don't). Re-mint the token from
 * Dashboard → Settings → Tokens if the server reports the scope is missing.
 *
 * Before anything is dispatched the USER confirms the repository and the number of
 * findings through MCP elicitation, because the arguments come from a model that may be
 * reading injected finding text. A client that cannot show the user a form is refused.
 */

import { createHash } from "node:crypto";
import {
  acceptedContent,
  CLIENT_CAPABILITIES_META_KEY,
  inputRequired,
  inputResponse,
  type McpServer,
} from "@modelcontextprotocol/server";
import { z } from "zod";
import type { arkwardenClient } from "../api/client.js";
import { encodeSegment } from "../api/client.js";
import { cleanText, MAX_IDENTIFIER_CHARS } from "../sanitize.js";
import { fail, guard, ok, outputSchemaOf, parseCloudResponse, remediationIdSchema, repoInputShape } from "./shared.js";

interface DispatchResponse {
  remediationId: string;
  state: string;
  concernIds: string[];
  count: number;
  severityThreshold: string | null;
  statusPath: string;
  /** Findings not sent because their file has another fix, sent now or in progress; an older Cloud does not send it. */
  leftOut?: string[];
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
    .max(20)
    .describe(
      "The concern ids to remediate (at most 20) — the `concernId` field from arkwarden_findings. One call sends at most one finding per file, the most severe, and none for a file whose fix is still in progress: the others are named in `leftOut`. Each one sent gets its own focused fix PR. On the Free plan, pass one id per call. Server-side, only OPEN (failing, non-suppressed) findings with no run already in flight are actually dispatched.",
    ),
} as const;

const dispatchOutput = {
  owner: z.string(),
  repo: z.string(),
  remediationId: z
    .string()
    .describe("Poll this with arkwarden_remediation_status."),
  state: z.string(),
  concernIds: z
    .array(z.string())
    .describe("The concern ids actually dispatched (server-selected)."),
  count: z.number(),
  severityThreshold: z.string().nullable(),
  leftOut: z
    .array(z.string())
    .describe(
      "Concern ids not sent because their file has another fix, sent now or still in progress. Nothing queues them: dispatch them again after that file's PR is merged or closed.",
    ),
} as const;

const statusInput = {
  ...repoInputShape,
  remediationId: remediationIdSchema.describe("The id returned by arkwarden_remediate."),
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

/** The form the user answers before a dispatch: one box to tick. */
const confirmationSchema = z.object({
  confirm: z.boolean().describe("Yes, open these fix PRs"),
});

/**
 * Can the client show the user a form? Form mode is what an `elicitation` capability with
 * neither mode named means; one that names only `url` cannot show a form.
 */
function canAskUser(envelope: unknown): boolean {
  const capabilities = (envelope as Record<string, unknown> | undefined)?.[CLIENT_CAPABILITIES_META_KEY];
  const elicitation = (capabilities as { elicitation?: unknown } | undefined)?.elicitation;
  if (typeof elicitation !== "object" || elicitation === null) return false;
  const modes = elicitation as { form?: unknown; url?: unknown };
  return modes.form !== undefined || modes.url === undefined;
}

/**
 * The key the confirmation is asked and answered under, derived from exactly what would be
 * dispatched: an answer the user gave for one repo or set of findings is never taken for another.
 */
function confirmationKey(owner: string, repo: string, concernIds: string[]): string {
  const digest = createHash("sha256")
    .update(JSON.stringify([owner, repo, [...concernIds].sort()]))
    .digest("hex");
  return `confirm_${digest.slice(0, 32)}`;
}

/**
 * The write half. Registered only when write tools are enabled
 * (`ARKWARDEN_MCP_ENABLE_WRITE_TOOLS`); see `registerAllTools`.
 */
export function registerRemediate(
  server: McpServer,
  client: arkwardenClient,
): void {
  server.registerTool(
    "arkwarden_remediate",
    {
      title: "arkwarden: remediate findings (opens a PR)",
      description:
        "Dispatch an ArkWarden remediation run for specific open findings — the IDE-native equivalent of " +
        "the dashboard Remediate button. Pass the concern ids from arkwarden_findings; the run may open a fix " +
        "PR for each concern sent, for a human to review (it NEVER merges). One call sends at most one " +
        "concern per file, none for a file whose fix is still in progress, and names the others in leftOut: nothing queues them, so dispatch them again after " +
        "that file's PR is merged or closed. The repository's open pull request limit applies. On the Free plan, pass one concern id per call. Then poll arkwarden_remediation_status " +
        "with the returned id. Requires an org token with the remediate:write scope and the ArkWarden " +
        "GitHub App installed on the org. Private repos need a paid plan. At most 20 concern ids a call. " +
        "Before dispatching, the server asks the USER to confirm the repository and the number of findings " +
        "through MCP elicitation; it refuses when the client cannot ask, and dispatches nothing unless the user confirms.",
      inputSchema: z.object(dispatchInput),
      outputSchema: outputSchemaOf(dispatchOutput),
      // A genuine mutation (triggers CI + opens a PR): not read-only.
      annotations: {
        readOnlyHint: false,
        destructiveHint: false,
        openWorldHint: true,
      },
    },
    guard("arkwarden_remediate", async ({ owner, repo, concernIds }, ctx) => {
      const key = confirmationKey(owner, repo, concernIds);
      const responses = ctx?.mcpReq?.inputResponses;
      const answer = inputResponse(responses, key);
      if (answer.kind === "missing") {
        if (!canAskUser(ctx?.mcpReq?.envelope)) {
          return fail(
            "arkwarden_remediate dispatches only after the user confirms it, and this MCP client cannot ask the user " +
              "(it does not declare form elicitation, or it connected with an older protocol version). Nothing was dispatched: use a client that supports elicitation on 2026-07-28, " +
              "or the Remediate button in the ArkWarden dashboard.",
          );
        }
        const n = concernIds.length;
        return inputRequired({
          inputRequests: {
            [key]: inputRequired.elicit({
              mode: "form",
              message:
                `Dispatch an ArkWarden remediation run on ${owner}/${repo} for ${n} finding${n === 1 ? "" : "s"}? ` +
                "At most one finding per file is sent, and any others are left out. ArkWarden may open a fix PR for each " +
                "finding sent, within the repository's open pull request limit; nothing is merged.",
              requestedSchema: confirmationSchema,
            }),
          },
        });
      }
      if (answer.kind !== "elicit" || answer.action !== "accept") {
        const how =
          answer.kind !== "elicit" ? "gave no answer to" : answer.action === "decline" ? "declined" : "cancelled";
        return fail(`The user ${how} the remediation run on ${owner}/${repo}. Nothing was dispatched.`);
      }
      if (acceptedContent(responses, key, confirmationSchema)?.confirm !== true) {
        return fail(`The remediation run on ${owner}/${repo} was not confirmed. Nothing was dispatched.`);
      }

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
        leftOut: cleanList(data.leftOut),
      };
      const left = structured.leftOut.length
        ? ` Not sent: ${structured.leftOut.join(", ")}. A call sends one finding per file, and nothing queues the rest: ` +
          "dispatch them again after that file's PR is merged or closed."
        : "";
      const summary =
        `Dispatched a remediation run for ${owner}/${repo}: ${structured.count} finding` +
        `${structured.count === 1 ? "" : "s"} (id ${structured.remediationId}). ` +
        `It may open a fix PR for each, for review. Poll arkwarden_remediation_status with this id; it follows the first PR only.${left}`;
      return ok(summary, structured);
    }),
  );
}

/** The read-only poll half: never changes state, so it is always registered. */
export function registerRemediationStatus(
  server: McpServer,
  client: arkwardenClient,
): void {
  server.registerTool(
    "arkwarden_remediation_status",
    {
      title: "arkwarden: remediation status",
      description:
        "Poll the lifecycle of a remediation dispatched via arkwarden_remediate. Returns the current state " +
        "(requested → dispatched → open → merged/closed, or failed/timed_out), the PR number + branch of the " +
        "first fix PR once it is opened (concernIds then lists what that PR covers), and a `terminal` flag telling you when to stop polling. Requires the " +
        "remediate:write scope.",
      inputSchema: z.object(statusInput),
      outputSchema: outputSchemaOf(statusOutput),
      annotations: { readOnlyHint: true, openWorldHint: true },
    },
    guard(
      "arkwarden_remediation_status",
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
