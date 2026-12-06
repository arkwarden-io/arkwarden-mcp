/**
 * arkwarden_run_context — the per-repo Cloud settings + plan for a connected repo.
 *
 * Wraps `GET /api/repo/{owner}/{repo}/run-context`. The raw endpoint also returns
 * `apiToken` and (for repo-bound CI identities) `moduleCredentials` — both are
 * SECRETS and are deliberately dropped here so an agent never sees them. The
 * engine-run payloads (`provenFixes`, `noiseProfile`, `provenTransforms`,
 * `policyRules`) are dropped too: they configure a scan run, not an agent.
 */

import type { McpServer } from "@modelcontextprotocol/server";
import { z } from "zod";
import type { arkwardenClient } from "../api/client.js";
import { encodeSegment } from "../api/client.js";
import {
  CLOUD_OBJECT_LIMITS,
  cleanDeep,
  cleanText,
  MAX_IDENTIFIER_CHARS,
  TRUNCATED_NOTE,
  UNTRUSTED_NOTE,
} from "../sanitize.js";
import { fail, guard, ok, repoInputShape } from "./shared.js";

interface RunContextResponse {
  settings: unknown;
  oss: boolean;
  /** null when the org has no billing plan; surfaced to the agent as "none". */
  plan: string | null;
  requiredControls: string[];
}

const outputShape = {
  owner: z.string(),
  repo: z.string(),
  managed: z
    .boolean()
    .describe("true when the repo is Cloud-managed (not plain OSS)."),
  plan: z
    .string()
    .describe("The org's billing plan (e.g. none, payg, team, enterprise)."),
  requiredControls: z
    .array(z.string())
    .describe(
      "Org-mandated crosswalk control ids an open finding on which fails CI.",
    ),
  settings: z
    .unknown()
    .describe(
      "The repo's stored ArkWarden settings, or null. Untrusted data from the Cloud: every string cleaned and the whole bounded.",
    ),
  truncated: z
    .boolean()
    .describe("true when strings or branches of settings were cut for size, so it is incomplete."),
} as const;

export function registerRunContext(
  server: McpServer,
  client: arkwardenClient,
): void {
  server.registerTool(
    "arkwarden_run_context",
    {
      title: "arkwarden: repo run context",
      description:
        "Fetch a connected repository's ArkWarden Cloud context: whether it is Cloud-managed, " +
        "the org's billing plan, the org-mandated required compliance controls, and the repo's " +
        "stored settings. Use this first to confirm a repo is connected before asking for findings " +
        "or evidence. Requires ARKWARDEN_API_TOKEN.",
      inputSchema: z.object(repoInputShape),
      outputSchema: z.object(outputShape),
      annotations: { readOnlyHint: true, openWorldHint: true },
    },
    guard("arkwarden_run_context", async ({ owner, repo }) => {
      const data = await client.getJson<RunContextResponse>({
        path: `/api/repo/${encodeSegment(owner)}/${encodeSegment(repo)}/run-context`,
        owner,
        repo,
      });

      if (
        (typeof data.plan !== "string" && data.plan !== null) ||
        typeof data.oss !== "boolean"
      ) {
        return fail(
          "ArkWarden Cloud returned an unrecognized run-context payload (no plan or oss flag).",
        );
      }

      const settings = cleanDeep(data.settings ?? null, CLOUD_OBJECT_LIMITS);
      const structured = {
        owner,
        repo,
        managed: data.oss === false,
        // An org with no billing plan comes over the wire as null.
        plan: cleanText(data.plan ?? "none", MAX_IDENTIFIER_CHARS),
        requiredControls: Array.isArray(data.requiredControls)
          ? data.requiredControls.slice(0, 200).map((c) => cleanText(String(c), MAX_IDENTIFIER_CHARS))
          : [],
        // Every string and key cleaned and the whole bounded, like all other Cloud text.
        settings: settings.value,
        truncated: settings.truncated,
      };

      const summary = [
        `${owner}/${repo} — ${structured.managed ? "Cloud-managed" : "plain OSS (not connected)"}`,
        `plan: ${structured.plan}`,
        structured.requiredControls.length > 0
          ? `required controls: ${structured.requiredControls.join(", ")}`
          : "no org-required controls",
      ].join(" · ");

      return ok(`${summary}.${settings.truncated ? ` ${TRUNCATED_NOTE}` : ""} ${UNTRUSTED_NOTE}`, structured);
    }),
  );
}
