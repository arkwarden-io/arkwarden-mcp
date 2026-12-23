/**
 * arkwarden_run_context — the per-repo Cloud settings + plan for a connected repo.
 *
 * Wraps `GET /api/repo/{owner}/{repo}/run-context`. The raw endpoint also returns
 * `apiToken` and (for repo-bound CI identities) `moduleCredentials` — both are
 * SECRETS and are deliberately dropped here so an agent never sees them. The
 * engine-run payloads (`provenFixes`, `noiseProfile`, `provenTransforms`)
 * are dropped too: they configure a scan run, not an agent. `policyRules` has its own
 * tool, arkwarden_policy_rules.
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
import { guard, ok, outputSchemaOf, parseCloudResponse, repoInputShape } from "./shared.js";

/**
 * What this tool reads from the Cloud's run-context body. Anything else (a `null`, an array,
 * a body with no `oss` flag) is an error that names ARKWARDEN_API_URL, never a repo called plain OSS.
 * `plan` is null when the org has no billing plan; it is surfaced to the agent as "none".
 */
const runContextSchema = z.looseObject({
  settings: z.unknown(),
  oss: z.boolean(),
  plan: z.string().nullable(),
  requiredControls: z.unknown().optional(),
});

const outputShape = {
  owner: z.string(),
  repo: z.string(),
  managed: z
    .boolean()
    .describe(
      "true when the Cloud marks the repo as managed. false does NOT mean it is not connected or has no scans: connected repositories can be false too.",
    ),
  plan: z
    .string()
    .describe(
      "The org's managed-models plan (e.g. none, payg). Not its ArkWarden subscription tier: none is also what a paying org can have.",
    ),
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
        "Fetch a repository's ArkWarden Cloud run settings: whether the Cloud marks it as managed, " +
        "the org's managed-models plan, the org-mandated required compliance controls, and the repo's " +
        "stored settings. It does NOT say whether a repo is connected, was scanned, or which " +
        "subscription the org has: for that, call arkwarden_findings and read `scanStatus`. Requires ARKWARDEN_API_TOKEN.",
      inputSchema: z.object(repoInputShape),
      outputSchema: outputSchemaOf(outputShape),
      annotations: { readOnlyHint: true, openWorldHint: true },
    },
    guard("arkwarden_run_context", async ({ owner, repo }) => {
      const data = parseCloudResponse(
        runContextSchema,
        await client.getJson<unknown>({
          path: `/api/repo/${encodeSegment(owner)}/${encodeSegment(repo)}/run-context`,
          owner,
          repo,
        }),
        "run-context",
      );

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
        `${owner}/${repo} — ${structured.managed ? "Cloud-managed" : "not marked as Cloud-managed (this does not say whether it is connected or scanned)"}`,
        `managed-models plan: ${structured.plan}`,
        structured.requiredControls.length > 0
          ? `required controls: ${structured.requiredControls.join(", ")}`
          : "no org-required controls",
      ].join(" · ");

      return ok(`${summary}.${settings.truncated ? ` ${TRUNCATED_NOTE}` : ""} ${UNTRUSTED_NOTE}`, structured);
    }),
  );
}
