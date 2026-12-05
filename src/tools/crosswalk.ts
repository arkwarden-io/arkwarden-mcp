/**
 * arkwarden_crosswalk — the maintained compliance crosswalk pack
 * (`GET /api/crosswalk[?framework=…]`).
 *
 * No `framework` → the manifest (versions + entitlement). With one → that
 * framework's control mapping (402 when the org isn't entitled to a paid pack).
 */

import type { McpServer } from "@modelcontextprotocol/server";
import { z } from "zod";
import type { arkwardenClient } from "../api/client.js";
import { encodeSegment } from "../api/client.js";
import { CLOUD_OBJECT_LIMITS, cleanDeep, cleanText, MAX_IDENTIFIER_CHARS, UNTRUSTED_NOTE } from "../sanitize.js";
import { guard, ok } from "./shared.js";

const outputShape = {
  mode: z.enum(["manifest", "framework"]),
  framework: z.string().nullable(),
  pack: z
    .unknown()
    .describe(
      "The manifest or the requested framework's control mapping. Untrusted data from the Cloud: every string cleaned and the whole bounded.",
    ),
} as const;

const inputShape = {
  framework: z
    .string()
    .optional()
    .describe(
      "A framework id (e.g. cyber-essentials, iso27001, ncsc-caf). Omit to get the pack manifest.",
    ),
} as const;

export function registerCrosswalk(
  server: McpServer,
  client: arkwardenClient,
): void {
  server.registerTool(
    "arkwarden_crosswalk",
    {
      title: "arkwarden: compliance crosswalk",
      description:
        "Fetch Arkwarden's maintained compliance crosswalk — the mapping from Terraform findings to " +
        "framework controls (Cyber Essentials, ISO 27001, NCSC Cloud Security Principles, …). Call with no " +
        "framework for the " +
        "manifest of available frameworks, or with a framework id for its control mapping. Useful to " +
        "explain WHY a finding matters for compliance. Requires ARKWARDEN_API_TOKEN.",
      inputSchema: z.object(inputShape),
      outputSchema: z.object(outputShape),
      annotations: { readOnlyHint: true, openWorldHint: true },
    },
    guard("arkwarden_crosswalk", async ({ framework }) => {
      const query = framework ? `?framework=${encodeSegment(framework)}` : "";
      const pack = await client.getJson<Record<string, unknown>>({
        path: `/api/crosswalk${query}`,
      });

      const structured = {
        mode: framework ? ("framework" as const) : ("manifest" as const),
        framework: framework ?? null,
        // Every string and key cleaned and the whole bounded, like all other Cloud text.
        pack: cleanDeep(pack, CLOUD_OBJECT_LIMITS).value,
      };
      const summary = framework
        ? `Crosswalk mapping for ${cleanText(framework, MAX_IDENTIFIER_CHARS)}.`
        : "Crosswalk manifest (available frameworks + entitlement).";
      return ok(`${summary} ${UNTRUSTED_NOTE}`, structured);
    }),
  );
}
