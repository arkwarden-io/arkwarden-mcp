/**
 * infraweaver_crosswalk — the maintained compliance crosswalk pack
 * (`GET /api/crosswalk[?framework=…]`).
 *
 * No `framework` → the manifest (versions + entitlement). With one → that
 * framework's control mapping (402 when the org isn't entitled to a paid pack).
 */

import type { McpServer } from "@modelcontextprotocol/server";
import { z } from "zod";
import type { infraweaverClient } from "../api/client.js";
import { encodeSegment } from "../api/client.js";
import { cleanText, MAX_IDENTIFIER_CHARS, UNTRUSTED_NOTE } from "../sanitize.js";
import { guard, ok } from "./shared.js";

const outputShape = {
  mode: z.enum(["manifest", "framework"]),
  framework: z.string().nullable(),
  pack: z
    .unknown()
    .describe(
      "The manifest or the requested framework's control mapping. Untrusted data from the Cloud, passed through whole.",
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
  client: infraweaverClient,
): void {
  server.registerTool(
    "infraweaver_crosswalk",
    {
      title: "infraweaver: compliance crosswalk",
      description:
        "Fetch infraweaver's maintained compliance crosswalk — the mapping from Terraform findings to " +
        "framework controls (Cyber Essentials, ISO 27001, NCSC Cloud Security Principles, …). Call with no " +
        "framework for the " +
        "manifest of available frameworks, or with a framework id for its control mapping. Useful to " +
        "explain WHY a finding matters for compliance. Requires INFRAWEAVER_API_TOKEN.",
      inputSchema: z.object(inputShape),
      outputSchema: z.object(outputShape),
      annotations: { readOnlyHint: true, openWorldHint: true },
    },
    guard("infraweaver_crosswalk", async ({ framework }) => {
      const query = framework ? `?framework=${encodeSegment(framework)}` : "";
      const pack = await client.getJson<Record<string, unknown>>({
        path: `/api/crosswalk${query}`,
      });

      const structured = {
        mode: framework ? ("framework" as const) : ("manifest" as const),
        framework: framework ?? null,
        pack,
      };
      const summary = framework
        ? `Crosswalk mapping for ${cleanText(framework, MAX_IDENTIFIER_CHARS)}.`
        : "Crosswalk manifest (available frameworks + entitlement).";
      return ok(`${summary} ${UNTRUSTED_NOTE}`, structured);
    }),
  );
}
