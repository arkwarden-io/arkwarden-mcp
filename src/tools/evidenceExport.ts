/**
 * infraweaver_evidence_export — the immutable, signed compliance evidence bundle
 * for a connected repo (`GET /api/repo/{owner}/{repo}/evidence-export`).
 *
 * The full bundle is returned under `structuredContent.bundle` so it can be piped
 * straight into `infraweaver_verify_evidence` for an offline signature check.
 */

import type { McpServer } from "@modelcontextprotocol/server";
import { z } from "zod";
import type { infraweaverClient } from "../api/client.js";
import { encodeSegment } from "../api/client.js";
import { cleanText, MAX_IDENTIFIER_CHARS, UNTRUSTED_NOTE } from "../sanitize.js";
import { guard, ok, parseCloudResponse, repoInputShape } from "./shared.js";

interface EvidenceBundle {
  schema?: string;
  generated_at?: string;
  framework?: { id?: string; name?: string };
  summary?: Record<string, number>;
  controls?: unknown[];
  immutable?: boolean;
  content_hash?: string;
  signature?: { key_id?: string; fingerprint_sha256?: string };
}

/** What makes a body an evidence bundle: the schema tag and a controls array. */
const bundleSchema = z.looseObject({
  schema: z.string().min(1),
  controls: z.array(z.unknown()),
});

const outputShape = {
  owner: z.string(),
  repo: z.string(),
  framework: z.string(),
  generatedAt: z.string().nullable(),
  contentHash: z.string().nullable(),
  signed: z
    .boolean()
    .describe(
      "The bundle carries a signature block. NOT checked here: pass the bundle to infraweaver_verify_evidence.",
    ),
  controlCount: z.number(),
  summary: z.record(z.string(), z.number()),
  bundle: z
    .unknown()
    .describe(
      "The full evidence bundle — pass to infraweaver_verify_evidence.",
    ),
} as const;

const inputShape = {
  ...repoInputShape,
  framework: z
    .string()
    .optional()
    .describe(
      'Compliance framework id (default "cyber-essentials"). Non-starter frameworks (e.g. iso27001) need a crosswalk subscription.',
    ),
} as const;

export function registerEvidenceExport(
  server: McpServer,
  client: infraweaverClient,
): void {
  server.registerTool(
    "infraweaver_evidence_export",
    {
      title: "infraweaver: compliance evidence export",
      description:
        "Fetch the immutable, date-stamped compliance evidence bundle, carrying an Ed25519 signature block, for a connected " +
        "repository — per-control pass/fail verdicts mapped to a framework (Cyber Essentials by default). " +
        "This tool does not check the signature; hand the bundle to infraweaver_verify_evidence to check it " +
        "offline (it is only AUTHENTIC when its key matches a pinned infraweaver fingerprint). Requires INFRAWEAVER_API_TOKEN with the evidence:read scope.",
      inputSchema: z.object(inputShape),
      outputSchema: z.object(outputShape),
      annotations: { readOnlyHint: true, openWorldHint: true },
    },
    guard("infraweaver_evidence_export", async ({ owner, repo, framework }) => {
      const query = framework ? `?framework=${encodeSegment(framework)}` : "";
      const raw = await client.getJson<unknown>({
        path: `/api/repo/${encodeSegment(owner)}/${encodeSegment(repo)}/evidence-export${query}`,
        owner,
        repo,
      });
      parseCloudResponse(bundleSchema, raw, "evidence bundle");
      const bundle = raw as EvidenceBundle;

      // Sanitize the pass-through summary to Record<string,number>: the strict
      // output schema would otherwise throw (bypassing the friendly error path) if
      // the Cloud ever returned a non-numeric verdict count.
      const summary: Record<string, number> = {};
      for (const [verdict, count] of Object.entries(bundle.summary ?? {})) {
        if (typeof count === "number" && Number.isFinite(count))
          summary[cleanText(verdict, MAX_IDENTIFIER_CHARS)] = count;
      }
      const structured = {
        owner,
        repo,
        framework: cleanText(bundle.framework?.id ?? framework ?? "cyber-essentials", MAX_IDENTIFIER_CHARS),
        generatedAt: bundle.generated_at == null ? null : cleanText(String(bundle.generated_at), MAX_IDENTIFIER_CHARS),
        contentHash: bundle.content_hash == null ? null : cleanText(String(bundle.content_hash), MAX_IDENTIFIER_CHARS),
        signed: Boolean(bundle.signature),
        controlCount: Array.isArray(bundle.controls)
          ? bundle.controls.length
          : 0,
        summary,
        bundle,
      };

      const verdicts =
        Object.entries(summary)
          .filter(([, n]) => n > 0)
          .map(([verdict, n]) => `${n} ${verdict}`)
          .join(", ") || "no controls";
      const text = `${owner}/${repo} — ${structured.framework} evidence (${structured.controlCount} controls: ${verdicts})${
        structured.signed
          ? ", carries a signature block (not checked)"
          : ", unsigned"
      }.`;

      return ok(`${text} ${UNTRUSTED_NOTE}`, structured);
    }),
  );
}
