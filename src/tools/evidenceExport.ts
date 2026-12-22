/**
 * arkwarden_evidence_export — the immutable, signed compliance evidence bundle
 * for a connected repo (`GET /api/repo/{owner}/{repo}/evidence-export`).
 *
 * The full bundle is returned under `structuredContent.bundle` so it can be piped
 * straight into `arkwarden_verify_evidence` for an offline signature check.
 */

import type { McpServer } from "@modelcontextprotocol/server";
import { z } from "zod";
import type { arkwardenClient } from "../api/client.js";
import { encodeSegment } from "../api/client.js";
import { cleanDeep, cleanText, MAX_IDENTIFIER_CHARS, UNTRUSTED_NOTE } from "../sanitize.js";
import { guard, ok, outputSchemaOf, parseCloudResponse, repoInputShape } from "./shared.js";

interface EvidenceBundle {
  schema?: string;
  generated_at?: string;
  framework?: { id?: string; name?: string };
  summary?: Record<string, number>;
  controls?: unknown[];
  scans?: unknown;
  immutable?: boolean;
  content_hash?: string;
  signature?: { key_id?: string; fingerprint_sha256?: string };
}

/** What makes a body an evidence bundle: the schema tag and a controls array. */
const bundleSchema = z.looseObject({
  schema: z.string().min(1),
  controls: z.array(z.unknown()),
});

/** A bundle is signed over its exact bytes, so it is passed on as received unless something hidden or
 *  oversized is in it. These are far above anything a real bundle holds (the response itself is capped). */
const BUNDLE_LIMITS = {
  maxString: 100_000,
  maxNodes: 500_000,
  maxDepth: 64,
  maxChars: 20_000_000,
  keepLineBreaks: true,
  // Emoji (ZWJ) and Arabic or Persian text (ZWNJ, LRM, RLM) in a genuinely signed bundle are not tampering.
  keepBenignFormat: true,
};

const outputShape = {
  owner: z.string(),
  repo: z.string(),
  framework: z.string(),
  generatedAt: z.string().nullable(),
  contentHash: z.string().nullable(),
  signed: z
    .boolean()
    .describe(
      "The bundle carries a signature block. NOT checked here: pass the bundle to arkwarden_verify_evidence.",
    ),
  controlCount: z.number(),
  summary: z.record(z.string(), z.number()),
  bundle: z
    .unknown()
    .describe(
      "The full evidence bundle — pass to arkwarden_verify_evidence. As received, unless bundleAltered.",
    ),
  bundleAltered: z
    .boolean()
    .describe(
      "The bundle held hidden or control characters, or text too long to pass on, and they were removed or cut from `bundle`. Its signature will not verify; treat the export as suspect.",
    ),
} as const;

const inputShape = {
  ...repoInputShape,
  framework: z
    .string()
    .optional()
    .describe(
      'Compliance framework id (default "cyber-essentials"). Non-starter frameworks (e.g. iso-27001) need a crosswalk subscription.',
    ),
} as const;

export function registerEvidenceExport(
  server: McpServer,
  client: arkwardenClient,
): void {
  server.registerTool(
    "arkwarden_evidence_export",
    {
      title: "arkwarden: compliance evidence export",
      description:
        "Fetch the immutable, date-stamped compliance evidence bundle, carrying an Ed25519 signature block, for a connected " +
        "repository — per-control pass/fail verdicts mapped to a framework (Cyber Essentials by default). " +
        "This tool does not check the signature; hand the bundle to arkwarden_verify_evidence to check it " +
        "offline (it is only AUTHENTIC when its key matches a pinned ArkWarden fingerprint). Requires ARKWARDEN_API_TOKEN with the evidence:read scope.",
      inputSchema: z.object(inputShape),
      outputSchema: outputSchemaOf(outputShape),
      annotations: { readOnlyHint: true, openWorldHint: true },
    },
    guard("arkwarden_evidence_export", async ({ owner, repo, framework }) => {
      const query = framework ? `?framework=${encodeSegment(framework)}` : "";
      const raw = await client.getJson<unknown>({
        path: `/api/repo/${encodeSegment(owner)}/${encodeSegment(repo)}/evidence-export${query}`,
        owner,
        repo,
      });
      parseCloudResponse(bundleSchema, raw, "evidence bundle");
      // Hidden text (Unicode tags, bidirectional or zero-width characters) must not reach the agent,
      // but a bundle is signed over its exact bytes, so it goes on untouched when nothing is hidden.
      const deep = cleanDeep(raw, BUNDLE_LIMITS);
      const bundle = (deep.changed ? deep.value : raw) as EvidenceBundle;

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
        bundleAltered: deep.changed,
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

      // No controls also describes a repository nothing has scanned, so say which it is.
      const scanStatusIs = (status: string) =>
        Array.isArray(bundle.scans) &&
        bundle.scans.some((scan) => (scan as { status?: unknown } | null)?.status === status);
      const notScanned = scanStatusIs("not_kept")
        ? " A scan of this repository reported, but ArkWarden Cloud DID NOT KEEP its findings (usually the plan's limit on private repositories), so the bundle evidences nothing: its state is unknown, not compliant."
        : scanStatusIs("never_reported")
          ? " This repository has NEVER BEEN SCANNED, so the bundle evidences nothing: its state is unknown, not compliant."
          : "";
      const altered = deep.changed
        ? " Hidden or control characters were removed from the bundle (or text cut), so its signature will not verify; treat it as suspect."
        : "";
      return ok(`${text}${notScanned}${altered} ${UNTRUSTED_NOTE}`, structured);
    }),
  );
}
