/**
 * arkwarden_verify_keyless — verify a SIGNED EVIDENCE BUNDLE: the flat directory the ArkWarden
 * Action (Refactor and Import) writes when keyless signing is on, holding the evidence files, a
 * `manifest.json`, `SHA256SUMS` and `SHA256SUMS.sigstore.json`. Complements
 * arkwarden_verify_evidence (Ed25519, offline, fingerprint-pinned): this checks a workflow-identity
 * and transparency-log proof, and that every file is the one that was signed.
 *
 * It reads the directory you name on the machine this server runs on, verifies the Sigstore message
 * signature over SHA256SUMS against the trusted root (TUF: the tool may call the network, and falls
 * back to the root shipped with sigstore-js when it cannot), holds the signing certificate to the
 * repository you expect, the commit and the workflow run in the manifest, and re-hashes every file.
 */

import type { McpServer } from "@modelcontextprotocol/server";
import { z } from "zod";
import { BundleDirectoryError } from "../evidence/bundleDir.js";
import { KeylessUnavailableError } from "../evidence/keylessVerify.js";
import { type BundleDeps, type BundleVerification, verifyEvidenceBundle } from "../evidence/verifyBundle.js";
import { fail, guard, ok, outputSchemaOf } from "./shared.js";

/** One line saying what was proven, and of whom. */
function bundleVerdict(result: BundleVerification): string {
  if (!result.verified) return "NOT VERIFIED — see issues.";
  const files = `${result.files.matching} file(s) match SHA256SUMS`;
  return `VERIFIED — signed by ${result.identity ?? "a GitHub Actions workflow"}; the certificate was issued for commit ${result.manifest?.commit ?? "?"} and workflow run ${result.manifest?.workflowRunId ?? "?"}; ${files}.`;
}

/**
 * The folder a bundle directory must be inside: `ARKWARDEN_MCP_BUNDLE_ROOT`, else the directory the
 * server was started in (an IDE starts it in the workspace). The model names the directory, so it is
 * never the whole reach of the server's file access.
 */
function bundleRoot(): string {
  return process.env.ARKWARDEN_MCP_BUNDLE_ROOT?.trim() || process.cwd();
}

/** The ref a pinned workflow is expected on when the caller names none. */
const DEFAULT_REF = "refs/heads/main";

const nameList = z.array(z.string());

const outputShape = {
  verified: z
    .boolean()
    .describe(
      "Every check passed: the signature, the signer's identity, the certificate's commit and run, the manifest and every file. False means do not trust the directory.",
    ),
  signatureValid: z
    .boolean()
    .describe(
      "The Sigstore message signature over SHA256SUMS is valid, its certificate chains to the trusted root, was issued by GitHub Actions, and a transparency log recorded it.",
    ),
  identity: z.string().nullable().describe("The workflow that signed (the certificate SAN)."),
  issuer: z.string().nullable(),
  logIndex: z.number().nullable().describe("The Rekor log index of the signature."),
  identityMatches: z
    .boolean()
    .describe("The signing workflow is the repository (and workflow file and ref, when given) you expected, exactly."),
  certificateBound: z
    .boolean()
    .describe(
      "The certificate was issued for the manifest's commit and workflow run, so the signature cannot be a replay from another run.",
    ),
  certificate: z
    .object({
      sourceRepository: z.string().nullable(),
      sourceCommit: z.string().nullable(),
      sourceRef: z.string().nullable(),
      runInvocation: z.string().nullable(),
    })
    .nullable()
    .describe("The GitHub claims Fulcio put in the signing certificate."),
  manifest: z
    .object({
      kind: z.string(),
      repository: z.string(),
      runId: z.string(),
      workflowRunId: z.string(),
      commit: z.string(),
      createdAt: z.string(),
      files: z.number(),
    })
    .nullable()
    .describe("The manifest, when it is valid, the one SHA256SUMS lists, and for the expected repository."),
  files: z.object({
    listed: z.number().describe("Files SHA256SUMS lists, manifest.json included."),
    matching: z.number().describe("Of those, the files present with the signed digest."),
    missing: nameList.describe("Listed but not in the directory."),
    extra: nameList.describe("In the directory but not listed in SHA256SUMS."),
    changed: nameList.describe("Present with another digest than the one signed."),
    wrongSize: nameList.describe("Present with another size than the manifest gives."),
    unsafe: nameList.describe(
      "Symbolic links, sub-directories, special files and unreadable files: never opened.",
    ),
  }),
  issues: z.array(z.string()),
} as const;

const inputShape = {
  directory: z
    .string()
    .min(1)
    .max(4096)
    .describe(
      "The signed evidence bundle: a flat directory on the machine this server runs on, holding manifest.json, SHA256SUMS, SHA256SUMS.sigstore.json and the evidence files. It must be inside the folder the server was started in (or ARKWARDEN_MCP_BUNDLE_ROOT). Links, '..' segments and network-share paths are refused; nothing outside the directory is read.",
    ),
  repository: z
    .string()
    .regex(/^[A-Za-z0-9_.-]{1,100}\/[A-Za-z0-9_.-]{1,100}$/, "a repository is owner/name")
    .describe(
      'The repository the evidence must come from, as "owner/name". Matched exactly (case aside), never by prefix: "acme/core" does not accept "acme/core-secrets".',
    ),
  workflow: z
    .string()
    .regex(
      /^\.github\/workflows\/[A-Za-z0-9._-]+\.ya?ml$/,
      "a workflow is .github/workflows/<file>.yml",
    )
    .optional()
    .describe(
      'Pin the signing workflow file, e.g. ".github/workflows/arkwarden.yml". Without it any workflow of the repository passes, a pull request\'s included. Matched exactly. When given, the ref defaults to refs/heads/main.',
    ),
  ref: z
    .string()
    .regex(/^refs\/(heads|tags)\/\S+$/, "a ref is refs/heads/<branch> or refs/tags/<tag>")
    .optional()
    .describe(
      'Pin the git ref the signing workflow ran on, e.g. "refs/heads/main" (the default when workflow is given). State your default branch here if it is not main. Matched exactly.',
    ),
} as const;

export function registerVerifyKeyless(
  server: McpServer,
  // Sigstore's own verifier by default; a test injects one so the tool runs offline.
  deps: BundleDeps = {},
): void {
  server.registerTool(
    "arkwarden_verify_keyless",
    {
      title: "arkwarden: verify a signed evidence bundle",
      description:
        "Verify a signed evidence bundle: the directory the ArkWarden Refactor writes with keyless signing on " +
        "(manifest.json, SHA256SUMS, SHA256SUMS.sigstore.json and the evidence files). Checks the Sigstore message " +
        "signature over SHA256SUMS (a DSSE attestation is refused), that the signing GitHub Actions workflow is the " +
        "repository you name (and the workflow file and ref, when given), that its certificate was issued for the " +
        "manifest's commit and workflow run, and re-hashes every file: it reports missing, extra and changed files. " +
        "Reads the directory on the machine the server runs on, which must be inside the server's bundle root; symbolic links and '..' are refused. May call the " +
        "network (Sigstore TUF trust root) and falls back to the shipped root. For the Ed25519 tier use " +
        "arkwarden_verify_evidence.",
      inputSchema: z.strictObject(inputShape),
      outputSchema: outputSchemaOf(outputShape),
      annotations: { readOnlyHint: true, openWorldHint: true },
    },
    guard("arkwarden_verify_keyless", async ({ directory, repository, workflow, ref }) => {
      let result: BundleVerification;
      try {
        result = await verifyEvidenceBundle(
          directory,
          { repository, workflow, ref: ref ?? (workflow ? DEFAULT_REF : undefined) },
          { ...deps, root: deps.root ?? bundleRoot() },
        );
      } catch (error) {
        if (error instanceof KeylessUnavailableError || error instanceof BundleDirectoryError) {
          return fail(error.message);
        }
        throw error;
      }
      const detail = result.issues.length > 0 ? ` Issues: ${result.issues.join(" ")}` : "";
      return ok(`${bundleVerdict(result)}${detail}`, { ...result });
    }),
  );
}
