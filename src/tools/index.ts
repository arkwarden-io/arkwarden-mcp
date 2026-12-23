/** Register every ArkWarden tool onto a server instance. */

import type { McpServer } from "@modelcontextprotocol/server";
import type { arkwardenClient } from "../api/client.js";
import { registerCrosswalk } from "./crosswalk.js";
import { registerEvidenceExport } from "./evidenceExport.js";
import { registerFindings } from "./findings.js";
import { registerHealthScore } from "./healthScore.js";
import { registerPolicyRules } from "./policyRules.js";
import { registerRemediate, registerRemediationStatus } from "./remediate.js";
import { registerRunContext } from "./runContext.js";
import { registerVerifyEvidence } from "./verifyEvidence.js";
import { registerVerifyKeyless } from "./verifyKeyless.js";

interface RegisterToolsOptions {
  /** Register the tools that change state in the Cloud. Off unless the operator opts in. */
  enableWriteTools: boolean;
  /** The hosted (HTTP) transport: tools that read the server machine's own files are not registered. */
  hosted?: boolean;
}

export function registerAllTools(
  server: McpServer,
  client: arkwardenClient,
  { enableWriteTools, hosted = false }: RegisterToolsOptions,
): void {
  // Authenticated Cloud reads.
  registerRunContext(server, client);
  registerPolicyRules(server, client);
  registerFindings(server, client);
  registerEvidenceExport(server, client);
  registerCrosswalk(server, client);
  // Authenticated Cloud write (remediate:write scope): dispatch a fix run. Not even
  // listed unless write tools are enabled, so an agent never sees a tool it may not use.
  if (enableWriteTools) registerRemediate(server, client);
  // Poll a remediation run: a read, so always listed.
  registerRemediationStatus(server, client);
  // Public read (no token).
  registerHealthScore(server, client);
  // Offline, no network.
  registerVerifyEvidence(server);
  // Signed evidence bundle verify: reads a directory of the machine the server runs on and may
  // reach the Sigstore TUF root, no token. A hosted server serves remote callers, who would be
  // naming directories of ITS disk, so there it is not listed: run the stdio server next to the files.
  if (!hosted) registerVerifyKeyless(server);
}
