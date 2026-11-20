/** Register every infraweaver tool onto a server instance. */

import type { McpServer } from "@modelcontextprotocol/server";
import type { infraweaverClient } from "../api/client.js";
import { registerCrosswalk } from "./crosswalk.js";
import { registerEvidenceExport } from "./evidenceExport.js";
import { registerFindings } from "./findings.js";
import { registerHealthScore } from "./healthScore.js";
import { registerRemediate, registerRemediationStatus } from "./remediate.js";
import { registerRunContext } from "./runContext.js";
import { registerVerifyEvidence } from "./verifyEvidence.js";
import { registerVerifyKeyless } from "./verifyKeyless.js";

interface RegisterToolsOptions {
  /** Register the tools that change state in the Cloud. Off unless the operator opts in. */
  enableWriteTools: boolean;
}

export function registerAllTools(
  server: McpServer,
  client: infraweaverClient,
  { enableWriteTools }: RegisterToolsOptions,
): void {
  // Authenticated Cloud reads.
  registerRunContext(server, client);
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
  // Keyless (Sigstore) verify — network (TUF trust root), no token.
  registerVerifyKeyless(server);
}
