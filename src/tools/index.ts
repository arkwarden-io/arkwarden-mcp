/** Register every infraweaver tool onto a server instance. */

import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { infraweaverClient } from "../api/client.js";
import { registerCrosswalk } from "./crosswalk.js";
import { registerEvidenceExport } from "./evidenceExport.js";
import { registerFindings } from "./findings.js";
import { registerHealthScore } from "./healthScore.js";
import { registerRemediate } from "./remediate.js";
import { registerRunContext } from "./runContext.js";
import { registerVerifyEvidence } from "./verifyEvidence.js";
import { registerVerifyKeyless } from "./verifyKeyless.js";

export function registerAllTools(
  server: McpServer,
  client: infraweaverClient,
): void {
  // Authenticated Cloud reads.
  registerRunContext(server, client);
  registerFindings(server, client);
  registerEvidenceExport(server, client);
  registerCrosswalk(server, client);
  // Authenticated Cloud write (remediate:write scope): dispatch + poll a fix run.
  registerRemediate(server, client);
  // Public read (no token).
  registerHealthScore(server, client);
  // Offline, no network.
  registerVerifyEvidence(server);
  // Keyless (Sigstore) verify — network (TUF trust root), no token.
  registerVerifyKeyless(server);
}
