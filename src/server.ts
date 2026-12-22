/**
 * The ArkWarden MCP server factory — transport-agnostic.
 *
 * Both entrypoints (stdio in `stdio.ts`, Streamable HTTP in `http.ts`) build a
 * server here and then attach a transport. Keeping construction in one place is
 * what lets the two transports expose an identical toolset.
 */

import { McpServer } from "@modelcontextprotocol/server";
import { arkwardenClient } from "./api/client.js";
import type { Config } from "./config.js";
import { loadConfig } from "./config.js";
import { registerAllTools } from "./tools/index.js";
import { SERVER_NAME, SERVER_VERSION } from "./version.js";

export interface CreateServerOptions {
  config?: Config;
}

export function createServer(options: CreateServerOptions = {}): McpServer {
  const config = options.config ?? loadConfig();
  const client = new arkwardenClient(config);

  const server = new McpServer(
    { name: SERVER_NAME, version: SERVER_VERSION },
    {
      instructions:
        "Access to a repository's ArkWarden Cloud posture. Use arkwarden_health_score " +
        "for a quick public read (no token), arkwarden_findings for the open Terraform findings, " +
        "arkwarden_policy_rules for the organisation's own rules (read them before writing Terraform), " +
        "arkwarden_evidence_export for signed compliance evidence, and arkwarden_verify_evidence / " +
        "arkwarden_verify_keyless (a signed evidence bundle in a directory; not offered by the hosted server) to confirm a signature. " +
        (config.enableWriteTools
          ? "Every tool is read-only except arkwarden_remediate, which asks ArkWarden Cloud to " +
            "dispatch a fix run that OPENS a PR for human review (it never merges; poll it with " +
            "arkwarden_remediation_status). "
          : "Every tool is read-only; write tools are disabled on this server. ") +
        "This server never touches a repo directly and holds no cloud credentials — only an " +
        "ArkWarden org token.",
    },
  );

  registerAllTools(server, client, {
    enableWriteTools: config.enableWriteTools,
    hosted: config.hosted === true,
  });
  return server;
}

export { loadConfig } from "./config.js";
export type { Config } from "./config.js";
