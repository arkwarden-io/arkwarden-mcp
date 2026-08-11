/**
 * The server's advertised version. Kept in lock-step with package.json's
 * `version` (a tiny manual sync beats an ESM JSON-import assertion that varies
 * by Node/TS resolver settings). The release script bumps both together.
 */
export const SERVER_NAME = "infraweaver-mcp";
export const SERVER_VERSION = "0.1.0";
