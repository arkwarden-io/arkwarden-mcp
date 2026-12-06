/**
 * The server's advertised version. Kept in lock-step with package.json's
 * `version` (a tiny manual sync beats an ESM JSON-import assertion that varies
 * by Node/TS resolver settings). release-please bumps both together via the
 * `extra-files` entry in release-please-config.json — the annotation on the
 * constant below is what it rewrites.
 */
export const SERVER_NAME = "arkwarden-mcp";
export const SERVER_VERSION = "0.1.3"; // x-release-please-version
