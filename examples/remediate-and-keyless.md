# Examples: remediate loop + signed evidence bundle verification

Two flows the ArkWarden MCP server enables from your IDE agent.

## 1. Close the loop — find → fix → track

`arkwarden_remediate` is the IDE-native version of the dashboard **Remediate**
button. It is **off by default** and not even listed to the agent: start the server
with `ARKWARDEN_MCP_ENABLE_WRITE_TOOLS=1` to turn it on (for example, add it to the
`env` block of your `mcp.json`). It needs an org token with the **`remediate:write`** scope (human-minted
tokens carry it; re-mint an older token if it predates the scope) and the
ArkWarden GitHub App installed on the org. It opens **one PR per concern for a
human to review — it never merges**. Before it dispatches, your client shows you a
form naming the repository and the number of findings, and nothing is sent unless
you confirm; a client without MCP elicitation support is refused. A call takes at
most 20 concern ids.

Ask your agent naturally:

> "List the critical findings for `acme/platform-core`, remediate them, and tell
> me when the PR is open."

Under the hood the agent chains three tools:

```jsonc
// 1) pick targets
arkwarden_findings   { "owner": "acme", "repo": "platform-core", "minSeverity": "critical" }
//    → findings[].concernId, e.g. "trivy:AVD-AWS-0088:main.tf:12"

// 2) dispatch a fix run, once you confirm "acme/platform-core, 1 finding" in the client's form
//    (server re-selects remediable targets; never trusts the list)
arkwarden_remediate  { "owner": "acme", "repo": "platform-core",
                       "concernIds": ["trivy:AVD-AWS-0088:main.tf:12"] }
//    → { "remediationId": "…", "state": "requested", "count": 1 }

// 3) poll until terminal
arkwarden_remediation_status { "owner": "acme", "repo": "platform-core",
                               "remediationId": "…" }
//    → { "state": "open", "prNumber": 481, "branch": "arkwarden/remediate-…",
//        "terminal": false }
```

Lifecycle: `requested → dispatched → open` (PR) `→ merged | closed`, or
`failed | timed_out`. Stop polling when `terminal` is `true`.

## 2. Verify a signed evidence bundle

When a run is emitted with `ARKWARDEN_KEYLESS_SIGNING=true`, the ArkWarden Refactor
(Refactor and Import alike) writes a flat **evidence bundle** directory: the evidence files,
`manifest.json`, `SHA256SUMS` (every file by bare name, the manifest included) and
`SHA256SUMS.sigstore.json`, a Sigstore message signature over the exact bytes of
`SHA256SUMS`, made with the **workflow's ephemeral OIDC identity** (Fulcio cert + Rekor log).
`arkwarden_verify_keyless` checks the **certificate identity** rather than a pinned
fingerprint: no key to distribute. It reads the directory on the machine the stdio server
runs on (the hosted server does not offer it).

> "Verify the evidence bundle in `./compliance-evidence` came from `acme/platform-core`'s
> `arkwarden.yml` on the default branch."

```jsonc
arkwarden_verify_keyless {
  "directory":  "./compliance-evidence",
  "repository": "acme/platform-core",
  "workflow":   ".github/workflows/arkwarden.yml",  // optional: pin the workflow file
  "ref":        "refs/heads/main"                     // optional: defaults to refs/heads/main with a workflow
}
// → {
//     "verified": true,
//     "signatureValid": true,
//     "identity": "https://github.com/acme/platform-core/.github/workflows/arkwarden.yml@refs/heads/main",
//     "identityMatches": true,
//     "certificateBound": true,
//     "manifest": { "kind": "review", "commit": "…", "workflowRunId": "…", … },
//     "files": { "listed": 4, "matching": 4, "missing": [], "extra": [], "changed": [], "wrongSize": [], "unsafe": [] },
//     "issues": []
//   }
```

`verified: true` means the signature is valid over `SHA256SUMS`, the certificate chains to the
Sigstore trust root and the Rekor inclusion holds, the signing workflow is **exactly** the
repository (and workflow file and ref) you named, never a prefix of it, the certificate was
issued for the manifest's commit and workflow run, `manifest.json` is the one the sums list
and is valid, and every listed file is present with the signed digest and size, with nothing
else in the directory. A DSSE attestation is refused, and so is anything that is not a
regular file straight inside the directory (symbolic links, sub-directories, `..`). For the
classic Ed25519 tier use `arkwarden_verify_evidence` (offline, fingerprint-pinned) instead.
