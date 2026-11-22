# Examples: remediate loop + keyless evidence verification

Two flows the infraweaver Cloud MCP server enables from your IDE agent.

## 1. Close the loop — find → fix → track

`infraweaver_remediate` is the IDE-native version of the dashboard **Remediate**
button. It is **off by default** and not even listed to the agent: start the server
with `INFRAWEAVER_MCP_ENABLE_WRITE_TOOLS=1` to turn it on (for example, add it to the
`env` block of your `mcp.json`). It needs an org token with the **`remediate:write`** scope (human-minted
tokens carry it; re-mint an older token if it predates the scope) and the
infraweaver GitHub App installed on the org. It opens **one PR per concern for a
human to review — it never merges**.

Ask your agent naturally:

> "List the critical findings for `acme/platform-core`, remediate them, and tell
> me when the PR is open."

Under the hood the agent chains three tools:

```jsonc
// 1) pick targets
infraweaver_findings   { "owner": "acme", "repo": "platform-core", "minSeverity": "critical" }
//    → findings[].concernId, e.g. "trivy:AVD-AWS-0088:main.tf:12"

// 2) dispatch a fix run (server re-selects remediable targets; never trusts the list)
infraweaver_remediate  { "owner": "acme", "repo": "platform-core",
                       "concernIds": ["trivy:AVD-AWS-0088:main.tf:12"] }
//    → { "remediationId": "…", "state": "requested", "count": 1 }

// 3) poll until terminal
infraweaver_remediation_status { "owner": "acme", "repo": "platform-core",
                               "remediationId": "…" }
//    → { "state": "open", "prNumber": 481, "branch": "infraweaver/remediate-…",
//        "terminal": false }
```

Lifecycle: `requested → dispatched → open` (PR) `→ merged | closed`, or
`failed | timed_out`. Stop polling when `terminal` is `true`.

## 2. Verify a keyless (Sigstore) evidence attestation

When a run is emitted with `INFRAWEAVER_KEYLESS_SIGNING=true`, infraweaver writes a
`<artefact>.sigstore.json` beside each evidence/VEX file — an in-toto attestation
signed with the **workflow's ephemeral OIDC identity** (Fulcio cert + Rekor log).
`infraweaver_verify_keyless` checks the **certificate identity** rather than a
pinned fingerprint: no key to distribute.

> "Verify `compliance/infraweaver-evidence.json.sigstore.json` was signed by
> `acme/platform-core`'s workflow and covers this evidence file."

```jsonc
infraweaver_verify_keyless {
  "bundle":  "<contents of compliance/infraweaver-evidence.json.sigstore.json>",
  "artifact":"<exact bytes of compliance/infraweaver-evidence.json>",  // binds the digest
  "owner": "acme", "repo": "platform-core"
}
// → {
//     "verified": true,
//     "issuer": "https://token.actions.githubusercontent.com",
//     "identityUri": "https://github.com/acme/platform-core/.github/workflows/infraweaver.yml@refs/heads/main",
//     "repoMatches": true,
//     "identityAsserted": true,
//     "bound": true,
//     "digestMatches": true
//   }
```

`verified: true` means the DSSE signature is valid, the cert chains to the
Sigstore trust root, the Rekor inclusion holds, **and** every assertion you
supplied (repo, digest) matched. Read `identityAsserted` and `bound` with it:
without an owner or `expectedIdentityUri` (`identityAsserted: false`) it means only that
SOME GitHub Actions workflow signed, and without the evidence bytes as `artifact`
(`bound: false`) it says nothing about which file the attestation covers. For the classic Ed25519 tier use
`infraweaver_verify_evidence` (offline, fingerprint-pinned) instead.
