<p align="center">
  <a href="https://shipmate.agency/rules/">
    <img src="./assets/banner.png" alt="ShipReady MCP Server by Shipmate — Local security scanner for Cursor, Claude Code & Windsurf" width="840" />
  </a>
</p>

# ShipReady MCP Server — Local Security Checks for Cursor & Claude Code

<!-- mcp-name: agency.shipmate/shipready-mcp -->

[![Shipmate](https://img.shields.io/badge/Shipmate-shipmate.agency-1E57A8?style=flat-square)](https://shipmate.agency)
[![MCP Protocol](https://img.shields.io/badge/MCP-stdio_JSON--RPC-11141C?style=flat-square)](./server.json)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-0_(Python_3.10+)-11141C?style=flat-square)](./server.py)
[![License: MIT](https://img.shields.io/badge/License-MIT-11141C?style=flat-square)](./LICENSE)

**ShipReady MCP** runs [Shipmate's](https://shipmate.agency) pre-launch security checks directly inside **Cursor**, **Claude Code**, and **Windsurf**. It scans local repositories for the vulnerabilities most frequently shipped in AI-built **Next.js, Supabase, and Stripe** apps — 100% locally with zero dependencies and zero code leaving your machine.

## What `shipready_scan_repo` Detects
| Rule ID | Severity | What It Catches | Docs |
|---|---|---|---|
| `SR-SUPA-001` | Medium | SQL table created without `ENABLE ROW LEVEL SECURITY` | [Fix guide](https://shipmate.agency/rules/supabase-missing-rls/) |
| `SR-SUPA-002` | Medium | Write RLS policy using `USING (true)` | [Fix guide](https://shipmate.agency/rules/supabase-policy-using-true/) |
| `SR-SUPA-003` | High | Supabase `service_role` key exposed in source | [Fix guide](https://shipmate.agency/rules/supabase-service-role-key-exposed/) |
| `SR-SEC-001` | High | Server secret in `NEXT_PUBLIC_` / `VITE_` env var | [Fix guide](https://shipmate.agency/rules/secret-in-public-env-var/) |
| `SR-SEC-002` | High | Hardcoded live Stripe, OpenAI, Anthropic, or GitHub key | [Fix guide](https://shipmate.agency/rules/hardcoded-api-key/) |
| `SR-SEC-003` | Medium | `.env` file present and not in `.gitignore` | [Fix guide](https://shipmate.agency/rules/env-file-not-gitignored/) |
| `SR-PAY-001` | Medium | Stripe webhook handler missing `constructEvent` | [Fix guide](https://shipmate.agency/rules/stripe-webhook-no-signature-check/) |

## Launch legal prep

**Automated launch prep and code hygiene only. Not legal advice and no guarantee of compliance.**

Ask your own agent to call `launch_legal_audit` with `{"path": ".", "app_name": "Example"}`. Only `path` is required. The local report lists detected SDKs and source paths, policy documents, schema fields, consent and account/billing signals, license declarations, asset folders, marketing claims and ShipReady security findings. It supplies one-PR fix instructions, manual legal items and human verification steps. Confirm production usage, vendor terms, retention and permissions before publishing disclosures. A route or policy document and a link to it are reported separately. Consent, deletion and billing markers identify code to inspect. Confirm that optional tags are gated, deletion enforces ownership and the cancellation path works.

The launch audit uses the built-in security rules on the same local files as its inventory. It skips symlinks, generated directories, oversized files and non-UTF-8 or binary content. See `skipped_files` for omissions. It reads up to 512,000 bytes per source file or 8,000,000 per supported manifest. An audit stops at 12,000 directory entries, 32 MiB of input, or more than 1,000 findings. Choose a smaller directory if a limit is reached. Python 3.10 without the optional `tomli` parser lists TOML files in `partial_manifests` for manual review.

Without MCP, paste [LAUNCH_LEGAL_SKILL.md](./LAUNCH_LEGAL_SKILL.md) into Cursor, Claude Code or Codex. Both paths use your own agent and send no repository code to Shipmate. For offline model inference, choose a locally hosted model. The [web checker](https://shipmate.agency/tools/launch-legal-check) accepts a public origin and returns a passive homepage scorecard.

## Quick Install

ShipReady MCP is on PyPI as [`shipready-mcp`](https://pypi.org/project/shipready-mcp/). With [uv](https://docs.astral.sh/uv/), use `"command": "uvx", "args": ["shipready-mcp"]` in the configs below and skip the clone. Without uv, run it from a clone. Needs Python 3.10+.

```bash
git clone https://github.com/Shipmate-agency/shipready-mcp
```

Then point your client at the absolute path of `server.py` in that clone (replace `/path/to/shipready-mcp` below).

### Cursor (`.cursor/mcp.json` in your project, or `~/.cursor/mcp.json`)
```json
{
  "mcpServers": {
    "shipready": {
      "command": "python3",
      "args": ["/path/to/shipready-mcp/server.py"]
    }
  }
}
```

### Claude Code
```bash
claude mcp add shipready -- python3 /path/to/shipready-mcp/server.py
```

### Windsurf (`~/.codeium/windsurf/mcp_config.json`)
```json
{
  "mcpServers": {
    "shipready": {
      "command": "python3",
      "args": ["/path/to/shipready-mcp/server.py"]
    }
  }
}
```

Then ask the agent to run `shipready_scan_repo` on your project directory. The scanner checks the seven rules in the table above; `shipready_list_rules` lists all 14 ShipReady rules; the other seven (HTTP headers, exposed dotfiles, public schema) need a live deployment and are not checked locally.

### Included IDE Guardrails
- [`rules/shipmate-security.mdc`](./rules/shipmate-security.mdc) — Cursor rule; copy it into your project's `.cursor/rules/`
- [`cursorrules.txt`](./cursorrules.txt) — Drop-in `.cursorrules` security invariants
- [`CLAUDE.security.md`](./CLAUDE.security.md) — Drop-in Claude Code security section

## Static Scan vs. Human Security Review
Automated checks catch known patterns, not business-logic IDOR, multi-tenant authorization bypasses, or billing edge cases.
- **Free passive surface check ($0, no card):** https://shipmate.agency/check
- **Launch Lockdown ($950 once, 1 PR) · Pentest + Letter ($2,950 once):** https://shipmate.agency
- **Related:** [`shipready` CLI & GitHub Action](https://github.com/Shipmate-agency/shipready) · [`awesome-vibe-code-security`](https://github.com/Shipmate-agency/awesome-vibe-code-security)
