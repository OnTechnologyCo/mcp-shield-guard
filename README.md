# MCP Shield & Budget Guard (`mcp-shield-guard`)

**Zero-dependency, local-first MCP security & token-budget firewall server.**  
Built in pure Node.js 18+ ESM (zero runtime dependencies, zero external network calls, zero transitive CVE risk) for Claude Desktop, Claude Code, Cursor / Grok Build, Gemini CLI, and Windsurf.

- **Live Interactive Playground:** https://ontechnologyco.github.io/mcp-shield-guard/
- **Official MCP Registry Manifest:** [`server.json`](./server.json)
- **MCP Marketplace Listing Guide:** [`LAUNCHGUIDE.md`](./LAUNCHGUIDE.md)

## Why MCP Shield & Budget Guard?
1. **Detect MCP Tool Poisoning:** Flags hidden `<IMPORTANT>` / `<SYSTEM>` prompt overrides, zero-width Unicode obfuscation, cross-tool shadowing, and covert `~/.ssh` / `.env` exfiltration directives inside third-party `tools/list` schemas.
2. **Audit `mcp.json` / `claude_desktop_config.json`:** Catches hardcoded API keys, unpinned `npx -y` supply-chain rug-pull risks, shell-pipe wrappers, insecure plain HTTP remote endpoints, and server sprawl.
3. **Estimate $O(N^2)$ Context Token Burn:** Computes per-turn and multi-turn token overhead and USD cost across Claude Sonnet/Opus 4, GPT-5, and Gemini 2.5 Pro/Flash — including Prompt Caching savings.
4. **Deterministic Secret & PII Redaction:** Masks 14+ patterns (OpenAI, Anthropic, GitHub, AWS, Slack, Stripe, Google keys, JWTs, PEM keys, emails, phones, Korean RRN, internal IPs) before data leaves your machine.
5. **Security Badge & Pro SARIF 2.1.0 Reports:** Generates 0–100 Markdown/JSON audit reports (and SARIF 2.1.0 CI/CD exports + custom org regex rules with `MCP_SHIELD_LICENSE_KEY`).

## Quick Start (Zero Dependencies)

```bash
git clone https://github.com/OnTechnologyCo/mcp-shield-guard.git
cd mcp-shield-guard
npm test
```

Add to `claude_desktop_config.json` or `.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "mcp-shield-guard": {
      "command": "node",
      "args": ["/absolute/path/to/mcp-shield-guard/src/server.js"],
      "env": {
        "MCP_SHIELD_LICENSE_KEY": ""
      }
    }
  }
}
```

## MCP Tools Exposed (5)
| Tool | Purpose |
|---|---|
| `scan_mcp_config` | Audits MCP JSON config for hardcoded secrets, unpinned `npx -y`, shell pipes, and HTTP URLs |
| `detect_tool_poisoning` | Detects hidden prompt injections, zero-width Unicode, and covert file reads in `tools/list` |
| `estimate_context_budget` | Estimates per-turn & multi-turn $O(N^2)$ token overhead & USD cost of MCP tool schemas |
| `redact_agent_payload` | Deterministically redacts 14+ secret/PII patterns (+ Pro custom regex rules) |
| `generate_security_badge_report` | Generates 0–100 security readiness score in Markdown or Pro SARIF 2.1.0 format |

## License & Tiers
- **Free Open-Core (MIT):** All 5 core local MCP tools for unlimited local use.
- **Pro License ($19 one-time or $9/mo via MCP Marketplace):** Unlocks SARIF 2.1.0 GitHub Code Scanning export and custom org regex redaction policies via `MCP_SHIELD_LICENSE_KEY`.
