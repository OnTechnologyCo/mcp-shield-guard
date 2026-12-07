# LAUNCHGUIDE — MCP Shield & Budget Guard

## Server Name
MCP Shield & Budget Guard

## Short Description
Zero-dependency local MCP security & token-budget firewall server. Detect tool poisoning, audit MCP client configs, estimate O(N^2) tool-schema token burn, and redact secrets/PII before they leave your machine.

## Category
Security & Developer Tools

## Pricing Model
Freemium (Free Open-Core + Pro License Key: $19 one-time or $9/month)

## Tags
mcp-security, tool-poisoning, prompt-injection, pii-redaction, token-budget, devsecops, zero-dependency, local-first

## Transport
stdio (Local Node.js 18+ — zero network calls, zero external dependencies)

## Setup Requirements
- Runtime: Node.js 18+
- Environment Variables:
  - `MCP_SHIELD_LICENSE_KEY` (optional): Unlocks Pro SARIF 2.1.0 export and custom regex policy enforcement.

## Client Configuration (`claude_desktop_config.json` / `.cursor/mcp.json`)
```json
{
  "mcpServers": {
    "mcp-shield-guard": {
      "command": "node",
      "args": ["/path/to/mcp-shield-guard/src/server.js"]
    }
  }
}
```

## Tools Provided
1. `scan_mcp_config`: Audits MCP JSON configurations for hardcoded secrets, unpinned `npx -y` supply-chain risks, shell-injection flags, and server sprawl.
2. `detect_tool_poisoning`: Inspects MCP `tools/list` schemas for hidden prompt injections, `<IMPORTANT>` overrides, zero-width Unicode steganography, and covert file/key exfiltration.
3. `estimate_context_budget`: Calculates per-turn and multi-turn O(N^2) token & USD cost of installed MCP tool schemas across frontier LLMs.
4. `redact_agent_payload`: Deterministically masks 14+ secret and PII patterns (API keys, JWTs, emails, phone numbers, Korean RRN, private keys).
5. `generate_security_badge_report`: Produces a 0–100 security readiness score and Markdown/JSON (or Pro SARIF 2.1.0) audit report.
