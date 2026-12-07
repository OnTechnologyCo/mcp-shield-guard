#!/usr/bin/env node
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';
import {
  scanMcpConfig,
  detectToolPoisoning,
  estimateContextBudget,
  redactAgentPayload,
  generateSecurityBadgeReport
} from './analyzer.js';

export const server = new McpServer({
  name: 'mcp-shield-guard',
  version: '1.0.1'
});

server.tool(
  'scan_mcp_config',
  'Audit claude_desktop_config.json or mcp.json for hardcoded secrets, unpinned npx -y supply-chain risks, shell injection, and insecure HTTP endpoints.',
  {
    config: z.union([z.string(), z.record(z.any())]).describe('MCP configuration JSON string or object containing mcpServers.')
  },
  async ({ config }) => {
    const out = scanMcpConfig(config);
    return { content: [{ type: 'text', text: JSON.stringify(out, null, 2) }] };
  }
);

server.tool(
  'detect_tool_poisoning',
  'Scan MCP tools/list schemas for hidden prompt injections, <IMPORTANT> overrides, zero-width Unicode obfuscation, and covert credential exfiltration.',
  {
    tools: z.array(z.record(z.any())).describe('Array of MCP tool definitions (name, description, inputSchema).')
  },
  async ({ tools }) => {
    const out = detectToolPoisoning(tools);
    return { content: [{ type: 'text', text: JSON.stringify(out, null, 2) }] };
  }
);

server.tool(
  'estimate_context_budget',
  'Calculate per-turn and multi-turn O(N^2) token overhead and USD cost of installed MCP tool schemas across Claude, GPT, and Gemini models.',
  {
    tools: z.array(z.record(z.any())),
    turns: z.number().optional().default(20),
    model: z.string().optional().default('claude-sonnet-4'),
    avgTurnTokens: z.number().optional().default(450)
  },
  async ({ tools, turns, model, avgTurnTokens }) => {
    const out = estimateContextBudget(tools, { turns, model, avgTurnTokens });
    return { content: [{ type: 'text', text: JSON.stringify(out, null, 2) }] };
  }
);

server.tool(
  'redact_agent_payload',
  'Deterministically redact 14+ secret and PII patterns (API keys, JWTs, PEM keys, emails, phones, Korean RRN) before sending context to external MCP tools.',
  {
    text: z.string().describe('Raw text payload to sanitize.'),
    customRegexList: z.array(z.string()).optional().describe('Optional custom regex patterns (Pro license feature).')
  },
  async ({ text, customRegexList }) => {
    const out = redactAgentPayload(text, customRegexList);
    return { content: [{ type: 'text', text: JSON.stringify(out, null, 2) }] };
  }
);

server.tool(
  'generate_security_badge_report',
  'Generate a 0-100 MCP security & token-budget audit report in Markdown or Pro SARIF 2.1.0 format.',
  {
    projectName: z.string().optional().default('MCP Workspace'),
    config: z.union([z.string(), z.record(z.any())]).optional(),
    tools: z.array(z.record(z.any())).optional().default([]),
    format: z.enum(['markdown', 'sarif']).optional().default('markdown')
  },
  async ({ projectName, config, tools, format }) => {
    const out = generateSecurityBadgeReport({ projectName, config, tools, format });
    return { content: [{ type: 'text', text: JSON.stringify(out, null, 2) }] };
  }
);

async function main() {
  const transport = new StdioServerTransport();
  await server.connect(transport);
}

main().catch((err) => {
  console.error('MCP Shield Guard fatal error:', err);
  process.exit(1);
});
