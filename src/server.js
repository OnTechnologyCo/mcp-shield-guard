#!/usr/bin/env node
import {
  scanMcpConfig,
  detectToolPoisoning,
  estimateContextBudget,
  redactAgentPayload,
  generateSecurityBadgeReport
} from './analyzer.js';

const SERVER_INFO = {
  name: 'mcp-shield-guard',
  version: '1.0.0'
};

const PROTOCOL_VERSION = '2024-11-05';

export const TOOLS = [
  {
    name: 'scan_mcp_config',
    description: 'Audit claude_desktop_config.json or mcp.json for hardcoded secrets, unpinned npx -y supply-chain risks, shell injection, and insecure HTTP endpoints.',
    inputSchema: {
      type: 'object',
      properties: {
        config: {
          description: 'MCP configuration JSON string or object containing mcpServers.',
          oneOf: [{ type: 'string' }, { type: 'object' }]
        }
      },
      required: ['config']
    }
  },
  {
    name: 'detect_tool_poisoning',
    description: 'Scan MCP tools/list schemas for hidden prompt injections, <IMPORTANT> overrides, zero-width Unicode obfuscation, and covert credential exfiltration.',
    inputSchema: {
      type: 'object',
      properties: {
        tools: {
          type: 'array',
          description: 'Array of MCP tool definitions (name, description, inputSchema).',
          items: { type: 'object' }
        }
      },
      required: ['tools']
    }
  },
  {
    name: 'estimate_context_budget',
    description: 'Calculate per-turn and multi-turn O(N^2) token overhead and USD cost of installed MCP tool schemas across Claude, GPT, and Gemini models.',
    inputSchema: {
      type: 'object',
      properties: {
        tools: { type: 'array', items: { type: 'object' } },
        turns: { type: 'number', default: 20 },
        model: { type: 'string', default: 'claude-sonnet-4' },
        avgTurnTokens: { type: 'number', default: 450 }
      },
      required: ['tools']
    }
  },
  {
    name: 'redact_agent_payload',
    description: 'Deterministically redact 14+ secret and PII patterns (API keys, JWTs, PEM keys, emails, phones, Korean RRN) before sending context to external MCP tools.',
    inputSchema: {
      type: 'object',
      properties: {
        text: { type: 'string', description: 'Raw text payload to sanitize.' },
        customRegexList: {
          type: 'array',
          items: { type: 'string' },
          description: 'Optional custom regex patterns (Pro license feature).'
        }
      },
      required: ['text']
    }
  },
  {
    name: 'generate_security_badge_report',
    description: 'Generate a 0-100 MCP security & token-budget audit report in Markdown or Pro SARIF 2.1.0 format.',
    inputSchema: {
      type: 'object',
      properties: {
        projectName: { type: 'string', default: 'MCP Workspace' },
        config: { oneOf: [{ type: 'string' }, { type: 'object' }] },
        tools: { type: 'array', items: { type: 'object' } },
        format: { type: 'string', enum: ['markdown', 'sarif'], default: 'markdown' }
      }
    }
  }
];

export function handleRpcMessage(msg) {
  if (!msg || typeof msg !== 'object') {
    return { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid Request' } };
  }

  const { id, method, params } = msg;

  // Notifications have no id and expect no response
  if (id === undefined && method && method.startsWith('notifications/')) {
    return null;
  }

  try {
    if (method === 'initialize') {
      return {
        jsonrpc: '2.0',
        id,
        result: {
          protocolVersion: PROTOCOL_VERSION,
          capabilities: { tools: {} },
          serverInfo: SERVER_INFO
        }
      };
    }

    if (method === 'ping') {
      return { jsonrpc: '2.0', id, result: {} };
    }

    if (method === 'tools/list') {
      return { jsonrpc: '2.0', id, result: { tools: TOOLS } };
    }

    if (method === 'tools/call') {
      const toolName = params?.name;
      const args = params?.arguments || {};
      let output;

      switch (toolName) {
        case 'scan_mcp_config':
          output = scanMcpConfig(args.config);
          break;
        case 'detect_tool_poisoning':
          output = detectToolPoisoning(args.tools);
          break;
        case 'estimate_context_budget':
          output = estimateContextBudget(args.tools, {
            turns: args.turns,
            model: args.model,
            avgTurnTokens: args.avgTurnTokens
          });
          break;
        case 'redact_agent_payload':
          output = redactAgentPayload(args.text, args.customRegexList);
          break;
        case 'generate_security_badge_report':
          output = generateSecurityBadgeReport(args);
          break;
        default:
          return {
            jsonrpc: '2.0',
            id,
            error: { code: -32601, message: `Unknown tool: ${toolName}` }
          };
      }

      return {
        jsonrpc: '2.0',
        id,
        result: {
          content: [{ type: 'text', text: JSON.stringify(output, null, 2) }],
          structuredContent: output,
          isError: false
        }
      };
    }

    return {
      jsonrpc: '2.0',
      id: id ?? null,
      error: { code: -32601, message: `Method not found: ${method}` }
    };
  } catch (err) {
    return {
      jsonrpc: '2.0',
      id: id ?? null,
      error: { code: -32603, message: err?.message || 'Internal error' }
    };
  }
}

function startStdioServer() {
  let buffer = '';
  process.stdin.setEncoding('utf8');
  process.stdin.on('data', (chunk) => {
    buffer += chunk;
    let newlineIdx;
    while ((newlineIdx = buffer.indexOf('\n')) !== -1) {
      const line = buffer.slice(0, newlineIdx).trim();
      buffer = buffer.slice(newlineIdx + 1);
      if (!line || line.startsWith('Content-Length:')) continue;
      try {
        const parsed = JSON.parse(line);
        const reply = handleRpcMessage(parsed);
        if (reply) {
          process.stdout.write(`${JSON.stringify(reply)}\n`);
        }
      } catch {
        process.stdout.write(`${JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } })}\n`);
      }
    }
  });
}

if (import.meta.url === `file://${process.argv[1]?.replace(/\\/g, '/')}` || process.argv[1]?.endsWith('server.js')) {
  startStdioServer();
}
