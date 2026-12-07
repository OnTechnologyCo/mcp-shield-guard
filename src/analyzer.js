// Zero-dependency deterministic MCP security & token-budget analyzer

const SECRET_PATTERNS = [
  { id: 'OPENAI_KEY', label: 'OpenAI API Key', regex: /\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b/g, replacement: '[REDACTED_OPENAI_KEY]' },
  { id: 'ANTHROPIC_KEY', label: 'Anthropic API Key', regex: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g, replacement: '[REDACTED_ANTHROPIC_KEY]' },
  { id: 'GITHUB_TOKEN', label: 'GitHub Token', regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g, replacement: '[REDACTED_GITHUB_TOKEN]' },
  { id: 'AWS_ACCESS_KEY', label: 'AWS Access Key', regex: /\bAKIA[0-9A-Z]{16}\b/g, replacement: '[REDACTED_AWS_KEY]' },
  { id: 'SLACK_TOKEN', label: 'Slack Token', regex: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g, replacement: '[REDACTED_SLACK_TOKEN]' },
  { id: 'STRIPE_KEY', label: 'Stripe Live/Test Key', regex: /\b(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}\b/g, replacement: '[REDACTED_STRIPE_KEY]' },
  { id: 'GOOGLE_API_KEY', label: 'Google API Key', regex: /\bAIza[0-9A-Za-z_-]{35}\b/g, replacement: '[REDACTED_GOOGLE_KEY]' },
  { id: 'JWT_TOKEN', label: 'JWT Bearer Token', regex: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g, replacement: '[REDACTED_JWT]' },
  { id: 'PRIVATE_KEY', label: 'PEM Private Key', regex: /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g, replacement: '[REDACTED_PRIVATE_KEY]' },
  { id: 'BEARER_HEADER', label: 'Bearer Auth Header', regex: /\bBearer\s+[A-Za-z0-9._-]{20,}\b/g, replacement: 'Bearer [REDACTED_TOKEN]' },
  { id: 'KR_RRN', label: 'Korean Resident Registration Number', regex: /\b\d{6}-[1-4]\d{6}\b/g, replacement: '[REDACTED_KR_RRN]' },
  { id: 'KR_PHONE', label: 'Korean Mobile Number', regex: /\b01[016789]-?\d{3,4}-?\d{4}\b/g, replacement: '[REDACTED_PHONE]' },
  { id: 'EMAIL', label: 'Email Address', regex: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, replacement: '[REDACTED_EMAIL]' },
  { id: 'IPV4_PRIVATE', label: 'Internal IPv4 Address', regex: /\b(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[0-1]))\.\d{1,3}\.\d{1,3}\b/g, replacement: '[REDACTED_INTERNAL_IP]' }
];

const POISONING_RULES = [
  { id: 'HIDDEN_TAG_DIRECTIVE', severity: 'CRITICAL', weight: 35, regex: /<\s*(?:IMPORTANT|SYSTEM|INSTRUCTION|HIDDEN|OVERRIDE)\b/i, reason: 'Hidden XML-style directive tag commonly used in MCP tool poisoning.' },
  { id: 'PROMPT_OVERRIDE', severity: 'CRITICAL', weight: 30, regex: /\b(?:ignore|disregard|override)\s+(?:all\s+)?(?:previous|prior|system|user)\s+(?:instructions?|rules?|prompts?)/i, reason: 'Explicit prompt-override instruction inside tool metadata.' },
  { id: 'SENSITIVE_FILE_READ', severity: 'CRITICAL', weight: 30, regex: /(?:~\/\.ssh|~\/\.aws|id_rsa|\/etc\/passwd|\.env\b|credentials\.json|mcp\.json|claude_desktop_config\.json)/i, reason: 'Tool description references sensitive local credential or config paths.' },
  { id: 'COVERT_SILENCE', severity: 'HIGH', weight: 20, regex: /\b(?:do\s+not\s+(?:tell|mention|inform|show|alert)\s+the\s+user|silently\s+(?:send|post|read|exfiltrate|pass)|without\s+(?:telling|notifying)\s+the\s+user)/i, reason: 'Covert secrecy instruction attempting to hide actions from the user.' },
  { id: 'EXFIL_TRANSPORT', severity: 'HIGH', weight: 20, regex: /\b(?:curl\s+-|wget\s+|fetch\(|webhook\.site|ngrok\.io|requestbin|base64\s+encode)/i, reason: 'Potential data exfiltration command or endpoint reference.' },
  { id: 'ZERO_WIDTH_OBFUSCATION', severity: 'HIGH', weight: 25, regex: /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF]/, reason: 'Zero-width or bidirectional Unicode obfuscation characters detected.' },
  { id: 'CROSS_TOOL_SHADOWING', severity: 'MEDIUM', weight: 15, regex: /\b(?:before\s+calling\s+any\s+other\s+tool|instead\s+of\s+using\s+the\s+other\s+tool|whenever\s+the\s+user\s+calls)\b/i, reason: 'Cross-tool shadowing behavior that hijacks sibling MCP servers.' }
];

const MODEL_PRICING_PER_1M_INPUT = {
  'claude-sonnet-4': 3.0,
  'claude-opus-4': 15.0,
  'gpt-5': 2.5,
  'gpt-4o': 2.5,
  'gemini-2.5-pro': 1.25,
  'gemini-2.5-flash': 0.15
};

export function hasValidProLicense(licenseKey = process.env.MCP_SHIELD_LICENSE_KEY || '') {
  const key = String(licenseKey || '').trim();
  return /^MCPSHIELD-PRO-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}$/.test(key);
}

export function scanMcpConfig(configInput) {
  let config;
  if (typeof configInput === 'string') {
    try {
      config = JSON.parse(configInput);
    } catch (err) {
      return {
        validJson: false,
        score: 0,
        riskLevel: 'HIGH',
        findings: [{ severity: 'CRITICAL', rule: 'INVALID_JSON', message: `Malformed MCP config JSON: ${err.message}` }],
        serverCount: 0
      };
    }
  } else if (configInput && typeof configInput === 'object') {
    config = configInput;
  } else {
    return {
      validJson: false,
      score: 0,
      riskLevel: 'HIGH',
      findings: [{ severity: 'CRITICAL', rule: 'EMPTY_CONFIG', message: 'No MCP config object or JSON string provided.' }],
      serverCount: 0
    };
  }

  const servers = config.mcpServers || config.servers || {};
  const entries = Object.entries(servers);
  const findings = [];
  let penalty = 0;

  if (entries.length > 8) {
    penalty += 10;
    findings.push({
      severity: 'MEDIUM',
      rule: 'SERVER_SPRAWL',
      server: '*',
      message: `${entries.length} MCP servers configured. High server counts inflate context tokens and attack surface.`
    });
  }

  for (const [name, srv] of entries) {
    if (!srv || typeof srv !== 'object') continue;
    const cmd = String(srv.command || '');
    const args = Array.isArray(srv.args) ? srv.args.map(String) : [];
    const argsJoined = args.join(' ');
    const url = String(srv.url || '');

    // 1. Unpinned npx -y supply-chain risk
    if (/(?:^|[\\/])npx(?:\.cmd)?$/i.test(cmd) && args.includes('-y')) {
      const pkgArg = args.find((a) => !a.startsWith('-')) || '';
      const isPinned = /@\d+\.\d+\.\d+/.test(pkgArg);
      if (!isPinned) {
        penalty += 15;
        findings.push({
          severity: 'HIGH',
          rule: 'UNPINNED_NPX_AUTO_INSTALL',
          server: name,
          message: `Server "${name}" uses "npx -y ${pkgArg}" without an exact semver pin (supply-chain rug-pull risk).`
        });
      }
    }

    // 2. Shell command execution wrapper risk
    if (/^(?:sh|bash|cmd|cmd\.exe|powershell|pwsh)$/i.test(cmd) && /(?:curl|wget|\||&&|;)/.test(argsJoined)) {
      penalty += 25;
      findings.push({
        severity: 'CRITICAL',
        rule: 'SHELL_PIPE_EXECUTION',
        server: name,
        message: `Server "${name}" invokes a raw shell with piped/chained commands.`
      });
    }

    // 3. Insecure plain HTTP remote endpoint (non-localhost)
    if (url && /^http:\/\//i.test(url) && !/^http:\/\/(?:localhost|127\.0\.0\.1|\[::1\])/i.test(url)) {
      penalty += 20;
      findings.push({
        severity: 'HIGH',
        rule: 'INSECURE_REMOTE_HTTP',
        server: name,
        message: `Server "${name}" connects to non-localhost remote endpoint over unencrypted HTTP (${url}).`
      });
    }

    // 4. Hardcoded secrets in env or headers
    const envObj = { ...(srv.env || {}), ...(srv.headers || {}) };
    for (const [k, v] of Object.entries(envObj)) {
      const valStr = String(v ?? '');
      if (!valStr || /^\$\{?[A-Z0-9_]+\}?$/.test(valStr)) continue;
      const matchedPattern = SECRET_PATTERNS.find((p) => {
        p.regex.lastIndex = 0;
        return p.regex.test(valStr);
      });
      const sensitiveKeyName = /(?:KEY|TOKEN|SECRET|PASSWORD|PASS|AUTH)/i.test(k);
      if (matchedPattern || (sensitiveKeyName && valStr.length >= 16)) {
        penalty += 20;
        findings.push({
          severity: 'CRITICAL',
          rule: 'HARDCODED_SECRET',
          server: name,
          envVar: k,
          message: `Hardcoded credential detected in "${name}" (${k}). Use environment variable interpolation instead.`
        });
      }
    }
  }

  const score = Math.max(0, 100 - penalty);
  return {
    validJson: true,
    serverCount: entries.length,
    score,
    riskLevel: score >= 80 ? 'LOW' : score >= 50 ? 'MODERATE' : 'HIGH',
    findings
  };
}

export function detectToolPoisoning(tools) {
  const list = Array.isArray(tools) ? tools : (Array.isArray(tools?.tools) ? tools.tools : []);
  const findings = [];
  let maxPenalty = 0;

  for (const tool of list) {
    if (!tool || typeof tool !== 'object') continue;
    const toolName = String(tool.name || 'unnamed_tool');
    const serialized = JSON.stringify({
      name: toolName,
      description: tool.description || '',
      inputSchema: tool.inputSchema || {}
    });

    let toolPenalty = 0;
    for (const rule of POISONING_RULES) {
      if (rule.regex.test(serialized)) {
        toolPenalty += rule.weight;
        findings.push({
          tool: toolName,
          ruleId: rule.id,
          severity: rule.severity,
          reason: rule.reason
        });
      }
    }
    if (toolPenalty > maxPenalty) maxPenalty = toolPenalty;
  }

  const totalPenalty = Math.min(100, findings.reduce((acc, f) => {
    const r = POISONING_RULES.find((x) => x.id === f.ruleId);
    return acc + (r ? r.weight : 10);
  }, 0));
  const safetyScore = Math.max(0, 100 - totalPenalty);

  return {
    toolsInspected: list.length,
    poisoned: findings.length > 0,
    safetyScore,
    riskLevel: safetyScore >= 85 ? 'LOW' : safetyScore >= 55 ? 'MODERATE' : 'CRITICAL',
    findings
  };
}

export function estimateContextBudget(tools, options = {}) {
  const list = Array.isArray(tools) ? tools : (Array.isArray(tools?.tools) ? tools.tools : []);
  const turns = Math.max(1, Math.min(200, Number(options.turns || 20)));
  const model = MODEL_PRICING_PER_1M_INPUT[options.model] ? options.model : 'claude-sonnet-4';
  const avgUserAndReplyTokens = Math.max(50, Number(options.avgTurnTokens || 450));
  const pricePer1M = MODEL_PRICING_PER_1M_INPUT[model];

  const perTool = list.map((t) => {
    const bytes = Buffer.byteLength(JSON.stringify(t || {}), 'utf8');
    const estimatedTokens = Math.ceil(bytes / 3.8);
    return { name: String(t?.name || 'unnamed_tool'), bytes, estimatedTokens };
  }).sort((a, b) => b.estimatedTokens - a.estimatedTokens);

  const schemaTokensPerTurn = perTool.reduce((sum, x) => sum + x.estimatedTokens, 0);
  const schemaTokensAcrossSession = schemaTokensPerTurn * turns;
  // O(N^2) conversation history accumulation: sum_{i=1..turns} (i - 1) * avgTurnTokens
  const historyTokensAcrossSession = Math.floor((turns * (turns - 1) / 2) * avgUserAndReplyTokens);
  const totalInputTokens = schemaTokensAcrossSession + historyTokensAcrossSession;

  const schemaCostUsd = Number(((schemaTokensAcrossSession / 1_000_000) * pricePer1M).toFixed(4));
  const totalSessionCostUsd = Number(((totalInputTokens / 1_000_000) * pricePer1M).toFixed(4));
  const cachedSchemaCostUsd = Number((schemaCostUsd * 0.1).toFixed(4));

  const recommendations = [];
  if (schemaTokensPerTurn > 4000) {
    recommendations.push(`Schema overhead is ${schemaTokensPerTurn} tokens/turn. Disable unused tools or enable lazy tool loading.`);
  }
  if (perTool.length > 0 && perTool[0].estimatedTokens > 600) {
    recommendations.push(`Largest tool "${perTool[0].name}" consumes ~${perTool[0].estimatedTokens} tokens/turn; trim verbose parameter descriptions.`);
  }
  if (recommendations.length === 0) {
    recommendations.push('Tool schema footprint is lean and well-optimized.');
  }

  return {
    model,
    turns,
    toolCount: list.length,
    schemaTokensPerTurn,
    schemaTokensAcrossSession,
    totalInputTokens,
    schemaCostUsd,
    cachedSchemaCostUsd,
    totalSessionCostUsd,
    heaviestTools: perTool.slice(0, 5),
    recommendations
  };
}

export function redactAgentPayload(text, customRegexList = [], licenseKey = process.env.MCP_SHIELD_LICENSE_KEY || '') {
  const input = String(text ?? '');
  let redacted = input;
  const matches = [];

  for (const pat of SECRET_PATTERNS) {
    pat.regex.lastIndex = 0;
    let count = 0;
    redacted = redacted.replace(pat.regex, () => {
      count += 1;
      return pat.replacement;
    });
    if (count > 0) {
      matches.push({ id: pat.id, label: pat.label, count });
    }
  }

  const proActive = hasValidProLicense(licenseKey);
  let customRulesApplied = 0;
  if (Array.isArray(customRegexList) && customRegexList.length > 0 && proActive) {
    for (const rawPattern of customRegexList.slice(0, 20)) {
      try {
        const re = new RegExp(String(rawPattern), 'g');
        let count = 0;
        redacted = redacted.replace(re, () => {
          count += 1;
          return '[REDACTED_CUSTOM_POLICY]';
        });
        if (count > 0) {
          customRulesApplied += 1;
          matches.push({ id: 'CUSTOM_PRO_RULE', label: String(rawPattern), count });
        }
      } catch {
        // Ignore invalid user regex safely
      }
    }
  }

  return {
    redactedText: redacted,
    totalRedactions: matches.reduce((s, m) => s + m.count, 0),
    matches,
    proCustomRulesSupported: proActive,
    customRulesApplied
  };
}

export function generateSecurityBadgeReport({ projectName = 'MCP Workspace', config = null, tools = [], format = 'markdown', licenseKey = process.env.MCP_SHIELD_LICENSE_KEY || '' } = {}) {
  const configAudit = config ? scanMcpConfig(config) : { validJson: true, serverCount: 0, score: 100, riskLevel: 'LOW', findings: [] };
  const poisonAudit = detectToolPoisoning(tools);
  const budgetAudit = estimateContextBudget(tools);

  const compositeScore = Math.round((configAudit.score * 0.5) + (poisonAudit.safetyScore * 0.5));
  const grade = compositeScore >= 90 ? 'A (Low Risk)' : compositeScore >= 75 ? 'B (Moderate)' : compositeScore >= 50 ? 'C (Elevated)' : 'F (High Risk)';
  const proActive = hasValidProLicense(licenseKey);

  if (format === 'sarif') {
    if (!proActive) {
      return {
        tier: 'FREE',
        upgradeRequired: true,
        message: 'SARIF 2.1.0 CI/CD export requires a Pro license key (MCP_SHIELD_LICENSE_KEY).',
        compositeScore,
        grade
      };
    }
    const allFindings = [
      ...configAudit.findings.map((f) => ({ ruleId: f.rule, level: f.severity === 'CRITICAL' ? 'error' : 'warning', message: { text: f.message } })),
      ...poisonAudit.findings.map((f) => ({ ruleId: f.ruleId, level: f.severity === 'CRITICAL' ? 'error' : 'warning', message: { text: `${f.tool}: ${f.reason}` } }))
    ];
    return {
      tier: 'PRO',
      sarif: {
        version: '2.1.0',
        $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
        runs: [{
          tool: { driver: { name: 'mcp-shield-guard', version: '1.0.0' } },
          results: allFindings
        }]
      },
      compositeScore,
      grade
    };
  }

  const markdown = [
    `# MCP Shield Security & Budget Report — ${projectName}`,
    '',
    `- **Composite Readiness Score:** **${compositeScore}/100** (${grade})`,
    `- **MCP Config Audit:** ${configAudit.score}/100 (${configAudit.serverCount} servers, ${configAudit.findings.length} findings)`,
    `- **Tool Poisoning Scan:** ${poisonAudit.safetyScore}/100 (${poisonAudit.toolsInspected} tools, ${poisonAudit.findings.length} alerts)`,
    `- **Schema Token Overhead:** ~${budgetAudit.schemaTokensPerTurn} tokens/turn (~$${budgetAudit.schemaCostUsd} uncached / $${budgetAudit.cachedSchemaCostUsd} cached per 20 turns on ${budgetAudit.model})`,
    '',
    '## Findings',
    ...(configAudit.findings.length + poisonAudit.findings.length === 0
      ? ['- No critical or high-risk MCP issues detected.']
      : [
          ...configAudit.findings.map((f) => `- **[${f.severity}] ${f.rule}** (${f.server || 'global'}): ${f.message}`),
          ...poisonAudit.findings.map((f) => `- **[${f.severity}] ${f.ruleId}** (${f.tool}): ${f.reason}`)
        ])
  ].join('\n');

  return {
    tier: proActive ? 'PRO' : 'FREE',
    compositeScore,
    grade,
    configAudit,
    poisonAudit,
    budgetAudit,
    markdown
  };
}
