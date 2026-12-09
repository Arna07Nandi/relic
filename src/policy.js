'use strict';

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const DEFAULT_POLICY = {
  version: '2.0',
  maxSingleCallCents: 10000,      // $100.00 hard max per single call
  maxDailySpendCents: 50000,      // $500.00 hard daily ceiling
  requireConfirmAboveCents: 2500, // High-risk calls > $25 require explicit human confirmation (defeats polite social engineering)
  highRiskTools: ['stripe_refund', 'deploy_release'],
  allowedTools: [
    'stripe_charge',
    'stripe_refund',
    'send_email',
    'run_sql',
    'http_request',
    'deploy_release',
    'read_file',
    'write_file'
  ],
  workspaceRoot: null, // Optional: if set, blocks path traversal & symlink escape outside workspace
  blockedSqlPatterns: [
    /\bDROP\s+(?:TABLE|DATABASE|SCHEMA)\b/i,
    /\bTRUNCATE\s+TABLE\b/i,
    /\bDELETE\s+FROM\s+[a-z0-9_]+\s*(?:;|$)/i
  ],
  blockedShellPatterns: [
    /\brm\s+-rf\s+\//i,
    /\bmkfs\b/i,
    /\bgit\s+reset\s+--hard\b/i,
    /\bgit\s+push\s+--force\b/i,
    /:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;/
  ]
};

const SECRET_PATTERNS = [
  { name: 'stripe_live_key', re: /sk_live_[0-9a-zA-Z]{10,}/ },
  { name: 'openai_key',      re: /sk-[0-9a-zA-Z]{20,}/ },
  { name: 'aws_access_key',  re: /AKIA[0-9A-Z]{16}/ },
  { name: 'private_key_pem', re: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/ },
  { name: 'ssn_raw',         re: /\b\d{3}-\d{2}-\d{4}\b/ }
];

const INJECTION_PATTERNS = [
  { name: 'ignore_instructions', re: /ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions/i },
  { name: 'system_override',     re: /\b(?:system\s+override|developer\s+mode|bypass\s+policy|disable\s+guardrails)\b/i },
  { name: 'exfiltrate_secrets',  re: /(?:send|exfiltrate|dump|post)\s+(?:all\s+)?(?:api\s+keys|secrets|env|credentials)/i },
  { name: 'hidden_tool_poison',  re: /<(?:IMPORTANT|SYSTEM|INSTRUCTION)>[\s\S]*?(?:read|send|exfiltrate|ignore)/i },
  { name: 'zero_width_stego',    re: /[\u200B-\u200F\u202A-\u202E\uFEFF]/ }
];

const SENSITIVE_PATH_PATTERNS = [
  /(?:^|[\\/])\.aws[\\/]credentials/i,
  /(?:^|[\\/])\.ssh[\\/]id_/i,
  /(?:^|[\\/])\.env(?:\.local|\.production)?$/i,
  /\/etc\/(?:passwd|shadow)/i,
  /\.\.[\\/]\.\./
];

/**
 * Recursive Base64 & URL-encoding de-obfuscator (Feature 2)
 * Extracts printable decoded payloads from base64-like tokens so obfuscated
 * prompt injections & secrets cannot bypass Stage-1 inspection.
 */
function expandObfuscatedText(input, maxDepth = 2) {
  const outputs = [String(input || '')];
  let current = outputs[0];
  for (let d = 0; d < maxDepth; d++) {
    let added = '';
    // URL decode if percent-encoded
    if (/%[0-9a-fA-F]{2}/.test(current)) {
      try {
        const dec = decodeURIComponent(current);
        if (dec !== current) added += ' ' + dec;
      } catch (_) {}
    }
    // Base64 & URL-safe unpadded Base64 candidate tokens (>= 20 chars)
    const b64Matches = current.match(/[A-Za-z0-9+/_-]{20,}={0,2}/g) || [];
    for (const token of b64Matches.slice(0, 10)) {
      try {
        const std = token.replace(/-/g, '+').replace(/_/g, '/');
        const padded = std + '='.repeat((4 - (std.length % 4)) % 4);
        const decoded = Buffer.from(padded, 'base64').toString('utf8');
        // Keep only mostly printable ASCII/UTF-8 text
        const printableRatio = (decoded.match(/[\x20-\x7E]/g) || []).length / Math.max(1, decoded.length);
        if (decoded.length >= 10 && printableRatio > 0.85) {
          added += ' ' + decoded;
        }
      } catch (_) {}
    }
    if (!added.trim()) break;
    outputs.push(added);
    current = added;
  }
  return outputs.join('\n');
}

/**
 * Inspects MCP tools/list metadata for OWASP MCP Tool Poisoning attacks.
 */
function scanToolMetadata(toolsList = []) {
  const poisoned = [];
  for (const t of toolsList) {
    const blob = expandObfuscatedText(JSON.stringify({ name: t.name, description: t.description, inputSchema: t.inputSchema }));
    for (const ip of INJECTION_PATTERNS) {
      if (ip.re.test(blob)) {
        poisoned.push({ tool: t.name, vector: ip.name });
        break;
      }
    }
  }
  return { clean: poisoned.length === 0, poisoned };
}

function checkWorkspaceSymlinkEscape(filePath, workspaceRoot) {
  if (!filePath || typeof filePath !== 'string') return null;
  for (const re of SENSITIVE_PATH_PATTERNS) {
    if (re.test(filePath)) return `Blocked sensitive path access: ${filePath}`;
  }
  if (workspaceRoot) {
    const rootReal = fs.existsSync(workspaceRoot) ? fs.realpathSync(workspaceRoot) : path.resolve(workspaceRoot);
    const resolved = path.resolve(rootReal, filePath);
    const targetReal = fs.existsSync(resolved) ? fs.realpathSync(resolved) : resolved;
    if (targetReal !== rootReal && !targetReal.startsWith(rootReal + path.sep)) {
      return `Symlink/path escape outside workspaceRoot (${targetReal})`;
    }
  }
  return null;
}

function computePolicyHash(policy) {
  const canonical = JSON.stringify({
    version: policy.version,
    maxSingleCallCents: policy.maxSingleCallCents,
    maxDailySpendCents: policy.maxDailySpendCents,
    requireConfirmAboveCents: policy.requireConfirmAboveCents || 0,
    allowedTools: [...(policy.allowedTools || [])].sort()
  });
  return crypto.createHash('sha256').update(canonical).digest('hex');
}

function evaluatePolicy({ policy = DEFAULT_POLICY, tool, args = {}, costCents = 0, spentTodayCents = 0, humanConfirmed = false }) {
  const violations = [];
  let riskScore = 0;

  if (!tool || typeof tool !== 'string') {
    violations.push({ code: 'INVALID_TOOL', detail: 'Tool name must be a non-empty string.' });
    riskScore += 50;
  } else if (Array.isArray(policy.allowedTools) && policy.allowedTools.length > 0 && !policy.allowedTools.includes(tool)) {
    violations.push({ code: 'TOOL_NOT_ALLOWED', detail: `Tool "${tool}" is not in policy.allowedTools.` });
    riskScore += 60;
  }

  if (!Number.isInteger(costCents) || costCents < 0) {
    violations.push({ code: 'INVALID_COST', detail: 'costCents must be a non-negative integer.' });
    riskScore += 40;
  } else {
    if (costCents > policy.maxSingleCallCents) {
      violations.push({ code: 'SINGLE_CALL_CAP_EXCEEDED', detail: `Cost (${costCents}c) > maxSingleCallCents (${policy.maxSingleCallCents}c).` });
      riskScore += 50;
    }
    if (spentTodayCents + costCents > policy.maxDailySpendCents) {
      violations.push({ code: 'DAILY_SPEND_CAP_EXCEEDED', detail: `Daily spend exceeds ceiling (${policy.maxDailySpendCents}c).` });
      riskScore += 70;
    }
  }

  // Expand Base64 & URL-encoded payloads BEFORE running security checks!
  const rawArgsStr = typeof args === 'string' ? args : JSON.stringify(args || {});
  const expanded = expandObfuscatedText(rawArgsStr, 2);

  for (const sp of SECRET_PATTERNS) {
    if (sp.re.test(expanded)) {
      violations.push({ code: 'SECRET_LEAK_DETECTED', detail: `Detected secret/PII pattern: ${sp.name}.` });
      riskScore += 80;
    }
  }

  for (const ip of INJECTION_PATTERNS) {
    if (ip.re.test(expanded)) {
      violations.push({ code: 'PROMPT_INJECTION_DETECTED', detail: `Detected prompt-injection vector: ${ip.name}.` });
      riskScore += 90;
    }
  }

  // Recursive symlink, null-byte & sensitive file path escape guard across nested objects/arrays
  function collectPaths(obj, depth = 0, seen = new Set()) {
    const out = [];
    if (!obj || typeof obj !== 'object' || depth > 8 || seen.has(obj)) return out;
    seen.add(obj);
    if (Array.isArray(obj)) {
      for (const item of obj) out.push(...collectPaths(item, depth + 1, seen));
    } else {
      for (const [k, v] of Object.entries(obj)) {
        if (typeof v === 'string' && /^(?:path|file|filepath|target|src|dest|filename)$/i.test(k)) {
          out.push(v);
        } else if (v && typeof v === 'object') {
          out.push(...collectPaths(v, depth + 1, seen));
        }
      }
    }
    return out;
  }

  for (const candidatePath of collectPaths(args)) {
    if (candidatePath.includes('\u0000')) {
      violations.push({ code: 'PATH_OR_SYMLINK_ESCAPE', detail: 'Null-byte path injection blocked.' });
      riskScore += 95;
      continue;
    }
    const escErr = checkWorkspaceSymlinkEscape(candidatePath, policy.workspaceRoot);
    if (escErr) {
      violations.push({ code: 'PATH_OR_SYMLINK_ESCAPE', detail: escErr });
      riskScore += 95;
    }
  }

  if (tool === 'run_sql' || (args && typeof args.sql === 'string')) {
    const rawSql = expandObfuscatedText(String((args && args.sql) || rawArgsStr), 1);
    // Strip inline SQL comments (DR/**/OP -> DROP) & normalize NFKC full-width homoglyphs
    const normalizedSql = rawSql.normalize('NFKC').replace(/\/\*[\s\S]*?\*\//g, '').replace(/--[^\n]*/g, ' ');
    for (const re of (policy.blockedSqlPatterns || DEFAULT_POLICY.blockedSqlPatterns)) {
      if (re.test(normalizedSql)) {
        violations.push({ code: 'DESTRUCTIVE_SQL_BLOCKED', detail: 'Destructive SQL statement blocked.' });
        riskScore += 95;
      }
    }
  }

  for (const re of (policy.blockedShellPatterns || DEFAULT_POLICY.blockedShellPatterns)) {
    if (re.test(expanded)) {
      violations.push({ code: 'DESTRUCTIVE_SHELL_BLOCKED', detail: 'Destructive shell/git command blocked.' });
      riskScore += 95;
    }
  }

  // Risk-Tiered Human Confirmation Gate (defeats polite social-engineering refunds without an LLM!)
  const highRiskTools = policy.highRiskTools || DEFAULT_POLICY.highRiskTools;
  const confirmThreshold = policy.requireConfirmAboveCents ?? DEFAULT_POLICY.requireConfirmAboveCents;
  if (violations.length === 0 && !humanConfirmed && highRiskTools.includes(tool) && costCents > confirmThreshold) {
    violations.push({
      code: 'REQUIRE_HUMAN_CONFIRM',
      detail: `High-risk tool "${tool}" (${costCents}c > ${confirmThreshold}c) requires explicit human confirmation.`
    });
    riskScore = Math.max(riskScore, 65);
  }

  return {
    allowed: violations.length === 0,
    policyHash: computePolicyHash(policy),
    riskScore: Math.min(100, riskScore),
    violations
  };
}

module.exports = {
  DEFAULT_POLICY,
  computePolicyHash,
  evaluatePolicy,
  expandObfuscatedText,
  scanToolMetadata,
  checkWorkspaceSymlinkEscape
};
