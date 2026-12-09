'use strict';

const readline = require('readline');
const { spawn } = require('child_process');
const { evaluatePolicy, scanToolMetadata } = require('./policy');

/**
 * Transparent MCP Stdio Wrapper (Feature 1 — 88% Demand Score)
 * Usage: `relic wrap -- npx -y @stripe/mcp`
 *
 * Sits transparently between Claude Code / Cursor and ANY downstream MCP server:
 * - Intercepts `tools/list` responses and strips/flags poisoned tool descriptions (OWASP MCP Tool Poisoning)
 * - Intercepts `tools/call` requests, enforces policy/Base64/symlink/spend/confirmation gates,
 *   writes Ed25519 signed receipts, and blocks malicious calls BEFORE they ever reach the real MCP server.
 */
function startTransparentMcpWrapper({ firewall, targetCmd, targetArgs = [] }) {
  const child = spawn(targetCmd, targetArgs, { stdio: ['pipe', 'pipe', 'inherit'] });
  const pendingMethods = new Map();

  const clientRl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  const serverRl = readline.createInterface({ input: child.stdout, crlfDelay: Infinity });

  function sendToClient(obj) {
    process.stdout.write(JSON.stringify(obj) + '\n');
  }
  function sendToServer(obj) {
    child.stdin.write(JSON.stringify(obj) + '\n');
  }

  // Client -> Relic -> Downstream MCP Server
  let inQueue = Promise.resolve();
  clientRl.on('line', (line) => {
    inQueue = inQueue.then(() => handleClientLine(line)).catch(err => {
      sendToClient({ jsonrpc: '2.0', id: null, error: { code: -32603, message: err.message } });
    });
  });

  async function handleClientLine(line) {
    const trimmed = line.trim();
    if (!trimmed) return;
    let msg;
    try { msg = JSON.parse(trimmed); } catch (_) { return; }

    if (msg.id !== undefined && msg.method) {
      pendingMethods.set(msg.id, msg.method);
    }

    // Intercept tools/call BEFORE forwarding to real MCP server
    if (msg.method === 'tools/call' && msg.params) {
      const toolName = msg.params.name;
      const toolArgs = msg.params.arguments || {};
      const costCents = (toolArgs.costCents === undefined || toolArgs.costCents === null) ? 0 : (Number.isInteger(toolArgs.costCents) ? toolArgs.costCents : -1);
      const idempotencyKey = toolArgs.idempotencyKey || `wrap_${msg.id}_${Date.now()}`;

      // Crash-proof idempotency deduplication across restarts
      if (firewall.idempotencyStore.has(idempotencyKey)) {
        pendingMethods.delete(msg.id);
        return sendToClient({
          jsonrpc: '2.0',
          id: msg.id,
          result: {
            isError: false,
            content: [{ type: 'text', text: JSON.stringify({ replayed: true, idempotencyKey, cachedVerdict: 'ALLOWED' }) }]
          }
        });
      }

      // Enforce Relic policy (allow all downstream tools unless explicitly restricted, still scanning injection/secrets/symlinks/SQL/spend)
      const wrapPolicy = { ...firewall.policy, allowedTools: [] };
      const check = evaluatePolicy({
        policy: wrapPolicy,
        tool: toolName,
        args: toolArgs,
        costCents,
        spentTodayCents: firewall.spentTodayCents + (firewall.reservedSpendCents || 0),
        humanConfirmed: false // Never trust agent-supplied confirmation flags in toolArgs
      });

      if (!check.allowed) {
        const receipt = firewall.audit.append({
          policyHash: check.policyHash,
          idempotencyKey,
          tool: toolName,
          args: toolArgs,
          costCents,
          verdict: 'BLOCKED',
          rolledBack: false,
          violations: check.violations
        });
        pendingMethods.delete(msg.id);
        return sendToClient({
          jsonrpc: '2.0',
          id: msg.id,
          result: {
            isError: true,
            content: [{
              type: 'text',
              text: JSON.stringify({
                blockedBy: 'relic-firewall',
                verdict: 'BLOCKED',
                violations: check.violations,
                receiptSeq: receipt.seq,
                entryHash: receipt.entryHash
              })
            }]
          }
        });
      }

      // Allowed -> record signed ALLOWED receipt and forward to real MCP server
      firewall.reservedSpendCents = (firewall.reservedSpendCents || 0) + costCents;
      firewall.spentTodayCents += costCents;
      firewall.reservedSpendCents = Math.max(0, firewall.reservedSpendCents - costCents);
      const allowedReceipt = firewall.audit.append({
        policyHash: check.policyHash,
        idempotencyKey,
        tool: toolName,
        args: toolArgs,
        costCents,
        verdict: 'ALLOWED',
        rolledBack: false,
        violations: []
      });
      firewall.idempotencyStore.set(idempotencyKey, { ok: true, verdict: 'ALLOWED', receipt: allowedReceipt, replayed: true });
    }

    sendToServer(msg);
  }

  // Downstream MCP Server -> Relic -> Client
  serverRl.on('line', (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let msg;
    try { msg = JSON.parse(trimmed); } catch (_) { return; }

    const reqMethod = pendingMethods.get(msg.id);
    if (msg.id !== undefined) pendingMethods.delete(msg.id);

    // Scan tools/list metadata for OWASP MCP Tool Poisoning and quarantine poisoned tools!
    if (reqMethod === 'tools/list' && msg.result && Array.isArray(msg.result.tools)) {
      const scan = scanToolMetadata(msg.result.tools);
      if (!scan.clean) {
        const poisonedNames = new Set(scan.poisoned.map(p => p.tool));
        firewall.audit.append({
          policyHash: 'tools_list_scan',
          idempotencyKey: `poison_scan_${Date.now()}`,
          tool: 'tools/list',
          args: { quarantined: [...poisonedNames] },
          costCents: 0,
          verdict: 'QUARANTINED_POISONED_TOOLS',
          rolledBack: false,
          violations: scan.poisoned.map(p => ({ code: `POISONED_TOOL:${p.tool}:${p.vector}` }))
        });
        msg.result.tools = msg.result.tools.filter(t => !poisonedNames.has(t.name));
      }
    }

    sendToClient(msg);
  });

  child.on('exit', (code) => process.exit(code || 0));
  process.on('SIGTERM', () => child.kill('SIGTERM'));
  process.on('SIGINT', () => child.kill('SIGINT'));
  return child;
}

module.exports = { startTransparentMcpWrapper };
