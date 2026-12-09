'use strict';

const readline = require('readline');
const { AuditChain } = require('./receipts');

/**
 * Genuine Model Context Protocol (MCP) JSON-RPC 2.0 Stdio Server
 * Drop directly into Claude Code, Cursor, Windsurf, or any MCP client.
 */
function startMcpStdioServer(firewall) {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });

  function reply(id, result) {
    process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id, result }) + '\n');
  }
  function replyError(id, code, message) {
    process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id, error: { code, message } }) + '\n');
  }

  const TOOLS = [
    {
      name: 'relic_guarded_execute',
      description: 'Execute a business or infrastructure tool call through Relic Proof-Carrying Firewall (enforces spend cap, secret/injection scan, idempotency, and Ed25519 audit receipt).',
      inputSchema: {
        type: 'object',
        required: ['tool', 'idempotencyKey'],
        properties: {
          tool: { type: 'string', description: 'Target tool (stripe_charge, stripe_refund, send_email, run_sql, http_request, deploy_release)' },
          args: { type: 'object', description: 'Tool arguments payload' },
          costCents: { type: 'integer', minimum: 0, description: 'Integer cost in USD cents' },
          idempotencyKey: { type: 'string', description: 'Unique idempotency key to prevent duplicate execution' }
        }
      }
    },
    {
      name: 'relic_verify_audit_chain',
      description: 'Cryptographically verify the entire Ed25519 hash-chained execution audit log.',
      inputSchema: { type: 'object', properties: {} }
    }
  ];

  let queue = Promise.resolve();
  rl.on('line', (line) => {
    queue = queue.then(() => handleLine(line)).catch(err => replyError(null, -32603, err.message));
  });
  async function handleLine(line) {
    const trimmed = line.trim();
    if (!trimmed) return;
    let msg;
    try { msg = JSON.parse(trimmed); } catch (_) {
      return replyError(null, -32700, 'Parse error');
    }
    const { id, method, params } = msg;

    if (method === 'initialize') {
      return reply(id, {
        protocolVersion: '2024-11-05',
        capabilities: { tools: {} },
        serverInfo: { name: 'relic-firewall', version: '1.0.0' }
      });
    }

    if (method === 'notifications/initialized') return;

    if (method === 'tools/list') {
      return reply(id, { tools: TOOLS });
    }

    if (method === 'tools/call') {
      const name = params && params.name;
      const a = (params && params.arguments) || {};
      if (name === 'relic_guarded_execute') {
        const res = await firewall.execute({
          tool: a.tool,
          args: a.args || {},
          costCents: Number.isInteger(a.costCents) ? a.costCents : 0,
          idempotencyKey: a.idempotencyKey
        });
        return reply(id, {
          content: [{ type: 'text', text: JSON.stringify(res, null, 2) }],
          isError: !res.ok
        });
      }
      if (name === 'relic_verify_audit_chain') {
        const v = AuditChain.verify(firewall.audit.receipts, firewall.audit.publicKeyPem);
        return reply(id, {
          content: [{ type: 'text', text: JSON.stringify(v, null, 2) }],
          isError: !v.ok
        });
      }
      return replyError(id, -32601, `Unknown tool: ${name}`);
    }

    if (id !== undefined) {
      return replyError(id, -32601, `Method not found: ${method}`);
    }
  }
}

module.exports = { startMcpStdioServer };
