'use strict';

const http = require('http');
const fs = require('fs');
const path = require('path');
const { AuditChain } = require('./receipts');

/**
 * Relic Local Live Console Server (`relic ui --port 4310`)
 * Binds strictly to 127.0.0.1 (localhost-only) and streams real-time signed
 * receipts from `.relic/audit.jsonl` over Server-Sent Events (SSE).
 */
function readReceiptsFromDisk(logPath) {
  if (!logPath || !fs.existsSync(logPath)) return [];
  const lines = fs.readFileSync(logPath, 'utf8').split('\n').filter(Boolean);
  const out = [];
  for (const line of lines) {
    try { out.push(JSON.parse(line)); } catch (_) {}
  }
  return out;
}

function startUiServer({ relicDir, policy, publicKeyPem, uiHtmlPath, port = 4310, pollMs = 300 }) {
  const logPath = path.join(relicDir, 'audit.jsonl');
  const htmlPath = uiHtmlPath || path.join(__dirname, '..', 'ui', 'index.html');
  const sseClients = new Set();
  let lastCount = readReceiptsFromDisk(logPath).length;

  function buildState() {
    const receipts = readReceiptsFromDisk(logPath);
    const todayUtc = new Date().toISOString().slice(0, 10);
    let spentTodayCents = 0;
    for (const r of receipts) {
      if (r.verdict === 'ALLOWED' && typeof r.ts === 'string' && r.ts.slice(0, 10) === todayUtc) {
        spentTodayCents += Number.isInteger(r.costCents) ? r.costCents : 0;
      }
    }
    const verification = AuditChain.verify(receipts, publicKeyPem);
    return { policy, spentTodayCents, receipts, verification };
  }

  // Poll audit.jsonl for newly appended receipts from `relic wrap` / `relic check` and push via SSE
  const poller = setInterval(() => {
    if (sseClients.size === 0) return;
    const receipts = readReceiptsFromDisk(logPath);
    if (receipts.length < lastCount) {
      lastCount = 0; // Reset cursor after log rotation or truncation
    }
    if (receipts.length > lastCount) {
      const fresh = receipts.slice(lastCount);
      lastCount = receipts.length;
      const verification = AuditChain.verify(receipts, publicKeyPem);
      for (const r of fresh) {
        const frame = `event: receipt\ndata: ${JSON.stringify({ receipt: r, verification })}\n\n`;
        for (const res of sseClients) {
          try { res.write(frame); } catch (_) { sseClients.delete(res); }
        }
      }
    }
  }, pollMs);
  if (typeof poller.unref === 'function') poller.unref();

  const server = http.createServer((req, res) => {
    const url = new URL(req.url, `http://${req.headers.host || '127.0.0.1'}`);
    const secHeaders = {
      'X-Content-Type-Options': 'nosniff',
      'X-Frame-Options': 'DENY',
      'Referrer-Policy': 'no-referrer',
      'Cache-Control': 'no-store'
    };

    if (req.method === 'GET' && url.pathname === '/') {
      if (fs.existsSync(htmlPath)) {
        res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', ...secHeaders });
        return res.end(fs.readFileSync(htmlPath));
      }
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', ...secHeaders });
      return res.end(JSON.stringify({ service: 'relic-ui', status: 'running' }));
    }

    if (req.method === 'GET' && url.pathname === '/api/state') {
      res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', ...secHeaders });
      return res.end(JSON.stringify(buildState()));
    }

    if (req.method === 'POST' && url.pathname === '/api/verify') {
      const receipts = readReceiptsFromDisk(logPath);
      const verification = AuditChain.verify(receipts, publicKeyPem);
      res.writeHead(verification.ok ? 200 : 409, { 'Content-Type': 'application/json; charset=utf-8', ...secHeaders });
      return res.end(JSON.stringify(verification));
    }

    if (req.method === 'GET' && url.pathname === '/api/stream') {
      res.writeHead(200, {
        'Content-Type': 'text/event-stream; charset=utf-8',
        'Cache-Control': 'no-cache',
        'Connection': 'keep-alive',
        'X-Content-Type-Options': 'nosniff'
      });
      res.write(`event: init\ndata: ${JSON.stringify(buildState())}\n\n`);
      sseClients.add(res);
      req.on('close', () => sseClients.delete(res));
      return;
    }

    res.writeHead(404, { 'Content-Type': 'application/json; charset=utf-8', ...secHeaders });
    res.end(JSON.stringify({ ok: false, error: 'Not found' }));
  });

  server.on('close', () => {
    clearInterval(poller);
    for (const res of sseClients) {
      try { res.end(); } catch (_) {}
    }
    sseClients.clear();
  });

  return new Promise((resolve) => {
    server.listen(port, '127.0.0.1', () => {
      const actualPort = server.address().port;
      resolve({ server, port: actualPort, url: `http://127.0.0.1:${actualPort}` });
    });
  });
}

module.exports = { startUiServer };
