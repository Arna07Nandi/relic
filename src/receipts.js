'use strict';

const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const GENESIS_HASH = '0'.repeat(64);

function generateEd25519Keypair() {
  return crypto.generateKeyPairSync('ed25519', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' }
  });
}

function sha256Hex(str) {
  return crypto.createHash('sha256').update(str, 'utf8').digest('hex');
}

function canonicalPayload(receiptWithoutSig) {
  return JSON.stringify({
    seq: receiptWithoutSig.seq,
    ts: receiptWithoutSig.ts,
    prevHash: receiptWithoutSig.prevHash,
    policyHash: receiptWithoutSig.policyHash,
    idempotencyKey: receiptWithoutSig.idempotencyKey,
    tool: receiptWithoutSig.tool,
    argsHash: receiptWithoutSig.argsHash,
    costCents: receiptWithoutSig.costCents,
    verdict: receiptWithoutSig.verdict,
    rolledBack: receiptWithoutSig.rolledBack,
    violations: receiptWithoutSig.violations
  });
}

class AuditChain {
  constructor({ dir, privateKeyPem = null, publicKeyPem = null } = {}) {
    this.dir = dir || null;
    this.logPath = dir ? path.join(dir, 'audit.jsonl') : null;
    if (privateKeyPem && publicKeyPem) {
      this.privateKeyPem = privateKeyPem;
      this.publicKeyPem = publicKeyPem;
    } else {
      const kp = generateEd25519Keypair();
      this.privateKeyPem = kp.privateKey;
      this.publicKeyPem = kp.publicKey;
    }
    this.receipts = [];
    this.corruptLines = [];
    this._loadExisting();
  }

  _loadExisting() {
    if (!this.logPath || !fs.existsSync(this.logPath)) return;
    const lines = fs.readFileSync(this.logPath, 'utf8').split('\n').filter(Boolean);
    for (let i = 0; i < lines.length; i++) {
      try {
        this.receipts.push(JSON.parse(lines[i]));
      } catch (err) {
        this.corruptLines.push({ line: i + 1, error: err.message });
      }
    }
  }

  append({ policyHash, idempotencyKey, tool, args, costCents, verdict, rolledBack = false, violations = [] }) {
    const prev = this.receipts.length > 0 ? this.receipts[this.receipts.length - 1] : null;
    const body = {
      seq: prev ? prev.seq + 1 : 1,
      ts: new Date().toISOString(),
      prevHash: prev ? prev.entryHash : GENESIS_HASH,
      policyHash,
      idempotencyKey: String(idempotencyKey || ''),
      tool: String(tool || ''),
      argsHash: sha256Hex(JSON.stringify(args || {})),
      costCents: Number.isInteger(costCents) ? costCents : 0,
      verdict: String(verdict),
      rolledBack: Boolean(rolledBack),
      violations: violations.map(v => v.code || String(v))
    };
    const payloadStr = canonicalPayload(body);
    const entryHash = sha256Hex(payloadStr);
    const signature = crypto.sign(null, Buffer.from(entryHash, 'utf8'), this.privateKeyPem).toString('base64');
    const receipt = { ...body, entryHash, signature };

    this.receipts.push(receipt);
    if (this.logPath) {
      fs.mkdirSync(path.dirname(this.logPath), { recursive: true });
      fs.appendFileSync(this.logPath, JSON.stringify(receipt) + '\n', 'utf8');
    }
    return receipt;
  }

  static verify(receipts, publicKeyPem) {
    if (!Array.isArray(receipts)) return { ok: false, error: 'Receipts must be an array.' };
    let expectedPrev = GENESIS_HASH;
    for (let i = 0; i < receipts.length; i++) {
      const r = receipts[i];
      if (r.seq !== i + 1) return { ok: false, brokenAt: i + 1, error: `Sequence gap at #${i + 1}.` };
      if (r.prevHash !== expectedPrev) return { ok: false, brokenAt: r.seq, error: `Hash chain broken at seq #${r.seq}.` };
      const recomputed = sha256Hex(canonicalPayload(r));
      if (recomputed !== r.entryHash) return { ok: false, brokenAt: r.seq, error: `Payload tampering detected at seq #${r.seq}.` };
      const sigOk = crypto.verify(null, Buffer.from(r.entryHash, 'utf8'), publicKeyPem, Buffer.from(r.signature, 'base64'));
      if (!sigOk) return { ok: false, brokenAt: r.seq, error: `Invalid Ed25519 signature at seq #${r.seq}.` };
      expectedPrev = r.entryHash;
    }
    return { ok: true, count: receipts.length, headHash: expectedPrev };
  }
}

module.exports = { AuditChain, generateEd25519Keypair, GENESIS_HASH };
