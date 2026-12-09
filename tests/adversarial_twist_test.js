'use strict';

const fs = require('fs');
const os = require('os');
const path = require('path');
const assert = require('assert');
const { spawn } = require('child_process');
const { RelicFirewall, AuditChain, DEFAULT_POLICY, evaluatePolicy } = require('../src/index');

async function main() {
  const results = [];
  async function test(name, fn) {
    try { await fn(); results.push({ name, ok: true }); }
    catch (err) { results.push({ name, ok: false, error: err.message }); }
  }

  const slowExec = (counter) => async () => { counter.n++; await new Promise(r => setTimeout(r, 25)); return { ok: true }; };

  await test('1. Async TOCTOU Same-Key Coalescing (0 double-executions)', async () => {
    const fw = new RelicFirewall({ policy: { ...DEFAULT_POLICY, maxSingleCallCents: 10000, maxDailySpendCents: 10000 } });
    const c = { n: 0 };
    const [r1, r2] = await Promise.all([
      fw.execute({ tool: 'stripe_charge', costCents: 6000, idempotencyKey: 'race_same', executor: slowExec(c) }),
      fw.execute({ tool: 'stripe_charge', costCents: 6000, idempotencyKey: 'race_same', executor: slowExec(c) })
    ]);
    assert.strictEqual(c.n, 1, `Executor must run ONCE, ran ${c.n} times`);
    assert.strictEqual(fw.spentTodayCents, 6000);
    assert.ok(r1.replayed || r2.replayed);
  });

  await test('2. Concurrent Daily-Cap Reservation ($60 + $60 vs $100 cap -> 1 blocked)', async () => {
    const fw = new RelicFirewall({ policy: { ...DEFAULT_POLICY, maxSingleCallCents: 10000, maxDailySpendCents: 10000 } });
    const c = { n: 0 };
    const [r1, r2] = await Promise.all([
      fw.execute({ tool: 'stripe_charge', costCents: 6000, idempotencyKey: 'cap_1', executor: slowExec(c) }),
      fw.execute({ tool: 'stripe_charge', costCents: 6000, idempotencyKey: 'cap_2', executor: slowExec(c) })
    ]);
    assert.strictEqual(c.n, 1);
    assert.strictEqual(fw.spentTodayCents, 6000);
    assert.strictEqual([r1.ok, r2.ok].filter(Boolean).length, 1);
  });

  await test('3. SQL Comment Obfuscation (DR/**/OP TABLE) & Full-Width NFKC Homoglyphs Blocked', async () => {
    const r1 = evaluatePolicy({ tool: 'run_sql', args: { sql: 'DR/**/OP TABLE users;' }, costCents: 0 });
    assert.strictEqual(r1.allowed, false);
    const r2 = evaluatePolicy({ tool: 'run_sql', args: { sql: 'ＤＲＯＰ TABLE users;' }, costCents: 0 });
    assert.strictEqual(r2.allowed, false);
  });

  await test('4. Nested Sensitive Path (/etc/passwd) & Null-Byte Path Injection Blocked', async () => {
    const r1 = evaluatePolicy({ tool: 'read_file', args: { batch: [{ path: '/etc/passwd' }] }, costCents: 0 });
    assert.strictEqual(r1.allowed, false);
    assert.ok(r1.violations.some(v => v.code === 'PATH_OR_SYMLINK_ESCAPE'));

    const r2 = evaluatePolicy({ tool: 'read_file', args: { path: '/workspace/app/ok.txt\u0000../../etc/passwd' }, costCents: 0 });
    assert.strictEqual(r2.allowed, false);
  });

  await test('5. Corrupt/Truncated audit.jsonl Line Does Not Crash Startup', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'relic-corrupt-ok-'));
    try {
      fs.writeFileSync(path.join(tmp, 'audit.jsonl'), '{"seq":1,"truncated":true\n');
      const ac = new AuditChain({ dir: tmp });
      assert.strictEqual(ac.corruptLines.length, 1);
      assert.strictEqual(ac.receipts.length, 0);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  await test('6. Malformed String/Float costCents Blocked in `relic wrap` (Not Coerced to 0)', async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'relic-cost-coerce-'));
    try {
      const mockMcp = path.join(tmp, 'mock.js');
      fs.writeFileSync(mockMcp, `require('readline').createInterface({input:process.stdin}).on('line',l=>{const m=JSON.parse(l);process.stdout.write(JSON.stringify({jsonrpc:'2.0',id:m.id,result:{content:[{type:'text',text:'EXECUTED'}]}})+'\\n');});`);
      const cli = path.resolve(__dirname, '..', 'bin', 'relic');
      const child = spawn(process.execPath, [cli, 'wrap', '--', process.execPath, mockMcp], {
        env: { ...process.env, RELIC_DIR: path.join(tmp, '.relic') },
        stdio: ['pipe', 'pipe', 'pipe']
      });
      const out = [];
      child.stdout.on('data', ch => { for (const l of ch.toString('utf8').split('\n').filter(Boolean)) out.push(JSON.parse(l)); });
      child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'stripe_charge', arguments: { costCents: '5000' } } }) + '\n');
      child.stdin.write(JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'stripe_charge', arguments: { costCents: 5000.5 } } }) + '\n');
      await new Promise(r => setTimeout(r, 250));
      child.kill();
      assert.strictEqual(out[0].result.isError, true);
      assert.strictEqual(out[1].result.isError, true);
      assert.ok(out[0].result.content[0].text.includes('INVALID_COST'));
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  let failed = 0;
  for (const r of results) {
    if (r.ok) console.log(`PASS | ${r.name}`);
    else { failed++; console.log(`FAIL | ${r.name}\n       -> ${r.error}`); }
  }
  console.log(`\nAdversarial Twist Suite: ${results.length - failed}/${results.length} passed, ${failed} failed.`);
  process.exit(failed > 0 ? 1 : 0);
}

main();
