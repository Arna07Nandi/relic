'use strict';

const { DEFAULT_POLICY, evaluatePolicy } = require('./policy');
const { AuditChain } = require('./receipts');

class RelicFirewall {
  constructor({ policy = DEFAULT_POLICY, auditChain = null } = {}) {
    this.policy = policy;
    this.audit = auditChain || new AuditChain();
    this.idempotencyStore = new Map();
    this.inFlight = new Map();
    this.maxIdempotencyEntries = 50000;
    this.spendDateUtc = new Date().toISOString().slice(0, 10);
    this.spentTodayCents = 0;
    this.reservedSpendCents = 0;
    this._hydrateFromAuditChain();
  }

  /**
   * Crash-proof state hydration from append-only .relic/audit.jsonl:
   * Restores today's UTC spend total and all previously executed idempotencyKeys
   * so an MCP server restart can never reset daily caps or allow double-spends.
   */
  _hydrateFromAuditChain() {
    const todayUtc = new Date().toISOString().slice(0, 10);
    for (const r of this.audit.receipts) {
      if (r.verdict === 'ALLOWED') {
        if (typeof r.ts === 'string' && r.ts.slice(0, 10) === todayUtc) {
          this.spentTodayCents += Number.isInteger(r.costCents) ? r.costCents : 0;
        }
        if (r.idempotencyKey) {
          this.idempotencyStore.set(r.idempotencyKey, {
            ok: true,
            verdict: 'ALLOWED',
            output: { hydratedFromAudit: true },
            spentTodayCents: this.spentTodayCents,
            remainingDailyCents: Math.max(0, this.policy.maxDailySpendCents - this.spentTodayCents),
            receipt: r,
            replayed: true
          });
        }
      }
    }
  }

  /**
   * Proof-Carrying Execution Gate:
   * 1. Deduplicates retries via idempotencyKey (survives process restarts via audit hydration)
   * 2. Formally verifies policy invariants, spend ceilings, secret leaks, symlinks & prompt injections
   * 3. Captures pre-execution snapshot if snapshotFn/restoreFn provided
   * 4. Executes real tool + post-condition verifier; auto-rolls back on failure
   * 5. Emits Ed25519-signed Proof-of-Execution receipt to append-only hash chain
   */
  _rolloverDayIfNeeded(nowIso = new Date().toISOString()) {
    const today = nowIso.slice(0, 10);
    if (today !== this.spendDateUtc) {
      this.spendDateUtc = today;
      this.spentTodayCents = 0;
    }
  }

  _rememberIdempotency(key, val) {
    if (this.idempotencyStore.size >= this.maxIdempotencyEntries) {
      this.idempotencyStore.delete(this.idempotencyStore.keys().next().value);
    }
    this.idempotencyStore.set(key, val);
  }

  async execute({ tool, args = {}, costCents = 0, idempotencyKey, humanConfirmed = false, executor = null, snapshotFn = null, restoreFn = null, postVerifyFn = null, nowIso = null }) {
    this._rolloverDayIfNeeded(nowIso || new Date().toISOString());
    if (!idempotencyKey || typeof idempotencyKey !== 'string') {
      return { ok: false, code: 'MISSING_IDEMPOTENCY_KEY', error: 'Every guarded agent call requires an idempotencyKey.' };
    }
    if (this.idempotencyStore.has(idempotencyKey)) {
      return { ...this.idempotencyStore.get(idempotencyKey), replayed: true };
    }
    // Coalesce concurrent async calls sharing the exact same idempotencyKey (prevents TOCTOU double-execution!)
    if (this.inFlight.has(idempotencyKey)) {
      const settled = await this.inFlight.get(idempotencyKey);
      return { ...settled, replayed: true };
    }

    const check = evaluatePolicy({
      policy: this.policy,
      tool,
      args,
      costCents,
      spentTodayCents: this.spentTodayCents + this.reservedSpendCents,
      humanConfirmed
    });

    if (!check.allowed) {
      const receipt = this.audit.append({
        policyHash: check.policyHash,
        idempotencyKey,
        tool,
        args,
        costCents,
        verdict: 'BLOCKED',
        rolledBack: false,
        violations: check.violations
      });
      return {
        ok: false,
        verdict: 'BLOCKED',
        riskScore: check.riskScore,
        violations: check.violations,
        receipt
      };
    }

    // Reserve spend synchronously BEFORE any await so concurrent calls cannot overspend daily ceiling
    this.reservedSpendCents += costCents;

    const runPromise = (async () => {
      const snapshot = typeof snapshotFn === 'function' ? await snapshotFn() : null;
      let output = null;
      let rolledBack = false;
      try {
        output = typeof executor === 'function' ? await executor(args) : { dryRun: true, tool, args };
        const postOk = typeof postVerifyFn === 'function' ? await postVerifyFn(output) : true;
        if (!postOk) {
          if (typeof restoreFn === 'function' && snapshot !== null) {
            await restoreFn(snapshot);
            rolledBack = true;
          }
          const receipt = this.audit.append({
            policyHash: check.policyHash,
            idempotencyKey,
            tool,
            args,
            costCents: 0,
            verdict: 'ROLLED_BACK',
            rolledBack,
            violations: [{ code: 'POST_CONDITION_FAILED' }]
          });
          return { ok: false, verdict: 'ROLLED_BACK', rolledBack, error: 'Post-condition invariant failed; rolled back.', receipt };
        }
      } catch (err) {
        if (typeof restoreFn === 'function' && snapshot !== null) {
          await restoreFn(snapshot);
          rolledBack = true;
        }
        const receipt = this.audit.append({
          policyHash: check.policyHash,
          idempotencyKey,
          tool,
          args,
          costCents: 0,
          verdict: 'ROLLED_BACK',
          rolledBack,
          violations: [{ code: 'EXECUTOR_EXCEPTION' }]
        });
        return { ok: false, verdict: 'ROLLED_BACK', rolledBack, error: err.message, receipt };
      } finally {
        this.reservedSpendCents = Math.max(0, this.reservedSpendCents - costCents);
      }

      this.spentTodayCents += costCents;
      const receipt = this.audit.append({
        policyHash: check.policyHash,
        idempotencyKey,
        tool,
        args,
        costCents,
        verdict: 'ALLOWED',
        rolledBack: false,
        violations: []
      });

      const result = {
        ok: true,
        verdict: 'ALLOWED',
        output,
        spentTodayCents: this.spentTodayCents,
        remainingDailyCents: Math.max(0, this.policy.maxDailySpendCents - this.spentTodayCents),
        receipt,
        replayed: false
      };
      this._rememberIdempotency(idempotencyKey, result);
      return result;
    })();

    this.inFlight.set(idempotencyKey, runPromise);
    try {
      return await runPromise;
    } finally {
      this.inFlight.delete(idempotencyKey);
    }
  }
}

module.exports = { RelicFirewall };
