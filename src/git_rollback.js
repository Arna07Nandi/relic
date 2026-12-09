'use strict';

const { execFileSync } = require('child_process');

/**
 * Automatic Git Checkpoint & Rollback Guard (Feature 3 — 74% Demand Score)
 * Snapshots tracked + untracked state before an agent runs edits/commands.
 * If the post-command verification test fails, restores the exact clean Git tree
 * and records a signed ROLLED_BACK Ed25519 receipt.
 */
function runWithGitRollback({ repoDir, agentFn, verifyFn, firewall, idempotencyKey = `git_${Date.now()}` }) {
  const git = (args) => execFileSync('git', args, { cwd: repoDir, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();

  // 1. Capture exact pre-agent Git tree via git stash create / HEAD commit
  const headRef = git(['rev-parse', 'HEAD']);
  const dirtyBefore = git(['status', '--porcelain']);
  if (dirtyBefore) {
    git(['add', '-A']);
    git(['commit', '-m', 'relic: pre-agent safety checkpoint', '--no-verify']);
  }
  const safeRef = git(['rev-parse', 'HEAD']);

  let agentError = null;
  let verifyPassed = false;
  try {
    agentFn(repoDir);
    verifyPassed = Boolean(verifyFn(repoDir));
  } catch (err) {
    agentError = err.message;
    verifyPassed = false;
  }

  if (!verifyPassed) {
    // Auto-rollback to exact pre-agent safeRef & clean untracked garbage
    git(['reset', '--hard', safeRef]);
    git(['clean', '-fd']);
    const receipt = firewall.audit.append({
      policyHash: 'git_rollback_guard',
      idempotencyKey,
      tool: 'git_guard',
      args: { repoDir, restoredRef: safeRef, agentError },
      costCents: 0,
      verdict: 'ROLLED_BACK',
      rolledBack: true,
      violations: [{ code: agentError ? 'AGENT_EXEC_ERROR' : 'POST_TEST_FAILED' }]
    });
    return { ok: false, rolledBack: true, restoredRef: safeRef, headBefore: headRef, receipt };
  }

  const receipt = firewall.audit.append({
    policyHash: 'git_rollback_guard',
    idempotencyKey,
    tool: 'git_guard',
    args: { repoDir, safeRef },
    costCents: 0,
    verdict: 'ALLOWED',
    rolledBack: false,
    violations: []
  });
  return { ok: true, rolledBack: false, safeRef, receipt };
}

module.exports = { runWithGitRollback };
