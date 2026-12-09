'use strict';

const { DEFAULT_POLICY, computePolicyHash, evaluatePolicy, expandObfuscatedText, scanToolMetadata, checkWorkspaceSymlinkEscape } = require('./policy');
const { AuditChain, generateEd25519Keypair, GENESIS_HASH } = require('./receipts');
const { RelicFirewall } = require('./firewall');
const { startMcpStdioServer } = require('./mcp_server');
const { startTransparentMcpWrapper } = require('./mcp_wrapper');
const { runWithGitRollback } = require('./git_rollback');
const { startUiServer } = require('./ui_server');

module.exports = {
  RelicFirewall,
  AuditChain,
  generateEd25519Keypair,
  GENESIS_HASH,
  DEFAULT_POLICY,
  computePolicyHash,
  evaluatePolicy,
  expandObfuscatedText,
  scanToolMetadata,
  checkWorkspaceSymlinkEscape,
  startMcpStdioServer,
  startTransparentMcpWrapper,
  runWithGitRollback,
  startUiServer
};
