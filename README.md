# Relic Firewall — Proof-Carrying MCP Execution Firewall

[[https://github.com/Arna07Nandi/relic/actions/workflows/ci.yml/badge.svg]](https://github.com/Arna07Nandi/relic/actions/workflows/ci.yml)
[[https://img.shields.io/npm/v/relic-firewall.svg]](https://www.npmjs.com/package/relic-firewall)
[[https://img.shields.io/badge/License-MIT-black.svg]](https://github.com/Arna07Nandi/relic/blob/main/LICENSE)
[[./relic-demo.svg](https://github.com/Arna07Nandi/relic/blob/main/relic_demo.svg)]

Zero-dependency **Model Context Protocol (MCP) Wrapper, CLI, Local Console & SDK** that sits transparently in front of *any* AI agent (Claude Code, Cursor, Codex, Gemini, Ollama) and enforces integer-cent spend reservations, idempotency coalescing, OWASP tool-poisoning quarantine, symlink/SQL/Base64url defense, automatic Git rollback, and **Ed25519 cryptographically signed execution receipts** in `< 1 ms`.

## Quick Start (Zero Dependencies · Node >= 18)
```bash
# 1. Initialize Ed25519 keypair + .relic/relic.policy.json
npx relic-firewall init

# 2. Wrap ANY existing MCP server (zero code changes)
npx relic-firewall wrap -- npx -y @stripe/mcp

# 3. Guard any AI code-editing command with automatic Git rollback
npx relic-firewall guard --test "npm test" -- "node agent_edit.js"

# 4. Open the localhost live console & SSE receipt stream (127.0.0.1:4310)
npx relic-firewall ui

# 5. Cryptographically verify the entire Ed25519 hash chain
npx relic-firewall verify

Connect to Claude Code / Cursor (mcp.json)
JSON
{
  "mcpServers": {
    "stripe-guarded": {
      "command": "npx",
      "args": ["-y", "relic-firewall", "wrap", "--", "npx", "-y", "@stripe/mcp"]
    }
  }
}

Run Full Red-Team & Adversarial Test Suite (13/13)
Bash
npm test
License
MIT
