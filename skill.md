---
name: aegispay-skill
description: Spend-policy guard, split-smurfing & replay-nonce breaker, out-of-band HITL control plane, durable cross-restart ledger, and SHA-256 hash-chained audit MCP server for Alipay AI Pay. Enforces L1 deterministic financial invariants assuming a compromised LLM, physically isolates human approval off the untrusted MCP surface, verifies HMAC-SHA256 receipts, signed ledger checkpoints, and RSA2 Alipay gateway responses.
version: 1.4.0
display_name: AegisPay 智能体消费护栏
category: agent-payment-security
tracks:
  - Skill Pay
  - Agent Pay
  - Vibe Pay
alipay_aipay_compatible: true
skillpay_product_id: P0806000215882845
runtime: node>=18
dependencies: none
mcp_server: node src/mcp-server.mjs
operator_cli: node src/operator-cli.mjs
http_console: node src/server.mjs
test: npm test
---

# AegisPay 智能体消费护栏

**Autonomous Agent Payment Skill, Out-of-Band HITL Control Plane & Spend-Policy Guard for Alipay AI Pay.**

AegisPay 智能体消费护栏是一款专为 **支付宝 AI 付（Alipay AI Pay）** 打造的智能体支付安全技能与消费风控网关，已在支付宝 SkillPay 正式上线生效（商品编号 `P0806000215882845` · `paymentVerified=PASSED`），可作为标准 MCP Server 或 Agent Skill 无缝接入 `Skill Pay`、`Agent Pay` 与 `Vibe Pay` 应用链路。

## Install & Run (zero dependencies)

```bash
unzip aegispay-skill.zip -d aegispay-skill && cd aegispay-skill
npm test                                       # 148/148 offline tests, no network, no keys
npm run mcp                                    # Untrusted Agent Plane stdio MCP (4 tools, durable state)
npm run operator -- list                       # Human Control Plane CLI (OOB approval & ledger verify)
npm run operator -- verify-ledger              # Verify SHA-256 hash-chained audit log + signed checkpoint
npm start                                      # Local operator console at http://127.0.0.1:4280
```

MCP host config (Claude Desktop / Cursor / OpenClaw-style `mcpServers` block):

```json
{
  "mcpServers": {
    "aegispay": {
      "command": "node",
      "args": ["/absolute/path/to/aegispay-skill/src/mcp-server.mjs"],
      "env": {
        "AEGISPAY_STATE_PATH": "/absolute/path/to/.aegispay/state.json"
      }
    }
  }
}
```

The default mode is an offline deterministic sandbox. Live Alipay mode is opt-in via environment only:
`ALIPAY_SANDBOX_MODE=false`, `ALIPAY_APP_ID`, `ALIPAY_PRIVATE_KEY` (app private key, request RSA2 signing),
`ALIPAY_PUBLIC_KEY` (Alipay platform public key, response RSA2 verification — required, fail-closed),
optional `ALIPAY_GATEWAY_URL` (https only), optional `AEGISPAY_SIGNING_SECRET` (receipt HMAC key),
optional `AEGISPAY_STATE_PATH` (atomic disk snapshot path, defaults to `~/.aegispay/state.json` for CLI/MCP).

## Core Capabilities

1. **L1 Deterministic Financial Invariants (`src/policy-engine.mjs` + `src/normalize.mjs`)**
   - Assumes the LLM is **100% compromised**. Enforces strict integer fen (`CNY` only), prototype-pollution blocking (`ERR_PROTOTYPE_POLLUTION`), per-transaction cap (`perTxCapCents`), rolling 24h cap (`dailyCapCents`), 60-second velocity circuit breaker (`maxTxPerMinute`), **5-minute rolling split-smurfing breaker (`ERR_SMURFING_DETECTED`, merchant or session scope)**, canonical NFKC allowlist/denylist, synchronous spend reservation, SHA-256 idempotency ledger, **one-time `requestNonce` & freshness window replay guard (`ERR_NONCE_REPLAY` / `ERR_REQUEST_EXPIRED`)**, and O(1) session kill-switch (`ERR_SESSION_REVOKED`).
2. **Physical Control-Plane / Data-Plane Isolation (`src/mcp-server.mjs` + `src/operator-cli.mjs`)**
   - `confirm_pending_payment` is **removed from the default untrusted MCP tool surface** (`ERR_CONTROL_PLANE_ISOLATED`). High-risk holds issue an HMAC-SHA256 out-of-band token (`oobToken`) bound to `APPROVE + confirmationId + payloadHash + sessionId + merchantId + amountCents + expiresAtMs + approvalCode` and delivered strictly to the Human Control Plane. Revoking an agent session immediately cancels all pending HITL holds for that session.
3. **Durable Cross-Restart Persistence (`src/storage.mjs`)**
   - Atomically persists 24h rolling spend history, 5-minute smurfing history, idempotency keys, burned nonces, revoked sessions, pending HITL holds, merchant baselines, and sandbox signing secret via temp-file + `fsyncSync` + POSIX `renameSync` (`0600`).
4. **Tamper-Evident SHA-256 Hash-Chained Audit Ledger & Signed Checkpoints (`src/audit-ledger.mjs`)**
   - Append-only JSONL ledger with monotonic `seq`, `prevHash`, and SHA-256 `entryHash`, plus HMAC-SHA256 signed head checkpoints (`signLedgerCheckpoint` / `verifyLedgerCheckpoint`) that detect in-place edits, reordering, duplicate IDs, deletions, tail truncation, and history forks.
5. **L2 Heuristic Risk Radar (`src/risk-guard.mjs`)**
   - Defense-in-depth signal scanning untrusted merchant payloads for EN/CN prompt-injection overrides, merchant/amount spoofing, HITL bypass directives, Base64/URL encoded payloads, Unicode Bidi-override & zero-width obfuscation, price spikes vs historical merchant medians, and L2 split-smurfing escalation (`injectionAction: "BLOCK" | "ESCALATE_HITL"`).
6. **Alipay OpenAPI RSA2 Dual-Rail Adapter (`src/alipay-adapter.mjs`)**
   - Low-risk micro-pay rail aligns with Alipay Agreement Withholding (deterministic sandbox in evaluation); high-risk rail triggers `alipay.trade.precreate` (`AWAITING_BUYER_PAYMENT`) as an Alipay-native physical HITL gate with mandatory platform RSA2 response verification and `out_trade_no`/`total_amount` binding.

## Exposed MCP Tools (Default Agent Plane — 4 Tools)

- `quote_and_audit_payment` — Dry-run L1 policy + L2 heuristic risk audit without moving funds or burning nonces.
- `authorize_agent_payment` — Execute policy-checked, idempotent payment with optional `requestNonce`/`requestTimestampMs` and out-of-band HITL gate. Required: `merchantId`, `amountCents` (integer fen), `idempotencyKey`.
- `check_spend_budget` — Inspect remaining 24h cap, velocity quota, and pending HITL items (never exposes `oobToken` or `approvalCode`).
- `revoke_agent_session` — Emergency kill-switch for an agent session (persisted across restarts and cancels pending holds for that session).

Human approvals execute out-of-band via `npm run operator -- approve <confirmationId> --token <oobToken>` or the localhost Operator Console (`http://127.0.0.1:4280`). Arguments are validated server-side against each `inputSchema`; undeclared keys (e.g., spoofed `_hitlApproved`) are dropped and prototype-pollution keys fail closed before reaching the engine.
