---
name: aegispay-skill
description: Spend-policy guard and MCP server for Alipay AI Pay. Quotes, authorizes, and revokes Skill Pay, Agent Pay, and Vibe Pay intents with per-transaction and 24h caps, velocity limits, prompt-injection checks, idempotency, out-of-band HITL confirmation the agent cannot self-approve, HMAC-SHA256 receipts, and RSA2-verified Alipay gateway responses.
version: 1.1.0
display_name: AegisPay Skill / 智付盾
category: agent-payment-security
tracks:
  - Skill Pay
  - Agent Pay
  - Vibe Pay
alipay_aipay_compatible: true
runtime: node>=18
dependencies: none
mcp_server: node src/mcp-server.mjs
http_console: node src/server.mjs
test: npm test
---

# AegisPay Skill / 智付盾

**Autonomous Agent Payment Skill & Spend-Policy Guard for Alipay AI Pay.**

智付盾（AegisPay Skill）是一款专为 **支付宝 AI 付（Alipay AI Pay）** 打造的智能体支付安全技能与消费风控网关，可作为标准 MCP Server 或 Agent Skill 无缝接入 `Skill Pay`、`Agent Pay` 与 `Vibe Pay` 应用链路。

## Install & Run (zero dependencies)

```bash
unzip aegispay-skill.zip -d aegispay-skill && cd aegispay-skill
npm test                 # 66/66 offline tests, no network, no keys
npm run mcp              # stdio MCP server (JSON-RPC 2.0, one message per line)
npm start                # local operator console at http://127.0.0.1:4280
```

MCP host config (Claude Desktop / Cursor / OpenClaw-style `mcpServers` block):

```json
{
  "mcpServers": {
    "aegispay": { "command": "node", "args": ["/absolute/path/to/aegispay-skill/src/mcp-server.mjs"] }
  }
}
```

The default mode is an offline deterministic sandbox. Live Alipay mode is opt-in via environment only:
`ALIPAY_SANDBOX_MODE=false`, `ALIPAY_APP_ID`, `ALIPAY_PRIVATE_KEY` (app private key, request RSA2 signing),
`ALIPAY_PUBLIC_KEY` (Alipay platform public key, response RSA2 verification — required, fail-closed),
optional `ALIPAY_GATEWAY_URL` (https only), optional `AEGISPAY_SIGNING_SECRET` (receipt HMAC key).

## Core Capabilities

1. **Deterministic Spend-Cap Circuit Breakers (确定性消费熔断)**
   - Enforces per-transaction cap (`perTxCapCents`), rolling 24h cap (`dailyCapCents`), 60-second velocity limit (`maxTxPerMinute`), and merchant/category allowlists & denylists.
   - All gating comparisons run on canonical input (NFKC fold, zero-width/bidi chars stripped, lowercase). Amounts must be safe positive integers in CNY fen; non-CNY currencies are rejected.
2. **Idempotent Payment-Intent Ledger (幂等防重与并发锁)**
   - Requires a non-empty `idempotencyKey`. A synchronous in-flight spend reservation plus a SHA-256 payload-bound ledger blocks concurrent double-charge and cap races (`ERR_DUPLICATE_INTENT`, `ERR_VALIDATION`).
3. **Real-Time Risk & Prompt-Injection Guard (实时风控与提示词注入拦截)**
   - Scans untrusted merchant names, categories, descriptions, and memos for EN/CN prompt injection (including zero-width and fullwidth obfuscation) and abnormal price spikes vs historical merchant medians (`ERR_PROMPT_INJECTION`, `ERR_PRICE_SPIKE`).
4. **Out-of-Band Human-in-the-Loop Gate (带外人工二次确认)**
   - Medium/high-value or elevated-risk orders return `PENDING_CONFIRMATION`. A 6-digit one-time `approvalCode` goes only to the human operator (MCP server stderr / host callback), never into a tool response. Over MCP, approval requires that code; 3 wrong codes lock the hold; holds expire after 10 minutes; duplicate holds are deduped and open holds are capped (`ERR_HITL_APPROVAL_CODE_INVALID`, `ERR_HITL_EXPIRED`, `ERR_TOO_MANY_PENDING`).
5. **Signed Tamper-Evident Receipts (HMAC-SHA256 防篡改回执)**
   - Sorted-key canonical JSON with domain separation; `verifyReceipt` returns `valid` plus `ledgerMatch` (this engine actually settled it). Receipts carry `tradeStatus`; a precreate QR is `AWAITING_BUYER_PAYMENT`, never reported as settled.
6. **Alipay OpenAPI RSA2 (支付宝 RSA2 签名与验签)**
   - Requests are RSA2-signed; live responses are accepted only if the RSA2 `sign` verifies over the raw response node and `out_trade_no` / `total_amount` match the request (`ERR_GATEWAY_SIGNATURE`).
7. **Instant Kill-Switch (`revoke_agent_session`)**
   - Revokes compromised or runaway agent sessions in O(1) time; case/whitespace/Unicode variants stay revoked (`ERR_SESSION_REVOKED`).

## Exposed MCP Tools

- `quote_and_audit_payment` — Dry-run risk + policy audit without moving funds.
- `authorize_agent_payment` — Execute policy-checked, idempotent payment with HITL gate. Required: `merchantId`, `amountCents` (integer fen), `idempotencyKey`.
- `check_spend_budget` — Inspect remaining 24h cap, velocity quota, and pending HITL items (no approval codes).
- `revoke_agent_session` — Emergency kill-switch for an agent session.
- `confirm_pending_payment` — Reject a held confirmation, or approve it with the human's `approvalCode`. Agents must ask the human for the code and never guess it.

Arguments are type-checked server-side against each `inputSchema`; undeclared keys (for example a spoofed `_hitlApproved`) are dropped before reaching the engine.
