---
name: aegispay-skill
description: Spend-policy guard and MCP server for Alipay AI Pay. Quotes, authorizes, and revokes Skill Pay, Agent Pay, and Vibe Pay intents with per-transaction and 24h caps, velocity limits, prompt-injection checks, idempotency, HITL confirmation, and HMAC-SHA256 receipts.
version: 1.0.0
display_name: AegisPay Skill / 智付盾
category: agent-payment-security
tracks:
  - Skill Pay
  - Agent Pay
  - Vibe Pay
alipay_aipay_compatible: true
mcp_server: node src/mcp-server.mjs
---

# AegisPay Skill / 智付盾

**Autonomous Agent Payment Skill & Spend-Policy Guard for Alipay AI Pay.**

智付盾（AegisPay Skill）是一款专为 **支付宝 AI 付（Alipay AI Pay）** 打造的智能体支付安全技能与消费风控网关，可作为标准 MCP Server 或 Agent Skill 无缝接入 `Skill Pay`、`Agent Pay` 与 `Vibe Pay` 应用链路。

## Core Capabilities

1. **Deterministic Spend-Cap Circuit Breakers (确定性消费熔断)**
   - Enforces per-transaction cap (`perTxCapCents`), rolling 24h cap (`dailyCapCents`), 60-second velocity limit (`maxTxPerMinute`), and merchant/category allowlists & denylists.
2. **Idempotent Payment-Intent Ledger (幂等防重与并发锁)**
   - Requires a non-empty `idempotencyKey` (a missing or blank key is rejected). A synchronous in-flight spend reservation plus a SHA-256 payload-bound ledger blocks concurrent double-charge and cap races (`ERR_DUPLICATE_INTENT`, `ERR_VALIDATION`).
3. **Real-Time Risk & Prompt-Injection Guard (实时风控与提示词注入拦截)**
   - Scans untrusted merchant descriptions/memos for prompt-injection attacks (EN/CN) and abnormal price spikes vs historical merchant medians (`ERR_PROMPT_INJECTION`, `ERR_PRICE_SPIKE`).
   - Routes medium/high-value or elevated-risk orders to an explicit **Human-in-the-Loop (HITL) Confirmation Gate** (`ERR_HIGH_RISK_CONFIRM_REQUIRED`).
4. **Signed Tamper-Evident Receipts (HMAC-SHA256 防篡改回执)**
   - Every settled sandbox/gateway payment produces a cryptographically signed receipt verifiable via `verifyReceipt`.
5. **Instant Kill-Switch (`revoke_agent_session`)**
   - Revokes compromised or runaway agent sessions in O(1) time (`ERR_SESSION_REVOKED`).

## Exposed MCP Tools

- `quote_and_audit_payment` — Dry-run risk + policy audit without moving funds.
- `authorize_agent_payment` — Execute policy-checked, idempotent payment with HITL gate.
- `check_spend_budget` — Inspect remaining 24h cap, velocity quota, and pending HITL items.
- `revoke_agent_session` — Emergency kill-switch for an agent session.
- `confirm_pending_payment` — Approve or reject a held HITL confirmation.
