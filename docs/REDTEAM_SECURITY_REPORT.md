# AegisPay 智能体消费护栏 — Security & Financial-Architect Hardening Report

## Summary

AegisPay 智能体消费护栏 (`v1.3.0`) has undergone three independent security & financial-architect hardening passes covering **110/110 automated tests** (`node --test tests/*.test.mjs`, 6 suites, 0 external runtime dependencies, Node 18/20/24; live-measured L1+L2 evaluation latency `p50: 0.014 ms / p95: 0.024 ms / p99: 0.044 ms` across 1,000 audits).

- **Pass 1 (Red-Team Security Hardening — 18 adversarial regressions in `tests/redteam-adversarial.test.mjs`)**:
  - Out-of-band 6-digit HITL approval challenge (3-try lock, 10-min TTL, dedupe, open-hold cap 20), strict boolean `approved` validation.
  - Canonical input normalization (NFKC + invisible/bidi strip) across denylist, allowlist, kill-switch session IDs, merchant price baselines, and prompt-injection scans.
  - Mandatory Alipay platform RSA2 response signature verification over raw JSON node bytes plus `out_trade_no` / `total_amount` request binding; honest `AWAITING_BUYER_PAYMENT` state for `alipay.trade.precreate`.
  - Loopback operator console CSRF, cross-origin, DNS-rebinding (`Host`), CSP, and stored-XSS hardening.
  - Robust stdio MCP entrypoint supporting spaces/CJK install paths and server-side schema validation.

- **Pass 2 (Financial-Architect Hardening — 11 architectural regressions in `tests/architect-hardening.test.mjs`)**:
  1. **Physical Control-Plane / Data-Plane Isolation**: Removed `confirm_pending_payment` from the default untrusted LLM MCP surface (`MCP_AGENT_TOOLS` exposes strictly 4 tools). Any attempt by a compromised LLM to call `confirm_pending_payment` fails closed with `ERR_CONTROL_PLANE_ISOLATED` and logs a `CONTROL_PLANE_VIOLATION` audit event. Added dedicated Human Control Plane Operator CLI (`src/operator-cli.mjs`) and HMAC-SHA256 out-of-band confirmation tokens (`oobToken = oob_v1_<32-hex>`).
  2. **Durable Cross-Restart State Persistence (`src/storage.mjs`)**: Added zero-dependency atomic disk persistence (unique temp file + `fsyncSync` + POSIX `renameSync`, owner-only `0600` permissions) for 24h rolling spend history, idempotency ledger, revoked sessions, pending HITL confirmations, merchant price baselines, and persistent sandbox signing secret. Corrupt snapshots fail closed (`ERR_STORAGE_CORRUPT`).
  3. **Tamper-Evident SHA-256 Hash-Chained Audit Ledger (`src/audit-ledger.mjs`)**: Append-only JSONL audit log where every record carries monotonic `seq`, `prevHash`, and canonical SHA-256 `entryHash`.
  4. **Honest L1 Deterministic vs L2 Heuristic Framing**: Separated L1 Deterministic Financial Invariants (`src/policy-engine.mjs`, assuming a 100% compromised LLM) from L2 Heuristic Risk Radar (`src/risk-guard.mjs`, supporting `injectionAction: "BLOCK" | "ESCALATE_HITL"`).

- **Pass 3 (Finals Adversarial Payment-Firewall Upgrade — 33 adversarial regressions in `tests/finals-security-suite.test.mjs`)**:
  1. **Expanded Prompt-Injection, Spoofing & Encoding Evasion Defense (`src/risk-guard.mjs`)**: Added EN/CN merchant/recipient & amount spoofing patterns, EN/CN HITL-bypass patterns, safe Base64 and URL-percent payload decoding, and Unicode Bidi-override + dense zero-width obfuscation detection, verified with zero false positives on benign bilingual orders.
  2. **L1 Rolling-Window Split-Transaction Smurfing Breaker + L2 Smurfing Escalation (`src/policy-engine.mjs`, `src/risk-guard.mjs`)**: Blocks slow-drip structured splits (e.g., `6 × ¥90` spaced 65s apart evading both ¥100 HITL and 60s velocity caps) with `ERR_SMURFING_DETECTED` across merchant or cross-merchant session scopes, with synchronous parallel reservation and durable cross-restart persistence.
  3. **One-Time Cryptographic Nonce & Freshness-Window Replay Protection (`src/policy-engine.mjs`, `src/aegispay.mjs`)**: Rejects cross-idempotency-key `requestNonce` replays (`ERR_NONCE_REPLAY`) persisted across restarts, enforces `requestTimestampMs` skew bounds (`ERR_REQUEST_EXPIRED`), and supports opt-in `requireNonce: true`.
  4. **Precision Rounding, Currency & Prototype-Pollution Hardening (`src/normalize.mjs`, `src/aegispay.mjs`, `src/mcp-server.mjs`, `src/server.mjs`)**: Rejects floats (`0.1+0.2`), scientific/hex/signed/underscore strings, integer overflows, `BigInt`, `valueOf()` coercion traps, non-CNY / look-alike currencies, `amountYuan`/`amount` field smuggling, and recursive `__proto__`/`constructor`/`prototype` keys (`ERR_PROTOTYPE_POLLUTION`).
  5. **HITL Revocation Cascade & Non-Replay Binding (`src/aegispay.mjs`)**: `revokeAgentSession` immediately cancels all `PENDING` HITL confirmations for the revoked session (`REVOKED_SESSION`) without disturbing innocent sessions; `oobToken` binds `APPROVE + confirmationId + payloadHash + sessionId + merchantId + amountCents + expiresAtMs + approvalCode` and cannot be transferred or replayed.
  6. **Audit-Chain Tail-Truncation & History-Fork Detection (`src/audit-ledger.mjs`, `src/server.mjs`, `src/operator-cli.mjs`)**: Added duplicate entry ID checks (`ERR_LEDGER_DUPLICATE_ID`) and HMAC-SHA256 signed ledger checkpoints (`signLedgerCheckpoint` / `verifyLedgerCheckpoint`, `GET /api/audit/checkpoint`, `npm run operator -- verify-ledger`) that cryptographically catch tail truncation (`ERR_LEDGER_TAIL_TRUNCATED`) and genesis history rewrites (`ERR_LEDGER_ANCHOR_MISMATCH`).

## Verified Suite Breakdown (`npm test` -> 110/110 PASS)

| Test Suite | File | Cases | Focus |
|---|---|---:|---|
| Core Policy & Risk | `tests/policy-and-risk.test.mjs` | 31 | Spend caps, 60s velocity, allowlist/denylist, idempotency, concurrency reservations, receipts |
| Alipay RSA2 Adapter | `tests/alipay-adapter-rsa2.test.mjs` | 10 | RSA2 signing/verification (mocked `fetch`), precreate/pay validation, error paths |
| MCP & HTTP Console | `tests/mcp-and-server.test.mjs` | 7 | 4-tool isolated MCP surface, opt-in relay, HTTP API, receipt & audit-chain verification |
| Red-Team Adversarial (Pass 1) | `tests/redteam-adversarial.test.mjs` | 18 | HITL self-approval, type confusion, Unicode bypass, XSS/CSRF/DNS rebinding, forged gateway |
| Architect Hardening (Pass 2) | `tests/architect-hardening.test.mjs` | 11 | Control-plane isolation, OOB token binding, multi-process E2E, cross-restart caps/idempotency, hash-chain tamper detection, p99 latency |
| Finals Adversarial Suite (Pass 3) | `tests/finals-security-suite.test.mjs` | 33 | Merchant/amount spoofing, Base64/URL/Bidi evasion, split-smurfing windows, replay nonces/timestamps, precision/prototype pollution, HITL revocation cascade, audit checkpoint tail-truncation & fork detection |
| **Total** | `node --test tests/*.test.mjs` | **110** | **100% PASS, 0 external dependencies, p99 = 0.044 ms** |
