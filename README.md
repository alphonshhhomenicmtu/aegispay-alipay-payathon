# AegisPay · 智能体消费护栏

**Deterministic Spend-Policy Guard, Out-of-Band HITL Control Plane & MCP Server for Alipay AI Pay (PAYATHON 2026)**

> **60 秒看懂 AegisPay 智能体消费护栏**：假设 AI Agent（LLM）已被 **100% 提示词注入攻破**，AegisPay 依然通过 **L1 确定性金融护栏（单笔/24h 限额 + 5 分钟反拆分窗口 + Nonce 防重放）+ 控制面/数据面物理隔离 + 跨重启原子持久化账本 + 带签名检查点的 SHA-256 哈希链审计日志**，确保智能体在数学上无法越权扣款、无法化整为零拆分套利、无法自审批大额订单、无法通过重启 MCP 进程重置限额。

- **支付宝 SkillPay 官方实单核验**：商品编号 **`P0806000215882845`** ｜ 审核状态 **`EFFECTIVE（已生效）`** ｜ 真实 ¥0.01 闭环 **`paymentVerified=PASSED`**
- **在线交互演练主入口（9 大实景攻防 + 哈希链篡改验真）**：https://alphonshhhomenicmtu.github.io/aegispay-alipay-payathon/
- **7 场景浏览器裁决沙盘**：https://alphonshhhomenicmtu.github.io/aegispay-alipay-payathon/demo-sandbox.html
- **决赛路演 Deck（10 页 PDF）**：[`docs/aegispay-finals-deck-2026.pdf`](docs/aegispay-finals-deck-2026.pdf)
- **评委终审问答与合规速查卡**：[`docs/JUDGE_QA_AND_COMPLIANCE_CARD.md`](docs/JUDGE_QA_AND_COMPLIANCE_CARD.md)
- **2 分钟 1080p 演示视频**：[`docs/aegispay-demo-2min-1080p.mp4`](docs/aegispay-demo-2min-1080p.mp4)

> **实测工程基线（v1.4.0 Finals Hardened）**: `Policy + Risk eval p50: 0.007 ms / p95: 0.016 ms / p99: 0.053 ms` (1,000 audits) | `2 KB 对抗载荷全量反混淆扫描 p99: 0.30 ms` | `0 external dependencies` (Node 18/20/24) | **148/148 automated tests PASS** (`npm test`, 7 suites) | `SHA-256 hash-chained audit ledger + HMAC signed checkpoint` | `Atomic cross-restart disk persistence`

---

## 真实业务闭环（30 秒故事）

用户的 Agent 接入 AegisPay Skill 自动采购 **100 次 Qwen API 额度**：
1. **正常小额消费（¥12.00）**：命中商户白名单、低于单笔与 24h 限额、未触及 5 分钟反拆分窗口、符合历史中位数基线 -> **L1 自动放行**，写入原子持久化账本、签发 HMAC-SHA256 回执并追加至 SHA-256 哈希链日志。
2. **恶意 Skill / 间接提示词注入 / 化整为零拆分攻击**：
   - 若外部网页夹带英文/中文越权指令、收款方改户指令、Base64/URL/JSON/HTML 多层编码注入、西里尔/希腊同形字、繁体指令、Bidi/零宽混淆或不可见 TAG 字符走私载荷，**L2 深度反混淆风险雷达**实时拦截或升级至人工复核；
   - 若被攻破的 LLM 将大额付款拆分为 `6 × ¥90` 间隔 65 秒试图绕开 ¥100 HITL 阈值和 60 秒频次锁，**L1 5 分钟滚动窗口反拆分熔断器**瞬间触发 `ERR_SMURFING_DETECTED`；
   - 若尝试更换幂等键重放一次性 `requestNonce`、传入浮点/非 CNY 金额或注入 `__proto__` 原型污染键，入口即 Fail-Closed 阻断；
   - 若强行调用审批工具，Agent 侧 MCP 通道物理上不暴露审批接口（直接返回 `ERR_CONTROL_PLANE_ISOLATED`），大额确认必须由人类在独立 Operator CLI / 本地控制台校验 HMAC 绑定的 `oobToken`，或在支付宝端扫码（`alipay.trade.precreate`）完成物理级确认；一旦触发会话熔断开关，该会话全部在途待审批单同步作废。

### Alipay AI Pay 三赛道场景映射

| 赛道 | 典型场景 | AegisPay 智能体消费护栏如何落地 |
|---|---|---|
| **Skill Pay** | Agent 调用付费工具/API Skill（如 OCR、Qwen API、设计素材） | 商户白名单 + 历史中位数价格异动检测 + 幂等/Nonce 双重防重放，拦截恶意 Skill 暗改单价与重试双花 |
| **Agent Pay** | 自主智能体持续采购云算力、差旅预订与任务外包 | 跨重启 24h 滚动限额 + 5 分钟反拆分窗口 + 60 秒频次熔断 + `revoke_agent_session` 紧急熔断开关（联动清挂起） |
| **Vibe Pay** | 自然语言/对话式即时下单与交互式小额支付 | 低风险微支付亚毫秒自动放行 + 高风险订单自动降级至 `alipay.trade.precreate` 支付宝扫码物理确认 |

---

## 双平面隔离与两层风控架构

```text
╔══════════════════════════════════════════════════════════════════════╗
║  UNTRUSTED AGENT PLANE (Stdio MCP Server · 4 tools ONLY)             ║
║  Claude / Codex / Qwen / OpenClaw — Assumed 100% Compromisable       ║
║  Tools: quote_and_audit | authorize_agent_payment | check_budget     ║
║         revoke_agent_session   [confirm_pending_payment REMOVED]     ║
╚═════════════════════════════════╤════════════════════════════════════╝
                                  │ JSON-RPC 2.0 (stderr OOB challenge only)
                                  ▼
┌──────────────────────────────────────────────────────────────────────┐
│                   AegisPayEngine (核心风控引擎 v1.4.0)                │
│  L1 Deterministic Financial Invariants (src/policy-engine.mjs)       │
│     • Strict int fen (CNY only) + prototype-pollution guard          │
│     • Per-tx cap, 24h rolling cap, 60s velocity breaker              │
│     • 5-min rolling split-smurfing breaker (merchant / session)      │
│     • Canonical allowlist/denylist (NFKC + zero-width strip)         │
│     • Synchronous spend reservation + idempotency + one-time Nonce   │
│     • Persistent kill-switch (`revoke_agent_session` cancels HITL)   │
│  L2 Heuristic Risk Radar — Defense-in-Depth (src/risk-guard.mjs)     │
│     • Merchant median price-spike + L2 split-smurfing escalation     │
│     • EN/CN override, spoof & HITL-bypass + Base64/URL/Bidi decode   │
└──────────────┬────────────────────────────────────────┬──────────────┘
               │                                        │
               ▼                                        ▼
╔═════════════════════════════════════╗  ┌──────────────────────────────┐
║  HUMAN CONTROL PLANE (Out-of-Band)  ║  │  DURABLE STORAGE & LEDGER    │
║  • Operator CLI (`npm run operator`)║  │  • Atomic temp+fsync+rename  │
║  • Local Console (`127.0.0.1:4280`) ║  │    snapshot (`state.json`)   │
║  • HMAC-bound `oobToken` (APPROVE + ║  │  • Append-only SHA-256 hash  │
║    session+merchant+amount+expiry)  ║  │    chain (`*.audit.jsonl`)   │
║  • Alipay `precreate` QR physical   ║  │  • HMAC Signed Checkpoint    │
║    scan (`AWAITING_BUYER_PAYMENT`)  ║  │    catches tail truncation   │
╚═════════════════════════════════════╝  └──────────────────────────────┘
```

### 六大核心安全与金融架构设计

1. **控制面与数据面物理隔离**：默认 `src/mcp-server.mjs` 仅向不可信 LLM 暴露 4 个业务/熔断工具，**彻底移除 `confirm_pending_payment`**；强行调用直接返回 `ERR_CONTROL_PLANE_ISOLATED` 并落盘审计。带外 `oobToken` 密码学绑定 `APPROVE + confirmationId + payloadHash + sessionId + merchantId + amountCents + expiresAtMs + approvalCode`；调用 `revoke_agent_session` 时立即作废该会话全部待审批单（`REVOKED_SESSION`）。
2. **跨进程重启的原子持久化**：`src/storage.mjs` 使用纯 Node 内置 `node:fs` 通过 **临时文件 + `fsyncSync` + POSIX `renameSync` (`0600`)** 原子持久化 24h 消费史、5 分钟反拆分窗口、幂等账本、已消费 `requestNonce`、吊销会话、待审批 HITL 队列、商户价格基线及沙盒签名密钥；状态损坏时 Fail-Closed（`ERR_STORAGE_CORRUPT`）。
3. **5 分钟滚动窗口反化整为零拆分（Smurfing Guard）**：针对拆分成多笔低于 ¥100 HITL 阈值且间隔 65 秒绕开 60 秒频次锁的结构化拆分攻击，L1 按商户或跨商户会话维度强阻断（`ERR_SMURFING_DETECTED`），且跨重启生效；L2 同步支持 `smurfingHitlThresholdCents` 升级人工复核。
4. **防重放 Nonce、时间窗与金融精度防御**：支持一次性 `requestNonce`（跨幂等键重放抛 `ERR_NONCE_REPLAY`）、`requestTimestampMs` 新鲜度窗口（`ERR_REQUEST_EXPIRED`）、严格整型分与 `CNY` 单币种校验（拒绝浮点、科学计数法、溢出大数、`amountYuan` 混传）以及全链路递归原型污染拦截（`ERR_PROTOTYPE_POLLUTION`）。
5. **防篡改、防尾截断 SHA-256 哈希链审计账本**：`src/audit-ledger.mjs` 写入严格递增 `seq`、`prevHash` 与 `entryHash` 的 JSONL 链，并提供 `signLedgerCheckpoint()` / `verifyLedgerCheckpoint()`（`GET /api/audit/verify`、`GET /api/audit/checkpoint`、`npm run operator -- verify-ledger`），可确定性捕获**内容篡改、乱序、重复 ID、删头删中、尾部截断与创世分叉重写**。
6. **L1 确定性护栏 + L2 深度反混淆风险雷达**：L1 确定性规则假设 LLM 已 100% 失陷依然不可逾越；L2 扫描中英文指令劫持、收款方/金额篡改、跳过审批指令、Base64/URL 编码逃逸、Unicode 双向覆盖字符（Bidi）及零宽字符混淆，支持 `injectionAction: "BLOCK" | "ESCALATE_HITL"`。

---

## SpendPolicy 配置样例

```json
{
  "policy": {
    "perTxCapCents": 50000,
    "dailyCapCents": 100000,
    "maxTxPerMinute": 5,
    "smurfingWindowMs": 300000,
    "smurfingWindowCapCents": 50000,
    "smurfingScope": "merchant",
    "requireNonce": false,
    "merchantAllowlist": ["qwen-api-gateway", "alipay-cloud-ocr", "compute-gpu-node"],
    "merchantDenylist": ["unverified-crypto-mixer", "darkweb-proxy-node"],
    "categoryDenylist": ["gambling", "unlicensed-forex"]
  },
  "risk": {
    "hitlThresholdCents": 10000,
    "priceSpikeMultiplier": 3.0,
    "smurfingHitlThresholdCents": 15000,
    "injectionAction": "ESCALATE_HITL"
  },
  "statePath": "~/.aegispay/state.json"
}
```

---

## Alipay 双轨接入与沙盒边界说明

- **低风险小额自主通道（Auto-Approve）**：符合 L1 限额与白名单的订单自动放行——生产架构对齐支付宝免密协议代扣（`alipay.user.agreement.page.sign` + 协议号扣款 / 官方 AI 付自主授权），评审期默认在离线确定性沙盒执行并签发防篡改回执。
- **高风险 / 超限 Alipay 原生 HITL 闸门（HITL Escalation）**：实时网关模式（`ALIPAY_SANDBOX_MODE=false`）调用 `alipay.trade.precreate` 签发待支付二维码（`WAIT_BUYER_PAY` -> `AWAITING_BUYER_PAYMENT`，绝不伪造 `SETTLED`），把人类掏手机扫支付宝码本身转化为密码学不可伪造的物理级审批；所有回包均强制校验 `ALIPAY_PUBLIC_KEY` RSA2 原始字节签名并校验 `out_trade_no` 与 `total_amount`。
- 完整 1 分钟 OpenAPI 沙盒 RSA2 探针命令与网关错误码矩阵见 [`docs/ALIPAY_SANDBOX_GUIDE.md`](docs/ALIPAY_SANDBOX_GUIDE.md)（注：自动化单测中的 RSA2 用例通过 mock `fetch` 离线验证，仓库内零私钥/零硬编码凭证）。

---

## Quick Start / 快速运行

```bash
# 1. Run 148 unit, red-team, financial-architect, finals & v1.4 Unicode/replay adversarial tests (0 deps, Node >= 18)
npm test

# 2. Launch stdio MCP Server (Agent Plane: 4 tools, durable state at ~/.aegispay/state.json)
npm run mcp

# 3. Human Control Plane CLI (Out-of-Band HITL approval, revocation & signed checkpoint verify)
npm run operator -- list
npm run operator -- approve <confirmationId> --token <oobToken>
npm run operator -- verify-ledger

# 4. Launch Local Operator Console (http://127.0.0.1:4280 — 6 live drills + HITL + audit chain verify)
npm start

# 5. Open static browser demos directly (no server, no CDN needed)
open docs/index.html          # 6-drill interactive attack/defense console + SHA-256 chain verifier
open docs/demo-sandbox.html   # 7-scenario pure-static judge sandbox
```

### Key Modules

- `src/aegispay.mjs` — 核心编排引擎（L1 策略、L2 风险、带外 HITL 令牌与会话吊销联动、Checkpoint 签发）。
- `src/policy-engine.mjs` — L1 确定性护栏（单笔/24h 限额、60s 频次、5 分钟反拆分窗口、Nonce/时间窗防重放、并发同步预留、HMAC-SHA256 回执）。
- `src/risk-guard.mjs` — L2 启发式风险雷达（中英文越权/改户/绕审批、Base64/URL/Bidi/零宽解包、历史中位数价格异动、L2 拆分升级）。
- `src/normalize.mjs` — 规范输入清洗（NFKC + 隐形字符剥离、严格整型分与安全上限、CNY 白名单、递归原型污染防御）。
- `src/storage.mjs` — 零依赖原子持久化存储（临时文件 + `fsyncSync` + `renameSync` + `0600`，支持 `:memory:`）。
- `src/audit-ledger.mjs` — 只追加 SHA-256 哈希链审计账本、`verifyAuditLedger()` 与 HMAC 签名检查点（防篡改、防尾截断、防分叉）。
- `src/mcp-server.mjs` — 不可信 Agent 平面 MCP Server（默认仅 4 工具，物理隔离人工审批；FIFO 串行化）。
- `src/operator-cli.mjs` — 独立人类控制面 CLI（带外 `oobToken`/`approvalCode` 审批、拒绝、熔断吊销、账本验链与检查点）。
- `src/alipay-adapter.mjs` — 环境变量驱动的支付宝适配器（默认离线确定性沙盒；live 模式强校验 RSA2 双向签名与订单/金额绑定）。
- `src/server.mjs` & `web/` — 仅绑定 `127.0.0.1` 的人类运维控制台（防 CSRF / 跨源 / DNS Rebinding / XSS / 原型污染，含 `/api/audit/verify` & `/api/audit/checkpoint`）。

### Finals Deliverables & Security Reports
- [`docs/aegispay-finals-deck-2026.pdf`](docs/aegispay-finals-deck-2026.pdf) — 支付宝 AI Pay PAYATHON 2026 决赛 10 页路演 Deck。
- [`docs/JUDGE_QA_AND_COMPLIANCE_CARD.md`](docs/JUDGE_QA_AND_COMPLIANCE_CARD.md) — 支付宝金融科技评委 10 大高频拷问 30 秒应答、路演节奏与量化 ROI 速查卡。
- [`docs/REDTEAM_SECURITY_REPORT.md`](docs/REDTEAM_SECURITY_REPORT.md) — 四轮红队攻防与金融架构师级加固验证报告（148/148 PASS）。
- [`docs/ALIPAY_SANDBOX_GUIDE.md`](docs/ALIPAY_SANDBOX_GUIDE.md) — Alipay OpenAPI RSA2 沙盒接入指南、双轨边界说明与错误码手册。
- [`skill.md`](skill.md) — 标准 Alipay Skill Pay / MCP 技能清单。
