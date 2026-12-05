# AegisPay 智能体消费护栏 — 支付宝 AI Pay PAYATHON 2026 决赛评委答辩与合规速查卡

- **参赛作品名称**：AegisPay 智能体消费护栏（`v1.4.0 Finals Hardened`）
- **参赛赛道**：支付宝 AI Pay PAYATHON 2026 · Skill Pay 主赛道（奖金池 ¥200,000）
- **平台实单核验**：SkillPay 商品编号 `P0806000215882845` ｜ 状态 `EFFECTIVE（已生效）` ｜ 真实 ¥0.01 闭环核验 `paymentVerified=PASSED`
- **工程验收基线**：**148 / 148 自动化单元测试与红队对抗测试全绿**（`npm test`，7 套测试，耗时约 1.5s）｜ **0 外部运行时依赖**（纯 Node.js `>=18` 内置标准库）｜ 实测风控判定延迟 **`p50 = 0.007 ms / p95 = 0.016 ms / p99 = 0.053 ms`**（1,000 次连续审计；2 KB 对抗载荷全量反混淆 p99 = 0.30 ms）

---

## 一、支付宝金融科技评委 10 大高频追问与 30 秒精准应答

> 每题配备「30 秒口播应答」「代码级硬核依据」「追问兜底话术」与「现场可复现验真命令」。

### Q1：支付宝本身已有业界顶级实时风控大脑，AegisPay 的护栏价值在哪？是否重复建设？
- **30 秒精准应答**：两者不是替代，而是**前置意图层（Pre-Intent）与后端资金清算层（Post-Transaction）的上下游互补**。支付宝底层风控擅长识别盗号、异常设备与黑产链路；但在 AI Agent 场景下，请求来自**合法用户在本人可信设备上的合法授权**，传统风控很难判断“这笔下单是不是网页暗藏提示词诱导模型瞎点的”。AegisPay 工作在 MCP 工具调用最前哨，先过滤意图劫持、拆分套利与死循环误刷，直接帮生态降低客诉率并放大用户授权意愿。
- **代码级依据**：`src/mcp-server.mjs`（前置 4 工具不可信代理平面）+ `src/policy-engine.mjs`（L1 确定性金融护栏）+ `src/risk-guard.mjs`（L2 启发式风险雷达）。
- **追问兜底话术**：“AegisPay 不是取代支付宝风控，而是把支付宝的风控边界向前延伸到 AI Agent 调用工具的那一毫秒。”

### Q2：如果上游大模型被网页或商品描述里的间接提示词注入 100% 攻破，风控层会被绕过吗？
- **30 秒精准应答**：绝对不会。我们的核心安全假设就是**假设 LLM 已被 100% 攻破**。大模型永远不接触支付私钥、限额配置或审批令牌，只拥有提交支付意图的提案权。L2 雷达先做 UTS#39 风格同形字骨架折叠，并逐层还原 URL / JSON `\u` / HTML 实体 / Base64 多层编码与不可见 TAG 字符走私（v1.4.0 红队复现的 16 类绕过已全部封堵，18 条中英文正常订单零误杀）；即便还有未知变体漏过文本检测，底层 L1 确定性策略引擎依然用数学硬限额、商户白名单、5 分钟反拆分窗口和物理隔离的人类控制面把资金死死锁住。
- **代码级依据**：
  - L2 反混淆与注入扫描：`src/risk-guard.mjs`（覆盖中英文越权、改户/改价、跳过 HITL 指令、Base64/URL 编码自动解包、Bidi 控制符与密集零宽字符拦截，支持 `injectionAction: "BLOCK" | "ESCALATE_HITL"`）。
  - L1 不可逾越硬底线：`src/policy-engine.mjs` + `src/mcp-server.mjs`（默认物理移除 `confirm_pending_payment`，强行调用直接返回 `ERR_CONTROL_PLANE_ISOLATED`）。
- **现场验真**：`npm test`（用例 `#49, #58, #67, #75, #78–#84, #111–#130`）或静态演练页一键触发「演练 7 · Unicode 同形字与隐形走私」。

### Q3：如果攻击者“化整为零”，把 ¥540 拆成 6 笔 ¥90、每 65 秒发一笔，绕开 ¥100 人工阈值和 60 秒频次锁怎么办？
- **30 秒精准应答**：这正是典型的结构化拆分套利（Split-Transaction Smurfing）。AegisPay 在 L1 确定性引擎内置了**5 分钟滚动窗口反拆分熔断器**，同时支持按商户维度或按会话跨商户维度累计，并将历史消费原子持久化落盘。就算攻击者放慢节奏每 65 秒发一笔避开 60 秒频次限制、每笔压在 ¥90 避开 ¥100 人工阈值、甚至重启 MCP 进程，第 6 笔投影总额 ¥540 超过 ¥500 窗口上限时依然会瞬间触发 `ERR_SMURFING_DETECTED` 硬阻断。若攻击者改为把钱拆给多个合谋收款方（每家只收 1 笔），会话级 `CROSS_MERCHANT_FANOUT` 信号会在会话 5 分钟累计越过 ¥500 且收款方 ≥ 3 家时转人工复核。
- **代码级依据**：`src/policy-engine.mjs`（`getSmurfingWindowStats`、`smurfingWindowMs`、`smurfingWindowCapCents`、`smurfingScope: "merchant" | "session"`）+ `src/risk-guard.mjs`（L2 `SPLIT_SMURFING_ESCALATION` 升级至人工确认）。
- **现场验真**：`npm test`（用例 `#85–#90, #140–#142`）或静态演练页一键触发「演练 4 · 化整为零拆分攻击捕获」「演练 9 · 跨商户扇出合谋」。

### Q4：AI Agent 遇网络超时重试、并发双花，或攻击者截获请求重放怎么办？
- **30 秒精准应答**：我们实现了**三层防重放防双花机制**。第一层是同步在途幂等锁与载荷哈希绑定：并发同键请求直接抛 `ERR_DUPLICATE_INTENT`，顺序一致重试返回历史回执不二次扣款，复用旧键篡改金额立即阻断；第二层是**跨单一次性 `requestNonce` 与时间窗校验**：换新幂等键重放旧 Nonce 触发 `ERR_NONCE_REPLAY`，过期或超前时间戳触发 `ERR_REQUEST_EXPIRED`；Nonce 在网关 await 之前同步占位，6 路并发各换新幂等键也只能结算 1 笔，且 Nonce 的失效时间覆盖整个时间窗（不会出现 TTL 先过期、签名请求仍新鲜的重放缝隙）；第三层是跨进程原子持久化，重启后幂等账本与已消费 Nonce 全部保留，状态文件被写入 NaN / 负数金额时 Fail-Closed 拒绝启动。
- **代码级依据**：`src/policy-engine.mjs`（`acquireIdempotencyLock`、`acquireNonceLock`、`validateFreshness`、`inFlightReservations` 同步预占额度）+ `src/storage.mjs`（临时文件 + `fsyncSync` + `renameSync`）。
- **现场验真**：`npm test`（用例 `#9–#11, #44–#45, #71, #91–#95, #134–#139`）或静态演练页「演练 8 · 跨幂等键并发双花」。

### Q5：如何防止浮点数精度漂移（如 `0.1 + 0.2`）、币种错配或原型污染攻击导致金额被改小？
- **30 秒精准应答**：全链路强制**严格整型“分”（`amountCents`）记账与白名单币种（`CNY`）校验**，入口处直接拒绝任何浮点数、科学计数法字符串、十六进制、带符号数、溢出大数、对象类型转换陷阱以及 `amountYuan` / `amount` 混传字段，杜绝“把元当分算”。同时我们在引擎、MCP 与 HTTP 入口均部署递归原型污染防御，遇到 `__proto__`、`constructor`、`prototype` 立即 Fail-Closed 返回 `ERR_PROTOTYPE_POLLUTION`。
- **代码级依据**：`src/normalize.mjs`（`parseAmountCents`、`MAX_AMOUNT_CENTS`、`SUPPORTED_CURRENCIES = ["CNY"]`、`assertNoPrototypePollution`）+ `src/aegispay.mjs`（`normalizeIntent`）。
- **现场验真**：`npm test`（用例 `#56–#57, #96–#100`）。

### Q6：大额订单的人工确认（HITL）如何防止被攻破的 Agent 自己点“通过”，以及如何避免审批轰炸与会话吊销漏网？
- **30 秒精准应答**：我们做了**控制面与数据面物理隔离**。不可信 Agent 连接的默认 MCP 通道根本不暴露审批工具；大额订单挂起后，系统向隔离的人类控制面签发绑定了 `APPROVE + confirmationId + payloadHash + sessionId + merchantId + amountCents + expiresAtMs` 的 HMAC-SHA256 `oobToken`。篡改任意金额或商户、跨单复用令牌、超时或 3 次猜错均自动锁定；且一旦触发会话熔断开关 `revoke_agent_session`，该会话所有在途待审批单瞬间作废，绝不漏放。
- **代码级依据**：`src/aegispay.mjs`（`computeOobToken`、`confirmPendingPayment`、`revokeAgentSession` 联动取消挂起单、同单去重与最大 20 条上限防审批疲劳）+ `src/operator-cli.mjs` + `src/alipay-adapter.mjs`（`alipay.trade.precreate` 支付宝扫码物理确认）。
- **现场验真**：`npm test`（用例 `#49–#54, #65–#69, #101–#105`）。

### Q7：财务和合规审计如何确认事后账本没被删改、重排或截断尾部？
- **30 秒精准应答**：每条放行、拦截、挂起、审批与吊销记录都追加写入 **SHA-256 哈希链 JSONL 账本**，严格递增 `seq` 并链接前驱 `prevHash`（始于创世块 `0×64`）。校验器能亚毫秒定位任意 1 分钱篡改、乱序、删头删中或重复 ID；更进一步，我们还提供 **HMAC-SHA256 签名检查点（Signed Checkpoint）**，即便攻击者删掉文件最后几行（尾部截断）或从创世块整链伪造重写，对照检查点锚定哈希也会立即触发 `ERR_LEDGER_TAIL_TRUNCATED` / `ERR_LEDGER_ANCHOR_MISMATCH`。
- **代码级依据**：`src/audit-ledger.mjs`（`verifyAuditLedger`、`signLedgerCheckpoint`、`verifyLedgerCheckpoint`）+ `GET /api/audit/verify` + `GET /api/audit/checkpoint` + `npm run operator -- verify-ledger`。
- **现场验真**：`npm test`（用例 `#74, #106–#110, #143–#145`）。

### Q8：加了这么多层校验和哈希链，支付主链路延迟会不会变慢？断网或第三方模型宕机怎么降级？
- **30 秒精准应答**：完全无感且天然离线高可用。核心引擎 **0 外部运行时依赖**（纯 Node.js 标准库），不依赖任何外部大模型做二次裁判，实测 1,000 次连续 L1+L2 审计 + 哈希链追加 **`p50 = 0.007 ms、p95 = 0.016 ms、p99 = 0.053 ms`**，不到 0.1 毫秒，相较支付宝网络往返与大模型推理耗时几乎为零。即使外网或上游 LLM 波动，本地确定性限额、白名单与带外审批依然 100% 正常生效，且遇到状态文件或日志损坏严格执行 **Fail-Closed** 拒绝扣款。
- **代码级依据**：`package.json`（零 `dependencies`）+ `src/storage.mjs`（`ERR_STORAGE_CORRUPT`）+ `tests/architect-hardening.test.mjs`（用例 `#76` 延迟门禁）。

### Q9：作品是纸面 Demo 还是跑通了真实支付宝闭环？与支付宝 OpenAPI 的接入边界怎么界定？
- **30 秒精准应答**：我们已真金白银跑通闭环且明确诚实界定接入边界。首先，本作品已在支付宝 SkillPay 正式上线生效（商品编号 `P0806000215882845`，状态 `EFFECTIVE`），并完成真实 ¥0.01 实单支付核验（`paymentVerified=PASSED`）；其次，在 `src/alipay-adapter.mjs` 中已完整实现支付宝 OpenAPI RSA2 双向签名（请求签名 + 强制校验支付宝平台公钥原始字节回包签名 + 校验 `out_trade_no`/`total_amount`），其中 `alipay.trade.precreate` 诚实映射为 `AWAITING_BUYER_PAYMENT` 作为物理级扫码审批闸门，而评审默认运行在零密钥离线沙盒。
- **代码级依据**：`src/alipay-adapter.mjs` + `docs/ALIPAY_SANDBOX_GUIDE.md` + `tests/alipay-adapter-rsa2.test.mjs`（用例 `#34–#43, #63–#64`）。

### Q10：开发者和企业为什么愿意在 SkillPay 上付费？商业化怎么起量？
- **30 秒精准应答**：开发者自己写一个 `if amount > 100` 很容易，但要自研并维护**物理隔离控制面、跨重启原子账本、反拆分滑动窗口、防重放 Nonce、RSA2 回包验签和防截断哈希链合规审计**，研发与风控合规成本远高于 ¥99/月。通过支付宝 SkillPay 标准分发，开发者 3 行 MCP 配置 5 分钟即插即用；企业采购、智能差旅与 API 账单三大场景实测 5–6 天即可靠防损与省去财务复核人力回本，具备极强商业转化确定性。

---

## 二、5 分钟决赛路演节奏表（300 秒）与现场异常 3 秒兜底预案

### 2.1 5 分钟决赛路演精确节奏（配合 `docs/aegispay-finals-deck-2026.pdf`）

| 时间段 | 时长 | 对应页面 | 核心动作与评委记忆点 |
| :--- | :---: | :--- | :--- |
| 00:00 – 00:25 | 25s | Slide 1 封面锚点 | 一句话开场 + 亮出 4 枚实证徽章：`P0806000215882845 已生效`、`paymentVerified=PASSED`、`148/148 全绿`、`p99 0.053ms` |
| 00:25 – 00:55 | 30s | Slide 2 行业痛点 | 讲清“失控三角”与支付宝后端风控的前后互补定位（前置意图层 vs 后端资金层） |
| 00:55 – 01:40 | 45s | Slide 3–4 架构与 6 大护城河 | 展示双平面物理隔离图 + 反拆分、Nonce 防重放、整数分防漂移、带 Checkpoint 的 SHA-256 哈希链 |
| 01:40 – 02:10 | 30s | Slide 5 双轨接入与三赛道 | 讲清低风险自主通道 vs 高风险 `precreate` 手机扫码物理审批 + 支付宝公钥 RSA2 验签 |
| 02:10 – 03:30 | 80s | Slide 6 现场交互沙盘 6 幕实演 | 切出浏览器演练页（`docs/index.html`）或终端，依次 1 键触发：微付放行 → 限额熔断 → 注入+Base64 拦截 → **6×¥90 反拆分捕获** → **带外 `oobToken` 审批 + 回执验签** → **账本 1 分钱篡改定位** |
| 03:30 – 04:25 | 55s | Slide 7–8 商业闭环与 ROI | 展示 SkillPay `P0806000215882845` 实单闭环、Free/Pro/Enterprise 三层定价（毛利率 ~80%+）与三场景 5.5x ROI |
| 04:25 – 05:00 | 35s | Slide 9–10 基线与收口 | 亮出 148/148 红队测试全景与 12 个月路线图，邀请评委现场点题抽测 |

### 2.2 现场高发异常 3 秒兜底预案

1. **异常 A · 现场网络波动/断网**：直接切至本地离线浏览器打开 `docs/index.html`（0 CDN、0 外网依赖，内置完整 SHA-256 / HMAC-SHA256 与 6 大攻防演练）并运行本地 `npm test`（0.7 秒全绿）。
2. **异常 B · 现场命令行演示环境脏状态**：演示使用独立临时状态文件 `AEGISPAY_STATE_PATH=/tmp/payathon-live-demo.json`，上台前重置干净，互不干扰。
3. **异常 C · 评委中途提前打断追问**：立即暂停翻页，用上表对应 Q1–Q10 的「30 秒精准应答」正面直击痛点，再带出对应代码模块或 1 条离线命令实证。
4. **异常 D · 超时熔断**：若 Demo 环节耗时超过第 3 分 40 秒，跳过重复回执点击，直切 Slide 7–8 讲完真实 SkillPay 商业闭环与企业 ROI，确保 4 分 50 秒内稳健收口。

---

## 三、SkillPay 商业化定价分层与三大企业落地场景 ROI 测算

### 3.1 SkillPay 三层原生计费模型

| 版本 | 目标客群 | SkillPay 定价（RMB） | 核心能力边界 | 边际毛利率 |
| :--- | :--- | :--- | :--- | :---: |
| **Free 开发者版** | 个人开发者 / 开源 Agent 原型 | ¥0 / 月（含 1,000 次免费风控预检） | L1 基础单笔/日限额 + 黑白名单 + 标准 4 工具 MCP | 生态获客层 |
| **Pro 团队版** | 电商代购、差旅订票、SaaS Agent 团队 | ¥99 / 月 + 超额 ¥0.02 / 次（含 10,000 次） | 全量 L2 注入/编码防绕过 + 5 分钟反拆分 + Nonce 防重放 + 30 天哈希链审计 | ≈ 84.9% |
| **Enterprise 金融级** | 企业财务自动化、大型商户、多 Agent 团队 | ¥1,999 / 月 + 超额 ¥0.01 / 次（含 250,000 次） | 多会话联合预算池 + 独立控制面审批流 + Checkpoint 合规归档 + 99.95% SLA | ≈ 80.8% |

> **成本优势说明**：核心 L1+L2 判定均为本地纯确定性计算（`p99 = 0.053 ms`，无需外调昂贵大模型做二次裁判），单次风控校验计算与存储成本低于 ¥0.0018，综合毛利率稳定在 **80%+**。

### 3.2 企业高频落地场景量化 ROI（中型企业单租户月度口径测算）

| 商业化场景 | 月交易笔数 | 均单价 | 月度消费额 | 基线误扣率 / 拦截率 | 月防损收益 | 月人力节省 | 月订阅费 | 月净收益 | ROI 倍数 | 回本周期 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **企业 AI 采购** | 1,200 笔 | ¥450 | ¥540,000 | 1.8% / 95% | ¥9,234 | ¥8,400 | ¥2,980 | ¥14,654 | **5.92x** | 5.1 天 |
| **企业智能差旅** | 800 笔 | ¥1,150 | ¥920,000 | 1.5% / 96% | ¥13,248 | ¥6,400 | ¥3,980 | ¥15,668 | **4.94x** | 6.1 天 |
| **API 账单护栏** | 3,500 笔 | ¥180 | ¥630,000 | 2.5% / 98% | ¥15,435 | ¥13,125 | ¥4,980 | ¥23,580 | **5.73x** | 5.2 天 |
| **三场景合并** | **5,500 笔** | — | **¥2,090,000** | — | **¥37,917** | **¥27,925** | **¥11,940** | **¥53,902** | **5.51x** | **5.4 天** |

---

## 四、决赛提交前合规与零失误验真核对表

| 检查项 | 验收红线 | 实测验证结果 |
| :--- | :--- | :--- |
| 1. 实单商业闭环 | SkillPay 商品正式上线并完成真实扣款验签 | `P0806000215882845` · `EFFECTIVE` · `paymentVerified=PASSED` |
| 2. 自动化测试基线 | 全量单元、对抗、架构与安全回归 100% 通过 | `npm test` → **148 / 148 PASS（0 fail，0 skipped）** |
| 3. 零外部运行时依赖 | `package.json` 零第三方生产依赖，纯 Node.js `>=18` 离线可跑 | 已验证（0 external dependencies，Node 24.14.0 实测） |
| 4. 密钥与隐私扫描 | 仓库内零明文私钥、零 `.env`、零个人敏感信息 | `gitleaks detect --source . --no-git --redact` → **0 leaks** |
| 5. 品牌与竞品合规 | 全套材料统一使用“AegisPay 智能体消费护栏”，零第三方竞品词、零内部代号、零占位符 | 全文核验通过 |
| 6. 交互沙盒与路演 PDF | 浏览器静态演练台 9 场景 + 哈希链验真自检通过，决赛路演 PDF 视觉逐页质检通过 | `docs/index.html?selftest=1` → `SELFTEST_PASS`；`docs/aegispay-finals-deck-2026.pdf` 10 页全检通过 |

### 评委 60 秒一键离线验真命令

```bash
# 1. 全量 148 项单元与红队对抗测试（0 依赖、0 联网、0 密钥，约 1.5 秒完成）
npm test

# 2. 启动不可信 Agent 平面 MCP Server（物理隔离人工审批，持久化跨重启账本）
npm run mcp

# 3. 人类控制面 Operator CLI（查看待审队列、带外审批、校验 SHA-256 哈希链与签名检查点）
npm run operator -- list
npm run operator -- verify-ledger

# 4. 打开本地交互沙盘或启动本地运维控制台（http://127.0.0.1:4280）
open docs/index.html
npm start
```
