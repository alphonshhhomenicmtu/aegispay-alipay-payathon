# OPUS 红队终审报告 — AegisPay 智付盾 Skill（PAYATHON 2026）

- 日期：2026-11-29 · 审计视角：支付宝 AI 付技术 + 业务终审评委
- 范围：`src/*`、`web/app.js`、`skill.md`、`scripts/build_skill_zip.sh`、`dist/aegispay-skill.zip`
- 结果：**修复 5 个 P0 + 9 个 P1**；测试 **48/48 → 66/66 PASS**（新增 18 个对抗回归 `tests/redteam-opus.test.mjs`，并修订 RSA2 用例 6 处）
- 交付：`dist/aegispay-skill.zip` v1.1.0，20 个条目，62,702 bytes
  SHA256 `b7f4d35d122cac7e8aa74dbbf547227be815c74279c95567d2b21c74be3b1411`

## P0（评委一眼就能打穿的问题）

| # | 缺陷 | 利用方式 | 修复 | 回归 |
|---|---|---|---|---|
| P0-1 | **HITL 可被 Agent 自批** | 被注入的 Agent 调 `authorize_agent_payment` 拿到 `confirmationId`，紧接着用同一个 MCP 调 `confirm_pending_payment(approved:true)`，人工确认形同虚设 | 每个 hold 生成 6 位一次性 `approvalCode`，只走带外通道（MCP stderr / `onHitlChallenge` 回调），任何工具响应都不返回。MCP 批准必须带码；错 3 次锁定；10 分钟过期；同一 intent 去重；未决 hold 上限 20 | #49 #50 #52 #53 #65 |
| P0-2 | **`approved: "false"` 被当成批准** | HTTP 用 `Boolean(body.approved)`，MCP 用 truthy 判断，字符串 `"false"` 会直接结算 | 引擎只接受严格 boolean，其他一律 `ERR_VALIDATION`；MCP 在服务端按 schema 做类型校验 | #51 |
| P0-3 | **熔断开关（kill-switch）可绕过** | 会话 `agent-session-alpha` 被吊销后，传 `"Agent-Session-Alpha"`、带空格、带零宽字符或 `["agent-session-alpha"]` 照样能付款 | `sessionId` 规范化（NFKC、去不可见字符、trim、小写），非字符串直接拒绝 | #54 |
| P0-4 | **操作台存储型 XSS 能自动批准 HITL** | `merchantId = <img onerror=fetch('/api/confirm',…)>` 被 `innerHTML` 渲染到人工确认列表和审计表里，同源脚本就能批准待确认付款 | `merchantId` 限定字符集 `[a-z0-9._:@-]{1,64}`；`web/app.js` 全部改用 `textContent`；加 CSP | #55 |
| P0-5 | **安装路径含空格或中文时 MCP Server 静默不启动** | `import.meta.url === file://${argv[1]}` 在 URL 编码路径、符号链接、Windows 下不成立，`node src/mcp-server.mjs` 无输出直接退出（已用旧代码复现） | 新增 `src/runtime.mjs` 的 `isMainModule()`，用 realpath 比较 | #66（子进程 + 中文空格路径） |

## P1

| # | 缺陷 | 修复 | 回归 |
|---|---|---|---|
| P1-1 | Live 模式**不验支付宝响应签名**，伪造或 MITM 返回的 `code 10000` 也会被记为成交 | 新增 `ALIPAY_PUBLIC_KEY`（缺失即拒绝启动），按原始报文节点做 RSA2 验签；校验 `out_trade_no` / `total_amount` 与请求一致；网关必须 https | #63 |
| P1-2 | precreate 只是生成二维码，却被记成 `TRADE_SUCCESS` / `SETTLED` | 状态改为 `WAIT_BUYER_PAY` → 引擎返回 `AWAITING_BUYER_PAYMENT`；回执新增 `tradeStatus`；额度仍然占用（fail-safe） | #43 #64 |
| P1-3 | 黑名单可用零宽或全角字符绕过（`darkweb-proxy-node\u200b`） | 黑名单、白名单统一走 `canonicalToken` | #55 |
| P1-4 | 提示词注入可用零宽拆字或全角字符绕过；`category` 字段没扫描 | 先规范化再扫描，`category` 纳入扫描 | #58 |
| P1-5 | 类型混淆：`amountCents: true` 会被当成 1 分，`[500]` 当成 500，非字符串字段导致 500 崩溃 | `parseAmountCents` 只接受安全正整数或纯数字串；字段校验类型和长度 | #56 |
| P1-6 | 币种不校验：限额按 CNY 分计，`USD` 会让所有限额失真 | 只允许 CNY；`track` 只允许 5 个赛道枚举值 | #57 |
| P1-7 | 改大小写（`Alipay-Cloud-OCR`）就能绕过价格异动基线 | 历史价格的键统一规范化 | #60 |
| P1-8 | HTTP 操作台可被 CSRF 或 DNS rebinding 驱动批准、重置 | Host 必须是 loopback；拒绝跨源 Origin；POST 必须 `application/json`（强制预检）；body 上限 64KB；live 模式禁用 `/api/reset`；加安全响应头 | #61 |
| P1-9 | MCP 协议细节：notification 被回了错误响应；没有 `ping`；参数不在服务端校验 | notification 不回包；支持 `ping`、协议版本协商；按 schema 校验类型，未声明的键直接丢弃 | #62 |

附带加固：HMAC 回执改为排序键 canonical JSON 加域分隔（跨语言、字段重排后仍可验证），`verifyReceipt` 新增 `ledgerMatch`，并拒绝格式不对的签名（#59）。

## 打包与安装（评委零报错路径）

- ZIP 现在包含 `tests/*.test.mjs`，解压后 `npm test` 即可 **66/66**，零依赖、零网络、零密钥。
- 已实测：解压到 `…/评委 安装 test/` 后，`npm test` 66/66；MCP `initialize` 和 `tools/list` 正常，notification 静默；`npm start` 操作台 200。
- `skill.md` 和 `SKILL.md` 双别名内容一致。注意：在 macOS、Windows 这类大小写不敏感的文件系统上用 CLI `unzip` 会提示覆盖，建议用 `unzip -o`（两份内容相同，覆盖无影响）。
- `skill.md` 已补充安装与运行步骤、MCP host 配置 JSON、live 环境变量清单和 HITL 带外批准流程；版本升至 1.1.0，`package.json` 增加 `engines.node >= 18`。

## 剩余风险（如实披露，不影响提交）

1. HTTP 操作台是本机人工通道，批准时不需要验证码。只要 Agent 拥有本机 shell 或任意 HTTP 工具，仍然能调它。生产环境应在操作台前加登录。
2. 价格基线可以被"温水煮青蛙"式逐步抬价污染（每次都低于 3 倍）。
3. Cyrillic 等同形异码字符 NFKC 不会折叠，注入正则只能尽力匹配，最后兜底的是 HITL 和额度上限。
4. 回执 HMAC 密钥默认每次启动临时生成，重启后旧回执无法验证。生产环境需设置 `AEGISPAY_SIGNING_SECRET`。
5. `docs/aegispay-pitch-deck.pdf` 和演示视频里仍写 48/48，需要另行更新素材。
