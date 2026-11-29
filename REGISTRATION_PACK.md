# Alipay AI Pay PAYATHON 2026 — 报名与提交速查包 (Registration Pack)

> **重要提醒**：官方报名截止时间为 **2026-12-01 23:59:59**（支持个人 solo 报名，**暂无完整产品也可先报名**，作品提交截止为 **2026-12-09 23:59:59**，决赛公布 **2026-12-26**）。
> 官方页面：`https://aipay.alipay.com/community/events/payathon-2026`

---

## 1. 赛道选择建议 (Track Strategy)

官网显示同一选手在不同赛道可独立提交不同作品，同一赛道最多提交 10 件不同作品。**`AegisPay Skill / 智付盾`** 最契合以下三条赛道：
1. **首选主赛道：`Skill Pay`（AI 技能收款，一等奖 ¥10,000 / 二等奖 ¥5,000 / 三等奖 ¥3,000）**
   - 直接交付标准 `skill.md` + MCP Server（5 个标准工具），让任何智能体在调用付费 Skill 前完成额度审计、防重放与风控放行。
2. **并行特殊赛道：`Agent Pay`（智能体支付，最佳探索奖 ¥10,000）**
   - 完整跑通 `Intent -> Risk Audit -> Policy Check -> HITL Gate -> Sandbox Pay -> Signed Receipt` 智能体交易闭环。
3. **可选主赛道：`Vibe Pay`（AI 应用收款，一等奖 ¥30,000）**
   - 自带独立可交互 Web 风控控制台（`web/`），可作为 AI Agent 消费风控 SaaS 应用直接演示。

---

## 2. 12 月 1 日前官网报名填写模板 (Copy-Paste Ready)

- **Skill Pay 作品链接（官方提交栏）**：必须是已上架的 `https://skillpay.alipay.com` 商品详情页。这条链接还没有，表里先不要填别的网址。
- **导入方式（二选一）**：GitHub 仓库 https://github.com/alphonshhhomenicmtu/aegispay-alipay-payathon ，或把 Skill 打成 ZIP。活动页写的是「GitHub 地址或 ZIP 包，任选一种」。
- **GitHub Pages（只是预览镜像，不是作品链接）**：https://alphonshhhomenicmtu.github.io/aegispay-alipay-payathon/
- **参赛形式**：个人参赛（Solo）
- **作品名称（中文）**：`智付盾（AegisPay Skill）— 面向支付宝 AI 付的智能体消费风控与安全支付技能`
- **作品名称（英文）**：`AegisPay Skill — Autonomous Agent Payment & Spend-Policy Guard`
- **一句话简介（50字内）**：
  > 专为支付宝 AI 付打造的智能体支付风控 Skill 与 MCP 网关，提供消费限额熔断、并发幂等锁、提示词注入拦截与人工确认闸门。
- **核心痛点与解决方案（300字版）**：
  > 随着 AI Agent 自主调用付费 Skill 与算力服务，传统支付链路面临四大风险：Agent 死循环刷空余额、并发重试导致双花扣款、恶意商户通过提示词注入诱导越权转账、以及异常高价缺乏人工兜底。
  > 「智付盾（AegisPay Skill）」在 Agent 与支付宝 AI 付之间构建确定性消费风控网关：
  > 1. **确定性限额与频次熔断**：支持单笔上限、24小时滚动限额、60秒频次限制与商户黑白名单；
  > 2. **并发幂等锁**：同步在途锁 + SHA-256 参数绑定，彻底拦截并发双扣与参数篡改重放；
  > 3. **实时风控与提示词注入拦截**：识别中英文恶意诱导指令及相对商户历史中位数的价格暴涨，并自动路由至 Human-in-the-Loop（人工复核）闸门；
  > 4. **标准 MCP Skill + 可视化沙盒**：暴露 5 个标准 MCP 工具与深蓝控制台，支持 HMAC-SHA256 防篡改回执验真，零真实资金即可完成全链路验证。

---

## 3. 12 月 9 日正式提交前检查清单 (Pre-Submission Checklist)

- [x] **12 月 1 日前**：登录 `https://aipay.alipay.com/community/events/payathon-2026` 完成支付宝账号实名报名（锁定参赛资格）。
- [x] **单元测试 66/66 PASS**：在仓库根目录执行 `node --test tests/*.test.mjs`（`npm test`）。2026-11-29 复跑为 66 通过、0 失败。其中 RSA2 10 个、MCP/HTTP 7 个、策略 31 个，另加 Opus 红队对抗回归 18 个（HITL 自批、熔断绕过、Unicode 黑名单绕过、存储型 XSS、CSRF、伪造网关回执等）。RSA2 用例 mock `fetch`，不访问支付宝网关。默认运行不读取 AppID 或私钥。
- [ ] **接通 OpenAPI 沙盒 RSA2（约 1 分钟，见下一节）**：只在当前 shell 导出 `ALIPAY_APP_ID` 与沙盒应用私钥。不要写入仓库，不要打进日志。未接通前，演示与 `npm test` 仍走离线沙盒。
- [ ] **录制 2 分钟演示视频**：按 `docs/DEMO_2MIN_SCRIPT_CN.md`，打开 `docs/index.html`（无需后端）依次点击 5 个沙盒演练。该静态页不引用「33 tests」或「42 tests」徽章，回执前缀是 `LOCAL-SANDBOX`，不连接网关。本地 `web/` 控制台仍可用 `npm start` 做全量演示。
- [ ] **Skill Pay 作品链接**：上架到 `skillpay.alipay.com` 公开货架后，把该商品详情页填进赛道作品链接。导入用仓库 https://github.com/alphonshhhomenicmtu/aegispay-alipay-payathon ，或 Skill ZIP。不要把 GitHub Pages 填进这个栏。
- [x] **预览镜像**：https://alphonshhhomenicmtu.github.io/aegispay-alipay-payathon/ 只给自己看 `docs/index.html`。它不是官方提交 URL。

## 可选预览镜像（不是 Skill Pay 作品链接）

`github.io`、魔搭创空间、Gitee Pages 都不是《活动细则》里的 Skill Pay 作品链接。细则要求的是 `skillpay.alipay.com` 公开货架上的商品页。下面的静态包只给大陆浏览器预览，传完也不要写进作品链接栏。

```bash
bash scripts/export_static_studio.sh
```

脚本清空并重写 `dist-static/`，只放这四份：`index.html`（从 `docs/index.html` 拷出，并补一行 `data:,` 图标，避免浏览器再去要 `/favicon.ico`）、`aegispay-pitch-deck.pdf`、`aegispay-demo-2min-1080p.mp4`、`ms_deploy.json`。配置与《规则裂隙》已核对过的静态 schema 相同：`sdk_type` 为 `static`，`resource_configuration` 为 `platform/2v-cpu-16g-mem`，`base_image` 为 `ubuntu22.04-py311-torch2.9.1-modelscope1.35.0`。不写 `port`，不写 `sdk_version`，不写密钥。

上传时把 `dist-static/` **里面**的文件放到魔搭静态创空间根目录，不要把仓库根别的文件盖上去。`docs/index.html` 本身不改。创空间地址还没有，传完再把链接写回这份报名包。

Gitee 是同一包的备用。把 `dist-static/` 里的文件推到一个公开 Gitee 仓库并打开 Gitee Pages 后，评委走国内 CDN。这个仓库现在还没建，不要在报名表里写一个还不存在的 Gitee 地址。

---

## 4. 一分钟接通支付宝 OpenAPI 沙盒 RSA2

`docs/index.html`、`npm start`、`npm test` 的默认路径都是离线确定性沙盒，不联网。下面这段只用于本机探测签名是否被沙盒网关接受。私钥只放在环境变量里。

```bash
export ALIPAY_SANDBOX_MODE=false
export ALIPAY_APP_ID="你的沙盒APPID"
export ALIPAY_PRIVATE_KEY="$(cat /path/to/sandbox-app-private-key.pem)"
export ALIPAY_PUBLIC_KEY="$(cat /path/to/alipay-sandbox-platform-public-key.pem)"
# 可省略；默认就是开放平台沙盒网关
export ALIPAY_GATEWAY_URL="https://openapi-sandbox.dl.alipaydev.com/gateway.do"

node --input-type=module -e '
import { AlipayAdapter } from "./src/alipay-adapter.mjs";
const adapter = new AlipayAdapter({ simulatedLatencyMs: 0 });
const settled = await adapter.executePayment({
  intentId: "ap_demo_" + Date.now(),
  idempotencyKey: "idem-" + Date.now(),
  merchantId: "qwen-api-gateway",
  merchantName: "AegisPay sandbox probe",
  amountCents: 1,
  currency: "CNY",
  track: "Skill Pay"
});
console.log(settled.method, settled.tradeNo, settled.qrCode || "", settled.status);
'
```

预期：

1. 两个环境变量都在时，私钥被装进不可枚举的 `KeyObject`。缺任何一个，或 PEM 无法解析，抛 `ERR_ADAPTER_CONFIG`，错误文本里没有密钥内容。
2. 上面的探测没有 `authCode`，因此方法是 `alipay.trade.precreate`。若要走 `alipay.trade.pay`，传入沙盒买家付款码 `authCode`。没有付款码却指定 `alipay.trade.pay` 会抛 `ERR_VALIDATION`，并且不会发请求。
3. 请求使用 `sign_type=RSA2`（`node:crypto` 的 `SHA256withRSA`），POST 到 `ALIPAY_GATEWAY_URL`。此模式下网关地址只来自该环境变量，缺省为上面的沙盒地址。代码选项里的 `gatewayUrl` 不能把已签名请求改道。
4. 网关 `code` 为 `10000` 时，`alipay.trade.precreate` 只要带了 `qr_code` 或 `trade_no`（或两者都有）即算成功。返回 `{ qrCode, outTradeNo, tradeNo }`，其中 `tradeNo` 优先用 `trade_no`，否则用 `out_trade_no`。上面的探测就是预下单，沙盒正常回复会把商户订单号打在 `tradeNo` 这一位，二维码在 `settled.qrCode`。两者都没有则抛 `ERR_GATEWAY`（`reason: "missing_precreate_proof"`）。`alipay.trade.pay` 仍然必须有 `trade_no`，否则同样是 `ERR_GATEWAY`（`reason: "missing_trade_no"`）。业务失败（例如 `40004`）也是 `ERR_GATEWAY`，只带 `sub_code` / `sub_msg`。

探测结束后执行 `unset ALIPAY_SANDBOX_MODE`，再跑 `npm test` 或 `npm start`。只要该变量不是 `false`，即使私钥仍留在 shell 里，也会回到离线沙盒。离线交易号形如 `20261127` 加幂等键 SHA-256 的前 16 位十六进制。静态演练页使用另一套 `LOCAL-SANDBOX-` 前缀，不经过这个适配器。

更完整的英文说明见 `README.md` 的 “1-minute OpenAPI sandbox RSA2”。
