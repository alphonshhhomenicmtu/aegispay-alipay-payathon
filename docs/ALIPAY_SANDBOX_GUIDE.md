# Alipay OpenAPI RSA2 Sandbox Guide & Dual-Rail Payment Architecture

## 1. Dual-Rail Alipay AI-Pay Architecture (Honest Integration Boundary)

AegisPay separates agent payments into two distinct financial rails matching real Alipay production settlement models:

| Rail | Trigger Condition | Settlement Path | Current Implementation Status |
|---|---|---|---|
| **Rail 1 · Low-Risk Autonomous Micro-Pay** (`AUTO_APPROVE`) | Within L1 `perTxCapCents`, `dailyCapCents`, velocity limit, allowlist/denylist, and L2 risk below HITL threshold | Production architecture aligns with **Alipay Agreement Withholding** (`alipay.user.agreement.page.sign` + `agreement_no` / official Alipay AI-Pay autonomous authorization). | Hackathon evaluation executes via the deterministic offline sandbox adapter (`ALIPAY_SANDBOX_MODE=true`) and issues HMAC-SHA256 receipts bound to the durable ledger. |
| **Rail 2 · High-Risk Physical HITL Gate** (`REQUIRE_CONFIRMATION`) | Order meets/exceeds `hitlThresholdCents`, triggers price-spike anomaly, or L2 `ESCALATE_HITL` risk signal | **Alipay-Native Physical Approval (`alipay.trade.precreate`)**: generates a real Alipay payment QR (`WAIT_BUYER_PAY` -> `AWAITING_BUYER_PAYMENT`). Scanning the QR on the user's phone — or approving via the isolated Human Control Plane CLI/Console with an HMAC-bound `oobToken` — provides cryptographically unforgeable out-of-band human approval that the LLM can never fabricate. | Implemented end-to-end in `src/alipay-adapter.mjs` with full RSA2 request signing, Alipay platform public-key RSA2 response verification, and strict `out_trade_no` / `total_amount` binding. |

> **Explicit Scope Statement:** `src/alipay-adapter.mjs` currently invokes `alipay.trade.precreate` (QR precreate) and `alipay.trade.pay` (buyer-presented dynamic `authCode` barcode pay). Because an autonomous AI agent cannot scan a buyer's live 18-digit phone barcode, `alipay.trade.pay` is reserved strictly for attended/POS-assisted flows where an operator supplies `authCode`, while `alipay.trade.precreate` acts as the Alipay-native physical HITL gate. Offline unit tests in `tests/alipay-adapter-rsa2.test.mjs` mock `fetch` and never ship live Alipay credentials.

---

## 2. One-Minute OpenAPI Sandbox RSA2 Probe

Default mode stays 100% offline (`ALIPAY_SANDBOX_MODE=true`). `npm test`, `npm start`, and static demos never read an AppID or private key and never make network requests.

To run a live probe against Alipay's OpenAPI Sandbox (`openapi-sandbox.dl.alipaydev.com`), supply credentials **only via shell environment variables** (never commit keys or paste them into files):

```bash
export ALIPAY_SANDBOX_MODE=false
export ALIPAY_APP_ID="your-sandbox-app-id"
export ALIPAY_PRIVATE_KEY="$(cat /path/to/sandbox-app-private-key.pem)"
export ALIPAY_PUBLIC_KEY="$(cat /path/to/alipay-sandbox-platform-public-key.pem)"
# Optional (default is already the official OpenAPI sandbox gateway)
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

Unset `ALIPAY_SANDBOX_MODE` (or leave the probe shell) before running `npm test` or `npm start`.

---

## 3. Gateway Security Controls & Error-Code Matrix

1. **Private Key Handling (`ERR_ADAPTER_CONFIG`)**: When `ALIPAY_SANDBOX_MODE=false`, both `ALIPAY_APP_ID` and `ALIPAY_PRIVATE_KEY` (PKCS#8/PKCS#1 PEM or headerless base64) are loaded into a non-enumerable, read-only `crypto.KeyObject`. Malformed or missing keys fail closed without echoing key bytes.
2. **Gateway Anti-SSRF Lock**: In live mode, `gatewayUrl` is taken strictly from `ALIPAY_GATEWAY_URL` (HTTPS only) or the official sandbox default; caller-supplied `gatewayUrl` options are ignored so untrusted callers cannot redirect signed payloads.
3. **Mandatory Platform RSA2 Response Verification (`ERR_GATEWAY_SIGNATURE`)**: `ALIPAY_PUBLIC_KEY` is mandatory in live mode. Every `code: "10000"` response must verify its RSA2 `sign` over the **exact raw JSON bytes** of `<method>_response` (`extractAlipaySignedContent`), AND returned `out_trade_no` / `total_amount` must match the outgoing request.
4. **Honest Settlement State Mapping (`ERR_GATEWAY`)**:
   - `alipay.trade.precreate`: requires `qr_code` or `trade_no` (otherwise throws `ERR_GATEWAY`, `reason: "missing_precreate_proof"`). Maps `WAIT_BUYER_PAY` -> engine status `AWAITING_BUYER_PAYMENT` (never fabricated as `SETTLED`), while holding budget fail-safe against cap bypass.
   - `alipay.trade.pay`: requires `authCode` (otherwise `ERR_VALIDATION` before sending) and requires `trade_no` in the `10000` body (otherwise `ERR_GATEWAY`, `reason: "missing_trade_no"`).
   - Non-`10000` business rejections (e.g., `40004`) throw `ERR_GATEWAY` carrying `subCode`/`subMsg` with zero key material.
