import { describe, it } from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import {
  AlipayAdapter,
  AlipayMethods,
  ALIPAY_SANDBOX_GATEWAY,
  buildAlipaySignContent,
  loadAlipayPrivateKey
} from "../src/alipay-adapter.mjs";
import { ErrorCodes } from "../src/errors.mjs";

const FIXED_NOW = new Date("2026-11-27T04:08:09.000Z");

function generateRsaPem() {
  return crypto.generateKeyPairSync("rsa", {
    modulusLength: 2048,
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
    publicKeyEncoding: { type: "spki", format: "pem" }
  });
}

function snapshotEnv() {
  return {
    ALIPAY_SANDBOX_MODE: process.env.ALIPAY_SANDBOX_MODE,
    ALIPAY_APP_ID: process.env.ALIPAY_APP_ID,
    ALIPAY_PRIVATE_KEY: process.env.ALIPAY_PRIVATE_KEY,
    ALIPAY_GATEWAY_URL: process.env.ALIPAY_GATEWAY_URL,
    ALIPAY_PUBLIC_KEY: process.env.ALIPAY_PUBLIC_KEY
  };
}

// Simulated Alipay platform key pair: the gateway signs responses with it,
// and the adapter verifies with ALIPAY_PUBLIC_KEY.
const ALIPAY_PLATFORM = generateRsaPem();

function signedGatewayText(responseKey, node, platformPrivatePem = ALIPAY_PLATFORM.privateKey) {
  const raw = JSON.stringify(node);
  const signer = crypto.createSign("RSA-SHA256");
  signer.update(raw, "utf8");
  return `{"${responseKey}":${raw},"sign":"${signer.sign(platformPrivatePem, "base64")}"}`;
}

function restoreEnv(prev) {
  for (const [key, value] of Object.entries(prev)) {
    if (value === undefined) delete process.env[key];
    else process.env[key] = value;
  }
}

function decodeForm(body) {
  const out = {};
  for (const part of body.split("&")) {
    const eq = part.indexOf("=");
    const key = decodeURIComponent(part.slice(0, eq));
    const value = decodeURIComponent(part.slice(eq + 1));
    out[key] = value;
  }
  return out;
}

function assertKeyNotLeaked(text, privatePem) {
  const marker = privatePem.replace(/-----[^-]+-----/g, "").replace(/\s+/g, "").slice(0, 32);
  assert.equal(text.includes(marker), false);
  assert.equal(text.includes("PRIVATE KEY"), false);
}

function paymentParams(extra = {}) {
  return {
    intentId: "ap_intent_29",
    idempotencyKey: "idem-29",
    merchantId: "qwen-api-gateway",
    merchantName: "Qwen API",
    amountCents: 1234,
    currency: "CNY",
    track: "Skill Pay",
    ...extra
  };
}

describe("AlipayAdapter RSA2 live gateway", { concurrency: false }, () => {
  it("34. default constructor stays on the offline sandbox and never calls fetch", async () => {
    const prev = snapshotEnv();
    delete process.env.ALIPAY_SANDBOX_MODE;
    let calls = 0;
    const fetchImpl = async () => {
      calls += 1;
      throw new Error("fetch must not run");
    };
    try {
      const adapter = new AlipayAdapter({ simulatedLatencyMs: 0, fetchImpl });
      assert.equal(adapter.sandboxMode, true);
      assert.equal(adapter.gatewayUrl, ALIPAY_SANDBOX_GATEWAY);
      const settled = await adapter.executePayment(paymentParams());
      assert.equal(settled.provider, "alipay-ai-pay-sandbox");
      assert.equal(settled.status, "TRADE_SUCCESS");
      assert.equal(settled.outTradeNo, "ap_intent_29");
      const expected = `20261127${crypto.createHash("sha256").update("idem-29").digest("hex").slice(0, 16).toUpperCase()}`;
      assert.equal(settled.tradeNo, expected);
      assert.equal(calls, 0);
      assert.equal(Object.keys(adapter).includes("privateKey"), false);
    } finally {
      restoreEnv(prev);
    }
  });

  it("35. sandboxMode option wins over ALIPAY_SANDBOX_MODE=false", async () => {
    const prev = snapshotEnv();
    process.env.ALIPAY_SANDBOX_MODE = "false";
    delete process.env.ALIPAY_APP_ID;
    delete process.env.ALIPAY_PRIVATE_KEY;
    try {
      const adapter = new AlipayAdapter({ sandboxMode: true, simulatedLatencyMs: 0 });
      const settled = await adapter.executePayment(paymentParams());
      assert.equal(settled.provider, "alipay-ai-pay-sandbox");
    } finally {
      restoreEnv(prev);
    }
  });

  it("36. live mode without env credentials still throws ERR_ADAPTER_CONFIG", () => {
    const prev = snapshotEnv();
    delete process.env.ALIPAY_APP_ID;
    delete process.env.ALIPAY_PRIVATE_KEY;
    try {
      assert.throws(
        () => new AlipayAdapter({ sandboxMode: false, simulatedLatencyMs: 0 }),
        (err) => err.code === ErrorCodes.ERR_ADAPTER_CONFIG
      );
      process.env.ALIPAY_APP_ID = "app-only";
      assert.throws(
        () => new AlipayAdapter({ sandboxMode: false, simulatedLatencyMs: 0 }),
        (err) => err.code === ErrorCodes.ERR_ADAPTER_CONFIG && !String(err.message).includes("app-only-secret")
      );
    } finally {
      restoreEnv(prev);
    }
  });

  it("37. alipay.trade.pay posts a verifiable RSA2 body and returns trade_no", async () => {
    const prev = snapshotEnv();
    const { privateKey, publicKey } = generateRsaPem();
    process.env.ALIPAY_SANDBOX_MODE = "false";
    process.env.ALIPAY_APP_ID = "2026000000000001";
    process.env.ALIPAY_PRIVATE_KEY = privateKey;
    process.env.ALIPAY_PUBLIC_KEY = ALIPAY_PLATFORM.publicKey;
    delete process.env.ALIPAY_GATEWAY_URL;
    let captured;
    const fetchImpl = async (url, init) => {
      captured = { url, init };
      const response = {
        ok: true,
        status: 200,
        async text() {
          return signedGatewayText("alipay_trade_pay_response", {
            code: "10000",
            msg: "Success",
            trade_no: "2026112722001400000001",
            out_trade_no: "ap_intent_29",
            total_amount: "12.34",
            trade_status: "TRADE_SUCCESS"
          });
        }
      };
      return response;
    };
    try {
      const adapter = new AlipayAdapter({
        simulatedLatencyMs: 0,
        fetchImpl,
        now: () => FIXED_NOW,
        appId: "must-not-override-env"
      });
      assert.equal(adapter.appId, "2026000000000001");
      assert.equal(adapter.gatewayUrl, ALIPAY_SANDBOX_GATEWAY);
      const settled = await adapter.executePayment(paymentParams({ authCode: "28763443825664394" }));
      assert.equal(settled.tradeNo, "2026112722001400000001");
      assert.equal(settled.provider, "alipay-open-api");
      assert.equal(settled.method, AlipayMethods.PAY);
      assert.equal(settled.status, "TRADE_SUCCESS");
      assert.equal(captured.url, ALIPAY_SANDBOX_GATEWAY);
      assert.equal(captured.init.method, "POST");
      const form = decodeForm(captured.init.body);
      assert.equal(form.app_id, "2026000000000001");
      assert.equal(form.method, AlipayMethods.PAY);
      assert.equal(form.sign_type, "RSA2");
      assert.equal(form.charset, "utf-8");
      assert.equal(form.timestamp, "2026-11-27 12:08:09");
      const biz = JSON.parse(form.biz_content);
      assert.equal(biz.total_amount, "12.34");
      assert.equal(biz.auth_code, "28763443825664394");
      assert.equal(biz.scene, "bar_code");
      assert.equal(biz.out_trade_no, "ap_intent_29");
      const content = buildAlipaySignContent(form);
      const verifier = crypto.createVerify("RSA-SHA256");
      verifier.update(content, "utf8");
      assert.equal(verifier.verify(publicKey, form.sign, "base64"), true);
      assertKeyNotLeaked(captured.init.body, privateKey);
      assertKeyNotLeaked(JSON.stringify(settled), privateKey);
      assert.equal(Object.keys(adapter).includes("privateKey"), false);
    } finally {
      restoreEnv(prev);
    }
  });

  it("38. alipay.trade.precreate signs RSA2 and parses trade_no from the method body", async () => {
    const prev = snapshotEnv();
    const { privateKey, publicKey } = generateRsaPem();
    process.env.ALIPAY_SANDBOX_MODE = "false";
    process.env.ALIPAY_APP_ID = "2026000000000002";
    process.env.ALIPAY_PRIVATE_KEY = privateKey;
    process.env.ALIPAY_PUBLIC_KEY = ALIPAY_PLATFORM.publicKey;
    process.env.ALIPAY_GATEWAY_URL = "https://openapi.alipay.com/gateway.do";
    let captured;
    const fetchImpl = async (url, init) => {
      captured = { url, init };
      return {
        ok: true,
        status: 200,
        async text() {
          return signedGatewayText("alipay_trade_precreate_response", {
            code: "10000",
            msg: "Success",
            trade_no: "2026112722001400000099",
            out_trade_no: "ap_intent_29",
            qr_code: "https://qr.alipay.com/example"
          });
        }
      };
    };
    try {
      const adapter = new AlipayAdapter({ simulatedLatencyMs: 0, fetchImpl, now: () => FIXED_NOW });
      const settled = await adapter.executePayment(paymentParams({ gatewayMethod: AlipayMethods.PRECREATE }));
      assert.equal(adapter.gatewayUrl, "https://openapi.alipay.com/gateway.do");
      assert.equal(captured.url, "https://openapi.alipay.com/gateway.do");
      assert.equal(settled.tradeNo, "2026112722001400000099");
      assert.equal(settled.method, AlipayMethods.PRECREATE);
      assert.equal(settled.qrCode, "https://qr.alipay.com/example");
      const form = decodeForm(captured.init.body);
      assert.equal(form.method, AlipayMethods.PRECREATE);
      const biz = JSON.parse(form.biz_content);
      assert.equal(biz.auth_code, undefined);
      assert.equal(biz.total_amount, "12.34");
      const content = buildAlipaySignContent(form);
      const verifier = crypto.createVerify("RSA-SHA256");
      verifier.update(content, "utf8");
      assert.equal(verifier.verify(publicKey, form.sign, "base64"), true);
    } finally {
      restoreEnv(prev);
    }
  });

  it("39. headerless PKCS#8 base64 from the environment still signs", async () => {
    const prev = snapshotEnv();
    const { privateKey, publicKey } = generateRsaPem();
    const headerless = privateKey.replace(/-----[^-]+-----/g, "").replace(/\s+/g, "");
    process.env.ALIPAY_SANDBOX_MODE = "false";
    process.env.ALIPAY_APP_ID = "2026000000000003";
    process.env.ALIPAY_PRIVATE_KEY = headerless;
    process.env.ALIPAY_PUBLIC_KEY = ALIPAY_PLATFORM.publicKey;
    const fetchImpl = async (_url, init) => {
      const form = decodeForm(init.body);
      const verifier = crypto.createVerify("RSA-SHA256");
      verifier.update(buildAlipaySignContent(form), "utf8");
      assert.equal(verifier.verify(publicKey, form.sign, "base64"), true);
      assertKeyNotLeaked(init.body, privateKey);
      return {
        ok: true,
        status: 200,
        async text() {
          return signedGatewayText("alipay_trade_precreate_response", {
            code: "10000",
            msg: "Success",
            trade_no: "T-HEADERLESS",
            out_trade_no: "ap_intent_29"
          });
        }
      };
    };
    try {
      const loaded = loadAlipayPrivateKey(headerless);
      assert.equal(loaded.key.asymmetricKeyType, "rsa");
      const adapter = new AlipayAdapter({ simulatedLatencyMs: 0, fetchImpl, now: () => FIXED_NOW });
      const settled = await adapter.executePayment(paymentParams());
      assert.equal(settled.tradeNo, "T-HEADERLESS");
    } finally {
      restoreEnv(prev);
    }
  });

  it("40. business rejection, missing trade_no, HTTP error, invalid JSON, and network failure", async () => {
    const prev = snapshotEnv();
    const { privateKey } = generateRsaPem();
    process.env.ALIPAY_SANDBOX_MODE = "false";
    process.env.ALIPAY_APP_ID = "2026000000000004";
    process.env.ALIPAY_PRIVATE_KEY = privateKey;
    process.env.ALIPAY_PUBLIC_KEY = ALIPAY_PLATFORM.publicKey;

    const scripted = (impl) => new AlipayAdapter({ simulatedLatencyMs: 0, fetchImpl: impl, now: () => FIXED_NOW });
    const jsonResponse = (status, obj) => async () => ({
      ok: status >= 200 && status < 300,
      status,
      async text() {
        const keys = Object.keys(obj);
        // Success bodies are signed like the real gateway; error bodies stay plain.
        if (keys.length === 1 && keys[0].endsWith("_response") && obj[keys[0]].code === "10000") {
          return signedGatewayText(keys[0], obj[keys[0]]);
        }
        return JSON.stringify(obj);
      }
    });

    try {
      await assert.rejects(
        () =>
          scripted(
            jsonResponse(200, {
              alipay_trade_precreate_response: {
                code: "40004",
                msg: "Business Failed",
                sub_code: "ACQ.INVALID_PARAMETER",
                sub_msg: "参数无效"
              }
            })
          ).executePayment(paymentParams()),
        (err) =>
          err.code === ErrorCodes.ERR_GATEWAY &&
          err.details.reason === "business" &&
          err.details.subCode === "ACQ.INVALID_PARAMETER" &&
          !JSON.stringify(err.details).includes("PRIVATE")
      );

      await assert.rejects(
        () =>
          scripted(
            jsonResponse(200, {
              alipay_trade_precreate_response: { code: "10000", msg: "Success", out_trade_no: "ap_intent_29" }
            })
          ).executePayment(paymentParams()),
        (err) => err.code === ErrorCodes.ERR_GATEWAY && err.details.reason === "missing_precreate_proof"
      );

      await assert.rejects(
        () =>
          scripted(
            jsonResponse(200, {
              alipay_trade_pay_response: { code: "10000", msg: "Success", out_trade_no: "ap_intent_29" }
            })
          ).executePayment(paymentParams({ authCode: "28763443825664394" })),
        (err) => err.code === ErrorCodes.ERR_GATEWAY && err.details.reason === "missing_trade_no" && err.details.method === AlipayMethods.PAY
      );

      await assert.rejects(
        () => scripted(jsonResponse(500, { error: "down" })).executePayment(paymentParams()),
        (err) => err.code === ErrorCodes.ERR_GATEWAY && err.details.reason === "http_status" && err.details.httpStatus === 500
      );

      await assert.rejects(
        () =>
          scripted(async () => ({
            ok: true,
            status: 200,
            async text() {
              return "<html>not json";
            }
          })).executePayment(paymentParams()),
        (err) => err.code === ErrorCodes.ERR_GATEWAY && err.details.reason === "invalid_json"
      );

      await assert.rejects(
        () => scripted(async () => {
          throw new Error(`connect ECONNREFUSED secret ${privateKey.slice(0, 40)}`);
        }).executePayment(paymentParams()),
        (err) => {
          assert.equal(err.code, ErrorCodes.ERR_GATEWAY);
          assert.equal(err.details.reason, "network");
          assertKeyNotLeaked(`${err.message} ${JSON.stringify(err.details)}`, privateKey);
          return true;
        }
      );

      await assert.rejects(
        () => scripted(async () => ({ ok: true, status: 200, async text() { return JSON.stringify({ unexpected: true }); } })).executePayment(paymentParams()),
        (err) => err.code === ErrorCodes.ERR_GATEWAY && err.details.reason === "missing_response"
      );
    } finally {
      restoreEnv(prev);
    }
  });

  it("41. a malformed private key is rejected without echoing the secret", () => {
    const prev = snapshotEnv();
    const junk = "not-a-real-key-material-ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
    process.env.ALIPAY_SANDBOX_MODE = "false";
    process.env.ALIPAY_APP_ID = "2026000000000005";
    process.env.ALIPAY_PRIVATE_KEY = junk;
    try {
      assert.throws(
        () => new AlipayAdapter({ sandboxMode: false }),
        (err) => {
          assert.equal(err.code, ErrorCodes.ERR_ADAPTER_CONFIG);
          assert.equal(String(err.message).includes(junk), false);
          assert.equal(JSON.stringify(err.details).includes(junk), false);
          return true;
        }
      );
    } finally {
      restoreEnv(prev);
    }
  });

  it("43. alipay.trade.precreate code 10000 with qr_code and no trade_no succeeds as WAIT_BUYER_PAY", async () => {
    const prev = snapshotEnv();
    const { privateKey } = generateRsaPem();
    process.env.ALIPAY_SANDBOX_MODE = "false";
    process.env.ALIPAY_APP_ID = "2026000000000043";
    process.env.ALIPAY_PRIVATE_KEY = privateKey;
    process.env.ALIPAY_PUBLIC_KEY = ALIPAY_PLATFORM.publicKey;
    const fetchImpl = async () => ({
      ok: true,
      status: 200,
      async text() {
        return signedGatewayText("alipay_trade_precreate_response", {
          code: "10000",
          msg: "Success",
          out_trade_no: "ap_intent_29",
          qr_code: "https://qr.alipay.com/bax_sandbox_demo"
        });
      }
    });
    try {
      const adapter = new AlipayAdapter({ simulatedLatencyMs: 0, fetchImpl, now: () => FIXED_NOW });
      const settled = await adapter.executePayment(paymentParams());
      assert.equal(settled.method, AlipayMethods.PRECREATE);
      assert.equal(settled.qrCode, "https://qr.alipay.com/bax_sandbox_demo");
      assert.equal(settled.outTradeNo, "ap_intent_29");
      assert.equal(settled.tradeNo, "ap_intent_29");
      // Red-team fix: a precreate QR code is not a paid trade.
      assert.equal(settled.status, "WAIT_BUYER_PAY");
    } finally {
      restoreEnv(prev);
    }
  });

  it("42. alipay.trade.pay without authCode is a validation error and does not call fetch", async () => {
    const prev = snapshotEnv();
    const { privateKey } = generateRsaPem();
    process.env.ALIPAY_SANDBOX_MODE = "false";
    process.env.ALIPAY_APP_ID = "2026000000000006";
    process.env.ALIPAY_PRIVATE_KEY = privateKey;
    process.env.ALIPAY_PUBLIC_KEY = ALIPAY_PLATFORM.publicKey;
    let calls = 0;
    try {
      const adapter = new AlipayAdapter({
        simulatedLatencyMs: 0,
        fetchImpl: async () => {
          calls += 1;
          throw new Error("no network");
        }
      });
      await assert.rejects(
        () => adapter.executePayment(paymentParams({ gatewayMethod: AlipayMethods.PAY })),
        (err) => err.code === ErrorCodes.ERR_VALIDATION
      );
      await assert.rejects(
        () => adapter.executePayment(paymentParams({ gatewayMethod: "alipay.trade.refund" })),
        (err) => err.code === ErrorCodes.ERR_VALIDATION
      );
      assert.equal(calls, 0);
    } finally {
      restoreEnv(prev);
    }
  });
});
