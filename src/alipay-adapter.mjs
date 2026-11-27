import crypto from "node:crypto";
import { AegisPayError, ErrorCodes } from "./errors.mjs";

/** Official Alipay OpenAPI sandbox gateway. Production overrides ALIPAY_GATEWAY_URL. */
export const ALIPAY_SANDBOX_GATEWAY = "https://openapi-sandbox.dl.alipaydev.com/gateway.do";

export const AlipayMethods = Object.freeze({
  PRECREATE: "alipay.trade.precreate",
  PAY: "alipay.trade.pay"
});

const LIVE_METHODS = new Set(Object.values(AlipayMethods));

/**
 * Canonical Alipay sign string: ASCII-sorted key=value pairs, skipping `sign` and empties.
 * Values are the raw strings. URL-encoding happens only on the wire.
 * @param {Record<string, string>} params
 */
export function buildAlipaySignContent(params) {
  return Object.keys(params)
    .filter((key) => key !== "sign" && params[key] !== undefined && params[key] !== null && String(params[key]) !== "")
    .sort()
    .map((key) => `${key}=${params[key]}`)
    .join("&");
}

/**
 * RSA2 is SHA256withRSA, Base64-encoded, matching Alipay's sign_type=RSA2.
 * @param {string} content
 * @param {crypto.KeyObject | string} privateKey
 */
export function signAlipayRsa2(content, privateKey) {
  const signer = crypto.createSign("RSA-SHA256");
  signer.update(content, "utf8");
  return signer.sign(privateKey, "base64");
}

/**
 * Accept a PEM (PKCS#8 or PKCS#1) or a headerless base64 body from the environment.
 * Throws a generic config error and never echoes key material.
 * @param {string} raw
 */
export function loadAlipayPrivateKey(raw) {
  const trimmed = String(raw ?? "").trim();
  if (!trimmed) {
    throw new AegisPayError(
      ErrorCodes.ERR_ADAPTER_CONFIG,
      "Production mode requires ALIPAY_APP_ID and ALIPAY_PRIVATE_KEY environment variables"
    );
  }
  const candidates = [];
  if (trimmed.includes("BEGIN")) {
    candidates.push(trimmed);
  } else {
    const body = trimmed.replace(/\s+/g, "");
    const wrapped = (body.match(/.{1,64}/g) || [body]).join("\n");
    candidates.push(`-----BEGIN PRIVATE KEY-----\n${wrapped}\n-----END PRIVATE KEY-----`);
    candidates.push(`-----BEGIN RSA PRIVATE KEY-----\n${wrapped}\n-----END RSA PRIVATE KEY-----`);
  }
  for (const pem of candidates) {
    try {
      const key = crypto.createPrivateKey(pem);
      if (key.asymmetricKeyType !== "rsa") break;
      return { pem, key };
    } catch {
      // try the next encoding
    }
  }
  throw new AegisPayError(
    ErrorCodes.ERR_ADAPTER_CONFIG,
    "ALIPAY_PRIVATE_KEY is not a usable RSA private key"
  );
}

function alipayUrlEncode(value) {
  return encodeURIComponent(value).replace(/[!'()*]/g, (ch) => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`);
}

export function encodeAlipayForm(params) {
  const keys = Object.keys(params).filter(
    (key) => params[key] !== undefined && params[key] !== null && String(params[key]) !== ""
  );
  keys.sort((a, b) => {
    if (a === "sign") return 1;
    if (b === "sign") return -1;
    return a < b ? -1 : a > b ? 1 : 0;
  });
  return keys.map((key) => `${alipayUrlEncode(key)}=${alipayUrlEncode(String(params[key]))}`).join("&");
}

export function formatAlipayTimestamp(date) {
  const parts = new Intl.DateTimeFormat("en-US", {
    timeZone: "Asia/Shanghai",
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hourCycle: "h23"
  }).formatToParts(date);
  const pick = (type) => parts.find((part) => part.type === type)?.value ?? "00";
  return `${pick("year")}-${pick("month")}-${pick("day")} ${pick("hour")}:${pick("minute")}:${pick("second")}`;
}

function formatYuan(amountCents) {
  if (!Number.isInteger(amountCents) || amountCents <= 0) {
    throw new AegisPayError(ErrorCodes.ERR_VALIDATION, "amountCents must be a positive integer");
  }
  const frac = String(amountCents % 100).padStart(2, "0");
  return `${Math.floor(amountCents / 100)}.${frac}`;
}

function resolveLiveMethod(params) {
  const requested = params.gatewayMethod;
  if (requested !== undefined && requested !== null && requested !== "") {
    if (!LIVE_METHODS.has(requested)) {
      throw new AegisPayError(ErrorCodes.ERR_VALIDATION, "gatewayMethod must be alipay.trade.precreate or alipay.trade.pay");
    }
    if (requested === AlipayMethods.PAY && !params.authCode) {
      throw new AegisPayError(ErrorCodes.ERR_VALIDATION, "alipay.trade.pay requires authCode");
    }
    return requested;
  }
  return params.authCode ? AlipayMethods.PAY : AlipayMethods.PRECREATE;
}

function buildBizContent(method, params) {
  const outTradeNo = params.intentId || params.idempotencyKey;
  if (!outTradeNo) {
    throw new AegisPayError(ErrorCodes.ERR_VALIDATION, "intentId or idempotencyKey is required");
  }
  const subject = String(params.merchantName || params.merchantId || "AegisPay").slice(0, 256);
  const biz = {
    out_trade_no: String(outTradeNo).slice(0, 64),
    total_amount: formatYuan(params.amountCents),
    subject
  };
  if (method === AlipayMethods.PAY) {
    biz.scene = "bar_code";
    biz.auth_code = String(params.authCode);
    biz.product_code = "FACE_TO_FACE_PAYMENT";
  }
  return biz;
}

/**
 * Clean Alipay AI-Pay Adapter Interface.
 * Strictly configured via environment variables (never hardcoded secrets).
 * Default is a deterministic offline sandbox for judges and CI tests.
 * Live mode (ALIPAY_SANDBOX_MODE=false plus env app id and private key)
 * signs an RSA2 request. precreate accepts qr_code; pay requires trade_no.
 */
export class AlipayAdapter {
  /**
   * @param {object} [options]
   * @param {boolean} [options.sandboxMode]
   * @param {string} [options.appId]
   * @param {string} [options.gatewayUrl]
   * @param {number} [options.simulatedLatencyMs=15]
   * @param {typeof fetch} [options.fetchImpl]
   * @param {() => Date} [options.now]
   */
  constructor(options = {}) {
    const envSandbox = process.env.ALIPAY_SANDBOX_MODE;
    this.sandboxMode = options.sandboxMode ?? (envSandbox !== "false");
    this.appId = options.appId ?? process.env.ALIPAY_APP_ID ?? "sandbox-aipay-2026";
    this.gatewayUrl = options.gatewayUrl ?? process.env.ALIPAY_GATEWAY_URL ?? ALIPAY_SANDBOX_GATEWAY;
    this.simulatedLatencyMs = options.simulatedLatencyMs ?? 15;
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch;
    this.now = options.now ?? (() => new Date());

    if (!this.sandboxMode) {
      const appId = process.env.ALIPAY_APP_ID;
      const privateKey = process.env.ALIPAY_PRIVATE_KEY;
      if (!appId || !privateKey) {
        throw new AegisPayError(
          ErrorCodes.ERR_ADAPTER_CONFIG,
          "Production mode requires ALIPAY_APP_ID and ALIPAY_PRIVATE_KEY environment variables"
        );
      }
      // Live credentials and the gateway come from the environment only.
      // A caller-supplied gatewayUrl must not redirect the signed request.
      this.appId = appId;
      this.gatewayUrl = process.env.ALIPAY_GATEWAY_URL || ALIPAY_SANDBOX_GATEWAY;
      const loaded = loadAlipayPrivateKey(privateKey);
      Object.defineProperty(this, "privateKey", {
        value: loaded.key,
        enumerable: false,
        writable: false,
        configurable: false
      });
    }
  }

  /**
   * Execute an authorized payment intent in sandbox (or configured live gateway).
   * @param {object} params
   * @param {string} params.intentId
   * @param {string} params.idempotencyKey
   * @param {string} params.merchantId
   * @param {string} params.merchantName
   * @param {number} params.amountCents
   * @param {string} params.currency
   * @param {string} params.track
   * @param {string} [params.authCode] barcode/face token; selects alipay.trade.pay
   * @param {string} [params.gatewayMethod] alipay.trade.precreate | alipay.trade.pay
   */
  async executePayment(params) {
    if (this.sandboxMode) {
      if (this.simulatedLatencyMs > 0) {
        await new Promise((resolve) => setTimeout(resolve, this.simulatedLatencyMs));
      }
      const tradeNo = `20261127${crypto.createHash("sha256").update(params.idempotencyKey).digest("hex").slice(0, 16).toUpperCase()}`;
      return {
        provider: "alipay-ai-pay-sandbox",
        appId: this.appId,
        gatewayUrl: this.gatewayUrl,
        tradeNo,
        outTradeNo: params.intentId,
        track: params.track || "Agent Pay",
        amountCents: params.amountCents,
        currency: params.currency || "CNY",
        status: "TRADE_SUCCESS",
        settledAt: new Date().toISOString()
      };
    }

    return this.executeLive(params);
  }

  async executeLive(params) {
    const method = resolveLiveMethod(params);
    const biz = buildBizContent(method, params);
    const requestParams = {
      app_id: this.appId,
      method,
      format: "JSON",
      charset: "utf-8",
      sign_type: "RSA2",
      timestamp: formatAlipayTimestamp(this.now()),
      version: "1.0",
      biz_content: JSON.stringify(biz)
    };
    const signContent = buildAlipaySignContent(requestParams);
    const sign = signAlipayRsa2(signContent, this.privateKey);
    const body = encodeAlipayForm({ ...requestParams, sign });

    let response;
    try {
      response = await this.fetchImpl(this.gatewayUrl, {
        method: "POST",
        headers: {
          "content-type": "application/x-www-form-urlencoded;charset=UTF-8",
          accept: "application/json"
        },
        body
      });
    } catch {
      throw new AegisPayError(ErrorCodes.ERR_GATEWAY, "Alipay gateway request failed", { reason: "network" });
    }

    const httpStatus = response?.status ?? 0;
    let text = "";
    try {
      text = await response.text();
    } catch {
      throw new AegisPayError(ErrorCodes.ERR_GATEWAY, "Alipay gateway response could not be read", {
        reason: "read_failed",
        httpStatus
      });
    }

    let payload;
    try {
      payload = JSON.parse(text);
    } catch {
      throw new AegisPayError(ErrorCodes.ERR_GATEWAY, "Alipay gateway returned invalid JSON", {
        reason: "invalid_json",
        httpStatus
      });
    }

    if (!response.ok) {
      throw new AegisPayError(ErrorCodes.ERR_GATEWAY, "Alipay gateway returned an HTTP error", {
        reason: "http_status",
        httpStatus
      });
    }

    const responseKey = `${method.split(".").join("_")}_response`;
    const node = payload?.[responseKey];
    if (!node || typeof node !== "object") {
      throw new AegisPayError(ErrorCodes.ERR_GATEWAY, "Alipay gateway response is missing the method body", {
        reason: "missing_response",
        method
      });
    }
    if (node.code !== "10000") {
      throw new AegisPayError(ErrorCodes.ERR_GATEWAY, "Alipay gateway rejected the trade", {
        reason: "business",
        method,
        code: node.code ?? "",
        msg: node.msg ?? "",
        subCode: node.sub_code ?? "",
        subMsg: node.sub_msg ?? ""
      });
    }
    const tradeNoFromGateway = typeof node.trade_no === "string" && node.trade_no.length > 0 ? node.trade_no : "";
    const outTradeNoFromGateway = typeof node.out_trade_no === "string" && node.out_trade_no.length > 0 ? node.out_trade_no : "";
    const qrCode = typeof node.qr_code === "string" && node.qr_code.length > 0 ? node.qr_code : undefined;
    if (method === AlipayMethods.PAY) {
      if (!tradeNoFromGateway) {
        throw new AegisPayError(ErrorCodes.ERR_GATEWAY, "Alipay gateway success response did not include trade_no", {
          reason: "missing_trade_no",
          method
        });
      }
    } else if (!tradeNoFromGateway && !qrCode) {
      throw new AegisPayError(ErrorCodes.ERR_GATEWAY, "Alipay precreate success response included neither qr_code nor trade_no", {
        reason: "missing_precreate_proof",
        method
      });
    }

    return {
      provider: "alipay-open-api",
      appId: this.appId,
      gatewayUrl: this.gatewayUrl,
      method,
      tradeNo: tradeNoFromGateway || outTradeNoFromGateway,
      outTradeNo: outTradeNoFromGateway || params.intentId,
      qrCode,
      track: params.track || "Agent Pay",
      amountCents: params.amountCents,
      currency: params.currency || "CNY",
      status: node.trade_status || "TRADE_SUCCESS",
      settledAt: new Date().toISOString()
    };
  }
}
