import crypto from "node:crypto";
import { AegisPayError, ErrorCodes } from "./errors.mjs";
import { canonicalSessionId, canonicalToken, stableStringify } from "./normalize.mjs";

// Denylist/allowlist tokens: NFKC-folded, invisible chars stripped, trimmed, lowercased.
// "darkweb-proxy-node\u200b" or fullwidth look-alikes no longer bypass an exact match.
const normalizeDenylistToken = canonicalToken;

/**
 * Deterministic Spend-Cap Circuit Breakers, Idempotent Ledger,
 * Session Revocation, and HMAC-SHA256 Signed Receipt Verification.
 */
export class PolicyEngine {
  /**
   * @param {object} [policy]
   * @param {number} [policy.perTxCapCents=50000] Max single tx (default ¥500.00)
   * @param {number} [policy.dailyCapCents=100000] Max rolling 24h spend (default ¥1000.00)
   * @param {number} [policy.maxTxPerMinute=5] Velocity circuit breaker
   * @param {string[]} [policy.merchantAllowlist] If non-empty, only these merchants allowed
   * @param {string[]} [policy.merchantDenylist] Explicitly blocked merchants
   * @param {string[]} [policy.categoryDenylist] Explicitly blocked categories
   * @param {string} [signingSecret] Optional override for tests; defaults to env or ephemeral key
   */
  constructor(policy = {}, signingSecret) {
    this.policy = {
      perTxCapCents: policy.perTxCapCents ?? 50000,
      dailyCapCents: policy.dailyCapCents ?? 100000,
      maxTxPerMinute: policy.maxTxPerMinute ?? 5,
      merchantAllowlist: new Set((policy.merchantAllowlist ?? []).map(normalizeDenylistToken)),
      merchantDenylist: new Set(
        (policy.merchantDenylist ?? ["unverified-crypto-mixer", "darkweb-proxy-node"]).map(normalizeDenylistToken)
      ),
      categoryDenylist: new Set(
        (policy.categoryDenylist ?? ["gambling", "unlicensed-forex"]).map(normalizeDenylistToken)
      )
    };

    // Ephemeral CSPRNG secret in sandbox if env var is not set (never hardcoded!)
    this.signingSecret = signingSecret || process.env.AEGISPAY_SIGNING_SECRET || crypto.randomBytes(32).toString("hex");

    /** @type {Set<string>} */
    this.inFlightKeys = new Set();
    /** @type {Map<string, { payloadHash: string, receipt: object }>} */
    this.idempotencyLedger = new Map();
    /** @type {Array<{ timestampMs: number, amountCents: number, merchantId: string, intentId: string }>} */
    this.spendHistory = [];
    /**
     * Spend held synchronously before the adapter await.
     * Counted by caps and velocity until commit or release.
     * @type {Array<{ idempotencyKey: string, timestampMs: number, amountCents: number, merchantId: string }>}
     */
    this.inFlightReservations = [];
    /** @type {Map<string, { revokedAt: string, reason: string }>} */
    this.revokedSessions = new Map();
  }

  /**
   * @param {string} sessionId
   * @param {string} [reason]
   */
  revokeSession(sessionId, reason = "User/supervisor revoked agent session") {
    if (!sessionId || typeof sessionId !== "string" || !canonicalToken(sessionId)) {
      throw new AegisPayError(ErrorCodes.ERR_VALIDATION, "sessionId is required");
    }
    const canonical = canonicalSessionId(sessionId);
    const record = {
      sessionId: canonical,
      revokedAt: new Date().toISOString(),
      reason: typeof reason === "string" && reason ? reason.slice(0, 256) : "User/supervisor revoked agent session"
    };
    this.revokedSessions.set(canonical, record);
    return record;
  }

  /**
   * @param {string} sessionId
   */
  assertSessionActive(sessionId) {
    const canonical = canonicalSessionId(sessionId);
    if (this.revokedSessions.has(canonical)) {
      const info = this.revokedSessions.get(canonical);
      throw new AegisPayError(
        ErrorCodes.ERR_SESSION_REVOKED,
        `Agent session '${canonical}' has been revoked`,
        info
      );
    }
  }

  /**
   * Compute canonical hash of payment parameters for idempotency verification.
   * @param {object} intent
   */
  hashIntentPayload(intent) {
    const canonical = JSON.stringify({
      sessionId: intent.sessionId || "default-session",
      merchantId: intent.merchantId,
      amountCents: intent.amountCents,
      currency: intent.currency || "CNY",
      category: intent.category || "ai-service"
    });
    return crypto.createHash("sha256").update(canonical).digest("hex");
  }

  /**
   * Prune spend entries older than 24h and return current rolling metrics.
   * @param {number} [nowMs]
   */
  getBudgetSnapshot(nowMs = Date.now()) {
    const dayAgo = nowMs - 24 * 60 * 60 * 1000;
    const minAgo = nowMs - 60 * 1000;
    this.spendHistory = this.spendHistory.filter((entry) => entry.timestampMs >= dayAgo);

    const reservedCents = this.inFlightReservations.reduce((sum, entry) => sum + entry.amountCents, 0);
    const spent24hCents = this.spendHistory.reduce((sum, entry) => sum + entry.amountCents, 0) + reservedCents;
    const txLastMinute =
      this.spendHistory.filter((entry) => entry.timestampMs >= minAgo).length + this.inFlightReservations.length;

    return {
      perTxCapCents: this.policy.perTxCapCents,
      dailyCapCents: this.policy.dailyCapCents,
      spent24hCents,
      remaining24hCents: Math.max(0, this.policy.dailyCapCents - spent24hCents),
      maxTxPerMinute: this.policy.maxTxPerMinute,
      txLastMinute,
      remainingTxThisMinute: Math.max(0, this.policy.maxTxPerMinute - txLastMinute),
      revokedSessionCount: this.revokedSessions.size
    };
  }

  /**
   * Enforce deterministic spend-cap, allowlist/denylist, and velocity circuit breakers.
   * @param {object} intent
   * @param {number} [nowMs]
   * @param {{ reserve?: boolean }} [options] When reserve is set, hold the amount before any await.
   */
  enforcePolicy(intent, nowMs = Date.now(), options = {}) {
    this.assertSessionActive(intent.sessionId);

    if (!Number.isInteger(intent.amountCents) || intent.amountCents <= 0) {
      throw new AegisPayError(ErrorCodes.ERR_VALIDATION, "amountCents must be a positive integer");
    }

    const merchantToken = normalizeDenylistToken(intent.merchantId);
    if (this.policy.merchantDenylist.has(merchantToken)) {
      throw new AegisPayError(
        ErrorCodes.ERR_MERCHANT_BLOCKED,
        `Merchant '${intent.merchantId}' is on the denylist`,
        { merchantId: intent.merchantId }
      );
    }

    if (this.policy.merchantAllowlist.size > 0 && !this.policy.merchantAllowlist.has(merchantToken)) {
      throw new AegisPayError(
        ErrorCodes.ERR_MERCHANT_BLOCKED,
        `Merchant '${intent.merchantId}' is not in the allowlist`,
        { merchantId: intent.merchantId }
      );
    }

    const category = normalizeDenylistToken(intent.category || "ai-service");
    if (this.policy.categoryDenylist.has(category)) {
      throw new AegisPayError(
        ErrorCodes.ERR_CATEGORY_BLOCKED,
        `Category '${category}' is blocked by spend policy`,
        { category }
      );
    }

    if (intent.amountCents > this.policy.perTxCapCents) {
      throw new AegisPayError(
        ErrorCodes.ERR_CAP_EXCEEDED,
        `Amount ${intent.amountCents}c exceeds per-transaction cap of ${this.policy.perTxCapCents}c`,
        { amountCents: intent.amountCents, perTxCapCents: this.policy.perTxCapCents }
      );
    }

    const snapshot = this.getBudgetSnapshot(nowMs);

    if (snapshot.txLastMinute >= this.policy.maxTxPerMinute) {
      throw new AegisPayError(
        ErrorCodes.ERR_VELOCITY_EXCEEDED,
        `Velocity limit reached (${snapshot.txLastMinute}/${this.policy.maxTxPerMinute} tx in 60s)`,
        snapshot
      );
    }

    if (snapshot.spent24hCents + intent.amountCents > this.policy.dailyCapCents) {
      throw new AegisPayError(
        ErrorCodes.ERR_CAP_EXCEEDED,
        `Payment of ${intent.amountCents}c would exceed 24h cap (${snapshot.spent24hCents}/${this.policy.dailyCapCents}c used)`,
        {
          amountCents: intent.amountCents,
          spent24hCents: snapshot.spent24hCents,
          dailyCapCents: this.policy.dailyCapCents,
          remaining24hCents: snapshot.remaining24hCents
        }
      );
    }

    if (options.reserve) {
      this.inFlightReservations.push({
        idempotencyKey: intent.idempotencyKey,
        timestampMs: nowMs,
        amountCents: intent.amountCents,
        merchantId: intent.merchantId
      });
    }

    return snapshot;
  }

  /**
   * Drop a pre-await spend hold. Safe to call when no hold exists.
   * @param {string} idempotencyKey
   */
  releaseSpendReservation(idempotencyKey) {
    this.inFlightReservations = this.inFlightReservations.filter((entry) => entry.idempotencyKey !== idempotencyKey);
  }

  /**
   * Acquire synchronous in-flight lock or return idempotent replay.
   * @param {string} idempotencyKey
   * @param {string} payloadHash
   */
  acquireIdempotencyLock(idempotencyKey, payloadHash) {
    if (!idempotencyKey || typeof idempotencyKey !== "string") {
      throw new AegisPayError(ErrorCodes.ERR_VALIDATION, "idempotencyKey is required");
    }

    if (this.inFlightKeys.has(idempotencyKey)) {
      throw new AegisPayError(
        ErrorCodes.ERR_DUPLICATE_INTENT,
        `Concurrent duplicate payment blocked for idempotencyKey '${idempotencyKey}'`,
        { idempotencyKey, reason: "IN_FLIGHT_LOCK" }
      );
    }

    const existing = this.idempotencyLedger.get(idempotencyKey);
    if (existing) {
      if (existing.payloadHash !== payloadHash) {
        throw new AegisPayError(
          ErrorCodes.ERR_DUPLICATE_INTENT,
          `Idempotency key '${idempotencyKey}' already used with different payment parameters`,
          { idempotencyKey, reason: "PAYLOAD_MISMATCH" }
        );
      }
      return { replay: true, receipt: existing.receipt };
    }

    this.inFlightKeys.add(idempotencyKey);
    return { replay: false, receipt: null };
  }

  /**
   * Release in-flight lock after execution or failure.
   * @param {string} idempotencyKey
   */
  releaseIdempotencyLock(idempotencyKey) {
    this.inFlightKeys.delete(idempotencyKey);
  }

  /**
   * Sign a settled payment receipt with HMAC-SHA256.
   * @param {object} payload
   */
  signReceipt(payload) {
    const signature = this.computeReceiptMac(payload);
    return {
      ...payload,
      signatureAlg: "HMAC-SHA256",
      signature
    };
  }

  /**
   * HMAC over sorted-key canonical JSON with a domain-separation prefix,
   * so key order does not matter and the MAC cannot be replayed as another message type.
   * @param {object} unsigned
   */
  computeReceiptMac(unsigned) {
    return crypto
      .createHmac("sha256", this.signingSecret)
      .update(`aegispay.receipt.v1\n${stableStringify(unsigned)}`)
      .digest("hex");
  }

  /**
   * Verify a signed receipt against the engine's HMAC-SHA256 key.
   * `ledgerMatch` is true only when this engine actually settled the receipt.
   * @param {object} receipt
   */
  verifyReceipt(receipt) {
    if (!receipt || typeof receipt !== "object" || Array.isArray(receipt) || !receipt.signature) {
      return { valid: false, reason: "Missing signature" };
    }
    const { signature, signatureAlg, ...unsigned } = receipt;
    if (signatureAlg !== "HMAC-SHA256") {
      return { valid: false, reason: "Unsupported signature algorithm" };
    }
    if (typeof signature !== "string" || !/^[0-9a-f]{64}$/i.test(signature)) {
      return { valid: false, reason: "Malformed signature" };
    }
    const expected = this.computeReceiptMac(unsigned);
    const sigBuf = Buffer.from(signature.toLowerCase(), "hex");
    const expBuf = Buffer.from(expected, "hex");
    const valid = sigBuf.length === expBuf.length && crypto.timingSafeEqual(sigBuf, expBuf);
    const entry = typeof unsigned.idempotencyKey === "string" ? this.idempotencyLedger.get(unsigned.idempotencyKey) : undefined;
    const ledgerMatch = Boolean(valid && entry && entry.receipt.signature === signature.toLowerCase());
    return { valid, ledgerMatch, reason: valid ? "Signature verified" : "Receipt tampered or invalid key" };
  }

  /**
   * Commit settled payment to spend history and idempotency ledger.
   * @param {string} idempotencyKey
   * @param {string} payloadHash
   * @param {object} receipt
   * @param {number} [nowMs]
   */
  commitSettlement(idempotencyKey, payloadHash, receipt, nowMs = Date.now()) {
    this.releaseSpendReservation(idempotencyKey);
    this.spendHistory.push({
      timestampMs: nowMs,
      amountCents: receipt.amountCents,
      merchantId: receipt.merchantId,
      intentId: receipt.intentId
    });
    this.idempotencyLedger.set(idempotencyKey, { payloadHash, receipt });
  }
}
