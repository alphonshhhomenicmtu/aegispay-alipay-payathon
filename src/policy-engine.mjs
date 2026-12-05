import crypto from "node:crypto";
import { AegisPayError, ErrorCodes } from "./errors.mjs";
import {
  assertPositiveIntConfig,
  canonicalSessionId,
  canonicalToken,
  skeletonToken,
  stableStringify
} from "./normalize.mjs";

// Denylist/allowlist tokens: NFKC-folded, invisible chars stripped, combining marks dropped,
// Cyrillic/Greek look-alikes folded to Latin, trimmed, lowercased.
// "darkweb-proxy-node\u200b", fullwidth look-alikes, and "g\u0430mbling" (Cyrillic а) no longer bypass an exact match.
const normalizeDenylistToken = skeletonToken;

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
    const perTxCapCents = policy.perTxCapCents ?? 50000;
    this.policy = {
      perTxCapCents,
      dailyCapCents: policy.dailyCapCents ?? 100000,
      maxTxPerMinute: policy.maxTxPerMinute ?? 5,
      smurfingWindowMs: policy.smurfingWindowMs ?? 5 * 60 * 1000,
      smurfingWindowCapCents: policy.smurfingWindowCapCents ?? perTxCapCents,
      smurfingMinTxCount: policy.smurfingMinTxCount ?? 2,
      smurfingScope: policy.smurfingScope === "session" ? "session" : "merchant",
      requireNonce: policy.requireNonce === true,
      nonceTtlMs: policy.nonceTtlMs ?? 15 * 60 * 1000,
      maxRequestSkewMs: policy.maxRequestSkewMs ?? 5 * 60 * 1000,
      requireTimestamp: policy.requireTimestamp === true,
      merchantAllowlist: new Set((policy.merchantAllowlist ?? []).map(normalizeDenylistToken)),
      merchantDenylist: new Set(
        (policy.merchantDenylist ?? ["unverified-crypto-mixer", "darkweb-proxy-node"]).map(normalizeDenylistToken)
      ),
      categoryDenylist: new Set(
        (policy.categoryDenylist ?? ["gambling", "unlicensed-forex"]).map(normalizeDenylistToken)
      )
    };

    // Fail closed on misconfiguration: a NaN/Infinity/string cap silently disables `amount > cap` checks.
    for (const field of ["perTxCapCents", "dailyCapCents", "maxTxPerMinute", "smurfingWindowMs", "nonceTtlMs", "maxRequestSkewMs"]) {
      assertPositiveIntConfig(this.policy[field], `policy.${field}`);
    }
    assertPositiveIntConfig(this.policy.smurfingWindowCapCents, "policy.smurfingWindowCapCents", { allowZero: true });
    assertPositiveIntConfig(this.policy.smurfingMinTxCount, "policy.smurfingMinTxCount");

    // Ephemeral CSPRNG secret in sandbox if env var is not set (never hardcoded!)
    this.signingSecret = signingSecret || process.env.AEGISPAY_SIGNING_SECRET || crypto.randomBytes(32).toString("hex");

    /** @type {Set<string>} */
    this.inFlightKeys = new Set();
    /** @type {Set<string>} */
    this.inFlightNonces = new Set();
    /** @type {Map<string, number>} nonce -> expiresAtMs */
    this.usedNonces = new Map();
    /** @type {Map<string, { payloadHash: string, receipt: object }>} */
    this.idempotencyLedger = new Map();
    /** @type {Array<{ timestampMs: number, amountCents: number, merchantId: string, sessionId: string, intentId: string }>} */
    this.spendHistory = [];
    /**
     * Spend held synchronously before the adapter await.
     * Counted by caps, velocity, and rolling-window smurfing checks until commit or release.
     * @type {Array<{ idempotencyKey: string, timestampMs: number, amountCents: number, merchantId: string, sessionId: string }>}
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
    if (!Number.isSafeInteger(spent24hCents) || spent24hCents < 0) {
      // A NaN/negative ledger would make every `spent + amount > cap` comparison false: refuse to pay.
      throw new AegisPayError(ErrorCodes.ERR_STORAGE_CORRUPT, "Spend ledger integrity violated; failing closed", {
        spent24hCents: String(spent24hCents)
      });
    }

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
   * Prune expired one-time request nonces.
   * @param {number} [nowMs]
   */
  pruneExpiredNonces(nowMs = Date.now()) {
    for (const [nonce, expiresAtMs] of this.usedNonces.entries()) {
      if (expiresAtMs <= nowMs) {
        this.usedNonces.delete(nonce);
      }
    }
  }

  /**
   * Enforce request timestamp freshness window when `requestTimestampMs` is provided.
   * @param {object} intent
   * @param {number} [nowMs]
   */
  validateFreshness(intent, nowMs = Date.now()) {
    if (intent.requestTimestampMs === null || intent.requestTimestampMs === undefined) {
      if (this.policy.requireTimestamp) {
        throw new AegisPayError(ErrorCodes.ERR_VALIDATION, "requestTimestampMs is required by spend policy", {
          field: "requestTimestampMs"
        });
      }
      return;
    }
    const skewMs = nowMs - intent.requestTimestampMs;
    if (Math.abs(skewMs) > this.policy.maxRequestSkewMs) {
      throw new AegisPayError(
        ErrorCodes.ERR_REQUEST_EXPIRED,
        skewMs > 0
          ? `Payment request timestamp is stale (${skewMs}ms old > ${this.policy.maxRequestSkewMs}ms allowed)`
          : `Payment request timestamp is too far in the future (${Math.abs(skewMs)}ms ahead > ${this.policy.maxRequestSkewMs}ms allowed)`,
        {
          requestTimestampMs: intent.requestTimestampMs,
          serverNowMs: nowMs,
          maxRequestSkewMs: this.policy.maxRequestSkewMs
        }
      );
    }
  }

  /**
   * Check whether a request nonce is unused (used in both dry-run quote and live authorization).
   * @param {string | null | undefined} nonce
   * @param {number} [nowMs]
   */
  assertNonceUnused(nonce, nowMs = Date.now()) {
    this.pruneExpiredNonces(nowMs);
    if (!nonce) {
      if (this.policy.requireNonce) {
        throw new AegisPayError(ErrorCodes.ERR_VALIDATION, "requestNonce is required by spend policy", {
          field: "requestNonce"
        });
      }
      return;
    }
    if (this.inFlightNonces.has(nonce) || this.usedNonces.has(nonce)) {
      throw new AegisPayError(
        ErrorCodes.ERR_NONCE_REPLAY,
        `Request nonce '${nonce}' has already been used; replay blocked`,
        { requestNonce: nonce }
      );
    }
  }

  /**
   * Reserve a request nonce synchronously before awaiting the gateway.
   * @param {string | null | undefined} nonce
   * @param {number} [nowMs]
   */
  acquireNonceLock(nonce, nowMs = Date.now()) {
    this.assertNonceUnused(nonce, nowMs);
    if (nonce) this.inFlightNonces.add(nonce);
  }

  /**
   * Release in-flight nonce reservation after settlement or failure.
   * @param {string | null | undefined} nonce
   */
  releaseNonceLock(nonce) {
    if (nonce) this.inFlightNonces.delete(nonce);
  }

  /**
   * Burn a one-time nonce. It must stay burned for as long as the signed request could still pass the
   * freshness check, i.e. until max(now + nonceTtlMs, requestTimestampMs + maxRequestSkewMs, now + 2 * maxRequestSkewMs).
   * Otherwise a config with nonceTtlMs < 2 * maxRequestSkewMs (or a future-dated timestamp) reopens a replay window.
   * @param {string | null | undefined} nonce
   * @param {number} [nowMs]
   * @param {number | null} [requestTimestampMs]
   */
  commitNonce(nonce, nowMs = Date.now(), requestTimestampMs = null) {
    if (!nonce) return;
    this.inFlightNonces.delete(nonce);
    const skew = this.policy.maxRequestSkewMs;
    const ts = Number.isSafeInteger(requestTimestampMs) ? requestTimestampMs : nowMs;
    const expiresAtMs = Math.max(nowMs + this.policy.nonceTtlMs, ts + skew + 1, nowMs + 2 * skew + 1);
    this.usedNonces.set(nonce, expiresAtMs);
  }

  /**
   * Compute rolling split-smurfing statistics for the intent's merchant or session scope.
   * @param {object} intent
   * @param {number} [nowMs]
   */
  getSmurfingWindowStats(intent, nowMs = Date.now()) {
    const windowStart = nowMs - this.policy.smurfingWindowMs;
    const merchantToken = normalizeDenylistToken(intent.merchantId);
    const sessionToken = canonicalSessionId(intent.sessionId);
    const matchesScope = (entry) =>
      entry.timestampMs >= windowStart &&
      (this.policy.smurfingScope === "session"
        ? canonicalSessionId(entry.sessionId) === sessionToken
        : normalizeDenylistToken(entry.merchantId) === merchantToken);

    const committed = this.spendHistory.filter(matchesScope);
    const reserved = this.inFlightReservations.filter(matchesScope);
    const windowSpentCents =
      committed.reduce((sum, entry) => sum + entry.amountCents, 0) +
      reserved.reduce((sum, entry) => sum + entry.amountCents, 0);

    return {
      scope: this.policy.smurfingScope,
      windowMs: this.policy.smurfingWindowMs,
      smurfingWindowCapCents: this.policy.smurfingWindowCapCents,
      priorTxCount: committed.length + reserved.length,
      windowSpentCents
    };
  }

  /**
   * Session-wide rolling window across ALL merchants (cross-merchant fan-out / collusion signal for L2).
   * @param {object} intent
   * @param {number} [nowMs]
   * @returns {{ windowMs: number, merchantIds: string[], txCount: number, windowSpentCents: number }}
   */
  getSessionWindowStats(intent, nowMs = Date.now()) {
    const windowStart = nowMs - this.policy.smurfingWindowMs;
    const sessionToken = canonicalSessionId(intent.sessionId);
    const rows = [...this.spendHistory, ...this.inFlightReservations].filter(
      (entry) => entry.timestampMs >= windowStart && canonicalSessionId(entry.sessionId) === sessionToken
    );
    return {
      windowMs: this.policy.smurfingWindowMs,
      merchantIds: [...new Set(rows.map((entry) => canonicalToken(entry.merchantId)))],
      txCount: rows.length,
      windowSpentCents: rows.reduce((sum, entry) => sum + entry.amountCents, 0)
    };
  }

  /**
   * Enforce deterministic spend-cap, allowlist/denylist, velocity, nonce/freshness, and split-smurfing circuit breakers.
   * @param {object} intent
   * @param {number} [nowMs]
   * @param {{ reserve?: boolean, skipNonceCheck?: boolean }} [options] When reserve is set, hold the amount before any await.
   */
  enforcePolicy(intent, nowMs = Date.now(), options = {}) {
    this.assertSessionActive(intent.sessionId);
    if (!options.skipFreshnessCheck) {
      this.validateFreshness(intent, nowMs);
    }
    if (!options.skipNonceCheck) {
      this.assertNonceUnused(intent.requestNonce, nowMs);
    }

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

    const smurf = this.getSmurfingWindowStats(intent, nowMs);
    const projectedWindowCents = smurf.windowSpentCents + intent.amountCents;
    if (
      this.policy.smurfingWindowCapCents > 0 &&
      smurf.priorTxCount + 1 >= this.policy.smurfingMinTxCount &&
      projectedWindowCents > this.policy.smurfingWindowCapCents
    ) {
      throw new AegisPayError(
        ErrorCodes.ERR_SMURFING_DETECTED,
        `Split-transaction smurfing blocked (${smurf.priorTxCount + 1} tx totaling ${projectedWindowCents}c > ${this.policy.smurfingWindowCapCents}c cap in rolling ${Math.round(this.policy.smurfingWindowMs / 1000)}s ${smurf.scope} window)`,
        {
          scope: smurf.scope,
          windowMs: smurf.windowMs,
          priorTxCount: smurf.priorTxCount,
          windowSpentCents: smurf.windowSpentCents,
          projectedWindowCents,
          smurfingWindowCapCents: this.policy.smurfingWindowCapCents
        }
      );
    }

    if (options.reserve) {
      this.inFlightReservations.push({
        idempotencyKey: intent.idempotencyKey,
        timestampMs: nowMs,
        amountCents: intent.amountCents,
        merchantId: intent.merchantId,
        sessionId: canonicalSessionId(intent.sessionId)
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
    let expected;
    try {
      expected = this.computeReceiptMac(unsigned);
    } catch {
      return { valid: false, ledgerMatch: false, reason: "Receipt contains non-canonical values (NaN/Infinity/BigInt)" };
    }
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
      sessionId: canonicalSessionId(receipt.sessionId),
      intentId: receipt.intentId
    });
    this.idempotencyLedger.set(idempotencyKey, { payloadHash, receipt });
  }

  /**
   * Export durable state (rolling 24h spend history, idempotency ledger, revoked sessions, active nonces).
   */
  exportState(nowMs = Date.now()) {
    const dayAgo = nowMs - 24 * 60 * 60 * 1000;
    this.spendHistory = this.spendHistory.filter((entry) => entry.timestampMs >= dayAgo);
    this.pruneExpiredNonces(nowMs);
    return {
      spendHistory: this.spendHistory.map((entry) => ({ ...entry })),
      idempotencyLedger: Array.from(this.idempotencyLedger.entries()),
      revokedSessions: Array.from(this.revokedSessions.entries()),
      usedNonces: Array.from(this.usedNonces.entries())
    };
  }

  /**
   * Restore persisted state cleanly on startup or cross-process sync.
   * @param {object} data
   */
  importState(data) {
    if (!data || typeof data !== "object") return;
    if (Array.isArray(data.spendHistory)) {
      // Fail closed: a corrupted row (NaN, negative, fractional, or missing amount/timestamp) would
      // otherwise poison the rolling sums and silently disable every cap. Never drop rows either,
      // because dropping spend history also widens the remaining budget.
      this.spendHistory = data.spendHistory.map((entry, index) => {
        const amountCents = entry && entry.amountCents;
        const timestampMs = entry && entry.timestampMs;
        if (
          !Number.isSafeInteger(amountCents) ||
          amountCents <= 0 ||
          !Number.isSafeInteger(timestampMs) ||
          timestampMs <= 0 ||
          typeof entry.merchantId !== "string"
        ) {
          throw new AegisPayError(ErrorCodes.ERR_STORAGE_CORRUPT, `Durable spend history row ${index} is corrupt; failing closed`, {
            index
          });
        }
        return {
          timestampMs,
          amountCents,
          merchantId: entry.merchantId,
          sessionId: canonicalSessionId(entry.sessionId),
          intentId: String(entry.intentId)
        };
      });
    }
    if (Array.isArray(data.idempotencyLedger)) {
      this.idempotencyLedger = new Map(data.idempotencyLedger);
    }
    if (Array.isArray(data.revokedSessions)) {
      this.revokedSessions = new Map(data.revokedSessions);
    }
    if (Array.isArray(data.usedNonces)) {
      this.usedNonces = new Map(
        data.usedNonces.filter(
          (pair) => Array.isArray(pair) && typeof pair[0] === "string" && Number.isFinite(Number(pair[1]))
        )
      );
    }
  }
}
