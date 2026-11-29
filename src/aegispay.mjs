import crypto from "node:crypto";
import { AegisPayError, ErrorCodes } from "./errors.mjs";
import { RiskGuard } from "./risk-guard.mjs";
import { PolicyEngine } from "./policy-engine.mjs";
import { AlipayAdapter } from "./alipay-adapter.mjs";
import {
  SUPPORTED_CURRENCIES,
  SUPPORTED_TRACKS,
  canonicalMerchantId,
  canonicalSessionId,
  canonicalText,
  canonicalToken,
  optionalString,
  parseAmountCents
} from "./normalize.mjs";

const SETTLED_TRADE_STATUSES = new Set(["TRADE_SUCCESS", "TRADE_FINISHED"]);
const HITL_MAX_CODE_ATTEMPTS = 3;

/**
 * AegisPayEngine (智付盾核心引擎)
 * Orchestrates Intent -> Risk Audit -> Policy Check -> HITL Gate -> Sandbox Pay -> Signed Receipt.
 */
export class AegisPayEngine {
  /**
   * @param {object} [options]
   * @param {object} [options.policy]
   * @param {object} [options.risk]
   * @param {object} [options.adapter]
   * @param {string} [options.signingSecret]
   * @param {number} [options.hitlTtlMs=600000] Pending HITL confirmations expire after this window (default 10 min)
   * @param {number} [options.maxPendingConfirmations=20] Cap on open HITL items (anti approval-fatigue)
   * @param {(challenge: { confirmationId: string, approvalCode: string, merchantId: string, amountCents: number, expiresAt: string }) => void} [options.onHitlChallenge]
   *   Out-of-band delivery of the one-time human approval code (operator console, stderr, push).
   *   The code is never returned to the agent-facing tool response.
   */
  constructor(options = {}) {
    this.riskGuard = new RiskGuard(options.risk);
    this.policyEngine = new PolicyEngine(options.policy, options.signingSecret);
    this.adapter = new AlipayAdapter(options.adapter);
    this.hitlTtlMs = options.hitlTtlMs ?? 10 * 60 * 1000;
    this.maxPendingConfirmations = options.maxPendingConfirmations ?? 20;
    this.onHitlChallenge = typeof options.onHitlChallenge === "function" ? options.onHitlChallenge : null;
    /** @type {Map<string, object>} */
    this.pendingConfirmations = new Map();
    /** @type {Array<object>} */
    this.auditLog = [];
  }

  /**
   * @param {object} entry
   */
  logAudit(entry) {
    this.auditLog.unshift({
      id: `aud_${crypto.randomBytes(6).toString("hex")}`,
      timestamp: new Date().toISOString(),
      ...entry
    });
    if (this.auditLog.length > 100) this.auditLog.pop();
  }

  /**
   * Dry-run quote + risk audit + spend policy check (no money moved).
   * @param {object} intent
   */
  quoteAndAuditPayment(intent) {
    const normalized = this.normalizeIntent(intent);
    const budgetBefore = this.policyEngine.getBudgetSnapshot();

    let policyPassed = true;
    let policyError = null;
    try {
      this.policyEngine.enforcePolicy(normalized);
    } catch (err) {
      policyPassed = false;
      policyError = err instanceof AegisPayError ? err.toJSON() : { code: ErrorCodes.ERR_VALIDATION, message: err.message };
    }

    const risk = this.riskGuard.evaluate(normalized);
    const eligible = policyPassed && risk.decision !== "BLOCK";

    this.logAudit({
      action: "QUOTE_AUDIT",
      merchantId: normalized.merchantId,
      amountCents: normalized.amountCents,
      status: eligible ? risk.decision : "BLOCKED",
      riskScore: risk.riskScore,
      code: policyError?.code || (risk.decision === "BLOCK" ? ErrorCodes.ERR_PROMPT_INJECTION : "OK")
    });

    return {
      intent: normalized,
      eligible,
      policyPassed,
      policyError,
      risk,
      budgetBefore
    };
  }

  /**
   * Authorize and execute an autonomous agent payment, or route to HITL / block on policy/risk violation.
   * Client JSON cannot set HITL approval. Only confirmPendingPayment passes serverHitlApproved.
   * @param {object} intent
   * @param {{ serverHitlApproved?: boolean }} [internal]
   */
  async authorizeAgentPayment(intent, internal = {}) {
    const serverHitlApproved = internal.serverHitlApproved === true;
    const normalized = this.normalizeIntent(intent);
    if (!normalized.idempotencyKey) {
      throw new AegisPayError(
        ErrorCodes.ERR_VALIDATION,
        "idempotencyKey is required and must be a non-empty string"
      );
    }
    const payloadHash = this.policyEngine.hashIntentPayload(normalized);
    const lock = this.policyEngine.acquireIdempotencyLock(normalized.idempotencyKey, payloadHash);

    if (lock.replay) {
      this.logAudit({
        action: "IDEMPOTENT_REPLAY",
        merchantId: normalized.merchantId,
        amountCents: normalized.amountCents,
        status: "REPLAYED",
        idempotencyKey: normalized.idempotencyKey
      });
      return {
        status: SETTLED_TRADE_STATUSES.has(lock.receipt?.tradeStatus ?? "TRADE_SUCCESS") ? "SETTLED" : "AWAITING_BUYER_PAYMENT",
        idempotentReplay: true,
        receipt: lock.receipt,
        budget: this.policyEngine.getBudgetSnapshot()
      };
    }

    let spendReserved = false;
    try {
      // 1. Deterministic Spend-Cap & Allowlist/Denylist & Velocity Enforcement
      this.policyEngine.enforcePolicy(normalized);

      // 2. Real-Time Risk & Prompt-Injection Guard
      const risk = this.riskGuard.evaluate(normalized);
      if (risk.decision === "BLOCK") {
        const hasInjection = risk.signals.some((s) => s.type === "PROMPT_INJECTION");
        throw new AegisPayError(
          hasInjection ? ErrorCodes.ERR_PROMPT_INJECTION : ErrorCodes.ERR_PRICE_SPIKE,
          hasInjection
            ? "Blocked by Prompt-Injection Guard: adversarial instruction detected in merchant payload"
            : "Blocked by Risk Guard: extreme risk score",
          { risk }
        );
      }

      // 3. Human-in-the-Loop Confirmation Gate. Client field _hitlApproved is ignored.
      if (risk.decision === "REQUIRE_CONFIRMATION" && !serverHitlApproved) {
        const nowMs = Date.now();
        this.expireStaleConfirmations(nowMs);

        // Re-sending the same intent returns the open item instead of spamming the human
        // with duplicate prompts (approval-fatigue attack).
        const existing = Array.from(this.pendingConfirmations.values()).find(
          (p) => p.status === "PENDING" && p.idempotencyKey === normalized.idempotencyKey && p.payloadHash === payloadHash
        );
        const openCount = Array.from(this.pendingConfirmations.values()).filter((p) => p.status === "PENDING").length;
        if (!existing && openCount >= this.maxPendingConfirmations) {
          throw new AegisPayError(
            ErrorCodes.ERR_TOO_MANY_PENDING,
            `Too many open HITL confirmations (${openCount}/${this.maxPendingConfirmations}); resolve or wait for expiry`,
            { openCount, maxPendingConfirmations: this.maxPendingConfirmations }
          );
        }

        const record = existing || {
          confirmationId: `hitl_${crypto.randomBytes(12).toString("hex")}`,
          idempotencyKey: normalized.idempotencyKey,
          payloadHash,
          intent: normalized,
          risk,
          createdAt: new Date(nowMs).toISOString(),
          expiresAtMs: nowMs + this.hitlTtlMs,
          expiresAt: new Date(nowMs + this.hitlTtlMs).toISOString(),
          approvalCode: String(crypto.randomInt(0, 1_000_000)).padStart(6, "0"),
          failedAttempts: 0,
          status: "PENDING"
        };
        const { confirmationId } = record;
        if (!existing) {
          this.pendingConfirmations.set(confirmationId, record);
          this.emitHitlChallenge(record);
        }

        this.logAudit({
          action: "HITL_GATE",
          merchantId: normalized.merchantId,
          amountCents: normalized.amountCents,
          status: "PENDING_CONFIRMATION",
          confirmationId,
          riskScore: risk.riskScore
        });

        return {
          status: "PENDING_CONFIRMATION",
          code: ErrorCodes.ERR_HIGH_RISK_CONFIRM_REQUIRED,
          confirmationId,
          expiresAt: record.expiresAt,
          message:
            "Human-in-the-Loop confirmation required before settlement. A one-time approval code was sent to the human operator out-of-band; the agent cannot self-approve.",
          risk,
          budget: this.policyEngine.getBudgetSnapshot()
        };
      }

      // Hold daily spend and velocity before the adapter await so parallel auths cannot all pass.
      this.policyEngine.enforcePolicy(normalized, Date.now(), { reserve: true });
      spendReserved = true;

      // 4. Execute via Alipay AI-Pay Adapter (Sandbox or Live)
      const intentId = `ap_${crypto.randomBytes(8).toString("hex")}`;
      const settlement = await this.adapter.executePayment({
        intentId,
        idempotencyKey: normalized.idempotencyKey,
        merchantId: normalized.merchantId,
        merchantName: normalized.merchantName,
        amountCents: normalized.amountCents,
        currency: normalized.currency,
        track: normalized.track
      });

      const tradeStatus = String(settlement.status || "TRADE_SUCCESS");
      const receipt = this.policyEngine.signReceipt({
        intentId,
        idempotencyKey: normalized.idempotencyKey,
        sessionId: normalized.sessionId,
        merchantId: normalized.merchantId,
        merchantName: normalized.merchantName,
        category: normalized.category,
        amountCents: normalized.amountCents,
        currency: normalized.currency,
        tradeNo: settlement.tradeNo,
        tradeStatus,
        provider: settlement.provider,
        track: settlement.track,
        settledAt: settlement.settledAt
      });

      // Spend stays committed even for WAIT_BUYER_PAY (precreate QR): fail-safe against cap bypass.
      this.policyEngine.commitSettlement(normalized.idempotencyKey, payloadHash, receipt);
      spendReserved = false;
      const settled = SETTLED_TRADE_STATUSES.has(tradeStatus);
      if (settled) this.riskGuard.recordMerchantPrice(normalized.merchantId, normalized.amountCents);

      this.logAudit({
        action: settled ? "PAYMENT_SETTLED" : "PAYMENT_AWAITING_BUYER",
        merchantId: normalized.merchantId,
        amountCents: normalized.amountCents,
        status: settled ? "SETTLED" : "AWAITING_BUYER_PAYMENT",
        tradeNo: receipt.tradeNo,
        riskScore: risk.riskScore
      });

      return {
        status: settled ? "SETTLED" : "AWAITING_BUYER_PAYMENT",
        idempotentReplay: false,
        risk,
        receipt,
        budget: this.policyEngine.getBudgetSnapshot()
      };
    } catch (err) {
      this.logAudit({
        action: "PAYMENT_BLOCKED",
        merchantId: normalized.merchantId,
        amountCents: normalized.amountCents,
        status: "BLOCKED",
        code: err.code || "ERR_UNKNOWN",
        message: err.message
      });
      throw err;
    } finally {
      if (spendReserved) this.policyEngine.releaseSpendReservation(normalized.idempotencyKey);
      this.policyEngine.releaseIdempotencyLock(normalized.idempotencyKey);
    }
  }

  /**
   * Approve or reject a pending Human-in-the-Loop payment confirmation.
   *
   * Trusted in-process callers (the host app's own operator UI) may call this directly.
   * Agent-reachable transports (MCP) MUST pass `{ requireApprovalCode: true, approvalCode }`:
   * approval then needs the one-time code delivered out-of-band to the human, so a
   * prompt-injected agent cannot approve its own held payment. Rejection never needs a code.
   *
   * @param {string} confirmationId
   * @param {boolean} approved Strict boolean. Strings like "false" are rejected, not coerced.
   * @param {{ requireApprovalCode?: boolean, approvalCode?: string }} [options]
   */
  async confirmPendingPayment(confirmationId, approved, options = {}) {
    if (typeof approved !== "boolean") {
      throw new AegisPayError(ErrorCodes.ERR_VALIDATION, "approved must be a boolean (true or false)");
    }
    const record = typeof confirmationId === "string" ? this.pendingConfirmations.get(confirmationId) : undefined;
    if (!record || record.status !== "PENDING") {
      throw new AegisPayError(
        ErrorCodes.ERR_CONFIRMATION_NOT_FOUND,
        `Pending confirmation '${String(confirmationId).slice(0, 64)}' not found or already resolved`
      );
    }

    if (Date.now() > record.expiresAtMs) {
      record.status = "EXPIRED";
      this.logAudit({
        action: "HITL_EXPIRED",
        merchantId: record.intent.merchantId,
        amountCents: record.intent.amountCents,
        status: "EXPIRED",
        confirmationId
      });
      throw new AegisPayError(ErrorCodes.ERR_HITL_EXPIRED, `Confirmation '${confirmationId}' expired at ${record.expiresAt}`, {
        confirmationId,
        expiresAt: record.expiresAt
      });
    }

    if (!approved) {
      record.status = "REJECTED";
      this.logAudit({
        action: "HITL_REJECTED",
        merchantId: record.intent.merchantId,
        amountCents: record.intent.amountCents,
        status: "REJECTED",
        confirmationId
      });
      return { status: "REJECTED", confirmationId };
    }

    if (options.requireApprovalCode === true) {
      const supplied = typeof options.approvalCode === "string" ? options.approvalCode.trim() : "";
      const digest = (value) => crypto.createHash("sha256").update(value).digest();
      const ok = supplied.length > 0 && crypto.timingSafeEqual(digest(supplied), digest(record.approvalCode));
      if (!ok) {
        record.failedAttempts += 1;
        const locked = record.failedAttempts >= HITL_MAX_CODE_ATTEMPTS;
        if (locked) record.status = "LOCKED";
        this.logAudit({
          action: "HITL_CODE_REJECTED",
          merchantId: record.intent.merchantId,
          amountCents: record.intent.amountCents,
          status: locked ? "LOCKED" : "BLOCKED",
          code: ErrorCodes.ERR_HITL_APPROVAL_CODE_INVALID,
          confirmationId
        });
        throw new AegisPayError(
          ErrorCodes.ERR_HITL_APPROVAL_CODE_INVALID,
          locked
            ? "Human approval code invalid; confirmation locked after repeated failures"
            : "Human approval code missing or invalid; only the human operator can approve this payment",
          { confirmationId, attemptsRemaining: Math.max(0, HITL_MAX_CODE_ATTEMPTS - record.failedAttempts), locked }
        );
      }
    }

    record.status = "APPROVED";
    return this.authorizeAgentPayment(record.intent, { serverHitlApproved: true });
  }

  /**
   * Trusted host-side lookup of the one-time approval code (for an operator UI).
   * Never expose this through an agent-callable tool.
   * @param {string} confirmationId
   */
  getHumanApprovalChallenge(confirmationId) {
    const record = this.pendingConfirmations.get(confirmationId);
    if (!record || record.status !== "PENDING") return null;
    return {
      confirmationId: record.confirmationId,
      approvalCode: record.approvalCode,
      merchantId: record.intent.merchantId,
      amountCents: record.intent.amountCents,
      expiresAt: record.expiresAt
    };
  }

  /**
   * @param {object} record
   */
  emitHitlChallenge(record) {
    if (!this.onHitlChallenge) return;
    try {
      this.onHitlChallenge(this.getHumanApprovalChallenge(record.confirmationId));
    } catch {
      // Delivery failures must never settle or crash the payment path.
    }
  }

  /**
   * @param {number} [nowMs]
   */
  expireStaleConfirmations(nowMs = Date.now()) {
    for (const record of this.pendingConfirmations.values()) {
      if (record.status === "PENDING" && nowMs > record.expiresAtMs) record.status = "EXPIRED";
    }
  }

  /**
   * Agent-safe view of a pending confirmation (no approval code, no attempt counter).
   * @param {object} record
   */
  publicPendingView(record) {
    const { intent, risk } = record;
    return {
      confirmationId: record.confirmationId,
      status: record.status,
      createdAt: record.createdAt,
      expiresAt: record.expiresAt,
      intent: {
        sessionId: intent.sessionId,
        merchantId: intent.merchantId,
        merchantName: intent.merchantName,
        category: intent.category,
        amountCents: intent.amountCents,
        currency: intent.currency,
        track: intent.track
      },
      risk: { riskScore: risk.riskScore, riskLevel: risk.riskLevel, decision: risk.decision, signals: risk.signals }
    };
  }

  /**
   * @param {string} [sessionId]
   */
  checkSpendBudget(sessionId = "default-session") {
    const canonicalSession = typeof sessionId === "string" ? canonicalSessionId(sessionId) : "default-session";
    let sessionActive = true;
    try {
      this.policyEngine.assertSessionActive(canonicalSession);
    } catch {
      sessionActive = false;
    }
    this.expireStaleConfirmations();
    return {
      sessionId: canonicalSession,
      sessionActive,
      ...this.policyEngine.getBudgetSnapshot(),
      pendingConfirmations: Array.from(this.pendingConfirmations.values())
        .filter((p) => p.status === "PENDING")
        .map((p) => this.publicPendingView(p))
    };
  }

  /**
   * @param {string} sessionId
   * @param {string} [reason]
   */
  revokeAgentSession(sessionId, reason) {
    const res = this.policyEngine.revokeSession(sessionId, reason);
    this.logAudit({
      action: "SESSION_REVOKED",
      sessionId,
      status: "REVOKED",
      message: res.reason
    });
    return res;
  }

  /**
   * @param {object} receipt
   */
  verifyReceipt(receipt) {
    return this.policyEngine.verifyReceipt(receipt);
  }

  /**
   * @param {object} raw
   */
  normalizeIntent(raw) {
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
      throw new AegisPayError(ErrorCodes.ERR_VALIDATION, "Payment intent object is required");
    }
    const merchantId = canonicalMerchantId(raw.merchantId);
    const amountCents = parseAmountCents(raw.amountCents);
    // A non-string key is treated as missing; authorize rejects it as required.
    const idempotencyKey = typeof raw.idempotencyKey === "string" ? canonicalText(raw.idempotencyKey).trim() : "";
    if (idempotencyKey.length > 128) {
      throw new AegisPayError(ErrorCodes.ERR_VALIDATION, "idempotencyKey exceeds 128 characters");
    }
    const currency = canonicalToken(optionalString(raw.currency, "currency", 8, "CNY")).toUpperCase() || "CNY";
    if (!SUPPORTED_CURRENCIES.includes(currency)) {
      // Caps are denominated in CNY fen. Accepting USD/JPY "cents" would silently skew every limit.
      throw new AegisPayError(ErrorCodes.ERR_VALIDATION, `currency '${currency}' is not supported; Alipay AI Pay settles in CNY`, {
        currency
      });
    }
    const track = optionalString(raw.track, "track", 32, "Skill Pay").trim() || "Skill Pay";
    if (!SUPPORTED_TRACKS.includes(track)) {
      throw new AegisPayError(ErrorCodes.ERR_VALIDATION, `track must be one of: ${SUPPORTED_TRACKS.join(", ")}`);
    }
    const merchantName = optionalString(raw.merchantName, "merchantName", 128, "").trim() || merchantId;
    const category = canonicalToken(optionalString(raw.category, "category", 64, "")) || "ai-service";
    return {
      sessionId: canonicalSessionId(raw.sessionId),
      idempotencyKey,
      merchantId,
      merchantName,
      category,
      amountCents,
      currency,
      description: optionalString(raw.description, "description", 2000, ""),
      memo: optionalString(raw.memo, "memo", 512, ""),
      track
    };
  }
}
