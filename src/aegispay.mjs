import crypto from "node:crypto";
import { AegisPayError, ErrorCodes } from "./errors.mjs";
import { RiskGuard } from "./risk-guard.mjs";
import { PolicyEngine } from "./policy-engine.mjs";
import { AlipayAdapter } from "./alipay-adapter.mjs";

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
   */
  constructor(options = {}) {
    this.riskGuard = new RiskGuard(options.risk);
    this.policyEngine = new PolicyEngine(options.policy, options.signingSecret);
    this.adapter = new AlipayAdapter(options.adapter);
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
        status: "SETTLED",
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
        const confirmationId = `hitl_${crypto.randomBytes(6).toString("hex")}`;
        this.pendingConfirmations.set(confirmationId, {
          confirmationId,
          intent: normalized,
          risk,
          createdAt: new Date().toISOString(),
          status: "PENDING"
        });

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
          message: "Human-in-the-Loop confirmation required before settlement",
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
        provider: settlement.provider,
        track: settlement.track,
        settledAt: settlement.settledAt
      });

      this.policyEngine.commitSettlement(normalized.idempotencyKey, payloadHash, receipt);
      spendReserved = false;
      this.riskGuard.recordMerchantPrice(normalized.merchantId, normalized.amountCents);

      this.logAudit({
        action: "PAYMENT_SETTLED",
        merchantId: normalized.merchantId,
        amountCents: normalized.amountCents,
        status: "SETTLED",
        tradeNo: receipt.tradeNo,
        riskScore: risk.riskScore
      });

      return {
        status: "SETTLED",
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
   * @param {string} confirmationId
   * @param {boolean} approved
   */
  async confirmPendingPayment(confirmationId, approved) {
    const record = this.pendingConfirmations.get(confirmationId);
    if (!record || record.status !== "PENDING") {
      throw new AegisPayError(
        ErrorCodes.ERR_CONFIRMATION_NOT_FOUND,
        `Pending confirmation '${confirmationId}' not found or already resolved`
      );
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

    record.status = "APPROVED";
    return this.authorizeAgentPayment(record.intent, { serverHitlApproved: true });
  }

  /**
   * @param {string} [sessionId]
   */
  checkSpendBudget(sessionId = "default-session") {
    let sessionActive = true;
    try {
      this.policyEngine.assertSessionActive(sessionId);
    } catch {
      sessionActive = false;
    }
    return {
      sessionId,
      sessionActive,
      ...this.policyEngine.getBudgetSnapshot(),
      pendingConfirmations: Array.from(this.pendingConfirmations.values()).filter((p) => p.status === "PENDING")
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
    if (!raw || typeof raw !== "object") {
      throw new AegisPayError(ErrorCodes.ERR_VALIDATION, "Payment intent object is required");
    }
    if (!raw.merchantId || typeof raw.merchantId !== "string") {
      throw new AegisPayError(ErrorCodes.ERR_VALIDATION, "merchantId is required");
    }
    const idempotencyKey = typeof raw.idempotencyKey === "string" ? raw.idempotencyKey.trim() : "";
    const amountCents = Number(raw.amountCents);
    if (!Number.isInteger(amountCents) || amountCents <= 0) {
      throw new AegisPayError(ErrorCodes.ERR_VALIDATION, "amountCents must be a positive integer");
    }
    return {
      sessionId: raw.sessionId || "default-session",
      idempotencyKey,
      merchantId: raw.merchantId.trim(),
      merchantName: (raw.merchantName || raw.merchantId).trim(),
      category: (raw.category || "ai-service").trim(),
      amountCents,
      currency: (raw.currency || "CNY").toUpperCase(),
      description: String(raw.description || ""),
      memo: String(raw.memo || ""),
      track: String(raw.track || "Skill Pay")
    };
  }
}
