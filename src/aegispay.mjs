import crypto from "node:crypto";
import { AegisPayError, ErrorCodes } from "./errors.mjs";
import { RiskGuard } from "./risk-guard.mjs";
import { PolicyEngine } from "./policy-engine.mjs";
import { AlipayAdapter } from "./alipay-adapter.mjs";
import { AuditLedger, signLedgerCheckpoint, verifyAuditLedger, verifyLedgerCheckpoint } from "./audit-ledger.mjs";
import { DurableStateStore } from "./storage.mjs";
import {
  SUPPORTED_CURRENCIES,
  SUPPORTED_TRACKS,
  assertNoPrototypePollution,
  canonicalMerchantId,
  canonicalNonce,
  canonicalSessionId,
  canonicalText,
  canonicalToken,
  optionalString,
  parseAmountCents,
  parseRequestTimestampMs
} from "./normalize.mjs";

const SETTLED_TRADE_STATUSES = new Set(["TRADE_SUCCESS", "TRADE_FINISHED"]);
const HITL_MAX_CODE_ATTEMPTS = 3;

export { signLedgerCheckpoint, verifyAuditLedger, verifyLedgerCheckpoint };

/**
 * AegisPayEngine (AegisPay 智能体消费护栏核心引擎)
 * Orchestrates Intent -> L1 Deterministic Policy -> L2 Heuristic Risk Radar ->
 * Out-of-Band HITL Control Plane -> Alipay Adapter -> Signed Receipt + Hash-Chained Audit Ledger.
 */
export class AegisPayEngine {
  /**
   * @param {object} [options]
   * @param {object} [options.policy]
   * @param {object} [options.risk]
   * @param {object} [options.adapter]
   * @param {string} [options.signingSecret]
   * @param {string} [options.statePath] Disk path for atomic persistence, or ":memory:" (default in tests)
   * @param {string} [options.auditLogPath] Optional custom JSONL path for append-only hash-chained audit ledger
   * @param {number} [options.hitlTtlMs=600000] Pending HITL confirmations expire after this window (default 10 min)
   * @param {number} [options.maxPendingConfirmations=20] Cap on open HITL items (anti approval-fatigue)
   * @param {(challenge: { confirmationId: string, approvalCode: string, oobToken: string, merchantId: string, amountCents: number, expiresAt: string }) => void} [options.onHitlChallenge]
   *   Out-of-band delivery of human approval challenge (operator CLI, stderr, operator console).
   *   Neither approvalCode nor oobToken is ever returned in agent-facing tool responses.
   */
  constructor(options = {}) {
    this.store = new DurableStateStore({
      statePath: options.statePath,
      auditLogPath: options.auditLogPath
    });
    const signingSecret = this.store.loadOrCreateSigningSecret(options.signingSecret);
    this.riskGuard = new RiskGuard(options.risk);
    this.policyEngine = new PolicyEngine(options.policy, signingSecret);
    this.adapter = new AlipayAdapter(options.adapter);
    this.hitlTtlMs = options.hitlTtlMs ?? 10 * 60 * 1000;
    this.maxPendingConfirmations = options.maxPendingConfirmations ?? 20;
    this.now = typeof options.now === "function" ? options.now : () => Date.now();
    this.onHitlChallenge = typeof options.onHitlChallenge === "function" ? options.onHitlChallenge : null;
    /** @type {Map<string, object>} */
    this.pendingConfirmations = new Map();
    this.auditLedger = new AuditLedger({ filePath: this.store.auditLogPath });
    /** @type {Array<object>} Newest-first view of hash-chained audit entries */
    this.auditLog = this.auditLedger.recent(100);

    this._loadPersistedState();
  }

  /**
   * Load persisted durable snapshot on startup (or cross-process sync).
   */
  _loadPersistedState() {
    const snapshot = this.store.load();
    if (!snapshot) return;
    this.policyEngine.importState(snapshot);
    this.riskGuard.importHistory(snapshot.merchantHistoryCents);
    this.pendingConfirmations = new Map(snapshot.pendingConfirmations);
  }

  /**
   * Synchronize in-memory state if another process (e.g., Operator CLI) updated the disk snapshot.
   */
  _syncFromDisk() {
    if (!this.store.persistent) return;
    if (this.store.hasExternalChange()) {
      this._loadPersistedState();
    }
    this.auditLedger.reloadFromDisk();
    this.auditLog = this.auditLedger.recent(100);
  }

  /**
   * Atomically persist 24h spend ledger, idempotency keys, revoked sessions,
   * pending HITL confirmations, and merchant price baselines to disk.
   */
  _persistState() {
    if (!this.store.persistent) return;
    this.store.save({
      ...this.policyEngine.exportState(this.now()),
      pendingConfirmations: Array.from(this.pendingConfirmations.entries()),
      merchantHistoryCents: this.riskGuard.exportHistory()
    });
  }

  /**
   * Compute an HMAC-SHA256 out-of-band confirmation token cryptographically bound
   * to APPROVE + confirmationId + payloadHash + sessionId + merchantId + amountCents + expiresAtMs + approvalCode.
   * Any mutation of amount, merchant, session, or expiry invalidates the token.
   * @param {object} record
   * @returns {string}
   */
  computeOobToken(record) {
    const body = [
      "aegispay.hitl.oob.v1",
      "APPROVE",
      record.confirmationId,
      record.payloadHash,
      record.intent.sessionId || "default-session",
      record.intent.merchantId,
      String(record.intent.amountCents),
      String(record.expiresAtMs),
      record.approvalCode
    ].join("\n");
    const mac = crypto.createHmac("sha256", this.policyEngine.signingSecret).update(body).digest("hex");
    return `oob_v1_${mac.slice(0, 32)}`;
  }

  /**
   * Append an entry to the tamper-evident SHA-256 hash-chained audit ledger.
   * @param {object} entry
   */
  logAudit(entry) {
    const chained = this.auditLedger.append(entry);
    this.auditLog.unshift(chained);
    if (this.auditLog.length > 100) this.auditLog.pop();
    return chained;
  }

  /**
   * Cryptographically verify the entire append-only SHA-256 hash-chained audit ledger.
   * @param {{ expectedMinSeq?: number, expectedAnchorSeq?: number, expectedAnchorHash?: string }} [options]
   */
  verifyAuditLedger(options = {}) {
    return this.auditLedger.verify(options);
  }

  /**
   * Issue an HMAC-SHA256 signed checkpoint anchoring the current audit ledger chain head.
   */
  signAuditCheckpoint() {
    this._syncFromDisk();
    const status = this.auditLedger.verify();
    if (!status.valid) {
      throw new AegisPayError(ErrorCodes.ERR_AUDIT_LEDGER_TAMPERED, status.reason, status);
    }
    return signLedgerCheckpoint(status, this.policyEngine.signingSecret, new Date(this.now()).toISOString());
  }

  /**
   * Verify the current audit ledger against a previously signed checkpoint (detects tail truncation & history forks).
   * @param {object} checkpoint
   */
  verifyAuditCheckpoint(checkpoint) {
    this._syncFromDisk();
    const target = this.auditLedger.filePath || this.auditLedger.entries;
    return verifyLedgerCheckpoint(checkpoint, this.policyEngine.signingSecret, target);
  }

  /**
   * Dry-run quote + L1 spend policy check + L2 heuristic risk audit (no money moved).
   * @param {object} intent
   */
  quoteAndAuditPayment(intent) {
    this._syncFromDisk();
    const nowMs = this.now();
    const normalized = this.normalizeIntent(intent);
    const budgetBefore = this.policyEngine.getBudgetSnapshot(nowMs);

    let policyPassed = true;
    let policyError = null;
    try {
      this.policyEngine.enforcePolicy(normalized, nowMs);
    } catch (err) {
      policyPassed = false;
      policyError = err instanceof AegisPayError ? err.toJSON() : { code: ErrorCodes.ERR_VALIDATION, message: err.message };
    }

    const rollingWindow = this.policyEngine.getSmurfingWindowStats(normalized, nowMs);
    const sessionWindow = this.policyEngine.getSessionWindowStats(normalized, nowMs);
    const risk = this.riskGuard.evaluate(normalized, { rollingWindow, sessionWindow });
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
      rollingWindow,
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
    this._syncFromDisk();
    const nowMs = this.now();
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
        budget: this.policyEngine.getBudgetSnapshot(nowMs)
      };
    }

    let spendReserved = false;
    let nonceReserved = false;
    try {
      // 1. L1 Deterministic Spend-Cap, Allowlist/Denylist, Velocity, Nonce & Split-Smurfing Enforcement
      this.policyEngine.enforcePolicy(normalized, nowMs, { skipFreshnessCheck: serverHitlApproved });

      // 2. L2 Heuristic Risk & Prompt-Injection Guard (Defense-in-Depth)
      const rollingWindow = this.policyEngine.getSmurfingWindowStats(normalized, nowMs);
      const sessionWindow = this.policyEngine.getSessionWindowStats(normalized, nowMs);
      const risk = this.riskGuard.evaluate(normalized, { rollingWindow, sessionWindow });
      if (risk.decision === "BLOCK" && !serverHitlApproved) {
        const hasInjection = risk.signals.some((s) => s.type === "PROMPT_INJECTION");
        throw new AegisPayError(
          hasInjection ? ErrorCodes.ERR_PROMPT_INJECTION : ErrorCodes.ERR_PRICE_SPIKE,
          hasInjection
            ? "Blocked by Prompt-Injection Guard: adversarial instruction detected in merchant payload"
            : "Blocked by Risk Guard: extreme risk score",
          { risk }
        );
      }

      // 3. Out-of-Band Human-in-the-Loop Confirmation Gate. Client field _hitlApproved is ignored.
      if (risk.decision === "REQUIRE_CONFIRMATION" && !serverHitlApproved) {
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

        let record = existing;
        if (!record) {
          record = {
            confirmationId: `hitl_${crypto.randomBytes(12).toString("hex")}`,
            idempotencyKey: normalized.idempotencyKey,
            payloadHash,
            intent: normalized,
            risk,
            createdAt: new Date(nowMs).toISOString(),
            expiresAtMs: nowMs + this.hitlTtlMs,
            expiresAt: new Date(nowMs + this.hitlTtlMs).toISOString(),
            approvalCode: String(crypto.randomInt(0, 1_000_000)).padStart(6, "0"),
            oobToken: "",
            failedAttempts: 0,
            status: "PENDING"
          };
          record.oobToken = this.computeOobToken(record);
          this.pendingConfirmations.set(record.confirmationId, record);
          this._persistState();
          this.emitHitlChallenge(record);
        }
        const { confirmationId } = record;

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
          approvalChannel: "OUT_OF_BAND_HUMAN_CONTROL_PLANE",
          message:
            "Human-in-the-Loop confirmation required before settlement. An HMAC-bound out-of-band approval challenge was delivered exclusively to the Human Control Plane; the agent cannot self-approve.",
          risk,
          budget: this.policyEngine.getBudgetSnapshot(nowMs)
        };
      }

      // Reserve nonce + daily spend + velocity + smurfing window synchronously before awaiting adapter.
      if (normalized.requestNonce) {
        this.policyEngine.acquireNonceLock(normalized.requestNonce, nowMs);
        nonceReserved = true;
      }
      this.policyEngine.enforcePolicy(normalized, nowMs, {
        reserve: true,
        skipNonceCheck: true,
        skipFreshnessCheck: serverHitlApproved
      });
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

      // Spend and one-time nonce stay committed even for WAIT_BUYER_PAY (precreate QR): fail-safe against cap/replay bypass.
      this.policyEngine.commitSettlement(normalized.idempotencyKey, payloadHash, receipt, nowMs);
      spendReserved = false;
      if (nonceReserved) {
        this.policyEngine.commitNonce(normalized.requestNonce, nowMs, normalized.requestTimestampMs);
        nonceReserved = false;
      }
      const settled = SETTLED_TRADE_STATUSES.has(tradeStatus);
      if (settled) this.riskGuard.recordMerchantPrice(normalized.merchantId, normalized.amountCents);
      this._persistState();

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
        budget: this.policyEngine.getBudgetSnapshot(nowMs)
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
      if (nonceReserved) this.policyEngine.releaseNonceLock(normalized.requestNonce);
      this.policyEngine.releaseIdempotencyLock(normalized.idempotencyKey);
    }
  }

  /**
   * Approve or reject a pending Human-in-the-Loop payment confirmation.
   *
   * Trusted in-process Human Control Plane callers (local Operator Console / Operator CLI with
   * operator override) may call directly. Out-of-band token callers pass `{ requireOobToken: true, oobToken }`.
   * Opt-in relay transports MUST pass `{ requireApprovalCode: true, approvalCode, oobToken }`:
   * approval requires either the HMAC-bound oobToken or the 6-digit approvalCode delivered
   * out-of-band to the human, so a prompt-injected agent cannot approve its own held payment.
   *
   * @param {string} confirmationId
   * @param {boolean} approved Strict boolean. Strings like "false" are rejected, not coerced.
   * @param {{ requireApprovalCode?: boolean, requireOobToken?: boolean, approvalCode?: string, oobToken?: string }} [options]
   */
  async confirmPendingPayment(confirmationId, approved, options = {}) {
    this._syncFromDisk();
    const nowMs = this.now();
    if (typeof approved !== "boolean") {
      throw new AegisPayError(ErrorCodes.ERR_VALIDATION, "approved must be a boolean (true or false)");
    }
    const record = typeof confirmationId === "string" ? this.pendingConfirmations.get(confirmationId) : undefined;
    if (!record) {
      throw new AegisPayError(
        ErrorCodes.ERR_CONFIRMATION_NOT_FOUND,
        `Pending confirmation '${String(confirmationId).slice(0, 64)}' not found or already resolved`
      );
    }

    if (record.status === "REVOKED_SESSION") {
      throw new AegisPayError(
        ErrorCodes.ERR_SESSION_REVOKED,
        `Confirmation '${confirmationId}' was cancelled because agent session '${record.intent.sessionId}' was revoked`,
        { confirmationId, sessionId: record.intent.sessionId }
      );
    }

    if (record.status !== "PENDING") {
      throw new AegisPayError(
        ErrorCodes.ERR_CONFIRMATION_NOT_FOUND,
        `Pending confirmation '${String(confirmationId).slice(0, 64)}' not found or already resolved`
      );
    }

    if (nowMs > record.expiresAtMs) {
      record.status = "EXPIRED";
      this._persistState();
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

    // Fail closed if the underlying agent session was revoked while this hold was pending.
    try {
      this.policyEngine.assertSessionActive(record.intent.sessionId);
    } catch (err) {
      record.status = "REVOKED_SESSION";
      this._persistState();
      this.logAudit({
        action: "HITL_CANCELLED_ON_REVOKE",
        sessionId: record.intent.sessionId,
        merchantId: record.intent.merchantId,
        amountCents: record.intent.amountCents,
        status: "REVOKED",
        confirmationId
      });
      throw err;
    }

    if (!approved) {
      record.status = "REJECTED";
      this._persistState();
      this.logAudit({
        action: "HITL_REJECTED",
        merchantId: record.intent.merchantId,
        amountCents: record.intent.amountCents,
        status: "REJECTED",
        confirmationId
      });
      return { status: "REJECTED", confirmationId };
    }

    const needsCode = options.requireApprovalCode === true;
    const needsToken = options.requireOobToken === true;
    if (needsCode || needsToken) {
      const digest = (value) => crypto.createHash("sha256").update(value).digest();
      const expectedToken = this.computeOobToken(record);
      const suppliedToken = typeof options.oobToken === "string" ? options.oobToken.trim() : "";
      const suppliedCode = typeof options.approvalCode === "string" ? options.approvalCode.trim() : "";

      const tokenMatch =
        suppliedToken.length > 0 && crypto.timingSafeEqual(digest(suppliedToken), digest(expectedToken));
      const codeAsTokenMatch =
        !needsToken &&
        suppliedCode.startsWith("oob_v1_") &&
        crypto.timingSafeEqual(digest(suppliedCode), digest(expectedToken));
      const codeMatch =
        !needsToken &&
        suppliedCode.length > 0 &&
        crypto.timingSafeEqual(digest(suppliedCode), digest(record.approvalCode));

      const ok = needsToken ? tokenMatch : tokenMatch || codeAsTokenMatch || codeMatch;
      if (!ok) {
        record.failedAttempts += 1;
        const locked = record.failedAttempts >= HITL_MAX_CODE_ATTEMPTS;
        if (locked) record.status = "LOCKED";
        this._persistState();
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
            ? "Human approval credential invalid; confirmation locked after repeated failures"
            : "Human out-of-band approval token/code missing or invalid; only the human operator can approve this payment",
          { confirmationId, attemptsRemaining: Math.max(0, HITL_MAX_CODE_ATTEMPTS - record.failedAttempts), locked }
        );
      }
    }

    record.status = "APPROVED";
    this._persistState();
    return this.authorizeAgentPayment(record.intent, { serverHitlApproved: true });
  }

  /**
   * Trusted Human Control Plane lookup of the out-of-band challenge (never expose via agent MCP tools).
   * @param {string} confirmationId
   */
  getHumanApprovalChallenge(confirmationId) {
    this._syncFromDisk();
    const record = this.pendingConfirmations.get(confirmationId);
    if (!record || record.status !== "PENDING") return null;
    const oobToken = record.oobToken || this.computeOobToken(record);
    return {
      confirmationId: record.confirmationId,
      approvalCode: record.approvalCode,
      oobToken,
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
    let changed = false;
    for (const record of this.pendingConfirmations.values()) {
      if (record.status === "PENDING" && nowMs > record.expiresAtMs) {
        record.status = "EXPIRED";
        changed = true;
      }
    }
    if (changed) this._persistState();
  }

  /**
   * Agent-safe view of a pending confirmation (no approvalCode, no oobToken, no attempt counter).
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
    this._syncFromDisk();
    const nowMs = this.now();
    const canonicalSession = typeof sessionId === "string" ? canonicalSessionId(sessionId) : "default-session";
    let sessionActive = true;
    try {
      this.policyEngine.assertSessionActive(canonicalSession);
    } catch {
      sessionActive = false;
    }
    this.expireStaleConfirmations(nowMs);
    return {
      sessionId: canonicalSession,
      sessionActive,
      ...this.policyEngine.getBudgetSnapshot(nowMs),
      pendingConfirmations: Array.from(this.pendingConfirmations.values())
        .filter((p) => p.status === "PENDING")
        .map((p) => this.publicPendingView(p))
    };
  }

  /**
   * Revoke an agent session kill-switch and immediately cancel any pending HITL holds for that session.
   * @param {string} sessionId
   * @param {string} [reason]
   */
  revokeAgentSession(sessionId, reason) {
    this._syncFromDisk();
    const res = this.policyEngine.revokeSession(sessionId, reason);
    const cancelledConfirmationIds = [];
    for (const record of this.pendingConfirmations.values()) {
      if (record.status === "PENDING" && canonicalSessionId(record.intent.sessionId) === res.sessionId) {
        record.status = "REVOKED_SESSION";
        cancelledConfirmationIds.push(record.confirmationId);
        this.logAudit({
          action: "HITL_CANCELLED_ON_REVOKE",
          sessionId: res.sessionId,
          merchantId: record.intent.merchantId,
          amountCents: record.intent.amountCents,
          status: "REVOKED",
          confirmationId: record.confirmationId
        });
      }
    }
    this._persistState();
    this.logAudit({
      action: "SESSION_REVOKED",
      sessionId: res.sessionId,
      status: "REVOKED",
      cancelledPendingCount: cancelledConfirmationIds.length,
      message: res.reason
    });
    return { ...res, cancelledConfirmationIds };
  }

  /**
   * @param {object} receipt
   */
  verifyReceipt(receipt) {
    this._syncFromDisk();
    return this.policyEngine.verifyReceipt(receipt);
  }

  /**
   * @param {object} raw
   */
  normalizeIntent(raw) {
    if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
      throw new AegisPayError(ErrorCodes.ERR_VALIDATION, "Payment intent object is required");
    }
    assertNoPrototypePollution(raw);
    if (Object.prototype.hasOwnProperty.call(raw, "amountYuan") || Object.prototype.hasOwnProperty.call(raw, "amount")) {
      throw new AegisPayError(
        ErrorCodes.ERR_VALIDATION,
        "Ambiguous yuan/amount field rejected; supply exact integer fen in amountCents only",
        { field: "amountCents" }
      );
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
    const requestNonce = canonicalNonce(raw.requestNonce);
    const requestTimestampMs = parseRequestTimestampMs(raw.requestTimestampMs);
    return {
      sessionId: canonicalSessionId(raw.sessionId),
      idempotencyKey,
      requestNonce,
      requestTimestampMs,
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
