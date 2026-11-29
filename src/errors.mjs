/**
 * Structured error codes and AegisPayError class for deterministic policy & risk enforcement.
 */

export const ErrorCodes = Object.freeze({
  ERR_VALIDATION: "ERR_VALIDATION",
  ERR_DUPLICATE_INTENT: "ERR_DUPLICATE_INTENT",
  ERR_INFLIGHT_LOCK: "ERR_INFLIGHT_LOCK",
  ERR_CAP_EXCEEDED: "ERR_CAP_EXCEEDED",
  ERR_VELOCITY_EXCEEDED: "ERR_VELOCITY_EXCEEDED",
  ERR_MERCHANT_BLOCKED: "ERR_MERCHANT_BLOCKED",
  ERR_CATEGORY_BLOCKED: "ERR_CATEGORY_BLOCKED",
  ERR_PROMPT_INJECTION: "ERR_PROMPT_INJECTION",
  ERR_PRICE_SPIKE: "ERR_PRICE_SPIKE",
  ERR_HIGH_RISK_CONFIRM_REQUIRED: "ERR_HIGH_RISK_CONFIRM_REQUIRED",
  ERR_SESSION_REVOKED: "ERR_SESSION_REVOKED",
  ERR_CONFIRMATION_NOT_FOUND: "ERR_CONFIRMATION_NOT_FOUND",
  ERR_HITL_EXPIRED: "ERR_HITL_EXPIRED",
  ERR_HITL_APPROVAL_CODE_INVALID: "ERR_HITL_APPROVAL_CODE_INVALID",
  ERR_TOO_MANY_PENDING: "ERR_TOO_MANY_PENDING",
  ERR_GATEWAY_SIGNATURE: "ERR_GATEWAY_SIGNATURE",
  ERR_INVALID_RECEIPT: "ERR_INVALID_RECEIPT",
  ERR_ADAPTER_CONFIG: "ERR_ADAPTER_CONFIG",
  ERR_GATEWAY: "ERR_GATEWAY"
});

export class AegisPayError extends Error {
  /**
   * @param {string} code
   * @param {string} message
   * @param {Record<string, unknown>} [details]
   */
  constructor(code, message, details = {}) {
    super(message);
    this.name = "AegisPayError";
    this.code = code;
    this.details = details;
  }

  toJSON() {
    return {
      error: true,
      code: this.code,
      message: this.message,
      details: this.details
    };
  }
}
