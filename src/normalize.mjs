import { AegisPayError, ErrorCodes } from "./errors.mjs";

/**
 * Input canonicalization shared by the policy engine, risk guard, and transports.
 * Every comparison that gates money (denylist, allowlist, kill-switch, price baseline)
 * runs on the canonical form, so look-alike inputs cannot slip past an exact match.
 */

export const SUPPORTED_TRACKS = Object.freeze(["Vibe Pay", "Skill Pay", "Agent Pay", "Machine Pay", "Token Pay"]);
export const SUPPORTED_CURRENCIES = Object.freeze(["CNY"]);

/** Canonical merchant id: lowercase ASCII, digits, and . _ : @ - (Alipay PIDs, app ids, slugs). */
export const MERCHANT_ID_PATTERN = /^[a-z0-9][a-z0-9._:@-]{0,63}$/;

// Format (Cf) chars cover zero-width space/joiner, BOM, and bidi overrides.
// Control (Cc) chars other than tab/newline/carriage return are dropped too.
const INVISIBLE_RE = /[\p{Cf}]|[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F]/gu;

/**
 * NFKC-fold (fullwidth -> ASCII, compatibility forms) and strip invisible characters.
 * @param {unknown} value
 */
export function canonicalText(value) {
  return String(value ?? "").normalize("NFKC").replace(INVISIBLE_RE, "");
}

/**
 * Canonical comparison token: canonicalText + trim + lowercase.
 * @param {unknown} value
 */
export function canonicalToken(value) {
  return canonicalText(value).trim().toLowerCase();
}

function fail(message, details = {}) {
  throw new AegisPayError(ErrorCodes.ERR_VALIDATION, message, details);
}

/**
 * Optional string field: undefined/null -> fallback, non-string -> ERR_VALIDATION, over-long -> ERR_VALIDATION.
 * Rejects instead of truncating so nothing is silently dropped before the risk scan.
 * @param {unknown} value
 * @param {string} field
 * @param {number} maxLength
 * @param {string} fallback
 */
export function optionalString(value, field, maxLength, fallback = "") {
  if (value === undefined || value === null) return fallback;
  if (typeof value !== "string") fail(`${field} must be a string`, { field });
  if (value.length > maxLength) fail(`${field} exceeds ${maxLength} characters`, { field, maxLength });
  return value;
}

/**
 * Canonical session id used by the kill-switch. Lowercased so case or
 * whitespace variants of a revoked session stay revoked.
 * @param {unknown} value
 * @param {string} [fallback]
 */
export function canonicalSessionId(value, fallback = "default-session") {
  const raw = optionalString(value, "sessionId", 128, "");
  const token = canonicalToken(raw);
  return token || fallback;
}

/**
 * Strict merchant id: string only, canonicalized, then restricted to a safe charset.
 * The charset also stops markup from reaching any HTML console.
 * @param {unknown} value
 */
export function canonicalMerchantId(value) {
  if (typeof value !== "string" || !value.trim()) fail("merchantId is required", { field: "merchantId" });
  const token = canonicalToken(value);
  if (!MERCHANT_ID_PATTERN.test(token)) {
    fail("merchantId must be 1-64 characters of [a-z0-9._:@-]", { field: "merchantId" });
  }
  return token;
}

/**
 * Strict amount in fen: a safe positive integer number, or a plain digit string.
 * Booleans, arrays, floats, exponent strings, NaN, Infinity, and negatives are rejected.
 * @param {unknown} value
 */
export function parseAmountCents(value) {
  let amount = NaN;
  if (typeof value === "number") amount = value;
  else if (typeof value === "string" && /^[0-9]{1,15}$/.test(value.trim())) amount = Number(value.trim());
  if (!Number.isSafeInteger(amount) || amount <= 0) {
    fail("amountCents must be a positive integer", { field: "amountCents" });
  }
  return amount;
}

/**
 * Stable JSON with sorted object keys, so a receipt re-serialized by another
 * system (or another language) still verifies.
 * @param {unknown} value
 * @returns {string}
 */
export function stableStringify(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value) ?? "null";
  if (Array.isArray(value)) return `[${value.map((item) => stableStringify(item)).join(",")}]`;
  const keys = Object.keys(value)
    .filter((key) => value[key] !== undefined)
    .sort();
  return `{${keys.map((key) => `${JSON.stringify(key)}:${stableStringify(value[key])}`).join(",")}}`;
}
