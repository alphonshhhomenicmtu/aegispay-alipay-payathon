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

/** Safe cryptographic request nonce charset (ASCII alphanumeric + _ - . :). */
export const NONCE_PATTERN = /^[A-Za-z0-9._:-]{8,128}$/;

/** Maximum single-payment integer fen accepted by validation (¥9,999,999,999.99). */
export const MAX_AMOUNT_CENTS = 999_999_999_999;

const FORBIDDEN_PROTO_KEYS = new Set(["__proto__", "constructor", "prototype"]);

// Format (Cf) chars cover zero-width space/joiner, BOM, and bidi overrides.
// Control (Cc) chars other than tab/newline/carriage return are dropped too.
const INVISIBLE_RE = /[\p{Cf}]|[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F-\u009F]/gu;
const BIDI_OVERRIDE_RE = /[\u202A-\u202E\u2066-\u2069]/u;

/**
 * Count invisible format/control characters (zero-width joiners, BOM, bidi controls) in raw text.
 * @param {unknown} value
 * @returns {number}
 */
export function countInvisibleChars(value) {
  if (typeof value !== "string" || !value) return 0;
  const matches = value.match(INVISIBLE_RE);
  return matches ? matches.length : 0;
}

/**
 * True when raw text contains Unicode bidirectional override/isolate control characters.
 * @param {unknown} value
 * @returns {boolean}
 */
export function hasBidiOverride(value) {
  return typeof value === "string" && BIDI_OVERRIDE_RE.test(value);
}

/**
 * Reject prototype-pollution keys (`__proto__`, `constructor`, `prototype`) recursively in untrusted JSON objects.
 * @param {unknown} value
 * @param {number} [depth=0]
 */
export function assertNoPrototypePollution(value, depth = 0) {
  if (depth > 16 || !value || typeof value !== "object") return;
  if (Array.isArray(value)) {
    for (const item of value) assertNoPrototypePollution(item, depth + 1);
    return;
  }
  for (const key of Object.keys(value)) {
    if (FORBIDDEN_PROTO_KEYS.has(key)) {
      throw new AegisPayError(ErrorCodes.ERR_PROTOTYPE_POLLUTION, `Forbidden property '${key}' in payload`, {
        key
      });
    }
    assertNoPrototypePollution(value[key], depth + 1);
  }
}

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
 * Booleans, arrays, floats, exponent strings, hex/octal/binary strings, signs, underscores,
 * NaN, Infinity, BigInt, valueOf coercion traps, and overflowing values are rejected.
 * @param {unknown} value
 */
export function parseAmountCents(value) {
  let amount = NaN;
  if (typeof value === "number") amount = value;
  else if (typeof value === "string" && /^[0-9]{1,12}$/.test(value.trim())) amount = Number(value.trim());
  if (!Number.isSafeInteger(amount) || amount <= 0 || amount > MAX_AMOUNT_CENTS) {
    fail("amountCents must be a positive integer within safe bounds", { field: "amountCents" });
  }
  return amount;
}

/**
 * Optional one-time cryptographic request nonce (anti-replay across distinct idempotency keys).
 * @param {unknown} value
 * @returns {string | null}
 */
export function canonicalNonce(value) {
  if (value === undefined || value === null) return null;
  if (typeof value !== "string") fail("requestNonce must be a string", { field: "requestNonce" });
  if (countInvisibleChars(value) > 0) {
    fail("requestNonce must not contain invisible control characters", { field: "requestNonce" });
  }
  const trimmed = value.trim();
  if (!NONCE_PATTERN.test(trimmed)) {
    fail("requestNonce must be 8-128 ASCII characters of [A-Za-z0-9._:-]", { field: "requestNonce" });
  }
  return trimmed;
}

/**
 * Optional request timestamp in Unix epoch milliseconds for replay freshness checks.
 * @param {unknown} value
 * @returns {number | null}
 */
export function parseRequestTimestampMs(value) {
  if (value === undefined || value === null) return null;
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value <= 0) {
    fail("requestTimestampMs must be a positive integer epoch timestamp in ms", { field: "requestTimestampMs" });
  }
  return value;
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
