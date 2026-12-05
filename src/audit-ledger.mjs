import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { AegisPayError, ErrorCodes } from "./errors.mjs";
import { stableStringify } from "./normalize.mjs";

export const GENESIS_HASH = "0".repeat(64);
const HEX64_RE = /^[0-9a-f]{64}$/;

/**
 * Compute domain-separated SHA-256 hash over an audit entry (excluding `entryHash`).
 * Covers seq, id, timestamp, prevHash, and all event fields canonically.
 * @param {object} unsignedEntry
 * @returns {string}
 */
export function computeAuditEntryHash(unsignedEntry) {
  return crypto
    .createHash("sha256")
    .update(`aegispay.audit.v1\n${stableStringify(unsignedEntry)}`)
    .digest("hex");
}

/**
 * Verify a chronological hash-chained audit ledger (either an array of entries or a JSONL file path).
 * Detects in-place edits, field tampering, reordering, duplicate IDs, head/middle deletion,
 * tail truncation (`expectedMinSeq`), and genesis history rewrites (`expectedAnchorSeq` + `expectedAnchorHash`).
 *
 * @param {Array<object> | string} entriesOrPath
 * @param {{ expectedMinSeq?: number, expectedAnchorSeq?: number, expectedAnchorHash?: string }} [options]
 * @returns {{
 *   valid: boolean,
 *   count: number,
 *   headSeq: number,
 *   headHash: string,
 *   errorCode?: string,
 *   failedIndex?: number,
 *   failedSeq?: number,
 *   reason: string
 * }}
 */
export function verifyAuditLedger(entriesOrPath, options = {}) {
  let entries;
  if (typeof entriesOrPath === "string") {
    if (!fs.existsSync(entriesOrPath)) {
      if (options.expectedMinSeq && options.expectedMinSeq > 0) {
        return {
          valid: false,
          count: 0,
          headSeq: 0,
          headHash: GENESIS_HASH,
          errorCode: "ERR_LEDGER_TAIL_TRUNCATED",
          reason: `Audit ledger missing or truncated: expected at least seq ${options.expectedMinSeq}, found 0`
        };
      }
      return {
        valid: true,
        count: 0,
        headSeq: 0,
        headHash: GENESIS_HASH,
        reason: "Empty audit ledger"
      };
    }
    let raw;
    try {
      raw = fs.readFileSync(entriesOrPath, "utf8");
    } catch (err) {
      return {
        valid: false,
        count: 0,
        headSeq: 0,
        headHash: GENESIS_HASH,
        errorCode: "ERR_LEDGER_READ",
        reason: `Unable to read audit ledger: ${err.message}`
      };
    }
    const lines = raw.split(/\r?\n/).filter((line) => line.trim().length > 0);
    entries = [];
    for (let i = 0; i < lines.length; i += 1) {
      try {
        const parsed = JSON.parse(lines[i]);
        if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
          return {
            valid: false,
            count: entries.length,
            headSeq: i,
            headHash: i > 0 ? entries[i - 1].entryHash : GENESIS_HASH,
            errorCode: "ERR_LEDGER_PARSE",
            failedIndex: i,
            reason: `Audit ledger line ${i + 1} is not a JSON object`
          };
        }
        entries.push(parsed);
      } catch {
        return {
          valid: false,
          count: entries.length,
          headSeq: i,
          headHash: i > 0 ? entries[i - 1].entryHash : GENESIS_HASH,
          errorCode: "ERR_LEDGER_PARSE",
          failedIndex: i,
          reason: `Malformed JSON at audit ledger line ${i + 1}`
        };
      }
    }
  } else if (Array.isArray(entriesOrPath)) {
    entries = entriesOrPath;
  } else {
    return {
      valid: false,
      count: 0,
      headSeq: 0,
      headHash: GENESIS_HASH,
      errorCode: "ERR_LEDGER_INVALID_INPUT",
      reason: "Audit ledger input must be an array of entries or a JSONL file path"
    };
  }

  let expectedPrevHash = GENESIS_HASH;
  let expectedSeq = 1;
  const seenIds = new Set();
  let anchorMatched = !(options.expectedAnchorSeq && options.expectedAnchorHash);

  for (let i = 0; i < entries.length; i += 1) {
    const entry = entries[i];
    if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
      return {
        valid: false,
        count: entries.length,
        headSeq: expectedSeq - 1,
        headHash: expectedPrevHash,
        errorCode: "ERR_LEDGER_PARSE",
        failedIndex: i,
        reason: `Entry at index ${i} is not an object`
      };
    }

    if (entry.seq !== expectedSeq) {
      return {
        valid: false,
        count: entries.length,
        headSeq: expectedSeq - 1,
        headHash: expectedPrevHash,
        errorCode: "ERR_LEDGER_SEQ_GAP",
        failedIndex: i,
        failedSeq: typeof entry.seq === "number" ? entry.seq : undefined,
        reason: `Sequence mismatch at index ${i}: expected seq ${expectedSeq}, found ${String(entry.seq)}`
      };
    }

    if (typeof entry.id === "string" && entry.id.length > 0) {
      if (seenIds.has(entry.id)) {
        return {
          valid: false,
          count: entries.length,
          headSeq: expectedSeq - 1,
          headHash: expectedPrevHash,
          errorCode: "ERR_LEDGER_DUPLICATE_ID",
          failedIndex: i,
          failedSeq: entry.seq,
          reason: `Duplicate audit entry id '${entry.id}' at seq ${entry.seq}`
        };
      }
      seenIds.add(entry.id);
    }

    if (typeof entry.prevHash !== "string" || entry.prevHash !== expectedPrevHash) {
      return {
        valid: false,
        count: entries.length,
        headSeq: expectedSeq - 1,
        headHash: expectedPrevHash,
        errorCode: "ERR_LEDGER_PREV_HASH_MISMATCH",
        failedIndex: i,
        failedSeq: entry.seq,
        reason: `prevHash mismatch at seq ${entry.seq}`
      };
    }

    if (typeof entry.entryHash !== "string" || !HEX64_RE.test(entry.entryHash)) {
      return {
        valid: false,
        count: entries.length,
        headSeq: expectedSeq - 1,
        headHash: expectedPrevHash,
        errorCode: "ERR_LEDGER_HASH_MISMATCH",
        failedIndex: i,
        failedSeq: entry.seq,
        reason: `Malformed entryHash at seq ${entry.seq}`
      };
    }

    const { entryHash, ...unsigned } = entry;
    let computed;
    try {
      computed = computeAuditEntryHash(unsigned);
    } catch {
      // Non-canonicalizable content (NaN/Infinity/BigInt/cyclic depth) is treated as tampering: fail closed.
      return {
        valid: false,
        count: entries.length,
        headSeq: expectedSeq - 1,
        headHash: expectedPrevHash,
        errorCode: "ERR_LEDGER_HASH_MISMATCH",
        failedIndex: i,
        failedSeq: entry.seq,
        reason: `Non-canonical entry content at seq ${entry.seq}`
      };
    }
    const a = Buffer.from(entryHash, "hex");
    const b = Buffer.from(computed, "hex");
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      return {
        valid: false,
        count: entries.length,
        headSeq: expectedSeq - 1,
        headHash: expectedPrevHash,
        errorCode: "ERR_LEDGER_HASH_MISMATCH",
        failedIndex: i,
        failedSeq: entry.seq,
        reason: `Tampered entry detected at seq ${entry.seq}: entryHash does not match contents`
      };
    }

    if (options.expectedAnchorSeq && entry.seq === options.expectedAnchorSeq) {
      const anchorA = Buffer.from(entryHash, "hex");
      const anchorB =
        typeof options.expectedAnchorHash === "string" && HEX64_RE.test(options.expectedAnchorHash)
          ? Buffer.from(options.expectedAnchorHash, "hex")
          : null;
      if (!anchorB || anchorA.length !== anchorB.length || !crypto.timingSafeEqual(anchorA, anchorB)) {
        return {
          valid: false,
          count: entries.length,
          headSeq: expectedSeq - 1,
          headHash: expectedPrevHash,
          errorCode: "ERR_LEDGER_ANCHOR_MISMATCH",
          failedIndex: i,
          failedSeq: entry.seq,
          reason: `History fork detected at anchor seq ${entry.seq}: hash does not match trusted checkpoint`
        };
      }
      anchorMatched = true;
    }

    expectedPrevHash = entryHash;
    expectedSeq += 1;
  }

  const minSeq = Math.max(options.expectedMinSeq || 0, options.expectedAnchorSeq || 0);
  if (minSeq > 0 && entries.length < minSeq) {
    return {
      valid: false,
      count: entries.length,
      headSeq: entries.length,
      headHash: expectedPrevHash,
      errorCode: "ERR_LEDGER_TAIL_TRUNCATED",
      reason: `Tail truncation detected: ledger has ${entries.length} entries, expected at least seq ${minSeq}`
    };
  }

  if (!anchorMatched) {
    return {
      valid: false,
      count: entries.length,
      headSeq: entries.length,
      headHash: expectedPrevHash,
      errorCode: "ERR_LEDGER_ANCHOR_MISMATCH",
      reason: `Trusted anchor seq ${options.expectedAnchorSeq} not matched in ledger`
    };
  }

  return {
    valid: true,
    count: entries.length,
    headSeq: entries.length,
    headHash: expectedPrevHash,
    reason: entries.length === 0 ? "Empty audit ledger" : "Audit ledger hash chain verified"
  };
}

/**
 * Issue a domain-separated HMAC-SHA256 signed checkpoint anchoring the current chain head.
 * Enables detection of tail-truncation and full history-rewrite attacks.
 * @param {{ headSeq: number, headHash: string, count: number }} verification
 * @param {string} signingSecret
 * @param {string} [issuedAt]
 */
export function signLedgerCheckpoint(verification, signingSecret, issuedAt = new Date().toISOString()) {
  const payload = {
    version: "aegispay.audit.checkpoint.v1",
    headSeq: verification.headSeq,
    headHash: verification.headHash,
    count: verification.count,
    issuedAt
  };
  const signature = crypto
    .createHmac("sha256", signingSecret)
    .update(`aegispay.audit.checkpoint.v1\n${stableStringify(payload)}`)
    .digest("hex");
  return { ...payload, signatureAlg: "HMAC-SHA256", signature };
}

/**
 * Verify a signed ledger checkpoint and validate a ledger (array or JSONL path) against it.
 * @param {object} checkpoint
 * @param {string} signingSecret
 * @param {Array<object> | string} entriesOrPath
 */
export function verifyLedgerCheckpoint(checkpoint, signingSecret, entriesOrPath) {
  if (!checkpoint || typeof checkpoint !== "object" || typeof checkpoint.signature !== "string") {
    return { valid: false, errorCode: "ERR_CHECKPOINT_SIGNATURE", reason: "Missing checkpoint signature" };
  }
  if (checkpoint.signatureAlg !== "HMAC-SHA256" || !HEX64_RE.test(checkpoint.signature)) {
    return { valid: false, errorCode: "ERR_CHECKPOINT_SIGNATURE", reason: "Malformed checkpoint signature" };
  }
  const { signature, signatureAlg, ...unsigned } = checkpoint;
  const expected = crypto
    .createHmac("sha256", signingSecret)
    .update(`aegispay.audit.checkpoint.v1\n${stableStringify(unsigned)}`)
    .digest("hex");
  const a = Buffer.from(signature, "hex");
  const b = Buffer.from(expected, "hex");
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
    return { valid: false, errorCode: "ERR_CHECKPOINT_SIGNATURE", reason: "Checkpoint HMAC signature mismatch" };
  }
  return verifyAuditLedger(entriesOrPath, {
    expectedMinSeq: unsigned.headSeq,
    expectedAnchorSeq: unsigned.headSeq > 0 ? unsigned.headSeq : undefined,
    expectedAnchorHash: unsigned.headSeq > 0 ? unsigned.headHash : undefined
  });
}

/**
 * Append-only SHA-256 hash-chained audit ledger with optional durable JSONL persistence.
 */
export class AuditLedger {
  /**
   * @param {{ filePath?: string | null }} [options]
   */
  constructor(options = {}) {
    this.filePath = options.filePath ? path.resolve(options.filePath) : null;
    /** @type {Array<object>} Chronological ascending seq=1..N */
    this.entries = [];
    this.headSeq = 0;
    this.headHash = GENESIS_HASH;
    this._lastFileSize = -1;

    if (this.filePath) {
      this.reloadFromDisk({ strict: true });
    }
  }

  /**
   * Reload persisted JSONL lines from disk (supports multi-process MCP + Operator CLI).
   * @param {{ strict?: boolean }} [options]
   */
  reloadFromDisk(options = {}) {
    if (!this.filePath) return;
    if (!fs.existsSync(this.filePath)) {
      this.entries = [];
      this.headSeq = 0;
      this.headHash = GENESIS_HASH;
      this._lastFileSize = 0;
      return;
    }
    const stat = fs.statSync(this.filePath);
    if (stat.size === this._lastFileSize && this.entries.length > 0 && !options.strict) {
      return;
    }
    const raw = fs.readFileSync(this.filePath, "utf8");
    const lines = raw.split(/\r?\n/).filter((line) => line.trim().length > 0);
    const parsed = [];
    for (let i = 0; i < lines.length; i += 1) {
      try {
        parsed.push(JSON.parse(lines[i]));
      } catch {
        throw new AegisPayError(
          ErrorCodes.ERR_AUDIT_LEDGER_TAMPERED,
          `Audit ledger corrupted at line ${i + 1}`,
          { line: i + 1 }
        );
      }
    }
    const check = verifyAuditLedger(parsed);
    if (!check.valid) {
      throw new AegisPayError(
        ErrorCodes.ERR_AUDIT_LEDGER_TAMPERED,
        `Audit ledger integrity check failed: ${check.reason}`,
        check
      );
    }
    this.entries = parsed;
    this.headSeq = check.headSeq;
    this.headHash = check.headHash;
    this._lastFileSize = stat.size;
  }

  /**
   * Append a new event to the hash chain and flush atomically as one JSONL line if persisted.
   * @param {object} eventFields
   */
  append(eventFields) {
    if (this.filePath) {
      this.reloadFromDisk();
    }
    const seq = this.headSeq + 1;
    // Structural chain fields are spread LAST so an event field named seq/prevHash/id/timestamp/entryHash
    // can never overwrite them and fork or self-corrupt the chain.
    const { entryHash: _ignoredEntryHash, ...safeFields } =
      eventFields && typeof eventFields === "object" && !Array.isArray(eventFields) ? eventFields : {};
    const unsigned = {
      ...safeFields,
      seq,
      id: `aud_${crypto.randomBytes(6).toString("hex")}`,
      timestamp: new Date().toISOString(),
      prevHash: this.headHash
    };
    const entryHash = computeAuditEntryHash(unsigned);
    const entry = { ...unsigned, entryHash };

    if (this.filePath) {
      fs.mkdirSync(path.dirname(this.filePath), { recursive: true, mode: 0o700 });
      const fd = fs.openSync(this.filePath, "a", 0o600);
      try {
        fs.writeSync(fd, `${JSON.stringify(entry)}\n`, null, "utf8");
        fs.fsyncSync(fd);
      } finally {
        fs.closeSync(fd);
      }
      this._lastFileSize = fs.statSync(this.filePath).size;
    }

    this.entries.push(entry);
    this.headSeq = seq;
    this.headHash = entryHash;
    return entry;
  }

  /**
   * Verify the entire audit chain (from disk JSONL when persistent, or in-memory entries).
   * @param {{ expectedMinSeq?: number, expectedAnchorSeq?: number, expectedAnchorHash?: string }} [options]
   */
  verify(options = {}) {
    return this.filePath ? verifyAuditLedger(this.filePath, options) : verifyAuditLedger(this.entries, options);
  }

  /**
   * Return newest-first slice for UI/API inspection without mutating the canonical chain.
   * @param {number} [limit=100]
   */
  recent(limit = 100) {
    if (this.filePath) {
      try {
        this.reloadFromDisk();
      } catch {
        // Keep last valid view if inspect is called while testing tamper recovery; verify() exposes tamper.
      }
    }
    const slice = this.entries.slice(-Math.max(1, limit));
    return slice.reverse();
  }
}
