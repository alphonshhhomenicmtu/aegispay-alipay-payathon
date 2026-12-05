import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { AegisPayError, ErrorCodes } from "./errors.mjs";

export const STATE_SCHEMA_VERSION = 1;

/**
 * Default persistent state path for standalone CLI/MCP/HTTP processes.
 * Tests default to `:memory:` unless statePath or AEGISPAY_STATE_PATH is supplied.
 */
export function defaultDurableStatePath() {
  return path.join(os.homedir(), ".aegispay", "state.json");
}

/**
 * Resolve effective state path from explicit option or environment.
 * @param {{ statePath?: string }} [options]
 * @returns {string} `":memory:"` or resolved filesystem path
 */
export function resolveStatePath(options = {}) {
  if (typeof options.statePath === "string" && options.statePath.trim()) {
    const trimmed = options.statePath.trim();
    return trimmed === ":memory:" ? ":memory:" : path.resolve(trimmed);
  }
  const envPath = typeof process.env.AEGISPAY_STATE_PATH === "string" ? process.env.AEGISPAY_STATE_PATH.trim() : "";
  if (envPath) {
    return envPath === ":memory:" ? ":memory:" : path.resolve(envPath);
  }
  return ":memory:";
}

/**
 * Zero-dependency crash-safe state store using atomic temp-file + fsync + POSIX renameSync.
 * Persists 24h spend ledger, idempotency ledger, revoked sessions, pending HITL holds,
 * and merchant price baselines across stdio MCP / server / operator CLI restarts.
 */
export class DurableStateStore {
  /**
   * @param {{ statePath?: string, auditLogPath?: string }} [options]
   */
  constructor(options = {}) {
    const resolved = resolveStatePath(options);
    this.persistent = resolved !== ":memory:";
    this.statePath = this.persistent ? resolved : ":memory:";
    this.auditLogPath =
      typeof options.auditLogPath === "string" && options.auditLogPath.trim()
        ? path.resolve(options.auditLogPath.trim())
        : this.persistent
          ? `${this.statePath}.audit.jsonl`
          : null;
    this.keyPath = this.persistent ? `${this.statePath}.key` : null;
    this._lastMtimeMs = -1;
    this._lastSize = -1;
  }

  /**
   * Resolve HMAC signing secret:
   * 1) explicit override -> 2) AEGISPAY_SIGNING_SECRET env -> 3) persistent 0600 key file -> 4) ephemeral CSPRNG.
   * Ensures sandbox receipts and OOB tokens remain verifiable across restarts when durable storage is active.
   * @param {string} [explicitSecret]
   * @returns {string}
   */
  loadOrCreateSigningSecret(explicitSecret) {
    if (explicitSecret) return explicitSecret;
    if (process.env.AEGISPAY_SIGNING_SECRET) return process.env.AEGISPAY_SIGNING_SECRET;
    if (!this.persistent || !this.keyPath) {
      return crypto.randomBytes(32).toString("hex");
    }
    if (fs.existsSync(this.keyPath)) {
      const existing = fs.readFileSync(this.keyPath, "utf8").trim();
      if (/^[0-9a-f]{64}$/i.test(existing)) return existing;
    }
    const generated = crypto.randomBytes(32).toString("hex");
    this._writeAtomicFile(this.keyPath, `${generated}\n`);
    return generated;
  }

  /**
   * Check whether another process (e.g., Operator CLI or MCP server) updated the snapshot on disk.
   * @returns {boolean}
   */
  hasExternalChange() {
    if (!this.persistent) return false;
    if (!fs.existsSync(this.statePath)) return this._lastSize > 0;
    const stat = fs.statSync(this.statePath);
    return stat.mtimeMs !== this._lastMtimeMs || stat.size !== this._lastSize;
  }

  /**
   * Load and validate persisted state snapshot. Fails closed on corruption (never silently resets caps).
   * @returns {object | null}
   */
  load() {
    if (!this.persistent) return null;
    if (!fs.existsSync(this.statePath)) {
      this._lastMtimeMs = 0;
      this._lastSize = 0;
      return null;
    }
    let raw;
    let stat;
    try {
      stat = fs.statSync(this.statePath);
      raw = fs.readFileSync(this.statePath, "utf8");
    } catch (err) {
      throw new AegisPayError(ErrorCodes.ERR_STORAGE_CORRUPT, `Failed to read durable state: ${err.message}`);
    }

    let parsed;
    try {
      parsed = JSON.parse(raw);
    } catch {
      throw new AegisPayError(ErrorCodes.ERR_STORAGE_CORRUPT, "Durable state file contains invalid JSON");
    }

    if (
      !parsed ||
      typeof parsed !== "object" ||
      parsed.schemaVersion !== STATE_SCHEMA_VERSION ||
      !Array.isArray(parsed.spendHistory) ||
      !Array.isArray(parsed.idempotencyLedger) ||
      !Array.isArray(parsed.revokedSessions) ||
      !Array.isArray(parsed.pendingConfirmations) ||
      !parsed.merchantHistoryCents ||
      typeof parsed.merchantHistoryCents !== "object"
    ) {
      throw new AegisPayError(ErrorCodes.ERR_STORAGE_CORRUPT, "Durable state file schema validation failed");
    }

    this._lastMtimeMs = stat.mtimeMs;
    this._lastSize = stat.size;
    return parsed;
  }

  /**
   * Atomically persist state snapshot via temp file + fsync + renameSync.
   * @param {object} state
   */
  save(state) {
    if (!this.persistent) return;
    const payload = JSON.stringify(
      {
        schemaVersion: STATE_SCHEMA_VERSION,
        updatedAt: new Date().toISOString(),
        ...state
      },
      null,
      2
    );
    this._writeAtomicFile(this.statePath, `${payload}\n`);
    const stat = fs.statSync(this.statePath);
    this._lastMtimeMs = stat.mtimeMs;
    this._lastSize = stat.size;
  }

  /**
   * @param {string} targetPath
   * @param {string} content
   */
  _writeAtomicFile(targetPath, content) {
    const dir = path.dirname(targetPath);
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const tmpPath = `${targetPath}.tmp.${process.pid}.${crypto.randomBytes(6).toString("hex")}`;
    let fd;
    try {
      fd = fs.openSync(tmpPath, "w", 0o600);
      fs.writeSync(fd, content, 0, "utf8");
      fs.fsyncSync(fd);
      fs.closeSync(fd);
      fd = undefined;
      fs.renameSync(tmpPath, targetPath);
    } catch (err) {
      if (fd !== undefined) {
        try {
          fs.closeSync(fd);
        } catch {
          // ignore close failure
        }
      }
      try {
        if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
      } catch {
        // ignore cleanup failure
      }
      throw new AegisPayError(ErrorCodes.ERR_STORAGE_CORRUPT, `Atomic state write failed: ${err.message}`);
    }
  }
}
