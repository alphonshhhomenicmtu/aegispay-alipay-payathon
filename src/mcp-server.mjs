import readline from "node:readline";
import { AegisPayEngine } from "./aegispay.mjs";
import { AegisPayError, ErrorCodes } from "./errors.mjs";
import { assertNoPrototypePollution } from "./normalize.mjs";
import { isMainModule } from "./runtime.mjs";
import { defaultDurableStatePath } from "./storage.mjs";

/**
 * Untrusted Agent Plane (Data Plane) MCP tool surface.
 *
 * Control-Plane / Data-Plane Isolation:
 * `confirm_pending_payment` is NOT exposed on the untrusted LLM MCP surface by default.
 * Humans approve held high-risk payments strictly out-of-band via:
 *   1) Dedicated Operator CLI (`npm run operator -- approve <confirmationId> --token <oobToken>`),
 *   2) Localhost Operator Console (`http://127.0.0.1:4280`), or
 *   3) Alipay-native physical QR scan (`alipay.trade.precreate`).
 */
export const MCP_AGENT_TOOLS = [
  {
    name: "quote_and_audit_payment",
    description:
      "Dry-run an autonomous agent payment intent against L1 deterministic spend caps, merchant allowlist/denylist, velocity limits, and L2 heuristic risk radar without moving money.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["merchantId", "amountCents"],
      properties: {
        sessionId: { type: "string", description: "Agent session identifier" },
        merchantId: { type: "string", description: "Target merchant or Skill provider ID" },
        merchantName: { type: "string", description: "Human-readable merchant name" },
        category: { type: "string", description: "Spend category (e.g. ai-service, cloud-api)" },
        amountCents: { type: "integer", minimum: 1, description: "Payment amount in CNY fen (cents)" },
        currency: { type: "string", default: "CNY" },
        description: { type: "string", description: "Order description (scanned by L2 heuristic risk guard)" },
        memo: { type: "string", description: "Optional payment memo" },
        requestNonce: { type: "string", description: "Optional one-time cryptographic nonce preventing cross-key replay" },
        requestTimestampMs: { type: "integer", minimum: 1, description: "Optional Unix epoch ms timestamp for freshness checks" },
        track: { type: "string", enum: ["Vibe Pay", "Skill Pay", "Agent Pay", "Machine Pay", "Token Pay"] }
      }
    }
  },
  {
    name: "authorize_agent_payment",
    description:
      "Authorize and settle an Alipay AI-Pay agent payment intent with durable idempotency lock, L1 spend-cap & split-smurfing circuit breakers, L2 risk guard, out-of-band HITL confirmation gate, and HMAC-SHA256 signed receipt.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["merchantId", "amountCents", "idempotencyKey"],
      properties: {
        sessionId: { type: "string", description: "Agent session identifier" },
        idempotencyKey: { type: "string", description: "Unique idempotency key preventing double-charge" },
        requestNonce: { type: "string", description: "Optional one-time cryptographic nonce preventing cross-key replay" },
        requestTimestampMs: { type: "integer", minimum: 1, description: "Optional Unix epoch ms timestamp for freshness checks" },
        merchantId: { type: "string", description: "Target merchant ID" },
        merchantName: { type: "string", description: "Human-readable merchant name" },
        category: { type: "string" },
        amountCents: { type: "integer", minimum: 1, description: "Payment amount in CNY fen (cents)" },
        currency: { type: "string", default: "CNY" },
        description: { type: "string" },
        memo: { type: "string" },
        track: { type: "string", enum: ["Vibe Pay", "Skill Pay", "Agent Pay", "Machine Pay", "Token Pay"] }
      }
    }
  },
  {
    name: "check_spend_budget",
    description:
      "Inspect remaining 24h rolling spend cap, per-transaction cap, 60-second velocity quota, session status, and pending Human-in-the-Loop confirmations (never reveals OOB approval tokens/codes).",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        sessionId: { type: "string", description: "Agent session identifier" }
      }
    }
  },
  {
    name: "revoke_agent_session",
    description:
      "Immediately revoke an autonomous agent session kill-switch (persisted across restarts) so all subsequent payment intents from that session are blocked with ERR_SESSION_REVOKED.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["sessionId"],
      properties: {
        sessionId: { type: "string", description: "Agent session ID to revoke" },
        reason: { type: "string", description: "Audit reason for revocation" }
      }
    }
  }
];

export const MCP_CONFIRM_RELAY_TOOL = {
  name: "confirm_pending_payment",
  description:
    "Opt-in OOB relay tool (disabled by default; enable only via AEGISPAY_MCP_ALLOW_CONFIRM_RELAY=true). Approving requires the out-of-band HMAC-bound oobToken or 6-digit approvalCode delivered exclusively to the human operator, never to the agent. 3 wrong attempts lock the hold.",
  inputSchema: {
    type: "object",
    additionalProperties: false,
    required: ["confirmationId", "approved"],
    properties: {
      confirmationId: { type: "string", description: "HITL confirmation ID" },
      approved: { type: "boolean", description: "True to settle, false to reject" },
      approvalCode: {
        type: "string",
        pattern: "^[0-9]{6}$",
        description: "One-time 6-digit human approval code (required when approved=true unless oobToken is provided)."
      },
      oobToken: {
        type: "string",
        pattern: "^oob_v1_[0-9a-f]{32}$",
        description: "HMAC-SHA256 out-of-band confirmation token bound to challenge+amount+merchant+expiry."
      }
    }
  }
};

/** Default exposed MCP tools (strictly Agent Plane only — no HITL self-approval surface). */
export const MCP_TOOLS = MCP_AGENT_TOOLS;
/** Opt-in relay manifest when a host explicitly enables OOB code/token relay. */
export const MCP_RELAY_TOOLS = [...MCP_AGENT_TOOLS, MCP_CONFIRM_RELAY_TOOL];

export const MCP_SERVER_INFO = Object.freeze({ name: "aegispay-skill-mcp", version: "1.3.0" });
const SUPPORTED_PROTOCOL_VERSIONS = ["2025-06-18", "2025-03-26", "2024-11-05"];

/**
 * Minimal server-side argument validation against the published inputSchema.
 * Clients are not trusted to validate: wrong types fail closed with ERR_VALIDATION.
 * Undeclared keys are ignored (never forwarded as trusted flags).
 * @param {object} tool
 * @param {unknown} args
 * @returns {string | null} error message, or null when valid
 */
export function validateToolArguments(tool, args) {
  if (!args || typeof args !== "object" || Array.isArray(args)) return "arguments must be an object";
  const { properties = {}, required = [] } = tool.inputSchema;
  for (const key of required) {
    if (args[key] === undefined || args[key] === null) return `missing required argument '${key}'`;
  }
  for (const [key, schema] of Object.entries(properties)) {
    const value = args[key];
    if (value === undefined || value === null) continue;
    if (schema.type === "string" && typeof value !== "string") return `'${key}' must be a string`;
    if (schema.type === "boolean" && typeof value !== "boolean") return `'${key}' must be a boolean`;
    if (schema.type === "integer" && !Number.isSafeInteger(value)) return `'${key}' must be an integer`;
    if (schema.minimum !== undefined && typeof value === "number" && value < schema.minimum) return `'${key}' must be >= ${schema.minimum}`;
    if (schema.enum && !schema.enum.includes(value)) return `'${key}' must be one of: ${schema.enum.join(", ")}`;
  }
  return null;
}

/**
 * Pick only declared properties, so undeclared keys never reach the engine.
 * @param {object} tool
 * @param {object} args
 */
function pickDeclared(tool, args) {
  const out = {};
  for (const key of Object.keys(tool.inputSchema.properties || {})) {
    if (args[key] !== undefined) out[key] = args[key];
  }
  return out;
}

function toolResult(id, data, isError = false) {
  const result = {
    content: [{ type: "text", text: JSON.stringify(data, null, 2) }],
    structuredContent: data
  };
  if (isError) result.isError = true;
  return { jsonrpc: "2.0", id, result };
}

/**
 * Handle a single JSON-RPC 2.0 MCP request on the untrusted Agent Plane.
 * Returns null for notifications (no `id`), which per JSON-RPC must not be answered.
 *
 * @param {object} req
 * @param {AegisPayEngine} engine
 * @param {{ allowOobCodeRelay?: boolean }} [options]
 */
export async function handleMcpRequest(req, engine, options = {}) {
  if (!req || typeof req !== "object" || Array.isArray(req)) {
    return { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid Request" } };
  }
  const allowOobCodeRelay =
    options.allowOobCodeRelay ?? process.env.AEGISPAY_MCP_ALLOW_CONFIRM_RELAY === "true";
  const activeTools = allowOobCodeRelay ? MCP_RELAY_TOOLS : MCP_AGENT_TOOLS;

  const isNotification = !Object.prototype.hasOwnProperty.call(req, "id");
  const { id = null, method } = req;
  const params = req.params && typeof req.params === "object" ? req.params : {};

  if (typeof method === "string" && method.startsWith("notifications/")) return null;

  if (method === "initialize") {
    const requested = params.protocolVersion;
    return {
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: SUPPORTED_PROTOCOL_VERSIONS.includes(requested) ? requested : "2024-11-05",
        capabilities: { tools: {} },
        serverInfo: { ...MCP_SERVER_INFO }
      }
    };
  }

  if (method === "ping") return { jsonrpc: "2.0", id, result: {} };

  if (method === "tools/list") {
    return {
      jsonrpc: "2.0",
      id,
      result: { tools: activeTools }
    };
  }

  if (method === "tools/call") {
    const toolName = params.name;

    // Explicit Control-Plane Isolation error when an untrusted agent attempts HITL self-approval
    if (toolName === "confirm_pending_payment" && !allowOobCodeRelay) {
      engine.logAudit({
        action: "CONTROL_PLANE_VIOLATION",
        status: "BLOCKED",
        code: ErrorCodes.ERR_CONTROL_PLANE_ISOLATED,
        tool: "confirm_pending_payment",
        message: "Agent MCP plane attempted to invoke isolated Human Control Plane approval"
      });
      return toolResult(
        id,
        new AegisPayError(
          ErrorCodes.ERR_CONTROL_PLANE_ISOLATED,
          "confirm_pending_payment is isolated off the untrusted agent MCP surface. Human approval must occur out-of-band via the Operator CLI (`npm run operator -- approve <confirmationId> --token <oobToken>`), the localhost Operator Console, or Alipay precreate QR scan.",
          { tool: "confirm_pending_payment", controlPlane: "OUT_OF_BAND_REQUIRED" }
        ).toJSON(),
        true
      );
    }

    const tool = activeTools.find((t) => t.name === toolName);
    if (!tool) {
      return {
        jsonrpc: "2.0",
        id,
        error: { code: -32601, message: `Unknown tool: ${String(toolName).slice(0, 64)}` }
      };
    }
    const rawArgs = params.arguments ?? {};
    try {
      assertNoPrototypePollution(rawArgs);
    } catch (err) {
      return toolResult(id, err.toJSON(), true);
    }
    const invalid = validateToolArguments(tool, rawArgs);
    if (invalid) {
      return toolResult(id, new AegisPayError(ErrorCodes.ERR_VALIDATION, invalid).toJSON(), true);
    }
    const args = pickDeclared(tool, rawArgs);
    try {
      let data;
      if (toolName === "quote_and_audit_payment") {
        data = engine.quoteAndAuditPayment(args);
      } else if (toolName === "authorize_agent_payment") {
        data = await engine.authorizeAgentPayment(args);
      } else if (toolName === "check_spend_budget") {
        data = engine.checkSpendBudget(args.sessionId);
      } else if (toolName === "revoke_agent_session") {
        data = engine.revokeAgentSession(args.sessionId, args.reason);
      } else {
        // Opt-in relay channel: approval still requires the human's out-of-band token or 6-digit code.
        data = await engine.confirmPendingPayment(args.confirmationId, args.approved, {
          requireApprovalCode: true,
          approvalCode: args.approvalCode,
          oobToken: args.oobToken
        });
      }
      return toolResult(id, data);
    } catch (err) {
      const payload =
        err instanceof AegisPayError ? err.toJSON() : { error: true, code: "ERR_INTERNAL", message: "Internal error" };
      return toolResult(id, payload, true);
    }
  }

  if (isNotification) return null;
  return {
    jsonrpc: "2.0",
    id,
    error: { code: -32601, message: `Method not found: ${String(method).slice(0, 64)}` }
  };
}

/**
 * Deliver the out-of-band HITL challenge strictly to stderr (never stdout / MCP tool response).
 * MCP hosts display stderr in operator logs unreachable by the untrusted model.
 * @param {{ confirmationId: string, approvalCode: string, oobToken: string, merchantId: string, amountCents: number, expiresAt: string }} challenge
 */
export function stderrHitlNotifier(challenge) {
  if (!challenge) return;
  const yuan = (challenge.amountCents / 100).toFixed(2);
  process.stderr.write(
    `[AegisPay HITL OOB] Human approval needed: ${challenge.merchantId} CNY ${yuan} ` +
      `confirmationId=${challenge.confirmationId} approvalCode=${challenge.approvalCode} ` +
      `oobToken=${challenge.oobToken} expires=${challenge.expiresAt}\n` +
      `[AegisPay HITL OOB] Approve out-of-band: npm run operator -- approve ${challenge.confirmationId} --token ${challenge.oobToken}\n`
  );
}

// Run stdio MCP server when executed directly with durable on-disk state so restarts never reset 24h caps.
if (isMainModule(import.meta.url)) {
  const statePath = process.env.AEGISPAY_STATE_PATH || defaultDurableStatePath();
  const engine = new AegisPayEngine({ statePath, onHitlChallenge: stderrHitlNotifier });
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  // Serialize stdio JSON-RPC messages in FIFO order to keep response ordering and atomic disk writes deterministic.
  let chain = Promise.resolve();
  rl.on("line", (line) => {
    chain = chain.then(async () => {
      const trimmed = line.trim();
      if (!trimmed) return;
      let req;
      try {
        req = JSON.parse(trimmed);
      } catch {
        process.stdout.write(`${JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } })}\n`);
        return;
      }
      try {
        const res = await handleMcpRequest(req, engine);
        if (res) process.stdout.write(`${JSON.stringify(res)}\n`);
      } catch {
        process.stdout.write(
          `${JSON.stringify({ jsonrpc: "2.0", id: req?.id ?? null, error: { code: -32603, message: "Internal error" } })}\n`
        );
      }
    });
  });
}
