import readline from "node:readline";
import { AegisPayEngine } from "./aegispay.mjs";
import { AegisPayError, ErrorCodes } from "./errors.mjs";
import { isMainModule } from "./runtime.mjs";

export const MCP_TOOLS = [
  {
    name: "quote_and_audit_payment",
    description:
      "Dry-run an autonomous agent payment intent against spend caps, merchant allowlist/denylist, velocity limits, price-spike baselines, and prompt-injection guards without moving money.",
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
        description: { type: "string", description: "Order description (scanned for prompt injection)" },
        memo: { type: "string", description: "Optional payment memo" },
        track: { type: "string", enum: ["Vibe Pay", "Skill Pay", "Agent Pay", "Machine Pay", "Token Pay"] }
      }
    }
  },
  {
    name: "authorize_agent_payment",
    description:
      "Authorize and settle an Alipay AI-Pay agent payment intent with idempotency lock, spend-cap circuit breakers, prompt-injection guard, HITL confirmation gate, and HMAC-SHA256 signed receipt.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["merchantId", "amountCents", "idempotencyKey"],
      properties: {
        sessionId: { type: "string", description: "Agent session identifier" },
        idempotencyKey: { type: "string", description: "Unique idempotency key preventing double-charge" },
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
      "Inspect remaining 24h rolling spend cap, per-transaction cap, 60-second velocity quota, session status, and pending Human-in-the-Loop confirmations.",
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
      "Immediately revoke an autonomous agent session kill-switch so all subsequent payment intents from that session are blocked with ERR_SESSION_REVOKED.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["sessionId"],
      properties: {
        sessionId: { type: "string", description: "Agent session ID to revoke" },
        reason: { type: "string", description: "Audit reason for revocation" }
      }
    }
  },
  {
    name: "confirm_pending_payment",
    description:
      "Approve or reject a Human-in-the-Loop (HITL) payment confirmation that was held due to high value or price spike. Approval requires the 6-digit one-time approvalCode that AegisPay delivers only to the human operator (stderr / operator console), never to the agent. Do not guess the code: 3 wrong attempts lock the confirmation. Rejection needs no code.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["confirmationId", "approved"],
      properties: {
        confirmationId: { type: "string", description: "HITL confirmation token ID" },
        approved: { type: "boolean", description: "True to settle, false to reject" },
        approvalCode: {
          type: "string",
          pattern: "^[0-9]{6}$",
          description: "One-time human approval code (required when approved=true). Ask the human; never fabricate it."
        }
      }
    }
  }
];

export const MCP_SERVER_INFO = Object.freeze({ name: "aegispay-skill-mcp", version: "1.1.0" });
const SUPPORTED_PROTOCOL_VERSIONS = ["2025-06-18", "2025-03-26", "2024-11-05"];

/**
 * Minimal server-side argument validation against the published inputSchema.
 * Clients are not trusted to validate: wrong types fail closed with -32602.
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
 * Handle a single JSON-RPC 2.0 MCP request.
 * Returns null for notifications (no `id`), which per JSON-RPC must not be answered.
 * @param {object} req
 * @param {AegisPayEngine} engine
 */
export async function handleMcpRequest(req, engine) {
  if (!req || typeof req !== "object" || Array.isArray(req)) {
    return { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid Request" } };
  }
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
      result: { tools: MCP_TOOLS }
    };
  }

  if (method === "tools/call") {
    const toolName = params.name;
    const tool = MCP_TOOLS.find((t) => t.name === toolName);
    if (!tool) {
      return {
        jsonrpc: "2.0",
        id,
        error: { code: -32601, message: `Unknown tool: ${String(toolName).slice(0, 64)}` }
      };
    }
    const rawArgs = params.arguments ?? {};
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
        // Agent-reachable channel: approval needs the human's out-of-band one-time code.
        data = await engine.confirmPendingPayment(args.confirmationId, args.approved, {
          requireApprovalCode: true,
          approvalCode: args.approvalCode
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
 * Deliver the one-time HITL code to the human operator on stderr.
 * MCP hosts show stderr in the server log, which the model never reads.
 * @param {{ confirmationId: string, approvalCode: string, merchantId: string, amountCents: number, expiresAt: string }} challenge
 */
export function stderrHitlNotifier(challenge) {
  if (!challenge) return;
  const yuan = (challenge.amountCents / 100).toFixed(2);
  process.stderr.write(
    `[AegisPay HITL] Human approval needed: ${challenge.merchantId} CNY ${yuan} ` +
      `confirmationId=${challenge.confirmationId} approvalCode=${challenge.approvalCode} expires=${challenge.expiresAt}\n`
  );
}

// Run stdio MCP server when executed directly (robust to spaces, CJK, and symlinks in the install path).
if (isMainModule(import.meta.url)) {
  const engine = new AegisPayEngine({ onHitlChallenge: stderrHitlNotifier });
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on("line", async (line) => {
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
}
