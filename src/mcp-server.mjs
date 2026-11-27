import readline from "node:readline";
import { AegisPayEngine } from "./aegispay.mjs";
import { AegisPayError } from "./errors.mjs";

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
      "Approve or reject a Human-in-the-Loop (HITL) payment confirmation that was held due to high value or price spike.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["confirmationId", "approved"],
      properties: {
        confirmationId: { type: "string", description: "HITL confirmation token ID" },
        approved: { type: "boolean", description: "True to settle, false to reject" }
      }
    }
  }
];

/**
 * Handle a single JSON-RPC 2.0 MCP request.
 * @param {object} req
 * @param {AegisPayEngine} engine
 */
export async function handleMcpRequest(req, engine) {
  const { id = null, method, params = {} } = req || {};

  if (method === "initialize") {
    return {
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: "2024-11-05",
        capabilities: { tools: {} },
        serverInfo: {
          name: "aegispay-skill-mcp",
          version: "1.0.0"
        }
      }
    };
  }

  if (method === "tools/list") {
    return {
      jsonrpc: "2.0",
      id,
      result: { tools: MCP_TOOLS }
    };
  }

  if (method === "tools/call") {
    const toolName = params.name;
    const args = params.arguments || {};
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
      } else if (toolName === "confirm_pending_payment") {
        data = await engine.confirmPendingPayment(args.confirmationId, args.approved);
      } else {
        return {
          jsonrpc: "2.0",
          id,
          error: { code: -32601, message: `Unknown tool: ${toolName}` }
        };
      }

      return {
        jsonrpc: "2.0",
        id,
        result: {
          content: [{ type: "text", text: JSON.stringify(data, null, 2) }],
          structuredContent: data
        }
      };
    } catch (err) {
      const payload = err instanceof AegisPayError ? err.toJSON() : { error: true, message: err.message };
      return {
        jsonrpc: "2.0",
        id,
        result: {
          isError: true,
          content: [{ type: "text", text: JSON.stringify(payload, null, 2) }],
          structuredContent: payload
        }
      };
    }
  }

  return {
    jsonrpc: "2.0",
    id,
    error: { code: -32601, message: `Method not found: ${method}` }
  };
}

// Run stdio MCP server when executed directly
if (import.meta.url === `file://${process.argv[1]}`) {
  const engine = new AegisPayEngine();
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on("line", async (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const req = JSON.parse(trimmed);
      const res = await handleMcpRequest(req, engine);
      process.stdout.write(`${JSON.stringify(res)}\n`);
    } catch (err) {
      process.stdout.write(
        `${JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: err.message } })}\n`
      );
    }
  });
}
