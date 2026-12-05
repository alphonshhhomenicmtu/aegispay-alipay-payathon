import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { AegisPayEngine } from "../src/aegispay.mjs";
import { MCP_AGENT_TOOLS, MCP_RELAY_TOOLS, MCP_TOOLS, handleMcpRequest } from "../src/mcp-server.mjs";
import { createAegisPayServer } from "../src/server.mjs";
import { ErrorCodes } from "../src/errors.mjs";

describe("MCP Tool Server & HTTP Sandbox API", () => {
  it("26. MCP initialize returns valid protocolVersion and serverInfo", async () => {
    const engine = new AegisPayEngine({ signingSecret: "test-mcp-secret" });
    const res = await handleMcpRequest({ jsonrpc: "2.0", id: 1, method: "initialize" }, engine);
    assert.equal(res.result.protocolVersion, "2024-11-05");
    assert.equal(res.result.serverInfo.name, "aegispay-skill-mcp");
  });

  it("27. MCP tools/list exposes strictly 4 Agent Plane tools by default (HITL approve isolated out-of-band)", async () => {
    const engine = new AegisPayEngine({ signingSecret: "test-mcp-secret" });
    const res = await handleMcpRequest({ jsonrpc: "2.0", id: 2, method: "tools/list" }, engine);
    const names = res.result.tools.map((t) => t.name);
    assert.deepEqual(names, [
      "quote_and_audit_payment",
      "authorize_agent_payment",
      "check_spend_budget",
      "revoke_agent_session"
    ]);
    assert.equal(names.includes("confirm_pending_payment"), false);
    for (const tool of [...MCP_AGENT_TOOLS, ...MCP_RELAY_TOOLS, ...MCP_TOOLS]) {
      assert.equal(tool.inputSchema.type, "object");
      assert.equal(tool.inputSchema.additionalProperties, false);
    }

    // Opt-in relay mode exposes confirm_pending_payment only when explicitly enabled
    const relayRes = await handleMcpRequest({ jsonrpc: "2.0", id: 20, method: "tools/list" }, engine, {
      allowOobCodeRelay: true
    });
    assert.equal(relayRes.result.tools.length, 5);
    assert.ok(relayRes.result.tools.some((t) => t.name === "confirm_pending_payment"));
  });

  it("28. MCP quote_and_audit_payment dry-runs without spending budget", async () => {
    const engine = new AegisPayEngine({ signingSecret: "test-mcp-secret" });
    const res = await handleMcpRequest(
      {
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: {
          name: "quote_and_audit_payment",
          arguments: { merchantId: "qwen-api-gateway", amountCents: 1000, track: "Skill Pay" }
        }
      },
      engine
    );
    assert.equal(res.result.structuredContent.eligible, true);
    assert.equal(engine.checkSpendBudget().spent24hCents, 0);
  });

  it("29. MCP authorize_agent_payment settles payment and updates check_spend_budget", async () => {
    const engine = new AegisPayEngine({ signingSecret: "test-mcp-secret" });
    const authRes = await handleMcpRequest(
      {
        jsonrpc: "2.0",
        id: 4,
        method: "tools/call",
        params: {
          name: "authorize_agent_payment",
          arguments: {
            sessionId: "mcp-s1",
            idempotencyKey: "mcp-k1",
            merchantId: "qwen-api-gateway",
            amountCents: 1500
          }
        }
      },
      engine
    );
    assert.equal(authRes.result.structuredContent.status, "SETTLED");

    const budgetRes = await handleMcpRequest(
      {
        jsonrpc: "2.0",
        id: 5,
        method: "tools/call",
        params: { name: "check_spend_budget", arguments: { sessionId: "mcp-s1" } }
      },
      engine
    );
    assert.equal(budgetRes.result.structuredContent.spent24hCents, 1500);
    assert.equal(budgetRes.result.structuredContent.sessionActive, true);
  });

  it("30. MCP revoke_agent_session blocks subsequent authorize calls", async () => {
    const engine = new AegisPayEngine({ signingSecret: "test-mcp-secret" });
    await handleMcpRequest(
      {
        jsonrpc: "2.0",
        id: 6,
        method: "tools/call",
        params: { name: "revoke_agent_session", arguments: { sessionId: "mcp-s2", reason: "Audit test" } }
      },
      engine
    );
    const blocked = await handleMcpRequest(
      {
        jsonrpc: "2.0",
        id: 7,
        method: "tools/call",
        params: {
          name: "authorize_agent_payment",
          arguments: {
            sessionId: "mcp-s2",
            idempotencyKey: "mcp-k2",
            merchantId: "qwen-api-gateway",
            amountCents: 500
          }
        }
      },
      engine
    );
    assert.equal(blocked.result.isError, true);
    assert.equal(blocked.result.structuredContent.code, ErrorCodes.ERR_SESSION_REVOKED);
  });

  it("31. MCP returns -32601 for unknown tool name", async () => {
    const engine = new AegisPayEngine({ signingSecret: "test-mcp-secret" });
    const res = await handleMcpRequest(
      { jsonrpc: "2.0", id: 8, method: "tools/call", params: { name: "nonexistent_tool", arguments: {} } },
      engine
    );
    assert.equal(res.error.code, -32601);
  });

  it("32. HTTP server serves web UI, settles payment, and verifies receipt", async () => {
    const server = createAegisPayServer({ signingSecret: "test-http-secret" });
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    const port = server.address().port;
    const baseUrl = `http://127.0.0.1:${port}`;

    try {
      const htmlRes = await fetch(`${baseUrl}/`);
      assert.equal(htmlRes.status, 200);
      const html = await htmlRes.text();
      assert.ok(html.includes("AegisPay Skill"));

      const authRes = await fetch(`${baseUrl}/api/authorize`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          sessionId: "http-s1",
          idempotencyKey: "http-k1",
          merchantId: "qwen-api-gateway",
          amountCents: 1100
        })
      });
      assert.equal(authRes.status, 200);
      const authData = await authRes.json();
      assert.equal(authData.status, "SETTLED");

      const verifyRes = await fetch(`${baseUrl}/api/verify-receipt`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ receipt: authData.receipt })
      });
      const verifyData = await verifyRes.json();
      assert.equal(verifyData.valid, true);

      const ledgerRes = await fetch(`${baseUrl}/api/audit/verify`);
      assert.equal(ledgerRes.status, 200);
      const ledgerData = await ledgerRes.json();
      assert.equal(ledgerData.valid, true);
      assert.ok(ledgerData.count >= 1);
    } finally {
      server.close();
    }
  });
});
