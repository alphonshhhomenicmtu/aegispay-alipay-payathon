import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { AegisPayEngine } from "./aegispay.mjs";
import { AegisPayError } from "./errors.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEB_DIR = path.resolve(__dirname, "../web");

const MIME_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml"
};

/**
 * Create an AegisPay HTTP server instance (useful for both CLI launch and tests).
 * @param {object} [engineOptions]
 */
export function createAegisPayServer(engineOptions = {}) {
  let engine = new AegisPayEngine(engineOptions);

  const readJsonBody = (req) =>
    new Promise((resolve, reject) => {
      let raw = "";
      req.on("data", (chunk) => {
        raw += chunk;
        if (raw.length > 1024 * 1024) reject(new Error("Payload too large"));
      });
      req.on("end", () => {
        if (!raw) return resolve({});
        try {
          resolve(JSON.parse(raw));
        } catch {
          reject(new Error("Invalid JSON body"));
        }
      });
      req.on("error", reject);
    });

  const sendJson = (res, status, data) => {
    res.writeHead(status, {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store"
    });
    res.end(JSON.stringify(data));
  };

  const server = http.createServer(async (req, res) => {
    const urlPath = (req.url || "/").split("?")[0];

    try {
      if (req.method === "GET" && urlPath === "/api/state") {
        return sendJson(res, 200, {
          budget: engine.checkSpendBudget("agent-session-alpha"),
          auditLog: engine.auditLog.slice(0, 30)
        });
      }

      if (req.method === "POST" && urlPath === "/api/quote") {
        const body = await readJsonBody(req);
        return sendJson(res, 200, engine.quoteAndAuditPayment(body));
      }

      if (req.method === "POST" && urlPath === "/api/authorize") {
        const body = await readJsonBody(req);
        const result = await engine.authorizeAgentPayment(body);
        return sendJson(res, result.status === "PENDING_CONFIRMATION" ? 202 : 200, result);
      }

      if (req.method === "POST" && urlPath === "/api/confirm") {
        const body = await readJsonBody(req);
        const result = await engine.confirmPendingPayment(body.confirmationId, Boolean(body.approved));
        return sendJson(res, 200, result);
      }

      if (req.method === "POST" && urlPath === "/api/revoke") {
        const body = await readJsonBody(req);
        const result = engine.revokeAgentSession(body.sessionId || "agent-session-alpha", body.reason);
        return sendJson(res, 200, result);
      }

      if (req.method === "POST" && urlPath === "/api/verify-receipt") {
        const body = await readJsonBody(req);
        return sendJson(res, 200, engine.verifyReceipt(body.receipt));
      }

      if (req.method === "POST" && urlPath === "/api/reset") {
        engine = new AegisPayEngine(engineOptions);
        return sendJson(res, 200, {
          reset: true,
          budget: engine.checkSpendBudget("agent-session-alpha"),
          auditLog: engine.auditLog
        });
      }

      // Serve static files from web/
      if (req.method === "GET") {
        const relPath = urlPath === "/" ? "index.html" : urlPath.replace(/^\/+/, "");
        const fullPath = path.resolve(WEB_DIR, relPath);
        if (!fullPath.startsWith(WEB_DIR) || !fs.existsSync(fullPath) || fs.statSync(fullPath).isDirectory()) {
          res.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
          return res.end("Not Found");
        }
        const ext = path.extname(fullPath);
        res.writeHead(200, { "Content-Type": MIME_TYPES[ext] || "application/octet-stream" });
        return fs.createReadStream(fullPath).pipe(res);
      }

      res.writeHead(405, { "Content-Type": "text/plain; charset=utf-8" });
      res.end("Method Not Allowed");
    } catch (err) {
      if (err instanceof AegisPayError) {
        return sendJson(res, 400, err.toJSON());
      }
      return sendJson(res, 500, { error: true, code: "ERR_INTERNAL", message: err.message });
    }
  });

  return server;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const port = Number(process.env.PORT || 4280);
  const server = createAegisPayServer();
  server.listen(port, "127.0.0.1", () => {
    console.log(`AegisPay Sandbox UI listening on http://127.0.0.1:${port}`);
  });
}
