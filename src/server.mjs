import http from "node:http";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { AegisPayEngine } from "./aegispay.mjs";
import { AegisPayError, ErrorCodes } from "./errors.mjs";
import { assertNoPrototypePollution } from "./normalize.mjs";
import { isMainModule } from "./runtime.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEB_DIR = path.resolve(__dirname, "../web");
const MAX_BODY_BYTES = 64 * 1024;
const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "[::1]"]);

const MIME_TYPES = {
  ".html": "text/html; charset=utf-8",
  ".js": "application/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml"
};

const SECURITY_HEADERS = {
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
  "Content-Security-Policy":
    "default-src 'self'; img-src 'self' data:; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
};

function hostnameOf(hostHeader) {
  const host = String(hostHeader || "").toLowerCase();
  if (host.startsWith("[")) return host.slice(0, host.indexOf("]") + 1);
  return host.split(":")[0];
}

class HttpError extends Error {
  constructor(status, code, message) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

/**
 * Create an AegisPay HTTP server instance (useful for both CLI launch and tests).
 *
 * This is the local human operator console. It is hardened against browser-borne attacks:
 * - Host header must be loopback (blocks DNS-rebinding).
 * - Cross-origin Origin headers are refused, and POST requires application/json, which forces
 *   a CORS preflight the server never grants (blocks drive-by CSRF that would approve HITL holds).
 * - /api/reset is disabled when the adapter is in live mode (cannot wipe live spend history).
 * @param {object} [engineOptions]
 */
export function createAegisPayServer(engineOptions = {}) {
  let engine = new AegisPayEngine(engineOptions);

  const readJsonBody = (req) =>
    new Promise((resolve, reject) => {
      const chunks = [];
      let size = 0;
      let done = false;
      req.on("data", (chunk) => {
        if (done) return;
        size += chunk.length;
        if (size > MAX_BODY_BYTES) {
          done = true;
          reject(new HttpError(413, "ERR_PAYLOAD_TOO_LARGE", "Payload too large"));
          req.resume();
          return;
        }
        chunks.push(chunk);
      });
      req.on("end", () => {
        if (done) return;
        done = true;
        const raw = Buffer.concat(chunks).toString("utf8");
        if (!raw) return resolve({});
        try {
          const parsed = JSON.parse(raw);
          if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
            return reject(new AegisPayError(ErrorCodes.ERR_VALIDATION, "JSON body must be an object"));
          }
          assertNoPrototypePollution(parsed);
          resolve(parsed);
        } catch (err) {
          if (err instanceof AegisPayError) return reject(err);
          reject(new AegisPayError(ErrorCodes.ERR_VALIDATION, "Invalid JSON body"));
        }
      });
      req.on("error", reject);
    });

  const sendJson = (res, status, data) => {
    res.writeHead(status, {
      ...SECURITY_HEADERS,
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store"
    });
    res.end(JSON.stringify(data));
  };

  const assertTrustedRequest = (req) => {
    if (!LOOPBACK_HOSTS.has(hostnameOf(req.headers.host))) {
      throw new HttpError(421, "ERR_UNTRUSTED_HOST", "Host header must be a loopback address");
    }
    const origin = req.headers.origin;
    if (origin && origin !== "null") {
      let originHost = "";
      try {
        const parsed = new URL(origin);
        originHost = parsed.host.toLowerCase();
      } catch {
        originHost = "";
      }
      if (originHost !== String(req.headers.host || "").toLowerCase()) {
        throw new HttpError(403, "ERR_CROSS_ORIGIN", "Cross-origin requests are not allowed");
      }
    } else if (origin === "null") {
      throw new HttpError(403, "ERR_CROSS_ORIGIN", "Opaque-origin requests are not allowed");
    }
    if (req.method === "POST") {
      const type = String(req.headers["content-type"] || "").toLowerCase();
      if (!type.startsWith("application/json")) {
        throw new HttpError(415, "ERR_UNSUPPORTED_MEDIA_TYPE", "POST requires Content-Type: application/json");
      }
    }
  };

  const server = http.createServer(async (req, res) => {
    const urlPath = (req.url || "/").split("?")[0];

    try {
      if (urlPath.startsWith("/api/")) assertTrustedRequest(req);

      if (req.method === "GET" && urlPath === "/api/state") {
        return sendJson(res, 200, {
          budget: engine.checkSpendBudget("agent-session-alpha"),
          auditLog: engine.auditLog.slice(0, 30),
          auditChain: engine.verifyAuditLedger()
        });
      }

      if (req.method === "GET" && urlPath === "/api/audit/verify") {
        const verification = engine.verifyAuditLedger();
        const checkpoint = verification.valid ? engine.signAuditCheckpoint() : null;
        return sendJson(res, 200, { ...verification, checkpoint });
      }

      if (req.method === "GET" && urlPath === "/api/audit/checkpoint") {
        return sendJson(res, 200, engine.signAuditCheckpoint());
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
        // Strict boolean: "false" (string) must never be coerced into an approval.
        const result = await engine.confirmPendingPayment(body.confirmationId, body.approved);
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
        if (!engine.adapter.sandboxMode) {
          throw new HttpError(403, "ERR_RESET_DISABLED", "Reset is only available in sandbox mode");
        }
        engine = new AegisPayEngine(engineOptions);
        return sendJson(res, 200, {
          reset: true,
          budget: engine.checkSpendBudget("agent-session-alpha"),
          auditLog: engine.auditLog
        });
      }

      // Serve static files from web/
      if (req.method === "GET" && !urlPath.startsWith("/api/")) {
        let relPath;
        try {
          relPath = urlPath === "/" ? "index.html" : decodeURIComponent(urlPath).replace(/^\/+/, "");
        } catch {
          relPath = "";
        }
        const fullPath = path.resolve(WEB_DIR, relPath);
        if (
          !relPath ||
          !fullPath.startsWith(WEB_DIR + path.sep) ||
          !fs.existsSync(fullPath) ||
          fs.statSync(fullPath).isDirectory()
        ) {
          res.writeHead(404, { ...SECURITY_HEADERS, "Content-Type": "text/plain; charset=utf-8" });
          return res.end("Not Found");
        }
        const ext = path.extname(fullPath);
        res.writeHead(200, { ...SECURITY_HEADERS, "Content-Type": MIME_TYPES[ext] || "application/octet-stream" });
        return fs.createReadStream(fullPath).pipe(res);
      }

      res.writeHead(405, { ...SECURITY_HEADERS, "Content-Type": "text/plain; charset=utf-8" });
      res.end("Method Not Allowed");
    } catch (err) {
      if (err instanceof HttpError) {
        return sendJson(res, err.status, { error: true, code: err.code, message: err.message });
      }
      if (err instanceof AegisPayError) {
        return sendJson(res, 400, err.toJSON());
      }
      return sendJson(res, 500, { error: true, code: "ERR_INTERNAL", message: "Internal error" });
    }
  });

  return server;
}

if (isMainModule(import.meta.url)) {
  const port = Number(process.env.PORT || 4280);
  const server = createAegisPayServer({
    onHitlChallenge: (c) =>
      console.log(`[AegisPay HITL] ${c.merchantId} CNY ${(c.amountCents / 100).toFixed(2)} pending: ${c.confirmationId}`)
  });
  server.listen(port, "127.0.0.1", () => {
    console.log(`AegisPay Sandbox UI listening on http://127.0.0.1:${port}`);
  });
}
