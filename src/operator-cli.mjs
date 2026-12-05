import { AegisPayEngine } from "./aegispay.mjs";
import { AegisPayError, ErrorCodes } from "./errors.mjs";
import { isMainModule } from "./runtime.mjs";
import { defaultDurableStatePath } from "./storage.mjs";

/**
 * Parse operator CLI argv without external dependencies.
 * @param {string[]} argv
 */
export function parseOperatorArgs(argv) {
  const positionals = [];
  const flags = {};
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--json" || arg === "--operator-override" || arg === "--help" || arg === "-h") {
      flags[arg.replace(/^-+/, "")] = true;
    } else if (arg === "--token" || arg === "--code" || arg === "--state" || arg === "--session" || arg === "--reason") {
      const val = argv[i + 1];
      if (!val || val.startsWith("--")) {
        throw new AegisPayError(ErrorCodes.ERR_VALIDATION, `Flag ${arg} requires a value`);
      }
      flags[arg.slice(2)] = val;
      i += 1;
    } else if (arg.startsWith("--")) {
      throw new AegisPayError(ErrorCodes.ERR_VALIDATION, `Unknown flag: ${arg}`);
    } else {
      positionals.push(arg);
    }
  }
  return { command: positionals[0] || "help", positionals: positionals.slice(1), flags };
}

/**
 * Execute an out-of-band Human Control Plane command against durable AegisPay state.
 * @param {string[]} argv
 * @param {{ engine?: AegisPayEngine, statePath?: string }} [context]
 */
export async function runOperatorCommand(argv, context = {}) {
  const { command, positionals, flags } = parseOperatorArgs(argv);
  if (command === "help" || flags.help || flags.h) {
    return {
      exitCode: 0,
      data: {
        usage: [
          "npm run operator -- list [--state <path>] [--json]",
          "npm run operator -- approve <confirmationId> --token <oobToken> | --code <6-digit> [--state <path>] [--json]",
          "npm run operator -- reject <confirmationId> [--state <path>] [--json]",
          "npm run operator -- revoke <sessionId> [--reason <text>] [--state <path>] [--json]",
          "npm run operator -- verify-ledger [--state <path>] [--json]"
        ]
      }
    };
  }

  const statePath = flags.state || context.statePath || process.env.AEGISPAY_STATE_PATH || defaultDurableStatePath();
  const engine = context.engine || new AegisPayEngine({ statePath });

  if (command === "list" || command === "budget") {
    const budget = engine.checkSpendBudget(flags.session || "default-session");
    const auditChain = engine.verifyAuditLedger();
    return {
      exitCode: auditChain.valid ? 0 : 2,
      data: {
        controlPlane: "HUMAN_OPERATOR_CLI",
        statePath: engine.store.statePath,
        budget,
        auditChain
      }
    };
  }

  if (command === "verify-ledger") {
    const auditChain = engine.verifyAuditLedger();
    const checkpoint = auditChain.valid ? engine.signAuditCheckpoint() : null;
    return {
      exitCode: auditChain.valid ? 0 : 2,
      data: {
        controlPlane: "HUMAN_OPERATOR_CLI",
        auditLogPath: engine.store.auditLogPath,
        auditChain,
        checkpoint
      }
    };
  }

  if (command === "approve") {
    const confirmationId = positionals[0];
    if (!confirmationId) {
      throw new AegisPayError(ErrorCodes.ERR_VALIDATION, "approve requires <confirmationId>");
    }
    const opts = {};
    if (flags.token) {
      opts.requireOobToken = true;
      opts.oobToken = flags.token;
    } else if (flags.code) {
      opts.requireApprovalCode = true;
      opts.approvalCode = flags.code;
    } else if (!flags["operator-override"]) {
      throw new AegisPayError(
        ErrorCodes.ERR_HITL_APPROVAL_CODE_INVALID,
        "approve requires --token <oobToken>, --code <6-digit>, or explicit --operator-override"
      );
    }
    const result = await engine.confirmPendingPayment(confirmationId, true, opts);
    return { exitCode: 0, data: result };
  }

  if (command === "reject") {
    const confirmationId = positionals[0];
    if (!confirmationId) {
      throw new AegisPayError(ErrorCodes.ERR_VALIDATION, "reject requires <confirmationId>");
    }
    const result = await engine.confirmPendingPayment(confirmationId, false);
    return { exitCode: 0, data: result };
  }

  if (command === "revoke") {
    const sessionId = positionals[0];
    if (!sessionId) {
      throw new AegisPayError(ErrorCodes.ERR_VALIDATION, "revoke requires <sessionId>");
    }
    const result = engine.revokeAgentSession(sessionId, flags.reason || "Revoked via Human Operator CLI");
    return { exitCode: 0, data: result };
  }

  throw new AegisPayError(ErrorCodes.ERR_VALIDATION, `Unknown operator command: ${command}`);
}

if (isMainModule(import.meta.url)) {
  runOperatorCommand(process.argv.slice(2))
    .then(({ exitCode, data }) => {
      process.stdout.write(`${JSON.stringify(data, null, 2)}\n`);
      process.exitCode = exitCode;
    })
    .catch((err) => {
      const payload =
        err instanceof AegisPayError ? err.toJSON() : { error: true, code: "ERR_INTERNAL", message: err.message };
      process.stderr.write(`${JSON.stringify(payload, null, 2)}\n`);
      process.exitCode = 1;
    });
}
