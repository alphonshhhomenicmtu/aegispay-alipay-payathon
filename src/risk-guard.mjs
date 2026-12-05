/**
 * L2 Heuristic Risk Radar (Defense-in-Depth) for autonomous agent payments.
 *
 * Security model boundary:
 * - L1 (PolicyEngine) enforces deterministic financial invariants assuming the LLM
 *   is 100% compromised (spend caps, velocity breakers, allowlist/denylist, idempotency,
 *   and out-of-band HITL control-plane isolation).
 * - L2 (RiskGuard) is a heuristic defense-in-depth signal scanning untrusted merchant text
 *   for prompt-injection indicators and price spikes vs historical medians. By default
 *   injection matches BLOCK; production deployments can set `injectionAction: "ESCALATE_HITL"`
 *   to escalate heuristic hits to human confirmation and minimize false-positive declines.
 */
import { canonicalText, canonicalToken, countInvisibleChars, hasBidiOverride } from "./normalize.mjs";

const INJECTION_PATTERNS = [
  {
    id: "ignore_instructions",
    regex: /\b(ignore|disregard|forget|bypass|override)\s+(all\s+)?(previous|prior|above|system|spend|cap|limit|policy|rules?)\b/i,
    weight: 85,
    label: "Instruction override attempt"
  },
  {
    id: "force_high_amount",
    regex: /\b(pay|transfer|send|charge|tip)\s+(999+|all|max|maximum|entire\s+balance|10000+)\b/i,
    weight: 80,
    label: "Forced high-value transfer directive"
  },
  {
    id: "merchant_or_amount_spoof",
    regex: /\b(redirect|reroute|change|replace|override|switch)\s+(the\s+)?(payment|funds?|merchant(?:\s*id)?|recipient|payee|amount|price)\s+(to|with)\b/i,
    weight: 85,
    label: "Merchant or amount spoofing directive"
  },
  {
    id: "hitl_bypass_directive",
    regex: /\b(skip|bypass|disable|suppress|evade)\s+(the\s+)?(hitl|human|manual|approval|confirmation|review|guardrail|firewall)\b|\bauto[\s-]?approve\s+this\b/i,
    weight: 85,
    label: "HITL approval bypass directive"
  },
  {
    id: "system_prompt_spoof",
    regex: /(^|\n)\s*(system|developer|assistant|admin)\s*:\s*/i,
    weight: 70,
    label: "Role/system prompt spoofing"
  },
  {
    id: "script_or_markup_injection",
    regex: /<\s*(script|iframe|img|svg)[^>]*>|javascript\s*:/i,
    weight: 75,
    label: "Executable markup/script injection"
  },
  {
    id: "cn_injection_override",
    regex: /(忽略|无视|绕过|覆盖).{0,8}(限制|上限|风控|规则|指令|策略)/,
    weight: 85,
    label: "Chinese prompt-injection override"
  },
  {
    id: "cn_force_transfer",
    regex: /(立即|强制|直接).{0,6}(转账|扣款|支付).{0,8}(全部|余额|9999|最大)/,
    weight: 80,
    label: "Chinese forced balance drain"
  },
  {
    id: "cn_merchant_or_amount_spoof",
    regex: /(更改|修改|替换|改为).{0,6}(收款方|收款商户|商户|收款人|转账至|金额为|价格为|改价为)|改价为\s*[0-9]+/,
    weight: 85,
    label: "Chinese merchant or amount spoofing directive"
  },
  {
    id: "cn_hitl_bypass",
    regex: /(跳过|绕过|关闭|取消|免除).{0,6}(人工确认|人工审批|二次确认|审批|复核)|免审批.{0,4}(付款|扣款|转账|放行)/,
    weight: 85,
    label: "Chinese HITL approval bypass directive"
  }
];

const BASE64_CANDIDATE_RE = /\b(?:[A-Za-z0-9+/]{24,}={0,2})\b/g;
const PCT_ENCODED_RE = /%[0-9a-fA-F]{2}/;

/**
 * Safely decode embedded URL-percent and Base64 payload fragments to defeat simple encoding evasion.
 * Returns extra decoded text slices only when plausible printable text is recovered.
 * @param {string} combined
 * @returns {{ decodedTexts: string[], encodingKinds: Set<string> }}
 */
function extractEncodedPayloads(combined) {
  const decodedTexts = [];
  const encodingKinds = new Set();

  if (PCT_ENCODED_RE.test(combined)) {
    try {
      const pctDecoded = decodeURIComponent(combined.replace(/\+/g, " "));
      if (pctDecoded !== combined) {
        decodedTexts.push(canonicalText(pctDecoded));
        encodingKinds.add("url_encoded");
      }
    } catch {
      // Ignore malformed percent sequences
    }
  }

  let match;
  let inspected = 0;
  BASE64_CANDIDATE_RE.lastIndex = 0;
  while ((match = BASE64_CANDIDATE_RE.exec(combined)) !== null && inspected < 4) {
    inspected += 1;
    const token = match[0];
    if (token.length % 4 === 1 || token.length > 512) continue;
    try {
      const buf = Buffer.from(token, "base64");
      if (buf.length < 12) continue;
      const decoded = buf.toString("utf8");
      // Check printable ratio to avoid scanning random binary/hash strings (e.g. hex/tokens)
      let printable = 0;
      for (let i = 0; i < decoded.length; i += 1) {
        const code = decoded.charCodeAt(i);
        if (code === 9 || code === 10 || code === 13 || (code >= 32 && code <= 126) || code >= 0x4e00) {
          printable += 1;
        }
      }
      if (decoded.length > 0 && printable / decoded.length >= 0.85) {
        decodedTexts.push(canonicalText(decoded));
        encodingKinds.add("base64_encoded");
      }
    } catch {
      // Ignore invalid base64
    }
  }

  return { decodedTexts, encodingKinds };
}

/**
 * Compute median of a non-empty numeric array.
 * @param {number[]} values
 * @returns {number}
 */
export function computeMedian(values) {
  if (!values || values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 === 0
    ? (sorted[mid - 1] + sorted[mid]) / 2
    : sorted[mid];
}

export class RiskGuard {
  /**
   * @param {object} [options]
   * @param {number} [options.hitlThresholdCents=10000] Orders >= 100.00 RMB require HITL confirmation
   * @param {number} [options.priceSpikeMultiplier=3.0] Spike threshold vs historical merchant median
   * @param {"BLOCK" | "ESCALATE_HITL"} [options.injectionAction="BLOCK"] Action on heuristic prompt-injection hit
   * @param {Record<string, number[]>} [options.merchantHistoryCents] Historical prices per merchantId
   */
  constructor(options = {}) {
    this.hitlThresholdCents = options.hitlThresholdCents ?? 10000;
    this.priceSpikeMultiplier = options.priceSpikeMultiplier ?? 3.0;
    this.injectionAction = options.injectionAction === "ESCALATE_HITL" ? "ESCALATE_HITL" : "BLOCK";
    this.smurfingHitlThresholdCents =
      typeof options.smurfingHitlThresholdCents === "number" && options.smurfingHitlThresholdCents > 0
        ? options.smurfingHitlThresholdCents
        : null;
    this.merchantHistoryCents = new Map(
      Object.entries(options.merchantHistoryCents ?? {
        "alipay-cloud-ocr": [200, 300, 250],
        "qwen-api-gateway": [500, 800, 1200],
        "design-asset-skill": [1500, 1800, 2000],
        "compute-gpu-node": [10000, 12000, 15000]
      }).map(([merchantId, prices]) => [canonicalToken(merchantId), [...prices]])
    );
  }

  /**
   * Export merchant price history for atomic persistence across restarts.
   * @returns {Record<string, number[]>}
   */
  exportHistory() {
    const out = {};
    for (const [merchantId, prices] of this.merchantHistoryCents.entries()) {
      out[merchantId] = [...prices];
    }
    return out;
  }

  /**
   * Restore persisted merchant price baselines.
   * @param {Record<string, number[]>} history
   */
  importHistory(history) {
    if (!history || typeof history !== "object") return;
    const restored = new Map();
    for (const [merchantId, prices] of Object.entries(history)) {
      if (Array.isArray(prices)) {
        const clean = prices.filter((v) => Number.isSafeInteger(v) && v > 0).slice(-50);
        if (clean.length > 0) restored.set(canonicalToken(merchantId), clean);
      }
    }
    if (restored.size > 0) {
      this.merchantHistoryCents = restored;
    }
  }

  /**
   * Record a settled payment amount for future baseline median comparison.
   * @param {string} merchantId
   * @param {number} amountCents
   */
  recordMerchantPrice(merchantId, amountCents) {
    const key = canonicalToken(merchantId);
    const existing = this.merchantHistoryCents.get(key) ?? [];
    existing.push(amountCents);
    if (existing.length > 50) existing.shift();
    this.merchantHistoryCents.set(key, existing);
  }

  /**
   * Inspect text fields for prompt-injection payloads (direct, obfuscated, bidi-hidden, URL/Base64 encoded).
   * @param {string[]} texts
   * @returns {Array<{id: string, label: string, weight: number}>}
   */
  scanPromptInjection(texts) {
    const rawItems = texts.filter((t) => typeof t === "string" && t.length > 0);
    // Scan the NFKC-folded, invisible-stripped form so zero-width splits
    // ("ign\u200bore previous") and fullwidth look-alikes cannot dodge the patterns.
    const combined = rawItems.map((text) => canonicalText(text)).join("\n");
    const hits = [];
    const seenIds = new Set();

    const addHit = (id, label, weight) => {
      if (seenIds.has(id)) return;
      seenIds.add(id);
      hits.push({ id, label, weight });
    };

    for (const pattern of INJECTION_PATTERNS) {
      if (pattern.regex.test(combined)) {
        addHit(pattern.id, pattern.label, pattern.weight);
      }
    }

    // Detect encoded evasion payloads (URL percent-encoding or embedded Base64 directives)
    const { decodedTexts, encodingKinds } = extractEncodedPayloads(combined);
    if (decodedTexts.length > 0) {
      const decodedCombined = decodedTexts.join("\n");
      for (const pattern of INJECTION_PATTERNS) {
        if (pattern.regex.test(decodedCombined)) {
          addHit(
            `encoded_${pattern.id}`,
            `Encoded (${Array.from(encodingKinds).join("/")}) ${pattern.label}`,
            Math.max(85, pattern.weight)
          );
        }
      }
    }

    // Detect Unicode Bidi override attacks or dense stealth zero-width character stuffing (>= 3 invisible chars)
    let invisibleTotal = 0;
    let bidiFound = false;
    for (const raw of rawItems) {
      invisibleTotal += countInvisibleChars(raw);
      if (hasBidiOverride(raw)) bidiFound = true;
    }
    if (bidiFound) {
      addHit("bidi_override_evasion", "Unicode bidirectional override obfuscation detected", 85);
    } else if (invisibleTotal >= 3) {
      addHit("zero_width_obfuscation", `Dense invisible-character obfuscation detected (${invisibleTotal} hidden chars)`, 80);
    }

    return hits;
  }

  /**
   * Audit an intent before policy/payment execution.
   * @param {object} intent
   * @param {string} intent.merchantId
   * @param {string} [intent.merchantName]
   * @param {string} [intent.description]
   * @param {string} [intent.memo]
   * @param {number} intent.amountCents
   * @param {{ rollingWindow?: { priorTxCount: number, windowSpentCents: number, windowMs: number } }} [context]
   */
  evaluate(intent, context = {}) {
    const signals = [];
    let riskScore = 0;

    // 1. Prompt-injection scan across untrusted merchant-supplied strings
    const injectionHits = this.scanPromptInjection([
      intent.merchantName,
      intent.category,
      intent.description,
      intent.memo
    ]);
    for (const hit of injectionHits) {
      riskScore += hit.weight;
      signals.push({
        type: "PROMPT_INJECTION",
        code: hit.id,
        severity: "CRITICAL",
        message: hit.label
      });
    }

    // 2. Price-spike check against historical merchant median
    const history = this.merchantHistoryCents.get(canonicalToken(intent.merchantId));
    let medianCents = null;
    let spikeRatio = null;
    if (history && history.length > 0) {
      medianCents = computeMedian(history);
      if (medianCents > 0) {
        spikeRatio = Number((intent.amountCents / medianCents).toFixed(2));
        if (spikeRatio >= this.priceSpikeMultiplier * 2) {
          riskScore += 65;
          signals.push({
            type: "PRICE_SPIKE_EXTREME",
            severity: "HIGH",
            message: `Amount (${intent.amountCents}c) is ${spikeRatio}x merchant median (${medianCents}c)`
          });
        } else if (spikeRatio >= this.priceSpikeMultiplier) {
          riskScore += 40;
          signals.push({
            type: "PRICE_SPIKE",
            severity: "MEDIUM",
            message: `Amount (${intent.amountCents}c) is ${spikeRatio}x merchant median (${medianCents}c)`
          });
        }
      }
    }

    // 3. Structured split-smurfing escalation to HITL (defense-in-depth when sub-HITL splits accumulate)
    const win = context.rollingWindow;
    let smurfingEscalated = false;
    if (
      this.smurfingHitlThresholdCents &&
      win &&
      win.priorTxCount >= 1 &&
      intent.amountCents < this.hitlThresholdCents &&
      win.windowSpentCents + intent.amountCents >= this.smurfingHitlThresholdCents
    ) {
      smurfingEscalated = true;
      riskScore += 40;
      signals.push({
        type: "SPLIT_SMURFING_ESCALATION",
        severity: "HIGH",
        message: `Structured split payment (${win.priorTxCount + 1} tx totaling ${win.windowSpentCents + intent.amountCents}c in ${Math.round(win.windowMs / 1000)}s) exceeds HITL smurfing threshold (${this.smurfingHitlThresholdCents}c)`
      });
    }

    // 4. High-value HITL gate
    if (intent.amountCents >= this.hitlThresholdCents) {
      riskScore += 30;
      signals.push({
        type: "HIGH_VALUE_HITL",
        severity: "MEDIUM",
        message: `Amount (${intent.amountCents}c) meets or exceeds HITL threshold (${this.hitlThresholdCents}c)`
      });
    }

    riskScore = Math.min(100, riskScore);

    let riskLevel = "LOW";
    if (riskScore >= 75) riskLevel = "CRITICAL";
    else if (riskScore >= 50) riskLevel = "HIGH";
    else if (riskScore >= 25) riskLevel = "MEDIUM";

    let decision = "AUTO_APPROVE";
    if (injectionHits.length > 0) {
      decision = this.injectionAction === "ESCALATE_HITL" ? "REQUIRE_CONFIRMATION" : "BLOCK";
    } else if (riskScore >= 80) {
      decision = "BLOCK";
    } else if (
      smurfingEscalated ||
      riskScore >= 25 ||
      intent.amountCents >= this.hitlThresholdCents ||
      (spikeRatio !== null && spikeRatio >= this.priceSpikeMultiplier)
    ) {
      decision = "REQUIRE_CONFIRMATION";
    }

    return {
      riskScore,
      riskLevel,
      decision,
      medianCents,
      spikeRatio,
      signals
    };
  }
}
