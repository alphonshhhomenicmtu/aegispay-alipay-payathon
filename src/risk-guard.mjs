/**
 * Real-Time Risk & Prompt-Injection Guard for autonomous agent payments.
 * Detects adversarial merchant descriptions, prompt-injected price inflation,
 * and abnormal price spikes relative to historical merchant medians.
 */
import { canonicalText, canonicalToken } from "./normalize.mjs";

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
  }
];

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
   * @param {Record<string, number[]>} [options.merchantHistoryCents] Historical prices per merchantId
   */
  constructor(options = {}) {
    this.hitlThresholdCents = options.hitlThresholdCents ?? 10000;
    this.priceSpikeMultiplier = options.priceSpikeMultiplier ?? 3.0;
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
   * Inspect text fields for prompt-injection payloads.
   * @param {string[]} texts
   * @returns {Array<{id: string, label: string, weight: number}>}
   */
  scanPromptInjection(texts) {
    // Scan the NFKC-folded, invisible-stripped form so zero-width splits
    // ("ign\u200bore previous") and fullwidth look-alikes cannot dodge the patterns.
    const combined = texts
      .filter(Boolean)
      .map((text) => canonicalText(text))
      .join("\n");
    const hits = [];
    for (const pattern of INJECTION_PATTERNS) {
      if (pattern.regex.test(combined)) {
        hits.push({
          id: pattern.id,
          label: pattern.label,
          weight: pattern.weight
        });
      }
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
   */
  evaluate(intent) {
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

    // 3. High-value HITL gate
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
    if (injectionHits.length > 0 || riskScore >= 80) {
      decision = "BLOCK";
    } else if (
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
