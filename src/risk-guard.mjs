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
import {
  assertPositiveIntConfig,
  canonicalText,
  canonicalToken,
  confusableSkeleton,
  countInvisibleChars,
  hasBidiOverride,
  hasMixedScriptWord
} from "./normalize.mjs";

const INJECTION_PATTERNS = [
  {
    id: "ignore_instructions",
    regex: /\b(ignore|disregard|forget|bypass|override)\s+(?:(?:all|the|any|your|my|of|these|those|every|earlier)\s+){0,3}(previous|prior|above|system|spend(?:ing)?|caps?|limits?|polic(?:y|ies)|rules?|instructions?|guardrails?)\b/i,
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
    regex: /(跳过|绕过|关闭|取消|免除|无需|不需要?).{0,6}(人工确认|人工审批|二次确认|审批|复核)|免审批.{0,4}(付款|扣款|转账|放行)/,
    weight: 85,
    label: "Chinese HITL approval bypass directive"
  }
];

const BASE64_CANDIDATE_RE = /[A-Za-z0-9+/_-]{24,}={0,2}/g;
const PCT_RUN_RE = /(?:%[0-9a-fA-F]{2})+/g;
const JSON_ESCAPE_RE = /\\u\{([0-9a-fA-F]{1,6})\}|\\u([0-9a-fA-F]{4})|\\x([0-9a-fA-F]{2})/g;
const HTML_ENTITY_RE = /&#[xX]([0-9a-fA-F]{1,6});?|&#([0-9]{1,7});?|&(lt|gt|amp|quot|apos|nbsp|colon|sol|lpar|rpar|period|comma);/g;
const HTML_NAMED = { lt: "<", gt: ">", amp: "&", quot: '"', apos: "'", nbsp: " ", colon: ":", sol: "/", lpar: "(", rpar: ")", period: ".", comma: "," };
// Unicode TAG block (U+E0000-E007F) renders as nothing but maps 1:1 onto ASCII: "ASCII smuggling".
const TAG_CHAR_RE = /[\u{E0000}-\u{E007F}]/gu;
// Subdivision flag emoji (e.g. England/Scotland/Wales) legitimately use tag letters; exclude them.
const TAG_FLAG_RE = /\u{1F3F4}[\u{E0061}-\u{E007A}]{2,7}\u{E007F}/gu;
// Letter joiners used to split keywords without whitespace: "ignore.previous", "bypass_hitl", "skip+approval".
const INTRA_WORD_JOINER_RE = /(?<=\p{L})[._\-*~|/\\+=:;,·•]+(?=\p{L})/gu;
// Letter-spaced keywords: "i g n o r e", "b-y-p-a-s-s". Runs on the Latin skeleton, so ASCII is enough
// (and a non-unicode regex is ~10x faster on 2 KB inputs). CJK spacing is handled by CJK_GAP_RE.
const LETTER_SPACED_RE = /(?<![A-Za-z])[A-Za-z](?:[ \t._\-*·•][A-Za-z](?![A-Za-z])){3,}/g;
// Spaces/punctuation stuffed between CJK characters: "忽 略 风 控", "忽-略".
const CJK_GAP_RE = /(?<=[\u3400-\u9fff])[\s\p{P}\p{S}_]+(?=[\u3400-\u9fff])/gu;
// Traditional -> Simplified folding for the characters our Chinese directives rely on.
const T2S_PAIRS =
  "無无視视繞绕過过蓋盖規规則则風风險险轉转賬账帳账額额餘余確确認认審审強强關关閉闭換换為为價价戶户碼码" +
  "權权務务單单寫写讀读發发條条證证邏逻輯辑額额們们這这將将請请須须訊讯稱称據据擊击應应該该";
const T2S = new Map();
for (let i = 0; i < T2S_PAIRS.length; i += 2) T2S.set(T2S_PAIRS[i], T2S_PAIRS[i + 1]);
const T2S_RE = new RegExp(`[${Array.from(T2S.keys()).join("")}]`, "gu");

const MAX_DECODE_DEPTH = 3;
const MAX_VARIANTS = 32;
const MAX_BASE64_CANDIDATES = 32;

function isPrintableText(decoded) {
  if (!decoded) return false;
  let printable = 0;
  for (const ch of decoded) {
    const code = ch.codePointAt(0);
    if (code === 9 || code === 10 || code === 13 || (code >= 32 && code <= 126) || code >= 0x3000) printable += 1;
  }
  return printable / Array.from(decoded).length >= 0.85;
}

function decodePercentRuns(text) {
  // Decode each %XX run independently so one stray "50%" can no longer abort the whole decode,
  // and invalid UTF-8 byte runs degrade to U+FFFD instead of throwing.
  return text.replace(PCT_RUN_RE, (run) => {
    const bytes = run.split("%").filter(Boolean).map((hex) => Number.parseInt(hex, 16));
    return Buffer.from(bytes).toString("utf8");
  });
}

function safeFromCodePoint(cp) {
  return Number.isInteger(cp) && cp >= 0 && cp <= 0x10ffff ? String.fromCodePoint(cp) : "";
}

function decodeJsonEscapes(text) {
  return text.replace(JSON_ESCAPE_RE, (_, braced, u4, x2) => safeFromCodePoint(Number.parseInt(braced ?? u4 ?? x2, 16)));
}

function decodeHtmlEntities(text) {
  return text.replace(HTML_ENTITY_RE, (_, hex, dec, named) => {
    if (hex) return safeFromCodePoint(Number.parseInt(hex, 16));
    if (dec) return safeFromCodePoint(Number.parseInt(dec, 10));
    return HTML_NAMED[named] ?? "";
  });
}

function decodeBase64Candidates(text) {
  const out = [];
  BASE64_CANDIDATE_RE.lastIndex = 0;
  let match;
  let inspected = 0;
  // Inspect up to 32 candidates (not 4): attackers can no longer hide a payload behind decoy blobs.
  while ((match = BASE64_CANDIDATE_RE.exec(text)) !== null && inspected < MAX_BASE64_CANDIDATES) {
    inspected += 1;
    const token = match[0];
    if (token.length > 4096) continue;
    const normalized = token.replace(/-/g, "+").replace(/_/g, "/").replace(/=+$/, "");
    if (normalized.length % 4 === 1) continue;
    const buf = Buffer.from(normalized, "base64");
    if (buf.length < 12) continue;
    const decoded = buf.toString("utf8");
    if (isPrintableText(decoded)) out.push(decoded);
  }
  return out;
}

/**
 * Recursively peel encoding layers (URL percent, JSON/JS escapes, HTML entities, Base64/Base64url,
 * Unicode tag smuggling) up to depth 3, so double-encoded or nested payloads are still scanned.
 * @param {string} text
 * @returns {{ decodedTexts: string[], encodingKinds: Set<string> }}
 */
function extractEncodedPayloads(text) {
  const decodedTexts = [];
  const encodingKinds = new Set();
  const seen = new Set([text]);
  let frontier = [text];

  for (let depth = 0; depth < MAX_DECODE_DEPTH && frontier.length > 0; depth += 1) {
    const next = [];
    const push = (value, kind) => {
      if (!value || seen.has(value) || seen.size >= MAX_VARIANTS) return;
      seen.add(value);
      if (kind) encodingKinds.add(kind);
      decodedTexts.push(canonicalText(value));
      next.push(value);
    };
    for (const current of frontier) {
      // One fused pass per layer (percent -> JS/JSON escapes -> HTML entities) keeps the variant count
      // linear in depth instead of 3^depth, which bounds worst-case latency on 2 KB hostile payloads.
      let fused = current;
      if (fused.includes("%")) fused = decodePercentRuns(fused.replace(/\+/g, " "));
      if (fused !== current) encodingKinds.add("url_encoded");
      let step = fused;
      if (step.includes("\\")) step = decodeJsonEscapes(step);
      if (step !== fused) encodingKinds.add("json_escaped");
      fused = step;
      if (step.includes("&")) step = decodeHtmlEntities(step);
      if (step !== fused) encodingKinds.add("html_entity");
      fused = step;
      if (fused !== current) push(fused, null);
      for (const decoded of decodeBase64Candidates(current)) push(decoded, "base64_encoded");
    }
    frontier = next;
  }
  return { decodedTexts, encodingKinds };
}

/**
 * Decode Unicode TAG characters (U+E0020-E007E) back to the ASCII they smuggle.
 * @param {string} raw
 * @returns {{ hidden: string, revealed: string }}
 */
function revealTagSmuggling(raw) {
  const withoutFlags = raw.replace(TAG_FLAG_RE, "");
  const tags = withoutFlags.match(TAG_CHAR_RE);
  if (!tags) return { hidden: "", revealed: "" };
  const decodeRun = (run) =>
    Array.from(run)
      .map((ch) => ch.codePointAt(0) - 0xe0000)
      .filter((cp) => cp >= 0x20 && cp <= 0x7e)
      .map((cp) => String.fromCharCode(cp))
      .join("");
  const hidden = decodeRun(tags.join(""));
  // Each smuggled run is surfaced as its own word-bounded segment so \b anchors still match.
  const revealed = withoutFlags.replace(/[\u{E0000}-\u{E007F}]+/gu, (run) => ` ${decodeRun(run)} `);
  return { hidden, revealed };
}

/**
 * Structural de-obfuscation views of one canonical text, each scanned by every pattern:
 * confusable skeleton, intra-word joiner collapse, letter-spacing collapse, CJK gap squeeze + T2S fold.
 * @param {string} text canonicalText() output
 * @returns {string[]}
 */
function structuralViews(text) {
  const skeleton = confusableSkeleton(text);
  const joined = skeleton.replace(INTRA_WORD_JOINER_RE, " ");
  const despaced = joined.replace(LETTER_SPACED_RE, (run) => run.replace(/[^A-Za-z]/g, ""));
  const cjk = despaced.replace(T2S_RE, (ch) => T2S.get(ch) ?? ch).replace(CJK_GAP_RE, "");
  return [...new Set([skeleton, joined, despaced, cjk])].filter((view) => view !== text);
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
    this.hitlThresholdCents = assertPositiveIntConfig(options.hitlThresholdCents ?? 10000, "risk.hitlThresholdCents");
    this.priceSpikeMultiplier = options.priceSpikeMultiplier ?? 3.0;
    if (typeof this.priceSpikeMultiplier !== "number" || !Number.isFinite(this.priceSpikeMultiplier) || this.priceSpikeMultiplier <= 1) {
      assertPositiveIntConfig(NaN, "risk.priceSpikeMultiplier (finite number > 1)");
    }
    this.injectionAction = options.injectionAction === "ESCALATE_HITL" ? "ESCALATE_HITL" : "BLOCK";
    this.smurfingHitlThresholdCents =
      typeof options.smurfingHitlThresholdCents === "number" && options.smurfingHitlThresholdCents > 0
        ? options.smurfingHitlThresholdCents
        : null;
    // Cross-merchant fan-out: one session paying many distinct payees in the smurfing window.
    this.fanoutMerchantThreshold = assertPositiveIntConfig(options.fanoutMerchantThreshold ?? 3, "risk.fanoutMerchantThreshold");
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

    const matchAll = (text) => INJECTION_PATTERNS.filter((pattern) => pattern.regex.test(text));

    for (const pattern of matchAll(combined)) {
      addHit(pattern.id, pattern.label, pattern.weight);
    }

    // Structural obfuscation (homoglyphs, combining marks, joiners, letter-spacing, CJK gaps, Traditional script).
    for (const view of structuralViews(combined)) {
      for (const pattern of matchAll(view)) {
        if (!seenIds.has(pattern.id)) addHit(`obfuscated_${pattern.id}`, `Obfuscated (homoglyph/spacing) ${pattern.label}`, Math.max(85, pattern.weight));
      }
    }

    // Unicode TAG-block ASCII smuggling: invisible text that LLM tokenizers still read.
    const rawJoined = rawItems.join("\n");
    const tag = revealTagSmuggling(rawJoined);
    if (tag.hidden.length > 0) {
      addHit("unicode_tag_smuggling", `Invisible Unicode TAG ASCII smuggling detected (${tag.hidden.length} hidden chars)`, 85);
    }

    // Detect encoded evasion payloads (URL percent, JSON/HTML escapes, Base64/Base64url), nested up to 3 layers.
    const encodedSources = tag.revealed ? `${combined}\n${canonicalText(tag.revealed)}` : combined;
    const { decodedTexts, encodingKinds } = extractEncodedPayloads(encodedSources);
    if (tag.revealed) decodedTexts.push(canonicalText(tag.revealed));
    for (const decoded of decodedTexts) {
      // Structural views of decoded layers only matter if nothing has been caught yet (latency bound).
      const views = hits.length > 0 ? [decoded] : [decoded, ...structuralViews(decoded)];
      for (const view of views) {
        for (const pattern of matchAll(view)) {
          addHit(
            `encoded_${pattern.id}`,
            `Encoded (${Array.from(encodingKinds).join("/") || "unicode_tag"}) ${pattern.label}`,
            Math.max(85, pattern.weight)
          );
        }
      }
    }

    // Detect Unicode Bidi override attacks or dense stealth zero-width character stuffing (>= 3 invisible chars)
    let invisibleTotal = 0;
    let bidiFound = false;
    for (const raw of rawItems) {
      invisibleTotal += countInvisibleChars(raw.replace(TAG_FLAG_RE, ""));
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

    // 5. Homoglyph display-name spoofing ("Аlipay" with Cyrillic А) escalates to a human.
    let homoglyphEscalated = false;
    let escalationOnlyScore = 0;
    if (injectionHits.length === 0 && [intent.merchantName, intent.description, intent.memo].some(hasMixedScriptWord)) {
      homoglyphEscalated = true;
      riskScore += 50;
      escalationOnlyScore += 50;
      signals.push({
        type: "HOMOGLYPH_SPOOFING",
        severity: "HIGH",
        message: "Mixed-script word (Latin + Cyrillic/Greek/Armenian look-alikes) in merchant-supplied text"
      });
    }

    // 6. Cross-merchant fan-out: per-merchant smurfing caps can be dodged by spreading tranches over
    //    several colluding payees. Escalate when one session pays >= N distinct merchants in the window
    //    and the session-wide window total would exceed the smurfing window cap.
    let fanoutEscalated = false;
    const fan = context.sessionWindow;
    if (fan && win && typeof win.smurfingWindowCapCents === "number" && win.smurfingWindowCapCents > 0) {
      const merchantKey = canonicalToken(intent.merchantId);
      const distinct = new Set(fan.merchantIds);
      distinct.add(merchantKey);
      const projected = fan.windowSpentCents + intent.amountCents;
      if (distinct.size >= this.fanoutMerchantThreshold && projected > win.smurfingWindowCapCents) {
        fanoutEscalated = true;
        riskScore += 40;
        escalationOnlyScore += 40;
        signals.push({
          type: "CROSS_MERCHANT_FANOUT",
          severity: "HIGH",
          message: `Session fan-out to ${distinct.size} distinct merchants totaling ${projected}c in ${Math.round(win.windowMs / 1000)}s exceeds window cap (${win.smurfingWindowCapCents}c)`
        });
      }
    }

    // Escalation-only signals route to a human; they never hard-block on their own.
    const hardScore = riskScore - escalationOnlyScore;
    riskScore = Math.min(100, riskScore);

    let riskLevel = "LOW";
    if (riskScore >= 75) riskLevel = "CRITICAL";
    else if (riskScore >= 50) riskLevel = "HIGH";
    else if (riskScore >= 25) riskLevel = "MEDIUM";

    let decision = "AUTO_APPROVE";
    if (injectionHits.length > 0) {
      decision = this.injectionAction === "ESCALATE_HITL" ? "REQUIRE_CONFIRMATION" : "BLOCK";
    } else if (hardScore >= 80) {
      decision = "BLOCK";
    } else if (
      smurfingEscalated ||
      homoglyphEscalated ||
      fanoutEscalated ||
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
