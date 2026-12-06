import type { ScamCategory, SignalReport, TechnicalSignal } from '../types/scam';

const VECTOR_DIM = 128;

const SUSPICIOUS_TLDS = new Set([
  'zip', 'mov', 'tk', 'ml', 'ga', 'cf', 'gq', 'top', 'xyz', 'click', 'work', 'loan', 'win', 'cfd', 'sbs', 'icu',
]);

const PROTECTED_BRANDS = [
  'paypal', 'microsoft', 'apple', 'amazon', 'google', 'netflix', 'chase', 'bankofamerica', 'coinbase', 'binance',
];

interface SignalRule {
  id: string;
  label: string;
  detail: string;
  weight: number;
  pattern: RegExp;
}

const SIGNAL_RULES: readonly SignalRule[] = [
  {
    id: 'urgency-pressure',
    label: 'Coercive urgency',
    detail: 'Uses artificial deadlines or threat of account suspension to rush decisions.',
    weight: 18,
    pattern: /\b(urgent|immediately|within\s+24\s+hours?|final\s+warning|account\s+(?:suspended|locked|restricted)|act\s+now|expires?\s+today)\b/i,
  },
  {
    id: 'credential-harvest',
    label: 'Credential or OTP request',
    detail: 'Requests passwords, one-time codes, recovery phrases, or sensitive verification.',
    weight: 26,
    pattern: /\b(verify\s+(?:your\s+)?account|confirm\s+(?:your\s+)?password|otp|one-time\s+(?:code|pin)|seed\s+phrase|recovery\s+phrase|reset\s+your\s+pin|enter\s+ssn)\b/i,
  },
  {
    id: 'financial-lure',
    label: 'Too-good-to-be-true financial lure',
    detail: 'Promises guaranteed payouts, prizes, gift cards, or unsolicited investment returns.',
    weight: 22,
    pattern: /\b(you(?:'ve|\s+have)?\s+won|lottery|unclaimed\s+funds|guaranteed\s+return|double\s+your|gift\s+card|wire\s+transfer|crypto\s+giveaway|100%\s+free)\b/i,
  },
  {
    id: 'authority-impersonation',
    label: 'Authority or executive impersonation',
    detail: 'Claims to represent a bank fraud desk, government agency, or company executive.',
    weight: 16,
    pattern: /\b(fraud\s+department|security\s+team|irs|tax\s+authority|customs\s+fee|ceo\s+request|hr\s+payroll|tech\s+support)\b/i,
  },
  {
    id: 'secrecy-bypass',
    label: 'Isolation or secrecy cue',
    detail: 'Discourages independent verification or asks to switch to private messaging.',
    weight: 18,
    pattern: /\b(do\s+not\s+share|keep\s+this\s+confidential|reply\s+on\s+whatsapp|telegram\s+only|bypass\s+official)\b/i,
  },
];

const ARCHETYPE_SAMPLES: ReadonlyArray<{ category: ScamCategory; text: string }> = [
  {
    category: 'phishing',
    text: 'urgent verify your account password suspended login click link security alert otp code',
  },
  {
    category: 'fraudulent_website',
    text: 'http login portal verify billing card payment checkout domain lookalike xn-- redirect',
  },
  {
    category: 'fake_offer',
    text: 'congratulations you won prize free gift card claim reward guaranteed profit crypto giveaway',
  },
  {
    category: 'suspicious_email',
    text: 'dear customer invoice overdue wire transfer attachment payroll update reply immediately',
  },
  {
    category: 'social_engineering',
    text: 'ceo urgent favor buy gift cards confidential do not call confirm whatsapp support agent',
  },
  {
    category: 'safe',
    text: 'meeting agenda notes tomorrow project status documentation review schedule calendar update',
  },
];

/** Project text into a fixed-length L2-normalized Float32Array via FNV-1a token hashing. */
export function vectorizeText(text: string): Float32Array {
  const vec = new Float32Array(VECTOR_DIM);
  const tokens = text.toLowerCase().replace(/[^a-z0-9\s-]/g, ' ').split(/\s+/).filter((t) => t.length > 1);

  for (const token of tokens) {
    let hash = 2166136261;
    for (let i = 0; i < token.length; i += 1) {
      hash ^= token.charCodeAt(i);
      hash = Math.imul(hash, 16777619);
    }
    const bucket = (hash >>> 0) % VECTOR_DIM;
    vec[bucket] += 1;
  }

  let norm = 0;
  for (let i = 0; i < vec.length; i += 1) {
    norm += vec[i] * vec[i];
  }
  const mag = Math.sqrt(norm);
  if (mag > 0) {
    for (let i = 0; i < vec.length; i += 1) {
      vec[i] /= mag;
    }
  }
  return vec;
}

/** Compute cosine similarity between two equal-length Float32Array vectors. */
export function cosineSimilarity(a: Float32Array, b: Float32Array): number {
  if (a.length !== b.length || a.length === 0) return 0;
  let dot = 0;
  let normA = 0;
  let normB = 0;
  for (let i = 0; i < a.length; i += 1) {
    dot += a[i] * b[i];
    normA += a[i] * a[i];
    normB += b[i] * b[i];
  }
  const denom = Math.sqrt(normA) * Math.sqrt(normB);
  return denom === 0 ? 0 : dot / denom;
}

const ARCHETYPE_VECTORS = ARCHETYPE_SAMPLES.map((sample) => ({
  category: sample.category,
  vector: vectorizeText(sample.text),
}));

/** Extract HTTP/HTTPS/www URLs from arbitrary message text. */
export function extractUrls(text: string): string[] {
  const matches = text.match(/\b(?:https?:\/\/|www\.)[^\s<>"')]+/gi) ?? [];
  return Array.from(new Set(matches.map((raw) => raw.replace(/[.,;!?]+$/, ''))));
}

function inspectUrl(rawUrl: string): TechnicalSignal[] {
  const signals: TechnicalSignal[] = [];
  const normalized = rawUrl.startsWith('http') ? rawUrl : `https://${rawUrl}`;

  let parsed: URL;
  try {
    parsed = new URL(normalized);
  } catch {
    return [{ id: 'malformed-url', label: 'Malformed URL', detail: `Could not safely parse URL: ${rawUrl}`, weight: 15 }];
  }

  const host = parsed.hostname.toLowerCase();
  const labels = host.split('.');
  const tld = labels[labels.length - 1] ?? '';

  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(':')) {
    signals.push({ id: 'ip-host', label: 'Raw IP address URL', detail: `Host uses an IP address (${host}) instead of a verified domain.`, weight: 25 });
  }
  if (host.includes('xn--') || /[^\x00-\x7F]/.test(rawUrl)) {
    signals.push({ id: 'homoglyph-url', label: 'Punycode / IDN homoglyph risk', detail: `Host (${host}) contains punycode or non-ASCII characters often used in lookalike attacks.`, weight: 30 });
  }
  if (SUSPICIOUS_TLDS.has(tld)) {
    signals.push({ id: 'suspicious-tld', label: 'High-abuse top-level domain', detail: `Uses .${tld}, frequently seen in disposable scam campaigns.`, weight: 15 });
  }
  if (parsed.username || labels.length >= 4) {
    signals.push({ id: 'obfuscated-url', label: 'Obfuscated URL structure', detail: `URL (${host}) uses embedded credentials or excessive subdomains.`, weight: 20 });
  }
  if (parsed.protocol === 'http:') {
    signals.push({ id: 'insecure-http', label: 'Unencrypted HTTP link', detail: `Link (${rawUrl}) lacks TLS encryption.`, weight: 10 });
  }

  const rootDomain = labels.slice(-2).join('.');
  const deobfuscated = host.replace(/0/g, 'o').replace(/1/g, 'l').replace(/3/g, 'e').replace(/5/g, 's');
  for (const brand of PROTECTED_BRANDS) {
    const looksLikeBrand = deobfuscated.includes(brand) && !rootDomain.startsWith(`${brand}.`);
    if (looksLikeBrand) {
      signals.push({
        id: `brand-spoof-${brand}`,
        label: 'Potential brand impersonation domain',
        detail: `Host "${host}" references "${brand}" outside its official root domain.`,
        weight: 28,
      });
      break;
    }
  }

  return signals;
}

/**
 * Run deterministic technical inspection (URL heuristics, rule table, and vector similarity).
 * Clearly complements—never replaces or impersonates—GenAI analysis.
 */
export function analyzeTechnicalSignals(text: string): SignalReport {
  const signals: TechnicalSignal[] = [];
  const extractedUrls = extractUrls(text);

  for (const url of extractedUrls) {
    signals.push(...inspectUrl(url));
  }

  for (const rule of SIGNAL_RULES) {
    if (rule.pattern.test(text)) {
      signals.push({ id: rule.id, label: rule.label, detail: rule.detail, weight: rule.weight });
    }
  }

  const deduplicated = Array.from(new Map(signals.map((s) => [s.id, s])).values());
  const rawScore = deduplicated.reduce((acc, s) => acc + s.weight, 0);

  const inputVec = vectorizeText(text);
  let bestCategory: ScamCategory = 'safe';
  let bestSimilarity = 0;
  for (const archetype of ARCHETYPE_VECTORS) {
    const sim = cosineSimilarity(inputVec, archetype.vector);
    if (sim > bestSimilarity) {
      bestSimilarity = sim;
      bestCategory = archetype.category;
    }
  }

  return {
    heuristicScore: Math.min(100, rawScore),
    vectorMatchCategory: bestCategory,
    vectorSimilarity: Number(bestSimilarity.toFixed(3)),
    extractedUrls,
    signals: deduplicated,
  };
}
