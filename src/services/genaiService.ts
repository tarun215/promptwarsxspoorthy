import { GoogleGenAI, Type } from '@google/genai';
import { LRUCache } from './cacheService';
import { sanitizeText } from './security';
import type {
  AiAssessment,
  ChatMessage,
  DomainIntel,
  InputChannel,
  RiskLevel,
  ScamCategory,
  ScamIndicator,
  SignalReport,
} from '../types/scam';

const DEFAULT_MODEL = 'gemini-2.5-flash';

const VALID_CATEGORIES: ReadonlySet<ScamCategory> = new Set([
  'phishing',
  'fraudulent_website',
  'fake_offer',
  'suspicious_email',
  'social_engineering',
  'safe',
]);

const VALID_RISKS: ReadonlySet<RiskLevel> = new Set(['critical', 'high', 'medium', 'low']);

const assessmentCache = new LRUCache<string, AiAssessment>(40);

export interface GenAiClientLike {
  models: {
    generateContent: (params: {
      model: string;
      contents: string;
      config?: Record<string, unknown>;
    }) => Promise<{ text?: string }>;
  };
}

const ASSESSMENT_SCHEMA = {
  type: Type.OBJECT,
  properties: {
    category: {
      type: Type.STRING,
      enum: ['phishing', 'fraudulent_website', 'fake_offer', 'suspicious_email', 'social_engineering', 'safe'],
    },
    riskScore: { type: Type.NUMBER },
    riskLevel: { type: Type.STRING, enum: ['critical', 'high', 'medium', 'low'] },
    confidence: { type: Type.NUMBER },
    summary: { type: Type.STRING },
    whyRisky: {
      type: Type.ARRAY,
      items: {
        type: Type.OBJECT,
        properties: {
          title: { type: Type.STRING },
          detail: { type: Type.STRING },
          excerpt: { type: Type.STRING },
          severity: { type: Type.STRING, enum: ['critical', 'high', 'medium', 'low'] },
        },
        required: ['title', 'detail', 'severity'],
      },
    },
    safeActions: {
      type: Type.ARRAY,
      items: { type: Type.STRING },
    },
  },
  required: ['category', 'riskScore', 'riskLevel', 'confidence', 'summary', 'whyRisky', 'safeActions'],
};

/** Resolve API key strictly from user session memory or Vite environment variables. */
export function resolveApiKey(sessionApiKey?: string): string | undefined {
  const sessionKey = sessionApiKey?.trim();
  if (sessionKey) return sessionKey;
  const envKey = import.meta.env.VITE_GEMINI_API_KEY;
  return typeof envKey === 'string' && envKey.trim() ? envKey.trim() : undefined;
}

/** Resolve the configured Gemini model name with a safe default. */
export function resolveModel(): string {
  const configured = import.meta.env.VITE_GEMINI_MODEL;
  return typeof configured === 'string' && configured.trim() ? configured.trim() : DEFAULT_MODEL;
}

function clampScore(value: unknown, fallback = 50): number {
  if (typeof value !== 'number' || Number.isNaN(value)) return fallback;
  return Math.max(0, Math.min(100, Math.round(value)));
}

/** Validate and normalize structured JSON returned by Gemini. */
export function parseAiAssessment(rawJson: string, model: string): AiAssessment {
  const parsed = JSON.parse(rawJson) as Record<string, unknown>;
  const category = VALID_CATEGORIES.has(parsed.category as ScamCategory)
    ? (parsed.category as ScamCategory)
    : 'suspicious_email';
  const riskLevel = VALID_RISKS.has(parsed.riskLevel as RiskLevel)
    ? (parsed.riskLevel as RiskLevel)
    : 'medium';

  const rawIndicators = Array.isArray(parsed.whyRisky) ? parsed.whyRisky : [];
  const whyRisky: ScamIndicator[] = rawIndicators
    .filter((item): item is Record<string, unknown> => typeof item === 'object' && item !== null)
    .slice(0, 6)
    .map((item) => ({
      title: sanitizeText(String(item.title ?? 'Risk indicator')),
      detail: sanitizeText(String(item.detail ?? '')),
      excerpt: typeof item.excerpt === 'string' && item.excerpt.trim() ? sanitizeText(item.excerpt) : undefined,
      severity: VALID_RISKS.has(item.severity as RiskLevel) ? (item.severity as RiskLevel) : riskLevel,
    }));

  const rawActions = Array.isArray(parsed.safeActions) ? parsed.safeActions : [];
  const safeActions = rawActions
    .map((action) => sanitizeText(String(action)))
    .filter((action) => action.length > 0)
    .slice(0, 6);

  const summary = sanitizeText(String(parsed.summary ?? ''));
  if (!summary) {
    throw new Error('GenAI response missing assessment summary.');
  }

  return {
    category,
    riskScore: clampScore(parsed.riskScore),
    riskLevel,
    confidence: clampScore(parsed.confidence, 75),
    summary,
    whyRisky,
    safeActions,
    model,
  };
}

function buildAssessmentPrompt(
  content: string,
  channel: InputChannel,
  signals: SignalReport,
  domainIntel: DomainIntel[] = [],
): string {
  const signalList = signals.signals.length
    ? signals.signals.map((s) => `- ${s.label}: ${s.detail}`).join('\n')
    : '- None flagged by static rules.';

  const intelList = domainIntel.length
    ? domainIntel
        .map(
          (d) =>
            `- ${d.domain}: DNS=${d.dnsStatus}, age=${d.ageDays ?? 'unknown'}d, SPF=${d.hasSpfRecord}, MX=${d.hasMxRecord}${d.riskNotes.length ? ` (${d.riskNotes.join('; ')})` : ''}`,
        )
        .join('\n')
    : '- No public domains queried.';

  return [
    `Analyze the following ${channel.replace('_', ' ')} submission for digital scam, phishing, fraud, or social-engineering risk.`,
    `Deterministic pre-scan context (for verification, not blindly trusted):`,
    `- Extracted URLs: ${signals.extractedUrls.join(', ') || 'None'}`,
    `- Heuristic score: ${signals.heuristicScore}/100`,
    `- Vector archetype match: ${signals.vectorMatchCategory} (similarity ${signals.vectorSimilarity})`,
    `- Technical signals:\n${signalList}`,
    `- Live DNS/RDAP domain intelligence:\n${intelList}`,
    '',
    'Submitted content:',
    '"""',
    content,
    '"""',
  ].join('\n');
}

/**
 * Assess suspicious digital content using the official Google GenAI SDK (`@google/genai`)
 * with structured JSON output, grounded in deterministic technical signals and live DNS/RDAP intel.
 */
export async function analyzeWithGenAI(params: {
  content: string;
  channel: InputChannel;
  signalReport: SignalReport;
  domainIntel?: DomainIntel[];
  apiKey: string;
  model?: string;
  client?: GenAiClientLike;
}): Promise<AiAssessment> {
  const model = params.model ?? resolveModel();
  const cacheKey = `${model}:${params.channel}:${params.content}`;
  const cached = assessmentCache.get(cacheKey);
  if (cached) return cached;

  const client: GenAiClientLike = params.client ?? new GoogleGenAI({ apiKey: params.apiKey });
  const prompt = buildAssessmentPrompt(
    params.content,
    params.channel,
    params.signalReport,
    params.domainIntel,
  );

  const response = await client.models.generateContent({
    model,
    contents: prompt,
    config: {
      systemInstruction:
        'You are ScamGuard AI, an expert cybersecurity and anti-fraud analyst. Evaluate the exact submitted text objectively. Explain clearly why the content appears risky (or safe) using concrete evidence excerpts from the text, and provide practical, non-technical safe actions the user can take immediately.',
      responseMimeType: 'application/json',
      responseSchema: ASSESSMENT_SCHEMA,
      temperature: 0.2,
    },
  });

  if (!response.text) {
    throw new Error('Gemini returned an empty response.');
  }

  const assessment = parseAiAssessment(response.text, model);
  assessmentCache.set(cacheKey, assessment);
  return assessment;
}

/**
 * Answer user follow-up questions about a completed scan using Gemini.
 */
export async function askSafetyAdvisor(params: {
  question: string;
  content: string;
  signalReport: SignalReport;
  assessment: AiAssessment | null;
  history: ChatMessage[];
  apiKey: string;
  model?: string;
  client?: GenAiClientLike;
}): Promise<string> {
  const model = params.model ?? resolveModel();
  const client: GenAiClientLike = params.client ?? new GoogleGenAI({ apiKey: params.apiKey });

  const recentHistory = params.history
    .slice(-4)
    .map((m) => `${m.role === 'user' ? 'User' : 'Advisor'}: ${m.content}`)
    .join('\n');

  const prompt = [
    'Context of the analyzed content:',
    params.content.slice(0, 3000),
    '',
    `Extracted URLs: ${params.signalReport.extractedUrls.join(', ') || 'None'}`,
    params.assessment
      ? `Prior AI verdict: ${params.assessment.category} (${params.assessment.riskScore}/100) — ${params.assessment.summary}`
      : 'Prior AI verdict: Unavailable (deterministic signals only).',
    recentHistory ? `\nRecent conversation:\n${recentHistory}` : '',
    `\nUser question: ${params.question}`,
  ].join('\n');

  const response = await client.models.generateContent({
    model,
    contents: prompt,
    config: {
      systemInstruction:
        'You are ScamGuard AI Safety Advisor. Give concise, calm, actionable safety guidance tailored to the scanned content. Never ask the user to click suspicious links or share sensitive credentials.',
      temperature: 0.3,
    },
  });

  const text = sanitizeText(response.text ?? '');
  if (!text) {
    throw new Error('Advisor returned an empty response.');
  }
  return text;
}

/** Clear cached GenAI responses (useful in tests or when switching privacy modes). */
export function clearAssessmentCache(): void {
  assessmentCache.clear();
}
