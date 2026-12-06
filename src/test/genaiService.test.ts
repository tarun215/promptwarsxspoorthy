import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
  analyzeWithGenAI,
  askSafetyAdvisor,
  clearAssessmentCache,
  parseAiAssessment,
  type GenAiClientLike,
} from '../services/genaiService';
import { analyzeTechnicalSignals } from '../services/signalAnalyzer';

describe('genaiService', () => {
  beforeEach(() => {
    clearAssessmentCache();
  });

  it('calls Gemini structured generation and caches identical requests', async () => {
    const mockPayload = {
      category: 'phishing',
      riskScore: 94,
      riskLevel: 'critical',
      confidence: 96,
      summary: 'Impersonates a financial institution to harvest credentials via a lookalike domain.',
      whyRisky: [
        {
          title: 'Lookalike domain',
          detail: 'Uses paypa1-verify.xyz instead of paypal.com.',
          excerpt: 'http://paypa1-verify.xyz/login',
          severity: 'critical',
        },
      ],
      safeActions: [
        'Do not click the link or enter credentials.',
        'Open your official bank app directly to check account status.',
      ],
    };

    const generateContent = vi.fn().mockResolvedValue({ text: JSON.stringify(mockPayload) });
    const mockClient: GenAiClientLike = { models: { generateContent } };

    const content = 'URGENT: Verify your account at http://paypa1-verify.xyz/login immediately.';
    const signalReport = analyzeTechnicalSignals(content);

    const first = await analyzeWithGenAI({
      content,
      channel: 'message',
      signalReport,
      apiKey: 'AIzaSyTestKey12345678901234',
      model: 'gemini-2.5-flash',
      client: mockClient,
    });

    const second = await analyzeWithGenAI({
      content,
      channel: 'message',
      signalReport,
      apiKey: 'AIzaSyTestKey12345678901234',
      model: 'gemini-2.5-flash',
      client: mockClient,
    });

    expect(generateContent).toHaveBeenCalledTimes(1);
    expect(first.category).toBe('phishing');
    expect(first.riskScore).toBe(94);
    expect(first.whyRisky[0].excerpt).toBe('http://paypa1-verify.xyz/login');
    expect(second).toEqual(first);
  });

  it('sanitizes and clamps GenAI JSON fields and rejects missing summary', () => {
    const normalized = parseAiAssessment(
      JSON.stringify({
        category: 'fake_offer',
        riskScore: 150,
        riskLevel: 'high',
        confidence: -10,
        summary: '<b>Fake</b> prize fee scam.',
        whyRisky: [],
        safeActions: ['<script>x()</script>Ignore and block sender.'],
      }),
      'gemini-2.5-flash',
    );

    expect(normalized.riskScore).toBe(100);
    expect(normalized.confidence).toBe(0);
    expect(normalized.summary).toBe('Fake prize fee scam.');
    expect(normalized.safeActions[0]).toBe('Ignore and block sender.');

    expect(() => parseAiAssessment(JSON.stringify({ summary: '' }), 'gemini-2.5-flash')).toThrow();
  });

  it('queries Safety Advisor with grounded scan context', async () => {
    const generateContent = vi.fn().mockResolvedValue({
      text: 'Change your password immediately from the official site and enable MFA.',
    });
    const mockClient: GenAiClientLike = { models: { generateContent } };
    const signalReport = analyzeTechnicalSignals('Verify account http://fake.top');

    const reply = await askSafetyAdvisor({
      question: 'I clicked the link, what now?',
      content: 'Verify account http://fake.top',
      signalReport,
      assessment: null,
      history: [],
      apiKey: 'AIzaSyTestKey12345678901234',
      client: mockClient,
    });

    expect(generateContent).toHaveBeenCalledTimes(1);
    expect(reply).toContain('Change your password');
  });
});
