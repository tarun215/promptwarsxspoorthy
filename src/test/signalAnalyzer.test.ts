import { describe, expect, it } from 'vitest';
import {
  analyzeTechnicalSignals,
  cosineSimilarity,
  extractUrls,
  vectorizeText,
} from '../services/signalAnalyzer';

describe('signalAnalyzer', () => {
  it('computes accurate cosine similarity using Float32Array vectors', () => {
    const v1 = vectorizeText('urgent verify your account password login');
    const v2 = vectorizeText('urgent verify your account password login');
    const v3 = vectorizeText('meeting agenda calendar schedule tomorrow');

    expect(v1).toBeInstanceOf(Float32Array);
    expect(cosineSimilarity(v1, v2)).toBeCloseTo(1, 4);
    expect(cosineSimilarity(v1, v3)).toBeLessThan(0.25);
  });

  it('extracts and flags suspicious IP, punycode, HTTP, and brand-spoof URLs', () => {
    const sample =
      'Urgent: verify your password at http://paypa1-verify.xyz/login or http://192.168.1.50/auth and https://xn--pple-43d.com';
    const urls = extractUrls(sample);
    expect(urls).toHaveLength(3);

    const report = analyzeTechnicalSignals(sample);
    const ids = report.signals.map((s) => s.id);

    expect(ids).toContain('ip-host');
    expect(ids).toContain('homoglyph-url');
    expect(ids).toContain('suspicious-tld');
    expect(ids).toContain('insecure-http');
    expect(ids).toContain('brand-spoof-paypal');
    expect(report.heuristicScore).toBeGreaterThanOrEqual(70);
  });

  it('classifies benign work messages with low heuristic score and safe vector match', () => {
    const benign = 'Hi team, here is the meeting agenda and documentation review schedule for tomorrow.';
    const report = analyzeTechnicalSignals(benign);

    expect(report.heuristicScore).toBe(0);
    expect(report.vectorMatchCategory).toBe('safe');
    expect(report.signals).toHaveLength(0);
  });
});
