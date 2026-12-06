import { beforeEach, describe, expect, it, vi } from 'vitest';
import {
  clearDomainIntelCache,
  inspectDomains,
  lookupSingleDomain,
  type FetchLike,
} from '../services/domainIntelService';

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

describe('domainIntelService', () => {
  beforeEach(() => {
    clearDomainIntelCache();
  });

  it('queries Cloudflare DoH and RDAP for live domain age, SPF/MX, and caches results', async () => {
    const recentIso = new Date(Date.now() - 5 * 24 * 60 * 60 * 1000).toISOString();

    const mockFetch = vi.fn<FetchLike>(async (url) => {
      if (url.includes('type=A')) {
        return jsonResponse({ Status: 0, Answer: [{ type: 1, data: '203.0.113.10' }] });
      }
      if (url.includes('type=MX')) {
        return jsonResponse({ Status: 0, Answer: [{ type: 15, data: '10 mail.scam.xyz.' }] });
      }
      if (url.includes('type=TXT')) {
        return jsonResponse({ Status: 0, Answer: [] });
      }
      if (url.includes('rdap.org/domain/')) {
        return jsonResponse({
          events: [{ eventAction: 'registration', eventDate: recentIso }],
          entities: [
            {
              roles: ['registrar'],
              vcardArray: ['vcard', [['fn', {}, 'text', 'Example Registrar']]],
            },
          ],
        });
      }
      return jsonResponse({}, 404);
    });

    const first = await lookupSingleDomain('login.scam.xyz', mockFetch);
    const second = await lookupSingleDomain('login.scam.xyz', mockFetch);

    expect(mockFetch).toHaveBeenCalledTimes(4);
    expect(first.dnsStatus).toBe('resolved');
    expect(first.hasMxRecord).toBe(true);
    expect(first.hasSpfRecord).toBe(false);
    expect(first.ageDays).toBeLessThan(10);
    expect(first.registrar).toBe('Example Registrar');
    expect(first.riskNotes.some((n) => n.includes('Newly registered domain'))).toBe(true);
    expect(second).toEqual(first);
  });

  it('flags NXDOMAIN and skips private/IP/localhost URLs safely', async () => {
    const mockFetch = vi.fn<FetchLike>(async (url) => {
      if (url.includes('type=A')) return jsonResponse({ Status: 3 });
      return jsonResponse({}, 404);
    });

    const results = await inspectDomains(
      ['http://192.168.1.1/login', 'http://localhost:3000', 'https://nonexistent-phish.top/auth'],
      mockFetch,
    );

    expect(results).toHaveLength(1);
    expect(results[0].domain).toBe('nonexistent-phish.top');
    expect(results[0].dnsStatus).toBe('nxdomain');
    expect(results[0].riskNotes[0]).toContain('NXDOMAIN');
  });

  it('degrades gracefully when upstream APIs fail', async () => {
    const mockFetch = vi.fn<FetchLike>(async () => {
      throw new Error('Network unavailable');
    });

    const res = await lookupSingleDomain('offline-test.com', mockFetch);
    expect(res.dnsStatus).toBe('error');
    expect(res.hasMxRecord).toBe(false);
    expect(res.hasSpfRecord).toBe(false);
  });
});
