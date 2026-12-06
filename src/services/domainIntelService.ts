import { LRUCache } from './cacheService';
import { sanitizeText } from './security';
import type { DomainIntel } from '../types/scam';

const DOH_ENDPOINT = 'https://cloudflare-dns.com/dns-query';
const RDAP_ENDPOINT = 'https://rdap.org/domain';
const LOOKUP_TIMEOUT_MS = 4000;
const MAX_DOMAINS_PER_SCAN = 3;

const domainIntelCache = new LRUCache<string, DomainIntel>(50);

interface DohResponse {
  Status?: number;
  Answer?: Array<{ type?: number; data?: string }>;
}

interface RdapResponse {
  events?: Array<{ eventAction?: string; eventDate?: string }>;
  entities?: Array<{
    roles?: string[];
    vcardArray?: [string, Array<[string, Record<string, unknown>, string, unknown]>];
  }>;
}

export type FetchLike = (input: string, init?: RequestInit) => Promise<Response>;

function isPublicDomain(host: string): boolean {
  if (!host || host.length > 253) return false;
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host.includes(':')) return false;
  if (host === 'localhost' || host.endsWith('.local') || host.endsWith('.internal')) return false;
  return /^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(host);
}

function toRegistrableDomain(host: string): string {
  const labels = host.split('.');
  return labels.length > 2 ? labels.slice(-2).join('.') : host;
}

async function fetchJsonWithTimeout<T>(
  url: string,
  headers: Record<string, string>,
  fetchFn: FetchLike,
): Promise<T | null> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), LOOKUP_TIMEOUT_MS);
  try {
    const res = await fetchFn(url, { headers, signal: controller.signal });
    if (!res.ok) return null;
    return (await res.json()) as T;
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

function extractRegistrar(rdap: RdapResponse): string | undefined {
  const registrarEntity = rdap.entities?.find((e) => e.roles?.includes('registrar'));
  const fnEntry = registrarEntity?.vcardArray?.[1]?.find((entry) => entry[0] === 'fn');
  if (typeof fnEntry?.[3] === 'string' && fnEntry[3].trim()) {
    return sanitizeText(fnEntry[3]);
  }
  return undefined;
}

/**
 * Query free, zero-key public APIs (Cloudflare DoH + RDAP.org) for live DNS,
 * SPF/MX authentication records, and domain registration age.
 */
export async function lookupSingleDomain(
  domain: string,
  fetchFn: FetchLike = fetch,
): Promise<DomainIntel> {
  const normalized = domain.toLowerCase();
  const cached = domainIntelCache.get(normalized);
  if (cached) return cached;

  const registrable = toRegistrableDomain(normalized);
  const [aRes, mxRes, txtRes, rdapRes] = await Promise.all([
    fetchJsonWithTimeout<DohResponse>(
      `${DOH_ENDPOINT}?name=${encodeURIComponent(normalized)}&type=A`,
      { Accept: 'application/dns-json' },
      fetchFn,
    ),
    fetchJsonWithTimeout<DohResponse>(
      `${DOH_ENDPOINT}?name=${encodeURIComponent(registrable)}&type=MX`,
      { Accept: 'application/dns-json' },
      fetchFn,
    ),
    fetchJsonWithTimeout<DohResponse>(
      `${DOH_ENDPOINT}?name=${encodeURIComponent(registrable)}&type=TXT`,
      { Accept: 'application/dns-json' },
      fetchFn,
    ),
    fetchJsonWithTimeout<RdapResponse>(
      `${RDAP_ENDPOINT}/${encodeURIComponent(registrable)}`,
      { Accept: 'application/rdap+json, application/json' },
      fetchFn,
    ),
  ]);

  let dnsStatus: DomainIntel['dnsStatus'] = 'error';
  if (aRes) {
    dnsStatus = aRes.Status === 3 ? 'nxdomain' : 'resolved';
  }

  const hasMxRecord = Boolean(mxRes?.Answer?.some((a) => a.type === 15));
  const hasSpfRecord = Boolean(
    txtRes?.Answer?.some((a) => typeof a.data === 'string' && a.data.toLowerCase().includes('v=spf1')),
  );

  const regEvent = rdapRes?.events?.find((e) => e.eventAction === 'registration' && e.eventDate);
  let registeredAt: string | undefined;
  let ageDays: number | undefined;
  if (regEvent?.eventDate) {
    const parsedMs = Date.parse(regEvent.eventDate);
    if (!Number.isNaN(parsedMs)) {
      registeredAt = regEvent.eventDate.slice(0, 10);
      ageDays = Math.max(0, Math.floor((Date.now() - parsedMs) / (1000 * 60 * 60 * 24)));
    }
  }

  const registrar = rdapRes ? extractRegistrar(rdapRes) : undefined;
  const riskNotes: string[] = [];

  if (dnsStatus === 'nxdomain') {
    riskNotes.push('Domain does not exist in public DNS (NXDOMAIN) — likely spoofed or taken down.');
  }
  if (ageDays !== undefined && ageDays < 30) {
    riskNotes.push(`Newly registered domain (${ageDays} days old) — frequent phishing indicator.`);
  }
  if (dnsStatus === 'resolved' && !hasSpfRecord) {
    riskNotes.push('No SPF email authentication record found on root domain.');
  }

  const intel: DomainIntel = {
    domain: normalized,
    dnsStatus,
    hasMxRecord,
    hasSpfRecord,
    registeredAt,
    ageDays,
    registrar,
    riskNotes,
  };

  domainIntelCache.set(normalized, intel);
  return intel;
}

/** Inspect up to 3 unique public domains extracted from URLs in the scanned content. */
export async function inspectDomains(
  extractedUrls: string[],
  fetchFn: FetchLike = fetch,
): Promise<DomainIntel[]> {
  const hosts = new Set<string>();
  for (const raw of extractedUrls) {
    try {
      const normalized = raw.startsWith('http') ? raw : `https://${raw}`;
      const host = new URL(normalized).hostname.toLowerCase();
      if (isPublicDomain(host)) {
        hosts.add(host);
      }
    } catch {
      // Malformed URLs are already flagged by signalAnalyzer.
    }
    if (hosts.size >= MAX_DOMAINS_PER_SCAN) break;
  }

  if (hosts.size === 0) return [];
  return Promise.all(Array.from(hosts).map((host) => lookupSingleDomain(host, fetchFn)));
}

/** Clear cached domain intelligence responses (used in tests). */
export function clearDomainIntelCache(): void {
  domainIntelCache.clear();
}
