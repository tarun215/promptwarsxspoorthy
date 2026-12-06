import DOMPurify from 'dompurify';
import type { ValidationResult } from '../types/scam';

const MAX_SCAN_CHARS = 15000;
const MIN_SCAN_CHARS = 8;
const MAX_CHAT_CHARS = 1000;
const PBKDF2_ITERATIONS = 100_000;

interface PiiRule {
  label: string;
  pattern: RegExp;
  replacement: string;
}

const PII_RULES: readonly PiiRule[] = [
  {
    label: 'API/Bearer token',
    pattern: /\b(?:AIza[0-9A-Za-z\-_]{20,}|sk-[0-9A-Za-z]{20,}|Bearer\s+[A-Za-z0-9\-._~+/]+=*)\b/g,
    replacement: '[REDACTED_TOKEN]',
  },
  {
    label: 'Email address',
    pattern: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g,
    replacement: '[REDACTED_EMAIL]',
  },
  {
    label: 'Payment card',
    pattern: /\b(?:\d[ -]*?){13,19}\b/g,
    replacement: '[REDACTED_CARD]',
  },
  {
    label: 'SSN',
    pattern: /\b\d{3}-\d{2}-\d{4}\b/g,
    replacement: '[REDACTED_SSN]',
  },
  {
    label: 'Phone number',
    pattern: /(?:\+?\d{1,3}[\s.-]?)?(?:\(\d{3}\)|\d{3})[\s.-]?\d{3}[\s.-]?\d{4}\b/g,
    replacement: '[REDACTED_PHONE]',
  },
];

/** Strip HTML/script payloads using DOMPurify and normalize whitespace control chars. */
export function sanitizeText(input: string): string {
  const cleaned = DOMPurify.sanitize(input, { ALLOWED_TAGS: [], ALLOWED_ATTR: [] });
  return cleaned.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '').trim();
}

/** Validate suspicious message, email, URL, or offer content prior to scanning. */
export function validateScanInput(raw: string): ValidationResult {
  const sanitized = sanitizeText(raw);
  if (!sanitized) {
    return { valid: false, sanitized: '', error: 'Please paste a message, email, offer, or URL to analyze.' };
  }
  if (sanitized.length < MIN_SCAN_CHARS) {
    return {
      valid: false,
      sanitized,
      error: `Input must be at least ${MIN_SCAN_CHARS} characters for meaningful analysis.`,
    };
  }
  if (sanitized.length > MAX_SCAN_CHARS) {
    return {
      valid: false,
      sanitized: sanitized.slice(0, MAX_SCAN_CHARS),
      error: `Input exceeds the ${MAX_SCAN_CHARS.toLocaleString()} character limit.`,
    };
  }
  return { valid: true, sanitized };
}

/** Validate user follow-up questions sent to the AI Safety Advisor. */
export function validateChatQuery(raw: string): ValidationResult {
  const sanitized = sanitizeText(raw);
  if (!sanitized) {
    return { valid: false, sanitized: '', error: 'Enter a question about this scan to ask the advisor.' };
  }
  if (sanitized.length > MAX_CHAT_CHARS) {
    return {
      valid: false,
      sanitized: sanitized.slice(0, MAX_CHAT_CHARS),
      error: `Question must be under ${MAX_CHAT_CHARS} characters.`,
    };
  }
  return { valid: true, sanitized };
}

/** Validate a user-supplied Gemini API key format without logging or persisting it. */
export function validateApiKey(rawKey: string): ValidationResult {
  const trimmed = rawKey.trim();
  if (!trimmed) {
    return { valid: false, sanitized: '', error: 'API key cannot be empty.' };
  }
  if (trimmed.length < 20 || /[\s\r\n]/.test(trimmed)) {
    return { valid: false, sanitized: '', error: 'Invalid API key format.' };
  }
  return { valid: true, sanitized: trimmed };
}

/** Redact sensitive PII (emails, phones, cards, SSNs, tokens) while preserving domain clues. */
export function scrubPII(text: string): { scrubbed: string; redactionCount: number } {
  let scrubbed = text;
  let redactionCount = 0;

  for (const rule of PII_RULES) {
    scrubbed = scrubbed.replace(rule.pattern, () => {
      redactionCount += 1;
      return rule.replacement;
    });
  }

  return { scrubbed, redactionCount };
}

function toBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

function fromBase64(encoded: string): Uint8Array<ArrayBuffer> {
  const binary = atob(encoded);
  const buffer = new ArrayBuffer(binary.length);
  const bytes = new Uint8Array(buffer);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

/** Generate a non-exportable ephemeral AES-GCM-256 key in memory (no hardcoded secrets). */
export async function generateEphemeralKey(): Promise<CryptoKey> {
  return crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

async function deriveKeyFromPassphrase(passphrase: string, salt: Uint8Array<ArrayBuffer>): Promise<CryptoKey> {
  const keyMaterial = await crypto.subtle.importKey(
    'raw',
    new TextEncoder().encode(passphrase),
    'PBKDF2',
    false,
    ['deriveKey'],
  );
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', salt, iterations: PBKDF2_ITERATIONS, hash: 'SHA-256' },
    keyMaterial,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  );
}

/** Encrypt plaintext with a Web Crypto AES-GCM key and a fresh 96-bit random IV. */
export async function encryptWithKey(plaintext: string, key: CryptoKey): Promise<string> {
  const iv = crypto.getRandomValues(new Uint8Array(new ArrayBuffer(12)));
  const encoded = new TextEncoder().encode(plaintext);
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, encoded),
  );
  return `${toBase64(iv)}:${toBase64(ciphertext)}`;
}

/** Decrypt an `iv:ciphertext` payload produced by `encryptWithKey`. */
export async function decryptWithKey(payload: string, key: CryptoKey): Promise<string> {
  const parts = payload.split(':');
  if (parts.length !== 2) {
    throw new Error('Malformed encrypted payload.');
  }
  const iv = fromBase64(parts[0]);
  const ciphertext = fromBase64(parts[1]);
  const decrypted = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ciphertext);
  return new TextDecoder().decode(decrypted);
}

/**
 * Encrypt plaintext using a user-supplied passphrase with a random 128-bit salt and PBKDF2.
 */
export async function encryptWithPassphrase(plaintext: string, passphrase: string): Promise<string> {
  if (passphrase.trim().length < 8) {
    throw new Error('Passphrase must be at least 8 characters.');
  }
  const salt = crypto.getRandomValues(new Uint8Array(new ArrayBuffer(16)));
  const key = await deriveKeyFromPassphrase(passphrase, salt);
  const encrypted = await encryptWithKey(plaintext, key);
  return `${toBase64(salt)}:${encrypted}`;
}

/** Decrypt a `salt:iv:ciphertext` payload using the user-supplied passphrase. */
export async function decryptWithPassphrase(payload: string, passphrase: string): Promise<string> {
  const parts = payload.split(':');
  if (parts.length !== 3) {
    throw new Error('Malformed passphrase-encrypted payload.');
  }
  const salt = fromBase64(parts[0]);
  const key = await deriveKeyFromPassphrase(passphrase, salt);
  return decryptWithKey(`${parts[1]}:${parts[2]}`, key);
}
