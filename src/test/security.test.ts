import { describe, expect, it } from 'vitest';
import {
  decryptWithKey,
  decryptWithPassphrase,
  encryptWithKey,
  encryptWithPassphrase,
  generateEphemeralKey,
  sanitizeText,
  scrubPII,
  validateApiKey,
  validateChatQuery,
  validateScanInput,
} from '../services/security';

describe('security utilities', () => {
  it('strips dangerous HTML/XSS payloads via DOMPurify', () => {
    const dirty = '<img src=x onerror="alert(1)"><script>evil()</script>Click here now';
    expect(sanitizeText(dirty)).toBe('Click here now');
  });

  it('validates scan inputs, chat queries, and API keys strictly', () => {
    expect(validateScanInput('   ').valid).toBe(false);
    expect(validateScanInput('short').valid).toBe(false);
    expect(validateScanInput('Urgent: verify your account immediately').valid).toBe(true);
    expect(validateScanInput('a'.repeat(16000)).valid).toBe(false);

    expect(validateChatQuery('').valid).toBe(false);
    expect(validateChatQuery('Should I change my password?').valid).toBe(true);

    expect(validateApiKey('short').valid).toBe(false);
    expect(validateApiKey('AIzaSyA12345678901234567890').valid).toBe(true);
  });

  it('redacts emails, phones, SSNs, payment cards, and tokens', () => {
    const raw = 'Contact alice@example.com or 415-555-0199, SSN 123-45-6789, card 4111 2222 3333 4444';
    const { scrubbed, redactionCount } = scrubPII(raw);

    expect(redactionCount).toBe(4);
    expect(scrubbed).not.toContain('alice@example.com');
    expect(scrubbed).not.toContain('415-555-0199');
    expect(scrubbed).not.toContain('123-45-6789');
    expect(scrubbed).not.toContain('4111 2222 3333 4444');
  });

  it('encrypts and decrypts payloads using ephemeral Web Crypto AES-GCM keys', async () => {
    const key = await generateEphemeralKey();
    const secret = JSON.stringify({ risk: 'high', id: 'scan-1' });
    const encrypted = await encryptWithKey(secret, key);

    expect(encrypted).not.toContain('scan-1');
    const decrypted = await decryptWithKey(encrypted, key);
    expect(decrypted).toBe(secret);

    const wrongKey = await generateEphemeralKey();
    await expect(decryptWithKey(encrypted, wrongKey)).rejects.toThrow();
  });

  it('encrypts and decrypts using user-supplied passphrase with random salt and PBKDF2', async () => {
    const payload = 'Sensitive scam analysis transcript';
    const c1 = await encryptWithPassphrase(payload, 'user-secret-phrase-99');
    const c2 = await encryptWithPassphrase(payload, 'user-secret-phrase-99');

    expect(c1).not.toBe(c2);
    expect(await decryptWithPassphrase(c1, 'user-secret-phrase-99')).toBe(payload);
    await expect(decryptWithPassphrase(c1, 'wrong-passphrase-00')).rejects.toThrow();
  });
});
