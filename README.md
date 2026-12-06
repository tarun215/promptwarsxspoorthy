# ScamGuard AI

AI-powered digital scam identification, risk explanation, and actionable safety guidance for phishing messages, fraudulent websites, fake offers, suspicious emails, and social-engineering attempts.

## Architecture

- **Real GenAI Integration (`@google/genai`) (`src/services/genaiService.ts`)**: Uses the official `@google/genai` SDK (`GoogleGenAI`) with structured JSON schemas (`responseSchema`) to evaluate submitted content, quote risky excerpts, and generate tailored safety guidance plus interactive follow-up Q&A (`askSafetyAdvisor`). Results are validated at runtime and cached in an LRU cache.
- **Free Live Domain Intelligence (`src/services/domainIntelService.ts`)**: Zero-key, CORS-native integration with **Cloudflare DNS-over-HTTPS (`cloudflare-dns.com`)** and **RDAP (`rdap.org`)** to inspect `A`, `MX`, and `TXT` (SPF) records, detect `NXDOMAIN` spoofed domains, and calculate domain registration age—feeding real live evidence into both the UI and Gemini prompts.
- **Deterministic Signal Inspection (`src/services/signalAnalyzer.ts`)**: Extracts URLs, flags IP hosts, punycode/IDN homoglyphs, high-abuse TLDs, and lookalike brand domains, applies a table-driven rule engine, and computes `Float32Array` cosine similarity against scam archetype vectors. Clearly separated from GenAI output—never presented as AI.
- **Security & Privacy (`src/services/security.ts`)**:
  - Zero hardcoded secrets or passphrases; Gemini API keys are read from `VITE_GEMINI_API_KEY` or kept strictly in React session memory.
  - Automatic PII scrubbing (emails, phones, payment cards, SSNs, tokens) before GenAI submission.
  - `DOMPurify` XSS sanitization and strict input validation.
  - Ephemeral Web Crypto `AES-GCM` keys (`crypto.subtle.generateKey`) for encrypted `sessionStorage` scan history, plus PBKDF2 (`100,000` iterations, random 128-bit salt) passphrase helpers.
- **Accessibility & Performance (`src/App.tsx`, `src/components/*`)**: Semantic landmarks (`banner`, `main`, `tabpanel`), skip-to-content link, keyboard `tablist` navigation, `aria-live` status announcements, `React.lazy` code splitting, and strict TypeScript (`strict: true`, zero `any`).

## Setup

```bash
npm install
cp .env.example .env.local
# Add VITE_GEMINI_API_KEY=your_key to .env.local (optional: can also enter in UI for session memory)
npm run dev
```

## Verification

```bash
npm run typecheck
npm test
npm run build
```
