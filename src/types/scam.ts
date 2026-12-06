/** Supported input channels for digital scam inspection. */
export type InputChannel =
  | 'message'
  | 'email'
  | 'website'
  | 'offer'
  | 'social_engineering';

/** Normalized scam classification categories returned by analysis. */
export type ScamCategory =
  | 'phishing'
  | 'fraudulent_website'
  | 'fake_offer'
  | 'suspicious_email'
  | 'social_engineering'
  | 'safe';

/** Severity rating used across signals, indicators, and overall verdicts. */
export type RiskLevel = 'critical' | 'high' | 'medium' | 'low';

/** Individual risk factor explaining why submitted content appears unsafe. */
export interface ScamIndicator {
  title: string;
  detail: string;
  excerpt?: string;
  severity: RiskLevel;
}

/** Deterministic technical indicator extracted prior to GenAI evaluation. */
export interface TechnicalSignal {
  id: string;
  label: string;
  detail: string;
  weight: number;
}

/** Output of the deterministic technical signal and vector similarity analyzer. */
export interface SignalReport {
  heuristicScore: number;
  vectorMatchCategory: ScamCategory;
  vectorSimilarity: number;
  extractedUrls: string[];
  signals: TechnicalSignal[];
}

/** Live public DNS (Cloudflare DoH) and RDAP registration intelligence for a domain. */
export interface DomainIntel {
  domain: string;
  dnsStatus: 'resolved' | 'nxdomain' | 'error';
  hasMxRecord: boolean;
  hasSpfRecord: boolean;
  registeredAt?: string;
  ageDays?: number;
  registrar?: string;
  riskNotes: string[];
}

/** Structured GenAI verdict produced via Gemini structured output. */
export interface AiAssessment {
  category: ScamCategory;
  riskScore: number;
  riskLevel: RiskLevel;
  confidence: number;
  summary: string;
  whyRisky: ScamIndicator[];
  safeActions: string[];
  model: string;
}

/** Combined scan record uniting deterministic signals and GenAI assessment. */
export interface ScanResult {
  id: string;
  timestamp: number;
  channel: InputChannel;
  inputPreview: string;
  scrubbedInput: string;
  piiRedactedCount: number;
  signalReport: SignalReport;
  domainIntel: DomainIntel[];
  aiAssessment: AiAssessment | null;
  aiStatus: 'completed' | 'unconfigured' | 'error';
  aiError?: string;
}

/** Message exchanged in the AI Safety Advisor chat panel. */
export interface ChatMessage {
  id: string;
  role: 'user' | 'assistant';
  content: string;
  timestamp: number;
}

/** Result returned by strict input validation helpers. */
export interface ValidationResult {
  valid: boolean;
  sanitized: string;
  error?: string;
}

/** Sample input preset used solely as test input (never pre-canned output). */
export interface SamplePreset {
  id: string;
  label: string;
  channel: InputChannel;
  content: string;
}
