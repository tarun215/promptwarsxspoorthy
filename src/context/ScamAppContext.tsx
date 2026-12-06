import { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react';
import type { ReactNode } from 'react';
import { inspectDomains } from '../services/domainIntelService';
import { analyzeWithGenAI, askSafetyAdvisor, resolveApiKey } from '../services/genaiService';
import {
  encryptWithKey,
  generateEphemeralKey,
  scrubPII,
  validateApiKey,
  validateChatQuery,
  validateScanInput,
} from '../services/security';
import { analyzeTechnicalSignals } from '../services/signalAnalyzer';
import type { ChatMessage, InputChannel, SamplePreset, ScanResult } from '../types/scam';

export type AppTab = 'analyzer' | 'advisor' | 'history';

const SESSION_HISTORY_KEY = 'scamguard_encrypted_history_v1';
const MAX_HISTORY_ITEMS = 15;

interface ScamAppContextValue {
  activeTab: AppTab;
  setActiveTab: (tab: AppTab) => void;
  channel: InputChannel;
  setChannel: (channel: InputChannel) => void;
  rawInput: string;
  setRawInput: (value: string) => void;
  privacyScrub: boolean;
  setPrivacyScrub: (enabled: boolean) => void;
  hasApiKey: boolean;
  usingEnvKey: boolean;
  saveSessionApiKey: (rawKey: string) => { ok: boolean; error?: string };
  clearSessionApiKey: () => void;
  isAnalyzing: boolean;
  isAskingAdvisor: boolean;
  errorMessage: string | null;
  clearError: () => void;
  statusAnnouncement: string;
  currentScan: ScanResult | null;
  history: ScanResult[];
  chatMessages: ChatMessage[];
  runScan: (overrideInput?: string, overrideChannel?: InputChannel) => Promise<void>;
  sendAdvisorQuestion: (rawQuestion: string) => Promise<void>;
  loadSamplePreset: (preset: SamplePreset) => void;
  selectHistoryItem: (id: string) => void;
  clearHistory: () => void;
}

const ScamAppContext = createContext<ScamAppContextValue | undefined>(undefined);

function createId(): string {
  return typeof crypto !== 'undefined' && typeof crypto.randomUUID === 'function'
    ? crypto.randomUUID()
    : `${Date.now()}-${Math.random().toString(36).slice(2, 9)}`;
}

/** Provides centralized, type-safe state and encrypted session history for ScamGuard AI. */
export function ScamAppProvider({ children }: { children: ReactNode }) {
  const [activeTab, setActiveTab] = useState<AppTab>('analyzer');
  const [channel, setChannel] = useState<InputChannel>('message');
  const [rawInput, setRawInput] = useState('');
  const [privacyScrub, setPrivacyScrub] = useState(true);
  const [sessionApiKey, setSessionApiKey] = useState('');
  const [isAnalyzing, setIsAnalyzing] = useState(false);
  const [isAskingAdvisor, setIsAskingAdvisor] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [statusAnnouncement, setStatusAnnouncement] = useState('');
  const [currentScan, setCurrentScan] = useState<ScanResult | null>(null);
  const [history, setHistory] = useState<ScanResult[]>([]);
  const [chatMessages, setChatMessages] = useState<ChatMessage[]>([]);

  // Ephemeral in-memory Web Crypto key; never hardcoded or persisted in plain text.
  const ephemeralKeyRef = useRef<CryptoKey | null>(null);

  useEffect(() => {
    let active = true;
    if (typeof crypto !== 'undefined' && crypto.subtle) {
      generateEphemeralKey()
        .then((key) => {
          if (active) ephemeralKeyRef.current = key;
        })
        .catch(() => {
          // Graceful fallback if Web Crypto is unavailable in restricted environments.
        });
    }
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    const key = ephemeralKeyRef.current;
    if (!key || history.length === 0) return;
    encryptWithKey(JSON.stringify(history), key)
      .then((encrypted) => {
        sessionStorage.setItem(SESSION_HISTORY_KEY, encrypted);
      })
      .catch(() => {
        // Ignore storage quota or serialization issues without disrupting the scan flow.
      });
  }, [history]);

  const envApiKey = resolveApiKey();
  const effectiveApiKey = resolveApiKey(sessionApiKey);
  const hasApiKey = Boolean(effectiveApiKey);
  const usingEnvKey = Boolean(envApiKey) && !sessionApiKey;

  const saveSessionApiKey = useCallback((rawKey: string) => {
    const validation = validateApiKey(rawKey);
    if (!validation.valid) {
      return { ok: false, error: validation.error };
    }
    setSessionApiKey(validation.sanitized);
    setStatusAnnouncement('Gemini API key stored in session memory.');
    return { ok: true };
  }, []);

  const clearSessionApiKey = useCallback(() => {
    setSessionApiKey('');
    setStatusAnnouncement('Session Gemini API key cleared.');
  }, []);

  const clearError = useCallback(() => setErrorMessage(null), []);

  const runScan = useCallback(
    async (overrideInput?: string, overrideChannel?: InputChannel) => {
      const targetChannel = overrideChannel ?? channel;
      const candidate = overrideInput ?? rawInput;
      const validation = validateScanInput(candidate);

      if (!validation.valid) {
        setErrorMessage(validation.error ?? 'Invalid input.');
        setStatusAnnouncement(validation.error ?? 'Validation error.');
        return;
      }

      setErrorMessage(null);
      setIsAnalyzing(true);
      setStatusAnnouncement('Analyzing content for digital scam indicators...');

      const scrubResult = privacyScrub
        ? scrubPII(validation.sanitized)
        : { scrubbed: validation.sanitized, redactionCount: 0 };

      const signalReport = analyzeTechnicalSignals(validation.sanitized);
      const domainIntel = await inspectDomains(signalReport.extractedUrls);
      const activeKey = resolveApiKey(sessionApiKey);

      let aiAssessment = null;
      let aiStatus: ScanResult['aiStatus'] = 'unconfigured';
      let aiError: string | undefined;

      if (activeKey) {
        try {
          aiAssessment = await analyzeWithGenAI({
            content: scrubResult.scrubbed,
            channel: targetChannel,
            signalReport,
            domainIntel,
            apiKey: activeKey,
          });
          aiStatus = 'completed';
        } catch (err) {
          aiStatus = 'error';
          aiError = err instanceof Error ? err.message : 'GenAI request failed.';
        }
      }

      const result: ScanResult = {
        id: createId(),
        timestamp: Date.now(),
        channel: targetChannel,
        inputPreview: validation.sanitized.slice(0, 140),
        scrubbedInput: scrubResult.scrubbed,
        piiRedactedCount: scrubResult.redactionCount,
        signalReport,
        domainIntel,
        aiAssessment,
        aiStatus,
        aiError,
      };

      setCurrentScan(result);
      setHistory((prev) => [result, ...prev].slice(0, MAX_HISTORY_ITEMS));
      setChatMessages([]);
      setIsAnalyzing(false);

      const summaryNote = result.aiAssessment
        ? `Analysis complete: ${result.aiAssessment.category.replace('_', ' ')}, risk score ${result.aiAssessment.riskScore} out of 100.`
        : `Technical signal scan complete: heuristic score ${signalReport.heuristicScore} out of 100. Configure a Gemini API key for full AI reasoning.`;
      setStatusAnnouncement(summaryNote);
    },
    [channel, privacyScrub, rawInput, sessionApiKey],
  );

  const sendAdvisorQuestion = useCallback(
    async (rawQuestion: string) => {
      if (!currentScan) {
        setErrorMessage('Run a scam scan first before asking the Safety Advisor.');
        return;
      }

      const validation = validateChatQuery(rawQuestion);
      if (!validation.valid) {
        setErrorMessage(validation.error ?? 'Invalid question.');
        return;
      }

      const activeKey = resolveApiKey(sessionApiKey);
      if (!activeKey) {
        setErrorMessage('A Gemini API key is required to chat with the AI Safety Advisor.');
        return;
      }

      setErrorMessage(null);
      const userMsg: ChatMessage = {
        id: createId(),
        role: 'user',
        content: validation.sanitized,
        timestamp: Date.now(),
      };

      setChatMessages((prev) => [...prev, userMsg]);
      setIsAskingAdvisor(true);
      setStatusAnnouncement('Safety Advisor is generating guidance...');

      try {
        const reply = await askSafetyAdvisor({
          question: validation.sanitized,
          content: currentScan.scrubbedInput,
          signalReport: currentScan.signalReport,
          assessment: currentScan.aiAssessment,
          history: chatMessages,
          apiKey: activeKey,
        });

        const assistantMsg: ChatMessage = {
          id: createId(),
          role: 'assistant',
          content: reply,
          timestamp: Date.now(),
        };
        setChatMessages((prev) => [...prev, assistantMsg]);
        setStatusAnnouncement('Safety Advisor responded.');
      } catch (err) {
        const msg = err instanceof Error ? err.message : 'Unable to reach Gemini Safety Advisor.';
        setErrorMessage(msg);
        setStatusAnnouncement(msg);
      } finally {
        setIsAskingAdvisor(false);
      }
    },
    [chatMessages, currentScan, sessionApiKey],
  );

  const loadSamplePreset = useCallback((preset: SamplePreset) => {
    setChannel(preset.channel);
    setRawInput(preset.content);
    setErrorMessage(null);
    setActiveTab('analyzer');
    setStatusAnnouncement(`Loaded sample ${preset.label} into analyzer input.`);
  }, []);

  const selectHistoryItem = useCallback(
    (id: string) => {
      const found = history.find((item) => item.id === id);
      if (!found) return;
      setCurrentScan(found);
      setChatMessages([]);
      setActiveTab('analyzer');
      setStatusAnnouncement('Loaded previous scan report.');
    },
    [history],
  );

  const clearHistory = useCallback(() => {
    setHistory([]);
    sessionStorage.removeItem(SESSION_HISTORY_KEY);
    setStatusAnnouncement('Cleared session scan history.');
  }, []);

  return (
    <ScamAppContext.Provider
      value={{
        activeTab,
        setActiveTab,
        channel,
        setChannel,
        rawInput,
        setRawInput,
        privacyScrub,
        setPrivacyScrub,
        hasApiKey,
        usingEnvKey,
        saveSessionApiKey,
        clearSessionApiKey,
        isAnalyzing,
        isAskingAdvisor,
        errorMessage,
        clearError,
        statusAnnouncement,
        currentScan,
        history,
        chatMessages,
        runScan,
        sendAdvisorQuestion,
        loadSamplePreset,
        selectHistoryItem,
        clearHistory,
      }}
    >
      {children}
    </ScamAppContext.Provider>
  );
}

/** Hook for consuming ScamAppContext with strict runtime provider verification. */
export function useScamApp(): ScamAppContextValue {
  const ctx = useContext(ScamAppContext);
  if (!ctx) {
    throw new Error('useScamApp must be used inside a ScamAppProvider.');
  }
  return ctx;
}
