import type { KeyboardEvent } from 'react';
import { History, KeyRound, Lock, MessageSquareWarning, ShieldCheck } from 'lucide-react';
import { useScamApp } from '../context/ScamAppContext';
import type { AppTab } from '../context/ScamAppContext';

interface HeaderProps {
  onOpenKeyModal: () => void;
}

const TABS: ReadonlyArray<{ id: AppTab; label: string }> = [
  { id: 'analyzer', label: 'Scam Analyzer' },
  { id: 'advisor', label: 'Safety Advisor' },
  { id: 'history', label: 'Session History' },
];

/** Top navigation banner with accessible tablist keyboard support and API key status. */
export function Header({ onOpenKeyModal }: HeaderProps) {
  const { activeTab, setActiveTab, hasApiKey, privacyScrub, setPrivacyScrub, history } = useScamApp();

  const handleTabKeyDown = (event: KeyboardEvent<HTMLButtonElement>, index: number) => {
    if (event.key !== 'ArrowRight' && event.key !== 'ArrowLeft') return;
    event.preventDefault();
    const delta = event.key === 'ArrowRight' ? 1 : -1;
    const nextIndex = (index + delta + TABS.length) % TABS.length;
    setActiveTab(TABS[nextIndex].id);
  };

  return (
    <header
      role="banner"
      className="border-b border-slate-800 bg-slate-900/90 backdrop-blur"
    >
      <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-4 px-4 py-4">
        <div className="flex items-center gap-3">
          <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-sky-500/15 text-sky-400 ring-1 ring-sky-500/30">
            <ShieldCheck className="h-6 w-6" aria-hidden="true" />
          </div>
          <div>
            <h1 className="text-lg font-bold tracking-tight text-white">ScamGuard AI</h1>
            <p className="text-xs text-slate-300">
              GenAI Threat Assessment &amp; Actionable Decision Support
            </p>
          </div>
        </div>

        <nav aria-label="Primary sections">
          <div role="tablist" aria-label="Application views" className="flex items-center gap-1 rounded-lg bg-slate-950 p-1 ring-1 ring-slate-800">
            {TABS.map((tab, idx) => {
              const selected = activeTab === tab.id;
              return (
                <button
                  key={tab.id}
                  id={`tab-${tab.id}`}
                  type="button"
                  role="tab"
                  aria-selected={selected}
                  aria-controls={`panel-${tab.id}`}
                  tabIndex={selected ? 0 : -1}
                  onClick={() => setActiveTab(tab.id)}
                  onKeyDown={(e) => handleTabKeyDown(e, idx)}
                  className={`flex items-center gap-1.5 rounded-md px-3 py-1.5 text-sm font-medium transition ${
                    selected
                      ? 'bg-sky-600 text-white shadow-sm'
                      : 'text-slate-300 hover:bg-slate-800 hover:text-white'
                  }`}
                >
                  {tab.id === 'analyzer' && <ShieldCheck className="h-4 w-4" aria-hidden="true" />}
                  {tab.id === 'advisor' && <MessageSquareWarning className="h-4 w-4" aria-hidden="true" />}
                  {tab.id === 'history' && <History className="h-4 w-4" aria-hidden="true" />}
                  <span>{tab.label}</span>
                  {tab.id === 'history' && history.length > 0 && (
                    <span className="rounded-full bg-slate-800 px-1.5 py-0.5 text-xs text-slate-200">
                      {history.length}
                    </span>
                  )}
                </button>
              );
            })}
          </div>
        </nav>

        <div className="flex items-center gap-2">
          <button
            type="button"
            role="switch"
            aria-checked={privacyScrub}
            aria-label="Toggle automatic PII scrubbing before AI analysis"
            onClick={() => setPrivacyScrub(!privacyScrub)}
            className={`flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-medium transition ${
              privacyScrub
                ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300'
                : 'border-slate-700 bg-slate-800 text-slate-300'
            }`}
          >
            <Lock className="h-3.5 w-3.5" aria-hidden="true" />
            <span>PII Scrub: {privacyScrub ? 'On' : 'Off'}</span>
          </button>

          <button
            type="button"
            onClick={onOpenKeyModal}
            aria-label={hasApiKey ? 'Manage Gemini API key (configured)' : 'Configure Gemini API key'}
            className={`flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-medium transition ${
              hasApiKey
                ? 'border-sky-500/40 bg-sky-500/10 text-sky-300 hover:bg-sky-500/20'
                : 'border-amber-500/40 bg-amber-500/15 text-amber-200 hover:bg-amber-500/25'
            }`}
          >
            <KeyRound className="h-3.5 w-3.5" aria-hidden="true" />
            <span>{hasApiKey ? 'Gemini Ready' : 'Set API Key'}</span>
          </button>
        </div>
      </div>
    </header>
  );
}
