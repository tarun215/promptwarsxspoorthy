import { lazy, Suspense, useState } from 'react';
import { AlertCircle, X } from 'lucide-react';
import { AssessmentReport } from './components/AssessmentReport';
import { Header } from './components/Header';
import { ScamInputPanel } from './components/ScamInputPanel';
import { ScamAppProvider, useScamApp } from './context/ScamAppContext';

const SafetyAdvisor = lazy(() => import('./components/SafetyAdvisor'));
const ScanHistory = lazy(() => import('./components/ScanHistory'));
const ApiKeyModal = lazy(() => import('./components/ApiKeyModal'));

function AppShell() {
  const { activeTab, errorMessage, clearError, statusAnnouncement } = useScamApp();
  const [keyModalOpen, setKeyModalOpen] = useState(false);

  return (
    <div className="flex min-h-screen flex-col bg-slate-950 text-slate-100">
      <a
        href="#main-content"
        className="sr-only focus:not-sr-only focus:fixed focus:left-4 focus:top-4 focus:z-50 focus:rounded-lg focus:bg-sky-600 focus:px-4 focus:py-2 focus:text-sm focus:font-semibold focus:text-white"
      >
        Skip to main content
      </a>

      <Header onOpenKeyModal={() => setKeyModalOpen(true)} />

      <div className="sr-only" aria-live="polite" aria-atomic="true">
        {statusAnnouncement}
      </div>

      <main id="main-content" role="main" className="mx-auto w-full max-w-6xl flex-1 space-y-6 px-4 py-6">
        {errorMessage && (
          <div
            role="alert"
            className="flex items-center justify-between gap-3 rounded-xl border border-rose-500/40 bg-rose-500/15 px-4 py-3 text-sm text-rose-100"
          >
            <div className="flex items-center gap-2">
              <AlertCircle className="h-4 w-4 shrink-0 text-rose-300" aria-hidden="true" />
              <span>{errorMessage}</span>
            </div>
            <button
              type="button"
              onClick={clearError}
              aria-label="Dismiss error message"
              className="rounded p-1 text-rose-200 hover:bg-rose-500/20"
            >
              <X className="h-4 w-4" aria-hidden="true" />
            </button>
          </div>
        )}

        <div
          id="panel-analyzer"
          role="tabpanel"
          aria-labelledby="tab-analyzer"
          hidden={activeTab !== 'analyzer'}
          className="space-y-6"
        >
          {activeTab === 'analyzer' && (
            <>
              <ScamInputPanel />
              <AssessmentReport />
            </>
          )}
        </div>

        <Suspense fallback={<div className="p-6 text-sm text-slate-400">Loading view...</div>}>
          <div
            id="panel-advisor"
            role="tabpanel"
            aria-labelledby="tab-advisor"
            hidden={activeTab !== 'advisor'}
          >
            {activeTab === 'advisor' && <SafetyAdvisor />}
          </div>

          <div
            id="panel-history"
            role="tabpanel"
            aria-labelledby="tab-history"
            hidden={activeTab !== 'history'}
          >
            {activeTab === 'history' && <ScanHistory />}
          </div>

          <ApiKeyModal isOpen={keyModalOpen} onClose={() => setKeyModalOpen(false)} />
        </Suspense>
      </main>

      <footer className="border-t border-slate-800/80 bg-slate-900/50 py-4 text-center text-xs text-slate-400">
        ScamGuard AI &bull; Advisory risk guidance only — always verify financial or account requests through official channels.
      </footer>
    </div>
  );
}

/** Root application component wrapped in ScamAppProvider. */
export default function App() {
  return (
    <ScamAppProvider>
      <AppShell />
    </ScamAppProvider>
  );
}
