import { Clock, Trash2 } from 'lucide-react';
import { useScamApp } from '../context/ScamAppContext';

/** Lazy-loaded encrypted session scan history viewer. */
export default function ScanHistory() {
  const { history, selectHistoryItem, clearHistory } = useScamApp();

  return (
    <section
      aria-labelledby="history-heading"
      className="rounded-2xl border border-slate-800 bg-slate-900/85 p-5 shadow-lg"
    >
      <div className="mb-4 flex items-center justify-between gap-2 border-b border-slate-800 pb-3">
        <div>
          <h2 id="history-heading" className="text-base font-semibold text-white">
            Encrypted Session History
          </h2>
          <p className="text-xs text-slate-300">
            Stored in session memory and encrypted with an ephemeral Web Crypto AES-GCM key.
          </p>
        </div>

        {history.length > 0 && (
          <button
            type="button"
            onClick={clearHistory}
            aria-label="Clear all session scan history"
            className="flex items-center gap-1.5 rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-1.5 text-xs font-medium text-rose-200 hover:bg-rose-500/20"
          >
            <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
            Clear All
          </button>
        )}
      </div>

      {history.length === 0 ? (
        <div className="py-8 text-center">
          <Clock className="mx-auto mb-2 h-8 w-8 text-slate-500" aria-hidden="true" />
          <p className="text-sm text-slate-400">No scans recorded in this session yet.</p>
        </div>
      ) : (
        <ul className="space-y-2.5">
          {history.map((item) => {
            const score = item.aiAssessment
              ? item.aiAssessment.riskScore
              : item.signalReport.heuristicScore;
            const category = item.aiAssessment
              ? item.aiAssessment.category
              : item.signalReport.vectorMatchCategory;

            return (
              <li key={item.id}>
                <button
                  type="button"
                  onClick={() => selectHistoryItem(item.id)}
                  className="flex w-full items-center justify-between gap-4 rounded-xl border border-slate-800 bg-slate-950/70 p-3.5 text-left transition hover:border-sky-500/50"
                >
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center gap-2 text-xs text-slate-400">
                      <span className="uppercase text-sky-300">{item.channel.replace('_', ' ')}</span>
                      <span>&bull;</span>
                      <span>{new Date(item.timestamp).toLocaleTimeString()}</span>
                    </div>
                    <p className="mt-1 truncate text-sm text-slate-100">{item.inputPreview}</p>
                  </div>
                  <div className="shrink-0 text-right">
                    <span className="block text-sm font-bold text-white">{score}/100</span>
                    <span className="text-xs text-slate-400">{category.replace('_', ' ')}</span>
                  </div>
                </button>
              </li>
            );
          })}
        </ul>
      )}
    </section>
  );
}
