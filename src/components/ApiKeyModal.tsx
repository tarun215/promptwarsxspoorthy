import { useEffect, useState } from 'react';
import type { FormEvent } from 'react';
import { KeyRound, X } from 'lucide-react';
import { useScamApp } from '../context/ScamAppContext';

interface ApiKeyModalProps {
  isOpen: boolean;
  onClose: () => void;
}

/** Accessible dialog for entering a session-only Gemini API key (never hardcoded or persisted). */
export default function ApiKeyModal({ isOpen, onClose }: ApiKeyModalProps) {
  const { hasApiKey, usingEnvKey, saveSessionApiKey, clearSessionApiKey } = useScamApp();
  const [keyInput, setKeyInput] = useState('');
  const [validationError, setValidationError] = useState<string | null>(null);

  useEffect(() => {
    if (!isOpen) return;
    const onKeyDown = (event: globalThis.KeyboardEvent) => {
      if (event.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [isOpen, onClose]);

  if (!isOpen) return null;

  const handleSave = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const res = saveSessionApiKey(keyInput);
    if (!res.ok) {
      setValidationError(res.error ?? 'Invalid API key.');
      return;
    }
    setKeyInput('');
    setValidationError(null);
    onClose();
  };

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-labelledby="api-key-dialog-title"
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/80 p-4 backdrop-blur-sm"
    >
      <div className="w-full max-w-md rounded-2xl border border-slate-800 bg-slate-900 p-5 shadow-2xl">
        <div className="mb-3 flex items-center justify-between">
          <div className="flex items-center gap-2">
            <KeyRound className="h-5 w-5 text-sky-400" aria-hidden="true" />
            <h2 id="api-key-dialog-title" className="text-base font-semibold text-white">
              Gemini API Configuration
            </h2>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close API key dialog"
            className="rounded-lg p-1 text-slate-400 hover:bg-slate-800 hover:text-white"
          >
            <X className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>

        <p className="text-xs leading-relaxed text-slate-300">
          {usingEnvKey
            ? 'An environment key (VITE_GEMINI_API_KEY) is active. Entering a key below overrides it in memory for this session only.'
            : 'Enter your Google Gemini API key to enable live GenAI scam reasoning. Keys stay strictly in React memory and are never written to disk.'}
        </p>

        <form onSubmit={handleSave} className="mt-4 space-y-3">
          <div>
            <label htmlFor="gemini-key-input" className="mb-1 block text-xs font-medium text-slate-200">
              Gemini API Key
            </label>
            <input
              id="gemini-key-input"
              type="password"
              autoComplete="off"
              value={keyInput}
              onChange={(e) => setKeyInput(e.target.value)}
              placeholder="AIza..."
              className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-white placeholder:text-slate-500"
            />
            {validationError && (
              <p role="alert" className="mt-1 text-xs text-rose-300">
                {validationError}
              </p>
            )}
          </div>

          <div className="flex items-center justify-between gap-2 pt-1">
            {hasApiKey && !usingEnvKey ? (
              <button
                type="button"
                onClick={() => {
                  clearSessionApiKey();
                  onClose();
                }}
                className="rounded-lg border border-rose-500/40 px-3 py-1.5 text-xs font-medium text-rose-200 hover:bg-rose-500/15"
              >
                Clear Session Key
              </button>
            ) : (
              <span />
            )}
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={onClose}
                className="rounded-lg border border-slate-700 px-3 py-1.5 text-xs font-medium text-slate-300 hover:bg-slate-800"
              >
                Cancel
              </button>
              <button
                type="submit"
                className="rounded-lg bg-sky-600 px-4 py-1.5 text-xs font-semibold text-white hover:bg-sky-500"
              >
                Save in Memory
              </button>
            </div>
          </div>
        </form>
      </div>
    </div>
  );
}
