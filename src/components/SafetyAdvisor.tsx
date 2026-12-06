import { useState } from 'react';
import type { FormEvent } from 'react';
import { Loader2, Send, ShieldQuestion } from 'lucide-react';
import { useScamApp } from '../context/ScamAppContext';

const QUICK_PROMPTS = [
  'Already clicked the link—what should I do right now?',
  'How can I independently verify if this sender is real?',
  'What personal info is most at risk here?',
];

/** Lazy-loaded interactive GenAI Safety Advisor grounded in the active scan. */
export default function SafetyAdvisor() {
  const { currentScan, chatMessages, isAskingAdvisor, sendAdvisorQuestion, hasApiKey } = useScamApp();
  const [question, setQuestion] = useState('');

  const handleSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!question.trim()) return;
    const text = question;
    setQuestion('');
    void sendAdvisorQuestion(text);
  };

  if (!currentScan) {
    return (
      <section aria-label="Safety Advisor empty state" className="rounded-2xl border border-slate-800 bg-slate-900/70 p-8 text-center">
        <ShieldQuestion className="mx-auto mb-3 h-10 w-10 text-slate-500" aria-hidden="true" />
        <h2 className="text-base font-semibold text-white">Scan Content First</h2>
        <p className="mt-1 text-sm text-slate-400">
          Analyze a suspicious message, email, or website in the Scam Analyzer tab to start a guided conversation.
        </p>
      </section>
    );
  }

  return (
    <section
      aria-labelledby="advisor-heading"
      className="flex flex-col rounded-2xl border border-slate-800 bg-slate-900/85 p-5 shadow-lg"
    >
      <div className="mb-4 border-b border-slate-800 pb-3">
        <h2 id="advisor-heading" className="text-base font-semibold text-white">
          AI Safety Advisor
        </h2>
        <p className="text-xs text-slate-300">
          Ask tailored follow-up questions about recovery steps, sender verification, or safe responses.
        </p>
      </div>

      <div
        role="log"
        aria-live="polite"
        aria-label="Safety Advisor conversation"
        className="mb-4 max-h-96 min-h-[220px] space-y-3 overflow-y-auto rounded-xl border border-slate-800 bg-slate-950/70 p-4"
      >
        {chatMessages.length === 0 ? (
          <div className="space-y-3">
            <p className="text-xs text-slate-400">
              Suggested questions based on your current scan:
            </p>
            <div className="flex flex-wrap gap-2">
              {QUICK_PROMPTS.map((prompt) => (
                <button
                  key={prompt}
                  type="button"
                  disabled={!hasApiKey || isAskingAdvisor}
                  onClick={() => void sendAdvisorQuestion(prompt)}
                  className="rounded-lg border border-slate-700 bg-slate-800/80 px-3 py-1.5 text-left text-xs text-slate-200 transition hover:border-sky-500/50 hover:text-white disabled:opacity-50"
                >
                  {prompt}
                </button>
              ))}
            </div>
          </div>
        ) : (
          chatMessages.map((msg) => (
            <div
              key={msg.id}
              className={`rounded-xl p-3 text-sm leading-relaxed ${
                msg.role === 'user'
                  ? 'ml-auto max-w-[85%] bg-sky-600/20 text-sky-100 ring-1 ring-sky-500/30'
                  : 'mr-auto max-w-[90%] bg-slate-900 text-slate-200 ring-1 ring-slate-800'
              }`}
            >
              <span className="mb-1 block text-[11px] font-semibold uppercase tracking-wide text-slate-400">
                {msg.role === 'user' ? 'You' : 'ScamGuard Advisor'}
              </span>
              <p className="whitespace-pre-wrap">{msg.content}</p>
            </div>
          ))
        )}
      </div>

      <form onSubmit={handleSubmit} className="flex gap-2">
        <label htmlFor="advisor-input" className="sr-only">
          Ask the Safety Advisor a question
        </label>
        <input
          id="advisor-input"
          type="text"
          value={question}
          onChange={(e) => setQuestion(e.target.value)}
          disabled={!hasApiKey || isAskingAdvisor}
          placeholder={
            hasApiKey
              ? 'Ask how to verify this or protect your account...'
              : 'Configure a Gemini API key to chat with the advisor'
          }
          className="flex-1 rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-sm text-slate-100 placeholder:text-slate-500 disabled:opacity-60"
        />
        <button
          type="submit"
          disabled={!hasApiKey || isAskingAdvisor}
          aria-label="Send question to Safety Advisor"
          className="flex items-center gap-1.5 rounded-lg bg-sky-600 px-4 py-2 text-sm font-semibold text-white hover:bg-sky-500 disabled:cursor-not-allowed disabled:opacity-60"
        >
          {isAskingAdvisor ? (
            <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
          ) : (
            <Send className="h-4 w-4" aria-hidden="true" />
          )}
          <span>Ask</span>
        </button>
      </form>
    </section>
  );
}
