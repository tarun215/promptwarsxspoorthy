import type { FormEvent } from 'react';
import { Loader2, SearchCheck, Sparkles, Trash2 } from 'lucide-react';
import { useScamApp } from '../context/ScamAppContext';
import type { InputChannel, SamplePreset } from '../types/scam';

const CHANNEL_OPTIONS: ReadonlyArray<{ value: InputChannel; label: string }> = [
  { value: 'message', label: 'SMS / Chat Message' },
  { value: 'email', label: 'Suspicious Email' },
  { value: 'website', label: 'Website / URL' },
  { value: 'offer', label: 'Fake Offer / Prize' },
  { value: 'social_engineering', label: 'Social Engineering' },
];

const SAMPLE_PRESETS: readonly SamplePreset[] = [
  {
    id: 'phishing-sms',
    label: 'Phishing SMS',
    channel: 'message',
    content:
      'URGENT: Your bank account has been restricted due to unusual login. Verify your account within 24 hours at http://paypa1-secure-verify.xyz/login or lose access.',
  },
  {
    id: 'fake-offer',
    label: 'Fake Prize Offer',
    channel: 'offer',
    content:
      'Congratulations! You have won an unclaimed $1,500 Amazon gift card reward. Pay a small $4.99 customs fee via wire transfer to claim 100% free today: https://claim-bonus-now.top',
  },
  {
    id: 'ceo-fraud',
    label: 'Executive Impersonation',
    channel: 'social_engineering',
    content:
      'Hi, this is the CEO. I am in a confidential board meeting and need an urgent favor. Please buy 5 Apple gift cards immediately and send the codes on WhatsApp. Do not call or share this with anyone.',
  },
  {
    id: 'safe-notice',
    label: 'Benign Notice',
    channel: 'email',
    content:
      'Hi team, attached is tomorrow morning meeting agenda for the Q3 documentation review. Let me know if you need to adjust the calendar invite.',
  },
];

/** Input workbench for submitting suspicious messages, emails, URLs, or offers. */
export function ScamInputPanel() {
  const {
    channel,
    setChannel,
    rawInput,
    setRawInput,
    isAnalyzing,
    runScan,
    loadSamplePreset,
    hasApiKey,
  } = useScamApp();

  const handleSubmit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    void runScan();
  };

  return (
    <section
      aria-labelledby="input-heading"
      className="rounded-2xl border border-slate-800 bg-slate-900/80 p-5 shadow-lg"
    >
      <div className="mb-4 flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 id="input-heading" className="text-base font-semibold text-white">
            Inspect Suspicious Content
          </h2>
          <p className="text-xs text-slate-300">
            Paste a text message, email body, suspicious link, job/prize offer, or social-engineering prompt.
          </p>
        </div>

        <div className="flex items-center gap-2">
          <label htmlFor="channel-select" className="text-xs font-medium text-slate-300">
            Channel
          </label>
          <select
            id="channel-select"
            aria-label="Select content channel type"
            value={channel}
            onChange={(e) => setChannel(e.target.value as InputChannel)}
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-sm text-slate-100"
          >
            {CHANNEL_OPTIONS.map((opt) => (
              <option key={opt.value} value={opt.value}>
                {opt.label}
              </option>
            ))}
          </select>
        </div>
      </div>

      <form onSubmit={handleSubmit} className="space-y-4">
        <div>
          <label htmlFor="scam-content-input" className="sr-only">
            Suspicious message, email, offer, or URL
          </label>
          <textarea
            id="scam-content-input"
            aria-label="Suspicious message, email, offer, or URL"
            aria-describedby="input-guidance"
            rows={6}
            value={rawInput}
            onChange={(e) => setRawInput(e.target.value)}
            placeholder="Paste suspicious email, SMS, URL (e.g., https://...), or chat message here..."
            className="w-full rounded-xl border border-slate-700 bg-slate-950 p-3.5 text-sm text-slate-100 placeholder:text-slate-500"
          />
          <div id="input-guidance" className="mt-1.5 flex items-center justify-between text-xs text-slate-400">
            <span>
              {hasApiKey
                ? 'Gemini GenAI + deterministic URL/signal inspection enabled.'
                : 'No Gemini API key set: deterministic signal scan runs locally; add a key for GenAI reasoning.'}
            </span>
            <span>{rawInput.length.toLocaleString()} / 15,000 chars</span>
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label="Load sample test inputs">
            <span className="mr-1 text-xs font-medium text-slate-400">Test inputs:</span>
            {SAMPLE_PRESETS.map((preset) => (
              <button
                key={preset.id}
                type="button"
                onClick={() => loadSamplePreset(preset)}
                className="rounded-md border border-slate-700 bg-slate-800/80 px-2.5 py-1 text-xs text-slate-200 transition hover:border-sky-500/50 hover:text-white"
              >
                {preset.label}
              </button>
            ))}
          </div>

          <div className="flex items-center gap-2">
            {rawInput && (
              <button
                type="button"
                onClick={() => setRawInput('')}
                aria-label="Clear input text"
                className="flex items-center gap-1 rounded-lg border border-slate-700 px-3 py-2 text-xs font-medium text-slate-300 hover:bg-slate-800"
              >
                <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                Clear
              </button>
            )}

            <button
              type="submit"
              disabled={isAnalyzing}
              aria-busy={isAnalyzing}
              className="flex items-center gap-2 rounded-lg bg-sky-600 px-4 py-2 text-sm font-semibold text-white transition hover:bg-sky-500 disabled:cursor-not-allowed disabled:opacity-60"
            >
              {isAnalyzing ? (
                <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
              ) : hasApiKey ? (
                <Sparkles className="h-4 w-4" aria-hidden="true" />
              ) : (
                <SearchCheck className="h-4 w-4" aria-hidden="true" />
              )}
              <span>{isAnalyzing ? 'Analyzing...' : 'Assess Scam Risk'}</span>
            </button>
          </div>
        </div>
      </form>
    </section>
  );
}
