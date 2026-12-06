import { AlertTriangle, CheckCircle2, Globe, Info, Link2, ShieldAlert } from 'lucide-react';
import { useScamApp } from '../context/ScamAppContext';
import type { RiskLevel, ScamCategory } from '../types/scam';

const RISK_STYLES: Record<RiskLevel, { badge: string; bar: string; label: string }> = {
  critical: { badge: 'bg-rose-500/20 text-rose-200 ring-rose-500/40', bar: 'bg-rose-500', label: 'Critical Risk' },
  high: { badge: 'bg-orange-500/20 text-orange-200 ring-orange-500/40', bar: 'bg-orange-500', label: 'High Risk' },
  medium: { badge: 'bg-amber-500/20 text-amber-200 ring-amber-500/40', bar: 'bg-amber-400', label: 'Medium Risk' },
  low: { badge: 'bg-emerald-500/20 text-emerald-200 ring-emerald-500/40', bar: 'bg-emerald-500', label: 'Low Risk' },
};

const CATEGORY_LABELS: Record<ScamCategory, string> = {
  phishing: 'Phishing Attempt',
  fraudulent_website: 'Fraudulent Website',
  fake_offer: 'Fake Offer / Bait',
  suspicious_email: 'Suspicious Email',
  social_engineering: 'Social Engineering',
  safe: 'Likely Legitimate',
};

function scoreToLevel(score: number): RiskLevel {
  if (score >= 75) return 'critical';
  if (score >= 50) return 'high';
  if (score >= 25) return 'medium';
  return 'low';
}

/** Displays GenAI risk assessment, why-risky evidence, safe guidance, and deterministic signals. */
export function AssessmentReport() {
  const { currentScan, setActiveTab } = useScamApp();

  if (!currentScan) {
    return (
      <section
        aria-label="Assessment placeholder"
        className="rounded-2xl border border-dashed border-slate-800 bg-slate-900/40 p-8 text-center"
      >
        <ShieldAlert className="mx-auto mb-3 h-10 w-10 text-slate-500" aria-hidden="true" />
        <h2 className="text-base font-semibold text-slate-200">No Content Scanned Yet</h2>
        <p className="mx-auto mt-1 max-w-md text-sm text-slate-400">
          Submit a suspicious message, email, URL, or offer above to inspect technical threat signals and receive GenAI safety guidance.
        </p>
      </section>
    );
  }

  const { aiAssessment, aiStatus, aiError, signalReport, domainIntel, piiRedactedCount } = currentScan;
  const displayScore = aiAssessment ? aiAssessment.riskScore : signalReport.heuristicScore;
  const displayLevel = aiAssessment ? aiAssessment.riskLevel : scoreToLevel(signalReport.heuristicScore);
  const style = RISK_STYLES[displayLevel];

  return (
    <section aria-labelledby="report-heading" className="space-y-5">
      <div className="rounded-2xl border border-slate-800 bg-slate-900/85 p-5 shadow-lg">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2">
              <span className={`inline-flex items-center rounded-full px-3 py-1 text-xs font-semibold ring-1 ${style.badge}`}>
                {style.label}
              </span>
              <span className="rounded-full bg-slate-800 px-3 py-1 text-xs font-medium text-slate-200">
                {aiAssessment
                  ? CATEGORY_LABELS[aiAssessment.category]
                  : `Signal Match: ${CATEGORY_LABELS[signalReport.vectorMatchCategory]}`}
              </span>
              {piiRedactedCount > 0 && (
                <span className="rounded-full bg-emerald-500/15 px-2.5 py-0.5 text-xs text-emerald-300">
                  {piiRedactedCount} PII item{piiRedactedCount === 1 ? '' : 's'} redacted
                </span>
              )}
            </div>
            <h2 id="report-heading" className="pt-1 text-lg font-bold text-white">
              {aiAssessment ? 'GenAI Scam Risk Assessment' : 'Deterministic Technical Signal Report'}
            </h2>
          </div>

          <div className="min-w-[140px] text-right">
            <div className="text-2xl font-extrabold text-white">{displayScore}/100</div>
            <div
              role="progressbar"
              aria-valuenow={displayScore}
              aria-valuemin={0}
              aria-valuemax={100}
              aria-label="Overall scam risk score"
              className="mt-1.5 h-2 w-full overflow-hidden rounded-full bg-slate-800"
            >
              <div className={`h-full ${style.bar}`} style={{ width: `${displayScore}%` }} />
            </div>
            {aiAssessment && (
              <p className="mt-1 text-xs text-slate-400">
                AI Confidence: {aiAssessment.confidence}% ({aiAssessment.model})
              </p>
            )}
          </div>
        </div>

        {aiStatus === 'unconfigured' && (
          <div role="note" className="mt-4 flex items-start gap-2.5 rounded-xl border border-amber-500/30 bg-amber-500/10 p-3.5 text-sm text-amber-100">
            <Info className="mt-0.5 h-4 w-4 shrink-0 text-amber-300" aria-hidden="true" />
            <div>
              <strong>GenAI reasoning is paused:</strong> No Gemini API key is configured, so only deterministic technical signals are shown below. Add your key via <em>Set API Key</em> or <code>VITE_GEMINI_API_KEY</code> for live Gemini analysis.
            </div>
          </div>
        )}

        {aiStatus === 'error' && (
          <div role="alert" className="mt-4 flex items-start gap-2.5 rounded-xl border border-rose-500/30 bg-rose-500/10 p-3.5 text-sm text-rose-100">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-rose-300" aria-hidden="true" />
            <div>
              <strong>GenAI analysis error:</strong> {aiError} Deterministic technical signals remain available below.
            </div>
          </div>
        )}

        {aiAssessment && (
          <div className="mt-4 space-y-5">
            <p className="rounded-xl bg-slate-950/70 p-4 text-sm leading-relaxed text-slate-200 ring-1 ring-slate-800">
              {aiAssessment.summary}
            </p>

            <div className="grid gap-5 md:grid-cols-2">
              <div>
                <h3 className="mb-2.5 flex items-center gap-1.5 text-sm font-semibold text-rose-300">
                  <AlertTriangle className="h-4 w-4" aria-hidden="true" />
                  Why This Content Appears Risky
                </h3>
                {aiAssessment.whyRisky.length === 0 ? (
                  <p className="text-sm text-slate-400">No major deceptive indicators identified.</p>
                ) : (
                  <ul className="space-y-2.5">
                    {aiAssessment.whyRisky.map((item, idx) => (
                      <li key={`${item.title}-${idx}`} className="rounded-xl border border-slate-800 bg-slate-950/60 p-3">
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-sm font-semibold text-white">{item.title}</span>
                          <span className={`rounded px-2 py-0.5 text-[11px] font-medium uppercase ring-1 ${RISK_STYLES[item.severity].badge}`}>
                            {item.severity}
                          </span>
                        </div>
                        <p className="mt-1 text-xs leading-relaxed text-slate-300">{item.detail}</p>
                        {item.excerpt && (
                          <blockquote className="mt-2 border-l-2 border-rose-500/60 pl-2 text-xs italic text-rose-200">
                            &ldquo;{item.excerpt}&rdquo;
                          </blockquote>
                        )}
                      </li>
                    ))}
                  </ul>
                )}
              </div>

              <div>
                <h3 className="mb-2.5 flex items-center gap-1.5 text-sm font-semibold text-emerald-300">
                  <CheckCircle2 className="h-4 w-4" aria-hidden="true" />
                  Recommended Safe Actions
                </h3>
                <ul className="space-y-2">
                  {aiAssessment.safeActions.map((action, idx) => (
                    <li
                      key={`${idx}-${action.slice(0, 12)}`}
                      className="flex items-start gap-2.5 rounded-xl border border-slate-800 bg-slate-950/60 p-3 text-xs leading-relaxed text-slate-200"
                    >
                      <span className="flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-emerald-500/20 text-[11px] font-bold text-emerald-300">
                        {idx + 1}
                      </span>
                      <span>{action}</span>
                    </li>
                  ))}
                </ul>

                <button
                  type="button"
                  onClick={() => setActiveTab('advisor')}
                  className="mt-3 w-full rounded-lg border border-sky-500/40 bg-sky-500/10 px-3 py-2 text-xs font-semibold text-sky-300 transition hover:bg-sky-500/20"
                >
                  Ask AI Safety Advisor Follow-up Questions &rarr;
                </button>
              </div>
            </div>
          </div>
        )}
      </div>

      <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-5">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-sm font-semibold text-white">
            Deterministic Technical Inspection
          </h3>
          <span className="text-xs text-slate-400">
            Vector Similarity: {signalReport.vectorMatchCategory.replace('_', ' ')} ({Math.round(signalReport.vectorSimilarity * 100)}%)
          </span>
        </div>

        {signalReport.extractedUrls.length > 0 && (
          <div className="mb-3 rounded-xl border border-slate-800 bg-slate-950/70 p-3">
            <div className="mb-1.5 flex items-center gap-1.5 text-xs font-medium text-slate-300">
              <Link2 className="h-3.5 w-3.5 text-sky-400" aria-hidden="true" />
              Extracted URLs (never auto-fetched)
            </div>
            <ul className="space-y-1">
              {signalReport.extractedUrls.map((url) => (
                <li key={url} className="break-all font-mono text-xs text-amber-200">
                  {url}
                </li>
              ))}
            </ul>
          </div>
        )}

        {signalReport.signals.length === 0 ? (
          <p className="text-xs text-slate-400">
            No static URL anomalies or coercion keywords flagged by deterministic rules.
          </p>
        ) : (
          <ul className="grid gap-2.5 sm:grid-cols-2">
            {signalReport.signals.map((sig) => (
              <li key={sig.id} className="rounded-xl border border-slate-800 bg-slate-950/60 p-3">
                <div className="flex items-center justify-between text-xs font-semibold text-slate-100">
                  <span>{sig.label}</span>
                  <span className="text-amber-300">+{sig.weight}</span>
                </div>
                <p className="mt-1 text-xs text-slate-400">{sig.detail}</p>
              </li>
            ))}
          </ul>
        )}

        {domainIntel.length > 0 && (
          <div className="mt-4 border-t border-slate-800 pt-4">
            <h4 className="mb-2.5 flex items-center gap-1.5 text-xs font-semibold text-sky-300">
              <Globe className="h-3.5 w-3.5" aria-hidden="true" />
              Live Domain Intelligence (Cloudflare DoH &amp; RDAP)
            </h4>
            <ul className="grid gap-2.5 sm:grid-cols-2">
              {domainIntel.map((intel) => (
                <li key={intel.domain} className="rounded-xl border border-slate-800 bg-slate-950/60 p-3 text-xs">
                  <div className="flex items-center justify-between gap-2 font-semibold text-white">
                    <span className="truncate font-mono">{intel.domain}</span>
                    <span
                      className={`rounded px-2 py-0.5 text-[11px] uppercase ${
                        intel.dnsStatus === 'resolved'
                          ? 'bg-emerald-500/15 text-emerald-300'
                          : 'bg-rose-500/20 text-rose-200'
                      }`}
                    >
                      {intel.dnsStatus}
                    </span>
                  </div>
                  <div className="mt-1.5 flex flex-wrap gap-2 text-[11px] text-slate-300">
                    <span>Age: {intel.ageDays !== undefined ? `${intel.ageDays}d (${intel.registeredAt})` : 'Unknown'}</span>
                    <span>&bull;</span>
                    <span>SPF: {intel.hasSpfRecord ? 'Yes' : 'No'}</span>
                    <span>&bull;</span>
                    <span>MX: {intel.hasMxRecord ? 'Yes' : 'No'}</span>
                    {intel.registrar && (
                      <>
                        <span>&bull;</span>
                        <span>Registrar: {intel.registrar}</span>
                      </>
                    )}
                  </div>
                  {intel.riskNotes.length > 0 && (
                    <ul className="mt-2 space-y-1 text-[11px] text-amber-200">
                      {intel.riskNotes.map((note) => (
                        <li key={note}>&bull; {note}</li>
                      ))}
                    </ul>
                  )}
                </li>
              ))}
            </ul>
          </div>
        )}
      </div>
    </section>
  );
}
