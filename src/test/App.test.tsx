import { render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import App from '../App';
import * as domainIntelService from '../services/domainIntelService';
import * as genaiService from '../services/genaiService';

describe('ScamGuard AI integration & accessibility', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    genaiService.clearAssessmentCache();
    domainIntelService.clearDomainIntelCache();
    vi.spyOn(domainIntelService, 'inspectDomains').mockResolvedValue([
      {
        domain: 'paypa1-secure-verify.xyz',
        dnsStatus: 'nxdomain',
        hasMxRecord: false,
        hasSpfRecord: false,
        riskNotes: ['Domain does not exist in public DNS (NXDOMAIN) — likely spoofed or taken down.'],
      },
    ]);
    sessionStorage.clear();
  });

  it('renders accessible landmarks, skip link, and validates empty input', async () => {
    const user = userEvent.setup();
    render(<App />);

    expect(screen.getByRole('link', { name: /skip to main content/i })).toHaveAttribute('href', '#main-content');
    expect(screen.getByRole('banner')).toBeInTheDocument();
    expect(screen.getByRole('main')).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: /assess scam risk/i }));
    expect(await screen.findByRole('alert')).toHaveTextContent(/please paste a message/i);
  });

  it('runs deterministic technical signals transparently when no API key is configured', async () => {
    const user = userEvent.setup();
    render(<App />);

    await user.click(screen.getByRole('button', { name: /phishing sms/i }));
    await user.click(screen.getByRole('button', { name: /assess scam risk/i }));

    expect(await screen.findByRole('heading', { name: /deterministic technical signal report/i })).toBeInTheDocument();
    expect(screen.getByText(/genai reasoning is paused/i)).toBeInTheDocument();
    expect(screen.getByText(/potential brand impersonation domain/i)).toBeInTheDocument();
    expect(screen.getByText(/live domain intelligence \(cloudflare doh & rdap\)/i)).toBeInTheDocument();
  });

  it('runs full GenAI assessment and Safety Advisor chat when user sets session API key', async () => {
    const user = userEvent.setup();
    vi.spyOn(genaiService, 'analyzeWithGenAI').mockResolvedValue({
      category: 'social_engineering',
      riskScore: 91,
      riskLevel: 'critical',
      confidence: 95,
      summary: 'Classic executive impersonation requesting untraceable gift cards.',
      whyRisky: [
        {
          title: 'Secrecy and gift card request',
          detail: 'Legitimate executives never request confidential gift card purchases over chat.',
          excerpt: 'buy 5 Apple gift cards immediately',
          severity: 'critical',
        },
      ],
      safeActions: ['Verify directly via known internal phone directory.', 'Report the message to IT security.'],
      model: 'gemini-2.5-flash',
    });

    vi.spyOn(genaiService, 'askSafetyAdvisor').mockResolvedValue(
      'Do not reply to the sender; forward the headers to your security team.',
    );

    render(<App />);

    // Open API key dialog and store a valid session key
    await user.click(screen.getByRole('button', { name: /configure gemini api key/i }));
    const dialog = await screen.findByRole('dialog');
    await user.type(within(dialog).getByLabelText(/gemini api key/i), 'AIzaSyDemoSessionKey12345678');
    await user.click(within(dialog).getByRole('button', { name: /save in memory/i }));

    await user.click(screen.getByRole('button', { name: /executive impersonation/i }));
    await user.click(screen.getByRole('button', { name: /assess scam risk/i }));

    expect(await screen.findByRole('heading', { name: /genai scam risk assessment/i })).toBeInTheDocument();
    expect(screen.getByText(/91\/100/)).toBeInTheDocument();
    expect(screen.getByText(/secrecy and gift card request/i)).toBeInTheDocument();

    // Navigate to Safety Advisor and ask a follow-up question
    await user.click(screen.getByRole('button', { name: /ask ai safety advisor follow-up questions/i }));
    const input = await screen.findByLabelText(/ask the safety advisor a question/i);
    await user.type(input, 'Should I reply to verify?');
    await user.click(screen.getByRole('button', { name: /send question to safety advisor/i }));

    await waitFor(() => {
      expect(screen.getByText(/forward the headers to your security team/i)).toBeInTheDocument();
    });

    // Check History tab
    await user.click(screen.getByRole('tab', { name: /session history/i }));
    expect(await screen.findByRole('heading', { name: /encrypted session history/i })).toBeInTheDocument();
    expect(screen.getByText(/91\/100/)).toBeInTheDocument();
  });
});
