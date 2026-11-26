import { useState, type FormEvent } from 'react';
import { ArrowRight, Loader2, ShieldAlert } from 'lucide-react';

interface NewDomainViewProps {
  isAuditing: boolean;
  error: string | null;
  onRunAudit: (domain: string, customSelectors: string[]) => Promise<void>;
}

const EXAMPLE_DOMAINS = [
  { domain: 'google.com', note: 'SPF · DKIM · DMARC · MX' },
  { domain: 'github.com', note: 'Strict DMARC & multi-MX' },
  { domain: 'cloudflare.com', note: 'Large enterprise SPF chain' },
  { domain: 'stripe.com', note: 'Transactional email posture' },
  { domain: 'example.com', note: 'Null MX & parked RFC 7505' },
];

const SELECTOR_HINTS = [
  { label: 'Google Workspace', selectors: ['google', '20230601'] },
  { label: 'Microsoft 365', selectors: ['selector1', 'selector2'] },
  { label: 'SendGrid', selectors: ['s1', 's2', 'em'] },
  { label: 'Fastmail', selectors: ['fm1', 'fm2', 'fm3'] },
  { label: 'Proton Mail', selectors: ['protonmail', 'protonmail2', 'protonmail3'] },
];

export function NewDomainView({ isAuditing, error, onRunAudit }: NewDomainViewProps) {
  const [domainInput, setDomainInput] = useState('');
  const [selectorInput, setSelectorInput] = useState('');

  const parseSelectors = (raw: string): string[] =>
    raw
      .split(/[\s,]+/)
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    if (!domainInput.trim() || isAuditing) return;
    await onRunAudit(domainInput.trim(), parseSelectors(selectorInput));
  };

  const addSelectorPreset = (selectors: string[]) => {
    const existing = new Set(parseSelectors(selectorInput));
    for (const s of selectors) existing.add(s);
    setSelectorInput(Array.from(existing).join(', '));
  };

  return (
    <div className="max-w-3xl mx-auto px-6 py-10 space-y-10">
      {/* Header */}
      <div className="space-y-2">
        <h1 className="text-2xl font-semibold tracking-tight text-white text-balance">
          Audit an Email Domain
        </h1>
        <p className="text-sm text-slate-400 leading-relaxed max-w-2xl">
          Understand your email domain and detect misconfigurations before attackers do. MailScope performs
          real-time, read-only public DNS lookups for SPF, DKIM, DMARC, MX, and apex record consistency.
        </p>
      </div>

      {/* Main Audit Form */}
      <form
        onSubmit={handleSubmit}
        className="bg-[#101318] border border-white/[0.08] rounded-lg p-6 space-y-6"
      >
        <div className="space-y-2">
          <label htmlFor="domain-input" className="block text-sm font-medium text-slate-200">
            Target Domain
          </label>
          <div className="flex flex-col sm:flex-row gap-3">
            <input
              id="domain-input"
              type="text"
              value={domainInput}
              onChange={(e) => setDomainInput(e.target.value)}
              placeholder="example.com"
              autoComplete="off"
              spellCheck={false}
              disabled={isAuditing}
              className="flex-1 px-3.5 py-2.5 bg-[#090B0E] border border-white/[0.1] rounded-md text-sm font-mono text-white placeholder:text-slate-500 focus:outline-none focus:border-blue-500 focus:ring-1 focus:ring-blue-500 disabled:opacity-60"
            />
            <button
              type="submit"
              disabled={isAuditing || !domainInput.trim()}
              className="inline-flex items-center justify-center gap-2 px-5 py-2.5 bg-blue-600 hover:bg-blue-500 disabled:bg-blue-600/40 disabled:text-slate-300 text-white text-sm font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer disabled:cursor-not-allowed"
            >
              {isAuditing ? (
                <>
                  <Loader2 className="w-4 h-4 animate-spin" />
                  Querying DNS…
                </>
              ) : (
                <>
                  Run DNS Audit
                  <ArrowRight className="w-4 h-4" />
                </>
              )}
            </button>
          </div>
          <p className="text-xs text-slate-500">
            Enter a public fully qualified domain name without paths or protocols (e.g., <span className="font-mono text-slate-400">acme.com</span>).
          </p>
        </div>

        {/* Optional Custom DKIM Selectors */}
        <div className="pt-4 border-t border-white/[0.06] space-y-2.5">
          <div className="flex items-center justify-between gap-4">
            <label htmlFor="selector-input" className="block text-sm font-medium text-slate-200">
              Additional DKIM Selectors <span className="text-slate-500 font-normal">(optional)</span>
            </label>
            <span className="text-xs text-slate-500">20 common selectors are checked automatically</span>
          </div>
          <input
            id="selector-input"
            type="text"
            value={selectorInput}
            onChange={(e) => setSelectorInput(e.target.value)}
            placeholder="e.g. 20230601, mandrill, custom-esp"
            autoComplete="off"
            spellCheck={false}
            disabled={isAuditing}
            className="w-full px-3.5 py-2 bg-[#090B0E] border border-white/[0.09] rounded-md text-xs font-mono text-slate-200 placeholder:text-slate-500 focus:outline-none focus:border-blue-500 focus:ring-1 focus:ring-blue-500 disabled:opacity-60"
          />
          <div className="flex flex-wrap items-center gap-2 pt-1">
            <span className="text-xs text-slate-500">Add provider selectors:</span>
            {SELECTOR_HINTS.map((hint) => (
              <button
                key={hint.label}
                type="button"
                disabled={isAuditing}
                onClick={() => addSelectorPreset(hint.selectors)}
                className="px-2.5 py-1 text-xs text-slate-300 hover:text-white bg-[#151921] hover:bg-[#1D232E] border border-white/[0.07] rounded transition-colors whitespace-nowrap cursor-pointer"
              >
                + {hint.label}
              </button>
            ))}
          </div>
        </div>

        {error && (
          <div
            role="alert"
            className="flex items-start gap-2.5 p-3.5 bg-red-500/[0.08] border border-red-500/25 rounded-md text-sm text-red-300"
          >
            <ShieldAlert className="w-4 h-4 text-red-400 shrink-0 mt-0.5" />
            <span>{error}</span>
          </div>
        )}
      </form>

      {/* Quick Live Public Domain Tests */}
      <div className="space-y-3">
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-medium text-slate-200">Quick Live Public DNS Audits</h2>
          <span className="text-xs text-slate-500">Executes real queries via Node.js DNS resolver</span>
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2.5">
          {EXAMPLE_DOMAINS.map((item) => (
            <button
              key={item.domain}
              type="button"
              disabled={isAuditing}
              onClick={() => {
                setDomainInput(item.domain);
                onRunAudit(item.domain, parseSelectors(selectorInput));
              }}
              className="group flex flex-col items-start p-3.5 bg-[#101318] hover:bg-[#151A22] border border-white/[0.07] hover:border-blue-500/40 rounded-md text-left transition-colors cursor-pointer disabled:opacity-50"
            >
              <span className="font-mono text-sm text-cyan-400 group-hover:text-cyan-300">{item.domain}</span>
              <span className="mt-1 text-xs text-slate-400">{item.note}</span>
            </button>
          ))}
        </div>
      </div>

      {/* Audit Scope & Methodology */}
      <div className="border-t border-white/[0.07] pt-6 grid grid-cols-1 md:grid-cols-2 gap-6 text-xs text-slate-400 leading-relaxed">
        <div className="space-y-1.5">
          <h3 className="text-slate-200 font-medium">What MailScope Inspects</h3>
          <p>
            Publicly published TXT, MX, CNAME, A, and AAAA DNS records—including recursive SPF include
            trees (RFC 7208 10-lookup &amp; void-lookup limits), DKIM public key length &amp; CNAME delegation
            (RFC 6376), DMARC enforcement &amp; external RUA authorization (RFC 7489), and Null MX / dual-stack MX
            hygiene (RFC 7505).
          </p>
        </div>
        <div className="space-y-1.5">
          <h3 className="text-slate-200 font-medium">Strict Read-Only Boundaries</h3>
          <p>
            MailScope never sends emails, conducts SMTP handshakes or authentication probes, accesses private
            mailboxes, or modifies DNS zones. Passing DNS authentication checks improves domain trust but does
            not by itself guarantee inbox placement or prevent all forms of display-name or lookalike spoofing.
          </p>
        </div>
      </div>
    </div>
  );
}
