import { CopyButton } from './StatusIndicators.tsx';

const CLI_EXAMPLES = [
  {
    title: 'Run a live DNS audit from the terminal',
    description: 'Queries SPF, DKIM, DMARC, and MX records directly using Node.js DNS resolution.',
    command: 'npm run cli -- audit example.com',
  },
  {
    title: 'Audit with custom DKIM selectors and persist to SQLite',
    description: 'Probes custom ESP selectors in addition to the 20 built-in selectors and saves the result.',
    command: 'npm run cli -- audit example.com --selectors 20230601,mandrill --save',
  },
  {
    title: 'CI/CD gate with JSON output and severity threshold',
    description: 'Outputs structured JSON and exits with code 1 if any Critical or High finding is detected.',
    command: 'npm run cli -- audit example.com --json --fail-on high',
  },
  {
    title: 'Inspect persisted SQLite audit history',
    description: 'Lists recent domain audits recorded by either the Web UI or CLI.',
    command: 'npm run cli -- history --limit 20',
  },
  {
    title: 'Run the automated Vitest test suite',
    description: 'Verifies SPF recursion, DMARC parsing, DKIM key-length analysis, MX checks, and SQLite migrations.',
    command: 'npm test',
  },
];

const RFC_STANDARDS = [
  {
    rfc: 'RFC 7208',
    protocol: 'SPF',
    summary: 'Sender Policy Framework — 10 DNS lookup ceiling, 2 void lookup limit, single-record rule, deprecated ptr.',
  },
  {
    rfc: 'RFC 6376 / RFC 8301',
    protocol: 'DKIM',
    summary: 'DomainKeys Identified Mail — selector TXT/CNAME resolution, public key decoding, 2048-bit RSA baseline.',
  },
  {
    rfc: 'RFC 7489',
    protocol: 'DMARC',
    summary: 'Policy enforcement (none/quarantine/reject), identifier alignment (adkim/aspf), external RUA authorization.',
  },
  {
    rfc: 'RFC 5321 / RFC 7505',
    protocol: 'MX & Null MX',
    summary: 'Mail exchange resolution, A/AAAA dual-stack checks, CNAME target prohibition (RFC 2181), explicit Null MX.',
  },
];

export function CliDocsView() {
  return (
    <div className="max-w-4xl mx-auto px-6 py-8 space-y-10">
      <div className="space-y-1.5">
        <h1 className="text-2xl font-semibold tracking-tight text-white">CLI &amp; Technical Reference</h1>
        <p className="text-sm text-slate-400">
          MailScope shares the same standalone TypeScript DNS analysis engine across the Web UI, Express API,
          and Commander CLI.
        </p>
      </div>

      {/* CLI Commands */}
      <div className="space-y-4">
        <h2 className="text-sm font-semibold text-white">Commander CLI Usage</h2>
        <div className="bg-[#101318] border border-white/[0.08] rounded-lg divide-y divide-white/[0.07]">
          {CLI_EXAMPLES.map((ex) => (
            <div key={ex.title} className="p-5 space-y-2.5">
              <div className="flex items-start justify-between gap-4">
                <div>
                  <h3 className="text-sm font-medium text-white">{ex.title}</h3>
                  <p className="text-xs text-slate-400 mt-0.5">{ex.description}</p>
                </div>
                <CopyButton text={ex.command} />
              </div>
              <pre className="px-3.5 py-2.5 bg-[#090B0E] border border-white/[0.07] rounded text-xs font-mono text-cyan-300 overflow-x-auto">
                {ex.command}
              </pre>
            </div>
          ))}
        </div>
      </div>

      {/* RFC Coverage Table */}
      <div className="space-y-3">
        <h2 className="text-sm font-semibold text-white">Protocol Standards Evaluated</h2>
        <div className="bg-[#101318] border border-white/[0.08] rounded-lg overflow-hidden">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-white/[0.07] bg-[#0D1016] text-slate-400">
                <th className="py-2.5 px-5">Standard</th>
                <th className="py-2.5 px-4">Protocol</th>
                <th className="py-2.5 px-5">Checks Performed</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/[0.06]">
              {RFC_STANDARDS.map((item) => (
                <tr key={item.rfc}>
                  <td className="py-3 px-5 font-mono text-cyan-400 whitespace-nowrap">{item.rfc}</td>
                  <td className="py-3 px-4 font-medium text-slate-200 whitespace-nowrap">{item.protocol}</td>
                  <td className="py-3 px-5 text-slate-400 leading-relaxed">{item.summary}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Scope & Limitations */}
      <div className="bg-[#101318] border border-white/[0.08] rounded-lg p-5 space-y-2 text-xs text-slate-400 leading-relaxed">
        <h2 className="text-sm font-semibold text-white">Security &amp; Scope Disclosure</h2>
        <p>
          MailScope inspects only publicly available DNS records via standard DNS queries (TXT, MX, CNAME, A,
          AAAA). It does not access private mail accounts, send test emails, perform SMTP authentication probes,
          or modify DNS records. Passing SPF, DKIM, and DMARC checks strengthens domain authentication hygiene,
          but does not guarantee inbox placement or prevent all forms of social engineering or lookalike-domain
          spoofing.
        </p>
      </div>
    </div>
  );
}
