import { useEffect, useState, type FormEvent } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  ChevronDown,
  ChevronRight,
  Loader2,
  Plus,
  XCircle,
} from 'lucide-react';
import {
  CartesianGrid,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import type { AuditReport, Severity, SpfIncludeNode } from '../engine/types.ts';
import { fetchDomainHistory } from '../lib/api.ts';
import {
  DnsRecordBlock,
  formatRelativeTime,
  PostureLabel,
  ProtocolStatusText,
  SeverityLabel,
} from './StatusIndicators.tsx';

type ReportTab = 'findings' | 'spf' | 'dkim' | 'dmarc' | 'mx' | 'history';

interface AuditReportViewProps {
  report: AuditReport;
  isAuditing: boolean;
  onReAudit: (domain: string, customSelectors?: string[]) => Promise<void>;
  onSelectAudit: (auditId: string) => void;
}

function SpfTreeNode({ node, depth = 0 }: { node: SpfIncludeNode; depth?: number }) {
  const [expanded, setExpanded] = useState(depth < 2);
  const hasChildren = node.children.length > 0;

  return (
    <div className={depth > 0 ? 'ml-5 pl-3 border-l border-white/[0.08]' : ''}>
      <div className="py-2 flex items-start justify-between gap-4">
        <div className="flex items-start gap-2 min-w-0">
          {hasChildren ? (
            <button
              type="button"
              onClick={() => setExpanded(!expanded)}
              className="mt-0.5 text-slate-400 hover:text-white cursor-pointer"
              aria-label={expanded ? 'Collapse include branch' : 'Expand include branch'}
            >
              {expanded ? <ChevronDown className="w-4 h-4" /> : <ChevronRight className="w-4 h-4" />}
            </button>
          ) : (
            <span className="w-4 shrink-0" />
          )}
          <div className="min-w-0 space-y-1">
            <div className="flex flex-wrap items-center gap-2 text-xs">
              <span className="font-mono text-cyan-400 font-medium">{node.domain}</span>
              <span className="text-slate-600" aria-hidden="true">·</span>
              <span
                className={
                  node.status === 'resolved'
                    ? 'text-emerald-400'
                    : node.status === 'loop' || node.status === 'error'
                      ? 'text-red-400'
                      : 'text-amber-400'
                }
              >
                {node.status === 'resolved'
                  ? 'Resolved'
                  : node.status === 'loop'
                    ? 'Loop detected'
                    : node.status === 'missing'
                      ? 'No SPF record (void lookup)'
                      : node.status === 'lookup_cap'
                        ? 'Stopped at cap'
                        : node.status}
              </span>
              {node.lookupCount > 0 && (
                <>
                  <span className="text-slate-600" aria-hidden="true">·</span>
                  <span className="font-mono tabular-nums text-slate-400">
                    +{node.lookupCount} direct {node.lookupCount === 1 ? 'lookup' : 'lookups'}
                  </span>
                </>
              )}
            </div>
            {node.record && (
              <div className="font-mono text-[11px] text-slate-400 break-all">{node.record}</div>
            )}
            {node.error && (
              <div className="text-xs text-red-400">{node.error}</div>
            )}
          </div>
        </div>
      </div>

      {hasChildren && expanded && (
        <div className="space-y-0.5">
          {node.children.map((child, idx) => (
            <SpfTreeNode key={`${child.domain}-${idx}`} node={child} depth={depth + 1} />
          ))}
        </div>
      )}
    </div>
  );
}

export function AuditReportView({
  report,
  isAuditing,
  onReAudit,
  onSelectAudit,
}: AuditReportViewProps) {
  const [activeTab, setActiveTab] = useState<ReportTab>('findings');
  const [severityFilter, setSeverityFilter] = useState<'all' | Severity>('all');
  const [extraSelector, setExtraSelector] = useState('');
  const [history, setHistory] = useState<AuditReport[]>([]);
  const [historyLoading, setHistoryLoading] = useState(false);

  useEffect(() => {
    let cancelled = false;
    setHistoryLoading(true);
    fetchDomainHistory(report.domain)
      .then((items) => {
        if (!cancelled) setHistory(items);
      })
      .catch(() => {
        if (!cancelled) setHistory([]);
      })
      .finally(() => {
        if (!cancelled) setHistoryLoading(false);
      });

    return () => {
      cancelled = true;
    };
  }, [report.domain, report.id]);

  const filteredFindings =
    severityFilter === 'all'
      ? report.findings
      : report.findings.filter((f) => f.severity === severityFilter);

  const handleProbeSelector = async (e: FormEvent) => {
    e.preventDefault();
    const cleaned = extraSelector
      .split(/[\s,]+/)
      .map((s) => s.trim().toLowerCase())
      .filter(Boolean);
    if (cleaned.length === 0 || isAuditing) return;
    const merged = Array.from(new Set([...(report.dkim.customSelectors ?? []), ...cleaned]));
    setExtraSelector('');
    await onReAudit(report.domain, merged);
  };

  const tabs: { id: ReportTab; label: string; meta?: string }[] = [
    { id: 'findings', label: 'Findings & Fixes', meta: String(report.findings.length) },
    { id: 'spf', label: 'SPF', meta: `${report.spf.dnsLookupCount}/10` },
    { id: 'dkim', label: 'DKIM', meta: String(report.dkim.discoveredSelectors.length) },
    { id: 'dmarc', label: 'DMARC', meta: report.dmarc.policy ?? 'none' },
    { id: 'mx', label: 'MX & DNS', meta: String(report.mx.records.length) },
    { id: 'history', label: 'History', meta: String(history.length || 1) },
  ];

  // Compare current report with the immediately preceding audit in SQLite
  const currentIdx = history.findIndex((h) => h.id === report.id);
  const previousReport =
    currentIdx !== -1 && currentIdx + 1 < history.length ? history[currentIdx + 1] : null;

  const historyChartData = [...history]
    .reverse()
    .map((h) => ({
      time: new Date(h.auditedAt).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }),
      criticalHigh: h.counts.critical + h.counts.high,
      medium: h.counts.medium,
      spfLookups: h.spf.dnsLookupCount,
    }));

  return (
    <div className="max-w-6xl mx-auto px-6 py-8 space-y-6">
      {/* Domain Identity & Factual Posture Header */}
      <div className="space-y-4">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-3">
              <h1 className="text-2xl font-mono font-semibold text-white tracking-tight">
                {report.domain}
              </h1>
              <span className="text-slate-600" aria-hidden="true">·</span>
              <PostureLabel posture={report.posture} />
            </div>
            <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400 font-mono tabular-nums">
              <span>Audited {new Date(report.auditedAt).toLocaleString()}</span>
              <span aria-hidden="true">·</span>
              <span>Query time {report.durationMs} ms</span>
              <span aria-hidden="true">·</span>
              <span>
                {report.counts.critical} Critical / {report.counts.high} High / {report.counts.medium} Medium / {report.counts.low} Low
              </span>
            </div>
          </div>

          {report.mx.detectedProviders.length > 0 && (
            <div className="text-xs text-slate-400 md:text-right">
              <div className="text-slate-500">Detected Mail Infrastructure</div>
              <div className="text-slate-200 font-medium mt-0.5">
                {report.mx.detectedProviders.join(' · ')}
              </div>
            </div>
          )}
        </div>

        {/* 4-Protocol Summary Strip */}
        <div className="grid grid-cols-2 lg:grid-cols-4 bg-[#101318] border border-white/[0.08] rounded-lg divide-y lg:divide-y-0 lg:divide-x divide-white/[0.08]">
          <button
            type="button"
            onClick={() => setActiveTab('spf')}
            className="p-4 text-left hover:bg-white/[0.02] transition-colors cursor-pointer space-y-1.5"
          >
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-medium text-slate-400">SPF (RFC 7208)</span>
              <ProtocolStatusText status={report.spf.status} />
            </div>
            <div className="text-sm font-mono tabular-nums text-white">
              {report.spf.primaryRecord
                ? `${report.spf.dnsLookupCount} / 10 DNS lookups`
                : 'No record found'}
            </div>
            <div className="text-[11px] text-slate-500 font-mono">
              {report.spf.allQualifier
                ? `Policy: ${report.spf.allQualifier}all`
                : report.spf.primaryRecord
                  ? 'No terminal all'
                  : 'Action required'}
            </div>
          </button>

          <button
            type="button"
            onClick={() => setActiveTab('dkim')}
            className="p-4 text-left hover:bg-white/[0.02] transition-colors cursor-pointer space-y-1.5"
          >
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-medium text-slate-400">DKIM (RFC 6376)</span>
              <ProtocolStatusText status={report.dkim.status} />
            </div>
            <div className="text-sm font-mono tabular-nums text-white">
              {report.dkim.discoveredSelectors.length} selector
              {report.dkim.discoveredSelectors.length === 1 ? '' : 's'} discovered
            </div>
            <div className="text-[11px] text-slate-500 font-mono tabular-nums">
              Checked {report.dkim.checkedSelectors.length} selectors
            </div>
          </button>

          <button
            type="button"
            onClick={() => setActiveTab('dmarc')}
            className="p-4 text-left hover:bg-white/[0.02] transition-colors cursor-pointer space-y-1.5"
          >
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-medium text-slate-400">DMARC (RFC 7489)</span>
              <ProtocolStatusText status={report.dmarc.status} />
            </div>
            <div className="text-sm font-mono text-white">
              {report.dmarc.policy ? `p=${report.dmarc.policy}` : 'No policy'}
            </div>
            <div className="text-[11px] text-slate-500 font-mono tabular-nums">
              {report.dmarc.primaryRecord
                ? `pct=${report.dmarc.percentage}% · rua=${report.dmarc.rua.length}`
                : '_dmarc record missing'}
            </div>
          </button>

          <button
            type="button"
            onClick={() => setActiveTab('mx')}
            className="p-4 text-left hover:bg-white/[0.02] transition-colors cursor-pointer space-y-1.5"
          >
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-medium text-slate-400">MX &amp; DNS</span>
              <ProtocolStatusText status={report.mx.status} />
            </div>
            <div className="text-sm font-mono tabular-nums text-white">
              {report.mx.isNullMx
                ? 'Null MX (0 .)'
                : `${report.mx.records.length} exchange${report.mx.records.length === 1 ? '' : 's'}`}
            </div>
            <div className="text-[11px] text-slate-500 font-mono">
              {report.mx.isNullMx
                ? 'Non-receiving domain'
                : report.mx.hasIpv6
                  ? 'IPv4 + IPv6 dual-stack'
                  : report.mx.records.length > 0
                    ? 'IPv4 only'
                    : 'No MX configured'}
            </div>
          </button>
        </div>
      </div>

      {/* Interactive Segmented Tab Bar */}
      <div className="border-b border-white/[0.08] overflow-x-auto">
        <div className="flex items-center gap-1 min-w-max">
          {tabs.map((tab) => {
            const active = activeTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => setActiveTab(tab.id)}
                className={`px-4 py-2.5 text-sm font-medium border-b-2 transition-colors whitespace-nowrap shrink-0 cursor-pointer flex items-center gap-2 ${
                  active
                    ? 'border-blue-500 text-white'
                    : 'border-transparent text-slate-400 hover:text-slate-200'
                }`}
              >
                <span>{tab.label}</span>
                {tab.meta && (
                  <span className="text-xs font-mono tabular-nums text-slate-500">{tab.meta}</span>
                )}
              </button>
            );
          })}
        </div>
      </div>

      {/* TAB 1: FINDINGS & REMEDIATION */}
      {activeTab === 'findings' && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-1 p-1 bg-[#101318] border border-white/[0.08] rounded-md">
              {(['all', 'critical', 'high', 'medium', 'low', 'info'] as const).map((sev) => (
                <button
                  key={sev}
                  type="button"
                  onClick={() => setSeverityFilter(sev)}
                  className={`px-3 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap cursor-pointer capitalize ${
                    severityFilter === sev
                      ? 'bg-[#1D2432] text-white'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {sev}
                </button>
              ))}
            </div>
            <div className="text-xs text-slate-500 font-mono tabular-nums">
              Showing {filteredFindings.length} of {report.findings.length} findings
            </div>
          </div>

          {filteredFindings.length === 0 ? (
            <div className="bg-[#101318] border border-white/[0.08] rounded-lg p-8 text-center space-y-2">
              <CheckCircle2 className="w-6 h-6 text-emerald-400 mx-auto" />
              <div className="text-sm font-medium text-white">
                {report.findings.length === 0
                  ? 'No authentication misconfigurations detected'
                  : `No ${severityFilter} findings in this audit`}
              </div>
              <p className="text-xs text-slate-400 max-w-md mx-auto">
                Note that clean DNS authentication records improve domain trust, but do not by themselves guarantee
                inbox placement or prevent display-name spoofing.
              </p>
            </div>
          ) : (
            <div className="bg-[#101318] border border-white/[0.08] rounded-lg divide-y divide-white/[0.07]">
              {filteredFindings.map((f) => (
                <div key={f.id} className="p-5 space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2.5 text-xs">
                      <SeverityLabel severity={f.severity} />
                      <span className="text-slate-600" aria-hidden="true">·</span>
                      <span className="font-mono text-slate-300">{f.category}</span>
                      <span className="text-slate-600" aria-hidden="true">·</span>
                      <span className="font-mono text-slate-500">{f.code}</span>
                      {f.rfcReference && (
                        <>
                          <span className="text-slate-600" aria-hidden="true">·</span>
                          <span className="text-slate-500">{f.rfcReference}</span>
                        </>
                      )}
                    </div>
                  </div>

                  <div className="space-y-1.5">
                    <h3 className="text-sm font-semibold text-white">{f.title}</h3>
                    <p className="text-xs text-slate-300 leading-relaxed max-w-4xl">{f.description}</p>
                  </div>

                  <div className="text-xs text-slate-400 leading-relaxed max-w-4xl">
                    <span className="text-slate-200 font-medium">Recommended correction: </span>
                    {f.recommendation}
                  </div>

                  {f.suggestedRecord && (
                    <div className="pt-1">
                      <DnsRecordBlock
                        label="Suggested DNS Record"
                        type={f.suggestedRecord.type}
                        host={f.suggestedRecord.host}
                        value={f.suggestedRecord.value}
                      />
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* TAB 2: SPF ANALYSIS */}
      {activeTab === 'spf' && (
        <div className="space-y-6">
          {/* Raw Record(s) */}
          <div className="space-y-3">
            <h2 className="text-sm font-semibold text-white">Published SPF Record</h2>
            {report.spf.rawRecords.length > 0 ? (
              <div className="space-y-2.5">
                {report.spf.rawRecords.map((rec, idx) => (
                  <DnsRecordBlock
                    key={idx}
                    label={report.spf.rawRecords.length > 1 ? `TXT Record #${idx + 1}` : 'Primary SPF'}
                    type="TXT"
                    host={report.domain}
                    value={rec}
                  />
                ))}
              </div>
            ) : (
              <div className="p-4 bg-[#101318] border border-white/[0.08] rounded-md text-xs text-slate-400">
                No TXT record starting with <code className="text-cyan-400">v=spf1</code> was found for {report.domain}.
              </div>
            )}
          </div>

          {/* Lookup Budget Strip */}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 bg-[#101318] border border-white/[0.08] rounded-lg p-5">
            <div className="space-y-2">
              <div className="flex items-center justify-between text-xs">
                <span className="text-slate-300 font-medium">DNS-Querying Lookups (RFC 7208 Limit: 10)</span>
                <span
                  className={`font-mono tabular-nums font-semibold ${
                    report.spf.dnsLookupCount > 10
                      ? 'text-red-400'
                      : report.spf.dnsLookupCount >= 8
                        ? 'text-amber-400'
                        : 'text-emerald-400'
                  }`}
                >
                  {report.spf.dnsLookupCount} / {report.spf.maxDnsLookups}
                </span>
              </div>
              <div className="h-2 bg-white/[0.06] rounded-full overflow-hidden">
                <div
                  className={`h-full transition-all ${
                    report.spf.dnsLookupCount > 10
                      ? 'bg-red-500'
                      : report.spf.dnsLookupCount >= 8
                        ? 'bg-amber-500'
                        : 'bg-blue-500'
                  }`}
                  style={{ width: `${Math.min(100, (report.spf.dnsLookupCount / 10) * 100)}%` }}
                />
              </div>
              <p className="text-[11px] text-slate-500">
                Counts <code className="text-slate-400">include</code>, <code className="text-slate-400">a</code>,{' '}
                <code className="text-slate-400">mx</code>, <code className="text-slate-400">ptr</code>,{' '}
                <code className="text-slate-400">exists</code>, and <code className="text-slate-400">redirect</code> recursively.
              </p>
            </div>

            <div className="space-y-2 md:border-l md:border-white/[0.08] md:pl-5">
              <div className="flex items-center justify-between text-xs">
                <span className="text-slate-300 font-medium">Void DNS Lookups (RFC 7208 Limit: 2)</span>
                <span
                  className={`font-mono tabular-nums font-semibold ${
                    report.spf.voidLookupCount > 2 ? 'text-amber-400' : 'text-slate-200'
                  }`}
                >
                  {report.spf.voidLookupCount} / {report.spf.maxVoidLookups}
                </span>
              </div>
              <div className="h-2 bg-white/[0.06] rounded-full overflow-hidden">
                <div
                  className={`h-full ${report.spf.voidLookupCount > 2 ? 'bg-amber-500' : 'bg-cyan-500'}`}
                  style={{ width: `${Math.min(100, (report.spf.voidLookupCount / 2) * 100)}%` }}
                />
              </div>
              <p className="text-[11px] text-slate-500">
                Lookups returning NXDOMAIN or zero answers. More than 2 may trigger PermError.
              </p>
            </div>
          </div>

          {/* Parsed Mechanisms Table */}
          {report.spf.mechanisms.length > 0 && (
            <div className="bg-[#101318] border border-white/[0.08] rounded-lg overflow-hidden">
              <div className="px-5 py-3.5 border-b border-white/[0.07]">
                <h3 className="text-sm font-semibold text-white">Parsed SPF Mechanisms</h3>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-white/[0.07] bg-[#0D1016] text-slate-400">
                      <th className="py-2.5 px-5">Token</th>
                      <th className="py-2.5 px-4">Qualifier</th>
                      <th className="py-2.5 px-4">Mechanism</th>
                      <th className="py-2.5 px-4">Target / Value</th>
                      <th className="py-2.5 px-5 text-right">Lookup Cost</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-white/[0.06]">
                    {report.spf.mechanisms.map((m, i) => (
                      <tr key={i} className="hover:bg-white/[0.02]">
                        <td className="py-2.5 px-5 font-mono text-cyan-400">{m.raw}</td>
                        <td className="py-2.5 px-4 font-mono text-slate-300">
                          {m.qualifier === '+'
                            ? '+ (Pass)'
                            : m.qualifier === '-'
                              ? '- (Fail)'
                              : m.qualifier === '~'
                                ? '~ (SoftFail)'
                                : '? (Neutral)'}
                        </td>
                        <td className="py-2.5 px-4 font-mono text-slate-200">{m.type}</td>
                        <td className="py-2.5 px-4 font-mono text-slate-300 break-all">
                          {m.value || '—'}
                          {m.note && <div className="font-sans text-amber-400 mt-0.5">{m.note}</div>}
                        </td>
                        <td className="py-2.5 px-5 text-right font-mono tabular-nums text-slate-300">
                          {m.lookupCost}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* Recursive Include Resolution Tree */}
          {report.spf.includeTree && (
            <div className="bg-[#101318] border border-white/[0.08] rounded-lg p-5 space-y-2">
              <div className="flex items-center justify-between">
                <h3 className="text-sm font-semibold text-white">Recursive Include &amp; Redirect Tree</h3>
                <span className="text-xs text-slate-500">Live DNS expansion</span>
              </div>
              <SpfTreeNode node={report.spf.includeTree} />
            </div>
          )}

          {report.spf.recommendedRecord && (
            <DnsRecordBlock
              label="Recommended SPF Correction"
              type="TXT"
              host={report.domain}
              value={report.spf.recommendedRecord}
            />
          )}
        </div>
      )}

      {/* TAB 3: DKIM SELECTORS */}
      {activeTab === 'dkim' && (
        <div className="space-y-6">
          {/* Probe Custom Selector Bar */}
          <form
            onSubmit={handleProbeSelector}
            className="bg-[#101318] border border-white/[0.08] rounded-lg p-4 flex flex-col sm:flex-row sm:items-center gap-3"
          >
            <div className="flex-1 min-w-0">
              <label htmlFor="probe-dkim" className="block text-xs font-medium text-slate-300 mb-1">
                Probe Additional DKIM Selector(s) for <span className="font-mono text-cyan-400">{report.domain}</span>
              </label>
              <input
                id="probe-dkim"
                type="text"
                value={extraSelector}
                onChange={(e) => setExtraSelector(e.target.value)}
                placeholder="Enter selector name(s) separated by commas (e.g. 20230601, k2)"
                disabled={isAuditing}
                className="w-full px-3 py-1.5 bg-[#090B0E] border border-white/[0.1] rounded text-xs font-mono text-white placeholder:text-slate-500 focus:outline-none focus:border-blue-500"
              />
            </div>
            <button
              type="submit"
              disabled={isAuditing || !extraSelector.trim()}
              className="sm:self-end inline-flex items-center justify-center gap-1.5 px-4 py-1.5 bg-blue-600 hover:bg-blue-500 disabled:bg-blue-600/40 text-white text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              {isAuditing ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <Plus className="w-3.5 h-3.5" />}
              Check Selector
            </button>
          </form>

          {/* Discovered Selectors */}
          {report.dkim.discoveredSelectors.length === 0 ? (
            <div className="bg-[#101318] border border-white/[0.08] rounded-lg p-6 space-y-2">
              <h3 className="text-sm font-semibold text-white">No DKIM records discovered</h3>
              <p className="text-xs text-slate-400 leading-relaxed max-w-2xl">
                DNS does not allow listing unknown subdomains, so MailScope queried {report.dkim.checkedSelectors.length}{' '}
                common selector names. If this domain signs messages with a custom selector, enter it above to
                inspect its key strength and validity.
              </p>
            </div>
          ) : (
            <div className="space-y-4">
              {report.dkim.discoveredSelectors.map((sel) => (
                <div
                  key={sel.selector}
                  className="bg-[#101318] border border-white/[0.08] rounded-lg p-5 space-y-4"
                >
                  <div className="flex flex-wrap items-center justify-between gap-3">
                    <div className="space-y-0.5">
                      <div className="flex items-center gap-2.5 text-sm">
                        <span className="font-mono font-semibold text-cyan-400">{sel.fqdn}</span>
                        <span className="text-slate-600" aria-hidden="true">·</span>
                        <span
                          className={
                            sel.status === 'valid'
                              ? 'text-emerald-400 text-xs font-medium'
                              : sel.status === 'weak' || sel.status === 'testing'
                                ? 'text-amber-400 text-xs font-medium'
                                : 'text-red-400 text-xs font-medium'
                          }
                        >
                          {sel.status === 'valid'
                            ? 'Valid Key'
                            : sel.status === 'weak'
                              ? 'Weak Key'
                              : sel.status === 'revoked'
                                ? 'Revoked'
                                : sel.status === 'testing'
                                  ? 'Testing Mode (t=y)'
                                  : 'Invalid Record'}
                        </span>
                      </div>
                      <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400 font-mono">
                        <span>Algorithm: {(sel.keyType ?? 'rsa').toUpperCase()}</span>
                        <span aria-hidden="true">·</span>
                        <span>
                          Key Length: {sel.keyBitsEstimate ? `${sel.keyBitsEstimate}-bit` : sel.isRevoked ? 'Revoked (empty)' : 'Unknown'}
                        </span>
                        {sel.cnameChain.length > 0 && (
                          <>
                            <span aria-hidden="true">·</span>
                            <span>CNAME → {sel.cnameChain.join(' → ')}</span>
                          </>
                        )}
                      </div>
                    </div>
                  </div>

                  {sel.notes.length > 0 && (
                    <div className="text-xs text-slate-300 space-y-1">
                      {sel.notes.map((n, idx) => (
                        <div key={idx}>{n}</div>
                      ))}
                    </div>
                  )}

                  {sel.rawRecord && (
                    <DnsRecordBlock
                      label={`Selector "${sel.selector}"`}
                      type="TXT"
                      host={sel.cnameChain.length > 0 ? sel.cnameChain[sel.cnameChain.length - 1] : sel.fqdn}
                      value={sel.rawRecord}
                    />
                  )}
                </div>
              ))}
            </div>
          )}

          {/* Checked Selector List */}
          <div className="bg-[#101318] border border-white/[0.08] rounded-lg p-5 space-y-2">
            <div className="text-xs font-medium text-slate-300">
              All Queried Selectors ({report.dkim.checkedSelectors.length})
            </div>
            <div className="text-xs font-mono text-slate-500 leading-relaxed">
              {report.dkim.checkedSelectors.join(' · ')}
            </div>
          </div>
        </div>
      )}

      {/* TAB 4: DMARC POLICY */}
      {activeTab === 'dmarc' && (
        <div className="space-y-6">
          <div className="space-y-3">
            <h2 className="text-sm font-semibold text-white">Published DMARC Record</h2>
            {report.dmarc.primaryRecord ? (
              <DnsRecordBlock
                label="DMARC Policy"
                type="TXT"
                host={report.dmarc.fqdn}
                value={report.dmarc.primaryRecord}
              />
            ) : (
              <div className="p-4 bg-[#101318] border border-white/[0.08] rounded-md text-xs text-slate-400">
                No valid <code className="text-cyan-400">v=DMARC1</code> TXT record found at{' '}
                <code className="text-cyan-400">{report.dmarc.fqdn}</code>.
              </div>
            )}
          </div>

          {/* Policy & Alignment Summary */}
          <div className="grid grid-cols-2 lg:grid-cols-4 bg-[#101318] border border-white/[0.08] rounded-lg divide-y lg:divide-y-0 lg:divide-x divide-white/[0.08]">
            <div className="p-4 space-y-1">
              <div className="text-xs text-slate-400">Domain Policy (p)</div>
              <div
                className={`text-base font-mono font-semibold ${
                  report.dmarc.policy === 'reject'
                    ? 'text-emerald-400'
                    : report.dmarc.policy === 'quarantine'
                      ? 'text-cyan-400'
                      : 'text-red-400'
                }`}
              >
                {report.dmarc.policy ?? 'missing'}
              </div>
            </div>
            <div className="p-4 space-y-1">
              <div className="text-xs text-slate-400">Subdomain Policy (sp)</div>
              <div className="text-base font-mono font-semibold text-slate-200">
                {report.dmarc.subdomainPolicy ?? `${report.dmarc.policy ?? 'none'} (inherited)`}
              </div>
            </div>
            <div className="p-4 space-y-1">
              <div className="text-xs text-slate-400">Enforcement Scope (pct)</div>
              <div className="text-base font-mono tabular-nums font-semibold text-slate-200">
                {report.dmarc.primaryRecord ? `${report.dmarc.percentage}%` : '—'}
              </div>
            </div>
            <div className="p-4 space-y-1">
              <div className="text-xs text-slate-400">Alignment (DKIM / SPF)</div>
              <div className="text-base font-mono font-semibold text-slate-200">
                {report.dmarc.adkim === 's' ? 'Strict' : 'Relaxed'} / {report.dmarc.aspf === 's' ? 'Strict' : 'Relaxed'}
              </div>
            </div>
          </div>

          {/* Parsed Tag Table */}
          {report.dmarc.tags.length > 0 && (
            <div className="bg-[#101318] border border-white/[0.08] rounded-lg overflow-hidden">
              <div className="px-5 py-3.5 border-b border-white/[0.07]">
                <h3 className="text-sm font-semibold text-white">Parsed DMARC Tags</h3>
              </div>
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-white/[0.07] bg-[#0D1016] text-slate-400">
                      <th className="py-2.5 px-5">Tag</th>
                      <th className="py-2.5 px-4">Value</th>
                      <th className="py-2.5 px-4">Meaning</th>
                      <th className="py-2.5 px-5 text-right">Syntax</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-white/[0.06]">
                    {report.dmarc.tags.map((t, idx) => (
                      <tr key={idx}>
                        <td className="py-2.5 px-5 font-mono text-cyan-400">{t.key}</td>
                        <td className="py-2.5 px-4 font-mono text-slate-200 break-all">{t.value || '—'}</td>
                        <td className="py-2.5 px-4 text-slate-400">{t.description}</td>
                        <td className="py-2.5 px-5 text-right">
                          {t.valid ? (
                            <span className="text-emerald-400">Valid</span>
                          ) : (
                            <span className="text-red-400">Invalid</span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          )}

          {/* External RUA Authorization Verification */}
          {report.dmarc.externalReportChecks.length > 0 && (
            <div className="bg-[#101318] border border-white/[0.08] rounded-lg p-5 space-y-3">
              <h3 className="text-sm font-semibold text-white">External Report Authorization Checks (RFC 7489 §7.1)</h3>
              <div className="divide-y divide-white/[0.06]">
                {report.dmarc.externalReportChecks.map((chk) => (
                  <div key={chk.uri} className="py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs">
                    <div className="space-y-0.5">
                      <div className="font-mono text-slate-200">{chk.uri}</div>
                      <div className="font-mono text-[11px] text-slate-500">Checked: {chk.recordChecked}</div>
                    </div>
                    {chk.authorized ? (
                      <span className="inline-flex items-center gap-1.5 text-emerald-400 font-medium">
                        <CheckCircle2 className="w-3.5 h-3.5" />
                        Authorized
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1.5 text-amber-400 font-medium">
                        <AlertTriangle className="w-3.5 h-3.5" />
                        Missing Authorization Record
                      </span>
                    )}
                  </div>
                ))}
              </div>
            </div>
          )}

          <DnsRecordBlock
            label="Recommended Hardened DMARC Record"
            type="TXT"
            host={report.dmarc.fqdn}
            value={report.dmarc.recommendedRecord}
          />
        </div>
      )}

      {/* TAB 5: MX & DNS CONSISTENCY */}
      {activeTab === 'mx' && (
        <div className="space-y-6">
          <div className="bg-[#101318] border border-white/[0.08] rounded-lg overflow-hidden">
            <div className="px-5 py-3.5 border-b border-white/[0.07] flex items-center justify-between">
              <h2 className="text-sm font-semibold text-white">Mail Exchange (MX) Records</h2>
              <span className="text-xs font-mono text-slate-400">
                {report.mx.isNullMx ? 'RFC 7505 Null MX' : `${report.mx.records.length} record(s)`}
              </span>
            </div>

            {report.mx.records.length === 0 ? (
              <div className="p-6 text-xs text-slate-400">
                No MX records were returned for <code className="text-cyan-400">{report.domain}</code>.
              </div>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse text-xs">
                  <thead>
                    <tr className="border-b border-white/[0.07] bg-[#0D1016] text-slate-400">
                      <th className="py-2.5 px-5 text-right w-20">Priority</th>
                      <th className="py-2.5 px-4">Mail Exchange Host</th>
                      <th className="py-2.5 px-4">Provider</th>
                      <th className="py-2.5 px-4">IPv4 (A)</th>
                      <th className="py-2.5 px-4">IPv6 (AAAA)</th>
                      <th className="py-2.5 px-5 text-right">Resolution</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-white/[0.06]">
                    {report.mx.records.map((mx, idx) => (
                      <tr key={`${mx.exchange}-${idx}`}>
                        <td className="py-3 px-5 text-right font-mono tabular-nums text-slate-300">
                          {mx.priority}
                        </td>
                        <td className="py-3 px-4 font-mono text-cyan-400">
                          {mx.exchange}
                          {mx.isCname && (
                            <div className="font-sans text-amber-400 mt-0.5">
                              CNAME violation → {mx.cnameTarget}
                            </div>
                          )}
                        </td>
                        <td className="py-3 px-4 text-slate-300">{mx.provider ?? 'Custom / Self-hosted'}</td>
                        <td className="py-3 px-4 font-mono text-slate-300">
                          {mx.ipv4.length > 0 ? mx.ipv4.slice(0, 3).join(', ') : '—'}
                        </td>
                        <td className="py-3 px-4 font-mono text-slate-400">
                          {mx.ipv6.length > 0 ? mx.ipv6.slice(0, 2).join(', ') : '—'}
                        </td>
                        <td className="py-3 px-5 text-right">
                          {mx.resolvable ? (
                            <span className="inline-flex items-center gap-1 text-emerald-400">
                              <CheckCircle2 className="w-3.5 h-3.5" />
                              OK
                            </span>
                          ) : (
                            <span className="inline-flex items-center gap-1 text-red-400">
                              <XCircle className="w-3.5 h-3.5" />
                              Unresolvable
                            </span>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>

          {/* Apex DNS Consistency */}
          <div className="grid grid-cols-1 md:grid-cols-3 bg-[#101318] border border-white/[0.08] rounded-lg divide-y md:divide-y-0 md:divide-x divide-white/[0.08]">
            <div className="p-4 space-y-2">
              <div className="text-xs font-medium text-slate-400">Apex A Records (IPv4)</div>
              {report.mx.apexA.length > 0 ? (
                <div className="space-y-1 font-mono text-xs text-slate-200">
                  {report.mx.apexA.map((ip) => (
                    <div key={ip}>{ip}</div>
                  ))}
                </div>
              ) : (
                <div className="text-xs text-slate-500">None</div>
              )}
            </div>

            <div className="p-4 space-y-2">
              <div className="text-xs font-medium text-slate-400">Apex AAAA Records (IPv6)</div>
              {report.mx.apexAAAA.length > 0 ? (
                <div className="space-y-1 font-mono text-xs text-slate-200 break-all">
                  {report.mx.apexAAAA.map((ip) => (
                    <div key={ip}>{ip}</div>
                  ))}
                </div>
              ) : (
                <div className="text-xs text-slate-500">None</div>
              )}
            </div>

            <div className="p-4 space-y-2">
              <div className="text-xs font-medium text-slate-400">Apex CNAME Check</div>
              {report.mx.apexCname.length > 0 ? (
                <div className="text-xs font-mono text-red-400">
                  {report.mx.apexCname.join(', ')} (RFC 1034 conflict)
                </div>
              ) : (
                <div className="text-xs text-emerald-400">Clean (no apex CNAME)</div>
              )}
            </div>
          </div>

          {/* Non-SPF Apex TXT Records */}
          {report.mx.otherTxtRecords.length > 0 && (
            <div className="bg-[#101318] border border-white/[0.08] rounded-lg p-5 space-y-3">
              <h3 className="text-sm font-semibold text-white">
                Other Apex TXT Records ({report.mx.otherTxtRecords.length})
              </h3>
              <div className="space-y-2">
                {report.mx.otherTxtRecords.map((txt, i) => (
                  <div
                    key={i}
                    className="px-3.5 py-2 bg-[#090B0E] border border-white/[0.06] rounded font-mono text-xs text-slate-300 break-all"
                  >
                    {txt}
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* DNS Resolution Errors */}
          <div className="bg-[#101318] border border-white/[0.08] rounded-lg p-5 space-y-3">
            <h3 className="text-sm font-semibold text-white">DNS Resolution Diagnostics</h3>
            {report.dnsErrors.length === 0 ? (
              <div className="text-xs text-emerald-400 flex items-center gap-2">
                <CheckCircle2 className="w-4 h-4" />
                Zero resolver timeouts, SERVFAIL, or refusal errors encountered during this audit.
              </div>
            ) : (
              <div className="divide-y divide-white/[0.06]">
                {report.dnsErrors.map((err, i) => (
                  <div key={i} className="py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs">
                    <div>
                      <span className="font-mono text-cyan-400">{err.recordType}</span>{' '}
                      <span className="font-mono text-slate-200">{err.hostname}</span>
                    </div>
                    <div className="text-red-400 font-mono">
                      {err.code} — {err.message}
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}

      {/* TAB 6: HISTORY & DIFF */}
      {activeTab === 'history' && (
        <div className="space-y-6">
          {historyLoading ? (
            <div className="p-8 bg-[#101318] border border-white/[0.08] rounded-lg text-xs text-slate-400">
              Loading persisted audit history…
            </div>
          ) : (
            <>
              {/* Diff vs Previous Audit */}
              {previousReport && (
                <div className="bg-[#101318] border border-white/[0.08] rounded-lg p-5 space-y-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <h3 className="text-sm font-semibold text-white">
                      Changes Since Previous Audit ({formatRelativeTime(previousReport.auditedAt)})
                    </h3>
                    <span className="text-xs font-mono text-slate-500">
                      {new Date(previousReport.auditedAt).toLocaleString()} → {new Date(report.auditedAt).toLocaleString()}
                    </span>
                  </div>
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
                    {[
                      {
                        label: 'SPF Record',
                        prev: previousReport.spf.primaryRecord ?? 'None',
                        curr: report.spf.primaryRecord ?? 'None',
                      },
                      {
                        label: 'DMARC Record',
                        prev: previousReport.dmarc.primaryRecord ?? 'None',
                        curr: report.dmarc.primaryRecord ?? 'None',
                      },
                      {
                        label: 'SPF Lookup Count',
                        prev: `${previousReport.spf.dnsLookupCount} / 10`,
                        curr: `${report.spf.dnsLookupCount} / 10`,
                      },
                      {
                        label: 'Discovered DKIM Selectors',
                        prev: previousReport.dkim.discoveredSelectors.map((s) => s.selector).join(', ') || 'None',
                        curr: report.dkim.discoveredSelectors.map((s) => s.selector).join(', ') || 'None',
                      },
                    ].map((row) => {
                      const changed = row.prev !== row.curr;
                      return (
                        <div
                          key={row.label}
                          className="p-3.5 bg-[#090B0E] border border-white/[0.06] rounded space-y-1.5"
                        >
                          <div className="flex items-center justify-between">
                            <span className="text-slate-400 font-medium">{row.label}</span>
                            <span className={changed ? 'text-amber-400 font-medium' : 'text-slate-500'}>
                              {changed ? 'Changed' : 'Unchanged'}
                            </span>
                          </div>
                          {changed ? (
                            <div className="space-y-1 font-mono text-[11px] break-all">
                              <div className="text-red-300/80">- {row.prev}</div>
                              <div className="text-emerald-300">+ {row.curr}</div>
                            </div>
                          ) : (
                            <div className="font-mono text-[11px] text-slate-400 break-all">{row.curr}</div>
                          )}
                        </div>
                      );
                    })}
                  </div>
                </div>
              )}

              {/* Findings Trend Chart when ≥2 audits exist */}
              {historyChartData.length >= 2 && (
                <div className="bg-[#101318] border border-white/[0.08] rounded-lg p-5 space-y-3">
                  <h3 className="text-sm font-semibold text-white">Historical Findings &amp; SPF Lookups</h3>
                  <div className="h-52 w-full">
                    <ResponsiveContainer width="100%" height="100%">
                      <LineChart data={historyChartData} margin={{ top: 8, right: 16, left: -16, bottom: 0 }}>
                        <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.06)" vertical={false} />
                        <XAxis
                          dataKey="time"
                          tick={{ fill: '#94A3B8', fontSize: 11, fontFamily: 'IBM Plex Mono' }}
                          axisLine={{ stroke: 'rgba(255,255,255,0.08)' }}
                          tickLine={false}
                        />
                        <YAxis
                          allowDecimals={false}
                          tick={{ fill: '#64748B', fontSize: 11, fontFamily: 'IBM Plex Mono' }}
                          axisLine={false}
                          tickLine={false}
                        />
                        <Tooltip
                          contentStyle={{
                            backgroundColor: '#0C0F14',
                            border: '1px solid rgba(255,255,255,0.12)',
                            borderRadius: '6px',
                            fontSize: '12px',
                          }}
                        />
                        <Line
                          type="monotone"
                          dataKey="criticalHigh"
                          name="Critical + High"
                          stroke="#EF4444"
                          strokeWidth={2}
                          dot={{ r: 3 }}
                        />
                        <Line
                          type="monotone"
                          dataKey="medium"
                          name="Medium"
                          stroke="#F59E0B"
                          strokeWidth={2}
                          dot={{ r: 3 }}
                        />
                        <Line
                          type="monotone"
                          dataKey="spfLookups"
                          name="SPF Lookups"
                          stroke="#22D3EE"
                          strokeWidth={2}
                          dot={{ r: 3 }}
                        />
                      </LineChart>
                    </ResponsiveContainer>
                  </div>
                </div>
              )}

              {/* Historical Runs Table */}
              <div className="bg-[#101318] border border-white/[0.08] rounded-lg overflow-hidden">
                <div className="px-5 py-3.5 border-b border-white/[0.07]">
                  <h3 className="text-sm font-semibold text-white">
                    Persisted Audit Snapshots for {report.domain} ({history.length})
                  </h3>
                </div>
                <div className="overflow-x-auto">
                  <table className="w-full text-left border-collapse text-xs">
                    <thead>
                      <tr className="border-b border-white/[0.07] bg-[#0D1016] text-slate-400">
                        <th className="py-2.5 px-5">Timestamp</th>
                        <th className="py-2.5 px-4">Posture</th>
                        <th className="py-2.5 px-4">SPF Lookups</th>
                        <th className="py-2.5 px-4">DMARC</th>
                        <th className="py-2.5 px-4">Findings (C/H/M/L)</th>
                        <th className="py-2.5 px-5 text-right">Duration</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-white/[0.06]">
                      {history.map((h) => {
                        const isCurrent = h.id === report.id;
                        return (
                          <tr
                            key={h.id ?? h.auditedAt}
                            onClick={() => h.id && onSelectAudit(h.id)}
                            className={`transition-colors cursor-pointer ${
                              isCurrent ? 'bg-blue-500/[0.07]' : 'hover:bg-white/[0.025]'
                            }`}
                          >
                            <td className="py-3 px-5 font-mono tabular-nums text-slate-200">
                              {new Date(h.auditedAt).toLocaleString()}
                              {isCurrent && <span className="ml-2 text-blue-400 font-sans">(viewing)</span>}
                            </td>
                            <td className="py-3 px-4">
                              <PostureLabel posture={h.posture} />
                            </td>
                            <td className="py-3 px-4 font-mono tabular-nums text-slate-300">
                              {h.spf.dnsLookupCount} / 10
                            </td>
                            <td className="py-3 px-4 font-mono text-slate-300">
                              {h.dmarc.policy ? `p=${h.dmarc.policy}` : 'missing'}
                            </td>
                            <td className="py-3 px-4 font-mono tabular-nums text-slate-300">
                              {h.counts.critical} / {h.counts.high} / {h.counts.medium} / {h.counts.low}
                            </td>
                            <td className="py-3 px-5 text-right font-mono tabular-nums text-slate-400">
                              {h.durationMs} ms
                            </td>
                          </tr>
                        );
                      })}
                    </tbody>
                  </table>
                </div>
              </div>
            </>
          )}
        </div>
      )}
    </div>
  );
}
