import { useState, type FormEvent } from 'react';
import {
  ArrowRight,
  Loader2,
  RefreshCw,
  Search,
  ShieldAlert,
} from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import type { OverviewStats } from '../engine/types.ts';
import { formatRelativeTime, PostureLabel, ProtocolStatusText } from './StatusIndicators.tsx';

interface OverviewViewProps {
  overview: OverviewStats | null;
  loading: boolean;
  isAuditing: boolean;
  auditError: string | null;
  onRunAudit: (domain: string, customSelectors?: string[]) => Promise<void>;
  onSelectAudit: (auditId: string) => void;
  onNavigateNewDomain: () => void;
}

const QUICK_TEST_DOMAINS = ['google.com', 'github.com', 'cloudflare.com', 'stripe.com', 'example.com'];

export function OverviewView({
  overview,
  loading,
  isAuditing,
  auditError,
  onRunAudit,
  onSelectAudit,
  onNavigateNewDomain,
}: OverviewViewProps) {
  const [quickDomain, setQuickDomain] = useState('');
  const [tableSearch, setTableSearch] = useState('');

  const handleQuickAudit = async (e: FormEvent) => {
    e.preventDefault();
    if (!quickDomain.trim() || isAuditing) return;
    await onRunAudit(quickDomain.trim());
    setQuickDomain('');
  };

  if (loading && !overview) {
    return (
      <div className="max-w-6xl mx-auto px-6 py-8 space-y-6">
        <div className="h-8 w-56 bg-white/[0.04] rounded" />
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
          {[0, 1, 2, 3].map((i) => (
            <div key={i} className="h-24 bg-[#101318] border border-white/[0.06] rounded-md" />
          ))}
        </div>
        <div className="h-64 bg-[#101318] border border-white/[0.06] rounded-md" />
      </div>
    );
  }

  const domains = overview?.domains ?? [];
  const filteredDomains = tableSearch.trim()
    ? domains.filter((d) => d.domain.toLowerCase().includes(tableSearch.trim().toLowerCase()))
    : domains;

  const totalDomains = overview?.totalDomains ?? 0;

  const protocolChartData = overview
    ? [
        { name: 'SPF Valid', count: overview.protocolCoverage.spfValid },
        { name: 'DKIM Found', count: overview.protocolCoverage.dkimFound },
        { name: 'DMARC Enforced', count: overview.protocolCoverage.dmarcEnforced },
        { name: 'MX Ready', count: overview.protocolCoverage.mxConfigured },
      ]
    : [];

  return (
    <div className="max-w-6xl mx-auto px-6 py-8 space-y-8">
      {/* Header + Inline Live Audit Bar */}
      <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-6">
        <div className="space-y-1.5">
          <h1 className="text-2xl font-semibold tracking-tight text-white text-balance">
            Email Domain Security Overview
          </h1>
          <p className="text-sm text-slate-400">
            Understand your email domain. Detect SPF, DKIM, DMARC, and MX misconfigurations before attackers do.
          </p>
        </div>

        <form onSubmit={handleQuickAudit} className="flex items-center gap-2 w-full lg:w-auto">
          <input
            type="text"
            value={quickDomain}
            onChange={(e) => setQuickDomain(e.target.value)}
            placeholder="Inspect domain (e.g. example.com)"
            spellCheck={false}
            disabled={isAuditing}
            className="flex-1 lg:w-72 px-3.5 py-2 bg-[#101318] border border-white/[0.1] rounded-md text-sm font-mono text-white placeholder:text-slate-500 focus:outline-none focus:border-blue-500 focus:ring-1 focus:ring-blue-500 disabled:opacity-60"
          />
          <button
            type="submit"
            disabled={isAuditing || !quickDomain.trim()}
            className="inline-flex items-center gap-2 px-4 py-2 bg-blue-600 hover:bg-blue-500 disabled:bg-blue-600/40 text-white text-sm font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer disabled:cursor-not-allowed"
          >
            {isAuditing ? <Loader2 className="w-4 h-4 animate-spin" /> : <ArrowRight className="w-4 h-4" />}
            {isAuditing ? 'Auditing…' : 'Audit'}
          </button>
        </form>
      </div>

      {auditError && (
        <div
          role="alert"
          className="flex items-start gap-2.5 p-3.5 bg-red-500/[0.08] border border-red-500/25 rounded-md text-sm text-red-300"
        >
          <ShieldAlert className="w-4 h-4 text-red-400 shrink-0 mt-0.5" />
          <span>{auditError}</span>
        </div>
      )}

      {/* Empty State when no audits have been run yet */}
      {totalDomains === 0 ? (
        <div className="bg-[#101318] border border-white/[0.08] rounded-lg p-8 space-y-6">
          <div className="max-w-xl space-y-2">
            <h2 className="text-lg font-semibold text-white">No domains audited yet</h2>
            <p className="text-sm text-slate-400 leading-relaxed">
              Run a real-time public DNS audit against any domain to inspect its SPF lookup chain, DKIM public
              keys, DMARC policy enforcement, and MX routing. All completed audits are stored persistently in SQLite
              so you can track changes over time.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <span className="text-xs text-slate-500 mr-1">Run live audit on:</span>
            {QUICK_TEST_DOMAINS.map((dom) => (
              <button
                key={dom}
                type="button"
                disabled={isAuditing}
                onClick={() => onRunAudit(dom)}
                className="px-3 py-1.5 bg-[#151921] hover:bg-[#1C222D] border border-white/[0.08] hover:border-blue-500/40 rounded text-xs font-mono text-cyan-400 transition-colors cursor-pointer disabled:opacity-50"
              >
                {dom}
              </button>
            ))}
          </div>

          <div className="pt-2">
            <button
              type="button"
              onClick={onNavigateNewDomain}
              className="inline-flex items-center gap-2 px-4 py-2 bg-blue-600 hover:bg-blue-500 text-white text-sm font-medium rounded-md transition-colors cursor-pointer"
            >
              Configure Audit with Custom DKIM Selectors
              <ArrowRight className="w-4 h-4" />
            </button>
          </div>
        </div>
      ) : (
        <>
          {/* 4-Column Factual KPI Strip (Hairline Divider Architecture) */}
          <div className="grid grid-cols-2 lg:grid-cols-4 bg-[#101318] border border-white/[0.08] rounded-lg divide-y lg:divide-y-0 lg:divide-x divide-white/[0.08]">
            <div className="p-5 space-y-1">
              <div className="text-xs text-slate-400">Audited Domains</div>
              <div className="text-2xl font-semibold font-mono tabular-nums text-white">
                {overview?.totalDomains ?? 0}
              </div>
              <div className="text-xs text-slate-500 font-mono tabular-nums">
                {overview?.totalAudits ?? 0} total runs stored
              </div>
            </div>

            <div className="p-5 space-y-1">
              <div className="text-xs text-slate-400">Protected Posture</div>
              <div className="text-2xl font-semibold font-mono tabular-nums text-emerald-400">
                {overview?.postureBreakdown.Protected ?? 0}
                <span className="text-sm font-normal text-slate-500"> / {totalDomains}</span>
              </div>
              <div className="text-xs text-slate-500 tabular-nums">
                {overview?.postureBreakdown['Partially Configured'] ?? 0} partial · {overview?.postureBreakdown['At Risk'] ?? 0} at risk
              </div>
            </div>

            <div className="p-5 space-y-1">
              <div className="text-xs text-slate-400">DMARC Enforcement</div>
              <div className="text-2xl font-semibold font-mono tabular-nums text-cyan-400">
                {overview?.protocolCoverage.dmarcEnforced ?? 0}
                <span className="text-sm font-normal text-slate-500"> / {totalDomains}</span>
              </div>
              <div className="text-xs text-slate-500">quarantine or reject active</div>
            </div>

            <div className="p-5 space-y-1">
              <div className="text-xs text-slate-400">Open Critical &amp; High Findings</div>
              <div
                className={`text-2xl font-semibold font-mono tabular-nums ${
                  (overview?.severityTotals.critical ?? 0) + (overview?.severityTotals.high ?? 0) > 0
                    ? 'text-red-400'
                    : 'text-slate-200'
                }`}
              >
                {(overview?.severityTotals.critical ?? 0) + (overview?.severityTotals.high ?? 0)}
              </div>
              <div className="text-xs text-slate-500 font-mono tabular-nums">
                {overview?.severityTotals.critical ?? 0} critical · {overview?.severityTotals.high ?? 0} high · {overview?.severityTotals.medium ?? 0} medium
              </div>
            </div>
          </div>

          {/* Protocol Adoption Chart + Severity Breakdown */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            <div className="lg:col-span-2 bg-[#101318] border border-white/[0.08] rounded-lg p-5 space-y-4">
              <div className="flex items-center justify-between">
                <div>
                  <h2 className="text-sm font-semibold text-white">Protocol Coverage Across Audited Domains</h2>
                  <p className="text-xs text-slate-500">
                    Count of unique domains with passing or active configurations in their latest audit
                  </p>
                </div>
                <span className="text-xs font-mono tabular-nums text-slate-400">
                  n = {totalDomains}
                </span>
              </div>
              <div className="h-52 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={protocolChartData} margin={{ top: 8, right: 16, left: -16, bottom: 0 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke="rgba(255,255,255,0.06)" vertical={false} />
                    <XAxis
                      dataKey="name"
                      tick={{ fill: '#94A3B8', fontSize: 12 }}
                      axisLine={{ stroke: 'rgba(255,255,255,0.08)' }}
                      tickLine={false}
                    />
                    <YAxis
                      allowDecimals={false}
                      domain={[0, Math.max(totalDomains, 1)]}
                      tick={{ fill: '#64748B', fontSize: 11, fontFamily: 'IBM Plex Mono' }}
                      axisLine={false}
                      tickLine={false}
                    />
                    <Tooltip
                      cursor={{ fill: 'rgba(255,255,255,0.03)' }}
                      contentStyle={{
                        backgroundColor: '#0C0F14',
                        border: '1px solid rgba(255,255,255,0.12)',
                        borderRadius: '6px',
                        fontSize: '12px',
                        color: '#E6EDF3',
                      }}
                    />
                    <Bar dataKey="count" name="Domains" fill="#3B82F6" radius={[3, 3, 0, 0]} maxBarSize={48} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="bg-[#101318] border border-white/[0.08] rounded-lg p-5 flex flex-col justify-between space-y-4">
              <div className="space-y-1">
                <h2 className="text-sm font-semibold text-white">Findings Distribution</h2>
                <p className="text-xs text-slate-500">Aggregated from latest snapshot per domain</p>
              </div>

              <div className="space-y-3">
                {[
                  { label: 'Critical', value: overview?.severityTotals.critical ?? 0, bar: 'bg-red-500', text: 'text-red-400' },
                  { label: 'High', value: overview?.severityTotals.high ?? 0, bar: 'bg-red-400/80', text: 'text-red-300' },
                  { label: 'Medium', value: overview?.severityTotals.medium ?? 0, bar: 'bg-amber-500', text: 'text-amber-400' },
                  { label: 'Low', value: overview?.severityTotals.low ?? 0, bar: 'bg-cyan-500', text: 'text-cyan-400' },
                ].map((row) => {
                  const totalFindings =
                    (overview?.severityTotals.critical ?? 0) +
                    (overview?.severityTotals.high ?? 0) +
                    (overview?.severityTotals.medium ?? 0) +
                    (overview?.severityTotals.low ?? 0);
                  const pct = totalFindings > 0 ? Math.round((row.value / totalFindings) * 100) : 0;
                  return (
                    <div key={row.label} className="space-y-1.5">
                      <div className="flex items-center justify-between text-xs">
                        <span className={row.text}>{row.label}</span>
                        <span className="font-mono tabular-nums text-slate-300">
                          {row.value} <span className="text-slate-500">({pct}%)</span>
                        </span>
                      </div>
                      <div className="h-1.5 w-full bg-white/[0.05] rounded-full overflow-hidden">
                        <div className={`h-full ${row.bar} transition-all`} style={{ width: `${pct}%` }} />
                      </div>
                    </div>
                  );
                })}
              </div>

              <div className="pt-3 border-t border-white/[0.06] text-xs text-slate-500">
                Re-audit domains after DNS propagation to verify remediation.
              </div>
            </div>
          </div>

          {/* Monitored / Audited Domains Table */}
          <div className="bg-[#101318] border border-white/[0.08] rounded-lg overflow-hidden">
            <div className="px-5 py-4 border-b border-white/[0.07] flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div>
                <h2 className="text-sm font-semibold text-white">Audited Domains</h2>
                <p className="text-xs text-slate-500">Latest DNS posture and authentication status per domain</p>
              </div>
              <div className="relative">
                <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  type="text"
                  value={tableSearch}
                  onChange={(e) => setTableSearch(e.target.value)}
                  placeholder="Filter domains…"
                  className="pl-8 pr-3 py-1.5 bg-[#090B0E] border border-white/[0.09] rounded text-xs text-slate-200 placeholder:text-slate-500 focus:outline-none focus:border-blue-500 w-full sm:w-56"
                />
              </div>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-white/[0.07] text-[11px] font-medium text-slate-400 bg-[#0D1016]">
                    <th className="py-2.5 px-5">Domain</th>
                    <th className="py-2.5 px-4">Posture</th>
                    <th className="py-2.5 px-4">SPF</th>
                    <th className="py-2.5 px-4">DKIM</th>
                    <th className="py-2.5 px-4">DMARC</th>
                    <th className="py-2.5 px-4">MX</th>
                    <th className="py-2.5 px-4 text-right">SPF Lookups</th>
                    <th className="py-2.5 px-4 text-right">Last Audited</th>
                    <th className="py-2.5 px-5 text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-white/[0.06] text-xs">
                  {filteredDomains.map((item) => {
                    const a = item.latestAudit;
                    return (
                      <tr
                        key={item.domain}
                        onClick={() => onSelectAudit(a.id)}
                        className="hover:bg-white/[0.025] transition-colors cursor-pointer"
                      >
                        <td className="py-3 px-5">
                          <div className="font-mono text-sm text-cyan-400 font-medium">{item.domain}</div>
                          <div className="text-[11px] text-slate-500 font-mono tabular-nums">
                            {item.auditCount} {item.auditCount === 1 ? 'audit' : 'audits'}
                          </div>
                        </td>
                        <td className="py-3 px-4">
                          <PostureLabel posture={a.posture} />
                        </td>
                        <td className="py-3 px-4">
                          <ProtocolStatusText status={a.spfStatus} />
                        </td>
                        <td className="py-3 px-4">
                          <ProtocolStatusText status={a.dkimStatus} />
                        </td>
                        <td className="py-3 px-4">
                          <div className="flex flex-col">
                            <ProtocolStatusText status={a.dmarcStatus} />
                            {a.dmarcPolicy && (
                              <span className="text-[11px] font-mono text-slate-500 mt-0.5">
                                p={a.dmarcPolicy}
                              </span>
                            )}
                          </div>
                        </td>
                        <td className="py-3 px-4">
                          <ProtocolStatusText status={a.mxStatus} />
                        </td>
                        <td className="py-3 px-4 text-right font-mono tabular-nums">
                          <span className={a.spfLookups > 10 ? 'text-red-400 font-semibold' : 'text-slate-300'}>
                            {a.spfLookups} / 10
                          </span>
                        </td>
                        <td className="py-3 px-4 text-right text-slate-400 font-mono tabular-nums whitespace-nowrap">
                          {formatRelativeTime(a.createdAt)}
                        </td>
                        <td className="py-3 px-5 text-right">
                          <button
                            type="button"
                            disabled={isAuditing}
                            onClick={(e) => {
                              e.stopPropagation();
                              onRunAudit(item.domain);
                            }}
                            title={`Re-audit ${item.domain}`}
                            className="inline-flex items-center gap-1.5 px-2.5 py-1 text-xs text-slate-300 hover:text-white bg-[#151921] hover:bg-[#1E2532] border border-white/[0.08] rounded transition-colors cursor-pointer disabled:opacity-50"
                          >
                            <RefreshCw className="w-3 h-3" />
                            Re-run
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                  {filteredDomains.length === 0 && (
                    <tr>
                      <td colSpan={9} className="py-8 text-center text-slate-500">
                        No domains match &ldquo;{tableSearch}&rdquo;.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
