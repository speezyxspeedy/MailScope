import { useEffect, useState } from 'react';
import { RefreshCw, Search, Trash2 } from 'lucide-react';
import type { AuditSummary, OverallPosture } from '../engine/types.ts';
import { deleteAuditById, fetchAuditHistory } from '../lib/api.ts';
import { formatRelativeTime, PostureLabel, ProtocolStatusText } from './StatusIndicators.tsx';

interface HistoryViewProps {
  refreshTrigger: number;
  isAuditing: boolean;
  onSelectAudit: (auditId: string) => void;
  onReAudit: (domain: string) => Promise<void>;
  onHistoryMutated: () => void;
}

const POSTURE_FILTERS: { value: '' | OverallPosture; label: string }[] = [
  { value: '', label: 'All Postures' },
  { value: 'Protected', label: 'Protected' },
  { value: 'Partially Configured', label: 'Partially Configured' },
  { value: 'At Risk', label: 'At Risk' },
  { value: 'DNS Failure', label: 'DNS Failure' },
];

export function HistoryView({
  refreshTrigger,
  isAuditing,
  onSelectAudit,
  onReAudit,
  onHistoryMutated,
}: HistoryViewProps) {
  const [audits, setAudits] = useState<AuditSummary[]>([]);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState('');
  const [posture, setPosture] = useState<'' | OverallPosture>('');

  const load = async () => {
    setLoading(true);
    try {
      const data = await fetchAuditHistory({
        search: search.trim() || undefined,
        posture: posture || undefined,
        limit: 100,
      });
      setAudits(data);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    const timer = setTimeout(() => {
      load();
    }, 150);
    return () => clearTimeout(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [search, posture, refreshTrigger]);

  const handleDelete = async (id: string) => {
    await deleteAuditById(id);
    setAudits((prev) => prev.filter((a) => a.id !== id));
    onHistoryMutated();
  };

  return (
    <div className="max-w-6xl mx-auto px-6 py-8 space-y-6">
      <div className="space-y-1">
        <h1 className="text-2xl font-semibold tracking-tight text-white">Audit History</h1>
        <p className="text-sm text-slate-400">
          Persistent SQLite log of all DNS authentication audits executed through MailScope.
        </p>
      </div>

      {/* Filter Bar */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-1 p-1 bg-[#101318] border border-white/[0.08] rounded-md">
          {POSTURE_FILTERS.map((f) => (
            <button
              key={f.label}
              type="button"
              onClick={() => setPosture(f.value)}
              className={`px-3 py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap cursor-pointer ${
                posture === f.value
                  ? 'bg-[#1D2432] text-white'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {f.label}
            </button>
          ))}
        </div>

        <div className="relative w-full md:w-64">
          <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search domain…"
            className="w-full pl-8 pr-3 py-2 bg-[#101318] border border-white/[0.09] rounded-md text-xs text-slate-200 placeholder:text-slate-500 focus:outline-none focus:border-blue-500"
          />
        </div>
      </div>

      {/* History Table */}
      <div className="bg-[#101318] border border-white/[0.08] rounded-lg overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-white/[0.07] bg-[#0D1016] text-slate-400">
                <th className="py-2.5 px-5">Domain</th>
                <th className="py-2.5 px-4">Posture</th>
                <th className="py-2.5 px-4">SPF</th>
                <th className="py-2.5 px-4">DKIM</th>
                <th className="py-2.5 px-4">DMARC</th>
                <th className="py-2.5 px-4">Findings (C/H/M/L)</th>
                <th className="py-2.5 px-4 text-right">Audited</th>
                <th className="py-2.5 px-5 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-white/[0.06]">
              {loading && audits.length === 0 ? (
                <tr>
                  <td colSpan={8} className="py-8 text-center text-slate-500">
                    Loading audit records…
                  </td>
                </tr>
              ) : audits.length === 0 ? (
                <tr>
                  <td colSpan={8} className="py-10 text-center text-slate-500">
                    No persisted audits match the current filter.
                  </td>
                </tr>
              ) : (
                audits.map((a) => (
                  <tr
                    key={a.id}
                    onClick={() => onSelectAudit(a.id)}
                    className="hover:bg-white/[0.025] transition-colors cursor-pointer"
                  >
                    <td className="py-3 px-5 font-mono text-sm text-cyan-400 font-medium">{a.domain}</td>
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
                      <ProtocolStatusText status={a.dmarcStatus} />
                    </td>
                    <td className="py-3 px-4 font-mono tabular-nums text-slate-300">
                      <span className={a.criticalCount > 0 ? 'text-red-400 font-semibold' : ''}>{a.criticalCount}</span>
                      {' / '}
                      <span className={a.highCount > 0 ? 'text-red-300' : ''}>{a.highCount}</span>
                      {' / '}
                      <span className={a.mediumCount > 0 ? 'text-amber-400' : ''}>{a.mediumCount}</span>
                      {' / '}
                      <span>{a.lowCount}</span>
                    </td>
                    <td className="py-3 px-4 text-right font-mono tabular-nums text-slate-400 whitespace-nowrap">
                      {formatRelativeTime(a.createdAt)}
                    </td>
                    <td className="py-3 px-5 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-1.5" onClick={(e) => e.stopPropagation()}>
                        <button
                          type="button"
                          disabled={isAuditing}
                          onClick={() => onReAudit(a.domain)}
                          title="Re-audit domain"
                          className="p-1.5 text-slate-400 hover:text-white hover:bg-white/[0.06] rounded transition-colors cursor-pointer disabled:opacity-40"
                        >
                          <RefreshCw className="w-3.5 h-3.5" />
                        </button>
                        <button
                          type="button"
                          onClick={() => handleDelete(a.id)}
                          title="Delete audit record"
                          className="p-1.5 text-slate-400 hover:text-red-400 hover:bg-red-500/10 rounded transition-colors cursor-pointer"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
