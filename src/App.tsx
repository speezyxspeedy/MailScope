import { useCallback, useEffect, useState } from 'react';
import { Download, Loader2, Menu, Plus, RefreshCw } from 'lucide-react';
import type { AuditReport, OverviewStats } from './engine/types.ts';
import { fetchAuditById, fetchOverview, runLiveAudit } from './lib/api.ts';
import { AuditReportView } from './components/AuditReportView.tsx';
import { CliDocsView } from './components/CliDocsView.tsx';
import { HistoryView } from './components/HistoryView.tsx';
import { NewDomainView } from './components/NewDomainView.tsx';
import { OverviewView } from './components/OverviewView.tsx';
import { Sidebar, type NavSection } from './components/Sidebar.tsx';

export default function App() {
  const [section, setSection] = useState<NavSection>('overview');
  const [overview, setOverview] = useState<OverviewStats | null>(null);
  const [overviewLoading, setOverviewLoading] = useState(true);
  const [activeReport, setActiveReport] = useState<AuditReport | null>(null);
  const [isAuditing, setIsAuditing] = useState(false);
  const [auditError, setAuditError] = useState<string | null>(null);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [historyRefreshTick, setHistoryRefreshTick] = useState(0);

  const loadOverview = useCallback(async () => {
    try {
      const data = await fetchOverview();
      setOverview(data);
    } catch (err) {
      console.error('Failed to load overview:', err);
    } finally {
      setOverviewLoading(false);
    }
  }, []);

  useEffect(() => {
    loadOverview();
  }, [loadOverview]);

  const handleRunAudit = useCallback(
    async (domain: string, customSelectors?: string[]) => {
      setIsAuditing(true);
      setAuditError(null);
      try {
        const report = await runLiveAudit(domain, customSelectors);
        setActiveReport(report);
        setSection('report');
        setHistoryRefreshTick((t) => t + 1);
        await loadOverview();
      } catch (err) {
        const message = err instanceof Error ? err.message : 'Live DNS audit failed.';
        setAuditError(message);
      } finally {
        setIsAuditing(false);
      }
    },
    [loadOverview]
  );

  const handleSelectAudit = useCallback(async (auditId: string) => {
    setAuditError(null);
    try {
      const report = await fetchAuditById(auditId);
      setActiveReport(report);
      setSection('report');
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Unable to load audit report.';
      setAuditError(message);
    }
  }, []);

  const handleExportJson = () => {
    if (!activeReport) return;
    const blob = new Blob([JSON.stringify(activeReport, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `mailscope-${activeReport.domain}-${activeReport.auditedAt.slice(0, 10)}.json`;
    link.click();
    URL.revokeObjectURL(url);
  };

  const breadcrumbLabel = (() => {
    if (section === 'overview') return ['Overview'];
    if (section === 'new-domain') return ['New Domain'];
    if (section === 'history') return ['Audit History'];
    if (section === 'cli') return ['CLI & Reference'];
    if (section === 'report' && activeReport) return ['Audits', activeReport.domain];
    return ['Overview'];
  })();

  return (
    <div className="min-h-screen bg-[#090B0E] text-[#E6EDF3] flex">
      <Sidebar
        activeSection={section}
        activeDomain={activeReport?.domain}
        domains={overview?.domains ?? []}
        onNavigate={(next) => {
          setAuditError(null);
          setSection(next);
        }}
        onSelectAudit={handleSelectAudit}
        mobileOpen={mobileMenuOpen}
        onCloseMobile={() => setMobileMenuOpen(false)}
      />

      <div className="flex-1 min-w-0 flex flex-col">
        {/* Contextual Workspace Top Header */}
        <header className="sticky top-0 z-30 h-14 px-6 bg-[#090B0E]/95 backdrop-blur-sm border-b border-white/[0.08] flex items-center justify-between gap-4">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileMenuOpen(true)}
              aria-label="Open navigation menu"
              className="lg:hidden p-1.5 -ml-1.5 text-slate-400 hover:text-white rounded cursor-pointer"
            >
              <Menu className="w-5 h-5" />
            </button>

            <nav aria-label="Breadcrumb" className="flex items-center gap-2 text-sm min-w-0">
              {breadcrumbLabel.map((crumb, idx) => (
                <span key={crumb} className="flex items-center gap-2 min-w-0">
                  {idx > 0 && <span className="text-slate-600">/</span>}
                  {idx === 0 && breadcrumbLabel.length > 1 ? (
                    <button
                      type="button"
                      onClick={() => setSection('overview')}
                      className="text-slate-400 hover:text-white transition-colors whitespace-nowrap cursor-pointer"
                    >
                      {crumb}
                    </button>
                  ) : (
                    <span
                      className={`truncate ${
                        section === 'report' && idx === 1
                          ? 'font-mono text-white font-medium'
                          : 'text-slate-200 font-medium'
                      }`}
                    >
                      {crumb}
                    </span>
                  )}
                </span>
              ))}
            </nav>
          </div>

          <div className="flex items-center gap-2.5 shrink-0">
            {section === 'report' && activeReport ? (
              <>
                <button
                  type="button"
                  onClick={handleExportJson}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-300 hover:text-white bg-[#101318] hover:bg-[#171C25] border border-white/[0.08] rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                >
                  <Download className="w-3.5 h-3.5" />
                  Export JSON
                </button>
                <button
                  type="button"
                  disabled={isAuditing}
                  onClick={() =>
                    handleRunAudit(activeReport.domain, activeReport.dkim.customSelectors)
                  }
                  className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-medium text-white bg-blue-600 hover:bg-blue-500 disabled:bg-blue-600/40 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer disabled:cursor-not-allowed"
                >
                  {isAuditing ? (
                    <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  ) : (
                    <RefreshCw className="w-3.5 h-3.5" />
                  )}
                  Re-run Audit
                </button>
              </>
            ) : (
              section !== 'new-domain' && (
                <button
                  type="button"
                  onClick={() => {
                    setAuditError(null);
                    setSection('new-domain');
                  }}
                  className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-medium text-white bg-blue-600 hover:bg-blue-500 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                >
                  <Plus className="w-3.5 h-3.5" />
                  New Domain
                </button>
              )
            )}
          </div>
        </header>

        {/* Main Viewport */}
        <main className="flex-1">
          {section === 'overview' && (
            <OverviewView
              overview={overview}
              loading={overviewLoading}
              isAuditing={isAuditing}
              auditError={auditError}
              onRunAudit={handleRunAudit}
              onSelectAudit={handleSelectAudit}
              onNavigateNewDomain={() => {
                setAuditError(null);
                setSection('new-domain');
              }}
            />
          )}

          {section === 'new-domain' && (
            <NewDomainView
              isAuditing={isAuditing}
              error={auditError}
              onRunAudit={handleRunAudit}
            />
          )}

          {section === 'report' && activeReport && (
            <AuditReportView
              report={activeReport}
              isAuditing={isAuditing}
              onReAudit={handleRunAudit}
              onSelectAudit={handleSelectAudit}
            />
          )}

          {section === 'history' && (
            <HistoryView
              refreshTrigger={historyRefreshTick}
              isAuditing={isAuditing}
              onSelectAudit={handleSelectAudit}
              onReAudit={handleRunAudit}
              onHistoryMutated={() => {
                loadOverview();
                setHistoryRefreshTick((t) => t + 1);
              }}
            />
          )}

          {section === 'cli' && <CliDocsView />}
        </main>
      </div>
    </div>
  );
}
