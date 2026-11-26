import {
  Clock,
  Globe,
  LayoutGrid,
  PlusCircle,
  Radar,
  Terminal,
  X,
} from 'lucide-react';
import type { DomainOverviewItem } from '../engine/types.ts';

export type NavSection = 'overview' | 'new-domain' | 'history' | 'cli' | 'report';

interface SidebarProps {
  activeSection: NavSection;
  activeDomain?: string;
  domains: DomainOverviewItem[];
  onNavigate: (section: NavSection) => void;
  onSelectAudit: (auditId: string) => void;
  mobileOpen: boolean;
  onCloseMobile: () => void;
}

export function Sidebar({
  activeSection,
  activeDomain,
  domains,
  onNavigate,
  onSelectAudit,
  mobileOpen,
  onCloseMobile,
}: SidebarProps) {
  const navItems: { id: NavSection; label: string; icon: typeof LayoutGrid }[] = [
    { id: 'overview', label: 'Overview', icon: LayoutGrid },
    { id: 'new-domain', label: 'New Domain', icon: PlusCircle },
    { id: 'history', label: 'Audit History', icon: Clock },
    { id: 'cli', label: 'CLI & Reference', icon: Terminal },
  ];

  const postureTextColor = (posture: string) => {
    if (posture === 'Protected') return 'text-emerald-400';
    if (posture === 'Partially Configured') return 'text-amber-400';
    return 'text-red-400';
  };

  const content = (
    <div className="flex flex-col h-full bg-[#0C0F14] border-r border-white/[0.08] w-[252px] shrink-0">
      {/* Brand Lockup */}
      <div className="px-5 py-5 border-b border-white/[0.07] flex items-start justify-between gap-2">
        <button
          type="button"
          onClick={() => {
            onNavigate('overview');
            onCloseMobile();
          }}
          className="text-left group cursor-pointer focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 rounded"
        >
          <div className="flex items-center gap-2.5">
            <div className="w-7 h-7 rounded bg-[#141A24] border border-blue-500/30 flex items-center justify-center text-blue-400 shrink-0">
              <Radar className="w-4 h-4" />
            </div>
            <span className="text-[15px] font-semibold tracking-tight text-white">MailScope</span>
          </div>
          <p className="mt-1.5 text-[11px] text-slate-400 leading-snug">
            Email Authentication &amp; DNS Intelligence
          </p>
        </button>
        <button
          type="button"
          onClick={onCloseMobile}
          aria-label="Close navigation"
          className="lg:hidden p-1.5 text-slate-400 hover:text-white rounded cursor-pointer"
        >
          <X className="w-4 h-4" />
        </button>
      </div>

      {/* Primary Navigation */}
      <nav className="px-3 py-4 space-y-1" aria-label="Main navigation">
        {navItems.map((item) => {
          const Icon = item.icon;
          const isActive = activeSection === item.id;
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => {
                onNavigate(item.id);
                onCloseMobile();
              }}
              className={`w-full flex items-center gap-2.5 px-3 py-2 rounded-md text-sm font-medium transition-colors cursor-pointer whitespace-nowrap ${
                isActive
                  ? 'bg-[#161C26] text-white'
                  : 'text-slate-400 hover:text-slate-200 hover:bg-white/[0.03]'
              }`}
            >
              <Icon className={`w-4 h-4 shrink-0 ${isActive ? 'text-blue-400' : 'text-slate-500'}`} />
              <span>{item.label}</span>
            </button>
          );
        })}
      </nav>

      {/* Audited Domains List */}
      <div className="flex-1 overflow-y-auto px-3 py-3 border-t border-white/[0.06]">
        <div className="px-3 mb-2 flex items-center justify-between text-xs text-slate-500">
          <span>Audited Domains</span>
          <span className="font-mono tabular-nums">{domains.length}</span>
        </div>

        {domains.length === 0 ? (
          <p className="px-3 py-2 text-xs text-slate-500 leading-relaxed">
            No domains audited yet. Run a live DNS check to populate history.
          </p>
        ) : (
          <div className="space-y-0.5">
            {domains.slice(0, 14).map((item) => {
              const isSelected = activeSection === 'report' && activeDomain === item.domain;
              return (
                <button
                  key={item.domain}
                  type="button"
                  onClick={() => {
                    onSelectAudit(item.latestAudit.id);
                    onCloseMobile();
                  }}
                  className={`w-full flex items-center justify-between gap-2 px-3 py-2 rounded-md text-left transition-colors cursor-pointer ${
                    isSelected
                      ? 'bg-[#161C26] text-white'
                      : 'text-slate-300 hover:bg-white/[0.03] hover:text-white'
                  }`}
                >
                  <span className="inline-flex items-center gap-2 min-w-0">
                    <Globe className="w-3.5 h-3.5 text-slate-500 shrink-0" />
                    <span className="font-mono text-xs truncate">{item.domain}</span>
                  </span>
                  <span
                    className={`text-[11px] font-medium shrink-0 ${postureTextColor(item.latestAudit.posture)}`}
                  >
                    {item.latestAudit.posture === 'Partially Configured'
                      ? 'Partial'
                      : item.latestAudit.posture === 'DNS Failure'
                        ? 'Error'
                        : item.latestAudit.posture}
                  </span>
                </button>
              );
            })}
          </div>
        )}
      </div>

      {/* Quiet Scope Footer */}
      <div className="px-5 py-3.5 border-t border-white/[0.06] text-[11px] text-slate-500 leading-relaxed">
        Read-only public DNS inspection. Never modifies zones or probes SMTP.
      </div>
    </div>
  );

  return (
    <>
      <aside className="hidden lg:block h-screen sticky top-0">{content}</aside>
      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div
            className="fixed inset-0 bg-black/70 backdrop-blur-xs"
            onClick={onCloseMobile}
            aria-hidden="true"
          />
          <div className="relative z-10 h-full">{content}</div>
        </div>
      )}
    </>
  );
}
