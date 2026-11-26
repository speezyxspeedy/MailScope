import { useState } from 'react';
import {
  AlertOctagon,
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  Info,
  MinusCircle,
  ShieldAlert,
  ShieldCheck,
  XCircle,
} from 'lucide-react';
import type { OverallPosture, ProtocolStatus, Severity } from '../engine/types.ts';

export function PostureLabel({ posture }: { posture: OverallPosture }) {
  switch (posture) {
    case 'Protected':
      return (
        <span className="inline-flex items-center gap-1.5 text-sm font-medium text-emerald-400 whitespace-nowrap">
          <ShieldCheck className="w-4 h-4 shrink-0" />
          Protected
        </span>
      );
    case 'Partially Configured':
      return (
        <span className="inline-flex items-center gap-1.5 text-sm font-medium text-amber-400 whitespace-nowrap">
          <AlertTriangle className="w-4 h-4 shrink-0" />
          Partially Configured
        </span>
      );
    case 'At Risk':
      return (
        <span className="inline-flex items-center gap-1.5 text-sm font-medium text-red-400 whitespace-nowrap">
          <ShieldAlert className="w-4 h-4 shrink-0" />
          At Risk
        </span>
      );
    case 'DNS Failure':
      return (
        <span className="inline-flex items-center gap-1.5 text-sm font-medium text-red-400 whitespace-nowrap">
          <XCircle className="w-4 h-4 shrink-0" />
          DNS Failure
        </span>
      );
  }
}

export function ProtocolStatusText({ status }: { status: ProtocolStatus }) {
  switch (status) {
    case 'pass':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-emerald-400 whitespace-nowrap">
          <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
          Pass
        </span>
      );
    case 'warning':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-amber-400 whitespace-nowrap">
          <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
          Warning
        </span>
      );
    case 'fail':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-red-400 whitespace-nowrap">
          <XCircle className="w-3.5 h-3.5 shrink-0" />
          Fail
        </span>
      );
    case 'missing':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-red-400 whitespace-nowrap">
          <MinusCircle className="w-3.5 h-3.5 shrink-0" />
          Missing
        </span>
      );
    case 'not_found':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-400 whitespace-nowrap">
          <MinusCircle className="w-3.5 h-3.5 shrink-0" />
          Not Discovered
        </span>
      );
  }
}

export function SeverityLabel({ severity }: { severity: Severity }) {
  switch (severity) {
    case 'critical':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-red-400 whitespace-nowrap">
          <AlertOctagon className="w-3.5 h-3.5 shrink-0" />
          Critical
        </span>
      );
    case 'high':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-red-300 whitespace-nowrap">
          <XCircle className="w-3.5 h-3.5 shrink-0" />
          High
        </span>
      );
    case 'medium':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-amber-400 whitespace-nowrap">
          <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
          Medium
        </span>
      );
    case 'low':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-cyan-400 whitespace-nowrap">
          <Info className="w-3.5 h-3.5 shrink-0" />
          Low
        </span>
      );
    case 'info':
      return (
        <span className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-400 whitespace-nowrap">
          <Info className="w-3.5 h-3.5 shrink-0" />
          Info
        </span>
      );
  }
}

export function CopyButton({ text, label = 'Copy' }: { text: string; label?: string }) {
  const [copied, setCopied] = useState(false);

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // Clipboard API may be unavailable in some embedded contexts
    }
  };

  return (
    <button
      type="button"
      onClick={handleCopy}
      className="inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium text-slate-300 hover:text-white bg-[#151921] hover:bg-[#1E2430] border border-white/[0.08] rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer"
    >
      {copied ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5 text-slate-400" />}
      {copied ? 'Copied' : label}
    </button>
  );
}

export function DnsRecordBlock({
  host,
  type,
  value,
  label,
}: {
  host: string;
  type: string;
  value: string;
  label?: string;
}) {
  return (
    <div className="bg-[#0B0E13] border border-white/[0.08] rounded-md overflow-hidden">
      <div className="flex items-center justify-between gap-4 px-3.5 py-2 border-b border-white/[0.06] bg-[#101318]">
        <div className="flex items-center gap-2 text-xs text-slate-400 min-w-0">
          {label && (
            <>
              <span className="text-slate-300 font-medium whitespace-nowrap">{label}</span>
              <span aria-hidden="true">·</span>
            </>
          )}
          <span className="font-mono text-cyan-400 whitespace-nowrap">{type}</span>
          <span aria-hidden="true">·</span>
          <span className="font-mono text-slate-300 truncate">{host}</span>
        </div>
        <CopyButton text={value} />
      </div>
      <pre className="p-3.5 text-xs font-mono text-slate-200 whitespace-pre-wrap break-all leading-relaxed overflow-x-auto">
        {value}
      </pre>
    </div>
  );
}

export function formatRelativeTime(iso: string): string {
  const ts = new Date(iso).getTime();
  if (Number.isNaN(ts)) return iso;
  const diffSec = Math.floor((Date.now() - ts) / 1000);
  if (diffSec < 10) return 'Just now';
  if (diffSec < 60) return `${diffSec}s ago`;
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return `${diffHr}h ago`;
  const diffDay = Math.floor(diffHr / 24);
  if (diffDay < 30) return `${diffDay}d ago`;
  return new Date(iso).toLocaleDateString();
}
