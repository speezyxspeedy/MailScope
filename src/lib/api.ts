import type { AuditReport, AuditSummary, OverallPosture, OverviewStats } from '../engine/types.ts';

async function parseJsonResponse<T>(res: Response): Promise<T> {
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const message =
      data && typeof data === 'object' && 'error' in data && typeof data.error === 'string'
        ? data.error
        : `Request failed with status ${res.status}`;
    throw new Error(message);
  }
  return data as T;
}

export async function fetchOverview(): Promise<OverviewStats> {
  const res = await fetch('/api/overview');
  return parseJsonResponse<OverviewStats>(res);
}

export async function runLiveAudit(domain: string, dkimSelectors?: string[]): Promise<AuditReport> {
  const res = await fetch('/api/audits', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      domain,
      dkimSelectors: dkimSelectors && dkimSelectors.length > 0 ? dkimSelectors : undefined,
    }),
  });
  return parseJsonResponse<AuditReport>(res);
}

export async function fetchAuditById(id: string): Promise<AuditReport> {
  const res = await fetch(`/api/audits/${encodeURIComponent(id)}`);
  return parseJsonResponse<AuditReport>(res);
}

export async function fetchAuditHistory(params?: {
  search?: string;
  posture?: OverallPosture | '';
  domain?: string;
  limit?: number;
}): Promise<AuditSummary[]> {
  const query = new URLSearchParams();
  if (params?.search) query.set('search', params.search);
  if (params?.posture) query.set('posture', params.posture);
  if (params?.domain) query.set('domain', params.domain);
  if (params?.limit) query.set('limit', String(params.limit));
  const qs = query.toString();
  const res = await fetch(`/api/audits${qs ? `?${qs}` : ''}`);
  const data = await parseJsonResponse<{ audits: AuditSummary[] }>(res);
  return data.audits;
}

export async function fetchDomainHistory(domain: string): Promise<AuditReport[]> {
  const res = await fetch(`/api/domains/${encodeURIComponent(domain)}/history`);
  const data = await parseJsonResponse<{ domain: string; history: AuditReport[] }>(res);
  return data.history;
}

export async function deleteAuditById(id: string): Promise<void> {
  const res = await fetch(`/api/audits/${encodeURIComponent(id)}`, { method: 'DELETE' });
  await parseJsonResponse<{ deleted: boolean }>(res);
}
