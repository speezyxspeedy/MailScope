import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import Database from 'better-sqlite3';
import type {
  AuditReport,
  AuditSummary,
  DomainOverviewItem,
  OverallPosture,
  OverviewStats,
  ProtocolStatus,
} from '../engine/types.ts';
import { runMigrations } from './migrations.ts';

interface AuditRow {
  id: string;
  domain: string;
  posture: OverallPosture;
  spf_status: ProtocolStatus;
  dkim_status: ProtocolStatus;
  dmarc_status: ProtocolStatus;
  mx_status: ProtocolStatus;
  critical_count: number;
  high_count: number;
  medium_count: number;
  low_count: number;
  spf_lookups: number;
  dmarc_policy: string | null;
  duration_ms: number;
  report_json?: string;
  created_at: string;
}

function mapRowToSummary(row: AuditRow): AuditSummary {
  return {
    id: row.id,
    domain: row.domain,
    posture: row.posture,
    spfStatus: row.spf_status,
    dkimStatus: row.dkim_status,
    dmarcStatus: row.dmarc_status,
    mxStatus: row.mx_status,
    criticalCount: row.critical_count,
    highCount: row.high_count,
    mediumCount: row.medium_count,
    lowCount: row.low_count,
    spfLookups: row.spf_lookups,
    dmarcPolicy: row.dmarc_policy,
    durationMs: row.duration_ms,
    createdAt: row.created_at,
  };
}

export class MailScopeDatabase {
  private readonly db: Database.Database;

  constructor(dbPath?: string) {
    const resolvedPath = dbPath ?? MailScopeDatabase.getDefaultDbPath();
    if (resolvedPath !== ':memory:') {
      const dir = path.dirname(resolvedPath);
      fs.mkdirSync(dir, { recursive: true });
    }
    this.db = new Database(resolvedPath);
    this.db.pragma('journal_mode = WAL');
    this.db.pragma('foreign_keys = ON');
    runMigrations(this.db);
  }

  static getDefaultDbPath(): string {
    const dataDir = path.resolve(process.cwd(), 'data');
    return path.resolve(dataDir, 'mailscope.db');
  }

  getAppliedMigrations(): { version: number; name: string; applied_at: string }[] {
    return this.db
      .prepare('SELECT version, name, applied_at FROM schema_migrations ORDER BY version ASC')
      .all() as { version: number; name: string; applied_at: string }[];
  }

  saveAudit(report: AuditReport): AuditReport {
    const id = report.id ?? crypto.randomUUID();
    const persistedReport: AuditReport = { ...report, id };

    const insertAudit = this.db.prepare(`
      INSERT INTO audits (
        id, domain, posture, spf_status, dkim_status, dmarc_status, mx_status,
        critical_count, high_count, medium_count, low_count, spf_lookups,
        dmarc_policy, duration_ms, report_json, created_at
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);

    const insertFinding = this.db.prepare(`
      INSERT INTO findings (
        audit_id, category, severity, code, title, description, recommendation
      ) VALUES (?, ?, ?, ?, ?, ?, ?)
    `);

    const upsertTrackedDomain = this.db.prepare(`
      INSERT INTO tracked_domains (domain, custom_selectors_json, last_audit_id, last_audited_at, created_at)
      VALUES (?, ?, ?, ?, ?)
      ON CONFLICT(domain) DO UPDATE SET
        custom_selectors_json = CASE
          WHEN excluded.custom_selectors_json != '[]' THEN excluded.custom_selectors_json
          ELSE tracked_domains.custom_selectors_json
        END,
        last_audit_id = excluded.last_audit_id,
        last_audited_at = excluded.last_audited_at
    `);

    const tx = this.db.transaction(() => {
      insertAudit.run(
        id,
        persistedReport.domain,
        persistedReport.posture,
        persistedReport.spf.status,
        persistedReport.dkim.status,
        persistedReport.dmarc.status,
        persistedReport.mx.status,
        persistedReport.counts.critical,
        persistedReport.counts.high,
        persistedReport.counts.medium,
        persistedReport.counts.low,
        persistedReport.spf.dnsLookupCount,
        persistedReport.dmarc.policy,
        persistedReport.durationMs,
        JSON.stringify(persistedReport),
        persistedReport.auditedAt
      );

      for (const f of persistedReport.findings) {
        insertFinding.run(id, f.category, f.severity, f.code, f.title, f.description, f.recommendation);
      }

      upsertTrackedDomain.run(
        persistedReport.domain,
        JSON.stringify(persistedReport.dkim.customSelectors ?? []),
        id,
        persistedReport.auditedAt,
        persistedReport.auditedAt
      );
    });

    tx();
    return persistedReport;
  }

  getAuditById(id: string): AuditReport | null {
    const row = this.db.prepare('SELECT report_json FROM audits WHERE id = ?').get(id) as
      | { report_json: string }
      | undefined;
    if (!row) return null;
    try {
      return JSON.parse(row.report_json) as AuditReport;
    } catch {
      return null;
    }
  }

  listAudits(filters: {
    domain?: string;
    search?: string;
    posture?: OverallPosture;
    limit?: number;
  } = {}): AuditSummary[] {
    const clauses: string[] = [];
    const params: (string | number)[] = [];

    if (filters.domain) {
      clauses.push('domain = ?');
      params.push(filters.domain.toLowerCase());
    }
    if (filters.search) {
      clauses.push('domain LIKE ?');
      params.push(`%${filters.search.toLowerCase()}%`);
    }
    if (filters.posture) {
      clauses.push('posture = ?');
      params.push(filters.posture);
    }

    const where = clauses.length > 0 ? `WHERE ${clauses.join(' AND ')}` : '';
    const limit = Math.min(Math.max(filters.limit ?? 50, 1), 200);
    params.push(limit);

    const sql = `
      SELECT id, domain, posture, spf_status, dkim_status, dmarc_status, mx_status,
             critical_count, high_count, medium_count, low_count, spf_lookups,
             dmarc_policy, duration_ms, created_at
      FROM audits
      ${where}
      ORDER BY created_at DESC
      LIMIT ?
    `;

    const rows = this.db.prepare(sql).all(...params) as AuditRow[];
    return rows.map(mapRowToSummary);
  }

  getDomainHistory(domain: string, limit = 25): AuditReport[] {
    const rows = this.db
      .prepare('SELECT report_json FROM audits WHERE domain = ? ORDER BY created_at DESC LIMIT ?')
      .all(domain.toLowerCase(), Math.min(Math.max(limit, 1), 100)) as { report_json: string }[];

    const reports: AuditReport[] = [];
    for (const row of rows) {
      try {
        reports.push(JSON.parse(row.report_json) as AuditReport);
      } catch {
        // skip corrupted row
      }
    }
    return reports;
  }

  deleteAudit(id: string): boolean {
    const result = this.db.prepare('DELETE FROM audits WHERE id = ?').run(id);
    return result.changes > 0;
  }

  getOverviewStats(): OverviewStats {
    const totalAuditsRow = this.db.prepare('SELECT COUNT(*) as count FROM audits').get() as { count: number };
    const recentAudits = this.listAudits({ limit: 15 });

    // Fetch all audits grouped by domain in descending chronological order to build per-domain latest snapshot
    const allRows = this.db
      .prepare(`
        SELECT id, domain, posture, spf_status, dkim_status, dmarc_status, mx_status,
               critical_count, high_count, medium_count, low_count, spf_lookups,
               dmarc_policy, duration_ms, created_at
        FROM audits
        ORDER BY created_at DESC
      `)
      .all() as AuditRow[];

    const byDomain = new Map<string, AuditSummary[]>();
    for (const row of allRows) {
      const summary = mapRowToSummary(row);
      const list = byDomain.get(summary.domain) ?? [];
      list.push(summary);
      byDomain.set(summary.domain, list);
    }

    const postureBreakdown: Record<OverallPosture, number> = {
      Protected: 0,
      'Partially Configured': 0,
      'At Risk': 0,
      'DNS Failure': 0,
    };

    const severityTotals = { critical: 0, high: 0, medium: 0, low: 0 };
    const protocolCoverage = { spfValid: 0, dkimFound: 0, dmarcEnforced: 0, mxConfigured: 0 };
    const domains: DomainOverviewItem[] = [];

    for (const [domain, list] of byDomain.entries()) {
      const latest = list[0];
      const previous = list[1] ?? null;

      domains.push({
        domain,
        auditCount: list.length,
        latestAudit: latest,
        previousAudit: previous,
      });

      postureBreakdown[latest.posture] += 1;
      severityTotals.critical += latest.criticalCount;
      severityTotals.high += latest.highCount;
      severityTotals.medium += latest.mediumCount;
      severityTotals.low += latest.lowCount;

      if (latest.spfStatus === 'pass' || latest.spfStatus === 'warning') protocolCoverage.spfValid += 1;
      if (latest.dkimStatus === 'pass' || latest.dkimStatus === 'warning') protocolCoverage.dkimFound += 1;
      if (latest.dmarcPolicy === 'quarantine' || latest.dmarcPolicy === 'reject') protocolCoverage.dmarcEnforced += 1;
      if (latest.mxStatus === 'pass' || latest.mxStatus === 'warning') protocolCoverage.mxConfigured += 1;
    }

    return {
      totalDomains: domains.length,
      totalAudits: totalAuditsRow.count,
      postureBreakdown,
      severityTotals,
      protocolCoverage,
      recentAudits,
      domains,
    };
  }

  close(): void {
    this.db.close();
  }
}

let singletonDb: MailScopeDatabase | null = null;

export function getDatabase(): MailScopeDatabase {
  if (!singletonDb) {
    singletonDb = new MailScopeDatabase();
  }
  return singletonDb;
}
