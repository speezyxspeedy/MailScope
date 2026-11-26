import type Database from 'better-sqlite3';

export interface Migration {
  version: number;
  name: string;
  up: string;
}

export const MIGRATIONS: Migration[] = [
  {
    version: 1,
    name: '001_initial_schema',
    up: `
      CREATE TABLE IF NOT EXISTS audits (
        id TEXT PRIMARY KEY,
        domain TEXT NOT NULL,
        posture TEXT NOT NULL,
        spf_status TEXT NOT NULL,
        dkim_status TEXT NOT NULL,
        dmarc_status TEXT NOT NULL,
        mx_status TEXT NOT NULL,
        critical_count INTEGER NOT NULL DEFAULT 0,
        high_count INTEGER NOT NULL DEFAULT 0,
        medium_count INTEGER NOT NULL DEFAULT 0,
        low_count INTEGER NOT NULL DEFAULT 0,
        spf_lookups INTEGER NOT NULL DEFAULT 0,
        dmarc_policy TEXT,
        duration_ms INTEGER NOT NULL DEFAULT 0,
        report_json TEXT NOT NULL,
        created_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_audits_domain ON audits(domain);
      CREATE INDEX IF NOT EXISTS idx_audits_created_at ON audits(created_at DESC);

      CREATE TABLE IF NOT EXISTS findings (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        audit_id TEXT NOT NULL,
        category TEXT NOT NULL,
        severity TEXT NOT NULL,
        code TEXT NOT NULL,
        title TEXT NOT NULL,
        description TEXT NOT NULL,
        recommendation TEXT NOT NULL,
        FOREIGN KEY (audit_id) REFERENCES audits(id) ON DELETE CASCADE
      );

      CREATE INDEX IF NOT EXISTS idx_findings_audit_id ON findings(audit_id);
      CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
    `,
  },
  {
    version: 2,
    name: '002_tracked_domains',
    up: `
      CREATE TABLE IF NOT EXISTS tracked_domains (
        domain TEXT PRIMARY KEY,
        custom_selectors_json TEXT NOT NULL DEFAULT '[]',
        last_audit_id TEXT,
        last_audited_at TEXT,
        created_at TEXT NOT NULL,
        FOREIGN KEY (last_audit_id) REFERENCES audits(id) ON DELETE SET NULL
      );

      CREATE INDEX IF NOT EXISTS idx_tracked_domains_last_audited ON tracked_domains(last_audited_at DESC);
    `,
  },
];

export function runMigrations(db: Database.Database): number[] {
  db.exec(`
    CREATE TABLE IF NOT EXISTS schema_migrations (
      version INTEGER PRIMARY KEY,
      name TEXT NOT NULL,
      applied_at TEXT NOT NULL
    );
  `);

  const appliedRows = db.prepare('SELECT version FROM schema_migrations').all() as { version: number }[];
  const appliedVersions = new Set(appliedRows.map((r) => r.version));
  const newlyApplied: number[] = [];

  const insertMigration = db.prepare(
    'INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)'
  );

  for (const migration of MIGRATIONS) {
    if (appliedVersions.has(migration.version)) continue;

    const applyTx = db.transaction(() => {
      db.exec(migration.up);
      insertMigration.run(migration.version, migration.name, new Date().toISOString());
    });
    applyTx();
    newlyApplied.push(migration.version);
  }

  return newlyApplied;
}
