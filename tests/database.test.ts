import { describe, expect, it } from 'vitest';
import { MailScopeDatabase } from '../src/db/database.ts';
import { auditDomain } from '../src/engine/auditor.ts';
import { MockDnsProvider } from '../src/engine/dnsProvider.ts';

describe('MailScope SQLite Database & Versioned Migrations', () => {
  it('applies versioned migrations, persists audits, queries history, and deletes cleanly', async () => {
    const db = new MailScopeDatabase(':memory:');
    try {
      const migrations = db.getAppliedMigrations();
      expect(migrations.length).toBeGreaterThanOrEqual(2);
      expect(migrations[0].name).toBe('001_initial_schema');
      expect(migrations[1].name).toBe('002_tracked_domains');

      const provider = new MockDnsProvider({
        txt: {
          'persist.example': ['v=spf1 ip4:198.51.100.1 -all'],
          '_dmarc.persist.example': ['v=DMARC1; p=quarantine; rua=mailto:dmarc@persist.example'],
        },
        mx: {
          'persist.example': [{ priority: 10, exchange: 'mx1.messagingengine.com' }],
        },
        a: {
          'mx1.messagingengine.com': ['103.168.172.40'],
        },
      });

      const report1 = await auditDomain('persist.example', { provider });
      const saved1 = db.saveAudit(report1);
      expect(saved1.id).toBeTruthy();

      const fetched = db.getAuditById(saved1.id!);
      expect(fetched?.domain).toBe('persist.example');
      expect(fetched?.dmarc.policy).toBe('quarantine');

      const overview = db.getOverviewStats();
      expect(overview.totalDomains).toBe(1);
      expect(overview.totalAudits).toBe(1);
      expect(overview.protocolCoverage.dmarcEnforced).toBe(1);

      const history = db.getDomainHistory('persist.example');
      expect(history).toHaveLength(1);

      const deleted = db.deleteAudit(saved1.id!);
      expect(deleted).toBe(true);
      expect(db.getAuditById(saved1.id!)).toBeNull();
    } finally {
      db.close();
    }
  });
});
