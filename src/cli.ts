#!/usr/bin/env node
import { Command } from 'commander';
import { auditDomain } from './engine/auditor.ts';
import type { Severity } from './engine/types.ts';
import { getDatabase } from './db/database.ts';

const SEVERITY_RANK: Record<Severity, number> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

const program = new Command();

program
  .name('mailscope')
  .description('MailScope — Email Domain Authentication & DNS Security Auditor (read-only public DNS)')
  .version('1.0.0');

program
  .command('audit <domain>')
  .description('Run a live public DNS audit (SPF, DKIM, DMARC, MX) for a domain')
  .option('-s, --selectors <list>', 'Comma-separated custom DKIM selectors to probe')
  .option('-t, --timeout <ms>', 'Per-query DNS timeout in milliseconds', '5000')
  .option('--json', 'Output full audit report as JSON')
  .option('--save', 'Persist the audit result to the local SQLite database')
  .option('--fail-on <severity>', 'Exit with code 1 if any finding meets or exceeds severity (critical|high|medium|low)')
  .action(async (domain: string, opts: {
    selectors?: string;
    timeout?: string;
    json?: boolean;
    save?: boolean;
    failOn?: string;
  }) => {
    try {
      const customSelectors = opts.selectors
        ? opts.selectors
            .split(',')
            .map((s) => s.trim())
            .filter(Boolean)
        : [];
      const timeoutMs = Number(opts.timeout) || 5000;

      const report = await auditDomain(domain, {
        dkimSelectors: customSelectors,
        timeoutMs,
      });

      const finalReport = opts.save ? getDatabase().saveAudit(report) : report;

      if (opts.json) {
        console.log(JSON.stringify(finalReport, null, 2));
      } else {
        console.log(`\nMailScope DNS Audit — ${finalReport.domain}`);
        console.log(`Audited: ${finalReport.auditedAt} (${finalReport.durationMs}ms)`);
        console.log(`Posture: ${finalReport.posture}`);
        console.log('─'.repeat(64));
        console.log(
          `SPF:   ${finalReport.spf.status.toUpperCase()} (${finalReport.spf.dnsLookupCount}/10 lookups) ${finalReport.spf.primaryRecord ?? 'None'}`
        );
        console.log(
          `DKIM:  ${finalReport.dkim.status.toUpperCase()} (${finalReport.dkim.discoveredSelectors.length} selector(s) found of ${finalReport.dkim.checkedSelectors.length} checked)`
        );
        console.log(
          `DMARC: ${finalReport.dmarc.status.toUpperCase()} (policy=${finalReport.dmarc.policy ?? 'missing'}) ${finalReport.dmarc.primaryRecord ?? 'None'}`
        );
        console.log(
          `MX:    ${finalReport.mx.status.toUpperCase()} (${finalReport.mx.records.length} record(s)${finalReport.mx.detectedProviders.length ? ` — ${finalReport.mx.detectedProviders.join(', ')}` : ''})`
        );
        console.log('─'.repeat(64));
        console.log(
          `Findings: ${finalReport.counts.critical} Critical · ${finalReport.counts.high} High · ${finalReport.counts.medium} Medium · ${finalReport.counts.low} Low · ${finalReport.counts.info} Info\n`
        );

        for (const f of finalReport.findings) {
          console.log(`[${f.severity.toUpperCase()}] [${f.category}] ${f.title}`);
          console.log(`  ${f.description}`);
          console.log(`  Fix: ${f.recommendation}`);
          if (f.suggestedRecord) {
            console.log(`  Suggested ${f.suggestedRecord.type} (${f.suggestedRecord.host}): ${f.suggestedRecord.value}`);
          }
          console.log('');
        }
      }

      if (opts.failOn) {
        const threshold = opts.failOn.toLowerCase() as Severity;
        if (threshold in SEVERITY_RANK) {
          const violated = finalReport.findings.some(
            (f) => SEVERITY_RANK[f.severity] >= SEVERITY_RANK[threshold]
          );
          if (violated) {
            process.exitCode = 1;
          }
        }
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      console.error(`Error: ${msg}`);
      process.exit(1);
    }
  });

program
  .command('history')
  .description('List recent persisted domain audits from SQLite')
  .option('-d, --domain <domain>', 'Filter by domain name')
  .option('-l, --limit <n>', 'Number of entries to show', '20')
  .option('--json', 'Output as JSON')
  .action((opts: { domain?: string; limit?: string; json?: boolean }) => {
    const db = getDatabase();
    const audits = db.listAudits({
      domain: opts.domain,
      limit: Number(opts.limit) || 20,
    });

    if (opts.json) {
      console.log(JSON.stringify(audits, null, 2));
      return;
    }

    if (audits.length === 0) {
      console.log('No audits stored yet. Run `npm run cli -- audit example.com --save` to record one.');
      return;
    }

    console.log('\nMailScope Persisted Audit History\n');
    for (const a of audits) {
      console.log(
        `${a.createdAt}  ${a.domain.padEnd(28)} ${a.posture.padEnd(22)} C:${a.criticalCount} H:${a.highCount} M:${a.mediumCount} L:${a.lowCount}  SPF:${a.spfLookups}/10  DMARC:${a.dmarcPolicy ?? 'none'}`
      );
    }
    console.log('');
  });

program.parseAsync(process.argv);
