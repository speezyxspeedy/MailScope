import path from 'node:path';
import express from 'express';
import { auditDomain } from './src/engine/auditor.ts';
import { auditRequestSchema, historyQuerySchema, normalizeAndValidateDomain } from './src/engine/validation.ts';
import { getDatabase } from './src/db/database.ts';

const PORT = Number(process.env.PORT) || 3000;
const IS_PROD = process.env.NODE_ENV === 'production';

async function startServer() {
  const app = express();
  const db = getDatabase();

  app.disable('x-powered-by');
  app.use(express.json({ limit: '64kb' }));

  // Baseline security headers
  app.use((_req, res, next) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    next();
  });

  // Health & DB schema check
  app.get('/api/health', (_req, res) => {
    res.json({
      status: 'ok',
      migrationsApplied: db.getAppliedMigrations().length,
    });
  });

  // Overview aggregates across real persisted SQLite audits
  app.get('/api/overview', (_req, res) => {
    try {
      const overview = db.getOverviewStats();
      res.json(overview);
    } catch (err) {
      console.error('Failed to load overview stats:', err);
      res.status(500).json({ error: 'Failed to load overview statistics.' });
    }
  });

  // Execute a real live DNS audit and persist to SQLite
  app.post('/api/audits', async (req, res) => {
    const parsed = auditRequestSchema.safeParse(req.body);
    if (!parsed.success) {
      const message = parsed.error.issues[0]?.message ?? 'Invalid audit request parameters.';
      res.status(400).json({ error: message, issues: parsed.error.issues });
      return;
    }

    try {
      const report = await auditDomain(parsed.data.domain, {
        dkimSelectors: parsed.data.dkimSelectors,
        timeoutMs: 5000,
      });
      const saved = db.saveAudit(report);
      res.status(201).json(saved);
    } catch (err) {
      const message = err instanceof Error ? err.message : 'DNS audit failed.';
      res.status(400).json({ error: message });
    }
  });

  // List persisted audits with optional filtering
  app.get('/api/audits', (req, res) => {
    const parsed = historyQuerySchema.safeParse(req.query);
    if (!parsed.success) {
      res.status(400).json({ error: 'Invalid query parameters.' });
      return;
    }

    try {
      const audits = db.listAudits(parsed.data);
      res.json({ audits });
    } catch (err) {
      console.error('Failed to list audits:', err);
      res.status(500).json({ error: 'Failed to query audit history.' });
    }
  });

  // Get a single full audit report by ID
  app.get('/api/audits/:id', (req, res) => {
    const id = req.params.id.trim();
    if (!/^[a-zA-Z0-9-]{8,64}$/.test(id)) {
      res.status(400).json({ error: 'Invalid audit ID format.' });
      return;
    }

    const report = db.getAuditById(id);
    if (!report) {
      res.status(404).json({ error: 'Audit report not found.' });
      return;
    }
    res.json(report);
  });

  // Delete an audit record
  app.delete('/api/audits/:id', (req, res) => {
    const id = req.params.id.trim();
    if (!/^[a-zA-Z0-9-]{8,64}$/.test(id)) {
      res.status(400).json({ error: 'Invalid audit ID format.' });
      return;
    }

    const deleted = db.deleteAudit(id);
    if (!deleted) {
      res.status(404).json({ error: 'Audit report not found.' });
      return;
    }
    res.json({ deleted: true, id });
  });

  // Historical reports for a specific domain (used for history timeline and diff)
  app.get('/api/domains/:domain/history', (req, res) => {
    const check = normalizeAndValidateDomain(req.params.domain);
    if (!check.ok) {
      res.status(400).json({ error: check.error });
      return;
    }

    const reports = db.getDomainHistory(check.domain, 25);
    res.json({ domain: check.domain, history: reports });
  });

  // 404 fallback for unknown /api routes
  app.use('/api', (_req, res) => {
    res.status(404).json({ error: 'API route not found.' });
  });

  if (!IS_PROD) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`MailScope listening on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start MailScope server:', err);
  process.exit(1);
});
