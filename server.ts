import crypto from 'crypto';
import dotenv from 'dotenv';
import express from 'express';
import fs from 'fs';
import path from 'path';
import { createServer as createViteServer } from 'vite';
import { generateGeminiPriority } from './server/aiPriority.ts';
import { computeHeaderDiff, executeScan, normalizeDomainInput, verifyDomainOwnership } from './server/crawler.ts';
import {
  createSharedReport,
  db,
  getDomainByHostname,
  getDomainById,
  getScanById,
  getSharedReport,
  getUptimeHistory,
  getWorkspaceSettings,
  listAlerts,
  listDomains,
  listScansForDomain,
  listWebhooks,
  regenerateWorkspaceApiKey,
  setWorkspaceTier,
  updateScanAiPriority,
} from './server/db.ts';
import { seedSandboxDomains } from './server/sandbox.ts';
import { sendWebhookPayload } from './server/webhooks.ts';
import type { ScanSchedule, SharedReport, WebhookConfig, WorkspaceTier } from './src/types/spiderweb.ts';

dotenv.config();

const PORT = 3000;
const app = express();
app.use(express.json({ limit: '1mb' }));

// Workspace state
app.get('/api/workspace', (_req, res) => {
  const ws = getWorkspaceSettings();
  const domains = listDomains();
  res.json({ ...ws, domains });
});

app.post('/api/workspace/tier', (req, res) => {
  const tier = req.body?.tier as WorkspaceTier;
  if (tier !== 'free' && tier !== 'pro') {
    res.status(400).json({ error: 'Tier must be "free" or "pro".' });
    return;
  }
  const updated = setWorkspaceTier(tier);
  res.json(updated);
});

app.post('/api/workspace/api-key/rotate', (_req, res) => {
  const updated = regenerateWorkspaceApiKey();
  res.json(updated);
});

// Demo Sandbox Mode
app.post('/api/sandbox/enable', (_req, res) => {
  const seeded = seedSandboxDomains();
  res.json({ domains: listDomains(), seededCount: seeded.length });
});

// Domain registration & ownership verification
app.post('/api/domains', (req, res) => {
  try {
    const rawDomain = String(req.body?.domain ?? '');
    const domain = normalizeDomainInput(rawDomain);
    const existing = getDomainByHostname(domain);
    if (existing) {
      res.json({ domain: existing });
      return;
    }

    const ws = getWorkspaceSettings();
    const currentLiveDomains = listDomains().filter((d) => !d.isSandbox);
    if (ws.tier === 'free' && currentLiveDomains.length >= 1) {
      res.status(403).json({
        error: 'Free Tier is limited to 1 verified live domain. Upgrade to Pro Developer Tier for unlimited domains.',
      });
      return;
    }

    const id = `dom_${crypto.randomBytes(6).toString('hex')}`;
    const token = crypto.randomBytes(12).toString('hex');
    const method = req.body?.method === 'well_known' ? 'well_known' : 'dns_txt';
    const createdAt = new Date().toISOString();

    db.prepare(
      `INSERT INTO domains (id, domain, verification_token, verification_method, is_verified, is_sandbox, schedule, next_run_at, last_scan_at, created_at)
       VALUES (?, ?, ?, ?, 0, 0, 'off', NULL, NULL, ?)`
    ).run(id, domain, token, method, createdAt);

    const created = getDomainById(id);
    res.status(201).json({ domain: created });
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'Invalid domain' });
  }
});

app.delete('/api/domains/:id', (req, res) => {
  db.prepare('DELETE FROM domains WHERE id = ?').run(req.params.id);
  res.json({ ok: true });
});

app.post('/api/domains/:id/verify', async (req, res) => {
  const record = getDomainById(req.params.id);
  if (!record) {
    res.status(404).json({ error: 'Domain not found.' });
    return;
  }

  const method = req.body?.method === 'well_known' ? 'well_known' : 'dns_txt';
  const result = await verifyDomainOwnership(record.domain, record.verificationToken, method);

  if (result.verified) {
    db.prepare('UPDATE domains SET is_verified = 1, verification_method = ? WHERE id = ?').run(method, record.id);
  }

  res.json({
    verified: result.verified,
    detail: result.detail,
    domain: getDomainById(record.id),
  });
});

app.post('/api/domains/:id/schedule', (req, res) => {
  const record = getDomainById(req.params.id);
  if (!record) {
    res.status(404).json({ error: 'Domain not found.' });
    return;
  }
  const schedule = req.body?.schedule as ScanSchedule;
  if (schedule !== 'off' && schedule !== '6h' && schedule !== '24h') {
    res.status(400).json({ error: 'Invalid schedule cadence.' });
    return;
  }
  const ws = getWorkspaceSettings();
  if (ws.tier === 'free' && schedule === '6h') {
    res.status(403).json({ error: '6-hour continuous monitoring requires Pro Developer Tier.' });
    return;
  }

  const hours = schedule === '6h' ? 6 : schedule === '24h' ? 24 : 0;
  const nextRunAt = hours > 0 ? new Date(Date.now() + hours * 3600 * 1000).toISOString() : null;
  db.prepare('UPDATE domains SET schedule = ?, next_run_at = ? WHERE id = ?').run(schedule, nextRunAt, record.id);
  res.json({ domain: getDomainById(record.id) });
});

// Trigger authorized non-destructive scan
app.post('/api/domains/:id/scan', async (req, res) => {
  const record = getDomainById(req.params.id);
  if (!record) {
    res.status(404).json({ error: 'Domain not found.' });
    return;
  }
  if (!record.isVerified) {
    res.status(403).json({ error: 'Domain ownership must be verified before scanning.' });
    return;
  }

  try {
    const snapshot = await executeScan(record);
    res.json({ scan: snapshot });
  } catch (err) {
    res.status(502).json({ error: err instanceof Error ? err.message : 'Scan failed' });
  }
});

// Fetch domain topology, scan history, diffs, uptime, alerts, and webhooks
app.get('/api/domains/:id/details', (req, res) => {
  const record = getDomainById(req.params.id);
  if (!record) {
    res.status(404).json({ error: 'Domain not found.' });
    return;
  }

  const scans = listScansForDomain(record.id, 15);
  const current = scans[0] ?? null;
  const previous = scans[1] ?? null;
  const latestDiff = current ? computeHeaderDiff(previous, current) : [];
  const uptimeHistory = getUptimeHistory(record.id);
  const alerts = listAlerts(record.id);
  const webhooks = listWebhooks(record.id);

  res.json({
    domain: record,
    scans,
    latestDiff,
    uptimeHistory,
    alerts,
    webhooks,
  });
});

// Explicit Gemini AI Priority re-evaluation
app.post('/api/scans/:scanId/ai-priority', async (req, res) => {
  const scan = getScanById(req.params.scanId);
  if (!scan) {
    res.status(404).json({ error: 'Scan snapshot not found.' });
    return;
  }

  try {
    const aiPriority = await generateGeminiPriority(
      {
        domain: scan.domain,
        grade: scan.grade,
        score: scan.score,
        headerChecks: scan.headerChecks,
        cookies: scan.cookies,
        exposedFiles: scan.exposedFiles,
        tlsInfo: scan.tlsInfo,
      },
      true
    );
    updateScanAiPriority(scan.id, aiPriority);
    res.json({ aiPriority });
  } catch (err) {
    res.status(500).json({
      error: err instanceof Error ? err.message : 'Failed to run Gemini AI Priority analysis.',
    });
  }
});

// Tripwire alert acknowledgement
app.post('/api/alerts/:id/ack', (req, res) => {
  db.prepare('UPDATE alerts SET acknowledged = 1 WHERE id = ?').run(req.params.id);
  res.json({ ok: true });
});

// Webhooks CRUD & test trigger (Discord / Slack / Telegram)
app.post('/api/domains/:id/webhooks', (req, res) => {
  const record = getDomainById(req.params.id);
  if (!record) {
    res.status(404).json({ error: 'Domain not found.' });
    return;
  }

  const ws = getWorkspaceSettings();
  if (ws.tier === 'free') {
    res.status(403).json({ error: 'Webhook alert integrations require Pro Developer Tier.' });
    return;
  }

  const provider = req.body?.provider as WebhookConfig['provider'];
  if (provider !== 'discord' && provider !== 'slack' && provider !== 'telegram') {
    res.status(400).json({ error: 'Provider must be discord, slack, or telegram.' });
    return;
  }

  const targetUrl = String(req.body?.targetUrl ?? '').trim();
  const label = String(req.body?.label ?? `${provider.toUpperCase()} Channel`).trim();
  const telegramChatId = req.body?.telegramChatId ? String(req.body.telegramChatId).trim() : null;

  try {
    const u = new URL(targetUrl);
    if (u.protocol !== 'https:' && u.protocol !== 'http:') {
      throw new Error('Invalid URL protocol');
    }
  } catch {
    res.status(400).json({ error: 'Please provide a valid HTTPS webhook URL.' });
    return;
  }

  const id = `wh_${crypto.randomBytes(6).toString('hex')}`;
  db.prepare(
    `INSERT INTO webhooks (id, domain_id, provider, label, target_url, telegram_chat_id, enabled, last_triggered_at)
     VALUES (?, ?, ?, ?, ?, ?, 1, NULL)`
  ).run(id, record.id, provider, label, targetUrl, telegramChatId);

  res.status(201).json({ webhooks: listWebhooks(record.id) });
});

app.delete('/api/webhooks/:id', (req, res) => {
  db.prepare('DELETE FROM webhooks WHERE id = ?').run(req.params.id);
  res.json({ ok: true });
});

app.post('/api/webhooks/:id/test', async (req, res) => {
  const row = db.prepare('SELECT * FROM webhooks WHERE id = ?').get(req.params.id) as
    | Record<string, unknown>
    | undefined;
  if (!row) {
    res.status(404).json({ error: 'Webhook not found.' });
    return;
  }
  const domain = getDomainById(String(row.domain_id));
  const hook: WebhookConfig = {
    id: String(row.id),
    domainId: String(row.domain_id),
    provider: row.provider as WebhookConfig['provider'],
    label: String(row.label),
    targetUrl: String(row.target_url),
    telegramChatId: row.telegram_chat_id ? String(row.telegram_chat_id) : null,
    enabled: Boolean(row.enabled),
    lastTriggeredAt: row.last_triggered_at ? String(row.last_triggered_at) : null,
  };

  const result = await sendWebhookPayload(hook, {
    domain: domain?.domain ?? 'verified-domain',
    severity: 'warning',
    type: 'header_drift',
    title: 'Spider Web Tripwire Test Notification',
    message: 'Webhook channel verified. Future header drops, exposed files, and TLS expiry alerts will stream here.',
    createdAt: new Date().toISOString(),
  });

  res.status(result.ok ? 200 : 502).json(result);
});

// White-label client shareable reports
app.post('/api/reports', (req, res) => {
  const domainId = String(req.body?.domainId ?? '');
  const scanId = String(req.body?.scanId ?? '');
  const agencyName = String(req.body?.agencyName ?? 'Spider Web Security').trim() || 'Spider Web Security';
  const agencyLogoUrl = String(req.body?.agencyLogoUrl ?? '').trim();
  const clientName = String(req.body?.clientName ?? 'Client Organization').trim() || 'Client Organization';

  const scan = getScanById(scanId);
  if (!scan || scan.domainId !== domainId) {
    res.status(404).json({ error: 'Matching scan snapshot not found.' });
    return;
  }

  const shareId = crypto.randomBytes(4).toString('hex');
  const report: SharedReport = {
    id: shareId,
    domainId,
    scanId,
    agencyName,
    agencyLogoUrl,
    clientName,
    createdAt: new Date().toISOString(),
  };
  createSharedReport(report);
  res.status(201).json({ report });
});

app.get('/api/reports/:shareId', (req, res) => {
  const data = getSharedReport(req.params.shareId);
  if (!data) {
    res.status(404).json({ error: 'Shared report not found.' });
    return;
  }
  res.json(data);
});

// Feature 9: Public Embeddable Trust Badge SVG
app.get('/api/v1/badge/:domainSlug', (req, res) => {
  const rawParam = req.params.domainSlug.replace(/\.svg$/i, '').toLowerCase();
  const record = getDomainByHostname(rawParam);
  const latest = record ? listScansForDomain(record.id, 1)[0] : null;
  const grade = latest?.grade ?? 'UNVERIFIED';
  const isPassing = ['A+', 'A', 'B'].includes(grade);
  const accent = !latest ? '#94A3B8' : isPassing ? '#00F5D4' : '#FF4D6D';
  const labelText = latest ? `${grade} Secured` : 'Pending Audit';

  const svg = `<svg xmlns="http://www.w3.org/2000/svg" width="236" height="32" viewBox="0 0 236 32" role="img" aria-label="Spider Web: ${labelText}">
  <rect width="236" height="32" rx="6" fill="#0A0D12" stroke="#1E293B"/>
  <circle cx="16" cy="16" r="4" fill="${accent}"/>
  <text x="28" y="20" fill="#F1F5F9" font-family="system-ui, -apple-system, sans-serif" font-size="11" font-weight="600">${labelText}</text>
  <text x="116" y="20" fill="#94A3B8" font-family="system-ui, -apple-system, sans-serif" font-size="10">· Verified by Spider Web</text>
</svg>`;

  res.setHeader('Content-Type', 'image/svg+xml');
  res.setHeader('Cache-Control', 'no-cache, max-age=60');
  res.send(svg);
});

// Feature 10: Public CI/CD API Endpoint GET /api/v1/scan?domain=...
app.get('/api/v1/scan', async (req, res) => {
  try {
    const domainInput = String(req.query.domain ?? '').trim();
    if (!domainInput) {
      res.status(400).json({ error: 'Query parameter ?domain= is required.' });
      return;
    }

    const ws = getWorkspaceSettings();
    const authHeader = req.headers.authorization;
    const queryKey = String(req.query.apiKey ?? '');
    if (authHeader || queryKey) {
      const token = authHeader?.startsWith('Bearer ') ? authHeader.slice(7).trim() : queryKey;
      if (token !== ws.apiKey) {
        res.status(401).json({ error: 'Invalid Spider Web API key.' });
        return;
      }
    }

    const normalized = normalizeDomainInput(domainInput);
    const record = getDomainByHostname(normalized);
    if (!record || !record.isVerified) {
      res.status(403).json({
        error: `Domain ${normalized} is not verified in Spider Web. Verify domain ownership first.`,
      });
      return;
    }

    const shouldRunLive = req.query.live === 'true' || listScansForDomain(record.id, 1).length === 0;
    const scan = shouldRunLive ? await executeScan(record) : listScansForDomain(record.id, 1)[0];
    const passingGrades = ['A+', 'A', 'B'];
    const passedGate = passingGrades.includes(scan.grade);

    res.json({
      domain: scan.domain,
      verified: record.isVerified,
      grade: scan.grade,
      score: scan.score,
      minRequiredGrade: 'B',
      passedGate,
      latencyMs: scan.latencyMs,
      tlsDaysRemaining: scan.tlsInfo.daysRemaining,
      exposedFilesCount: scan.exposedFiles.filter((e) => e.exposed).length,
      top3Priorities: scan.aiPriority.top3,
      scannedAt: scan.createdAt,
    });
  } catch (err) {
    res.status(400).json({ error: err instanceof Error ? err.message : 'API scan failed' });
  }
});

// Feature 1: Background Scheduled Scanner (checks due 6h / 24h jobs every 60s)
let schedulerRunning = false;
setInterval(async () => {
  if (schedulerRunning) return;
  schedulerRunning = true;
  try {
    const nowIso = new Date().toISOString();
    const dueDomains = listDomains().filter(
      (d) => d.isVerified && d.schedule !== 'off' && d.nextRunAt && d.nextRunAt <= nowIso
    );
    for (const dom of dueDomains) {
      try {
        await executeScan(dom);
      } catch {
        // Keep scheduler resilient
      }
      const hours = dom.schedule === '6h' ? 6 : 24;
      const next = new Date(Date.now() + hours * 3600 * 1000).toISOString();
      db.prepare('UPDATE domains SET next_run_at = ? WHERE id = ?').run(next, dom.id);
    }
  } finally {
    schedulerRunning = false;
  }
}, 60000);

async function startServer() {
  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distPath));
    app.get('*', (_req, res) => {
      const indexHtml = path.join(distPath, 'index.html');
      if (fs.existsSync(indexHtml)) {
        res.sendFile(indexHtml);
      } else {
        res.status(404).send('Build output not found. Run npm run build.');
      }
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Spider Web server running on http://0.0.0.0:${PORT}`);
  });
}

startServer();
