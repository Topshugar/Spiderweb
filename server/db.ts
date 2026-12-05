import Database from 'better-sqlite3';
import crypto from 'crypto';
import path from 'path';
import type {
  DomainRecord,
  ScanSnapshot,
  SharedReport,
  TripwireAlert,
  UptimePoint,
  WebhookConfig,
  WorkspaceTier,
} from '../src/types/spiderweb.ts';

const DB_PATH = path.resolve(process.cwd(), 'spiderweb.db');
export const db = new Database(DB_PATH);

db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');

db.exec(`
  CREATE TABLE IF NOT EXISTS workspace_settings (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    tier TEXT NOT NULL DEFAULT 'free',
    api_key TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS domains (
    id TEXT PRIMARY KEY,
    domain TEXT NOT NULL UNIQUE,
    verification_token TEXT NOT NULL,
    verification_method TEXT NOT NULL DEFAULT 'dns_txt',
    is_verified INTEGER NOT NULL DEFAULT 0,
    is_sandbox INTEGER NOT NULL DEFAULT 0,
    schedule TEXT NOT NULL DEFAULT 'off',
    next_run_at TEXT,
    last_scan_at TEXT,
    created_at TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
    domain_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    score INTEGER NOT NULL,
    grade TEXT NOT NULL,
    latency_ms INTEGER NOT NULL,
    is_up INTEGER NOT NULL,
    payload_json TEXT NOT NULL,
    FOREIGN KEY (domain_id) REFERENCES domains(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS uptime_history (
    id TEXT PRIMARY KEY,
    domain_id TEXT NOT NULL,
    checked_at TEXT NOT NULL,
    latency_ms INTEGER NOT NULL,
    status_code INTEGER NOT NULL,
    is_up INTEGER NOT NULL,
    FOREIGN KEY (domain_id) REFERENCES domains(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS alerts (
    id TEXT PRIMARY KEY,
    domain_id TEXT NOT NULL,
    domain TEXT NOT NULL,
    created_at TEXT NOT NULL,
    type TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    message TEXT NOT NULL,
    acknowledged INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY (domain_id) REFERENCES domains(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS webhooks (
    id TEXT PRIMARY KEY,
    domain_id TEXT NOT NULL,
    provider TEXT NOT NULL,
    label TEXT NOT NULL,
    target_url TEXT NOT NULL,
    telegram_chat_id TEXT,
    enabled INTEGER NOT NULL DEFAULT 1,
    last_triggered_at TEXT,
    FOREIGN KEY (domain_id) REFERENCES domains(id) ON DELETE CASCADE
  );

  CREATE TABLE IF NOT EXISTS shared_reports (
    id TEXT PRIMARY KEY,
    domain_id TEXT NOT NULL,
    scan_id TEXT NOT NULL,
    agency_name TEXT NOT NULL,
    agency_logo_url TEXT NOT NULL,
    client_name TEXT NOT NULL,
    created_at TEXT NOT NULL,
    FOREIGN KEY (domain_id) REFERENCES domains(id) ON DELETE CASCADE,
    FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
  );
`);

// Initialize workspace row once
const existingWs = db.prepare('SELECT * FROM workspace_settings WHERE id = 1').get() as
  | { id: number; tier: WorkspaceTier; api_key: string }
  | undefined;

if (!existingWs) {
  const apiKey = `sw_live_${crypto.randomBytes(16).toString('hex')}`;
  db.prepare('INSERT INTO workspace_settings (id, tier, api_key) VALUES (1, ?, ?)').run('free', apiKey);
}

export function getWorkspaceSettings(): { tier: WorkspaceTier; apiKey: string } {
  const row = db.prepare('SELECT tier, api_key FROM workspace_settings WHERE id = 1').get() as {
    tier: WorkspaceTier;
    api_key: string;
  };
  return { tier: row.tier, apiKey: row.api_key };
}

export function setWorkspaceTier(tier: WorkspaceTier): { tier: WorkspaceTier; apiKey: string } {
  db.prepare('UPDATE workspace_settings SET tier = ? WHERE id = 1').run(tier);
  return getWorkspaceSettings();
}

export function regenerateWorkspaceApiKey(): { tier: WorkspaceTier; apiKey: string } {
  const apiKey = `sw_live_${crypto.randomBytes(16).toString('hex')}`;
  db.prepare('UPDATE workspace_settings SET api_key = ? WHERE id = 1').run(apiKey);
  return getWorkspaceSettings();
}

export function listDomains(): DomainRecord[] {
  const rows = db
    .prepare(
      `SELECT d.*,
        (SELECT grade FROM scans s WHERE s.domain_id = d.id ORDER BY s.created_at DESC LIMIT 1) AS latest_grade,
        (SELECT score FROM scans s WHERE s.domain_id = d.id ORDER BY s.created_at DESC LIMIT 1) AS latest_score
       FROM domains d
       ORDER BY d.created_at DESC`
    )
    .all() as Array<Record<string, unknown>>;

  return rows.map((r) => ({
    id: String(r.id),
    domain: String(r.domain),
    verificationToken: String(r.verification_token),
    verificationMethod: r.verification_method as DomainRecord['verificationMethod'],
    isVerified: Boolean(r.is_verified),
    isSandbox: Boolean(r.is_sandbox),
    schedule: r.schedule as DomainRecord['schedule'],
    nextRunAt: r.next_run_at ? String(r.next_run_at) : null,
    lastScanAt: r.last_scan_at ? String(r.last_scan_at) : null,
    createdAt: String(r.created_at),
    latestGrade: (r.latest_grade as DomainRecord['latestGrade']) ?? null,
    latestScore: typeof r.latest_score === 'number' ? r.latest_score : null,
  }));
}

export function getDomainById(id: string): DomainRecord | null {
  const r = db.prepare('SELECT * FROM domains WHERE id = ?').get(id) as Record<string, unknown> | undefined;
  if (!r) return null;
  return {
    id: String(r.id),
    domain: String(r.domain),
    verificationToken: String(r.verification_token),
    verificationMethod: r.verification_method as DomainRecord['verificationMethod'],
    isVerified: Boolean(r.is_verified),
    isSandbox: Boolean(r.is_sandbox),
    schedule: r.schedule as DomainRecord['schedule'],
    nextRunAt: r.next_run_at ? String(r.next_run_at) : null,
    lastScanAt: r.last_scan_at ? String(r.last_scan_at) : null,
    createdAt: String(r.created_at),
  };
}

export function getDomainByHostname(domain: string): DomainRecord | null {
  const r = db.prepare('SELECT * FROM domains WHERE domain = ?').get(domain) as Record<string, unknown> | undefined;
  if (!r) return null;
  return {
    id: String(r.id),
    domain: String(r.domain),
    verificationToken: String(r.verification_token),
    verificationMethod: r.verification_method as DomainRecord['verificationMethod'],
    isVerified: Boolean(r.is_verified),
    isSandbox: Boolean(r.is_sandbox),
    schedule: r.schedule as DomainRecord['schedule'],
    nextRunAt: r.next_run_at ? String(r.next_run_at) : null,
    lastScanAt: r.last_scan_at ? String(r.last_scan_at) : null,
    createdAt: String(r.created_at),
  };
}

export function saveScanSnapshot(scan: ScanSnapshot): void {
  db.prepare(
    `INSERT INTO scans (id, domain_id, created_at, score, grade, latency_ms, is_up, payload_json)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    scan.id,
    scan.domainId,
    scan.createdAt,
    scan.score,
    scan.grade,
    scan.latencyMs,
    scan.isUp ? 1 : 0,
    JSON.stringify(scan)
  );

  db.prepare('UPDATE domains SET last_scan_at = ? WHERE id = ?').run(scan.createdAt, scan.domainId);
}

export function updateScanAiPriority(scanId: string, aiPriority: ScanSnapshot['aiPriority']): void {
  const row = db.prepare('SELECT payload_json FROM scans WHERE id = ?').get(scanId) as
    | { payload_json: string }
    | undefined;
  if (!row) return;
  const parsed = JSON.parse(row.payload_json) as ScanSnapshot;
  parsed.aiPriority = aiPriority;
  db.prepare('UPDATE scans SET payload_json = ? WHERE id = ?').run(JSON.stringify(parsed), scanId);
}

export function listScansForDomain(domainId: string, limit = 20): ScanSnapshot[] {
  const rows = db
    .prepare('SELECT payload_json FROM scans WHERE domain_id = ? ORDER BY created_at DESC LIMIT ?')
    .all(domainId, limit) as Array<{ payload_json: string }>;
  return rows.map((r) => JSON.parse(r.payload_json) as ScanSnapshot);
}

export function getScanById(scanId: string): ScanSnapshot | null {
  const row = db.prepare('SELECT payload_json FROM scans WHERE id = ?').get(scanId) as
    | { payload_json: string }
    | undefined;
  return row ? (JSON.parse(row.payload_json) as ScanSnapshot) : null;
}

export function appendUptimePoint(point: UptimePoint): void {
  db.prepare(
    `INSERT INTO uptime_history (id, domain_id, checked_at, latency_ms, status_code, is_up)
     VALUES (?, ?, ?, ?, ?, ?)`
  ).run(point.id, point.domainId, point.checkedAt, point.latencyMs, point.statusCode, point.isUp ? 1 : 0);
}

export function getUptimeHistory(domainId: string): UptimePoint[] {
  const thirtyDaysAgo = new Date(Date.now() - 30 * 24 * 60 * 60 * 1000).toISOString();
  const rows = db
    .prepare(
      `SELECT * FROM uptime_history
       WHERE domain_id = ? AND checked_at >= ?
       ORDER BY checked_at ASC`
    )
    .all(domainId, thirtyDaysAgo) as Array<Record<string, unknown>>;

  return rows.map((r) => ({
    id: String(r.id),
    domainId: String(r.domain_id),
    checkedAt: String(r.checked_at),
    latencyMs: Number(r.latency_ms),
    statusCode: Number(r.status_code),
    isUp: Boolean(r.is_up),
  }));
}

export function addTripwireAlert(alert: TripwireAlert): void {
  db.prepare(
    `INSERT INTO alerts (id, domain_id, domain, created_at, type, severity, title, message, acknowledged)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`
  ).run(
    alert.id,
    alert.domainId,
    alert.domain,
    alert.createdAt,
    alert.type,
    alert.severity,
    alert.title,
    alert.message,
    alert.acknowledged ? 1 : 0
  );
}

export function listAlerts(domainId?: string): TripwireAlert[] {
  const rows = (
    domainId
      ? db.prepare('SELECT * FROM alerts WHERE domain_id = ? ORDER BY created_at DESC LIMIT 100').all(domainId)
      : db.prepare('SELECT * FROM alerts ORDER BY created_at DESC LIMIT 100').all()
  ) as Array<Record<string, unknown>>;

  return rows.map((r) => ({
    id: String(r.id),
    domainId: String(r.domain_id),
    domain: String(r.domain),
    createdAt: String(r.created_at),
    type: r.type as TripwireAlert['type'],
    severity: r.severity as TripwireAlert['severity'],
    title: String(r.title),
    message: String(r.message),
    acknowledged: Boolean(r.acknowledged),
  }));
}

export function listWebhooks(domainId: string): WebhookConfig[] {
  const rows = db
    .prepare('SELECT * FROM webhooks WHERE domain_id = ? ORDER BY provider ASC')
    .all(domainId) as Array<Record<string, unknown>>;

  return rows.map((r) => ({
    id: String(r.id),
    domainId: String(r.domain_id),
    provider: r.provider as WebhookConfig['provider'],
    label: String(r.label),
    targetUrl: String(r.target_url),
    telegramChatId: r.telegram_chat_id ? String(r.telegram_chat_id) : null,
    enabled: Boolean(r.enabled),
    lastTriggeredAt: r.last_triggered_at ? String(r.last_triggered_at) : null,
  }));
}

export function createSharedReport(report: SharedReport): void {
  db.prepare(
    `INSERT INTO shared_reports (id, domain_id, scan_id, agency_name, agency_logo_url, client_name, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?)`
  ).run(
    report.id,
    report.domainId,
    report.scanId,
    report.agencyName,
    report.agencyLogoUrl,
    report.clientName,
    report.createdAt
  );
}

export function getSharedReport(shareId: string): { report: SharedReport; scan: ScanSnapshot } | null {
  const row = db.prepare('SELECT * FROM shared_reports WHERE id = ?').get(shareId) as
    | Record<string, unknown>
    | undefined;
  if (!row) return null;
  const scan = getScanById(String(row.scan_id));
  if (!scan) return null;
  return {
    report: {
      id: String(row.id),
      domainId: String(row.domain_id),
      scanId: String(row.scan_id),
      agencyName: String(row.agency_name),
      agencyLogoUrl: String(row.agency_logo_url),
      clientName: String(row.client_name),
      createdAt: String(row.created_at),
    },
    scan,
  };
}
