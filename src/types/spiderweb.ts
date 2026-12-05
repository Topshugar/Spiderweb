export type VerificationMethod = 'dns_txt' | 'well_known' | 'sandbox';
export type WorkspaceTier = 'free' | 'pro';
export type ScanSchedule = 'off' | '6h' | '24h';
export type NodeType =
  | 'root'
  | 'route'
  | 'api'
  | 'subdomain'
  | 'certificate'
  | 'script'
  | 'exposed_check';

export type SeverityLevel = 'ok' | 'info' | 'warning' | 'critical';
export type SecurityGrade = 'A+' | 'A' | 'B' | 'C' | 'D' | 'F';

export interface DomainRecord {
  id: string;
  domain: string;
  verificationToken: string;
  verificationMethod: VerificationMethod;
  isVerified: boolean;
  isSandbox: boolean;
  schedule: ScanSchedule;
  nextRunAt: string | null;
  lastScanAt: string | null;
  createdAt: string;
  latestGrade?: SecurityGrade | null;
  latestScore?: number | null;
}

export interface TlsCertificateInfo {
  valid: boolean;
  issuer: string;
  subject: string;
  validFrom: string;
  validTo: string;
  daysRemaining: number;
  protocol: string;
  cipher: string;
}

export interface CookieAuditItem {
  name: string;
  raw: string;
  secure: boolean;
  httpOnly: boolean;
  sameSite: string | null;
  issues: string[];
}

export interface ExposedFileCheck {
  path: string;
  statusCode: number | null;
  exposed: boolean;
  latencyMs: number;
}

export interface HeaderCheck {
  name: string;
  present: boolean;
  value: string | null;
  status: 'pass' | 'warn' | 'fail';
  impact: string;
  remediationKey: string;
}

export interface WebNode {
  id: string;
  label: string;
  url: string;
  type: NodeType;
  statusCode: number | null;
  latencyMs: number;
  severity: SeverityLevel;
  headers: Record<string, string>;
  tlsInfo?: TlsCertificateInfo;
  cookies?: CookieAuditItem[];
  exposedStatus?: ExposedFileCheck;
  remediationKey?: string;
}

export interface WebEdge {
  id: string;
  source: string;
  target: string;
  silkType: 'anchor' | 'sticky' | 'tripwire';
  label: string;
  status: 'healthy' | 'degraded' | 'alert';
}

export interface AiPriorityItem {
  rank: 1 | 2 | 3;
  title: string;
  severity: 'critical' | 'warning' | 'info';
  plainEnglish: string;
  whyItMatters: string;
  quickFixSummary: string;
  targetArea: string;
}

export interface AiPrioritySummary {
  top3: AiPriorityItem[];
  ignoredCount: number;
  summaryLine: string;
  generatedBy: 'gemini' | 'heuristic';
  model?: string;
}

export interface HeaderDiffItem {
  header: string;
  changeType: 'added' | 'removed' | 'modified' | 'unchanged';
  oldValue: string | null;
  newValue: string | null;
  severity: SeverityLevel;
}

export interface ScanSnapshot {
  id: string;
  domainId: string;
  domain: string;
  createdAt: string;
  score: number;
  grade: SecurityGrade;
  latencyMs: number;
  isUp: boolean;
  nodes: WebNode[];
  edges: WebEdge[];
  headerChecks: HeaderCheck[];
  rawHeaders: Record<string, string>;
  cookies: CookieAuditItem[];
  exposedFiles: ExposedFileCheck[];
  tlsInfo: TlsCertificateInfo;
  subdomains: string[];
  aiPriority: AiPrioritySummary;
  robotsRespected: boolean;
  requestCount: number;
}

export interface UptimePoint {
  id: string;
  domainId: string;
  checkedAt: string;
  latencyMs: number;
  statusCode: number;
  isUp: boolean;
}

export interface TripwireAlert {
  id: string;
  domainId: string;
  domain: string;
  createdAt: string;
  type: 'header_drift' | 'new_endpoint' | 'cert_expiry' | 'exposed_file';
  severity: 'warning' | 'critical';
  title: string;
  message: string;
  acknowledged: boolean;
}

export interface WebhookConfig {
  id: string;
  domainId: string;
  provider: 'discord' | 'slack' | 'telegram';
  label: string;
  targetUrl: string;
  telegramChatId: string | null;
  enabled: boolean;
  lastTriggeredAt: string | null;
}

export interface SharedReport {
  id: string;
  domainId: string;
  scanId: string;
  agencyName: string;
  agencyLogoUrl: string;
  clientName: string;
  createdAt: string;
}

export interface WorkspaceState {
  tier: WorkspaceTier;
  apiKey: string;
  domains: DomainRecord[];
}
