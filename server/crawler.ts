import crypto from 'crypto';
import dns from 'dns';
import net from 'net';
import tls from 'tls';
import {
  addTripwireAlert,
  appendUptimePoint,
  listScansForDomain,
  saveScanSnapshot,
} from './db.ts';
import { generateGeminiPriority } from './aiPriority.ts';
import { runSandboxRescan } from './sandbox.ts';
import { dispatchAlertsToWebhooks } from './webhooks.ts';
import type {
  CookieAuditItem,
  DomainRecord,
  ExposedFileCheck,
  HeaderCheck,
  HeaderDiffItem,
  ScanSnapshot,
  SecurityGrade,
  TlsCertificateInfo,
  TripwireAlert,
  WebEdge,
  WebNode,
} from '../src/types/spiderweb.ts';

const USER_AGENT = 'SpiderWeb-Authorized-Auditor/1.0 (+read-only; max-2rps)';

function isBlockedHostname(host: string): boolean {
  const lower = host.toLowerCase();
  if (
    lower === 'localhost' ||
    lower.endsWith('.localhost') ||
    lower.endsWith('.local') ||
    lower.endsWith('.internal')
  ) {
    return true;
  }
  const ipType = net.isIP(lower);
  if (ipType === 4) {
    const parts = lower.split('.').map(Number);
    if (
      parts[0] === 10 ||
      parts[0] === 127 ||
      parts[0] === 0 ||
      (parts[0] === 169 && parts[1] === 254) ||
      (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) ||
      (parts[0] === 192 && parts[1] === 168)
    ) {
      return true;
    }
  }
  if (ipType === 6 && (lower === '::1' || lower.startsWith('fc') || lower.startsWith('fd') || lower.startsWith('fe80'))) {
    return true;
  }
  return false;
}

export function normalizeDomainInput(input: string): string {
  const trimmed = input.trim().toLowerCase();
  const withProto = trimmed.startsWith('http://') || trimmed.startsWith('https://') ? trimmed : `https://${trimmed}`;
  const url = new URL(withProto);
  const host = url.hostname.replace(/^www\./, '');
  if (!host || !host.includes('.') || isBlockedHostname(host)) {
    throw new Error('Please enter a valid public domain name (private/local hosts are blocked).');
  }
  return host;
}

class RateLimiter {
  private lastRequestAt = 0;
  private readonly minDelayMs = 520; // Strictly <= 2 requests/second
  public count = 0;

  async wait(): Promise<void> {
    const now = Date.now();
    const waitMs = Math.max(0, this.lastRequestAt + this.minDelayMs - now);
    if (waitMs > 0) {
      await new Promise((resolve) => setTimeout(resolve, waitMs));
    }
    this.lastRequestAt = Date.now();
    this.count += 1;
  }
}

async function safeFetch(
  url: string,
  method: 'GET' | 'HEAD',
  limiter: RateLimiter
): Promise<{ ok: boolean; status: number; headers: Record<string, string>; setCookies: string[]; text: string; latencyMs: number }> {
  await limiter.wait();
  const started = Date.now();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 9000);
  try {
    const res = await fetch(url, {
      method,
      redirect: 'follow',
      headers: {
        'User-Agent': USER_AGENT,
        Accept: 'text/html,application/xhtml+xml,application/xml,application/json;q=0.9,*/*;q=0.8',
      },
      signal: controller.signal,
    });
    const latencyMs = Date.now() - started;
    const headers: Record<string, string> = {};
    res.headers.forEach((v, k) => {
      headers[k.toLowerCase()] = v;
    });
    const getSetCookie = (res.headers as unknown as { getSetCookie?: () => string[] }).getSetCookie;
    const setCookies = typeof getSetCookie === 'function' ? getSetCookie.call(res.headers) : headers['set-cookie'] ? [headers['set-cookie']] : [];
    const text = method === 'GET' ? (await res.text()).slice(0, 180000) : '';
    return { ok: res.ok, status: res.status, headers, setCookies, text, latencyMs };
  } finally {
    clearTimeout(timer);
  }
}

export async function verifyDomainOwnership(
  domain: string,
  token: string,
  method: 'dns_txt' | 'well_known'
): Promise<{ verified: boolean; detail: string }> {
  const expected = `spiderweb-verify=${token}`;
  if (method === 'dns_txt') {
    const targets = [domain, `_spiderweb.${domain}`];
    for (const target of targets) {
      try {
        const records = await dns.promises.resolveTxt(target);
        const flat = records.map((chunks) => chunks.join(''));
        if (flat.some((val) => val.includes(expected) || val.trim() === token)) {
          return { verified: true, detail: `Verified TXT record on ${target}` };
        }
      } catch {
        // Check next target
      }
    }
    return {
      verified: false,
      detail: `DNS TXT record "${expected}" not found yet on ${domain}. DNS propagation can take a few minutes.`,
    };
  }

  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 8000);
    const res = await fetch(`https://${domain}/.well-known/spiderweb-verify.txt`, {
      method: 'GET',
      headers: { 'User-Agent': USER_AGENT },
      signal: controller.signal,
    });
    clearTimeout(timer);
    if (!res.ok) {
      return {
        verified: false,
        detail: `/.well-known/spiderweb-verify.txt returned HTTP ${res.status}.`,
      };
    }
    const body = (await res.text()).trim();
    if (body.includes(expected) || body.includes(token)) {
      return { verified: true, detail: 'Verified via /.well-known/spiderweb-verify.txt' };
    }
    return {
      verified: false,
      detail: `File found, but expected token "${expected}" was missing.`,
    };
  } catch (err) {
    return {
      verified: false,
      detail: `Could not reach https://${domain}/.well-known/spiderweb-verify.txt (${err instanceof Error ? err.message : 'network error'}).`,
    };
  }
}

async function inspectTls(domain: string): Promise<TlsCertificateInfo> {
  return new Promise((resolve) => {
    const socket = tls.connect(
      {
        host: domain,
        port: 443,
        servername: domain,
        rejectUnauthorized: false,
        timeout: 6000,
      },
      () => {
        try {
          const cert = socket.getPeerCertificate();
          const protocol = socket.getProtocol() || 'TLSv1.3';
          const cipherInfo = socket.getCipher();
          const valid = socket.authorized;
          const validToStr = cert.valid_to || new Date().toISOString();
          const validFromStr = cert.valid_from || new Date().toISOString();
          const validToDate = new Date(validToStr);
          const daysRemaining = Math.round((validToDate.getTime() - Date.now()) / 86400000);
          socket.end();
          const pickStr = (v: string | string[] | undefined): string | undefined =>
            Array.isArray(v) ? v[0] : v;
          resolve({
            valid,
            issuer: pickStr(cert.issuer?.O) || pickStr(cert.issuer?.CN) || 'Unknown CA',
            subject: pickStr(cert.subject?.CN) || domain,
            validFrom: new Date(validFromStr).toISOString(),
            validTo: validToDate.toISOString(),
            daysRemaining: Number.isFinite(daysRemaining) ? daysRemaining : 0,
            protocol,
            cipher: cipherInfo?.name || 'TLS_AES_256_GCM_SHA384',
          });
        } catch {
          socket.end();
          resolve({
            valid: false,
            issuer: 'Unavailable',
            subject: domain,
            validFrom: new Date().toISOString(),
            validTo: new Date().toISOString(),
            daysRemaining: 0,
            protocol: 'Unknown',
            cipher: 'Unknown',
          });
        }
      }
    );
    socket.on('error', () => {
      resolve({
        valid: false,
        issuer: 'Connection failed',
        subject: domain,
        validFrom: new Date().toISOString(),
        validTo: new Date().toISOString(),
        daysRemaining: 0,
        protocol: 'None',
        cipher: 'None',
      });
    });
    socket.on('timeout', () => {
      socket.destroy();
    });
  });
}

function parseCookies(setCookies: string[]): CookieAuditItem[] {
  return setCookies.map((raw) => {
    const parts = raw.split(';').map((p) => p.trim());
    const namePart = parts[0] || 'cookie';
    const name = namePart.split('=')[0] || 'cookie';
    const lowerParts = parts.slice(1).map((p) => p.toLowerCase());
    const secure = lowerParts.includes('secure');
    const httpOnly = lowerParts.includes('httponly');
    const sameSitePart = parts.slice(1).find((p) => p.toLowerCase().startsWith('samesite='));
    const sameSite = sameSitePart ? sameSitePart.split('=')[1]?.trim() ?? null : null;

    const issues: string[] = [];
    if (!secure) issues.push('Missing Secure');
    if (!httpOnly) issues.push('Missing HttpOnly');
    if (!sameSite) issues.push('Missing SameSite');
    return {
      name,
      raw: `${name}=<redacted>; ${parts.slice(1).join('; ')}`,
      secure,
      httpOnly,
      sameSite,
      issues,
    };
  });
}

function evaluateHeaders(headers: Record<string, string>): HeaderCheck[] {
  const csp = headers['content-security-policy'] ?? null;
  const hsts = headers['strict-transport-security'] ?? null;
  const xfo = headers['x-frame-options'] ?? null;
  const xcto = headers['x-content-type-options'] ?? null;
  const referrer = headers['referrer-policy'] ?? null;
  const permissions = headers['permissions-policy'] ?? null;
  const cors = headers['access-control-allow-origin'] ?? null;

  return [
    {
      name: 'Content-Security-Policy',
      present: Boolean(csp),
      value: csp,
      status: !csp ? 'fail' : csp.includes('unsafe-inline') || csp.includes('*') ? 'warn' : 'pass',
      impact: 'Restricts script and frame origins to prevent cross-site scripting (XSS).',
      remediationKey: 'csp',
    },
    {
      name: 'Strict-Transport-Security',
      present: Boolean(hsts),
      value: hsts,
      status: hsts ? 'pass' : 'fail',
      impact: 'Forces HTTPS connections and prevents SSL downgrade attacks.',
      remediationKey: 'hsts',
    },
    {
      name: 'X-Frame-Options',
      present: Boolean(xfo),
      value: xfo,
      status: xfo ? 'pass' : 'fail',
      impact: 'Blocks clickjacking by preventing unauthorized iframe embedding.',
      remediationKey: 'xfo',
    },
    {
      name: 'X-Content-Type-Options',
      present: Boolean(xcto),
      value: xcto,
      status: xcto?.toLowerCase() === 'nosniff' ? 'pass' : 'warn',
      impact: 'Stops browsers from MIME-sniffing responses.',
      remediationKey: 'xcto',
    },
    {
      name: 'Referrer-Policy',
      present: Boolean(referrer),
      value: referrer,
      status: referrer ? 'pass' : 'warn',
      impact: 'Limits sensitive URL metadata sent to third-party origins.',
      remediationKey: 'referrer',
    },
    {
      name: 'Permissions-Policy',
      present: Boolean(permissions),
      value: permissions,
      status: permissions ? 'pass' : 'warn',
      impact: 'Explicitly restricts camera, microphone, and geolocation access.',
      remediationKey: 'permissions',
    },
    {
      name: 'Access-Control-Allow-Origin',
      present: Boolean(cors),
      value: cors,
      status: cors === '*' ? 'warn' : 'pass',
      impact: 'Wildcard CORS (*) permits any site to read responses.',
      remediationKey: 'cors',
    },
  ];
}

function parseRobotsDisallow(robotsText: string): string[] {
  const disallowed: string[] = [];
  let inGlobalOrSpider = false;
  for (const rawLine of robotsText.split(/\r?\n/)) {
    const line = rawLine.split('#')[0].trim();
    if (!line) continue;
    const lower = line.toLowerCase();
    if (lower.startsWith('user-agent:')) {
      const ua = line.slice(11).trim().toLowerCase();
      inGlobalOrSpider = ua === '*' || ua.includes('spiderweb');
    } else if (inGlobalOrSpider && lower.startsWith('disallow:')) {
      const rule = line.slice(9).trim();
      if (rule) disallowed.push(rule);
    }
  }
  return disallowed;
}

function isDisallowed(pathname: string, rules: string[]): boolean {
  return rules.some((rule) => rule === '/' || (rule.length > 1 && pathname.startsWith(rule)));
}

async function queryCtSubdomains(domain: string): Promise<string[]> {
  try {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 7000);
    const res = await fetch(`https://crt.sh/?q=${encodeURIComponent(`%.${domain}`)}&output=json`, {
      headers: { 'User-Agent': USER_AGENT, Accept: 'application/json' },
      signal: controller.signal,
    });
    clearTimeout(timer);
    if (!res.ok) return [];
    const data = (await res.json()) as Array<{ name_value?: string }>;
    const set = new Set<string>();
    for (const entry of data) {
      if (!entry.name_value) continue;
      for (const candidate of entry.name_value.split('\n')) {
        const clean = candidate.trim().toLowerCase().replace(/^\*\./, '');
        if (clean && clean !== domain && clean.endsWith(`.${domain}`) && !clean.includes('*')) {
          set.add(clean);
        }
        if (set.size >= 8) break;
      }
      if (set.size >= 8) break;
    }
    return Array.from(set);
  } catch {
    return [];
  }
}

function computeGrade(score: number): SecurityGrade {
  if (score >= 95) return 'A+';
  if (score >= 88) return 'A';
  if (score >= 76) return 'B';
  if (score >= 62) return 'C';
  if (score >= 45) return 'D';
  return 'F';
}

export function computeHeaderDiff(previous: ScanSnapshot | null, current: ScanSnapshot): HeaderDiffItem[] {
  const watchedHeaders = [
    'content-security-policy',
    'strict-transport-security',
    'x-frame-options',
    'x-content-type-options',
    'referrer-policy',
    'permissions-policy',
    'access-control-allow-origin',
    'server',
    'x-powered-by',
  ];

  if (!previous) {
    return watchedHeaders
      .filter((h) => Boolean(current.rawHeaders[h]))
      .map((h) => ({
        header: h,
        changeType: 'unchanged',
        oldValue: current.rawHeaders[h],
        newValue: current.rawHeaders[h],
        severity: 'ok',
      }));
  }

  const keys = Array.from(new Set([...watchedHeaders, ...Object.keys(previous.rawHeaders), ...Object.keys(current.rawHeaders)])).filter(
    (k) => watchedHeaders.includes(k) || previous.rawHeaders[k] !== current.rawHeaders[k]
  );

  return keys.map((h) => {
    const oldVal = previous.rawHeaders[h] ?? null;
    const newVal = current.rawHeaders[h] ?? null;
    if (!oldVal && newVal) {
      return { header: h, changeType: 'added', oldValue: null, newValue: newVal, severity: 'ok' };
    }
    if (oldVal && !newVal) {
      const isSecurityHeader = watchedHeaders.slice(0, 6).includes(h);
      return {
        header: h,
        changeType: 'removed',
        oldValue: oldVal,
        newValue: null,
        severity: isSecurityHeader ? 'critical' : 'info',
      };
    }
    if (oldVal !== newVal) {
      return { header: h, changeType: 'modified', oldValue: oldVal, newValue: newVal, severity: 'warning' };
    }
    return { header: h, changeType: 'unchanged', oldValue: oldVal, newValue: newVal, severity: 'ok' };
  });
}

export async function executeScan(domainRecord: DomainRecord): Promise<ScanSnapshot> {
  if (!domainRecord.isVerified) {
    throw new Error(`Domain ${domainRecord.domain} is not verified. Verify ownership before scanning.`);
  }

  if (domainRecord.isSandbox) {
    return runSandboxRescan(domainRecord);
  }

  const limiter = new RateLimiter();
  const baseUrl = `https://${domainRecord.domain}`;
  const previous = listScansForDomain(domainRecord.id, 1)[0] ?? null;

  // 1. Respect robots.txt
  let disallowedRules: string[] = [];
  try {
    const robotsRes = await safeFetch(`${baseUrl}/robots.txt`, 'GET', limiter);
    if (robotsRes.ok) {
      disallowedRules = parseRobotsDisallow(robotsRes.text);
    }
  } catch {
    // robots.txt absent
  }

  // 2. Root GET + Header + Cookie Inspection
  const rootRes = await safeFetch(`${baseUrl}/`, 'GET', limiter);
  const headerChecks = evaluateHeaders(rootRes.headers);
  const cookies = parseCookies(rootRes.setCookies);
  const tlsInfo = await inspectTls(domainRecord.domain);

  // 3. Anchor Silk: discover internal routes & external scripts from HTML + sitemap.xml
  const discoveredRoutes = new Set<string>();
  const externalScripts = new Set<string>();

  const hrefRegex = /href=["']([^"'#]+)["']/gi;
  let match: RegExpExecArray | null;
  while ((match = hrefRegex.exec(rootRes.text)) !== null) {
    const raw = match[1];
    try {
      const parsed = new URL(raw, baseUrl);
      if (parsed.hostname.replace(/^www\./, '') === domainRecord.domain) {
        if (parsed.pathname !== '/' && !isDisallowed(parsed.pathname, disallowedRules)) {
          discoveredRoutes.add(parsed.pathname);
        }
      }
    } catch {
      // ignore malformed href
    }
    if (discoveredRoutes.size >= 6) break;
  }

  const scriptRegex = /<script[^>]+src=["']([^"']+)["']/gi;
  while ((match = scriptRegex.exec(rootRes.text)) !== null) {
    try {
      const parsed = new URL(match[1], baseUrl);
      if (parsed.hostname !== domainRecord.domain) {
        externalScripts.add(parsed.hostname);
      }
    } catch {
      // ignore
    }
    if (externalScripts.size >= 4) break;
  }

  if (!isDisallowed('/sitemap.xml', disallowedRules)) {
    try {
      const sitemap = await safeFetch(`${baseUrl}/sitemap.xml`, 'GET', limiter);
      if (sitemap.ok && sitemap.text.includes('<loc>')) {
        const locRegex = /<loc>([^<]+)<\/loc>/gi;
        while ((match = locRegex.exec(sitemap.text)) !== null) {
          try {
            const p = new URL(match[1]);
            if (p.pathname !== '/' && !isDisallowed(p.pathname, disallowedRules)) {
              discoveredRoutes.add(p.pathname);
            }
          } catch {
            // ignore
          }
          if (discoveredRoutes.size >= 8) break;
        }
      }
    } catch {
      // sitemap unavailable
    }
  }

  // 4. Feature 6: CT-Log subdomains (crt.sh) strictly for verified domain
  const subdomains = await queryCtSubdomains(domainRecord.domain);

  // 5. Feature 5: Exposed File Audit via HEAD-only requests (never downloads body)
  const sensitivePaths = ['/.env', '/.git/HEAD', '/backup.zip', '/.DS_Store', '/wp-config.php.bak'];
  const exposedFiles: ExposedFileCheck[] = [];
  for (const p of sensitivePaths) {
    try {
      const probe = await safeFetch(`${baseUrl}${p}`, 'HEAD', limiter);
      exposedFiles.push({
        path: p,
        statusCode: probe.status,
        exposed: probe.status === 200,
        latencyMs: probe.latencyMs,
      });
    } catch {
      exposedFiles.push({ path: p, statusCode: null, exposed: false, latencyMs: 0 });
    }
  }

  // 6. Probe up to 4 discovered internal routes safely (HEAD)
  const nodes: WebNode[] = [
    {
      id: 'root',
      label: domainRecord.domain,
      url: `${baseUrl}/`,
      type: 'root',
      statusCode: rootRes.status,
      latencyMs: rootRes.latencyMs,
      severity: headerChecks.some((h) => h.status === 'fail') ? 'critical' : 'ok',
      headers: rootRes.headers,
      tlsInfo,
      cookies,
      remediationKey: headerChecks.find((h) => h.status !== 'pass')?.remediationKey ?? 'csp',
    },
    {
      id: 'tls-cert',
      label: tlsInfo.valid ? `TLS (${tlsInfo.daysRemaining}d left)` : 'TLS Invalid',
      url: `https://${domainRecord.domain}:443`,
      type: 'certificate',
      statusCode: tlsInfo.valid ? 200 : 526,
      latencyMs: 25,
      severity: !tlsInfo.valid || tlsInfo.daysRemaining <= 7 ? 'critical' : tlsInfo.daysRemaining <= 30 ? 'warning' : 'ok',
      headers: { issuer: tlsInfo.issuer, protocol: tlsInfo.protocol, cipher: tlsInfo.cipher },
      tlsInfo,
      remediationKey: 'tls',
    },
  ];

  const edges: WebEdge[] = [
    {
      id: 'e-tls',
      source: 'root',
      target: 'tls-cert',
      silkType: 'sticky',
      label: tlsInfo.protocol,
      status: !tlsInfo.valid || tlsInfo.daysRemaining <= 14 ? 'alert' : 'healthy',
    },
  ];

  const routeList = Array.from(discoveredRoutes).slice(0, 5);
  for (let i = 0; i < routeList.length; i++) {
    const r = routeList[i];
    let statusCode: number | null = 200;
    let latency = rootRes.latencyMs;
    let routeHeaders: Record<string, string> = rootRes.headers;
    try {
      const rRes = await safeFetch(`${baseUrl}${r}`, 'HEAD', limiter);
      statusCode = rRes.status;
      latency = rRes.latencyMs;
      routeHeaders = rRes.headers;
    } catch {
      statusCode = null;
    }
    const isApi = r.startsWith('/api') || r.includes('graphql');
    const nodeId = `route-${i}`;
    nodes.push({
      id: nodeId,
      label: r,
      url: `${baseUrl}${r}`,
      type: isApi ? 'api' : 'route',
      statusCode,
      latencyMs: latency,
      severity: statusCode && statusCode >= 500 ? 'warning' : 'ok',
      headers: routeHeaders,
      remediationKey: isApi ? 'cors' : 'csp',
    });
    edges.push({
      id: `e-${nodeId}`,
      source: 'root',
      target: nodeId,
      silkType: 'anchor',
      label: 'HEAD probe',
      status: statusCode && statusCode >= 500 ? 'degraded' : 'healthy',
    });
  }

  Array.from(externalScripts).forEach((host, idx) => {
    const id = `script-${idx}`;
    nodes.push({
      id,
      label: host,
      url: `https://${host}`,
      type: 'script',
      statusCode: 200,
      latencyMs: 0,
      severity: 'info',
      headers: { dependency: 'External script origin' },
      remediationKey: 'csp',
    });
    edges.push({
      id: `e-${id}`,
      source: 'root',
      target: id,
      silkType: 'sticky',
      label: 'External JS',
      status: 'healthy',
    });
  });

  subdomains.forEach((sub, idx) => {
    const id = `sub-${idx}`;
    nodes.push({
      id,
      label: sub,
      url: `https://${sub}`,
      type: 'subdomain',
      statusCode: null,
      latencyMs: 0,
      severity: 'info',
      headers: { source: 'Certificate Transparency (crt.sh)' },
      remediationKey: 'tls',
    });
    edges.push({
      id: `e-${id}`,
      source: 'root',
      target: id,
      silkType: 'anchor',
      label: 'CT log',
      status: 'healthy',
    });
  });

  const exposedCount = exposedFiles.filter((e) => e.exposed).length;
  const worstExposed = exposedFiles.find((e) => e.exposed) ?? exposedFiles[0];
  nodes.push({
    id: 'exposed-suite',
    label: exposedCount > 0 ? `Exposed: ${worstExposed.path}` : 'Sensitive Paths (HEAD)',
    url: `${baseUrl}${worstExposed.path}`,
    type: 'exposed_check',
    statusCode: worstExposed.statusCode,
    latencyMs: worstExposed.latencyMs,
    severity: exposedCount > 0 ? 'critical' : 'ok',
    headers: { checkedPaths: sensitivePaths.join(', ') },
    exposedStatus: worstExposed,
    remediationKey: 'exposed',
  });
  edges.push({
    id: 'e-exposed',
    source: 'root',
    target: 'exposed-suite',
    silkType: 'tripwire',
    label: 'HEAD only',
    status: exposedCount > 0 ? 'alert' : 'healthy',
  });

  // Score calculation
  let score = 100;
  for (const hc of headerChecks) {
    if (hc.status === 'fail') score -= 14;
    else if (hc.status === 'warn') score -= 6;
  }
  for (const c of cookies) score -= c.issues.length * 5;
  for (const exp of exposedFiles) {
    if (exp.exposed) score -= 25;
  }
  if (!tlsInfo.valid) score -= 20;
  else if (tlsInfo.daysRemaining <= 7) score -= 12;
  else if (tlsInfo.daysRemaining <= 30) score -= 5;

  score = Math.max(10, Math.min(100, score));
  const grade = computeGrade(score);

  const aiPriority = await generateGeminiPriority(
    {
      domain: domainRecord.domain,
      grade,
      score,
      headerChecks,
      cookies,
      exposedFiles,
      tlsInfo,
    },
    false
  );

  const snapshot: ScanSnapshot = {
    id: `scan_${crypto.randomBytes(6).toString('hex')}`,
    domainId: domainRecord.id,
    domain: domainRecord.domain,
    createdAt: new Date().toISOString(),
    score,
    grade,
    latencyMs: rootRes.latencyMs,
    isUp: rootRes.status < 500,
    nodes,
    edges,
    headerChecks,
    rawHeaders: rootRes.headers,
    cookies,
    exposedFiles,
    tlsInfo,
    subdomains,
    aiPriority,
    robotsRespected: true,
    requestCount: limiter.count,
  };

  saveScanSnapshot(snapshot);
  appendUptimePoint({
    id: `up_${crypto.randomBytes(6).toString('hex')}`,
    domainId: domainRecord.id,
    checkedAt: snapshot.createdAt,
    latencyMs: snapshot.latencyMs,
    statusCode: rootRes.status,
    isUp: snapshot.isUp,
  });

  // Tripwire Drift + Cert Expiry Alerts (30, 14, 7, 1 days)
  const newAlerts: TripwireAlert[] = [];
  if (previous) {
    const diffs = computeHeaderDiff(previous, snapshot);
    for (const d of diffs) {
      if (d.changeType === 'removed' && d.severity === 'critical') {
        newAlerts.push({
          id: `alt_${crypto.randomBytes(6).toString('hex')}`,
          domainId: domainRecord.id,
          domain: domainRecord.domain,
          createdAt: snapshot.createdAt,
          type: 'header_drift',
          severity: 'critical',
          title: `${d.header} header dropped`,
          message: `Previous scan had "${d.oldValue}", current scan is missing ${d.header}.`,
          acknowledged: false,
        });
      }
    }
    const prevPaths = new Set(previous.nodes.map((n) => n.label));
    for (const n of snapshot.nodes) {
      if (!prevPaths.has(n.label) && (n.type === 'route' || n.type === 'api' || n.type === 'subdomain')) {
        newAlerts.push({
          id: `alt_${crypto.randomBytes(6).toString('hex')}`,
          domainId: domainRecord.id,
          domain: domainRecord.domain,
          createdAt: snapshot.createdAt,
          type: 'new_endpoint',
          severity: 'warning',
          title: `New surface asset discovered: ${n.label}`,
          message: `Anchor Silk detected ${n.type} (${n.url}) not present in the previous baseline.`,
          acknowledged: false,
        });
      }
    }
  }

  for (const exp of exposedFiles) {
    if (exp.exposed) {
      newAlerts.push({
        id: `alt_${crypto.randomBytes(6).toString('hex')}`,
        domainId: domainRecord.id,
        domain: domainRecord.domain,
        createdAt: snapshot.createdAt,
        type: 'exposed_file',
        severity: 'critical',
        title: `Public file exposed: ${exp.path}`,
        message: `HEAD probe to ${exp.path} returned HTTP ${exp.statusCode}. Restrict public access immediately.`,
        acknowledged: false,
      });
    }
  }

  const expiryThresholds = [1, 7, 14, 30];
  const matchedThreshold = expiryThresholds.find((t) => tlsInfo.daysRemaining <= t);
  if (tlsInfo.valid && matchedThreshold !== undefined) {
    newAlerts.push({
      id: `alt_${crypto.randomBytes(6).toString('hex')}`,
      domainId: domainRecord.id,
      domain: domainRecord.domain,
      createdAt: snapshot.createdAt,
      type: 'cert_expiry',
      severity: matchedThreshold <= 7 ? 'critical' : 'warning',
      title: `TLS certificate expires in ${tlsInfo.daysRemaining} day(s)`,
      message: `Certificate crossed the ${matchedThreshold}-day threshold (expires ${tlsInfo.validTo.slice(0, 10)}).`,
      acknowledged: false,
    });
  }

  for (const a of newAlerts) {
    addTripwireAlert(a);
  }
  await dispatchAlertsToWebhooks(domainRecord.id, newAlerts);

  return snapshot;
}
