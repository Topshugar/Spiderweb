import crypto from 'crypto';
import {
  addTripwireAlert,
  appendUptimePoint,
  db,
  getDomainByHostname,
  listScansForDomain,
  saveScanSnapshot,
} from './db.ts';
import { buildDeterministicPriority, generateGeminiPriority } from './aiPriority.ts';
import type {
  CookieAuditItem,
  DomainRecord,
  ExposedFileCheck,
  HeaderCheck,
  ScanSnapshot,
  SecurityGrade,
  TlsCertificateInfo,
  WebEdge,
  WebNode,
} from '../src/types/spiderweb.ts';

function computeGrade(score: number): SecurityGrade {
  if (score >= 95) return 'A+';
  if (score >= 88) return 'A';
  if (score >= 76) return 'B';
  if (score >= 62) return 'C';
  if (score >= 45) return 'D';
  return 'F';
}

function buildSandboxSnapshot(
  domain: DomainRecord,
  opts: {
    createdAt: string;
    variant: 'baseline' | 'drift' | 'healthy';
  }
): ScanSnapshot {
  const isFintech = domain.domain.includes('acme');
  const hasHsts = opts.variant === 'baseline' || opts.variant === 'healthy';
  const hasExposedEnv = opts.variant === 'drift' && !isFintech;
  const daysRemaining = isFintech ? (opts.variant === 'drift' ? 12 : 41) : 138;

  const rawHeaders: Record<string, string> = {
    'content-type': 'text/html; charset=utf-8',
    'x-content-type-options': 'nosniff',
    'x-frame-options': 'DENY',
    'referrer-policy': 'strict-origin-when-cross-origin',
    ...(hasHsts ? { 'strict-transport-security': 'max-age=31536000; includeSubDomains; preload' } : {}),
    ...(isFintech && opts.variant === 'healthy'
      ? {
          'content-security-policy': "default-src 'self'; object-src 'none'; frame-ancestors 'none';",
          'permissions-policy': 'camera=(), microphone=(), geolocation=()',
        }
      : {
          'content-security-policy': "default-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net",
        }),
    ...(isFintech ? {} : { 'access-control-allow-origin': '*' }),
  };

  const headerChecks: HeaderCheck[] = [
    {
      name: 'Content-Security-Policy',
      present: Boolean(rawHeaders['content-security-policy']),
      value: rawHeaders['content-security-policy'] ?? null,
      status: rawHeaders['content-security-policy']?.includes('unsafe-inline') ? 'warn' : 'pass',
      impact: 'Controls script execution origins to block cross-site scripting (XSS).',
      remediationKey: 'csp',
    },
    {
      name: 'Strict-Transport-Security',
      present: Boolean(rawHeaders['strict-transport-security']),
      value: rawHeaders['strict-transport-security'] ?? null,
      status: rawHeaders['strict-transport-security'] ? 'pass' : 'fail',
      impact: 'Forces HTTPS connections and prevents protocol downgrade attacks.',
      remediationKey: 'hsts',
    },
    {
      name: 'X-Frame-Options',
      present: Boolean(rawHeaders['x-frame-options']),
      value: rawHeaders['x-frame-options'] ?? null,
      status: rawHeaders['x-frame-options'] ? 'pass' : 'fail',
      impact: 'Blocks clickjacking attempts inside unauthorized iframes.',
      remediationKey: 'xfo',
    },
    {
      name: 'X-Content-Type-Options',
      present: Boolean(rawHeaders['x-content-type-options']),
      value: rawHeaders['x-content-type-options'] ?? null,
      status: rawHeaders['x-content-type-options'] ? 'pass' : 'warn',
      impact: 'Prevents MIME-type sniffing on uploaded or static assets.',
      remediationKey: 'xcto',
    },
    {
      name: 'Referrer-Policy',
      present: Boolean(rawHeaders['referrer-policy']),
      value: rawHeaders['referrer-policy'] ?? null,
      status: rawHeaders['referrer-policy'] ? 'pass' : 'warn',
      impact: 'Limits sensitive URL query parameter leakage to external links.',
      remediationKey: 'referrer',
    },
    {
      name: 'Permissions-Policy',
      present: Boolean(rawHeaders['permissions-policy']),
      value: rawHeaders['permissions-policy'] ?? null,
      status: rawHeaders['permissions-policy'] ? 'pass' : 'warn',
      impact: 'Restricts browser camera, microphone, and geolocation APIs.',
      remediationKey: 'permissions',
    },
    {
      name: 'Access-Control-Allow-Origin',
      present: Boolean(rawHeaders['access-control-allow-origin']),
      value: rawHeaders['access-control-allow-origin'] ?? null,
      status: rawHeaders['access-control-allow-origin'] === '*' ? 'warn' : 'pass',
      impact: 'Overly broad wildcard CORS allows any origin to read public responses.',
      remediationKey: 'cors',
    },
  ];

  const cookies: CookieAuditItem[] = isFintech
    ? [
        {
          name: 'sw_session',
          raw: hasHsts ? 'sw_session=redacted; Path=/; HttpOnly; SameSite=Lax' : 'sw_session=redacted; Path=/; SameSite=None',
          secure: false,
          httpOnly: hasHsts,
          sameSite: hasHsts ? 'Lax' : 'None',
          issues: hasHsts ? ['Missing Secure'] : ['Missing Secure', 'Missing HttpOnly'],
        },
      ]
    : [
        {
          name: 'api_csrf',
          raw: 'api_csrf=redacted; Path=/; Secure; HttpOnly; SameSite=Strict',
          secure: true,
          httpOnly: true,
          sameSite: 'Strict',
          issues: [],
        },
      ];

  const exposedFiles: ExposedFileCheck[] = [
    { path: '/.env', statusCode: hasExposedEnv ? 200 : 404, exposed: hasExposedEnv, latencyMs: 38 },
    { path: '/.git/HEAD', statusCode: 404, exposed: false, latencyMs: 34 },
    { path: '/backup.zip', statusCode: 404, exposed: false, latencyMs: 41 },
    { path: '/.DS_Store', statusCode: 404, exposed: false, latencyMs: 29 },
    { path: '/wp-config.php.bak', statusCode: 404, exposed: false, latencyMs: 32 },
  ];

  const tlsInfo: TlsCertificateInfo = {
    valid: true,
    issuer: "Let's Encrypt R11",
    subject: `CN=${domain.domain}`,
    validFrom: new Date(Date.now() - 48 * 86400000).toISOString(),
    validTo: new Date(Date.now() + daysRemaining * 86400000).toISOString(),
    daysRemaining,
    protocol: 'TLSv1.3',
    cipher: 'TLS_AES_256_GCM_SHA384',
  };

  let score = 100;
  for (const hc of headerChecks) {
    if (hc.status === 'fail') score -= 14;
    else if (hc.status === 'warn') score -= 6;
  }
  for (const c of cookies) {
    score -= c.issues.length * 5;
  }
  for (const exp of exposedFiles) {
    if (exp.exposed) score -= 25;
  }
  if (daysRemaining <= 14) score -= 8;
  score = Math.max(12, Math.min(100, score));

  const subdomains = isFintech
    ? [`api.${domain.domain}`, `auth.${domain.domain}`, `status.${domain.domain}`]
    : [`edge.${domain.domain}`, `docs.${domain.domain}`];

  const nodes: WebNode[] = [
    {
      id: 'root',
      label: domain.domain,
      url: `https://${domain.domain}/`,
      type: 'root',
      statusCode: 200,
      latencyMs: isFintech ? 84 : 52,
      severity: !hasHsts || hasExposedEnv ? 'critical' : 'ok',
      headers: rawHeaders,
      tlsInfo,
      cookies,
      remediationKey: hasHsts ? 'csp' : 'hsts',
    },
    {
      id: 'tls-cert',
      label: `TLS (${daysRemaining}d left)`,
      url: `https://${domain.domain}:443`,
      type: 'certificate',
      statusCode: 200,
      latencyMs: 24,
      severity: daysRemaining <= 14 ? 'warning' : 'ok',
      headers: { protocol: tlsInfo.protocol, cipher: tlsInfo.cipher, issuer: tlsInfo.issuer },
      tlsInfo,
      remediationKey: 'tls',
    },
    {
      id: 'route-login',
      label: '/login',
      url: `https://${domain.domain}/login`,
      type: 'route',
      statusCode: 200,
      latencyMs: 91,
      severity: cookies.some((c) => c.issues.length > 0) ? 'warning' : 'ok',
      headers: rawHeaders,
      cookies,
      remediationKey: 'cookies',
    },
    {
      id: 'route-docs',
      label: '/docs',
      url: `https://${domain.domain}/docs`,
      type: 'route',
      statusCode: 200,
      latencyMs: 63,
      severity: 'ok',
      headers: rawHeaders,
      remediationKey: 'referrer',
    },
    {
      id: 'api-health',
      label: '/api/v1/health',
      url: `https://${domain.domain}/api/v1/health`,
      type: 'api',
      statusCode: 200,
      latencyMs: 41,
      severity: rawHeaders['access-control-allow-origin'] === '*' ? 'warning' : 'ok',
      headers: { 'content-type': 'application/json', ...rawHeaders },
      remediationKey: 'cors',
    },
    {
      id: 'api-session',
      label: '/api/v1/session',
      url: `https://${domain.domain}/api/v1/session`,
      type: 'api',
      statusCode: 401,
      latencyMs: 49,
      severity: hasHsts ? 'ok' : 'critical',
      headers: rawHeaders,
      remediationKey: 'hsts',
    },
    {
      id: 'script-analytics',
      label: 'cdn.jsdelivr.net',
      url: 'https://cdn.jsdelivr.net/npm/chart.js',
      type: 'script',
      statusCode: 200,
      latencyMs: 112,
      severity: rawHeaders['content-security-policy']?.includes('unsafe-inline') ? 'warning' : 'info',
      headers: { 'content-type': 'application/javascript' },
      remediationKey: 'csp',
    },
    {
      id: 'exposed-env',
      label: 'HEAD /.env',
      url: `https://${domain.domain}/.env`,
      type: 'exposed_check',
      statusCode: hasExposedEnv ? 200 : 404,
      latencyMs: 38,
      severity: hasExposedEnv ? 'critical' : 'ok',
      headers: { method: 'HEAD' },
      exposedStatus: exposedFiles[0],
      remediationKey: 'exposed',
    },
    ...subdomains.map((sub, i) => ({
      id: `sub-${i}`,
      label: sub,
      url: `https://${sub}/`,
      type: 'subdomain' as const,
      statusCode: 200,
      latencyMs: 64 + i * 19,
      severity: 'info' as const,
      headers: { source: 'Certificate Transparency (crt.sh)' },
      remediationKey: 'tls',
    })),
  ];

  const edges: WebEdge[] = [
    { id: 'e-tls', source: 'root', target: 'tls-cert', silkType: 'sticky', label: 'TLS 1.3', status: daysRemaining <= 14 ? 'degraded' : 'healthy' },
    { id: 'e-login', source: 'root', target: 'route-login', silkType: 'anchor', label: 'GET /login', status: cookies[0].issues.length ? 'degraded' : 'healthy' },
    { id: 'e-docs', source: 'root', target: 'route-docs', silkType: 'anchor', label: 'sitemap.xml', status: 'healthy' },
    { id: 'e-health', source: 'root', target: 'api-health', silkType: 'sticky', label: 'CORS check', status: rawHeaders['access-control-allow-origin'] === '*' ? 'degraded' : 'healthy' },
    { id: 'e-session', source: 'route-login', target: 'api-session', silkType: 'tripwire', label: 'Auth route', status: hasHsts ? 'healthy' : 'alert' },
    { id: 'e-script', source: 'root', target: 'script-analytics', silkType: 'sticky', label: 'External JS', status: 'degraded' },
    { id: 'e-env', source: 'root', target: 'exposed-env', silkType: 'tripwire', label: 'HEAD probe', status: hasExposedEnv ? 'alert' : 'healthy' },
    ...subdomains.map((_, i) => ({
      id: `e-sub-${i}`,
      source: 'root',
      target: `sub-${i}`,
      silkType: 'anchor' as const,
      label: 'CT log',
      status: 'healthy' as const,
    })),
  ];

  const aiPriority = buildDeterministicPriority({
    domain: domain.domain,
    grade: computeGrade(score),
    score,
    headerChecks,
    cookies,
    exposedFiles,
    tlsInfo,
  });

  return {
    id: `scan_${crypto.randomBytes(6).toString('hex')}`,
    domainId: domain.id,
    domain: domain.domain,
    createdAt: opts.createdAt,
    score,
    grade: computeGrade(score),
    latencyMs: isFintech ? 84 : 52,
    isUp: true,
    nodes,
    edges,
    headerChecks,
    rawHeaders,
    cookies,
    exposedFiles,
    tlsInfo,
    subdomains,
    aiPriority,
    robotsRespected: true,
    requestCount: 11,
  };
}

export async function runSandboxRescan(domain: DomainRecord): Promise<ScanSnapshot> {
  const existing = listScansForDomain(domain.id, 2);
  const previous = existing[0];
  const hadHsts = Boolean(previous?.rawHeaders['strict-transport-security']);
  const nextVariant = hadHsts ? 'drift' : 'healthy';
  const snapshot = buildSandboxSnapshot(domain, {
    createdAt: new Date().toISOString(),
    variant: nextVariant,
  });

  // Upgrade AI priority via Gemini if API key is configured
  snapshot.aiPriority = await generateGeminiPriority(
    {
      domain: domain.domain,
      grade: snapshot.grade,
      score: snapshot.score,
      headerChecks: snapshot.headerChecks,
      cookies: snapshot.cookies,
      exposedFiles: snapshot.exposedFiles,
      tlsInfo: snapshot.tlsInfo,
    },
    false
  );

  saveScanSnapshot(snapshot);
  appendUptimePoint({
    id: `up_${crypto.randomBytes(6).toString('hex')}`,
    domainId: domain.id,
    checkedAt: snapshot.createdAt,
    latencyMs: snapshot.latencyMs,
    statusCode: 200,
    isUp: true,
  });

  if (previous) {
    const prevHsts = previous.rawHeaders['strict-transport-security'];
    const currHsts = snapshot.rawHeaders['strict-transport-security'];
    if (prevHsts && !currHsts) {
      addTripwireAlert({
        id: `alt_${crypto.randomBytes(6).toString('hex')}`,
        domainId: domain.id,
        domain: domain.domain,
        createdAt: snapshot.createdAt,
        type: 'header_drift',
        severity: 'critical',
        title: 'Strict-Transport-Security dropped',
        message: 'Yesterday you had HSTS (max-age=31536000), today the header is missing from root responses.',
        acknowledged: false,
      });
    }
    if (snapshot.tlsInfo.daysRemaining <= 14) {
      addTripwireAlert({
        id: `alt_${crypto.randomBytes(6).toString('hex')}`,
        domainId: domain.id,
        domain: domain.domain,
        createdAt: snapshot.createdAt,
        type: 'cert_expiry',
        severity: 'critical',
        title: `TLS certificate expires in ${snapshot.tlsInfo.daysRemaining} days`,
        message: `Certificate for ${domain.domain} crossed the 14-day expiry threshold.`,
        acknowledged: false,
      });
    }
  }

  return snapshot;
}

export function seedSandboxDomains(): DomainRecord[] {
  const specs = [
    { domain: 'acme-fintech.dev', latencyBase: 82 },
    { domain: 'pulse-api.io', latencyBase: 51 },
  ];

  const created: DomainRecord[] = [];
  for (const spec of specs) {
    const existing = getDomainByHostname(spec.domain);
    if (existing) {
      created.push(existing);
      continue;
    }

    const id = `dom_${crypto.randomBytes(6).toString('hex')}`;
    const now = Date.now();
    const record: DomainRecord = {
      id,
      domain: spec.domain,
      verificationToken: `sandbox-${crypto.randomBytes(4).toString('hex')}`,
      verificationMethod: 'sandbox',
      isVerified: true,
      isSandbox: true,
      schedule: '24h',
      nextRunAt: new Date(now + 24 * 3600 * 1000).toISOString(),
      lastScanAt: new Date(now).toISOString(),
      createdAt: new Date(now - 30 * 86400000).toISOString(),
    };

    db.prepare(
      `INSERT INTO domains (id, domain, verification_token, verification_method, is_verified, is_sandbox, schedule, next_run_at, last_scan_at, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`
    ).run(
      record.id,
      record.domain,
      record.verificationToken,
      record.verificationMethod,
      1,
      1,
      record.schedule,
      record.nextRunAt,
      record.lastScanAt,
      record.createdAt
    );

    // Yesterday baseline + today drift snapshot so Header Diff View is immediately rich
    const yesterdaySnap = buildSandboxSnapshot(record, {
      createdAt: new Date(now - 24 * 3600 * 1000).toISOString(),
      variant: 'baseline',
    });
    const todaySnap = buildSandboxSnapshot(record, {
      createdAt: new Date(now - 20 * 60 * 1000).toISOString(),
      variant: 'drift',
    });
    saveScanSnapshot(yesterdaySnap);
    saveScanSnapshot(todaySnap);

    // Seed 30-day uptime & latency history for sandbox inspection
    for (let day = 29; day >= 0; day--) {
      const ts = new Date(now - day * 86400000).toISOString();
      const jitter = ((day * 17) % 24) - 8;
      const isMinorDip = spec.domain === 'acme-fintech.dev' && day === 11;
      appendUptimePoint({
        id: `up_${crypto.randomBytes(6).toString('hex')}`,
        domainId: record.id,
        checkedAt: ts,
        latencyMs: Math.max(24, spec.latencyBase + jitter + (isMinorDip ? 140 : 0)),
        statusCode: isMinorDip ? 503 : 200,
        isUp: !isMinorDip,
      });
    }

    if (spec.domain === 'acme-fintech.dev') {
      addTripwireAlert({
        id: `alt_${crypto.randomBytes(6).toString('hex')}`,
        domainId: record.id,
        domain: record.domain,
        createdAt: todaySnap.createdAt,
        type: 'header_drift',
        severity: 'critical',
        title: 'Strict-Transport-Security removed',
        message: 'Yesterday you had HSTS (max-age=31536000; includeSubDomains; preload), today it is absent.',
        acknowledged: false,
      });
      addTripwireAlert({
        id: `alt_${crypto.randomBytes(6).toString('hex')}`,
        domainId: record.id,
        domain: record.domain,
        createdAt: todaySnap.createdAt,
        type: 'cert_expiry',
        severity: 'warning',
        title: 'TLS certificate expires in 12 days',
        message: 'Certificate crossed the 14-day threshold. Renew before expiration.',
        acknowledged: false,
      });
    }

    created.push(record);
  }

  return created;
}
