export interface RemediationGuide {
  key: string;
  title: string;
  owaspRef: string;
  summary: string;
  snippets: {
    nginx: string;
    nextjs: string;
    express: string;
    cloudflare: string;
  };
}

export const REMEDIATION_GUIDES: Record<string, RemediationGuide> = {
  csp: {
    key: 'csp',
    title: 'Content-Security-Policy (CSP)',
    owaspRef: 'OWASP A05:2021 · Security Misconfiguration',
    summary: 'Restricts which scripts, styles, and frames the browser is permitted to execute, neutralizing most XSS vectors.',
    snippets: {
      nginx: `add_header Content-Security-Policy "default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'; upgrade-insecure-requests;" always;`,
      nextjs: `// next.config.ts\nheaders: async () => [{\n  source: '/(.*)',\n  headers: [{ key: 'Content-Security-Policy', value: "default-src 'self'; object-src 'none'; frame-ancestors 'none';" }]\n}]`,
      express: `app.use((req, res, next) => {\n  res.setHeader('Content-Security-Policy', "default-src 'self'; object-src 'none'; frame-ancestors 'none';");\n  next();\n});`,
      cloudflare: `// Transform Rule -> Modify Response Header\nHeader: Content-Security-Policy\nValue: default-src 'self'; object-src 'none'; frame-ancestors 'none';`
    }
  },
  hsts: {
    key: 'hsts',
    title: 'Strict-Transport-Security (HSTS)',
    owaspRef: 'OWASP A02:2021 · Cryptographic Failures',
    summary: 'Forces browsers to connect exclusively over HTTPS and prevents SSL stripping downgrade attacks.',
    snippets: {
      nginx: `add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;`,
      nextjs: `{ key: 'Strict-Transport-Security', value: 'max-age=31536000; includeSubDomains; preload' }`,
      express: `res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains; preload');`,
      cloudflare: `// SSL/TLS -> Edge Certificates -> Enable HSTS\nMax Age: 12 months (31536000s), Include Subdomains: On, Preload: On`
    }
  },
  xfo: {
    key: 'xfo',
    title: 'X-Frame-Options',
    owaspRef: 'OWASP A04:2021 · Clickjacking Defense',
    summary: 'Prevents unauthorized third-party sites from embedding your application inside hidden iframes.',
    snippets: {
      nginx: `add_header X-Frame-Options "DENY" always;`,
      nextjs: `{ key: 'X-Frame-Options', value: 'DENY' }`,
      express: `res.setHeader('X-Frame-Options', 'DENY');`,
      cloudflare: `Header: X-Frame-Options\nValue: DENY`
    }
  },
  xcto: {
    key: 'xcto',
    title: 'X-Content-Type-Options',
    owaspRef: 'OWASP A05:2021 · MIME Sniffing Protection',
    summary: 'Stops browsers from MIME-sniffing responses away from the declared Content-Type.',
    snippets: {
      nginx: `add_header X-Content-Type-Options "nosniff" always;`,
      nextjs: `{ key: 'X-Content-Type-Options', value: 'nosniff' }`,
      express: `res.setHeader('X-Content-Type-Options', 'nosniff');`,
      cloudflare: `Header: X-Content-Type-Options\nValue: nosniff`
    }
  },
  referrer: {
    key: 'referrer',
    title: 'Referrer-Policy',
    owaspRef: 'OWASP A01:2021 · Data Leakage Prevention',
    summary: 'Controls how much URL path and query string metadata is leaked to external origins when users click links.',
    snippets: {
      nginx: `add_header Referrer-Policy "strict-origin-when-cross-origin" always;`,
      nextjs: `{ key: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' }`,
      express: `res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');`,
      cloudflare: `Header: Referrer-Policy\nValue: strict-origin-when-cross-origin`
    }
  },
  permissions: {
    key: 'permissions',
    title: 'Permissions-Policy',
    owaspRef: 'OWASP ASVS V14.4 · Browser Feature Hardening',
    summary: 'Explicitly disables sensitive browser APIs such as camera, microphone, and geolocation unless required.',
    snippets: {
      nginx: `add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;`,
      nextjs: `{ key: 'Permissions-Policy', value: 'camera=(), microphone=(), geolocation=()' }`,
      express: `res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');`,
      cloudflare: `Header: Permissions-Policy\nValue: camera=(), microphone=(), geolocation=()`
    }
  },
  cors: {
    key: 'cors',
    title: 'CORS Origin Restriction',
    owaspRef: 'OWASP A01:2021 · Broken Access Control',
    summary: 'Avoid wildcard Access-Control-Allow-Origin (*) on authenticated APIs; whitelist explicit trusted origins.',
    snippets: {
      nginx: `if ($http_origin ~* "^https://(app\\.example\\.com)$") {\n  add_header Access-Control-Allow-Origin $http_origin always;\n}`,
      nextjs: `{ key: 'Access-Control-Allow-Origin', value: 'https://app.example.com' }`,
      express: `app.use((req, res, next) => {\n  res.setHeader('Access-Control-Allow-Origin', 'https://app.example.com');\n  next();\n});`,
      cloudflare: `// Worker / Transform Rule\nAccess-Control-Allow-Origin: https://app.example.com`
    }
  },
  cookies: {
    key: 'cookies',
    title: 'Hardened Set-Cookie Flags',
    owaspRef: 'OWASP A07:2021 · Session Management',
    summary: 'Every session or sensitive cookie should enforce Secure, HttpOnly, and SameSite=Lax or Strict attributes.',
    snippets: {
      nginx: `proxy_cookie_path / "/; HttpOnly; Secure; SameSite=Lax";`,
      nextjs: `cookies().set('session', token, { httpOnly: true, secure: true, sameSite: 'lax', path: '/' });`,
      express: `res.cookie('session', token, { httpOnly: true, secure: true, sameSite: 'lax' });`,
      cloudflare: `// Cloudflare Page / Cookie Rules\nEnforce Secure + SameSite=Lax on edge cookies`
    }
  },
  exposed: {
    key: 'exposed',
    title: 'Block Exposed Secrets & VCS Paths',
    owaspRef: 'OWASP A05:2021 · Sensitive File Exposure',
    summary: 'Deny public access to dotfiles (.env, .git), backup archives, and configuration artifacts at the edge.',
    snippets: {
      nginx: `location ~ /\\.(env|git|DS_Store) { deny all; return 404; }\nlocation ~* \\.(zip|bak|sql)$ { deny all; return 404; }`,
      nextjs: `// Ensure sensitive files stay outside /public and add middleware block\nif (/^\\/\\.(env|git)/.test(req.nextUrl.pathname)) return new NextResponse(null, { status: 404 });`,
      express: `app.use((req, res, next) => {\n  if (/^\\/\\.(env|git)|\\.(zip|bak)$/i.test(req.path)) return res.status(404).end();\n  next();\n});`,
      cloudflare: `// WAF Custom Rule\n(http.request.uri.path contains "/.git" or http.request.uri.path contains "/.env") -> Block`
    }
  },
  tls: {
    key: 'tls',
    title: 'TLS Certificate & Protocol Hardening',
    owaspRef: 'OWASP A02:2021 · Transport Layer Protection',
    summary: 'Maintain automated ACME certificate renewal well ahead of 30-day expiry thresholds and restrict to TLS 1.2/1.3.',
    snippets: {
      nginx: `ssl_protocols TLSv1.2 TLSv1.3;\nssl_prefer_server_ciphers on;`,
      nextjs: `// Managed via reverse proxy / edge TLS termination (TLS 1.3 + ACME auto-renew)`,
      express: `// Terminate TLS 1.3 at Nginx/Cloudflare or Node https.createServer({ minVersion: 'TLSv1.2' })`,
      cloudflare: `// SSL/TLS -> Edge Certificates\nMinimum TLS Version: TLS 1.2, Always Use HTTPS: On`
    }
  }
};
