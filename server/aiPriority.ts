import { GoogleGenAI, Type } from '@google/genai';
import type {
  AiPriorityItem,
  AiPrioritySummary,
  CookieAuditItem,
  ExposedFileCheck,
  HeaderCheck,
  TlsCertificateInfo,
} from '../src/types/spiderweb.ts';

function getAiClient(): GoogleGenAI | null {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey || apiKey === 'MY_GEMINI_API_KEY') {
    return null;
  }
  return new GoogleGenAI({
    apiKey,
    httpOptions: {
      headers: {
        'User-Agent': 'aistudio-build',
      },
    },
  });
}

export interface PriorityInput {
  domain: string;
  grade: string;
  score: number;
  headerChecks: HeaderCheck[];
  cookies: CookieAuditItem[];
  exposedFiles: ExposedFileCheck[];
  tlsInfo: TlsCertificateInfo;
}

export function buildDeterministicPriority(input: PriorityInput): AiPrioritySummary {
  const candidates: Array<{ score: number; item: Omit<AiPriorityItem, 'rank'> }> = [];

  for (const exp of input.exposedFiles) {
    if (exp.exposed) {
      candidates.push({
        score: 100,
        item: {
          title: `Block public access to ${exp.path}`,
          severity: 'critical',
          plainEnglish: `Your server responded HTTP ${exp.statusCode} to a HEAD check on ${exp.path}. Anyone on the internet could read sensitive configuration or source history.`,
          whyItMatters: 'Exposed environment files or version control folders often reveal database credentials, API tokens, and internal source code.',
          quickFixSummary: `Add an edge or web-server deny rule for ${exp.path} returning 404 immediately.`,
          targetArea: 'Exposed Files',
        },
      });
    }
  }

  if (!input.tlsInfo.valid || input.tlsInfo.daysRemaining <= 14) {
    candidates.push({
      score: 95,
      item: {
        title: input.tlsInfo.valid
          ? `Renew TLS certificate expiring in ${input.tlsInfo.daysRemaining} days`
          : 'Fix invalid or untrusted TLS certificate',
        severity: 'critical',
        plainEnglish: input.tlsInfo.valid
          ? `Your HTTPS certificate expires in ${input.tlsInfo.daysRemaining} days. Visitors will see a full-screen browser security warning if it lapses.`
          : 'Browsers cannot verify your HTTPS certificate chain, blocking visitors and leaking traffic.',
        whyItMatters: 'An expired or invalid certificate breaks user trust, API integrations, and encrypted sessions instantly.',
        quickFixSummary: 'Trigger ACME/Certbot renewal and verify automated cron renewal.',
        targetArea: 'TLS / SSL',
      },
    });
  }

  for (const hc of input.headerChecks) {
    if (hc.status === 'fail' || hc.status === 'warn') {
      const weight =
        hc.name === 'Strict-Transport-Security'
          ? 88
          : hc.name === 'Content-Security-Policy'
            ? 85
            : hc.name === 'Access-Control-Allow-Origin'
              ? 82
              : hc.name === 'X-Frame-Options'
                ? 70
                : 55;
      candidates.push({
        score: weight,
        item: {
          title: hc.present ? `Tighten ${hc.name} directive` : `Enable ${hc.name}`,
          severity: hc.status === 'fail' ? 'critical' : 'warning',
          plainEnglish: hc.present
            ? `${hc.name} is set to "${hc.value}", which is overly permissive and weakens browser protections.`
            : `${hc.name} is missing from HTTP responses. ${hc.impact}`,
          whyItMatters: hc.impact,
          quickFixSummary: `Set ${hc.name} at your reverse proxy, CDN, or Express/Next.js middleware.`,
          targetArea: hc.name,
        },
      });
    }
  }

  const weakCookies = input.cookies.filter((c) => c.issues.length > 0);
  if (weakCookies.length > 0) {
    candidates.push({
      score: 80,
      item: {
        title: `Harden ${weakCookies.length} cookie flag${weakCookies.length > 1 ? 's' : ''} (${weakCookies[0].name})`,
        severity: 'warning',
        plainEnglish: `Cookie "${weakCookies[0].name}" is missing ${weakCookies[0].issues.join(', ')}. Scripts or cross-site requests could intercept or forge it.`,
        whyItMatters: 'Missing HttpOnly or Secure flags leave user session tokens exposed to XSS or plain-HTTP interception.',
        quickFixSummary: 'Append Secure; HttpOnly; SameSite=Lax to every Set-Cookie directive.',
        targetArea: 'Cookies',
      },
    });
  }

  candidates.sort((a, b) => b.score - a.score);
  const top3: AiPriorityItem[] = candidates.slice(0, 3).map((c, idx) => ({
    ...c.item,
    rank: (idx + 1) as 1 | 2 | 3,
  }));

  const ignoredCount = Math.max(0, candidates.length - top3.length);
  const summaryLine =
    top3.length === 0
      ? `${input.domain} passed all high-priority header, cookie, TLS, and exposed-file checks.`
      : `Focus on ${top3.length} high-impact fix${top3.length > 1 ? 'es' : ''} first; ${ignoredCount} lower-severity item${ignoredCount === 1 ? '' : 's'} can wait.`;

  return {
    top3,
    ignoredCount,
    summaryLine,
    generatedBy: 'heuristic',
  };
}

export async function generateGeminiPriority(
  input: PriorityInput,
  strictThrow = false
): Promise<AiPrioritySummary> {
  const ai = getAiClient();
  if (!ai) {
    if (strictThrow) {
      throw new Error('GEMINI_API_KEY is not configured in environment secrets.');
    }
    return buildDeterministicPriority(input);
  }

  const findingsPayload = {
    domain: input.domain,
    grade: input.grade,
    score: input.score,
    failingOrWarningHeaders: input.headerChecks.filter((h) => h.status !== 'pass'),
    passingHeaderCount: input.headerChecks.filter((h) => h.status === 'pass').length,
    cookieIssues: input.cookies.filter((c) => c.issues.length > 0),
    exposedFiles: input.exposedFiles.filter((e) => e.exposed),
    tlsCertificate: {
      valid: input.tlsInfo.valid,
      daysRemaining: input.tlsInfo.daysRemaining,
      protocol: input.tlsInfo.protocol,
    },
  };

  try {
    const response = await ai.models.generateContent({
      model: 'gemini-4-hydrogen',
      contents: `Analyze these non-destructive external security posture findings for ${input.domain} and pick at most 3 highest-impact fixes to prioritize today, ignoring minor low-value noise.\n\nFindings JSON:\n${JSON.stringify(findingsPayload)}`,
      config: {
        systemInstruction:
          'You are the Spider Web AI Priority Engine. Pick up to 3 highest-risk, practical fixes ("Fix these 3 today, ignore the rest") and explain each in clear, plain English for busy web developers. Be accurate to the exact findings JSON; never invent vulnerabilities not present in the input.',
        responseMimeType: 'application/json',
        responseSchema: {
          type: Type.OBJECT,
          properties: {
            summaryLine: {
              type: Type.STRING,
              description: 'A single concise sentence summarizing what to fix today and what can be ignored.',
            },
            ignoredCount: {
              type: Type.INTEGER,
              description: 'Count of lower-priority findings intentionally deprioritized.',
            },
            top3: {
              type: Type.ARRAY,
              items: {
                type: Type.OBJECT,
                properties: {
                  rank: { type: Type.INTEGER },
                  title: { type: Type.STRING },
                  severity: { type: Type.STRING },
                  plainEnglish: { type: Type.STRING },
                  whyItMatters: { type: Type.STRING },
                  quickFixSummary: { type: Type.STRING },
                  targetArea: { type: Type.STRING },
                },
                required: [
                  'rank',
                  'title',
                  'severity',
                  'plainEnglish',
                  'whyItMatters',
                  'quickFixSummary',
                  'targetArea',
                ],
              },
            },
          },
          required: ['summaryLine', 'ignoredCount', 'top3'],
        },
      },
    });

    const raw = (response.text ?? '{}').trim();
    const parsed = JSON.parse(raw) as {
      summaryLine?: string;
      ignoredCount?: number;
      top3?: Array<{
        rank?: number;
        title: string;
        severity: string;
        plainEnglish: string;
        whyItMatters: string;
        quickFixSummary: string;
        targetArea: string;
      }>;
    };

    const normalizedTop3: AiPriorityItem[] = (parsed.top3 ?? []).slice(0, 3).map((item, idx) => ({
      rank: ((idx + 1) as 1 | 2 | 3),
      title: item.title,
      severity:
        item.severity === 'critical' || item.severity === 'warning' || item.severity === 'info'
          ? item.severity
          : 'warning',
      plainEnglish: item.plainEnglish,
      whyItMatters: item.whyItMatters,
      quickFixSummary: item.quickFixSummary,
      targetArea: item.targetArea,
    }));

    return {
      top3: normalizedTop3,
      ignoredCount: typeof parsed.ignoredCount === 'number' ? parsed.ignoredCount : 0,
      summaryLine: parsed.summaryLine || 'Top 3 priorities ranked by exploitability and blast radius.',
      generatedBy: 'gemini',
      model: 'gemini-4-hydrogen',
    };
  } catch (err) {
    if (strictThrow) {
      throw err instanceof Error ? err : new Error('Gemini AI analysis failed');
    }
    return buildDeterministicPriority(input);
  }
}
