import { Check, Copy, Download, ExternalLink, FileText, KeyRound, Printer, Terminal } from 'lucide-react';
import { useState } from 'react';
import type { DomainRecord, ScanSnapshot, SharedReport } from '../types/spiderweb';

interface ReportsAndCiViewProps {
  domain: DomainRecord;
  scan: ScanSnapshot;
  apiKey: string;
  onCreateShareReport: (payload: {
    domainId: string;
    scanId: string;
    agencyName: string;
    agencyLogoUrl: string;
    clientName: string;
  }) => Promise<SharedReport>;
  onRotateApiKey: () => Promise<void>;
}

export function ReportsAndCiView({
  domain,
  scan,
  apiKey,
  onCreateShareReport,
  onRotateApiKey,
}: ReportsAndCiViewProps) {
  const [agencyName, setAgencyName] = useState('Apex Cyber Advisory');
  const [agencyLogoUrl, setAgencyLogoUrl] = useState('');
  const [clientName, setClientName] = useState(domain.domain);
  const [shareResult, setShareResult] = useState<SharedReport | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [ciTestOutput, setCiTestOutput] = useState<string | null>(null);

  const origin = typeof window !== 'undefined' ? window.location.origin : 'https://spiderweb.app';
  const badgeUrl = `${origin}/api/v1/badge/${domain.domain}.svg`;
  const badgeEmbed = `<a href="${origin}" target="_blank" rel="noopener noreferrer">\n  <img src="${badgeUrl}" alt="${scan.grade} Secured - Verified by Spider Web" height="32" />\n</a>`;

  const githubActionYaml = `name: Spider Web Security Posture Gate
on: [push, pull_request]

jobs:
  security-gate:
    runs-on: ubuntu-latest
    steps:
      - name: Check Spider Web Posture Grade (Min B)
        run: |
          RESPONSE=$(curl -sS -H "Authorization: Bearer \${{ secrets.SPIDERWEB_API_KEY }}" \\
            "${origin}/api/v1/scan?domain=${domain.domain}&live=true")
          echo "$RESPONSE"
          PASSED=$(echo "$RESPONSE" | jq -r '.passedGate')
          GRADE=$(echo "$RESPONSE" | jq -r '.grade')
          if [ "$PASSED" != "true" ]; then
            echo "::error::Spider Web grade dropped to $GRADE (minimum required: B)"
            exit 1
          fi`;

  const handleCopy = (label: string, text: string) => {
    navigator.clipboard.writeText(text);
    setCopiedKey(label);
    setTimeout(() => setCopiedKey(null), 1800);
  };

  const handleGenerateShare = async (e: React.FormEvent) => {
    e.preventDefault();
    const report = await onCreateShareReport({
      domainId: domain.id,
      scanId: scan.id,
      agencyName,
      agencyLogoUrl,
      clientName,
    });
    setShareResult(report);
  };

  const handleDownloadMarkdown = () => {
    const md = [
      `# ${agencyName} — Security Posture Certificate`,
      `**Client:** ${clientName}`,
      `**Domain:** ${scan.domain}`,
      `**Audit Date:** ${scan.createdAt}`,
      `**Posture Grade:** ${scan.grade} (${scan.score}/100)`,
      `**TLS Status:** ${scan.tlsInfo.valid ? 'Valid' : 'Invalid'} (${scan.tlsInfo.daysRemaining} days remaining, ${scan.tlsInfo.protocol})`,
      '',
      '## Top 3 Priority Actions',
      ...scan.aiPriority.top3.map(
        (t) => `${t.rank}. **${t.title}** (${t.severity.toUpperCase()})\n   - ${t.plainEnglish}\n   - Fix: ${t.quickFixSummary}`
      ),
      '',
      '## HTTP Security Header Matrix',
      ...scan.headerChecks.map((h) => `- **${h.name}**: ${h.status.toUpperCase()} (${h.value ?? 'Not present'})`),
      '',
      '## Exposed File HEAD Audit',
      ...scan.exposedFiles.map((f) => `- \`${f.path}\`: HTTP ${f.statusCode ?? 'N/A'} (${f.exposed ? 'EXPOSED' : 'Blocked'})`),
    ].join('\n');

    const blob = new Blob([md], { type: 'text/markdown;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `spiderweb-${scan.domain}-${scan.grade}.md`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleTestCiEndpoint = async () => {
    setCiTestOutput('Querying GET /api/v1/scan...');
    const res = await fetch(`/api/v1/scan?domain=${encodeURIComponent(domain.domain)}`, {
      headers: { Authorization: `Bearer ${apiKey}` },
    });
    const json = await res.json();
    setCiTestOutput(JSON.stringify(json, null, 2));
  };

  return (
    <div className="space-y-6">
      {/* Feature 3: White-Label PDF + Client Share Link */}
      <section className="grid gap-6 lg:grid-cols-12">
        <form onSubmit={handleGenerateShare} className="rounded-xl border border-[#1E293B] bg-[#111620] p-6 lg:col-span-6">
          <div className="flex items-center gap-2 text-xs font-medium text-[#00F5D4]">
            <FileText className="h-3.5 w-3.5" />
            <span>White-Label Reporting & Client Share Links</span>
          </div>
          <h2 className="mt-1.5 text-base font-semibold text-[#F1F5F9]">Security Posture Certificate</h2>
          <p className="mt-1 text-xs text-[#94A3B8]">
            Customize agency branding, export a printable PDF or Markdown audit, or issue a public read-only client link.
          </p>

          <div className="mt-4 space-y-3">
            <div>
              <label className="block text-xs font-medium text-[#94A3B8]">Agency / Team Name</label>
              <input
                type="text"
                value={agencyName}
                onChange={(e) => setAgencyName(e.target.value)}
                className="mt-1 h-10 w-full rounded-lg border border-[#1E293B] bg-[#0A0D12] px-3 text-sm text-[#F1F5F9] focus:border-[#00F5D4] focus:outline-none"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-[#94A3B8]">Client Organization Name</label>
              <input
                type="text"
                value={clientName}
                onChange={(e) => setClientName(e.target.value)}
                className="mt-1 h-10 w-full rounded-lg border border-[#1E293B] bg-[#0A0D12] px-3 text-sm text-[#F1F5F9] focus:border-[#00F5D4] focus:outline-none"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-[#94A3B8]">Agency Logo URL (optional)</label>
              <input
                type="url"
                value={agencyLogoUrl}
                onChange={(e) => setAgencyLogoUrl(e.target.value)}
                placeholder="https://agency.com/logo.svg"
                className="mt-1 h-10 w-full rounded-lg border border-[#1E293B] bg-[#0A0D12] px-3 font-mono text-xs text-[#F1F5F9] placeholder-[#64748B] focus:border-[#00F5D4] focus:outline-none"
              />
            </div>
          </div>

          <div className="mt-5 flex flex-wrap gap-3">
            <button
              type="submit"
              className="inline-flex h-10 items-center gap-2 rounded-lg bg-[#00F5D4] px-4 text-xs font-semibold text-[#0A0D12] hover:opacity-90 whitespace-nowrap"
            >
              Create Public Share Link
            </button>
            <button
              type="button"
              onClick={() => window.print()}
              className="inline-flex h-10 items-center gap-1.5 rounded-lg border border-[#1E293B] px-3.5 text-xs font-medium text-[#F1F5F9] hover:border-[#00F5D4]/60 whitespace-nowrap"
            >
              <Printer className="h-3.5 w-3.5" />
              Print / PDF
            </button>
            <button
              type="button"
              onClick={handleDownloadMarkdown}
              className="inline-flex h-10 items-center gap-1.5 rounded-lg border border-[#1E293B] px-3.5 text-xs font-medium text-[#F1F5F9] hover:border-[#00F5D4]/60 whitespace-nowrap"
            >
              <Download className="h-3.5 w-3.5" />
              Markdown
            </button>
          </div>

          {shareResult && (
            <div className="mt-4 rounded-lg border border-[#00F5D4]/40 bg-[#0A0D12] p-3.5 text-xs">
              <span className="block text-[#94A3B8]">Public Read-Only Client Link</span>
              <div className="mt-1.5 flex items-center justify-between gap-2">
                <a
                  href={`/report/${shareResult.id}`}
                  target="_blank"
                  rel="noreferrer"
                  className="inline-flex items-center gap-1 truncate font-mono text-[#00F5D4] hover:underline"
                >
                  {origin}/report/{shareResult.id}
                  <ExternalLink className="h-3 w-3 shrink-0" />
                </a>
                <button
                  type="button"
                  onClick={() => handleCopy('share', `${origin}/report/${shareResult.id}`)}
                  className="shrink-0 rounded-md border border-[#1E293B] px-2.5 py-1 text-xs text-[#F1F5F9]"
                >
                  {copiedKey === 'share' ? 'Copied' : 'Copy'}
                </button>
              </div>
            </div>
          )}
        </form>

        {/* Feature 9: Public Trust Badge */}
        <div className="rounded-xl border border-[#1E293B] bg-[#111620] p-6 lg:col-span-6">
          <h2 className="text-base font-semibold text-[#F1F5F9]">Public Footer Trust Badge</h2>
          <p className="mt-1 text-xs text-[#94A3B8]">
            Live SVG badge dynamically reflecting {domain.domain}’s current verified security posture grade.
          </p>

          <div className="mt-5 flex items-center justify-center rounded-lg border border-[#1E293B] bg-[#0A0D12] p-6">
            <img
              src={`/api/v1/badge/${domain.domain}.svg`}
              alt={`${scan.grade} Secured - Verified by Spider Web`}
              className="h-8"
              referrerPolicy="no-referrer"
            />
          </div>

          <div className="mt-4">
            <div className="flex items-center justify-between text-xs text-[#94A3B8]">
              <span>Embed HTML Snippet</span>
              <button
                type="button"
                onClick={() => handleCopy('badge', badgeEmbed)}
                className="inline-flex items-center gap-1 text-[#00F5D4] hover:underline"
              >
                {copiedKey === 'badge' ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                {copiedKey === 'badge' ? 'Copied' : 'Copy HTML'}
              </button>
            </div>
            <pre className="mt-2 overflow-x-auto rounded-lg border border-[#1E293B] bg-[#0A0D12] p-3 font-mono text-xs text-[#CBD5E1]">
              {badgeEmbed}
            </pre>
          </div>
        </div>
      </section>

      {/* Feature 10: API + GitHub Action Gate */}
      <section className="rounded-xl border border-[#1E293B] bg-[#111620] p-6">
        <div className="flex flex-wrap items-start justify-between gap-4 border-b border-[#1E293B] pb-4">
          <div>
            <div className="flex items-center gap-2 text-xs font-medium text-[#8B5CF6]">
              <Terminal className="h-3.5 w-3.5" />
              <span>CI/CD Security Gate & REST API</span>
            </div>
            <h2 className="mt-1 text-base font-semibold text-[#F1F5F9]">GET /api/v1/scan?domain={domain.domain}</h2>
            <p className="mt-0.5 text-xs text-[#94A3B8]">
              Blocks deployments automatically in GitHub Actions if your domain security grade falls below B.
            </p>
          </div>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={handleTestCiEndpoint}
              className="inline-flex h-9 items-center gap-1.5 rounded-lg border border-[#00F5D4]/40 bg-[#00F5D4]/10 px-3.5 text-xs font-medium text-[#00F5D4] hover:bg-[#00F5D4]/20 whitespace-nowrap"
            >
              Test API Call
            </button>
            <button
              type="button"
              onClick={onRotateApiKey}
              className="inline-flex h-9 items-center gap-1.5 rounded-lg border border-[#1E293B] px-3 text-xs text-[#CBD5E1] hover:border-[#00F5D4]/60 whitespace-nowrap"
            >
              <KeyRound className="h-3.5 w-3.5" />
              Rotate Key
            </button>
          </div>
        </div>

        <div className="mt-4 flex flex-wrap items-center justify-between gap-3 rounded-lg border border-[#1E293B] bg-[#0A0D12] px-4 py-2.5 text-xs">
          <span className="text-[#94A3B8]">
            Workspace API Key: <code className="font-mono text-[#00F5D4]">{apiKey}</code>
          </span>
          <button
            type="button"
            onClick={() => handleCopy('apikey', apiKey)}
            className="text-xs font-medium text-[#F1F5F9] hover:text-[#00F5D4]"
          >
            {copiedKey === 'apikey' ? 'Copied' : 'Copy Key'}
          </button>
        </div>

        {ciTestOutput && (
          <pre className="mt-3 max-h-52 overflow-auto rounded-lg border border-[#1E293B] bg-[#0A0D12] p-3 font-mono text-xs text-[#00F5D4]">
            {ciTestOutput}
          </pre>
        )}

        <div className="mt-4">
          <div className="flex items-center justify-between text-xs text-[#94A3B8]">
            <span>.github/workflows/spiderweb-gate.yml</span>
            <button
              type="button"
              onClick={() => handleCopy('gh', githubActionYaml)}
              className="inline-flex items-center gap-1 text-[#00F5D4] hover:underline"
            >
              {copiedKey === 'gh' ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
              {copiedKey === 'gh' ? 'Copied Workflow' : 'Copy YAML'}
            </button>
          </div>
          <pre className="mt-2 overflow-x-auto rounded-lg border border-[#1E293B] bg-[#0A0D12] p-4 font-mono text-xs leading-relaxed text-[#E2E8F0]">
            {githubActionYaml}
          </pre>
        </div>
      </section>
    </div>
  );
}
