import { AlertTriangle, CheckCircle2, RefreshCw, ShieldAlert, Sparkles } from 'lucide-react';
import { useState } from 'react';
import type { ScanSnapshot, WebNode } from '../types/spiderweb';

interface AuditMatrixViewProps {
  scan: ScanSnapshot;
  onRefreshAiPriority: (scanId: string) => Promise<void>;
  onInspectRemediation: (remediationKey: string) => void;
  onSelectNode: (node: WebNode) => void;
}

export function AuditMatrixView({
  scan,
  onRefreshAiPriority,
  onInspectRemediation,
}: AuditMatrixViewProps) {
  const [aiLoading, setAiLoading] = useState(false);
  const [aiError, setAiError] = useState<string | null>(null);

  const handleAiRefresh = async () => {
    setAiLoading(true);
    setAiError(null);
    try {
      await onRefreshAiPriority(scan.id);
    } catch (err) {
      setAiError(err instanceof Error ? err.message : 'AI Priority Engine request failed.');
    } finally {
      setAiLoading(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Top Split: Full Technical Header Matrix + AI Priority Engine Summary Panel */}
      <div className="grid gap-6 lg:grid-cols-12 lg:items-start">
        {/* Left: Full Technical Header Matrix */}
        <section className="rounded-xl border border-[#1E293B] bg-[#111620] lg:col-span-7">
          <div className="flex flex-wrap items-center justify-between gap-4 border-b border-[#1E293B] px-5 py-4">
            <div>
              <h2 className="text-base font-semibold text-[#F1F5F9]">Sticky Silk Header Matrix</h2>
              <p className="mt-0.5 text-xs text-[#94A3B8]">
                {scan.domain} · Score {scan.score}/100 · Grade {scan.grade} · {scan.requestCount} read-only requests
              </p>
            </div>
            <span className="font-mono text-2xl font-bold tabular-nums text-[#00F5D4]">{scan.grade}</span>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-[#1E293B] text-[#94A3B8]">
                  <th className="px-5 py-3 font-medium">Header</th>
                  <th className="px-4 py-3 font-medium">Status</th>
                  <th className="px-4 py-3 font-medium">Observed Value</th>
                  <th className="px-5 py-3 text-right font-medium">Fix</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1E293B]">
                {scan.headerChecks.map((hc) => (
                  <tr key={hc.name} className="hover:bg-[#161D2A]/60">
                    <td className="px-5 py-3 font-mono font-medium text-[#F1F5F9] whitespace-nowrap">{hc.name}</td>
                    <td className="px-4 py-3 whitespace-nowrap">
                      {hc.status === 'pass' ? (
                        <span className="inline-flex items-center gap-1.5 font-medium text-[#00F5D4]">
                          <CheckCircle2 className="h-3.5 w-3.5" />
                          Pass
                        </span>
                      ) : hc.status === 'warn' ? (
                        <span className="inline-flex items-center gap-1.5 font-medium text-[#F59E0B]">
                          <AlertTriangle className="h-3.5 w-3.5" />
                          Warn
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1.5 font-medium text-[#FF4D6D]">
                          <ShieldAlert className="h-3.5 w-3.5" />
                          Missing
                        </span>
                      )}
                    </td>
                    <td className="max-w-[240px] truncate px-4 py-3 font-mono text-[#94A3B8]" title={hc.value ?? 'Not sent'}>
                      {hc.value ?? 'Not present'}
                    </td>
                    <td className="px-5 py-3 text-right whitespace-nowrap">
                      <button
                        type="button"
                        onClick={() => onInspectRemediation(hc.remediationKey)}
                        className="min-h-[32px] font-medium text-[#00F5D4] hover:underline"
                      >
                        OWASP Config
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        {/* Right: AI Priority Engine Summary Panel (Feature 8) */}
        <section className="rounded-xl border border-[#1E293B] bg-[#111620] p-5 lg:col-span-5">
          <div className="flex items-start justify-between gap-3 border-b border-[#1E293B] pb-4">
            <div>
              <div className="flex items-center gap-2 text-xs font-medium text-[#8B5CF6]">
                <Sparkles className="h-3.5 w-3.5" />
                <span>AI Priority Engine · {scan.aiPriority.generatedBy === 'gemini' ? 'Gemini 4 Flash' : 'Risk Ranked'}</span>
              </div>
              <h2 className="mt-1 text-base font-semibold text-[#F1F5F9]">Fix these 3 today, ignore the rest</h2>
              <p className="mt-1 text-xs leading-relaxed text-[#94A3B8]">{scan.aiPriority.summaryLine}</p>
            </div>
            <button
              type="button"
              onClick={handleAiRefresh}
              disabled={aiLoading}
              className="inline-flex min-h-[36px] shrink-0 items-center gap-1.5 rounded-lg border border-[#1E293B] bg-[#0A0D12] px-3 text-xs font-medium text-[#F1F5F9] hover:border-[#00F5D4]/60 disabled:opacity-50 whitespace-nowrap"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${aiLoading ? 'animate-spin' : ''}`} />
              {aiLoading ? 'Analyzing...' : 'Run Gemini'}
            </button>
          </div>

          {aiError && (
            <div className="mt-4 rounded-lg border border-[#FF4D6D]/40 bg-[#FF4D6D]/10 px-3.5 py-2.5 text-xs text-[#FF4D6D]">
              {aiError}
            </div>
          )}

          <div className="mt-4 space-y-4">
            {scan.aiPriority.top3.length === 0 ? (
              <div className="rounded-lg border border-[#1E293B] bg-[#0A0D12] p-4 text-xs text-[#00F5D4]">
                No critical or high-risk issues detected. All core headers, cookies, TLS, and sensitive file checks passed.
              </div>
            ) : (
              scan.aiPriority.top3.map((item) => (
                <div key={item.rank} className="rounded-lg border border-[#1E293B] bg-[#0A0D12] p-4">
                  <div className="flex items-center justify-between gap-2 text-xs">
                    <span className="font-mono font-semibold text-[#00F5D4]">Priority 0{item.rank}</span>
                    <span
                      className={
                        item.severity === 'critical'
                          ? 'font-medium text-[#FF4D6D]'
                          : item.severity === 'warning'
                            ? 'font-medium text-[#F59E0B]'
                            : 'font-medium text-[#94A3B8]'
                      }
                    >
                      {item.severity.toUpperCase()} · {item.targetArea}
                    </span>
                  </div>
                  <h3 className="mt-1.5 text-sm font-semibold text-[#F1F5F9]">{item.title}</h3>
                  <p className="mt-1.5 text-xs leading-relaxed text-[#CBD5E1]">{item.plainEnglish}</p>
                  <p className="mt-2 border-t border-[#1E293B] pt-2 text-xs text-[#94A3B8]">
                    <strong className="font-medium text-[#F1F5F9]">Fix:</strong> {item.quickFixSummary}
                  </p>
                </div>
              ))
            )}
          </div>

          {scan.aiPriority.ignoredCount > 0 && (
            <p className="mt-4 text-xs text-[#64748B]">
              {scan.aiPriority.ignoredCount} lower-impact notice{scan.aiPriority.ignoredCount === 1 ? '' : 's'} intentionally deprioritized to keep your sprint focused.
            </p>
          )}
        </section>
      </div>

      {/* Bottom Grid: Exposed File HEAD Probes, Cookie Audit, and CT-Log Subdomains */}
      <div className="grid gap-6 md:grid-cols-2 lg:grid-cols-3">
        {/* Feature 5A: Exposed File Audit (HEAD only) */}
        <section className="rounded-xl border border-[#1E293B] bg-[#111620] p-5">
          <h3 className="text-sm font-semibold text-[#F1F5F9]">Exposed File Audit (HEAD-Only)</h3>
          <p className="mt-1 text-xs text-[#94A3B8]">Zero body bytes downloaded; HTTP status verified safely.</p>
          <div className="mt-4 divide-y divide-[#1E293B]">
            {scan.exposedFiles.map((file) => (
              <div key={file.path} className="flex items-center justify-between py-2.5 text-xs">
                <span className="font-mono text-[#E2E8F0]">{file.path}</span>
                <span className={`font-mono tabular-nums ${file.exposed ? 'font-semibold text-[#FF4D6D]' : 'text-[#00F5D4]'}`}>
                  {file.exposed ? `EXPOSED (${file.statusCode})` : `Blocked (${file.statusCode ?? 'N/A'})`}
                </span>
              </div>
            ))}
          </div>
        </section>

        {/* Feature 5B: Cookie Flag Audit */}
        <section className="rounded-xl border border-[#1E293B] bg-[#111620] p-5">
          <h3 className="text-sm font-semibold text-[#F1F5F9]">Set-Cookie Security Audit</h3>
          <p className="mt-1 text-xs text-[#94A3B8]">Inspects Secure, HttpOnly, and SameSite enforcement.</p>
          {scan.cookies.length === 0 ? (
            <p className="mt-4 text-xs text-[#64748B]">Root endpoint returned zero Set-Cookie headers.</p>
          ) : (
            <div className="mt-4 space-y-3">
              {scan.cookies.map((c, idx) => (
                <div key={`${c.name}-${idx}`} className="rounded-lg border border-[#1E293B] bg-[#0A0D12] p-3 text-xs">
                  <div className="flex items-center justify-between">
                    <span className="font-mono font-semibold text-[#F1F5F9]">{c.name}</span>
                    <span className={c.issues.length > 0 ? 'text-[#FF4D6D]' : 'text-[#00F5D4]'}>
                      {c.issues.length > 0 ? `${c.issues.length} Flag Missing` : 'Hardened'}
                    </span>
                  </div>
                  <div className="mt-2 flex flex-wrap gap-3 font-mono text-[11px] text-[#94A3B8]">
                    <span>Secure: {c.secure ? 'Yes' : 'No'}</span>
                    <span>HttpOnly: {c.httpOnly ? 'Yes' : 'No'}</span>
                    <span>SameSite: {c.sameSite ?? 'Unset'}</span>
                  </div>
                </div>
              ))}
            </div>
          )}
        </section>

        {/* Feature 6: CT-Log Subdomains */}
        <section className="rounded-xl border border-[#1E293B] bg-[#111620] p-5">
          <h3 className="text-sm font-semibold text-[#F1F5F9]">Certificate Transparency Subdomains</h3>
          <p className="mt-1 text-xs text-[#94A3B8]">Discovered via public crt.sh logs for verified root domain.</p>
          {scan.subdomains.length === 0 ? (
            <p className="mt-4 text-xs text-[#64748B]">No additional public CT-log subdomains indexed.</p>
          ) : (
            <div className="mt-4 divide-y divide-[#1E293B]">
              {scan.subdomains.map((sub) => (
                <div key={sub} className="flex items-center justify-between py-2.5 text-xs">
                  <span className="truncate font-mono text-[#CBD5E1]">{sub}</span>
                  <span className="shrink-0 font-mono text-[#8B5CF6]">CT Log</span>
                </div>
              ))}
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
