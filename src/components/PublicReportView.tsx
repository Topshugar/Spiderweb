import { ArrowLeft, Printer, ShieldCheck } from 'lucide-react';
import { useEffect, useState } from 'react';
import type { ScanSnapshot, SharedReport } from '../types/spiderweb';

interface PublicReportViewProps {
  shareId: string;
}

export function PublicReportView({ shareId }: PublicReportViewProps) {
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [data, setData] = useState<{ report: SharedReport; scan: ScanSnapshot } | null>(null);
  const [logoFailed, setLogoFailed] = useState(false);

  useEffect(() => {
    fetch(`/api/reports/${encodeURIComponent(shareId)}`)
      .then(async (res) => {
        const json = await res.json();
        if (!res.ok) throw new Error(json.error || 'Report not found');
        setData(json);
      })
      .catch((err) => setError(err instanceof Error ? err.message : 'Unable to load report'))
      .finally(() => setLoading(false));
  }, [shareId]);

  if (loading) {
    return (
      <div className="mx-auto max-w-4xl px-6 py-16 text-sm text-[#94A3B8]">
        Loading security posture certificate...
      </div>
    );
  }

  if (error || !data) {
    return (
      <div className="mx-auto max-w-2xl px-6 py-16">
        <div className="rounded-xl border border-[#1E293B] bg-[#111620] p-8 text-center">
          <h1 className="text-xl font-semibold text-[#F1F5F9]">Shared Report Unavailable</h1>
          <p className="mt-2 text-sm text-[#94A3B8]">{error ?? 'This report link could not be found.'}</p>
          <a
            href="/"
            className="mt-5 inline-flex h-10 items-center gap-2 rounded-lg bg-[#00F5D4] px-4 text-xs font-semibold text-[#0A0D12]"
          >
            <ArrowLeft className="h-4 w-4" />
            Return to Spider Web
          </a>
        </div>
      </div>
    );
  }

  const { report, scan } = data;

  return (
    <div className="mx-auto max-w-4xl px-4 py-8 md:px-8 md:py-12">
      <div className="no-print mb-6 flex items-center justify-between">
        <a href="/" className="inline-flex items-center gap-1.5 text-xs text-[#94A3B8] hover:text-[#F1F5F9]">
          <ArrowLeft className="h-3.5 w-3.5" />
          Back to Workspace
        </a>
        <button
          type="button"
          onClick={() => window.print()}
          className="inline-flex h-9 items-center gap-1.5 rounded-lg bg-[#00F5D4] px-4 text-xs font-semibold text-[#0A0D12]"
        >
          <Printer className="h-3.5 w-3.5" />
          Print / Save PDF
        </button>
      </div>

      <article className="print-surface space-y-8 rounded-xl border border-[#1E293B] bg-[#111620] p-6 md:p-10">
        {/* White-Label Agency Header */}
        <header className="flex flex-wrap items-center justify-between gap-6 border-b border-[#1E293B] pb-6">
          <div className="flex items-center gap-4">
            {report.agencyLogoUrl && !logoFailed ? (
              <img
                src={report.agencyLogoUrl}
                alt={report.agencyName}
                referrerPolicy="no-referrer"
                onError={() => setLogoFailed(true)}
                className="h-11 w-11 rounded-lg border border-[#1E293B] bg-[#0A0D12] object-contain p-1"
              />
            ) : (
              <div className="flex h-11 w-11 items-center justify-center rounded-lg border border-[#1E293B] bg-[#0A0D12]">
                <ShieldCheck className="h-5 w-5 text-[#00F5D4]" />
              </div>
            )}
            <div>
              <span className="text-xs font-medium text-[#94A3B8]">{report.agencyName}</span>
              <h1 className="text-xl font-semibold text-[#F1F5F9]">
                Security Posture Certificate · {report.clientName}
              </h1>
              <p className="mt-0.5 font-mono text-xs text-[#94A3B8]">
                Target: {scan.domain} · Audited {scan.createdAt.slice(0, 10)}
              </p>
            </div>
          </div>

          <div className="text-right">
            <span className="block text-xs text-[#94A3B8]">Posture Grade</span>
            <span className="font-mono text-4xl font-bold tabular-nums text-[#00F5D4]">{scan.grade}</span>
            <span className="block font-mono text-xs tabular-nums text-[#94A3B8]">{scan.score}/100</span>
          </div>
        </header>

        {/* Executive AI Summary */}
        <section>
          <h2 className="text-sm font-semibold text-[#F1F5F9]">Executive Priority Summary</h2>
          <p className="mt-1 text-xs text-[#94A3B8]">{scan.aiPriority.summaryLine}</p>
          <div className="mt-4 grid gap-4 md:grid-cols-3">
            {scan.aiPriority.top3.map((item) => (
              <div key={item.rank} className="rounded-lg border border-[#1E293B] bg-[#0A0D12] p-4">
                <span className="font-mono text-xs font-semibold text-[#00F5D4]">Priority 0{item.rank}</span>
                <h3 className="mt-1 text-sm font-semibold text-[#F1F5F9]">{item.title}</h3>
                <p className="mt-1.5 text-xs leading-relaxed text-[#CBD5E1]">{item.plainEnglish}</p>
              </div>
            ))}
          </div>
        </section>

        {/* Header Matrix */}
        <section>
          <h2 className="text-sm font-semibold text-[#F1F5F9]">HTTP Security Header Posture</h2>
          <div className="mt-3 overflow-x-auto rounded-lg border border-[#1E293B]">
            <table className="w-full text-left text-xs">
              <thead>
                <tr className="border-b border-[#1E293B] text-[#94A3B8]">
                  <th className="px-4 py-2.5 font-medium">Header</th>
                  <th className="px-4 py-2.5 font-medium">Status</th>
                  <th className="px-4 py-2.5 font-medium">Observed Directive</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1E293B]">
                {scan.headerChecks.map((h) => (
                  <tr key={h.name}>
                    <td className="px-4 py-2.5 font-mono text-[#F1F5F9]">{h.name}</td>
                    <td className="px-4 py-2.5 font-mono uppercase">{h.status}</td>
                    <td className="max-w-[260px] truncate px-4 py-2.5 font-mono text-[#94A3B8]">{h.value ?? 'Missing'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>

        {/* Footer */}
        <footer className="flex flex-wrap items-center justify-between gap-4 border-t border-[#1E293B] pt-5 text-xs text-[#94A3B8]">
          <span>
            TLS: {scan.tlsInfo.valid ? 'Valid' : 'Invalid'} · {scan.tlsInfo.daysRemaining} days remaining · {scan.tlsInfo.protocol}
          </span>
          <span>Non-destructive read-only audit powered by Spider Web</span>
        </footer>
      </article>
    </div>
  );
}
