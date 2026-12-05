import { Check, Copy, ExternalLink, ShieldAlert, ShieldCheck, X } from 'lucide-react';
import { useState } from 'react';
import { REMEDIATION_GUIDES } from '../data/remediation';
import type { WebNode } from '../types/spiderweb';

interface NodeInspectorProps {
  node: WebNode | null;
  onClose: () => void;
}

type StackTab = 'nginx' | 'nextjs' | 'express' | 'cloudflare';

export function NodeInspector({ node, onClose }: NodeInspectorProps) {
  const [stackTab, setStackTab] = useState<StackTab>('nginx');
  const [copied, setCopied] = useState(false);

  if (!node) return null;

  const guide = REMEDIATION_GUIDES[node.remediationKey ?? 'csp'] ?? REMEDIATION_GUIDES.csp;
  const snippet = guide.snippets[stackTab];
  const headerEntries = Object.entries(node.headers ?? {});

  const copySnippet = () => {
    navigator.clipboard.writeText(snippet);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  return (
    <div className="fixed inset-0 z-50 flex items-end justify-end bg-black/60 backdrop-blur-xs md:items-stretch" onClick={onClose}>
      <aside
        onClick={(e) => e.stopPropagation()}
        className="flex max-h-[86vh] w-full flex-col rounded-t-3xl border-t border-[#1E293B] bg-[#111620] text-[#F1F5F9] shadow-2xl md:max-h-none md:w-[440px] md:rounded-none md:border-l md:border-t-0"
      >
        {/* Mobile bottom-sheet drag handle */}
        <div className="flex justify-center pt-3 md:hidden">
          <div className="h-1.5 w-10 rounded-full bg-[#334155]" />
        </div>

        {/* Header */}
        <div className="flex items-start justify-between gap-4 border-b border-[#1E293B] px-5 py-4">
          <div className="min-w-0">
            <div className="flex items-center gap-2 text-xs text-[#94A3B8]">
              <span className="capitalize">{node.type.replace('_', ' ')}</span>
              <span aria-hidden="true">·</span>
              <span
                className={
                  node.severity === 'critical'
                    ? 'font-medium text-[#FF4D6D]'
                    : node.severity === 'warning'
                      ? 'font-medium text-[#F59E0B]'
                      : 'font-medium text-[#00F5D4]'
                }
              >
                {node.severity === 'critical' ? 'Action Required' : node.severity === 'warning' ? 'Review' : 'Nominal'}
              </span>
            </div>
            <h2 className="mt-1 truncate text-base font-semibold text-[#F1F5F9]">{node.label}</h2>
            <a
              href={node.url}
              target="_blank"
              rel="noreferrer"
              className="mt-0.5 inline-flex items-center gap-1 truncate font-mono text-xs text-[#94A3B8] hover:text-[#00F5D4]"
            >
              <span className="truncate">{node.url}</span>
              <ExternalLink className="h-3 w-3 shrink-0" />
            </a>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close inspector"
            className="flex h-10 w-10 shrink-0 items-center justify-center rounded-lg border border-[#1E293B] text-[#94A3B8] hover:text-[#F1F5F9]"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        {/* Scrollable Body */}
        <div className="flex-1 space-y-6 overflow-y-auto px-5 py-5">
          {/* Core Metrics */}
          <div className="grid grid-cols-3 gap-3 border-b border-[#1E293B] pb-5">
            <div>
              <span className="block text-xs text-[#94A3B8]">HTTP Status</span>
              <span className="mt-1 block font-mono text-sm font-semibold tabular-nums text-[#F1F5F9]">
                {node.statusCode ?? 'N/A'}
              </span>
            </div>
            <div>
              <span className="block text-xs text-[#94A3B8]">Latency</span>
              <span className="mt-1 block font-mono text-sm font-semibold tabular-nums text-[#00F5D4]">
                {node.latencyMs > 0 ? `${node.latencyMs} ms` : 'Passive'}
              </span>
            </div>
            <div>
              <span className="block text-xs text-[#94A3B8]">Silk State</span>
              <span className="mt-1 inline-flex items-center gap-1 text-sm font-medium text-[#F1F5F9]">
                {node.severity === 'critical' ? (
                  <>
                    <ShieldAlert className="h-3.5 w-3.5 text-[#FF4D6D]" />
                    Alert
                  </>
                ) : (
                  <>
                    <ShieldCheck className="h-3.5 w-3.5 text-[#00F5D4]" />
                    Verified
                  </>
                )}
              </span>
            </div>
          </div>

          {/* TLS Details */}
          {node.tlsInfo && (
            <div className="space-y-2 border-b border-[#1E293B] pb-5">
              <h3 className="text-xs font-semibold tracking-wide text-[#94A3B8]">TLS Certificate</h3>
              <div className="grid grid-cols-2 gap-y-2 text-xs">
                <span className="text-[#94A3B8]">Issuer</span>
                <span className="font-mono text-[#F1F5F9]">{node.tlsInfo.issuer}</span>
                <span className="text-[#94A3B8]">Protocol / Cipher</span>
                <span className="truncate font-mono text-[#F1F5F9]">{node.tlsInfo.protocol}</span>
                <span className="text-[#94A3B8]">Days Remaining</span>
                <span
                  className={`font-mono font-semibold tabular-nums ${
                    node.tlsInfo.daysRemaining <= 14 ? 'text-[#FF4D6D]' : 'text-[#00F5D4]'
                  }`}
                >
                  {node.tlsInfo.daysRemaining} days
                </span>
              </div>
            </div>
          )}

          {/* Cookie Flags */}
          {node.cookies && node.cookies.length > 0 && (
            <div className="space-y-2 border-b border-[#1E293B] pb-5">
              <h3 className="text-xs font-semibold tracking-wide text-[#94A3B8]">Cookie Audit</h3>
              <div className="space-y-2">
                {node.cookies.map((c, idx) => (
                  <div key={`${c.name}-${idx}`} className="rounded-lg border border-[#1E293B] bg-[#0A0D12] p-3 text-xs">
                    <div className="flex items-center justify-between">
                      <span className="font-mono font-medium text-[#F1F5F9]">{c.name}</span>
                      <span className={c.issues.length > 0 ? 'text-[#FF4D6D]' : 'text-[#00F5D4]'}>
                        {c.issues.length > 0 ? c.issues.join(' · ') : 'Hardened'}
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* HTTP Headers */}
          <div className="space-y-2 border-b border-[#1E293B] pb-5">
            <h3 className="text-xs font-semibold tracking-wide text-[#94A3B8]">Captured Metadata & Headers</h3>
            {headerEntries.length === 0 ? (
              <p className="text-xs text-[#64748B]">No HTTP response headers captured for this passive node.</p>
            ) : (
              <div className="max-h-48 space-y-1.5 overflow-y-auto rounded-lg border border-[#1E293B] bg-[#0A0D12] p-3">
                {headerEntries.map(([k, v]) => (
                  <div key={k} className="text-xs">
                    <span className="font-mono text-[#00F5D4]">{k}:</span>{' '}
                    <span className="break-all font-mono text-[#CBD5E1]">{v}</span>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* OWASP Remediation Snippets */}
          <div className="space-y-3">
            <div>
              <span className="text-xs text-[#94A3B8]">{guide.owaspRef}</span>
              <h3 className="mt-0.5 text-sm font-semibold text-[#F1F5F9]">{guide.title}</h3>
              <p className="mt-1 text-xs leading-relaxed text-[#94A3B8]">{guide.summary}</p>
            </div>

            <div className="flex gap-1 rounded-lg border border-[#1E293B] bg-[#0A0D12] p-1">
              {(['nginx', 'nextjs', 'express', 'cloudflare'] as StackTab[]).map((tab) => (
                <button
                  key={tab}
                  type="button"
                  onClick={() => setStackTab(tab)}
                  className={`min-h-[34px] flex-1 rounded-md px-2 text-xs font-medium capitalize transition-colors whitespace-nowrap ${
                    stackTab === tab ? 'bg-[#161D2A] text-[#00F5D4]' : 'text-[#94A3B8] hover:text-[#F1F5F9]'
                  }`}
                >
                  {tab === 'nextjs' ? 'Next.js' : tab}
                </button>
              ))}
            </div>

            <div className="relative rounded-lg border border-[#1E293B] bg-[#0A0D12] p-3">
              <pre className="overflow-x-auto font-mono text-xs leading-relaxed text-[#E2E8F0]">{snippet}</pre>
              <button
                type="button"
                onClick={copySnippet}
                className="mt-3 inline-flex min-h-[36px] items-center gap-1.5 rounded-md border border-[#1E293B] px-3 text-xs font-medium text-[#F1F5F9] hover:border-[#00F5D4]/60"
              >
                {copied ? <Check className="h-3.5 w-3.5 text-[#00F5D4]" /> : <Copy className="h-3.5 w-3.5" />}
                {copied ? 'Copied Remediation' : 'Copy Snippet'}
              </button>
            </div>
          </div>
        </div>
      </aside>
    </div>
  );
}
