import { Check, Copy, Globe, Lock, Play, ShieldCheck } from 'lucide-react';
import { useState } from 'react';
import type { DomainRecord, VerificationMethod } from '../types/spiderweb';

interface VerificationGateProps {
  pendingDomain: DomainRecord | null;
  onRegisterDomain: (domain: string, method: VerificationMethod) => Promise<void>;
  onVerifyDomain: (id: string, method: 'dns_txt' | 'well_known') => Promise<{ verified: boolean; detail: string }>;
  onEnableSandbox: () => Promise<void>;
  isBusy: boolean;
  errorMessage: string | null;
}

export function VerificationGate({
  pendingDomain,
  onRegisterDomain,
  onVerifyDomain,
  onEnableSandbox,
  isBusy,
  errorMessage,
}: VerificationGateProps) {
  const [domainInput, setDomainInput] = useState('');
  const [method, setMethod] = useState<'dns_txt' | 'well_known'>('dns_txt');
  const [verifyFeedback, setVerifyFeedback] = useState<string | null>(null);
  const [copiedToken, setCopiedToken] = useState(false);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!domainInput.trim()) return;
    setVerifyFeedback(null);
    await onRegisterDomain(domainInput.trim(), method);
  };

  const handleVerify = async () => {
    if (!pendingDomain) return;
    setVerifyFeedback(null);
    const res = await onVerifyDomain(pendingDomain.id, method);
    if (!res.verified) {
      setVerifyFeedback(res.detail);
    }
  };

  const handleCopy = (text: string) => {
    navigator.clipboard.writeText(text);
    setCopiedToken(true);
    setTimeout(() => setCopiedToken(false), 1800);
  };

  const tokenRecord = pendingDomain ? `spiderweb-verify=${pendingDomain.verificationToken}` : '';

  return (
    <div className="mx-auto max-w-5xl px-4 py-10 md:px-8 md:py-14">
      <div className="grid gap-8 lg:grid-cols-12 lg:items-start">
        <div className="lg:col-span-7">
          <p className="text-xs font-medium tracking-wide text-[#00F5D4]">
            Authorized EASM Workspace
          </p>
          <h1 className="mt-3 text-3xl font-semibold tracking-tight text-[#F1F5F9] md:text-4xl">
            Verify domain ownership before mapping your attack surface
          </h1>
          <p className="mt-4 max-w-xl text-sm leading-relaxed text-[#94A3B8] md:text-base">
            Spider Web enforces strict authorization guardrails. Only domains proven yours via DNS TXT or a hosted verification file can be crawled with our read-only Silk engines.
          </p>

          <form onSubmit={handleSubmit} className="mt-8 rounded-xl border border-[#1E293B] bg-[#111620] p-6">
            <label htmlFor="domain-input" className="block text-sm font-medium text-[#F1F5F9]">
              Target Root Domain
            </label>
            <div className="mt-2 flex flex-col gap-3 sm:flex-row">
              <div className="relative flex-1">
                <Globe className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-[#94A3B8]" />
                <input
                  id="domain-input"
                  type="text"
                  value={domainInput}
                  onChange={(e) => setDomainInput(e.target.value)}
                  placeholder="app.yourdomain.com"
                  className="h-11 w-full rounded-lg border border-[#1E293B] bg-[#0A0D12] pl-10 pr-4 font-mono text-sm text-[#F1F5F9] placeholder-[#64748B] focus:border-[#00F5D4] focus:outline-none"
                />
              </div>
              <button
                type="submit"
                disabled={isBusy || !domainInput.trim()}
                className="inline-flex h-11 shrink-0 items-center justify-center rounded-lg bg-[#00F5D4] px-5 text-sm font-semibold text-[#0A0D12] transition-opacity hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-40 whitespace-nowrap"
              >
                Generate Token
              </button>
            </div>

            <div className="mt-5">
              <span className="block text-xs font-medium text-[#94A3B8]">Verification Method</span>
              <div className="mt-2 grid grid-cols-2 gap-2 rounded-lg border border-[#1E293B] bg-[#0A0D12] p-1">
                <button
                  type="button"
                  onClick={() => setMethod('dns_txt')}
                  className={`min-h-[40px] rounded-md px-3 text-xs font-medium transition-colors whitespace-nowrap ${
                    method === 'dns_txt' ? 'bg-[#161D2A] text-[#00F5D4]' : 'text-[#94A3B8] hover:text-[#F1F5F9]'
                  }`}
                >
                  DNS TXT Record
                </button>
                <button
                  type="button"
                  onClick={() => setMethod('well_known')}
                  className={`min-h-[40px] rounded-md px-3 text-xs font-medium transition-colors whitespace-nowrap ${
                    method === 'well_known' ? 'bg-[#161D2A] text-[#00F5D4]' : 'text-[#94A3B8] hover:text-[#F1F5F9]'
                  }`}
                >
                  .well-known File
                </button>
              </div>
            </div>

            {pendingDomain && !pendingDomain.isVerified && (
              <div className="mt-6 border-t border-[#1E293B] pt-5">
                <div className="flex items-center justify-between gap-4">
                  <span className="text-xs font-medium text-[#F1F5F9]">
                    Challenge for <span className="font-mono text-[#00F5D4]">{pendingDomain.domain}</span>
                  </span>
                  <span className="text-xs text-[#94A3B8]">Awaiting proof</span>
                </div>

                {method === 'dns_txt' ? (
                  <p className="mt-2 text-xs leading-relaxed text-[#94A3B8]">
                    Add a TXT record on <span className="font-mono text-[#F1F5F9]">{pendingDomain.domain}</span> (or{' '}
                    <span className="font-mono text-[#F1F5F9]">_spiderweb.{pendingDomain.domain}</span>) with this exact value:
                  </p>
                ) : (
                  <p className="mt-2 text-xs leading-relaxed text-[#94A3B8]">
                    Host a plain-text file at{' '}
                    <span className="font-mono text-[#F1F5F9]">
                      https://{pendingDomain.domain}/.well-known/spiderweb-verify.txt
                    </span>{' '}
                    containing:
                  </p>
                )}

                <div className="mt-3 flex items-center justify-between gap-3 rounded-lg border border-[#1E293B] bg-[#0A0D12] px-3.5 py-2.5">
                  <code className="truncate font-mono text-xs text-[#00F5D4]">{tokenRecord}</code>
                  <button
                    type="button"
                    onClick={() => handleCopy(tokenRecord)}
                    className="inline-flex min-h-[36px] shrink-0 items-center gap-1.5 rounded-md border border-[#1E293B] px-2.5 text-xs text-[#F1F5F9] hover:border-[#00F5D4]/60"
                  >
                    {copiedToken ? <Check className="h-3.5 w-3.5 text-[#00F5D4]" /> : <Copy className="h-3.5 w-3.5" />}
                    {copiedToken ? 'Copied' : 'Copy'}
                  </button>
                </div>

                <div className="mt-4 flex flex-wrap items-center gap-3">
                  <button
                    type="button"
                    onClick={handleVerify}
                    disabled={isBusy}
                    className="inline-flex h-11 items-center gap-2 rounded-lg bg-[#00F5D4] px-5 text-sm font-semibold text-[#0A0D12] hover:opacity-90 disabled:opacity-50 whitespace-nowrap"
                  >
                    <ShieldCheck className="h-4 w-4" />
                    {isBusy ? 'Checking Proof...' : 'Verify Ownership & Scan'}
                  </button>
                </div>
              </div>
            )}

            {(errorMessage || verifyFeedback) && (
              <div className="mt-4 rounded-lg border border-[#FF4D6D]/40 bg-[#FF4D6D]/10 px-4 py-3 text-xs text-[#FF4D6D]">
                {errorMessage || verifyFeedback}
              </div>
            )}
          </form>
        </div>

        <div className="space-y-5 lg:col-span-5">
          <div className="rounded-xl border border-[#1E293B] bg-[#111620] p-6">
            <h2 className="text-base font-semibold text-[#F1F5F9]">Non-Destructive Crawler Guardrails</h2>
            <p className="mt-2 text-xs leading-relaxed text-[#94A3B8]">
              Every live audit is strictly read-only and engineered to avoid disrupting production workloads.
            </p>
            <ul className="mt-4 space-y-3 border-t border-[#1E293B] pt-4 text-xs text-[#CBD5E1]">
              <li className="flex items-start gap-2.5">
                <Lock className="mt-0.5 h-4 w-4 shrink-0 text-[#00F5D4]" />
                <span>Strictly safe HEAD and GET requests; zero exploit payloads or fuzzing.</span>
              </li>
              <li className="flex items-start gap-2.5">
                <Lock className="mt-0.5 h-4 w-4 shrink-0 text-[#00F5D4]" />
                <span>Honors robots.txt Disallow rules and enforces a 2 req/sec rate limit.</span>
              </li>
              <li className="flex items-start gap-2.5">
                <Lock className="mt-0.5 h-4 w-4 shrink-0 text-[#00F5D4]" />
                <span>Sensitive files (.env, .git/, backup.zip) checked via HEAD status only.</span>
              </li>
            </ul>
          </div>

          <div className="rounded-xl border border-[#1E293B] bg-[#111620] p-6">
            <h2 className="text-base font-semibold text-[#F1F5F9]">Explore Demo Sandbox Mode</h2>
            <p className="mt-2 text-xs leading-relaxed text-[#94A3B8]">
              Don’t have DNS access handy? Load pre-verified sample topologies with 30-day latency logs, header drift diffs, and AI Priority triage.
            </p>
            <button
              type="button"
              onClick={onEnableSandbox}
              disabled={isBusy}
              className="mt-4 inline-flex h-11 w-full items-center justify-center gap-2 rounded-lg border border-[#00F5D4]/40 bg-[#00F5D4]/10 px-4 text-sm font-medium text-[#00F5D4] transition-colors hover:bg-[#00F5D4]/20 disabled:opacity-50 whitespace-nowrap"
            >
              <Play className="h-4 w-4" />
              Launch Demo Sandbox Mode
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
