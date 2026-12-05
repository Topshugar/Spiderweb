import {
  Activity,
  FileText,
  Network,
  Plus,
  RefreshCw,
  Shield,
  ShieldAlert,
  Trash2,
} from 'lucide-react';
import { useCallback, useEffect, useMemo, useState } from 'react';
import { AuditMatrixView } from './components/AuditMatrixView';
import { NodeInspector } from './components/NodeInspector';
import { PublicReportView } from './components/PublicReportView';
import { ReportsAndCiView } from './components/ReportsAndCiView';
import { SpiderWebCanvas } from './components/SpiderWebCanvas';
import { TripwireDiffView } from './components/TripwireDiffView';
import { VerificationGate } from './components/VerificationGate';
import type {
  DomainRecord,
  HeaderDiffItem,
  ScanSchedule,
  ScanSnapshot,
  SharedReport,
  TripwireAlert,
  UptimePoint,
  VerificationMethod,
  WebNode,
  WebhookConfig,
  WorkspaceTier,
} from './types/spiderweb';
import { triggerTripwireNotification } from './utils/notifications';

type WorkspaceTab = 'topology' | 'audit' | 'tripwire' | 'reports';

interface DomainDetailsResponse {
  domain: DomainRecord;
  scans: ScanSnapshot[];
  latestDiff: HeaderDiffItem[];
  uptimeHistory: UptimePoint[];
  alerts: TripwireAlert[];
  webhooks: WebhookConfig[];
}

export default function App() {
  // Check for public white-label client share route (/report/:shareId)
  const shareMatch =
    typeof window !== 'undefined' ? window.location.pathname.match(/^\/report\/([a-zA-Z0-9_-]+)$/) : null;
  if (shareMatch) {
    return <PublicReportView shareId={shareMatch[1]} />;
  }

  return <SpiderWebWorkspace />;
}

function SpiderWebWorkspace() {
  const [tier, setTier] = useState<WorkspaceTier>('free');
  const [apiKey, setApiKey] = useState('');
  const [domains, setDomains] = useState<DomainRecord[]>([]);
  const [activeDomainId, setActiveDomainId] = useState<string | null>(null);
  const [showGate, setShowGate] = useState(true);
  const [activeTab, setActiveTab] = useState<WorkspaceTab>('topology');

  const [details, setDetails] = useState<DomainDetailsResponse | null>(null);
  const [selectedNode, setSelectedNode] = useState<WebNode | null>(null);
  const [isBusy, setIsBusy] = useState(false);
  const [isScanning, setIsScanning] = useState(false);
  const [errorBanner, setErrorBanner] = useState<string | null>(null);

  const loadWorkspace = useCallback(async () => {
    const res = await fetch('/api/workspace');
    const data = (await res.json()) as {
      tier: WorkspaceTier;
      apiKey: string;
      domains: DomainRecord[];
    };
    setTier(data.tier);
    setApiKey(data.apiKey);
    setDomains(data.domains);

    const verified = data.domains.filter((d) => d.isVerified);
    if (verified.length > 0) {
      setShowGate(false);
      setActiveDomainId((prev) => (prev && verified.some((v) => v.id === prev) ? prev : verified[0].id));
    } else {
      setShowGate(true);
    }
  }, []);

  const loadDomainDetails = useCallback(async (domainId: string) => {
    const res = await fetch(`/api/domains/${encodeURIComponent(domainId)}/details`);
    if (!res.ok) return;
    const json = (await res.json()) as DomainDetailsResponse;
    setDetails(json);
  }, []);

  useEffect(() => {
    loadWorkspace();
  }, [loadWorkspace]);

  useEffect(() => {
    if (activeDomainId && !showGate) {
      loadDomainDetails(activeDomainId);
    }
  }, [activeDomainId, showGate, loadDomainDetails]);

  const activeDomain = useMemo(
    () => domains.find((d) => d.id === activeDomainId) ?? null,
    [domains, activeDomainId]
  );

  const pendingDomain = useMemo(
    () => domains.find((d) => !d.isVerified) ?? null,
    [domains]
  );

  const latestScan = details?.scans[0] ?? null;
  const unackAlertCount = useMemo(
    () => (details?.alerts ?? []).filter((a) => !a.acknowledged).length,
    [details]
  );

  const handleRegisterDomain = async (domain: string, method: VerificationMethod) => {
    setErrorBanner(null);
    setIsBusy(true);
    try {
      const res = await fetch('/api/domains', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ domain, method }),
      });
      const json = await res.json();
      if (!res.ok) throw new Error(json.error || 'Could not register domain');
      await loadWorkspace();
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : 'Domain registration failed');
    } finally {
      setIsBusy(false);
    }
  };

  const handleVerifyDomain = async (id: string, method: 'dns_txt' | 'well_known') => {
    setErrorBanner(null);
    setIsBusy(true);
    try {
      const res = await fetch(`/api/domains/${encodeURIComponent(id)}/verify`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ method }),
      });
      const json = await res.json();
      if (json.verified && json.domain) {
        await loadWorkspace();
        setActiveDomainId(json.domain.id);
        setShowGate(false);
        await handleRunScan(json.domain.id);
      }
      return { verified: Boolean(json.verified), detail: String(json.detail ?? '') };
    } finally {
      setIsBusy(false);
    }
  };

  const handleEnableSandbox = async () => {
    setErrorBanner(null);
    setIsBusy(true);
    try {
      const res = await fetch('/api/sandbox/enable', { method: 'POST' });
      const json = await res.json();
      if (!res.ok) throw new Error(json.error || 'Failed to launch Demo Sandbox');
      setDomains(json.domains);
      if (json.domains.length > 0) {
        setActiveDomainId(json.domains[0].id);
        setShowGate(false);
        await loadDomainDetails(json.domains[0].id);
      }
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : 'Sandbox load error');
    } finally {
      setIsBusy(false);
    }
  };

  const handleRunScan = async (targetId?: string) => {
    const id = targetId ?? activeDomainId;
    if (!id) return;
    setErrorBanner(null);
    setIsScanning(true);
    try {
      const prevAlertsCount = details?.alerts.length ?? 0;
      const res = await fetch(`/api/domains/${encodeURIComponent(id)}/scan`, { method: 'POST' });
      const json = await res.json();
      if (!res.ok) throw new Error(json.error || 'Scan failed');
      await loadWorkspace();
      const updatedRes = await fetch(`/api/domains/${encodeURIComponent(id)}/details`);
      if (updatedRes.ok) {
        const updatedDetails = (await updatedRes.json()) as DomainDetailsResponse;
        setDetails(updatedDetails);
        if (updatedDetails.alerts.length > prevAlertsCount && updatedDetails.alerts[0]) {
          const newest = updatedDetails.alerts[0];
          triggerTripwireNotification(`Spider Web: ${newest.title}`, newest.message);
        }
      }
    } catch (err) {
      setErrorBanner(err instanceof Error ? err.message : 'Scan failed');
    } finally {
      setIsScanning(false);
    }
  };

  const handleTierSwitch = async (nextTier: WorkspaceTier) => {
    setErrorBanner(null);
    const res = await fetch('/api/workspace/tier', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ tier: nextTier }),
    });
    if (res.ok) {
      const json = await res.json();
      setTier(json.tier);
    }
  };

  const handleChangeSchedule = async (schedule: ScanSchedule) => {
    if (!activeDomainId) return;
    setErrorBanner(null);
    const res = await fetch(`/api/domains/${encodeURIComponent(activeDomainId)}/schedule`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ schedule }),
    });
    const json = await res.json();
    if (!res.ok) {
      setErrorBanner(json.error || 'Unable to update schedule');
      return;
    }
    await loadWorkspace();
    await loadDomainDetails(activeDomainId);
  };

  const handleRefreshAiPriority = async (scanId: string) => {
    const res = await fetch(`/api/scans/${encodeURIComponent(scanId)}/ai-priority`, {
      method: 'POST',
    });
    const json = await res.json();
    if (!res.ok) throw new Error(json.error || 'Gemini AI Priority failed');
    if (activeDomainId) await loadDomainDetails(activeDomainId);
  };

  const handleAckAlert = async (alertId: string) => {
    await fetch(`/api/alerts/${encodeURIComponent(alertId)}/ack`, { method: 'POST' });
    if (activeDomainId) await loadDomainDetails(activeDomainId);
  };

  const handleAddWebhook = async (payload: {
    provider: 'discord' | 'slack' | 'telegram';
    label: string;
    targetUrl: string;
    telegramChatId?: string;
  }) => {
    if (!activeDomainId) return;
    const res = await fetch(`/api/domains/${encodeURIComponent(activeDomainId)}/webhooks`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    const json = await res.json();
    if (!res.ok) throw new Error(json.error || 'Failed to add webhook');
    await loadDomainDetails(activeDomainId);
  };

  const handleTestWebhook = async (id: string) => {
    const res = await fetch(`/api/webhooks/${encodeURIComponent(id)}/test`, { method: 'POST' });
    const json = await res.json();
    if (activeDomainId) await loadDomainDetails(activeDomainId);
    return { ok: Boolean(json.ok), detail: String(json.detail ?? '') };
  };

  const handleDeleteWebhook = async (id: string) => {
    await fetch(`/api/webhooks/${encodeURIComponent(id)}`, { method: 'DELETE' });
    if (activeDomainId) await loadDomainDetails(activeDomainId);
  };

  const handleCreateShareReport = async (payload: {
    domainId: string;
    scanId: string;
    agencyName: string;
    agencyLogoUrl: string;
    clientName: string;
  }): Promise<SharedReport> => {
    const res = await fetch('/api/reports', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    const json = await res.json();
    if (!res.ok) throw new Error(json.error || 'Failed to create report');
    return json.report;
  };

  const handleRotateApiKey = async () => {
    const res = await fetch('/api/workspace/api-key/rotate', { method: 'POST' });
    if (res.ok) {
      const json = await res.json();
      setApiKey(json.apiKey);
    }
  };

  const handleDeleteDomain = async (id: string) => {
    await fetch(`/api/domains/${encodeURIComponent(id)}`, { method: 'DELETE' });
    await loadWorkspace();
  };

  const handleInspectRemediation = (remediationKey: string) => {
    if (!latestScan) return;
    const match = latestScan.nodes.find((n) => n.remediationKey === remediationKey) ?? latestScan.nodes[0];
    if (match) setSelectedNode({ ...match, remediationKey });
  };

  const verifiedDomains = domains.filter((d) => d.isVerified);

  return (
    <div className="min-h-screen bg-[#0A0D12] pb-20 text-[#F1F5F9] md:pb-10">
      {/* Three-Zone Single-Row Top Bar Contract */}
      <header className="no-print sticky top-0 z-30 border-b border-[#1E293B] bg-[#0A0D12]/90 backdrop-blur-md">
        <div className="mx-auto flex h-14 max-w-7xl items-center justify-between gap-8 px-4 md:px-6">
          {/* Zone 1: Single-element wordmark */}
          <button
            type="button"
            onClick={() => {
              if (verifiedDomains.length > 0) setShowGate(false);
            }}
            className="flex shrink-0 items-center gap-2.5 text-lg font-bold tracking-tight text-[#F1F5F9] whitespace-nowrap"
          >
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none" aria-hidden="true">
              <circle cx="12" cy="12" r="9" stroke="#1E293B" strokeWidth="1.5" />
              <circle cx="12" cy="12" r="5" stroke="#00F5D4" strokeWidth="1.2" strokeOpacity="0.6" />
              <path d="M12 3v18M3 12h18M5.6 5.6l12.8 12.8M18.4 5.6L5.6 18.4" stroke="#00F5D4" strokeWidth="1.2" strokeOpacity="0.45" />
              <circle cx="12" cy="12" r="2.5" fill="#00F5D4" />
            </svg>
            Spider Web
          </button>

          {/* Zone 2: 4 single-line nav links */}
          <nav className="hidden items-center gap-7 text-sm font-medium md:flex">
            {(
              [
                ['topology', 'Topology'],
                ['audit', 'Audit Matrix'],
                ['tripwire', 'Tripwire & Diffs'],
                ['reports', 'Reports & CI'],
              ] as [WorkspaceTab, string][]
            ).map(([tabId, label]) => (
              <button
                key={tabId}
                type="button"
                disabled={showGate || !activeDomain}
                onClick={() => setActiveTab(tabId)}
                className={`border-b-2 py-4 transition-colors whitespace-nowrap shrink-0 ${
                  !showGate && activeTab === tabId
                    ? 'border-[#00F5D4] text-[#F1F5F9]'
                    : 'border-transparent text-[#94A3B8] hover:text-[#F1F5F9] disabled:opacity-40'
                }`}
              >
                {label}
              </button>
            ))}
          </nav>

          {/* Zone 3: 1 primary CTA */}
          <div className="shrink-0">
            {showGate || !activeDomain ? (
              <button
                type="button"
                onClick={() => {
                  setShowGate(true);
                  document.getElementById('domain-input')?.focus();
                }}
                className="inline-flex h-9 items-center rounded-lg bg-[#00F5D4] px-4 text-xs font-semibold text-[#0A0D12] hover:opacity-90 whitespace-nowrap shrink-0"
              >
                Verify Domain
              </button>
            ) : (
              <button
                type="button"
                disabled={isScanning}
                onClick={() => handleRunScan()}
                className="inline-flex h-9 items-center gap-2 rounded-lg bg-[#00F5D4] px-4 text-xs font-semibold text-[#0A0D12] hover:opacity-90 disabled:opacity-60 whitespace-nowrap shrink-0"
              >
                <RefreshCw className={`h-3.5 w-3.5 ${isScanning ? 'animate-spin' : ''}`} />
                {isScanning ? 'Scanning...' : 'Run Scan'}
              </button>
            )}
          </div>
        </div>
      </header>

      {/* Main Content */}
      {showGate || !activeDomain ? (
        <VerificationGate
          pendingDomain={pendingDomain}
          onRegisterDomain={handleRegisterDomain}
          onVerifyDomain={handleVerifyDomain}
          onEnableSandbox={handleEnableSandbox}
          isBusy={isBusy}
          errorMessage={errorBanner}
        />
      ) : (
        <main className="mx-auto max-w-7xl space-y-6 px-4 py-6 md:px-6">
          {/* Workspace Toolbar (below header per Top Bar Contract) */}
          <div className="no-print flex flex-wrap items-center justify-between gap-4 border-b border-[#1E293B] pb-4">
            <div className="flex flex-wrap items-center gap-3">
              <select
                aria-label="Select verified domain"
                value={activeDomain.id}
                onChange={(e) => setActiveDomainId(e.target.value)}
                className="h-10 rounded-lg border border-[#1E293B] bg-[#111620] px-3 font-mono text-xs text-[#F1F5F9] focus:border-[#00F5D4] focus:outline-none"
              >
                {verifiedDomains.map((d) => (
                  <option key={d.id} value={d.id}>
                    {d.domain} {d.isSandbox ? '(Sandbox)' : '(Verified)'}
                  </option>
                ))}
              </select>

              <button
                type="button"
                onClick={() => setShowGate(true)}
                className="inline-flex h-10 items-center gap-1.5 rounded-lg border border-[#1E293B] bg-[#111620] px-3 text-xs font-medium text-[#CBD5E1] hover:border-[#00F5D4]/60 whitespace-nowrap"
              >
                <Plus className="h-3.5 w-3.5" />
                Add Domain
              </button>

              <button
                type="button"
                onClick={() => handleDeleteDomain(activeDomain.id)}
                title="Remove domain"
                className="flex h-10 w-10 items-center justify-center rounded-lg border border-[#1E293B] bg-[#111620] text-[#94A3B8] hover:text-[#FF4D6D]"
              >
                <Trash2 className="h-3.5 w-3.5" />
              </button>
            </div>

            {/* Tier Switcher: Free (1 domain) vs Pro Developer Tier */}
            <div className="flex flex-wrap items-center gap-4">
              {latestScan && (
                <div className="flex items-center gap-2 text-xs text-[#94A3B8]">
                  <span>
                    Grade <strong className="font-mono text-[#00F5D4]">{latestScan.grade}</strong>
                  </span>
                  <span aria-hidden="true">·</span>
                  <span className="font-mono tabular-nums">{latestScan.latencyMs} ms</span>
                  <span aria-hidden="true">·</span>
                  <span className="font-mono tabular-nums">TLS {latestScan.tlsInfo.daysRemaining}d</span>
                  {unackAlertCount > 0 && (
                    <>
                      <span aria-hidden="true">·</span>
                      <span className="font-medium text-[#FF4D6D]">{unackAlertCount} Alert(s)</span>
                    </>
                  )}
                </div>
              )}

              <div className="flex items-center gap-1 rounded-lg border border-[#1E293B] bg-[#111620] p-1">
                <button
                  type="button"
                  onClick={() => handleTierSwitch('free')}
                  className={`min-h-[32px] rounded-md px-3 text-xs font-medium transition-colors whitespace-nowrap ${
                    tier === 'free' ? 'bg-[#161D2A] text-[#F1F5F9]' : 'text-[#94A3B8] hover:text-[#F1F5F9]'
                  }`}
                >
                  Free (1 Domain)
                </button>
                <button
                  type="button"
                  onClick={() => handleTierSwitch('pro')}
                  className={`min-h-[32px] rounded-md px-3 text-xs font-medium transition-colors whitespace-nowrap ${
                    tier === 'pro' ? 'bg-[#161D2A] text-[#00F5D4]' : 'text-[#94A3B8] hover:text-[#F1F5F9]'
                  }`}
                >
                  Pro Developer
                </button>
              </div>
            </div>
          </div>

          {errorBanner && (
            <div className="rounded-lg border border-[#FF4D6D]/40 bg-[#FF4D6D]/10 px-4 py-3 text-xs text-[#FF4D6D]">
              {errorBanner}
            </div>
          )}

          {!latestScan ? (
            <div className="rounded-xl border border-[#1E293B] bg-[#111620] p-10 text-center">
              <h2 className="text-lg font-semibold text-[#F1F5F9]">Domain Verified: {activeDomain.domain}</h2>
              <p className="mt-2 text-sm text-[#94A3B8]">
                Ready to run Anchor Silk, Sticky Silk, and Tripwire Silk audits.
              </p>
              <button
                type="button"
                disabled={isScanning}
                onClick={() => handleRunScan()}
                className="mt-5 inline-flex h-11 items-center gap-2 rounded-lg bg-[#00F5D4] px-5 text-sm font-semibold text-[#0A0D12]"
              >
                <RefreshCw className={`h-4 w-4 ${isScanning ? 'animate-spin' : ''}`} />
                {isScanning ? 'Running Non-Destructive Crawl...' : 'Start Initial Silk Scan'}
              </button>
            </div>
          ) : (
            <>
              {activeTab === 'topology' && (
                <div className="space-y-6">
                  <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
                    <div className="rounded-xl border border-[#1E293B] bg-[#111620] p-4">
                      <span className="text-xs text-[#94A3B8]">Posture Score</span>
                      <div className="mt-1 flex items-baseline gap-2">
                        <span className="font-mono text-2xl font-bold tabular-nums text-[#00F5D4]">{latestScan.grade}</span>
                        <span className="font-mono text-xs tabular-nums text-[#94A3B8]">{latestScan.score}/100</span>
                      </div>
                    </div>
                    <div className="rounded-xl border border-[#1E293B] bg-[#111620] p-4">
                      <span className="text-xs text-[#94A3B8]">Mapped Surface Nodes</span>
                      <div className="mt-1 font-mono text-2xl font-bold tabular-nums text-[#F1F5F9]">
                        {latestScan.nodes.length}
                      </div>
                    </div>
                    <div className="rounded-xl border border-[#1E293B] bg-[#111620] p-4">
                      <span className="text-xs text-[#94A3B8]">TLS Expiry Window</span>
                      <div
                        className={`mt-1 font-mono text-2xl font-bold tabular-nums ${
                          latestScan.tlsInfo.daysRemaining <= 14 ? 'text-[#FF4D6D]' : 'text-[#F1F5F9]'
                        }`}
                      >
                        {latestScan.tlsInfo.daysRemaining}d
                      </div>
                    </div>
                    <div className="rounded-xl border border-[#1E293B] bg-[#111620] p-4">
                      <span className="text-xs text-[#94A3B8]">Tripwire Alerts</span>
                      <div
                        className={`mt-1 font-mono text-2xl font-bold tabular-nums ${
                          unackAlertCount > 0 ? 'text-[#FF4D6D]' : 'text-[#00F5D4]'
                        }`}
                      >
                        {unackAlertCount}
                      </div>
                    </div>
                  </div>

                  <SpiderWebCanvas
                    nodes={latestScan.nodes}
                    edges={latestScan.edges}
                    selectedNodeId={selectedNode?.id ?? null}
                    onSelectNode={(n) => setSelectedNode(n)}
                    isScanning={isScanning}
                  />

                  <p className="text-xs text-[#94A3B8]">
                    Tap or click any node in the Spider Web to inspect captured HTTP headers, TLS status, cookie flags, and copy-pasteable OWASP remediation configs.
                  </p>
                </div>
              )}

              {activeTab === 'audit' && (
                <AuditMatrixView
                  scan={latestScan}
                  onRefreshAiPriority={handleRefreshAiPriority}
                  onInspectRemediation={handleInspectRemediation}
                  onSelectNode={(n) => setSelectedNode(n)}
                />
              )}

              {activeTab === 'tripwire' && (
                <TripwireDiffView
                  domain={activeDomain}
                  tier={tier}
                  latestScan={latestScan}
                  diffs={details?.latestDiff ?? []}
                  uptimeHistory={details?.uptimeHistory ?? []}
                  alerts={details?.alerts ?? []}
                  webhooks={details?.webhooks ?? []}
                  onChangeSchedule={handleChangeSchedule}
                  onAckAlert={handleAckAlert}
                  onAddWebhook={handleAddWebhook}
                  onTestWebhook={handleTestWebhook}
                  onDeleteWebhook={handleDeleteWebhook}
                />
              )}

              {activeTab === 'reports' && (
                <ReportsAndCiView
                  domain={activeDomain}
                  scan={latestScan}
                  apiKey={apiKey}
                  onCreateShareReport={handleCreateShareReport}
                  onRotateApiKey={handleRotateApiKey}
                />
              )}
            </>
          )}
        </main>
      )}

      {/* Slide-Over Drawer (Desktop) / Bottom Sheet (Mobile) */}
      <NodeInspector node={selectedNode} onClose={() => setSelectedNode(null)} />

      {/* Mobile Bottom Thumb-Zone Nav Bar (<= 15% viewport height cap) */}
      {!showGate && activeDomain && (
        <nav className="no-print fixed bottom-0 left-0 right-0 z-30 border-t border-[#1E293B] bg-[#0A0D12]/95 backdrop-blur-md md:hidden">
          <div className="grid h-14 grid-cols-4 items-center">
            {(
              [
                ['topology', 'Web', Network],
                ['audit', 'Audit', Shield],
                ['tripwire', 'Diffs', unackAlertCount > 0 ? ShieldAlert : Activity],
                ['reports', 'Reports', FileText],
              ] as const
            ).map(([tabId, label, Icon]) => {
              const active = activeTab === tabId;
              return (
                <button
                  key={tabId}
                  type="button"
                  onClick={() => setActiveTab(tabId)}
                  className={`flex min-h-[44px] flex-col items-center justify-center gap-0.5 text-[10px] font-medium ${
                    active ? 'text-[#00F5D4]' : 'text-[#94A3B8]'
                  }`}
                >
                  <Icon className="h-4 w-4" />
                  <span>{label}</span>
                </button>
              );
            })}
          </div>
        </nav>
      )}
    </div>
  );
}
