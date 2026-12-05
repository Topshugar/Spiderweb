import { Bell, Check, Clock, Plus, Send, Trash2 } from 'lucide-react';
import { useMemo, useState } from 'react';
import type {
  DomainRecord,
  HeaderDiffItem,
  ScanSchedule,
  ScanSnapshot,
  TripwireAlert,
  UptimePoint,
  WebhookConfig,
} from '../types/spiderweb';

interface TripwireDiffViewProps {
  domain: DomainRecord;
  tier: 'free' | 'pro';
  latestScan: ScanSnapshot | null;
  diffs: HeaderDiffItem[];
  uptimeHistory: UptimePoint[];
  alerts: TripwireAlert[];
  webhooks: WebhookConfig[];
  onChangeSchedule: (schedule: ScanSchedule) => Promise<void>;
  onAckAlert: (id: string) => Promise<void>;
  onAddWebhook: (payload: {
    provider: 'discord' | 'slack' | 'telegram';
    label: string;
    targetUrl: string;
    telegramChatId?: string;
  }) => Promise<void>;
  onTestWebhook: (id: string) => Promise<{ ok: boolean; detail: string }>;
  onDeleteWebhook: (id: string) => Promise<void>;
}

export function TripwireDiffView({
  domain,
  tier,
  latestScan,
  diffs,
  uptimeHistory,
  alerts,
  webhooks,
  onChangeSchedule,
  onAckAlert,
  onAddWebhook,
  onTestWebhook,
  onDeleteWebhook,
}: TripwireDiffViewProps) {
  const [provider, setProvider] = useState<'discord' | 'slack' | 'telegram'>('discord');
  const [label, setLabel] = useState('');
  const [targetUrl, setTargetUrl] = useState('');
  const [chatId, setChatId] = useState('');
  const [hookFeedback, setHookFeedback] = useState<string | null>(null);
  const [hoveredPoint, setHoveredPoint] = useState<UptimePoint | null>(null);

  const uptimeStats = useMemo(() => {
    if (uptimeHistory.length === 0) {
      return { uptimePct: '100.0', avgLatency: 0, maxLatency: 100 };
    }
    const upCount = uptimeHistory.filter((p) => p.isUp).length;
    const uptimePct = ((upCount / uptimeHistory.length) * 100).toFixed(1);
    const totalLat = uptimeHistory.reduce((acc, p) => acc + p.latencyMs, 0);
    const avgLatency = Math.round(totalLat / uptimeHistory.length);
    const maxLatency = Math.max(80, ...uptimeHistory.map((p) => p.latencyMs));
    return { uptimePct, avgLatency, maxLatency };
  }, [uptimeHistory]);

  const chartPoints = useMemo(() => {
    if (uptimeHistory.length === 0) return '';
    const w = 680;
    const h = 160;
    return uptimeHistory
      .map((pt, idx) => {
        const x = uptimeHistory.length === 1 ? w / 2 : (idx / (uptimeHistory.length - 1)) * w;
        const y = h - Math.min(h - 14, Math.max(10, (pt.latencyMs / uptimeStats.maxLatency) * (h - 24)));
        return `${x.toFixed(1)},${y.toFixed(1)}`;
      })
      .join(' ');
  }, [uptimeHistory, uptimeStats.maxLatency]);

  const handleAddHook = async (e: React.FormEvent) => {
    e.preventDefault();
    setHookFeedback(null);
    try {
      await onAddWebhook({
        provider,
        label: label.trim() || `${provider.toUpperCase()} Alerts`,
        targetUrl: targetUrl.trim(),
        telegramChatId: provider === 'telegram' ? chatId.trim() : undefined,
      });
      setLabel('');
      setTargetUrl('');
      setChatId('');
      setHookFeedback('Webhook channel saved.');
    } catch (err) {
      setHookFeedback(err instanceof Error ? err.message : 'Failed to save webhook.');
    }
  };

  const handleTest = async (id: string) => {
    setHookFeedback(null);
    const res = await onTestWebhook(id);
    setHookFeedback(res.ok ? `Test notification delivered (${res.detail}).` : `Webhook error: ${res.detail}`);
  };

  const daysRemaining = latestScan?.tlsInfo.daysRemaining ?? null;

  return (
    <div className="space-y-6">
      {/* Feature 1: Scheduled Scans & TLS Expiry Thresholds */}
      <section className="grid gap-6 lg:grid-cols-12">
        <div className="rounded-xl border border-[#1E293B] bg-[#111620] p-5 lg:col-span-5">
          <div className="flex items-center gap-2 text-xs font-medium text-[#00F5D4]">
            <Clock className="h-3.5 w-3.5" />
            <span>Automated Schedule & Cert Expiry Alerts</span>
          </div>
          <h2 className="mt-1.5 text-base font-semibold text-[#F1F5F9]">Continuous Drift Cadence</h2>
          <p className="mt-1 text-xs text-[#94A3B8]">
            Runs non-destructive crawls automatically and alerts at 30, 14, 7, and 1 days before TLS expiration.
          </p>

          <div className="mt-4 grid grid-cols-3 gap-2 rounded-lg border border-[#1E293B] bg-[#0A0D12] p-1">
            {(['off', '24h', '6h'] as ScanSchedule[]).map((cadence) => {
              const disabled = cadence === '6h' && tier === 'free';
              return (
                <button
                  key={cadence}
                  type="button"
                  disabled={disabled}
                  onClick={() => onChangeSchedule(cadence)}
                  className={`min-h-[38px] rounded-md px-2 text-xs font-medium transition-colors whitespace-nowrap ${
                    domain.schedule === cadence
                      ? 'bg-[#161D2A] text-[#00F5D4]'
                      : disabled
                        ? 'cursor-not-allowed text-[#475569]'
                        : 'text-[#94A3B8] hover:text-[#F1F5F9]'
                  }`}
                >
                  {cadence === 'off' ? 'Manual' : cadence === '6h' ? (tier === 'free' ? '6h (Pro)' : 'Every 6h') : 'Every 24h'}
                </button>
              );
            })}
          </div>

          <div className="mt-4 grid grid-cols-4 gap-2 border-t border-[#1E293B] pt-4 text-center text-xs">
            {[30, 14, 7, 1].map((threshold) => {
              const triggered = daysRemaining !== null && daysRemaining <= threshold;
              return (
                <div
                  key={threshold}
                  className={`rounded-lg border px-2 py-2 font-mono tabular-nums ${
                    triggered ? 'border-[#FF4D6D]/50 bg-[#FF4D6D]/10 text-[#FF4D6D]' : 'border-[#1E293B] bg-[#0A0D12] text-[#94A3B8]'
                  }`}
                >
                  {threshold}d {triggered ? 'Alert' : 'Armed'}
                </div>
              );
            })}
          </div>
        </div>

        {/* Feature 7: 30-Day Uptime + Latency History Chart */}
        <div className="rounded-xl border border-[#1E293B] bg-[#111620] p-5 lg:col-span-7">
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div>
              <h2 className="text-base font-semibold text-[#F1F5F9]">30-Day Uptime & Latency History</h2>
              <p className="mt-0.5 text-xs text-[#94A3B8]">
                {hoveredPoint
                  ? `${hoveredPoint.checkedAt.slice(0, 10)} · ${hoveredPoint.latencyMs} ms · HTTP ${hoveredPoint.statusCode}`
                  : `${uptimeHistory.length} recorded probe checkpoints`}
              </p>
            </div>
            <div className="flex items-center gap-5 text-xs">
              <div>
                <span className="text-[#94A3B8]">Uptime </span>
                <span className="font-mono font-semibold tabular-nums text-[#00F5D4]">{uptimeStats.uptimePct}%</span>
              </div>
              <div>
                <span className="text-[#94A3B8]">Avg Latency </span>
                <span className="font-mono font-semibold tabular-nums text-[#F1F5F9]">{uptimeStats.avgLatency} ms</span>
              </div>
            </div>
          </div>

          {uptimeHistory.length === 0 ? (
            <div className="mt-6 flex h-40 items-center justify-center rounded-lg border border-[#1E293B] bg-[#0A0D12] text-xs text-[#64748B]">
              Run at least one scan to begin logging response latency history.
            </div>
          ) : (
            <div className="mt-4 rounded-lg border border-[#1E293B] bg-[#0A0D12] p-3">
              <svg viewBox="0 0 680 160" className="h-40 w-full overflow-visible">
                <line x1="0" y1="40" x2="680" y2="40" stroke="#1E293B" strokeDasharray="3 3" />
                <line x1="0" y1="100" x2="680" y2="100" stroke="#1E293B" strokeDasharray="3 3" />
                {chartPoints && (
                  <polyline
                    fill="none"
                    stroke="#00F5D4"
                    strokeWidth="2"
                    strokeLinejoin="round"
                    points={chartPoints}
                  />
                )}
                {uptimeHistory.map((pt, idx) => {
                  const x = uptimeHistory.length === 1 ? 340 : (idx / (uptimeHistory.length - 1)) * 680;
                  const y = 160 - Math.min(146, Math.max(10, (pt.latencyMs / uptimeStats.maxLatency) * 136));
                  return (
                    <circle
                      key={pt.id}
                      cx={x}
                      cy={y}
                      r={pt.isUp ? 3.5 : 5}
                      fill={pt.isUp ? '#00F5D4' : '#FF4D6D'}
                      className="cursor-pointer"
                      onMouseEnter={() => setHoveredPoint(pt)}
                      onMouseLeave={() => setHoveredPoint(null)}
                    />
                  );
                })}
              </svg>
            </div>
          )}
        </div>
      </section>

      {/* Feature 2: Header Diff View (Old vs New side-by-side) */}
      <section className="rounded-xl border border-[#1E293B] bg-[#111620]">
        <div className="border-b border-[#1E293B] px-5 py-4">
          <h2 className="text-base font-semibold text-[#F1F5F9]">Header Diff View (Baseline vs Latest)</h2>
          <p className="mt-0.5 text-xs text-[#94A3B8]">
            Side-by-side posture drift comparing the previous scan snapshot against the latest response headers.
          </p>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-[#1E293B] text-[#94A3B8]">
                <th className="px-5 py-3 font-medium">Header</th>
                <th className="px-4 py-3 font-medium">Change</th>
                <th className="px-4 py-3 font-medium">Previous Baseline</th>
                <th className="px-5 py-3 font-medium">Current Scan</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#1E293B]">
              {diffs.length === 0 ? (
                <tr>
                  <td colSpan={4} className="px-5 py-6 text-center text-[#64748B]">
                    Run two scans to compare header baselines side-by-side.
                  </td>
                </tr>
              ) : (
                diffs.map((d) => (
                  <tr key={d.header} className="hover:bg-[#161D2A]/50">
                    <td className="px-5 py-3 font-mono font-medium text-[#F1F5F9] whitespace-nowrap">{d.header}</td>
                    <td className="px-4 py-3 whitespace-nowrap">
                      <span
                        className={
                          d.changeType === 'removed'
                            ? 'font-semibold text-[#FF4D6D]'
                            : d.changeType === 'modified'
                              ? 'font-semibold text-[#F59E0B]'
                              : d.changeType === 'added'
                                ? 'font-semibold text-[#00F5D4]'
                                : 'text-[#94A3B8]'
                        }
                      >
                        {d.changeType.toUpperCase()}
                      </span>
                    </td>
                    <td className="max-w-[240px] truncate px-4 py-3 font-mono text-[#94A3B8]">
                      {d.oldValue ?? '—'}
                    </td>
                    <td
                      className={`max-w-[240px] truncate px-5 py-3 font-mono ${
                        d.changeType === 'removed' ? 'text-[#FF4D6D]' : 'text-[#E2E8F0]'
                      }`}
                    >
                      {d.newValue ?? 'Missing'}
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </section>

      {/* Bottom Split: Tripwire Alerts + Discord / Slack / Telegram Webhooks */}
      <section className="grid gap-6 lg:grid-cols-12">
        {/* Tripwire Alert Feed */}
        <div className="rounded-xl border border-[#1E293B] bg-[#111620] p-5 lg:col-span-6">
          <div className="flex items-center justify-between">
            <h2 className="flex items-center gap-2 text-base font-semibold text-[#F1F5F9]">
              <Bell className="h-4 w-4 text-[#FF4D6D]" />
              Tripwire Drift Alerts
            </h2>
            <span className="font-mono text-xs tabular-nums text-[#94A3B8]">{alerts.length} recorded</span>
          </div>

          <div className="mt-4 space-y-3">
            {alerts.length === 0 ? (
              <p className="rounded-lg border border-[#1E293B] bg-[#0A0D12] p-4 text-xs text-[#64748B]">
                No Tripwire drift or certificate expiry alerts recorded yet.
              </p>
            ) : (
              alerts.map((a) => (
                <div key={a.id} className="rounded-lg border border-[#1E293B] bg-[#0A0D12] p-3.5 text-xs">
                  <div className="flex items-start justify-between gap-3">
                    <div>
                      <span className={a.severity === 'critical' ? 'font-semibold text-[#FF4D6D]' : 'font-semibold text-[#F59E0B]'}>
                        {a.title}
                      </span>
                      <p className="mt-1 leading-relaxed text-[#CBD5E1]">{a.message}</p>
                      <span className="mt-1.5 block font-mono text-[11px] text-[#64748B]">
                        {a.createdAt.replace('T', ' ').slice(0, 19)} UTC
                      </span>
                    </div>
                    {!a.acknowledged ? (
                      <button
                        type="button"
                        onClick={() => onAckAlert(a.id)}
                        className="inline-flex min-h-[34px] shrink-0 items-center gap-1 rounded-md border border-[#1E293B] px-2.5 text-xs text-[#F1F5F9] hover:border-[#00F5D4]"
                      >
                        <Check className="h-3.5 w-3.5 text-[#00F5D4]" />
                        Ack
                      </button>
                    ) : (
                      <span className="shrink-0 text-[11px] text-[#64748B]">Acknowledged</span>
                    )}
                  </div>
                </div>
              ))
            )}
          </div>
        </div>

        {/* Feature 4: Webhooks to Discord / Slack / Telegram */}
        <div className="rounded-xl border border-[#1E293B] bg-[#111620] p-5 lg:col-span-6">
          <h2 className="text-base font-semibold text-[#F1F5F9]">Team Alert Webhooks (Discord · Slack · Telegram)</h2>
          <p className="mt-1 text-xs text-[#94A3B8]">
            Streams structured JSON Tripwire alerts whenever headers drop, files expose, or certificates near expiry.
          </p>

          <form onSubmit={handleAddHook} className="mt-4 space-y-3 border-b border-[#1E293B] pb-4">
            <div className="grid grid-cols-3 gap-2 rounded-lg border border-[#1E293B] bg-[#0A0D12] p-1">
              {(['discord', 'slack', 'telegram'] as const).map((p) => (
                <button
                  key={p}
                  type="button"
                  onClick={() => setProvider(p)}
                  className={`min-h-[36px] rounded-md text-xs font-medium capitalize transition-colors ${
                    provider === p ? 'bg-[#161D2A] text-[#00F5D4]' : 'text-[#94A3B8] hover:text-[#F1F5F9]'
                  }`}
                >
                  {p}
                </button>
              ))}
            </div>

            <div className="grid gap-2.5 sm:grid-cols-2">
              <input
                type="text"
                value={label}
                onChange={(e) => setLabel(e.target.value)}
                placeholder="Channel label (e.g. #sec-alerts)"
                className="h-10 rounded-lg border border-[#1E293B] bg-[#0A0D12] px-3 text-xs text-[#F1F5F9] placeholder-[#64748B] focus:border-[#00F5D4] focus:outline-none"
              />
              {provider === 'telegram' && (
                <input
                  type="text"
                  value={chatId}
                  onChange={(e) => setChatId(e.target.value)}
                  placeholder="Telegram Chat ID"
                  className="h-10 rounded-lg border border-[#1E293B] bg-[#0A0D12] px-3 font-mono text-xs text-[#F1F5F9] placeholder-[#64748B] focus:border-[#00F5D4] focus:outline-none"
                />
              )}
            </div>

            <div className="flex gap-2">
              <input
                type="url"
                required
                value={targetUrl}
                onChange={(e) => setTargetUrl(e.target.value)}
                placeholder={
                  provider === 'telegram'
                    ? 'https://api.telegram.org/bot<TOKEN>/sendMessage'
                    : `https://hooks.${provider}.com/...`
                }
                className="h-10 flex-1 rounded-lg border border-[#1E293B] bg-[#0A0D12] px-3 font-mono text-xs text-[#F1F5F9] placeholder-[#64748B] focus:border-[#00F5D4] focus:outline-none"
              />
              <button
                type="submit"
                disabled={tier === 'free'}
                className="inline-flex h-10 shrink-0 items-center gap-1.5 rounded-lg bg-[#00F5D4] px-4 text-xs font-semibold text-[#0A0D12] hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-40 whitespace-nowrap"
              >
                <Plus className="h-3.5 w-3.5" />
                {tier === 'free' ? 'Pro Only' : 'Add'}
              </button>
            </div>
          </form>

          {hookFeedback && <p className="mt-3 text-xs text-[#00F5D4]">{hookFeedback}</p>}

          <div className="mt-4 space-y-2.5">
            {webhooks.length === 0 ? (
              <p className="text-xs text-[#64748B]">No webhooks configured for {domain.domain}.</p>
            ) : (
              webhooks.map((wh) => (
                <div key={wh.id} className="flex items-center justify-between gap-3 rounded-lg border border-[#1E293B] bg-[#0A0D12] px-3.5 py-2.5 text-xs">
                  <div className="min-w-0">
                    <span className="font-medium text-[#F1F5F9]">
                      {wh.label} · <span className="uppercase text-[#8B5CF6]">{wh.provider}</span>
                    </span>
                    <p className="truncate font-mono text-[11px] text-[#64748B]">{wh.targetUrl}</p>
                  </div>
                  <div className="flex shrink-0 items-center gap-2">
                    <button
                      type="button"
                      onClick={() => handleTest(wh.id)}
                      className="inline-flex min-h-[34px] items-center gap-1 rounded-md border border-[#1E293B] px-2.5 text-xs text-[#00F5D4] hover:border-[#00F5D4]"
                    >
                      <Send className="h-3 w-3" />
                      Test
                    </button>
                    <button
                      type="button"
                      onClick={() => onDeleteWebhook(wh.id)}
                      aria-label="Remove webhook"
                      className="flex h-8 w-8 items-center justify-center rounded-md text-[#94A3B8] hover:text-[#FF4D6D]"
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                </div>
              ))
            )}
          </div>
        </div>
      </section>
    </div>
  );
}
