import { db, listWebhooks } from './db.ts';
import type { TripwireAlert, WebhookConfig } from '../src/types/spiderweb.ts';

function validateWebhookUrl(urlStr: string): URL {
  const parsed = new URL(urlStr);
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new Error('Webhook URL must use HTTP or HTTPS');
  }
  const host = parsed.hostname.toLowerCase();
  if (host === 'localhost' || host === '127.0.0.1' || host === '::1') {
    throw new Error('Localhost webhook endpoints are blocked');
  }
  return parsed;
}

export async function sendWebhookPayload(
  webhook: WebhookConfig,
  alert: Pick<TripwireAlert, 'domain' | 'severity' | 'title' | 'message' | 'type' | 'createdAt'>
): Promise<{ ok: boolean; status: number; detail: string }> {
  try {
    const parsedUrl = validateWebhookUrl(webhook.targetUrl);
    const isCritical = alert.severity === 'critical';
    let payload: Record<string, unknown>;

    if (webhook.provider === 'discord') {
      payload = {
        username: 'Spider Web Tripwire',
        embeds: [
          {
            title: `[${alert.severity.toUpperCase()}] ${alert.title}`,
            description: alert.message,
            color: isCritical ? 0xff4d6d : 0x00f5d4,
            fields: [
              { name: 'Domain', value: alert.domain, inline: true },
              { name: 'Module', value: alert.type.replace('_', ' '), inline: true },
            ],
            timestamp: alert.createdAt,
          },
        ],
      };
    } else if (webhook.provider === 'slack') {
      payload = {
        text: `Spider Web Tripwire Alert for ${alert.domain}: ${alert.title}`,
        blocks: [
          {
            type: 'header',
            text: { type: 'plain_text', text: `${isCritical ? 'ALERT' : 'NOTICE'}: ${alert.title}` },
          },
          {
            type: 'section',
            text: {
              type: 'mrkdwn',
              text: `*Domain:* \`${alert.domain}\`\n*Severity:* ${alert.severity}\n*Detail:* ${alert.message}`,
            },
          },
        ],
      };
    } else {
      // Telegram sendMessage compatible payload
      const text = `Spider Web Tripwire [${alert.severity.toUpperCase()}]\nDomain: ${alert.domain}\n${alert.title}\n${alert.message}`;
      payload = {
        chat_id: webhook.telegramChatId || undefined,
        text,
      };
    }

    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 8000);
    const res = await fetch(parsedUrl.toString(), {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
      signal: controller.signal,
    });
    clearTimeout(timeout);

    db.prepare('UPDATE webhooks SET last_triggered_at = ? WHERE id = ?').run(new Date().toISOString(), webhook.id);
    return {
      ok: res.ok,
      status: res.status,
      detail: res.ok ? 'Delivered' : `HTTP ${res.status}`,
    };
  } catch (err) {
    return {
      ok: false,
      status: 0,
      detail: err instanceof Error ? err.message : 'Delivery failed',
    };
  }
}

export async function dispatchAlertsToWebhooks(domainId: string, alerts: TripwireAlert[]): Promise<void> {
  if (alerts.length === 0) return;
  const hooks = listWebhooks(domainId).filter((w) => w.enabled);
  if (hooks.length === 0) return;

  for (const hook of hooks) {
    for (const alert of alerts.slice(0, 3)) {
      await sendWebhookPayload(hook, alert);
    }
  }
}
