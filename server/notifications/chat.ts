import { isIP } from 'node:net';
import { setTimeout as sleep } from 'node:timers/promises';
import {
  chatDefaults, chatSample, chatSecret, chatStatus, discordFieldKeys, discordFields, discordMentions,
  mentionKeys, validateChatConfig, type ChatType,
} from '../../shared/chat-notifications';
import type { NotificationChannel } from '../../shared/contracts';
import { isUnspecifiedAddress } from '../../shared/source';
import { createTranslator, type Translator } from '../i18n';
import type { NotificationProvider, NotificationProviderContext, NotificationProviderPayload } from './providers';

type Config = NotificationChannel['config'];

function clip(text: string, limit: number) {
  return text.length <= limit ? text : text.slice(0, limit - 1).replace(/[\uD800-\uDBFF]$/, '') + '…';
}

function plain(text: string) {
  // Alert values can include untrusted Markdown or Discord formatting.
  return text.replace(/([\\*_~`>|[\]()<#])/g, '\\$1').replaceAll('@', '@\u200b');
}

function instanceName(metadata: Config) {
  return Array.isArray(metadata.instance_names)
    ? metadata.instance_names.join(', ')
    : String(metadata.instance_name || metadata.instance_id || '');
}

function discordBody(config: Config, payload: NotificationProviderPayload, t: Translator) {
  const { title, message, sent_at, severity, metadata } = payload;
  const status = chatStatus(severity, metadata, t);
  const fields: { name: string; value: string; inline: boolean }[] = [];
  const instance = instanceName(metadata);
  if (instance) fields.push({ name: t('tableColumns.instance'), value: clip(plain(instance), 240), inline: true });

  const hidden = Array.isArray(config.hiddenFields) ? config.hiddenFields : [];
  const links: string[] = [];
  for (const key of discordFields) {
    const raw = metadata[key];
    if (hidden.includes(key) || raw == null || raw === '' || raw === '—') continue;
    const value = String(raw);
    if (key === 'source' || key === 'value') {
      if (isUnspecifiedAddress(value)) continue;
      if (isIP(value) && !value.includes('%')) {
        const ip = encodeURIComponent(value);
        links.push(`[CrowdSec Intelligence](https://app.crowdsec.net/cti/${ip})`,
          `[AbuseIPDB](https://www.abuseipdb.com/check/${ip})`,
          `[VirusTotal](https://www.virustotal.com/gui/ip-address/${ip})`);
      }
    }
    const time = key === 'stop_at' ? Math.floor(Date.parse(value) / 1000) : NaN;
    fields.push({
      name: t(discordFieldKeys[key]),
      value: Number.isFinite(time) ? `<t:${time}:f> (<t:${time}:R>)` : clip(plain(value), 240),
      inline: true,
    });
  }
  if (typeof metadata.cve_id === 'string' && /^CVE-\d{4}-\d+$/i.test(metadata.cve_id)) {
    links.push(`[NVD](https://nvd.nist.gov/vuln/detail/${metadata.cve_id})`);
  }

  const tags = metadata.kind === 'test' ? [] : discordMentions(String(config[mentionKeys[severity]] || ''));
  const users = tags.filter(tag => tag.startsWith('<@') && !tag.startsWith('<@&')).map(tag => tag.slice(2, -1));
  const roles = tags.filter(tag => tag.startsWith('<@&')).map(tag => tag.slice(3, -1));
  const structured = metadata.event_type || payload.rule_type === 'ip-ban';
  const description = [structured ? '' : clip(plain(message), 1800), links.join(' · ')].filter(Boolean).join('\n\n');
  return {
    username: config.username || undefined,
    avatar_url: config.avatarUrl || undefined,
    content: tags.join(' ') || undefined,
    allowed_mentions: { parse: tags.some(tag => tag.startsWith('@')) ? ['everyone'] : [], users, roles },
    embeds: [{
      color: status.color,
      author: config.author ? { name: config.author } : undefined,
      title: clip(`${status.label} · ${plain(title)}`, 256),
      url: config.dashboardUrl || undefined,
      description: description || undefined,
      fields,
      footer: { text: clip(String(config.footer || payload.app_name), 512) },
      timestamp: sent_at,
    }],
  };
}

function telegramBody(config: Config, payload: NotificationProviderPayload, t: Translator) {
  const { severity, title, message, metadata } = payload;
  const { label } = chatStatus(severity, metadata, t);
  const instance = instanceName(metadata);
  const lines = [label, title];
  if (instance && !title.includes(`[${instance}]`)) lines.push(`${t('tableColumns.instance')}: ${instance}`);
  lines.push(message);
  if (payload.rule_type === 'test') lines.push(`${metadata.value} · ${metadata.scenario} · ${metadata.stop_at}`);
  return {
    chat_id: config.chatId,
    message_thread_id: config.messageThreadId ? Number(config.messageThreadId) : undefined,
    text: clip(lines.join('\n'), 4096),
    link_preview_options: { is_disabled: true },
  };
}

async function postChat(type: ChatType, url: string, body: unknown, context: NotificationProviderContext) {
  const service = type === 'discord' ? 'Discord' : 'Telegram';
  for (let attempt = 0; ; attempt++) {
    let response: Response;
    let data: { ok?: boolean; id?: string; retry_after?: number; parameters?: { retry_after?: number } } | null;
    try {
      // Both URLs contain credentials. Never follow redirects or propagate raw fetch errors or responses.
      await context.assertUrlAllowed(url, service);
      response = await context.fetchImpl(url, {
        method: 'POST', redirect: 'manual', signal: AbortSignal.timeout(10_000),
        headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
      });
      data = await response.json().catch(() => null);
    } catch {
      throw new Error(`${service} request failed`);
    }
    if (response.ok && (type === 'telegram' ? data?.ok === true : Boolean(data?.id))) return;
    if (response.status === 429 && attempt === 0) {
      const seconds = Number(data?.parameters?.retry_after ?? data?.retry_after ?? response.headers.get('Retry-After'));
      // Do not block unrelated rule deliveries for long cooldowns or retry early.
      if (seconds > 0 && seconds <= 10) {
        await sleep(Math.ceil(seconds * 1000));
        continue;
      }
    }
    throw new Error(`${service} rejected the notification (HTTP ${response.status})`);
  }
}

export function chatProvider(type: ChatType, sentinel: string): NotificationProvider {
  const secret = chatSecret(type);
  return {
    type,
    secretFields: [secret],
    getDefaultConfig: () => chatDefaults(type),
    normalizeConfig(raw, existing = {}) {
      const config: Config = chatDefaults(type);
      for (const key of Object.keys(config)) {
        const value = raw?.[key] ?? existing[key];
        if (key === 'hiddenFields') {
          config[key] = discordFields.filter(field => Array.isArray(value) && value.includes(field));
        } else if ((key === 'messageThreadId' || key === 'chatId') && typeof value === 'number' && Number.isSafeInteger(value)) {
          config[key] = String(value);
        } else if (typeof value === 'string') {
          config[key] = value.trim();
        }
      }
      if (!config[secret] || config[secret] === sentinel) config[secret] = existing[secret] || '';
      return config;
    },
    maskConfig: config => ({ ...config, [secret]: config[secret] ? sentinel : '' }),
    getConfiguredSecrets: config => config[secret] ? [secret] : [],
    validateConfig: config => validateChatConfig(type, config),
    async send(channel, payload, context) {
      const config = this.normalizeConfig(channel.config);
      const error = this.validateConfig(config);
      if (error) throw new Error(error);
      const t = context.t || createTranslator('en');
      const event = payload.rule_type === 'test'
        ? { ...payload, title: t('pages.notifications.ruleTypes.ipBan'), metadata: { ...chatSample(payload.sent_at), ...payload.metadata, kind: 'test' } }
        : payload;
      if (type === 'discord') {
        await postChat(type, `${config.discordWebhookUrl}?wait=true`, discordBody(config, event, t), context);
      } else {
        await postChat(type, `https://api.telegram.org/bot${config.telegramBotToken}/sendMessage`, telegramBody(config, event, t), context);
      }
    },
  };
}
