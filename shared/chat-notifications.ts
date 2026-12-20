import type { AlertMetaValue, NotificationSeverity } from './contracts';

export type ChatType = 'discord' | 'telegram';
const discordDefaults = {
  discordWebhookUrl: '', username: '', avatarUrl: '', author: '', footer: '', dashboardUrl: '',
  mentionsInfo: '', mentionsWarning: '', mentionsCritical: '', hiddenFields: [] as string[],
};
const telegramDefaults = { telegramBotToken: '', chatId: '', messageThreadId: '' };
export const severityKeys = {
  info: 'pages.notifications.severityInfo',
  warning: 'pages.notifications.severityWarning',
  critical: 'pages.notifications.severityCritical',
};
export const mentionKeys = {
  info: 'mentionsInfo', warning: 'mentionsWarning', critical: 'mentionsCritical',
} as const;
export const discordFieldKeys = {
  source: 'pages.notifications.chatSource',
  scenario: 'tableColumns.scenario',
  machine: 'tableColumns.machine',
  events_count: 'pages.notifications.chatEvents',
  value: 'tableColumns.value',
  type: 'tableColumns.action',
  country: 'tableColumns.country',
  stop_at: 'tableColumns.expiration',
};
export type DiscordField = keyof typeof discordFieldKeys;
export const discordFields = Object.keys(discordFieldKeys) as DiscordField[];

export function chatDefaults(type: ChatType) {
  return type === 'discord' ? { ...discordDefaults } : { ...telegramDefaults };
}

export function chatSecret(type: ChatType) {
  return type === 'discord' ? 'discordWebhookUrl' : 'telegramBotToken';
}

export function discordMentions(input: string) {
  return [...new Set(input.split(/[\s,]+/).filter(Boolean))];
}

function validHttpsUrl(input: string): boolean {
  try {
    const url = new URL(input);
    return url.protocol === 'https:' && !url.username && !url.password;
  } catch {
    return false;
  }
}

export function validateChatConfig(type: ChatType, config: Record<string, AlertMetaValue>, stored = false): string | null {
  const field = (name: string) => typeof config[name] === 'string' ? config[name].trim() : '';
  const token = field(chatSecret(type));
  if (type === 'telegram') {
    if (!stored && !/^[1-9]\d*:[\w-]+$/.test(token)) return 'Invalid Telegram bot token';
    if (!/^(?:-?[1-9]\d{0,15}|@[a-zA-Z][a-zA-Z0-9_]{3,31})$/.test(field('chatId'))) return 'Invalid Telegram chat ID';
    const thread = field('messageThreadId');
    if (thread && (!/^[1-9]\d*$/.test(thread) || !Number.isSafeInteger(Number(thread)))) return 'Invalid Telegram topic ID';
    return null;
  }

  if (!stored && !/^https:\/\/discord\.com\/api\/(?:v\d+\/)?webhooks\/\d+\/[\w-][\w.-]*$/.test(token)) {
    return 'Invalid Discord webhook URL';
  }
  if (field('username').length > 80 || field('author').length > 256 || field('footer').length > 512) {
    return 'Discord username, author or footer is too long';
  }
  for (const key of ['avatarUrl', 'dashboardUrl']) {
    const value = field(key);
    if (value && (!validHttpsUrl(value) || value.length > 1000)) return 'Use a valid HTTPS URL for the Discord avatar and dashboard';
  }
  for (const key of Object.values(mentionKeys)) {
    const tags = discordMentions(field(key));
    if (tags.length > 100 || tags.join(' ').length > 2000 || tags.some(tag => !/^(?:@everyone|@here|<@&?\d{1,20}>)$/.test(tag))) {
      return 'Use @everyone, @here, <@userID> or <@&roleID> for Discord mentions';
    }
  }
  return null;
}

export function chatSample(sentAt: string) {
  return {
    instance_name: 'example-lapi', value: '192.0.2.1', type: 'ban', country: 'PT',
    scenario: 'crowdsecurity/ssh-bf', stop_at: new Date(Date.parse(sentAt) + 3600000).toISOString(),
  };
}

export function chatStatus(severity: NotificationSeverity, metadata: Record<string, AlertMetaValue>, t: (key: string) => string) {
  const labels = [t(severityKeys[severity])];
  if (metadata.kind === 'test') labels.unshift(t('server.notifications.test.ruleName'));
  if (metadata.simulated === true) labels.unshift(t('pages.dashboard.simulation'));
  if (metadata.recovered_at) labels.unshift(t('pages.notifications.chatRecovered'));
  const color = metadata.recovered_at ? 0x16a34a : { info: 0x2563eb, warning: 0xd97706, critical: 0xdc2626 }[severity];
  return { label: labels.join(' · '), color };
}
