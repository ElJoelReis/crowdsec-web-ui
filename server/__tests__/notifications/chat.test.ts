import { describe, expect, test, vi } from 'vitest';
import { getNotificationProvider } from '../../notifications/providers';
import { createAlert, createDecision, createService, insertAlert, insertDecision } from './harness';

const webhook = 'https://discord.com/api/webhooks/123456789/fake-token';
const botToken = '123456:fake-token';
const discord = { discordWebhookUrl: webhook };
const telegram = { telegramBotToken: botToken, chatId: '-100123456789', messageThreadId: '23' };
const destinations = [
  { type: 'telegram', config: telegram, secret: 'telegramBotToken', url: `https://api.telegram.org/bot${botToken}/sendMessage` },
  { type: 'discord', config: discord, secret: 'discordWebhookUrl', url: `${webhook}?wait=true` },
] as const;

describe('chat notification destinations', () => {
  test.each(destinations)('encrypts, masks, retains and tests $type credentials', async ({ type, config, secret, url }) => {
    const fetchImpl = vi.fn(async (_url: string | URL | Request, _init?: RequestInit) =>
      Response.json(type === 'telegram' ? { ok: true } : { id: '1' }));
    const { service, database } = createService({ secretKey: 'test', fetchImpl });
    const channel = await service.createChannel({ name: 'Chat', type, enabled: true, config });
    expect(channel.config[secret]).toBe('(stored)');
    expect(channel.configured_secrets).toEqual([secret]);
    const stored = database.getNotificationChannelById(channel.id)?.config_json;
    expect(stored).toMatch(/^enc:v1:/);
    expect(stored).not.toContain('fake-token');
    await service.updateChannel(channel.id, { ...channel, name: 'Ops' });
    const result = await service.testChannel(channel.id);
    expect(result.delivery.status).toBe('delivered');
    expect(fetchImpl).toHaveBeenCalledWith(url, expect.objectContaining({ method: 'POST', redirect: 'manual' }));
    const body = JSON.parse(String(fetchImpl.mock.calls[0][1]?.body));
    expect(JSON.stringify(body)).not.toContain('fake-token');
    if (type === 'telegram') {
      expect(body).toMatchObject({
        chat_id: telegram.chatId, message_thread_id: 23, text: expect.stringContaining('192.0.2.1'),
        link_preview_options: { is_disabled: true },
      });
      expect(body.parse_mode).toBeUndefined();
    } else {
      expect(body.content).toBeUndefined();
      expect(body.allowed_mentions).toEqual({ parse: [], users: [], roles: [] });
      expect(body.embeds[0].fields).toContainEqual(expect.objectContaining({ value: '192.0.2.1' }));
    }
    database.close();
  });

  test('sends a structured IP ban, restricts mentions by severity and never pings on test', async () => {
    const messages: string[] = [];
    const { service, database } = createService({
      secretKey: 'test',
      fetchImpl: async (_, init) => {
        messages.push(String(init?.body));
        return Response.json({ id: '123' });
      },
      instances: [{ id: 'default', name: 'Edge' }],
    });
    const channel = await service.createChannel({
      type: 'discord', name: 'Ops', enabled: true, config: {
        ...discord, mentionsInfo: '@everyone', mentionsCritical: '@here <@123> <@&456>',
        username: 'Guard', author: 'SOC', footer: 'Production', hiddenFields: ['scenario'],
        dashboardUrl: 'https://ui.example.org/',
      },
    });
    const rule = await service.createRule({
      name: 'Bans', type: 'ip-ban', severity: 'critical', enabled: true,
      channel_ids: [channel.id], config: { window_minutes: 60 },
    });
    await service.testChannel(channel.id);
    await service.testRule(rule.id);
    for (const testMessage of messages) {
      expect(JSON.parse(testMessage).content).toBeUndefined();
      expect(testMessage).toContain('Test notification');
    }
    insertDecision(database, createDecision('42', '2026-03-28T11:55:00.000Z', { scenario: '@everyone' }));
    await service.evaluateRules(new Date('2026-03-28T12:00:00Z'));
    expect(messages).toHaveLength(3);
    const body = JSON.parse(messages[2]);
    expect(body).toMatchObject({
      username: 'Guard', content: '@here <@123> <@&456>',
      allowed_mentions: { parse: ['everyone'], users: ['123'], roles: ['456'] },
    });
    expect(messages[2]).not.toContain('@everyone');
    expect(body.embeds[0]).toMatchObject({
      title: expect.stringContaining('Critical'), url: 'https://ui.example.org/',
      author: { name: 'SOC' }, footer: { text: 'Production' },
      description: expect.stringContaining('https://www.abuseipdb.com/check/1.2.3.4'),
    });
    expect(body.embeds[0].fields).toEqual(expect.arrayContaining([
      expect.objectContaining({ value: 'Edge' }),
      expect.objectContaining({ value: expect.stringMatching(/^<t:\d+:f> \(<t:\d+:R>\)$/) }),
    ]));
    database.close();
  });

  test('marks simulated alerts on both platforms and bounds untrusted data', async () => {
    const messages = new Map<string, string>();
    const { service, database } = createService({
      secretKey: 'test',
      fetchImpl: async (url, init) => {
        messages.set(new URL(String(url)).hostname, String(init?.body));
        return Response.json({ ok: true, id: '123' });
      },
    });
    const channels = await Promise.all(destinations.map(({ type, config }) =>
      service.createChannel({ type, name: type, enabled: true, config })));
    await service.createRule({
      name: 'SSH', type: 'new-alert-decision', enabled: true, severity: 'warning',
      channel_ids: channels.map(channel => channel.id),
      config: { window_minutes: 60, event_type: 'alert', filters: { include_simulated: true } },
    });
    insertAlert(database, createAlert(22, '2026-03-28T11:50:00Z', {
      simulated: true, scenario: '@everyone ' + 'x'.repeat(5000), machine_id: 'edge-1',
    }));
    await service.evaluateRules(new Date('2026-03-28T12:00:00Z'));
    const telegramBody = JSON.parse(messages.get('api.telegram.org')!);
    expect(telegramBody.text).toContain('Simulation');
    expect(telegramBody.text.length).toBeLessThanOrEqual(4096);
    const discordBody = JSON.parse(messages.get('discord.com')!);
    expect(discordBody.content).toBeUndefined();
    expect(discordBody.allowed_mentions.parse).toEqual([]);
    expect(discordBody.embeds[0].title).toContain('Simulation');
    expect(discordBody.embeds[0].fields).toContainEqual(expect.objectContaining({ value: 'edge-1' }));
    expect(discordBody.embeds[0].fields.every((field: { value: string }) => field.value.length <= 1024)).toBe(true);
    database.close();
  });

  test.each(destinations)('honors $type retry delays once and keeps credentials out of failures', async ({ type, config }) => {
    const retry = type === 'telegram' ? { parameters: { retry_after: 0.001 } } : { retry_after: 0.001 };
    const fetchImpl = vi.fn()
      .mockResolvedValueOnce(Response.json(retry, { status: 429 }))
      .mockResolvedValueOnce(Response.json({ ok: true, id: 'ok' }))
      .mockResolvedValueOnce(Response.json({ ok: false, description: botToken }))
      .mockResolvedValueOnce(new Response(null, { status: 307, headers: { Location: 'https://other.example' } }))
      .mockRejectedValueOnce(new Error(webhook));
    const { service, database } = createService({ secretKey: 'test', fetchImpl, debugPayloads: true });
    const channel = await service.createChannel({ type, name: 'Ops', enabled: true, config });
    await service.testChannel(channel.id);
    expect(fetchImpl).toHaveBeenCalledTimes(2);
    const log = vi.spyOn(console, 'warn').mockImplementation(() => {});
    try {
      await expect(service.testChannel(channel.id)).rejects.toThrow('rejected the notification');
      await expect(service.testChannel(channel.id)).rejects.toThrow('HTTP 307');
      await expect(service.testChannel(channel.id)).rejects.toThrow('request failed');
      expect(fetchImpl).toHaveBeenCalledTimes(5);
      expect(log).toHaveBeenCalledTimes(3);
      expect(JSON.stringify(log.mock.calls)).not.toContain('fake-token');
    } finally {
      log.mockRestore();
      database.close();
    }
  });

  test('rejects invalid endpoints, tokens, topics and mentions before delivery', () => {
    const d = getNotificationProvider('discord');
    const tg = getNotificationProvider('telegram');
    expect(d.validateConfig({ discordWebhookUrl: webhook.replace('discord.com', 'discord.com.example') })).toBeTruthy();
    expect(d.validateConfig({ ...discord, mentionsCritical: 'anything' })).toBeTruthy();
    expect(d.validateConfig({ ...discord, dashboardUrl: 'javascript:alert(1)' })).toBeTruthy();
    expect(tg.validateConfig({ ...telegram, telegramBotToken: 'invalid/token' })).toBeTruthy();
    expect(tg.validateConfig({ ...telegram, messageThreadId: '-42' })).toBeTruthy();
    expect(tg.validateConfig({ ...telegram, chatId: '@ops_channel', messageThreadId: '' })).toBeNull();
  });
});
