import { afterAll, beforeAll, beforeEach, describe, expect, test } from 'vitest';
import { startTestApp, type TestApp } from '../helpers/testApp.ts';

describe('in-app settings', () => {
  let app: TestApp;
  let settings: typeof import('../../src/services/settings.service.ts');
  let jobs: typeof import('../../src/jobs/index.ts');

  beforeAll(async () => {
    app = await startTestApp('settings');
    settings = await import('../../src/services/settings.service.ts');
    jobs = await import('../../src/jobs/index.ts');
  });
  afterAll(async () => {
    await settings.stopSettingsSync();
    await app.close();
  });
  beforeEach(async () => {
    await app.reset();
    await settings.loadSettings();
  });

  const byKey = (list: Array<{ key: string; value: unknown }>) => Object.fromEntries(list.map((s) => [s.key, s]));

  test('lists every setting with its value, default and source; administrators only', async () => {
    const res = await app.request('GET', '/api/v1/settings');
    const list = byKey(res.json.data);
    expect(list['retention.humanDays']).toMatchObject({
      value: 365,
      default: 365,
      source: 'default',
      group: 'maintenance',
    });
    // The test environment sets HIPE_LOG_LEVEL: the setting is locked.
    expect(list['observability.logLevel']).toMatchObject({ value: 'silent', source: 'env', env: 'HIPE_LOG_LEVEL' });

    const { token } = await app.credential(['ips:read', 'ips:write']);
    expect((await app.request('GET', '/api/v1/settings', { key: token })).status).toBe(403);
  });

  test('saves valid values, audits them, and resets with null', async () => {
    const res = await app.request('PUT', '/api/v1/settings', {
      body: { values: { 'retention.humanDays': 30, 'performance.lookupCacheTtlSeconds': 5 } },
    });
    expect(res.status).toBe(200);
    expect(byKey(res.json.data)['retention.humanDays']).toMatchObject({
      value: 30,
      source: 'saved',
      updatedBy: 'root',
    });
    expect(settings.getSetting('performance.lookupCacheTtlSeconds')).toBe(5);

    const reset = await app.request('PUT', '/api/v1/settings', { body: { values: { 'retention.humanDays': null } } });
    expect(byKey(reset.json.data)['retention.humanDays']).toMatchObject({ value: 365, source: 'default' });

    const { AuditEventModel } = await import('../../src/models/auditEvent.model.ts');
    const audit = await AuditEventModel.find({ action: 'settings.update' }).sort({ createdAt: 1 }).lean();
    expect(audit.map((a) => a.fields)).toEqual([
      ['retention.humanDays', 'performance.lookupCacheTtlSeconds'],
      ['retention.humanDays'],
    ]);
  });

  test('all or nothing: an invalid value, an unknown key or an invalid cron refuses the whole change', async () => {
    const res = await app.request('PUT', '/api/v1/settings', {
      body: {
        values: {
          'retention.humanDays': 30,
          'retention.auditDays': -1,
          'nope.key': 1,
          'jobs.supernetSchedule': '61 * * * *',
        },
      },
    });
    expect(res.status).toBe(400);
    expect(res.json.errors.map((e: { path: string }) => e.path).sort()).toEqual([
      'jobs.supernetSchedule',
      'nope.key',
      'retention.auditDays',
    ]);
    expect(settings.getSetting('retention.humanDays')).toBe(365);
  });

  test('a setting forced by the environment cannot be changed here', async () => {
    const res = await app.request('PUT', '/api/v1/settings', {
      body: { values: { 'observability.logLevel': 'debug' } },
    });
    expect(res.json).toMatchObject({ code: 'settings.locked_by_env', key: 'observability.logLevel' });
  });

  test('allowed private hosts are checked and normalised', async () => {
    const put = (hosts: string[]) =>
      app.request('PUT', '/api/v1/settings', { body: { values: { 'network.allowedPrivateHosts': hosts } } });
    expect((await put(['not a host!'])).status).toBe(400);
    expect((await put(['0.0.0.0/0'])).json.errors[0].message).toMatch(/too broad/);
    const ok = await put(['CrowdSec.LAN', 'crowdsec.lan', '192.168.10.0/24']);
    expect(byKey(ok.json.data)['network.allowedPrivateHosts'].value).toEqual(['crowdsec.lan', '192.168.10.0/24']);
  });

  test('a schedule change reschedules the job at once', async () => {
    const stop = jobs.followScheduleSettings();
    try {
      await app.request('PUT', '/api/v1/settings', { body: { values: { 'jobs.supernetSchedule': '30 2 * * *' } } });
      expect(jobs.scheduler.jobs().find((j) => j.name === 'supernet')?.schedule).toBe('30 2 * * *');
      await app.request('PUT', '/api/v1/settings', { body: { values: { 'jobs.supernetSchedule': '' } } });
      expect(jobs.scheduler.jobs().find((j) => j.name === 'supernet')?.schedule).toBe('');
    } finally {
      stop();
    }
  });

  test('another replica picks up a change through Redis', async () => {
    await settings.startSettingsSync();
    const { AppSettingModel } = await import('../../src/models/appSetting.model.ts');
    // Another replica saved a value and announced it.
    await AppSettingModel.create({ key: 'retention.auditDays', value: 42, updatedBy: 'other-replica' });
    const { default: redis } = await import('../../src/config/redis.ts');
    await redis.publish('hipe:settings', JSON.stringify(['retention.auditDays']));
    await expect.poll(() => settings.getSetting('retention.auditDays'), { timeout: 2000 }).toBe(42);
  });

  test('export lists only the saved values; import applies them, skipping what the environment forces', async () => {
    await app.request('PUT', '/api/v1/settings', { body: { values: { 'retention.humanDays': 30 } } });
    const exported = await app.request('GET', '/api/v1/settings/export');
    expect(exported.headers.get('content-disposition')).toContain('hipe-settings.json');
    expect(exported.json).toMatchObject({ format: 'hipe-settings', version: 1, values: { 'retention.humanDays': 30 } });
    expect(Object.keys(exported.json.values)).toEqual(['retention.humanDays']);

    await app.request('PUT', '/api/v1/settings', { body: { values: { 'retention.humanDays': null } } });
    const body = { ...exported.json, values: { ...exported.json.values, 'observability.logLevel': 'debug' } };
    const imported = await app.request('POST', '/api/v1/settings/import', { body });
    expect(imported.json.data).toEqual({ applied: ['retention.humanDays'], skipped: ['observability.logLevel'] });
    expect(settings.getSetting('retention.humanDays')).toBe(30);

    const bad = await app.request('POST', '/api/v1/settings/import', {
      body: { ...exported.json, values: { 'retention.humanDays': 'many' } },
    });
    expect(bad.status).toBe(400);
  });
});
