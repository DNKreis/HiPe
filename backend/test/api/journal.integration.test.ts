import { afterAll, beforeAll, beforeEach, describe, expect, test } from 'vitest';
import { startTestApp, type TestApp } from '../helpers/testApp.ts';

describe('job reports and retention', () => {
  let app: TestApp;

  beforeAll(async () => {
    app = await startTestApp('journal');
  });
  afterAll(async () => {
    await app.close();
  });
  beforeEach(async () => {
    await app.reset();
    const { loadSettings } = await import('../../src/services/settings.service.ts');
    await loadSettings();
  });

  test('each run leaves a report, listed without its lines and read with them', async () => {
    for (const ip of ['192.0.2.0', '192.0.2.1']) {
      await app.request('POST', '/api/v1/ips', { body: { value: ip, list: 'blacklist', source: 'script' } });
    }
    const run = await app.request('POST', '/api/v1/maintenance/supernet');
    expect(run.json.data).toMatchObject({ mergesApplied: 1 });
    expect(run.json.data.log).toBeUndefined(); // the lines stay in the report

    const list = await app.request('GET', '/api/v1/job-reports?job=supernet');
    expect(list.json.pagination.total).toBe(1);
    const [report] = list.json.data;
    expect(report).toMatchObject({ job: 'supernet', trigger: 'manual', actor: 'root', ok: true });
    expect(report.summary).toMatchObject({ mergesApplied: 1, entriesRemoved: 2 });
    expect(report.lines).toBeUndefined();

    const detail = await app.request('GET', `/api/v1/job-reports/${report._id}`);
    expect(detail.json.data.lines.some((l: string) => l.includes('OK 192.0.2.0/31'))).toBe(true);
    expect((await app.request('GET', '/api/v1/job-reports/5f0000000000000000000000')).json.code).toBe(
      'job_report.not_found'
    );
  });

  test('the purge deletes what is older than each retention period; 0 keeps forever', async () => {
    const { HistoryEntryModel } = await import('../../src/models/history.model.ts');
    const { AuditEventModel } = await import('../../src/models/auditEvent.model.ts');
    const { JobReportModel } = await import('../../src/models/jobReport.model.ts');
    const daysAgo = (days: number) => new Date(Date.now() - days * 86_400_000);
    const line = (actorKind: string | null, days: number) => ({
      ipEntryId: 'x',
      cidr: '192.0.2.1/32',
      action: 'create',
      changes: {},
      performedBy: 'someone',
      actorKind,
      createdAt: daysAgo(days),
    });
    await HistoryEntryModel.collection.insertMany([
      line('user', 400), // human, too old
      line(null, 400), // written before actor kinds: counted as human
      line('user', 10),
      line('connector', 100), // automated, too old
      line('job', 10),
    ]);
    await AuditEventModel.collection.insertMany([
      { action: 'a', actor: 'root', targetType: 't', createdAt: daysAgo(400) },
      { action: 'b', actor: 'root', targetType: 't', createdAt: daysAgo(1) },
    ]);
    await JobReportModel.collection.insertOne({
      job: 'supernet',
      trigger: 'schedule',
      actor: 'supernet-job',
      startedAt: daysAgo(100),
      finishedAt: daysAgo(100),
      ok: true,
      summary: {},
      lines: [],
    });
    // Audit kept forever.
    await app.request('PUT', '/api/v1/settings', { body: { values: { 'retention.auditDays': 0 } } });

    const res = await app.request('POST', '/api/v1/maintenance/retention');
    expect(res.json.data).toEqual({
      humanHistory: 2,
      automatedHistory: 1,
      audit: 0,
      jobReports: 1,
      forwardAuthDenials: 0,
    });
    expect(await HistoryEntryModel.countDocuments()).toBe(2);
    // The purge run itself left a report (and the settings change an audit event).
    expect((await app.request('GET', '/api/v1/job-reports?job=retention')).json.data[0]).toMatchObject({
      ok: true,
      summary: { humanHistory: 2 },
    });
  });

  test('the audit journal lists events newest first, filtered by action prefix and actor', async () => {
    await app.credential(['lookup'], 'first');
    await app.request('PUT', '/api/v1/settings', { body: { values: { 'retention.humanDays': 100 } } });
    const all = await app.request('GET', '/api/v1/audit');
    expect(all.json.data.map((e: { action: string }) => e.action)).toEqual(['settings.update', 'credential.create']);
    expect(all.json.data[0]).toMatchObject({ actor: 'root', fields: ['retention.humanDays'] });

    const credentials = await app.request('GET', '/api/v1/audit?action=credential.');
    expect(credentials.json.data).toHaveLength(1);
    expect((await app.request('GET', '/api/v1/audit?actor=nobody')).json.pagination.total).toBe(0);
    const { token } = await app.credential(['ips:read']);
    expect((await app.request('GET', '/api/v1/audit', { key: token })).status).toBe(403);
  });
});
