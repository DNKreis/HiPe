import { afterAll, beforeAll, beforeEach, describe, expect, test } from 'vitest';
import { startTestApp, type TestApp } from '../helpers/testApp.ts';

describe('audit journal of administrative actions', () => {
  let app: TestApp;
  let AuditEventModel: typeof import('../../src/models/auditEvent.model.ts').AuditEventModel;

  beforeAll(async () => {
    app = await startTestApp('audit');
    ({ AuditEventModel } = await import('../../src/models/auditEvent.model.ts'));
  });
  afterAll(async () => {
    await app.close();
  });
  beforeEach(async () => {
    await app.reset();
  });

  async function journal() {
    const events = await AuditEventModel.find().sort({ createdAt: 1, _id: 1 }).lean();
    return events.map((e) => ({ action: e.action, actor: e.actor, actorKind: e.actorKind, targetName: e.targetName }));
  }

  test('API credential creation and revocation', async () => {
    const { id, token } = await app.credential(['metrics:scrape'], 'prometheus');
    await app.request('DELETE', `/api/v1/credentials/${id}`);
    expect(await journal()).toEqual([
      { action: 'credential.create', actor: 'root', actorKind: 'root', targetName: 'prometheus' },
      { action: 'credential.revoke', actor: 'root', actorKind: 'root', targetName: 'prometheus' },
    ]);
    // Never the token itself.
    const raw = JSON.stringify(await AuditEventModel.find().lean());
    expect(raw).not.toContain(token);
  });

  test('threat feed source management', async () => {
    const body = { name: 'feed-a', url: 'https://feeds.example.org/a.txt', format: 'plain', category: 'spam' };
    const created = await app.request('POST', '/api/v1/threat-feeds', { body });
    const id = created.json.data._id;
    await app.request('PUT', `/api/v1/threat-feeds/${id}`, { body: { category: 'botnet' } });
    await app.request('PATCH', '/api/v1/threat-feeds/bulk', { body: { ids: [id], active: false } });
    await app.request('DELETE', `/api/v1/threat-feeds/${id}`);
    expect((await journal()).map((e) => e.action)).toEqual([
      'threat_feed.create',
      'threat_feed.update',
      'threat_feed.disable',
      'threat_feed.delete',
    ]);
    const update = await AuditEventModel.findOne({ action: 'threat_feed.update' }).lean();
    expect(update?.fields).toEqual(['category']);
  });

  test('manual job triggers', async () => {
    await app.request('POST', '/api/v1/maintenance/supernet');
    expect(await journal()).toEqual([
      { action: 'maintenance.supernet.run', actor: 'root', actorKind: 'root', targetName: 'supernet' },
    ]);
  });
});
