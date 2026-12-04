import mongoose from 'mongoose';
import { AppSettingModel } from '../models/appSetting.model.ts';
import { CredentialModel, type CredentialRecord } from '../models/credential.model.ts';
import type { Migration } from './index.ts';

// API keys (scope read / write) and the Prometheus token become API credentials with scopes. Their SHA-256 hashes
// are kept, so the tokens already given out keep working. Upserts keyed on the hash: safe to run again after a
// failure.
interface LegacyApiKey {
  name: string;
  scope: 'read' | 'write';
  keyPrefix: string;
  hashedKey: string;
  active: boolean;
  createdAt?: Date;
  lastUsedAt?: Date | null;
}

interface LegacyMetricsToken {
  hash: string;
  prefix: string;
  createdAt: string;
  createdBy: string;
}

export const unifiedCredentials: Migration = {
  id: '002-unified-credentials',
  async up() {
    const db = mongoose.connection.db;
    if (!db) throw new Error('No database connection');
    const now = new Date();
    const records: CredentialRecord[] = [];

    const keys = await db.collection<LegacyApiKey>('apikeys').find().toArray();
    for (const key of keys) {
      records.push({
        name: key.name,
        scopes: key.scope === 'write' ? ['ips:read', 'ips:write'] : ['ips:read'],
        tokenPrefix: key.keyPrefix,
        tokenHash: key.hashedKey,
        createdAt: key.createdAt ?? now,
        createdBy: 'root',
        expiresAt: null,
        lastUsedAt: key.lastUsedAt ?? null,
        revokedAt: key.active ? null : now,
        revokedBy: key.active ? null : 'migration',
      });
    }

    const metrics = await AppSettingModel.findOne({ key: 'metrics.token' }).lean();
    const token = metrics?.value as LegacyMetricsToken | null | undefined;
    if (token?.hash) {
      records.push({
        name: 'prometheus',
        scopes: ['metrics:scrape'],
        tokenPrefix: token.prefix,
        tokenHash: token.hash,
        createdAt: new Date(token.createdAt),
        createdBy: token.createdBy,
        expiresAt: null,
        lastUsedAt: null,
        revokedAt: null,
        revokedBy: null,
      });
    }

    if (records.length > 0) {
      await CredentialModel.collection.bulkWrite(
        records.map((record) => ({
          updateOne: { filter: { tokenHash: record.tokenHash }, update: { $setOnInsert: record }, upsert: true },
        }))
      );
    }
    if (keys.length > 0) await db.dropCollection('apikeys');
    if (metrics) await AppSettingModel.deleteOne({ key: 'metrics.token' });
    return `${keys.length} API keys and ${token?.hash ? 1 : 0} metrics token converted`;
  },
};
