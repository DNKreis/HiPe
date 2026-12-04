import {
  isSettingKey,
  SETTING_KEYS,
  SETTINGS,
  type SettingKey,
  type SettingState,
  type SettingValue,
} from '@hipe/shared/settings.ts';
import type { Redis } from 'ioredis';
import cron from 'node-cron';
import type { z } from 'zod';
import type { Actor } from '../auth/actor.ts';
import { getConfig } from '../config/env.ts';
import { logger } from '../config/logger.ts';
import redis from '../config/redis.ts';
import { AppError, type FieldIssue } from '../errors.ts';
import { AppSettingModel } from '../models/appSetting.model.ts';
import { recordAudit } from './audit.service.ts';
import { type AllowedHostEntry, parseAllowedHost } from './crowdsec/netGuard.ts';

// In-app settings (registry: shared/settings.ts). Values saved from the UI live in the app settings collection,
// under the setting key, and in memory here: reading a setting never waits. A change is published on Redis so that
// every replica reloads and applies it within a moment (hot reload, no restart).

const CHANNEL = 'hipe:settings';

interface Stored {
  value: unknown;
  updatedBy: string;
  updatedAt: Date | null;
}

let saved: Partial<Record<SettingKey, Stored>> = {};
const listeners = new Set<(keys: SettingKey[]) => void>();

export function getSetting<K extends SettingKey>(key: K): SettingValue<K> {
  const override = getConfig().settingOverrides[key];
  if (override !== undefined) return override as SettingValue<K>;
  const stored = saved[key];
  return (stored ? stored.value : SETTINGS[key].default) as SettingValue<K>;
}

// Called with the keys whose value may have changed (after a load, a local save, or a change on another replica).
export function onSettingsChanged(listener: (keys: SettingKey[]) => void): () => void {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

function notify(keys: SettingKey[]) {
  for (const listener of listeners) {
    try {
      listener(keys);
    } catch (err) {
      logger.error({ event: 'settings_listener_failed', err }, 'A setting change could not be applied');
    }
  }
}

// Reads the saved values. A value that no longer passes validation (older version, edited by hand) is ignored.
export async function loadSettings(): Promise<void> {
  const docs = await AppSettingModel.find({ key: { $in: SETTING_KEYS } }).lean();
  const next: Partial<Record<SettingKey, Stored>> = {};
  for (const doc of docs) {
    if (!isSettingKey(doc.key)) continue;
    const parsed = (SETTINGS[doc.key].schema as z.ZodType).safeParse(doc.value);
    if (!parsed.success) {
      logger.warn({ event: 'setting_ignored', key: doc.key }, `Saved setting ${doc.key} is invalid: default used`);
      continue;
    }
    const updatedAt = (doc as { updatedAt?: Date }).updatedAt ?? null;
    next[doc.key] = { value: parsed.data, updatedBy: doc.updatedBy, updatedAt };
  }
  saved = next;
  notify(SETTING_KEYS);
}

export function listSettings(): SettingState[] {
  const overrides = getConfig().settingOverrides;
  return SETTING_KEYS.map((key) => {
    const { group, env } = SETTINGS[key];
    const stored = saved[key];
    return {
      key,
      group,
      value: getSetting(key),
      default: SETTINGS[key].default,
      source: overrides[key] !== undefined ? 'env' : stored ? 'saved' : 'default',
      env,
      updatedBy: stored?.updatedBy ?? null,
      updatedAt: stored?.updatedAt?.toISOString() ?? null,
    };
  });
}

// --- Checks beyond the shared schema (they need the backend) -------------------------------------------------------

// Too broad a range would amount to allowing every private address (e.g. 0.0.0.0/0).
function tooBroad(entry: AllowedHostEntry): number | null {
  if (entry.kind !== 'cidr') return null;
  const minPrefix = entry.bytes.length === 4 ? 8 : 16;
  return entry.prefix < minPrefix ? minPrefix : null;
}

function check(key: SettingKey, value: unknown): { value: unknown; issue?: string } {
  if (SETTINGS[key].input.kind === 'cron') {
    const expression = value as string;
    return expression && !cron.validate(expression) ? { value, issue: 'Invalid cron expression' } : { value };
  }
  if (key === 'network.allowedPrivateHosts') {
    const normalized: string[] = [];
    for (const raw of value as string[]) {
      const entry = parseAllowedHost(raw);
      if (!entry) return { value, issue: `"${raw.slice(0, 80)}": host name, IP or CIDR expected` };
      const minPrefix = tooBroad(entry);
      if (minPrefix) return { value, issue: `"${raw}": range too broad (minimum /${minPrefix})` };
      const lower = raw.trim().toLowerCase();
      if (!normalized.includes(lower)) normalized.push(lower);
    }
    return { value: normalized };
  }
  return { value };
}

// Validates every value before saving any: a change is applied whole or not at all. null resets to the default.
export async function updateSettings(values: Record<string, unknown>, actor: Actor): Promise<SettingState[]> {
  const issues: FieldIssue[] = [];
  const accepted: Array<[SettingKey, unknown]> = [];
  for (const [key, raw] of Object.entries(values)) {
    if (!isSettingKey(key)) {
      issues.push({ path: key, message: 'Unknown setting' });
      continue;
    }
    if (getConfig().settingOverrides[key] !== undefined) {
      throw new AppError(409, 'settings.locked_by_env', `${key} is set by ${SETTINGS[key].env}: change it there`, {
        key,
      });
    }
    if (raw === null) {
      accepted.push([key, null]);
      continue;
    }
    const parsed = (SETTINGS[key].schema as z.ZodType).safeParse(raw);
    if (!parsed.success) {
      issues.push({ path: key, message: parsed.error.issues[0]?.message ?? 'Invalid value' });
      continue;
    }
    const checked = check(key, parsed.data);
    if (checked.issue) issues.push({ path: key, message: checked.issue });
    else accepted.push([key, checked.value]);
  }
  if (issues.length > 0) {
    throw new AppError(400, 'request.validation_failed', `${issues[0].path}: ${issues[0].message}`, { errors: issues });
  }
  if (accepted.length === 0) return listSettings();

  await AppSettingModel.bulkWrite(
    accepted.map(([key, value]) =>
      value === null
        ? { deleteOne: { filter: { key } } }
        : {
            updateOne: {
              filter: { key },
              update: { $set: { value, updatedBy: actor.name } },
              upsert: true,
            },
          }
    )
  );
  const keys = accepted.map(([key]) => key);
  await recordAudit(
    {
      action: 'settings.update',
      targetType: 'setting',
      targetId: keys.join(','),
      targetName: 'settings',
      fields: keys,
    },
    actor
  );
  await loadSettings();
  // Not awaited: the change is saved; a Redis outage only delays the other replicas.
  void redis
    .publish(CHANNEL, JSON.stringify(keys))
    .catch((err) =>
      logger.error({ event: 'settings_publish_failed', err: err.message }, 'Other replicas will see the change late')
    );
  return listSettings();
}

// --- Export / import ------------------------------------------------------------------------------------------------

export interface SettingsExport {
  format: 'hipe-settings';
  version: 1;
  exportedAt: string;
  values: Partial<Record<SettingKey, unknown>>;
}

// The values saved from the UI (not the defaults, not what the environment forces): what another instance needs.
export function exportSettings(): SettingsExport {
  const values: Partial<Record<SettingKey, unknown>> = {};
  for (const key of SETTING_KEYS) if (saved[key]) values[key] = saved[key]?.value;
  return { format: 'hipe-settings', version: 1, exportedAt: new Date().toISOString(), values };
}

// Applies an export: the settings it lists are saved (all or none), those forced by the environment here are
// skipped, the others are left as they are.
export async function importSettings(
  values: Record<string, unknown>,
  actor: Actor
): Promise<{ applied: string[]; skipped: string[] }> {
  const overrides = getConfig().settingOverrides;
  const skipped = Object.keys(values).filter((key) => isSettingKey(key) && overrides[key] !== undefined);
  const applicable = Object.fromEntries(Object.entries(values).filter(([key]) => !skipped.includes(key)));
  await updateSettings(applicable, actor);
  return { applied: Object.keys(applicable), skipped };
}

// --- Hot reload across replicas --------------------------------------------------------------------------------------

let subscriber: Redis | null = null;

export async function startSettingsSync(): Promise<void> {
  subscriber = redis.duplicate();
  subscriber.on('error', (err) => logger.error({ event: 'settings_sync_error', err: err.message }, 'Settings sync'));
  subscriber.on('message', () => {
    loadSettings().catch((err) => logger.error({ event: 'settings_reload_failed', err }, 'Cannot reload settings'));
  });
  await subscriber.subscribe(CHANNEL);
}

export async function stopSettingsSync(): Promise<void> {
  await subscriber?.quit().catch(() => undefined);
  subscriber = null;
}

// Tests only.
export function _resetSettingsForTests(): void {
  saved = {};
}
