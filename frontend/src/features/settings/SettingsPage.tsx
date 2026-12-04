import {
  SETTING_GROUPS,
  SETTING_SECTIONS,
  SETTINGS,
  type SettingGroup,
  type SettingKey,
  type SettingSection,
  type SettingState,
} from '@hipe/shared/settings.ts';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useLocation, useNavigate, useSearchParams } from 'react-router';
import type { z } from 'zod';
import { Button } from '#components/ui/button';
import { cn } from '#lib/utils';
import { apiErrorMessage, readProblem } from '../../api/errors.ts';
import { fetchSettings, saveSettings } from '../../api/settings.api.ts';
import PageHeader from '../../components/layout/PageHeader.tsx';
import { SkeletonRows } from '../../components/layout/Skeleton.tsx';
import Tabs from '../../components/layout/Tabs.tsx';
import i18n from '../../i18n/index.ts';
import JobRun, { SCHEDULED_JOBS } from './JobRun.tsx';
import PrometheusSection from './PrometheusSection.tsx';
import SettingField from './SettingField.tsx';
import SettingsTransfer from './SettingsTransfer.tsx';

// Value as the form holds it → value sent to the API (lists: one entry per non-empty line).
function clean(key: SettingKey, value: unknown): unknown {
  if (value === null) return null;
  if (SETTINGS[key].input.kind === 'list') return (value as string[]).map((v) => v.trim()).filter(Boolean);
  if (SETTINGS[key].input.kind === 'cron' || SETTINGS[key].input.kind === 'url') return (value as string).trim();
  if (SETTINGS[key].input.kind === 'geoipGroups') {
    return Object.fromEntries(
      Object.entries(value as Record<string, string>)
        .map(([name, expression]) => [name.trim(), expression.trim()])
        .filter(([name, expression]) => name !== '' || expression !== '')
    );
  }
  return value;
}

function messageOf(text: string): string {
  return i18n.exists(text) ? i18n.t(text as 'settings.save') : text;
}

function sectionsOf(group: SettingGroup): SettingSection[] {
  return (Object.keys(SETTING_SECTIONS) as SettingSection[]).filter((section) => SETTING_SECTIONS[section] === group);
}

// One tab of settings, in titled sections, saved together (only what changed).
function Section({ group, states }: { group: SettingGroup; states: SettingState[] }) {
  const { t } = useTranslation();
  const queryClient = useQueryClient();
  const [drafts, setDrafts] = useState<Partial<Record<SettingKey, unknown>>>({});
  const [errors, setErrors] = useState<Partial<Record<SettingKey, string>>>({});
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null);
  const save = useMutation({
    mutationFn: saveSettings,
    onSuccess: (list) => queryClient.setQueryData(['settings'], list),
  });

  const changed = Object.keys(drafts) as SettingKey[];

  async function submit() {
    setMessage(null);
    const values: Record<string, unknown> = {};
    const found: Partial<Record<SettingKey, string>> = {};
    for (const key of changed) {
      const value = clean(key, drafts[key]);
      if (value !== null) {
        const parsed = (SETTINGS[key].schema as z.ZodType).safeParse(value);
        if (!parsed.success) {
          found[key] = messageOf(parsed.error.issues[0]?.message ?? 'form.invalid');
          continue;
        }
      }
      values[key] = value;
    }
    setErrors(found);
    if (Object.keys(found).length > 0) return;
    try {
      await save.mutateAsync(values);
      setDrafts({});
      setMessage({ ok: true, text: t('settings.saved') });
    } catch (err) {
      const fieldErrors = readProblem(err)?.errors ?? [];
      if (fieldErrors.length > 0) {
        setErrors(Object.fromEntries(fieldErrors.map((e) => [e.path, messageOf(e.message)])));
      } else {
        setMessage({ ok: false, text: apiErrorMessage(err) });
      }
    }
  }

  return (
    <div className="flex flex-col gap-6">
      {sectionsOf(group).map((section) => {
        // Most sections have no introduction: an empty translation, which i18next returns only with a '' default.
        const intro = t(`settings.sections.${section}.intro`, { defaultValue: '' });
        return (
          <section key={section} className="flex flex-col gap-2">
            <h2 className="text-[15px] font-semibold">{t(`settings.sections.${section}.title`)}</h2>
            {intro && <p className="text-[13px] text-muted-foreground">{intro}</p>}
            <div className="divide-y rounded-xl border bg-card px-5">
              {states
                .filter((state) => SETTINGS[state.key as SettingKey].section === section)
                .map((state) => {
                  const key = state.key as SettingKey;
                  const draft = drafts[key];
                  const shown = key in drafts ? (draft === null ? state.default : draft) : state.value;
                  return (
                    <SettingField
                      key={key}
                      state={state}
                      value={shown}
                      error={errors[key]}
                      aside={SCHEDULED_JOBS[key] ? <JobRun job={SCHEDULED_JOBS[key]} /> : undefined}
                      onChange={(value) => {
                        setMessage(null);
                        setDrafts((current) => ({ ...current, [key]: value }));
                      }}
                    />
                  );
                })}
            </div>
          </section>
        );
      })}
      {/* One save for the whole tab. Always there, disabled until something changes: the page does not grow when
          editing starts. */}
      <div className="flex flex-wrap items-center justify-end gap-3">
        <p role="status" className={cn('min-h-5 text-sm', message?.ok ? 'text-allow' : 'text-destructive')}>
          {message?.text}
        </p>
        <Button
          variant="outline"
          disabled={changed.length === 0}
          onClick={() => {
            setDrafts({});
            setErrors({});
          }}
        >
          {t('common.cancel')}
        </Button>
        <Button onClick={submit} disabled={changed.length === 0 || save.isPending}>
          {t('settings.save')}
        </Button>
      </div>
    </div>
  );
}

type Tab = SettingGroup | 'transfer';
const TABS: readonly Tab[] = [...SETTING_GROUPS, 'transfer'];
const DEFAULT_TAB: Tab = SETTING_GROUPS[0];

// Tabs of earlier versions (links, bookmarks) → the tab that now holds their settings.
const FORMER_TABS: Record<string, Tab> = {
  jobs: 'integrations',
  network: 'integrations',
  retention: 'maintenance',
  performance: 'system',
  observability: 'system',
};

function tabOf(name: string | null): Tab | null {
  if (!name) return null;
  if (TABS.includes(name as Tab)) return name as Tab;
  return FORMER_TABS[name] ?? null;
}

export default function SettingsPage() {
  const { t } = useTranslation();
  const { hash } = useLocation();
  const navigate = useNavigate();
  const [params, setParams] = useSearchParams();
  const { data, isPending, isError, error } = useQuery({ queryKey: ['settings'], queryFn: fetchSettings });

  // The tab lives in the address (?tab=system), like the other pages: links from other pages open the right one.
  const asked = params.get('tab');
  const tab: Tab = tabOf(asked) ?? DEFAULT_TAB;

  // Former addresses (/settings#network, ?tab=observability…): rewritten to the current tab.
  useEffect(() => {
    const legacy = hash ? tabOf(hash.slice(1)) : asked && !TABS.includes(asked as Tab) ? tabOf(asked) : null;
    if (legacy) navigate({ search: legacy === DEFAULT_TAB ? '' : `?tab=${legacy}`, hash: '' }, { replace: true });
  }, [hash, asked, navigate]);

  return (
    <>
      <PageHeader title={t('nav.settings')} subtitle={t('settings.subtitle')} />
      <Tabs<Tab>
        label={t('nav.settings')}
        value={tab}
        onChange={(next) => setParams(next === DEFAULT_TAB ? {} : { tab: next }, { replace: true })}
        tabs={TABS.map((id) => ({
          id,
          label: id === 'transfer' ? t('settingsTransfer.tab') : t(`settings.groups.${id}.title`),
        }))}
      />
      <div className="flex max-w-4xl flex-col gap-6">
        {tab === 'transfer' ? (
          <section className="flex flex-col gap-3 rounded-xl border bg-card p-5">
            <p className="text-sm text-muted-foreground">{t('settingsTransfer.intro')}</p>
            <SettingsTransfer />
          </section>
        ) : (
          <>
            {isPending && (
              <div className="rounded-xl border bg-card">
                <SkeletonRows rows={4} rowClassName="h-[88px]" widths={['w-48', 'w-64']} />
              </div>
            )}
            {isError && <p className="text-sm text-destructive">{apiErrorMessage(error)}</p>}
            {/* Every group stays mounted, only the open one shown: unsaved changes survive a tab switch. */}
            {data &&
              SETTING_GROUPS.map((group) => (
                <div key={group} hidden={group !== tab}>
                  <Section group={group} states={data.filter((s) => s.group === group)} />
                </div>
              ))}
            {tab === 'system' && <PrometheusSection />}
          </>
        )}
      </div>
    </>
  );
}
