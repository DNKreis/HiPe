import {
  GEOIP_FILE_NAMES,
  GEOIP_REFRESH_RULES,
  type GeoipFileName,
  type GeoipStatus,
  geoipFileSource,
} from '@hipe/shared/schemas/geoip.schemas.ts';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { RefreshCw } from 'lucide-react';
import { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Badge } from '#components/ui/badge';
import { Button } from '#components/ui/button';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '#components/ui/table';
import { cn } from '#lib/utils';
import { apiErrorMessage } from '../../api/errors.ts';
import { type GeoipSources, refreshGeoipFile } from '../../api/geoip.api.ts';
import { useConfirm } from '../../components/layout/ConfirmDialog.tsx';
import { formatDateTime, formatRelative } from '../../lib/format.ts';
import { SOURCE_INFO } from './sourceInfo.tsx';

// The name of a file: its registry, or its add-on.
export function useFileLabel(): (file: GeoipFileName) => string {
  const { t } = useTranslation();
  return (file) => {
    const source = geoipFileSource(file);
    return source === 'rir' ? t(`geoip.rir.names.${file}` as 'common.save') : SOURCE_INFO[source].label;
  };
}

// A quota window: in hours up to two days, else in days.
function usePeriod(): (hours: number) => string {
  const { t } = useTranslation();
  return (hours) =>
    hours >= 48
      ? t('geoip.refresh.period.days', { count: hours / 24 })
      : t('geoip.refresh.period.hours', { count: hours });
}

// The current time, again every 30 s: a refresh button comes back on its own when its pause ends.
function useNow(): number {
  const [now, setNow] = useState(Date.now());
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 30_000);
    return () => clearInterval(timer);
  }, []);
  return now;
}

// The providers that limit downloads, highlighted wherever their files can be refreshed.
export function LimitBadge({ file }: { file: GeoipFileName }) {
  const { t } = useTranslation();
  const rule = GEOIP_REFRESH_RULES[file];
  if (!rule.limit) return null;
  return (
    <Badge variant="watch" title={t(`geoip.refresh.limitHint.${file}` as 'common.save')}>
      {t(`geoip.refresh.limit.${rule.limit}`)}
    </Badge>
  );
}

// Refreshes one file now: checked with its provider, downloaded if it changed (IP2Location: downloaded), then the
// lists rebuilt. Paused after each refresh, and capped for the providers that limit downloads (server-side; the
// button shows when it is possible again). A limited provider asks for a confirmation first.
export function RefreshButton({
  file,
  sources,
  compact = false,
}: {
  file: GeoipFileName;
  sources: GeoipSources | undefined;
  compact?: boolean;
}) {
  const { t } = useTranslation();
  const queryClient = useQueryClient();
  const now = useNow();
  const { confirm, dialog } = useConfirm();
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null);
  const refresh = useMutation({ mutationFn: () => refreshGeoipFile(file) });

  const rule = GEOIP_REFRESH_RULES[file];
  const state = sources?.files[file];
  const enabled = sources?.[geoipFileSource(file)].enabled ?? false;
  const nextAt = state?.nextRefreshAt && Date.parse(state.nextRefreshAt) > now ? state.nextRefreshAt : null;
  const label = useFileLabel()(file);
  const period = usePeriod();

  async function run() {
    setMessage(null);
    try {
      const result = await refresh.mutateAsync();
      setMessage({
        ok: true,
        text: result.downloaded.includes(file) ? t('geoip.refresh.downloaded') : t('geoip.refresh.upToDate'),
      });
    } catch (err) {
      setMessage({ ok: false, text: apiErrorMessage(err) });
    }
    await Promise.all(
      ['geoip-status', 'geoip-sources', 'overview'].map((key) => queryClient.invalidateQueries({ queryKey: [key] }))
    );
  }

  function start() {
    if (!rule.limit) return void run();
    confirm({
      title: t('geoip.refresh.confirmTitle', { name: label }),
      text: `${t(`geoip.refresh.limitHint.${file}` as 'common.save')} ${
        rule.quota
          ? t('geoip.refresh.quotaUsed', {
              count: state?.recentDownloads ?? 0,
              max: rule.quota.downloads,
              period: period(rule.quota.hours),
            })
          : ''
      }`,
      action: t('geoip.refresh.action'),
      run,
    });
  }

  const disabledReason = !enabled
    ? t('geoip.refresh.disabled')
    : nextAt
      ? t('geoip.refresh.nextAt', { when: formatDateTime(nextAt) })
      : undefined;

  return (
    <span className="inline-flex flex-wrap items-center gap-2">
      <Button
        type="button"
        variant="outline"
        size="sm"
        disabled={!sources || !enabled || nextAt !== null || refresh.isPending}
        title={disabledReason ?? t('geoip.refresh.hint', { minutes: rule.cooldownMinutes })}
        aria-label={t('geoip.refresh.ariaLabel', { name: label })}
        onClick={start}
      >
        <RefreshCw className={cn('size-3.5', refresh.isPending && 'animate-spin')} aria-hidden="true" />
        {!compact && (refresh.isPending ? t('geoip.refresh.running') : t('geoip.refresh.action'))}
      </Button>
      {nextAt && enabled && !message && (
        <span className="text-[12px] text-muted-foreground" title={formatDateTime(nextAt)}>
          {t('geoip.refresh.again', { when: formatRelative(nextAt, now) })}
        </span>
      )}
      {message && (
        <span role="status" className={cn('text-[12px]', message.ok ? 'text-allow' : 'text-destructive')}>
          {message.text}
        </span>
      )}
      {dialog}
    </span>
  );
}

// Every file of the sources: what was last downloaded, the providers' limits, and a refresh button each.
export function FilesCard({ status, sources }: { status: GeoipStatus | undefined; sources: GeoipSources | undefined }) {
  const { t, i18n } = useTranslation();
  const fileLabel = useFileLabel();
  const period = usePeriod();
  const number = new Intl.NumberFormat(i18n.language);
  const head = 'text-xs font-semibold uppercase tracking-wide text-muted-foreground';
  // Limited providers first: they are the ones to refresh with care.
  const files = [...GEOIP_FILE_NAMES].sort(
    (a, b) => Number(Boolean(GEOIP_REFRESH_RULES[b].limit)) - Number(Boolean(GEOIP_REFRESH_RULES[a].limit))
  );
  return (
    <section className="flex flex-col gap-3 overflow-hidden rounded-xl border bg-card">
      <div className="flex flex-col gap-1.5 px-5 pt-4">
        <h2 className="text-sm font-semibold">{t('geoip.refresh.title')}</h2>
        <p className="max-w-3xl text-[13px] text-muted-foreground">{t('geoip.refresh.intro')}</p>
      </div>
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead className={head}>{t('geoip.refresh.file')}</TableHead>
            <TableHead className={head}>{t('geoip.refresh.lastDownload')}</TableHead>
            <TableHead className={`${head} text-right`}>{t('geoip.refresh.ranges')}</TableHead>
            <TableHead className={head}>{t('geoip.refresh.limits')}</TableHead>
            <TableHead className={head}>
              <span className="sr-only">{t('geoip.refresh.action')}</span>
            </TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {files.map((file) => {
            const state = sources?.files[file];
            const read = status?.sources.find((s) => s.name === file);
            const enabled = sources?.[geoipFileSource(file)].enabled ?? false;
            const rule = GEOIP_REFRESH_RULES[file];
            return (
              <TableRow key={file} className={cn(!enabled && 'opacity-60')}>
                <TableCell className="font-medium">{fileLabel(file)}</TableCell>
                <TableCell className="text-[13px] text-muted-foreground">
                  {state?.fetchedAt ? (
                    <span title={formatDateTime(state.fetchedAt)}>{formatRelative(state.fetchedAt)}</span>
                  ) : (
                    '—'
                  )}
                </TableCell>
                <TableCell className="text-right tabular-nums text-muted-foreground">
                  {read ? number.format(read.records) : '—'}
                </TableCell>
                <TableCell>
                  <span className="flex flex-wrap items-center gap-2 text-[12.5px] text-muted-foreground">
                    <LimitBadge file={file} />
                    {rule.quota
                      ? t('geoip.refresh.quota', {
                          count: state?.recentDownloads ?? 0,
                          max: rule.quota.downloads,
                          period: period(rule.quota.hours),
                        })
                      : t('geoip.refresh.pause', { minutes: rule.cooldownMinutes })}
                  </span>
                </TableCell>
                <TableCell>
                  <RefreshButton file={file} sources={sources} compact />
                </TableCell>
              </TableRow>
            );
          })}
        </TableBody>
      </Table>
    </section>
  );
}

// One file of a source, in its sub-tab: what was read from it, when, its provider's limit, and its refresh button.
export function FileLine({
  file,
  sources,
  read,
  label,
}: {
  file: GeoipFileName;
  sources: GeoipSources | undefined;
  read: { records: string; size: string } | null;
  label?: string;
}) {
  const { t } = useTranslation();
  const fetchedAt = sources?.files[file].fetchedAt;
  return (
    <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5 text-[12.5px] text-muted-foreground">
      {label && <span className="min-w-56 font-medium text-foreground">{label}</span>}
      <span>
        {read ? t('geoip.sources.file', { ...read }) : t('geoip.sources.notInDataset')}
        {fetchedAt && ` · ${t('geoip.sources.fetched', { when: formatRelative(fetchedAt) })}`}
      </span>
      <LimitBadge file={file} />
      <RefreshButton file={file} sources={sources} />
    </div>
  );
}
