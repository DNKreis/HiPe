import {
  GEOIP_REGISTRIES,
  GEOIP_SOURCE_NAMES,
  GEOIP_WEIGHT_RANGE,
  type GeoipSourceName,
  type GeoipStatus,
} from '@hipe/shared/schemas/geoip.schemas.ts';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { type ReactNode, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Link, useSearchParams } from 'react-router';
import { Badge } from '#components/ui/badge';
import { Button } from '#components/ui/button';
import { Input } from '#components/ui/input';
import { Switch } from '#components/ui/switch';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '#components/ui/table';
import { cn } from '#lib/utils';
import { apiErrorMessage } from '../../api/errors.ts';
import { fetchGeoipSources, type GeoipSources, updateGeoipSource } from '../../api/geoip.api.ts';
import Tabs from '../../components/layout/Tabs.tsx';
import { formatDateTime, formatRelative } from '../../lib/format.ts';
import JobRun from '../settings/JobRun.tsx';
import { FileLine, FilesCard } from './FileRefresh.tsx';
import { SOURCE_INFO, SourceHeader, SourceIntro } from './sourceInfo.tsx';
import TokenSourceCard from './TokenSourceCard.tsx';

type SourceTab = 'overview' | GeoipSourceName;
const SOURCE_TABS: SourceTab[] = ['overview', 'rir', 'ipinfo', 'ip2location', 'iplocate'];

export interface SourceFile {
  name: string;
  records: string;
  size: string;
}

// The sources of the lists (administrators), one sub-tab each (?source=…): an overview (synchronisation, points of
// each source), the registries, and the add-ons.
export default function GeoipSourcesTab({ status }: { status: GeoipStatus | undefined }) {
  const { t, i18n } = useTranslation();
  const [params, setParams] = useSearchParams();
  const { data: sources } = useQuery({ queryKey: ['geoip-sources'], queryFn: fetchGeoipSources });

  const asked = params.get('source') as SourceTab | null;
  const tab: SourceTab = asked && SOURCE_TABS.includes(asked) ? asked : 'overview';
  const number = new Intl.NumberFormat(i18n.language);
  const size = (bytes: number) => t('geoip.sources.megabytes', { count: Math.max(1, Math.round(bytes / 1024 / 1024)) });
  const fileOf = (name: string): SourceFile | null => {
    const file = status?.sources.find((s) => s.name === name);
    return file ? { name, records: number.format(file.records), size: size(file.bytes) } : null;
  };
  const filesOf = (name: GeoipSourceName) => [fileOf(name)].filter((f): f is SourceFile => f !== null);

  const tabLabel = (id: SourceTab) => {
    if (id === 'overview') return t('geoip.sources.tabs.overview');
    const enabled = sources?.[id].enabled;
    return (
      <>
        {id === 'rir' ? t('geoip.sources.tabs.rir') : SOURCE_INFO[id].label}
        <span
          aria-hidden="true"
          className={cn('size-1.5 rounded-full', enabled ? 'bg-allow' : 'bg-muted-foreground/30')}
        />
      </>
    );
  };

  return (
    <div className="flex flex-col">
      <Tabs<SourceTab>
        label={t('geoip.tabs.sources')}
        value={tab}
        onChange={(next) =>
          setParams(next === 'overview' ? { tab: 'sources' } : { tab: 'sources', source: next }, { replace: true })
        }
        tabs={SOURCE_TABS.map((id) => ({ id, label: tabLabel(id) }))}
      />
      {tab === 'overview' && <Overview status={status} sources={sources} />}
      {tab === 'rir' && (
        <SwitchSourceCard name="rir" sources={sources}>
          <div className="flex flex-col divide-y">
            {GEOIP_REGISTRIES.map((name) => (
              <div key={name} className="py-2">
                <FileLine file={name} sources={sources} read={fileOf(name)} label={t(`geoip.rir.names.${name}`)} />
              </div>
            ))}
          </div>
        </SwitchSourceCard>
      )}
      {(tab === 'ipinfo' || tab === 'ip2location') && (
        <TokenSourceCard key={tab} name={tab} sources={sources} files={filesOf(tab)} />
      )}
      {tab === 'iplocate' && <SwitchSourceCard name="iplocate" sources={sources} files={filesOf('iplocate')} />}
    </div>
  );
}

// A source without a token: a switch (the registries, IPLocate).
function SwitchSourceCard({
  name,
  sources,
  files = [],
  children,
}: {
  name: 'rir' | 'iplocate';
  sources: GeoipSources | undefined;
  files?: SourceFile[];
  children?: ReactNode;
}) {
  const { t } = useTranslation();
  const queryClient = useQueryClient();
  const save = useMutation({
    mutationFn: (enabled: boolean) => updateGeoipSource(name, { enabled }),
    onSuccess: (state) => queryClient.setQueryData(['geoip-sources'], state),
  });
  const [error, setError] = useState<string | null>(null);
  const state = sources?.[name];
  const enabled = state?.enabled ?? name === 'rir';
  return (
    <section className="flex flex-col gap-3 rounded-xl border bg-card p-5">
      <SourceHeader
        name={name}
        enabled={enabled}
        extra={
          <>
            <div className="flex-1" />
            <Switch
              checked={enabled}
              disabled={!sources || save.isPending}
              aria-label={t(`geoip.${name}.toggle`)}
              onCheckedChange={async (checked) => {
                setError(null);
                try {
                  await save.mutateAsync(checked);
                } catch (err) {
                  setError(apiErrorMessage(err));
                }
              }}
            />
          </>
        }
      />
      <SourceIntro name={name} />
      {children}
      {name === 'iplocate' && <FileLine file="iplocate" sources={sources} read={files[0] ?? null} />}
      {state?.updatedAt && state.updatedBy && (
        <p className="text-[12.5px] text-muted-foreground">
          {t('settings.savedBy', { name: state.updatedBy, when: formatRelative(state.updatedAt) })}
        </p>
      )}
      {error && <p className="text-[13px] text-destructive">{error}</p>}
    </section>
  );
}

// The synchronisation, and the points of each source: who wins where sources disagree.
function Overview({ status, sources }: { status: GeoipStatus | undefined; sources: GeoipSources | undefined }) {
  const { t, i18n } = useTranslation();
  const queryClient = useQueryClient();
  const [weights, setWeights] = useState<Partial<Record<GeoipSourceName, string>>>({});
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null);
  const save = useMutation({
    mutationFn: async (changes: [GeoipSourceName, number][]) => {
      let state: GeoipSources | undefined;
      for (const [name, weight] of changes) state = await updateGeoipSource(name, { weight });
      return state;
    },
    onSuccess: (state) => state && queryClient.setQueryData(['geoip-sources'], state),
  });

  const noSource = sources !== undefined && GEOIP_SOURCE_NAMES.every((name) => !sources[name].enabled);
  const percent = new Intl.NumberFormat(i18n.language, { style: 'percent', maximumFractionDigits: 1 });
  const head = 'text-xs font-semibold uppercase tracking-wide text-muted-foreground';
  const weightText = (name: GeoipSourceName) => weights[name] ?? String(sources?.[name].weight ?? '');
  const changes = GEOIP_SOURCE_NAMES.flatMap((name): [GeoipSourceName, number][] => {
    const typed = weights[name];
    if (typed === undefined || !sources || Number(typed) === sources[name].weight) return [];
    return [[name, Number(typed)]];
  });
  const invalid = changes.some(
    ([, w]) => !Number.isInteger(w) || w < GEOIP_WEIGHT_RANGE.min || w > GEOIP_WEIGHT_RANGE.max
  );

  return (
    <div className="flex flex-col gap-6">
      <section className="flex flex-col gap-2 rounded-xl border bg-card p-5">
        <h2 className="text-sm font-semibold">{t('geoip.sync.title')}</h2>
        <p className="text-[13px] text-muted-foreground">
          {status?.syncedAt ? (
            <span title={formatDateTime(status.syncedAt)}>
              {t('geoip.sync.last', { when: formatRelative(status.syncedAt) })}{' '}
            </span>
          ) : null}
          {t('geoip.sync.hint')}{' '}
          <Link to="/settings?tab=geoip" className="text-primary hover:underline">
            {t('geoip.sync.schedule')}
          </Link>
        </p>
        {noSource && <p className="text-[13px] text-destructive">{t('geoip.sources.none')}</p>}
        <JobRun
          job="geoip"
          onDone={() => {
            queryClient.invalidateQueries({ queryKey: ['geoip-status'] });
            queryClient.invalidateQueries({ queryKey: ['geoip-sources'] });
          }}
        />
      </section>

      <FilesCard status={status} sources={sources} />

      <section className="flex flex-col gap-3 overflow-hidden rounded-xl border bg-card">
        <div className="flex flex-col gap-1.5 px-5 pt-4">
          <h2 className="text-sm font-semibold">{t('geoip.points.title')}</h2>
          <p className="max-w-3xl text-[13px] text-muted-foreground">{t('geoip.points.intro')}</p>
        </div>
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead className={head}>{t('geoip.points.source')}</TableHead>
              <TableHead className={head}>{t('geoip.points.kind')}</TableHead>
              <TableHead className={head}>{t('geoip.points.points')}</TableHead>
              <TableHead className={`${head} text-right`}>{t('geoip.points.agreement')}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {GEOIP_SOURCE_NAMES.map((name) => {
              const state = sources?.[name];
              const used = status?.providers.find((p) => p.name === name);
              return (
                <TableRow key={name}>
                  <TableCell>
                    <div className="flex items-center gap-2">
                      <span className="font-medium">
                        {name === 'rir' ? t('geoip.sources.tabs.rir') : SOURCE_INFO[name].label}
                      </span>
                      <Badge variant={state?.enabled ? 'allow' : 'neutral'}>
                        {t(state?.enabled ? 'geoip.sources.enabled' : 'geoip.sources.disabled')}
                      </Badge>
                    </div>
                  </TableCell>
                  <TableCell className="text-[13px] text-muted-foreground">{t(`geoip.points.kinds.${name}`)}</TableCell>
                  <TableCell>
                    <Input
                      type="number"
                      min={GEOIP_WEIGHT_RANGE.min}
                      max={GEOIP_WEIGHT_RANGE.max}
                      step={1}
                      aria-label={t('geoip.points.pointsOf', {
                        name: name === 'rir' ? t('geoip.sources.tabs.rir') : SOURCE_INFO[name].label,
                      })}
                      className="h-8 w-20 tabular-nums"
                      disabled={!sources}
                      value={weightText(name)}
                      onChange={(e) => setWeights((w) => ({ ...w, [name]: e.target.value }))}
                    />
                  </TableCell>
                  <TableCell
                    className="text-right tabular-nums text-muted-foreground"
                    title={used ? t('geoip.points.agreementHint') : undefined}
                  >
                    {used && used.v4Placed > 0 ? percent.format(used.v4Agreed / used.v4Placed) : '—'}
                  </TableCell>
                </TableRow>
              );
            })}
          </TableBody>
        </Table>
        <div className="flex flex-wrap items-center gap-3 px-5 pb-4">
          <Button
            type="button"
            size="sm"
            disabled={changes.length === 0 || invalid || save.isPending}
            onClick={async () => {
              setMessage(null);
              try {
                await save.mutateAsync(changes);
                setWeights({});
                setMessage({ ok: true, text: t('geoip.points.saved') });
              } catch (err) {
                setMessage({ ok: false, text: apiErrorMessage(err) });
              }
            }}
          >
            {t('geoip.points.save')}
          </Button>
          <span className="text-[12.5px] text-muted-foreground">
            {t('geoip.points.range', GEOIP_WEIGHT_RANGE)} {t('geoip.points.tie')}
          </span>
        </div>
        {message && (
          <p role="status" className={cn('px-5 pb-4 text-[13px]', message.ok ? 'text-allow' : 'text-destructive')}>
            {message.text}
          </p>
        )}
      </section>
    </div>
  );
}
