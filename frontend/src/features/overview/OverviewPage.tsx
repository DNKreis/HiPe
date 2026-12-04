import type { IpList } from '@hipe/shared/constants.ts';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { TriangleAlert } from 'lucide-react';
import { type FormEvent, type ReactNode, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router';
import { Badge } from '#components/ui/badge';
import { Button } from '#components/ui/button';
import { Input } from '#components/ui/input';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '#components/ui/table';
import { cn } from '#lib/utils';
import { apiErrorMessage } from '../../api/errors.ts';
import { fetchOverview, type Overview, runJob } from '../../api/overview.api.ts';
import { useCan } from '../../auth/session.tsx';
import CountryFlag from '../../components/CountryFlag.tsx';
import PageHeader from '../../components/layout/PageHeader.tsx';
import { SkeletonBar } from '../../components/layout/Skeleton.tsx';
import { useSyncCrowdSecInstance } from '../../hooks/useCrowdSecMutations.tsx';
import { formatDateTime, formatRelative } from '../../lib/format.ts';
import { connectorError } from '../crowdsec/shared.ts';
import { Hosts, ListedBadge, ReasonBadge } from '../denials/shared.tsx';
import { formatScientific, ipv6Amount } from './addresses.ts';
import LookupDialog from './LookupDialog.tsx';

const LIST_CARD: Record<IpList, string> = { whitelist: 'text-allow', blacklist: 'text-block', greylist: 'text-watch' };
const ATTENTION_LINK = {
  feed_failing: '/threat-feeds',
  credential_expiring: '/access?tab=credentials',
  crowdsec_error: '/crowdsec',
  job_failed: '/',
};

// The header field: Enter (or the button) opens the check card with the address typed here.
function LookupBox() {
  const { t } = useTranslation();
  const [ip, setIp] = useState('');
  const [open, setOpen] = useState(false);

  function submit(event: FormEvent) {
    event.preventDefault();
    setOpen(true);
  }

  return (
    <>
      <form onSubmit={submit} className="flex gap-2">
        <Input
          aria-label={t('overview.lookup.label')}
          placeholder={t('overview.lookup.placeholder')}
          className="w-56 font-mono"
          value={ip}
          onChange={(e) => setIp(e.target.value)}
        />
        <Button type="submit" variant="outline">
          {t('overview.lookup.submit')}
        </Button>
      </form>
      <LookupDialog
        open={open}
        initialIp={ip}
        onClose={() => {
          setOpen(false);
          setIp('');
        }}
      />
    </>
  );
}

// Forward-auth decisions of the day; administrators go from there to the journal of refused access.
function ForwardAuthCard({ link, children }: { link: boolean; children: ReactNode }) {
  const box = 'flex flex-col gap-1 rounded-xl border bg-card p-5';
  return link ? (
    <Link to="/denials" className={cn(box, 'transition-colors hover:bg-muted')}>
      {children}
    </Link>
  ) : (
    <div className={box}>{children}</div>
  );
}

// Entries of a list, then the distinct addresses they cover per version (overlapping entries count once).
function ListCard({ list, counts }: { list: IpList; counts: Overview['lists'][IpList] }) {
  const { t, i18n } = useTranslation();
  const language = i18n.language;
  const v4 = counts.addresses.v4;
  const v6 = BigInt(counts.addresses.v6);
  const v6Amount = ipv6Amount(v6, language);
  const v4Entries = t('overview.versionEntries', { count: counts.v4, version: 'IPv4' });
  const v6Entries = t('overview.versionEntries', { count: counts.v6, version: 'IPv6' });
  return (
    <Link
      to={`/ips?list=${list}`}
      className="flex flex-col gap-1 rounded-xl border bg-card p-5 transition-colors hover:bg-muted"
    >
      <span className={cn('text-sm font-semibold', LIST_CARD[list])}>{t(`ips.lists.${list}`)}</span>
      <span className="flex items-baseline gap-1.5">
        <span className="text-3xl font-bold tabular-nums">{counts.total.toLocaleString(language)}</span>
        <span className="text-[13px] text-muted-foreground">{t('overview.entries', { count: counts.total })}</span>
      </span>
      <span className="text-[13px] text-muted-foreground tabular-nums" title={v4Entries}>
        {t('overview.addressesV4', { count: v4, value: v4.toLocaleString(language) })}
      </span>
      <span
        className="text-[13px] text-muted-foreground tabular-nums"
        title={t('overview.exactV6', { entries: v6Entries, value: formatScientific(v6, language) })}
      >
        {v6Amount.unit === 'blocks'
          ? t('overview.blocksV6', { value: v6Amount.value })
          : t('overview.addressesV6', { count: Number(v6), value: v6Amount.value })}
      </span>
    </Link>
  );
}

function DenialChart({ data }: { data: Overview['forwardAuth'] }) {
  const { t, i18n } = useTranslation();
  const peak = Math.max(...data.hours.map((h) => h.denied), 0);
  const hourLabel = (iso: string) =>
    new Intl.DateTimeFormat(i18n.language, { hour: '2-digit', minute: '2-digit' }).format(new Date(iso));
  return (
    <section className="rounded-xl border bg-card p-5">
      <h2 className="text-base font-semibold">{t('overview.chartTitle')}</h2>
      <p className="mb-4 text-[13px] text-muted-foreground">
        {peak > 0 ? t('overview.chartSubtitle', { peak }) : t('overview.chartEmpty')}
      </p>
      <div className="flex h-36 items-end gap-1" role="img" aria-label={t('overview.chartTitle')}>
        {data.hours.map((h) => (
          <div
            key={h.hour}
            title={t('overview.chartBar', { hour: hourLabel(h.hour), denied: h.denied, allowed: h.allowed })}
            className="flex-1 rounded-t bg-block/70 hover:bg-block"
            style={{ height: peak > 0 ? `${Math.max(2, (h.denied / peak) * 100)}%` : '2px' }}
          />
        ))}
      </div>
      <div className="mt-2 flex justify-between text-[12px] text-muted-foreground">
        {[0, 6, 12, 18, 23].map((i) => (
          <span key={i}>{hourLabel(data.hours[i].hour)}</span>
        ))}
      </div>
    </section>
  );
}

// The addresses refused the most over 24 hours (administrators), with a way to the whole journal.
function TopDenials({ denials }: { denials: NonNullable<Overview['operations']>['topDenials'] }) {
  const { t } = useTranslation();
  return (
    <section className="overflow-hidden rounded-xl border bg-card">
      <div className="flex flex-wrap items-baseline justify-between gap-2 px-5 pt-4 pb-2">
        <h2 className="text-base font-semibold">{t('overview.topDenials.title')}</h2>
        <Link to="/denials" className="text-sm font-medium text-primary hover:underline">
          {t('overview.topDenials.all')}
        </Link>
      </div>
      {denials.length === 0 ? (
        <p className="px-5 pb-4 text-[13px] text-muted-foreground">{t('overview.topDenials.empty')}</p>
      ) : (
        <Table>
          <TableBody>
            {denials.map((d) => (
              <TableRow key={d._id}>
                <TableCell className="pr-6 font-mono text-[13.5px] font-medium whitespace-nowrap">
                  <CountryFlag geo={d.geo} className="mr-2" />
                  {d.ip}
                  <ListedBadge listed={d.listed} />
                </TableCell>
                <TableCell className="text-right font-semibold tabular-nums">
                  {t('overview.topDenials.attempts', { count: d.attempts, value: d.attempts.toLocaleString() })}
                </TableCell>
                <TableCell>
                  <ReasonBadge reason={d.lastReason} />
                </TableCell>
                <TableCell className="max-w-[280px]">
                  <Hosts hosts={d.hosts} />
                </TableCell>
                <TableCell className="whitespace-nowrap text-muted-foreground" title={formatDateTime(d.lastSeenAt)}>
                  {formatRelative(d.lastSeenAt)}
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
    </section>
  );
}

function Operations({ operations }: { operations: NonNullable<Overview['operations']> }) {
  const { t } = useTranslation();
  const queryClient = useQueryClient();
  const run = useMutation({
    mutationFn: runJob,
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['overview'] }),
  });
  const sync = useSyncCrowdSecInstance();
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null);
  const head = 'text-xs font-semibold uppercase tracking-wide text-muted-foreground';

  async function act(action: () => Promise<unknown>, done: string) {
    setMessage(null);
    try {
      await action();
      setMessage({ ok: true, text: done });
      await queryClient.invalidateQueries({ queryKey: ['overview'] });
    } catch (err) {
      setMessage({ ok: false, text: apiErrorMessage(err) });
    }
  }

  const jobName = (name: string) => t(`overview.jobs.${name}` as 'overview.run', { defaultValue: name });

  return (
    <section className="overflow-hidden rounded-xl border bg-card">
      <div className="flex flex-wrap items-center justify-between gap-2 px-5 pt-4">
        <h2 className="text-base font-semibold">{t('overview.operations')}</h2>
        {message && <span className={`text-sm ${message.ok ? 'text-allow' : 'text-destructive'}`}>{message.text}</span>}
      </div>
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead className={head}>{t('overview.columns.name')}</TableHead>
            <TableHead className={head}>{t('overview.columns.state')}</TableHead>
            <TableHead className={head}>{t('overview.columns.last')}</TableHead>
            <TableHead className={head}>{t('overview.columns.next')}</TableHead>
            <TableHead />
          </TableRow>
        </TableHeader>
        <TableBody>
          {operations.jobs.map((job) => {
            const state = job.running ? 'running' : !job.last ? 'never' : job.last.ok ? 'ok' : 'failed';
            const variant = { running: 'accent', never: 'neutral', ok: 'allow', failed: 'block' } as const;
            return (
              <TableRow key={job.name}>
                <TableCell className="font-medium">{jobName(job.name)}</TableCell>
                <TableCell>
                  <Badge variant={variant[state]}>{t(`overview.states.${state}`)}</Badge>
                  {job.last?.error && <p className="mt-1 text-[12.5px] text-destructive">{job.last.error}</p>}
                </TableCell>
                <TableCell title={formatDateTime(job.last?.at)}>
                  {job.last ? formatRelative(job.last.at) : '—'}
                </TableCell>
                <TableCell title={formatDateTime(job.nextRunAt)}>
                  {job.nextRunAt ? formatRelative(job.nextRunAt) : t('overview.states.manualOnly')}
                </TableCell>
                <TableCell className="text-right">
                  <Button
                    size="sm"
                    variant="soft"
                    disabled={job.running || run.isPending}
                    onClick={() => act(() => run.mutateAsync(job.name), t('overview.ran', { name: jobName(job.name) }))}
                  >
                    {t('overview.run')}
                  </Button>
                </TableCell>
              </TableRow>
            );
          })}
          {operations.connectors.map((c) => {
            const state = !c.active ? 'inactive' : c.lastError ? 'error' : c.reachable === false ? 'unreachable' : 'ok';
            const variant = { inactive: 'neutral', error: 'block', unreachable: 'watch', ok: 'allow' } as const;
            return (
              <TableRow key={c.id}>
                <TableCell className="font-medium">CrowdSec · {c.name}</TableCell>
                <TableCell>
                  <Badge variant={variant[state]}>{t(`overview.states.${state}`)}</Badge>
                  {c.lastError && <p className="mt-1 text-[12.5px] text-destructive">{connectorError(c.lastError)}</p>}
                </TableCell>
                <TableCell title={formatDateTime(c.lastSyncAt)}>
                  {c.lastSyncAt ? formatRelative(c.lastSyncAt) : '—'}
                </TableCell>
                <TableCell>{c.active ? t('overview.states.continuous') : '—'}</TableCell>
                <TableCell className="text-right">
                  <Button
                    size="sm"
                    variant="soft"
                    disabled={!c.active || sync.isPending}
                    onClick={() => act(() => sync.mutateAsync(c.id), t('overview.ran', { name: c.name }))}
                  >
                    {t('overview.sync')}
                  </Button>
                </TableCell>
              </TableRow>
            );
          })}
        </TableBody>
      </Table>
    </section>
  );
}

export default function OverviewPage() {
  const { t } = useTranslation();
  const isAdmin = useCan('admin');
  const { data, isPending, isError, error, dataUpdatedAt } = useQuery({
    queryKey: ['overview'],
    queryFn: fetchOverview,
    refetchInterval: 30_000,
  });

  return (
    <>
      <PageHeader
        title={t('nav.overview')}
        subtitle={
          data ? t('overview.refreshed', { when: formatRelative(new Date(dataUpdatedAt).toISOString()) }) : undefined
        }
        actions={<LookupBox />}
      />
      {isPending && (
        // Same boxes as the loaded page: the cards and the chart fill them in place.
        <div className="flex flex-col gap-5" role="status" aria-label={t('common.loading')}>
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
            {['w', 'b', 'g', 'f'].map((key) => (
              <div key={key} className="flex h-[138px] flex-col justify-center gap-3 rounded-xl border bg-card p-5">
                <SkeletonBar className="w-24" />
                <SkeletonBar className="h-7 w-20" />
                <SkeletonBar className="w-32" />
              </div>
            ))}
          </div>
          <div className="h-[262px] rounded-xl border bg-card" />
        </div>
      )}
      {isError && <p className="text-sm text-destructive">{apiErrorMessage(error)}</p>}
      {data && (
        <div className="flex flex-col gap-5">
          {isAdmin && data.operations && data.operations.attention.length > 0 && (
            <section className="rounded-xl border border-watch/40 bg-watch-soft p-4">
              <h2 className="mb-2 flex items-center gap-2 text-sm font-semibold text-watch">
                <TriangleAlert className="size-4" aria-hidden="true" />
                {t('overview.attention')} · {data.operations.attention.length}
              </h2>
              <ul className="flex flex-col gap-1.5 text-sm">
                {data.operations.attention.map((item) => (
                  <li key={`${item.kind}:${item.name}`} className="flex flex-wrap items-center gap-x-3">
                    <span>
                      {item.kind === 'credential_expiring'
                        ? t('overview.attentionItems.credential_expiring', {
                            name: item.name,
                            when: formatRelative(item.expiresAt),
                          })
                        : t(`overview.attentionItems.${item.kind}`, {
                            name:
                              item.kind === 'job_failed'
                                ? t(`overview.jobs.${item.name}` as 'overview.run', { defaultValue: item.name })
                                : item.name,
                            error: item.kind === 'crowdsec_error' ? connectorError(item.error) : item.error,
                          })}
                    </span>
                    {item.kind !== 'job_failed' && (
                      <Link to={ATTENTION_LINK[item.kind]} className="font-medium text-primary hover:underline">
                        {t(`overview.attentionLinks.${item.kind}`)}
                      </Link>
                    )}
                  </li>
                ))}
              </ul>
            </section>
          )}

          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
            {(['whitelist', 'blacklist', 'greylist'] as const).map((list) => (
              <ListCard key={list} list={list} counts={data.lists[list]} />
            ))}
            <ForwardAuthCard link={isAdmin}>
              <span className="text-sm font-semibold text-primary">{t('overview.forwardAuth')}</span>
              <span className="text-3xl font-bold tabular-nums">
                {(data.forwardAuth.allowed + data.forwardAuth.denied).toLocaleString()}
              </span>
              <span className="text-[13px] text-muted-foreground">
                {t('overview.forwardAuthDetail', {
                  allowed: data.forwardAuth.allowed,
                  denied: data.forwardAuth.denied,
                })}
              </span>
            </ForwardAuthCard>
          </div>
          {data.expiringWithin24h > 0 && (
            <p className="-mt-2 text-[13px] text-muted-foreground">
              {t('overview.expiring', { count: data.expiringWithin24h })}
            </p>
          )}

          <DenialChart data={data.forwardAuth} />
          {data.operations && <TopDenials denials={data.operations.topDenials} />}
          {data.operations && <Operations operations={data.operations} />}
        </div>
      )}
    </>
  );
}
