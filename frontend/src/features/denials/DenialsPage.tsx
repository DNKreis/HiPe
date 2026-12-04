import { DENIAL_PERIODS, DENIAL_REASONS, DENIAL_SORTS } from '@hipe/shared/schemas/forwardAuthDenial.schemas.ts';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Search, TriangleAlert } from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router';
import { Button } from '#components/ui/button';
import { Dialog, DialogBody, DialogContent, DialogHeader, DialogTitle } from '#components/ui/dialog';
import { DropdownMenuItem, DropdownMenuSeparator } from '#components/ui/dropdown-menu';
import { Input } from '#components/ui/input';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '#components/ui/table';
import { apiErrorMessage } from '../../api/errors.ts';
import {
  clearDenials,
  type DenialFilters,
  deleteDenial,
  type ForwardAuthDenial,
  fetchDenial,
  fetchDenials,
} from '../../api/forwardAuthDenial.api.ts';
import { fetchSettings } from '../../api/settings.api.ts';
import CountryFlag from '../../components/CountryFlag.tsx';
import FilterSelect from '../../components/form/FilterSelect.tsx';
import { useConfirm } from '../../components/layout/ConfirmDialog.tsx';
import PageHeader from '../../components/layout/PageHeader.tsx';
import Pager from '../../components/layout/Pager.tsx';
import RowMenu from '../../components/layout/RowMenu.tsx';
import { formatDateTime, formatRelative } from '../../lib/format.ts';
import LookupDialog from '../overview/LookupDialog.tsx';
import { Hosts, ListedBadge, ReasonBadge } from './shared.tsx';

const head = 'text-xs font-semibold uppercase tracking-wide text-muted-foreground';

// Search box: applied 300 ms after the last keystroke.
function SearchBox({ onChange }: { onChange: (value: string | undefined) => void }) {
  const { t } = useTranslation();
  const [text, setText] = useState('');
  useEffect(() => {
    const timer = setTimeout(() => onChange(text.trim() || undefined), 300);
    return () => clearTimeout(timer);
  }, [text, onChange]);
  return (
    <div className="relative w-full sm:w-[260px]">
      <Search className="absolute top-2.5 left-3 size-4 text-muted-foreground" aria-hidden="true" />
      <Input
        type="search"
        className="pl-9 font-mono"
        placeholder={t('denials.search')}
        aria-label={t('denials.searchLabel')}
        value={text}
        onChange={(e) => setText(e.target.value)}
      />
    </div>
  );
}

// One address: totals, then its last refused requests (with the path asked for, shown only here).
function DetailDialog({ id, onClose }: { id: string | null; onClose: () => void }) {
  const { t } = useTranslation();
  const { data, isPending, isError, error } = useQuery({
    queryKey: ['forward-auth-denial', id],
    queryFn: () => fetchDenial(id as string),
    enabled: id !== null,
  });
  const reasons = data ? DENIAL_REASONS.filter((r) => data.reasons[r] > 0) : [];
  const term = 'text-[12.5px] text-muted-foreground';

  return (
    <Dialog open={id !== null} onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="max-w-4xl" closeLabel={t('common.close')}>
        <DialogHeader>
          <DialogTitle className="font-mono">{data?.ip ?? t('common.loading')}</DialogTitle>
          {data && (
            <p className="text-sm text-muted-foreground">
              {t('denials.detail.summary', {
                count: data.attempts,
                first: formatDateTime(data.firstSeenAt),
                last: formatDateTime(data.lastSeenAt),
              })}
            </p>
          )}
        </DialogHeader>
        <DialogBody>
          {isPending && <p className="text-sm text-muted-foreground">{t('common.loading')}</p>}
          {isError && <p className="text-sm text-destructive">{apiErrorMessage(error)}</p>}
          {data && (
            <div className="flex flex-col gap-5">
              <dl className="grid grid-cols-1 gap-4 sm:grid-cols-3">
                <div className="flex flex-col gap-1.5">
                  <dt className={term}>{t('denials.detail.reasons')}</dt>
                  <dd className="flex flex-wrap gap-1.5">
                    {reasons.map((r) => (
                      <span key={r} className="flex items-center gap-1 text-[13px]">
                        <ReasonBadge reason={r} />
                        <span className="tabular-nums">× {data.reasons[r].toLocaleString()}</span>
                      </span>
                    ))}
                  </dd>
                </div>
                <div className="flex flex-col gap-1.5">
                  <dt className={term}>{t('denials.detail.entry')}</dt>
                  <dd className="text-[13px]">
                    {data.matchedCidr ? (
                      <Link
                        to={`/ips?search=${encodeURIComponent(data.matchedCidr)}`}
                        className="font-mono text-primary hover:underline"
                      >
                        {data.matchedCidr}
                      </Link>
                    ) : (
                      <span className="text-muted-foreground">{t('denials.detail.noEntry')}</span>
                    )}
                  </dd>
                </div>
                <div className="flex flex-col gap-1.5">
                  <dt className={term}>{t('denials.columns.hosts')}</dt>
                  <dd className="text-[13px] break-all">
                    {data.hosts.length > 0 ? data.hosts.join(', ') : <span className="text-muted-foreground">—</span>}
                  </dd>
                </div>
              </dl>

              <div>
                <h3 className="mb-2 text-sm font-semibold">
                  {t('denials.detail.recent', { count: data.recent.length })}
                </h3>
                <div className="overflow-hidden rounded-lg border">
                  <Table>
                    <TableHeader>
                      <TableRow>
                        <TableHead className={head}>{t('denials.columns.when')}</TableHead>
                        <TableHead className={head}>{t('denials.columns.request')}</TableHead>
                        <TableHead className={head}>{t('denials.columns.reason')}</TableHead>
                        <TableHead className={head}>{t('denials.columns.userAgent')}</TableHead>
                      </TableRow>
                    </TableHeader>
                    <TableBody>
                      {data.recent.map((a) => (
                        <TableRow key={`${a.at}-${a.uri}-${a.host}`}>
                          <TableCell className="whitespace-nowrap align-top" title={formatDateTime(a.at)}>
                            {formatRelative(a.at)}
                          </TableCell>
                          <TableCell className="max-w-[360px] align-top">
                            <span className="text-[13px]">{a.host || '—'}</span>
                            <code className="block text-[12.5px] break-all text-muted-foreground">
                              {a.method && <span className="mr-1.5 font-semibold">{a.method}</span>}
                              {a.uri || '—'}
                            </code>
                          </TableCell>
                          <TableCell className="align-top">
                            <ReasonBadge reason={a.reason} />
                          </TableCell>
                          <TableCell className="max-w-[240px] align-top text-[12.5px] break-all text-muted-foreground">
                            {a.userAgent || '—'}
                          </TableCell>
                        </TableRow>
                      ))}
                    </TableBody>
                  </Table>
                </div>
                <p className="mt-2 text-[12.5px] text-muted-foreground">{t('denials.detail.headersHint')}</p>
              </div>
            </div>
          )}
        </DialogBody>
      </DialogContent>
    </Dialog>
  );
}

export default function DenialsPage() {
  const { t } = useTranslation();
  const queryClient = useQueryClient();
  const { confirm, dialog: confirmDialog } = useConfirm();
  const [filters, setFilters] = useState<DenialFilters>({ period: '7d', sort: 'lastSeen', page: 1 });
  const [detail, setDetail] = useState<string | null>(null);
  const [lookup, setLookup] = useState<string | null>(null);
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null);
  const update = (changes: Partial<DenialFilters>) => setFilters((current) => ({ ...current, page: 1, ...changes }));
  const search = useCallback(
    (value: string | undefined) =>
      setFilters((current) => (current.search === value ? current : { ...current, search: value, page: 1 })),
    []
  );

  const { data, isPending, isError, error } = useQuery({
    queryKey: ['forward-auth-denials', filters],
    queryFn: () => fetchDenials(filters),
    placeholderData: (previous) => previous,
    refetchInterval: 30_000,
  });
  const settings = useQuery({ queryKey: ['settings'], queryFn: fetchSettings });
  const setting = (key: string) => settings.data?.find((s) => s.key === key)?.value;
  const disabled = setting('observability.forwardAuthDenialLog') === false;
  const retentionDays = setting('retention.forwardAuthDenialsDays') as number | undefined;

  const refresh = () => queryClient.invalidateQueries({ queryKey: ['forward-auth-denials'] });
  const forget = useMutation({ mutationFn: deleteDenial, onSuccess: refresh });
  const clear = useMutation({ mutationFn: clearDenials, onSuccess: refresh });

  async function act(action: () => Promise<unknown>, done: string) {
    setMessage(null);
    try {
      await action();
      setMessage({ ok: true, text: done });
    } catch (err) {
      setMessage({ ok: false, text: apiErrorMessage(err) });
    }
  }

  const total = data?.pagination.total ?? 0;

  return (
    <>
      <PageHeader
        title={t('nav.denials')}
        subtitle={
          retentionDays === undefined
            ? undefined
            : retentionDays > 0
              ? t('denials.subtitle', { count: retentionDays })
              : t('denials.subtitleForever')
        }
        actions={
          <Button
            variant="outline"
            disabled={total === 0 || clear.isPending}
            onClick={() =>
              confirm({
                title: t('denials.clearTitle'),
                text: t('denials.clearText'),
                action: t('denials.clear'),
                run: () => act(() => clear.mutateAsync(), t('denials.cleared')),
              })
            }
          >
            {t('denials.clear')}
          </Button>
        }
      />

      {disabled && (
        <p className="mb-4 flex items-center gap-2 rounded-xl border border-watch/40 bg-watch-soft p-3 text-sm text-watch">
          <TriangleAlert className="size-4 shrink-0" aria-hidden="true" />
          <span>
            {t('denials.disabled')}{' '}
            <Link to="/settings?tab=system" className="font-medium underline">
              {t('denials.disabledLink')}
            </Link>
          </span>
        </p>
      )}

      <div className="mb-4 flex flex-wrap items-center gap-2">
        <SearchBox onChange={search} />
        <FilterSelect
          label={t('denials.filters.period')}
          value={filters.period}
          options={DENIAL_PERIODS.map((p) => ({ value: p, label: t(`denials.periods.${p}`) }))}
          onChange={(period) => update({ period: period ?? '7d' })}
        />
        <FilterSelect
          label={t('denials.filters.reason')}
          value={filters.reason}
          allLabel={t('denials.filters.all')}
          options={DENIAL_REASONS.map((r) => ({ value: r, label: t(`denials.reasons.${r}`) }))}
          onChange={(reason) => update({ reason })}
        />
        <FilterSelect
          label={t('denials.filters.sort')}
          value={filters.sort}
          options={DENIAL_SORTS.map((s) => ({ value: s, label: t(`denials.sorts.${s}`) }))}
          onChange={(sort) => update({ sort: sort ?? 'lastSeen' })}
        />
        {message && <span className={`text-sm ${message.ok ? 'text-allow' : 'text-destructive'}`}>{message.text}</span>}
      </div>

      <section className="overflow-hidden rounded-xl border bg-card">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead className={head}>{t('denials.columns.address')}</TableHead>
              <TableHead className={`${head} text-right`}>{t('denials.columns.attempts')}</TableHead>
              <TableHead className={head}>{t('denials.columns.reason')}</TableHead>
              <TableHead className={head}>{t('denials.columns.hosts')}</TableHead>
              <TableHead className={head}>{t('denials.columns.last')}</TableHead>
              <TableHead />
            </TableRow>
          </TableHeader>
          <TableBody>
            {(isPending || isError || data?.data.length === 0) && (
              <TableRow>
                <TableCell
                  colSpan={6}
                  className={`py-8 text-center ${isError ? 'text-destructive' : 'text-muted-foreground'}`}
                >
                  {isPending ? t('common.loading') : isError ? apiErrorMessage(error) : t('denials.empty')}
                </TableCell>
              </TableRow>
            )}
            {data?.data.map((d: ForwardAuthDenial) => (
              <TableRow key={d._id} className="cursor-pointer" onClick={() => setDetail(d._id)}>
                <TableCell>
                  <button
                    type="button"
                    className="font-mono text-[13.5px] font-medium hover:underline"
                    onClick={(e) => {
                      e.stopPropagation();
                      setDetail(d._id);
                    }}
                  >
                    <CountryFlag geo={d.geo} className="mr-2" />
                    {d.ip}
                  </button>
                  <ListedBadge listed={d.listed} />
                  {d.matchedCidr && (
                    <span className="block font-mono text-[12px] text-muted-foreground">
                      {t('denials.matched', { cidr: d.matchedCidr })}
                    </span>
                  )}
                </TableCell>
                <TableCell
                  className="text-right font-semibold tabular-nums"
                  title={DENIAL_REASONS.filter((r) => d.reasons[r] > 0)
                    .map((r) => `${t(`denials.reasons.${r}`)} : ${d.reasons[r]}`)
                    .join('\n')}
                >
                  {d.attempts.toLocaleString()}
                </TableCell>
                <TableCell>
                  <ReasonBadge reason={d.lastReason} />
                </TableCell>
                <TableCell className="max-w-[280px]">
                  <Hosts hosts={d.hosts} />
                </TableCell>
                <TableCell className="whitespace-nowrap">
                  <span title={formatDateTime(d.lastSeenAt)}>{formatRelative(d.lastSeenAt)}</span>
                  <span className="block text-[12px] text-muted-foreground" title={formatDateTime(d.firstSeenAt)}>
                    {t('denials.since', { when: formatRelative(d.firstSeenAt) })}
                  </span>
                </TableCell>
                {/* The menu does not open the detail. */}
                <TableCell className="text-right" onClick={(e) => e.stopPropagation()}>
                  <RowMenu label={t('denials.rowMenu', { ip: d.ip })}>
                    <DropdownMenuItem onClick={() => setDetail(d._id)}>{t('denials.actions.detail')}</DropdownMenuItem>
                    <DropdownMenuItem onClick={() => setLookup(d.ip)}>{t('denials.actions.lookup')}</DropdownMenuItem>
                    <DropdownMenuSeparator />
                    <DropdownMenuItem
                      variant="destructive"
                      onClick={() =>
                        confirm({
                          title: t('denials.forgetTitle', { ip: d.ip }),
                          text: t('denials.forgetText'),
                          action: t('denials.actions.forget'),
                          run: () => act(() => forget.mutateAsync(d._id), t('denials.forgotten', { ip: d.ip })),
                        })
                      }
                    >
                      {t('denials.actions.forget')}
                    </DropdownMenuItem>
                  </RowMenu>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
        {data && total > 0 && (
          <Pager
            page={filters.page}
            pages={Math.max(1, data.pagination.totalPages)}
            total={t('denials.count', { count: total })}
            onPage={(page) => setFilters((current) => ({ ...current, page }))}
          />
        )}
      </section>

      <DetailDialog id={detail} onClose={() => setDetail(null)} />
      <LookupDialog open={lookup !== null} initialIp={lookup ?? ''} onClose={() => setLookup(null)} />
      {confirmDialog}
    </>
  );
}
