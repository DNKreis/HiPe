import { IP_CATEGORIES, IP_LISTS, IP_SORTS, IP_SOURCES } from '@hipe/shared/constants.ts';
import type { IpEntry } from '@hipe/shared/types/ip.types.ts';
import { ChevronLeft, ChevronRight, Plus, Search } from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Button } from '#components/ui/button';
import { Input } from '#components/ui/input';
import { cn } from '#lib/utils';
import { apiErrorMessage } from '../../api/errors.ts';
import { useCan } from '../../auth/session.tsx';
import FilterSelect from '../../components/form/FilterSelect.tsx';
import PageHeader from '../../components/layout/PageHeader.tsx';
import { useUpdateIp } from '../../hooks/useIpMutations.tsx';
import { useIps } from '../../hooks/useIps.tsx';
import BulkBar from './BulkBar.tsx';
import IpDialog from './IpDialog.tsx';
import IpTable from './IpTable.tsx';
import { PAGE_SIZES, useIpFilters } from './ipFilters.ts';

// Search box: the address updates 300 ms after the last keystroke.
function SearchBox({ value, onChange }: { value: string | undefined; onChange: (value: string | undefined) => void }) {
  const { t } = useTranslation();
  const [text, setText] = useState(value ?? '');
  useEffect(() => setText(value ?? ''), [value]);
  useEffect(() => {
    if (text.trim() === (value ?? '')) return;
    const timer = setTimeout(() => onChange(text.trim() || undefined), 300);
    return () => clearTimeout(timer);
  }, [text, value, onChange]);
  return (
    <div className="relative w-full sm:w-[300px]">
      <Search className="absolute top-2.5 left-3 size-4 text-muted-foreground" aria-hidden="true" />
      <Input
        type="search"
        className="pl-9 font-mono"
        placeholder={t('ips.search')}
        aria-label={t('ips.searchLabel')}
        value={text}
        onChange={(e) => setText(e.target.value)}
      />
    </div>
  );
}

export default function IpsPage() {
  const { t } = useTranslation();
  const canWrite = useCan('ips:write');
  const { filters, update, reset, active, query, target } = useIpFilters();
  const { data, isPending, isError, error } = useIps(query);

  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [allSelected, setAllSelected] = useState(false);
  const [dialog, setDialog] = useState<{ open: boolean; entry: IpEntry | null }>({ open: false, entry: null });
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null);
  const updateIp = useUpdateIp();
  // Entries whose switch is being applied, with the requested state: the switch shows it at once (no wait, no
  // disabled cursor) and stays there until the reloaded list confirms it, or goes back on error.
  const [toggling, setToggling] = useState<ReadonlyMap<string, boolean>>(new Map());

  async function toggleActive(entry: IpEntry, active: boolean) {
    const id = entry._id as string;
    setToggling((current) => new Map(current).set(id, active));
    setMessage(null);
    try {
      await updateIp.mutateAsync({ id, input: { active } });
    } catch (err) {
      setMessage({ ok: false, text: apiErrorMessage(err) });
    } finally {
      setToggling((current) => {
        const next = new Map(current);
        next.delete(id);
        return next;
      });
    }
  }

  // A new filter or page empties the selection.
  const filterKey = JSON.stringify(query);
  const [selectionKey, setSelectionKey] = useState(filterKey);
  if (selectionKey !== filterKey) {
    setSelectionKey(filterKey);
    setSelected(new Set());
    setAllSelected(false);
  }

  const entries = data?.data ?? [];
  const total = data?.pagination.total ?? 0;
  const pages = Math.max(1, data?.pagination.totalPages ?? 1);
  const from = total === 0 ? 0 : (filters.page - 1) * filters.limit + 1;
  const to = Math.min(total, filters.page * filters.limit);

  // The entry shown in the dialog follows the list after a change.
  const shownEntry = useMemo(
    () => (dialog.entry ? (entries.find((e) => e._id === dialog.entry?._id) ?? dialog.entry) : null),
    [dialog.entry, entries]
  );

  function toggle(id: string) {
    setAllSelected(false);
    setSelected((current) => {
      const next = new Set(current);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  function togglePage(checked: boolean) {
    setAllSelected(false);
    setSelected(checked ? new Set(entries.map((e) => e._id as string)) : new Set());
  }

  function clearSelection() {
    setSelected(new Set());
    setAllSelected(false);
  }

  const options = <T extends string>(values: readonly T[], prefix: string) =>
    values.map((value) => ({ value, label: t(`${prefix}.${value}` as 'ips.all') }));

  return (
    <>
      <PageHeader
        title={t('nav.ips')}
        subtitle={data ? t('ips.count', { count: total }) : undefined}
        actions={
          <>
            <FilterSelect
              label={t('ips.filters.sort')}
              value={filters.sort}
              options={options(IP_SORTS, 'ips.sorts')}
              onChange={(sort) => update({ sort: sort === 'newest' ? undefined : sort })}
            />
            {canWrite && (
              <Button onClick={() => setDialog({ open: true, entry: null })}>
                <Plus />
                {t('ips.add')}
              </Button>
            )}
          </>
        }
      />

      <div className="mb-2 flex flex-col gap-2">
        <div className="flex flex-wrap items-start gap-2">
          <div className="flex w-full flex-col gap-1 sm:w-auto">
            <SearchBox value={filters.search} onChange={(search) => update({ search })} />
            {/* Always laid out, hidden without an active filter: the filters do not move when it appears. */}
            <button
              type="button"
              onClick={reset}
              disabled={!active}
              aria-hidden={!active}
              tabIndex={active ? undefined : -1}
              className={cn(
                'self-start rounded px-1 text-[13px] font-medium text-primary hover:underline',
                !active && 'invisible'
              )}
            >
              {t('ips.resetFilters')}
            </button>
          </div>
          {/* The filters wrap as a group, next to the search, when the window is narrow. */}
          <div className="flex flex-1 flex-wrap gap-2">
            <FilterSelect
              label={t('ips.filters.list')}
              value={filters.list as (typeof IP_LISTS)[number] | undefined}
              allLabel={t('ips.all')}
              options={options(IP_LISTS, 'ips.lists')}
              onChange={(list) => update({ list })}
            />
            <FilterSelect
              label={t('ips.filters.source')}
              value={filters.source as (typeof IP_SOURCES)[number] | undefined}
              allLabel={t('ips.all')}
              options={options(IP_SOURCES, 'ips.sources')}
              onChange={(source) => update({ source })}
            />
            <FilterSelect
              label={t('ips.filters.category')}
              value={filters.category as (typeof IP_CATEGORIES)[number] | undefined}
              allLabel={t('ips.all')}
              options={options(IP_CATEGORIES, 'ips.categories')}
              onChange={(category) => update({ category })}
            />
            <FilterSelect
              label={t('ips.filters.version')}
              value={filters.version as '4' | '6' | undefined}
              allLabel={t('ips.allMasc')}
              options={[
                { value: '4', label: 'IPv4' },
                { value: '6', label: 'IPv6' },
              ]}
              onChange={(version) => update({ version })}
            />
            <FilterSelect
              label={t('ips.filters.status')}
              value={filters.active as 'true' | 'false' | undefined}
              allLabel={t('ips.allMasc')}
              options={[
                { value: 'true', label: t('ips.status.activePlural') },
                { value: 'false', label: t('ips.status.inactivePlural') },
              ]}
              onChange={(value) => update({ active: value })}
            />
          </div>
        </div>
      </div>

      {/* Reserved line for the outcome of a bulk action. */}
      <p role="status" className={cn('mb-2 min-h-5 text-sm', message?.ok ? 'text-allow' : 'text-destructive')}>
        {message?.text}
      </p>

      <section className="relative overflow-hidden rounded-xl border bg-card">
        {canWrite && (selected.size > 0 || allSelected) && (
          <BulkBar
            target={allSelected ? { filters: target, count: total } : { ids: [...selected], count: selected.size }}
            total={total}
            allSelected={allSelected}
            onSelectAll={() => setAllSelected(true)}
            onClear={clearSelection}
            onMessage={setMessage}
          />
        )}
        {isError ? (
          <p className="px-4 py-10 text-center text-sm text-destructive">{apiErrorMessage(error)}</p>
        ) : (
          <IpTable
            loading={isPending}
            onToggleActive={canWrite ? toggleActive : undefined}
            pendingActive={toggling}
            entries={entries}
            selectable={canWrite}
            selected={allSelected ? new Set(entries.map((e) => e._id as string)) : selected}
            onToggle={toggle}
            onTogglePage={togglePage}
            onOpen={(entry) => setDialog({ open: true, entry })}
            openId={dialog.open ? (dialog.entry?._id ?? null) : null}
            emptyText={active ? t('ips.emptyFiltered') : t('ips.empty')}
          />
        )}
        <div className="flex flex-wrap items-center justify-between gap-2.5 border-t px-4 py-3 text-sm text-muted-foreground">
          <span>{t('ips.pagination.range', { from, to, total })}</span>
          <div className="flex items-center gap-1.5">
            <FilterSelect
              label=""
              value={String(filters.limit) as '20' | '50' | '100'}
              options={PAGE_SIZES.map((size) => ({
                value: String(size) as '20' | '50' | '100',
                label: t('ips.pagination.perPage', { count: size }),
              }))}
              onChange={(limit) => update({ limit: Number(limit) })}
            />
            <Button
              variant="outline"
              size="icon-sm"
              aria-label={t('ips.pagination.previous')}
              disabled={filters.page <= 1}
              onClick={() => update({ page: filters.page - 1 })}
            >
              <ChevronLeft />
            </Button>
            <span className="text-foreground">{t('ips.pagination.page', { page: filters.page, pages })}</span>
            <Button
              variant="outline"
              size="icon-sm"
              aria-label={t('ips.pagination.next')}
              disabled={filters.page >= pages}
              onClick={() => update({ page: filters.page + 1 })}
            >
              <ChevronRight />
            </Button>
          </div>
        </div>
      </section>

      <IpDialog open={dialog.open} entry={shownEntry} onClose={() => setDialog((d) => ({ ...d, open: false }))} />
    </>
  );
}
