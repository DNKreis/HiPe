import type { ThreatFeedSource } from '@hipe/shared/types/threatFeed.types.ts';
import { LibraryBig, Plus, RefreshCw } from 'lucide-react';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Badge } from '#components/ui/badge';
import { Button } from '#components/ui/button';
import { DropdownMenuItem, DropdownMenuSeparator } from '#components/ui/dropdown-menu';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '#components/ui/table';
import { cn } from '#lib/utils';
import { apiErrorMessage } from '../../api/errors.ts';
import { useConfirm } from '../../components/layout/ConfirmDialog.tsx';
import PageHeader from '../../components/layout/PageHeader.tsx';
import RowMenu from '../../components/layout/RowMenu.tsx';
import { SkeletonRows } from '../../components/layout/Skeleton.tsx';
import {
  useDeleteThreatFeedSource,
  useSetThreatFeedSourcesActive,
  useTriggerThreatFeedSourceSync,
  useTriggerThreatFeedSync,
} from '../../hooks/useThreatFeedMutations.tsx';
import { useThreatFeedSources } from '../../hooks/useThreatFeeds.tsx';
import { formatDateTime, formatRelative } from '../../lib/format.ts';
import { ListBadge } from '../ips/badges.tsx';
import CatalogDialog from './CatalogDialog.tsx';
import FeedDialog from './FeedDialog.tsx';

function LastSync({ source }: { source: ThreatFeedSource }) {
  const { t } = useTranslation();
  const summary = source.lastSyncSummary;
  if (!source.lastSyncAt) return <span className="text-muted-foreground">{t('feeds.never')}</span>;
  const skipped = (summary?.skippedInvalid ?? 0) + (summary?.skippedCovered ?? 0) + (summary?.skippedRfc1918 ?? 0);
  return (
    <div className="flex flex-col">
      <span title={formatDateTime(source.lastSyncAt)}>{formatRelative(source.lastSyncAt)}</span>
      {summary?.error ? (
        <span className="text-[12.5px] text-destructive">{t('feeds.failed', { error: summary.error })}</span>
      ) : (
        summary && (
          <span className="text-[12.5px] text-muted-foreground">
            {t('feeds.summary', { created: summary.created, refreshed: summary.refreshed })}
            {skipped > 0 && ` · ${t('feeds.skipped', { count: skipped })}`}
          </span>
        )
      )}
    </div>
  );
}

export default function ThreatFeedsPage() {
  const { t } = useTranslation();
  const { data: sources = [], isPending, isError, error } = useThreatFeedSources();
  const syncAll = useTriggerThreatFeedSync();
  const syncOne = useTriggerThreatFeedSourceSync();
  const setActive = useSetThreatFeedSourcesActive();
  const remove = useDeleteThreatFeedSource();
  const { confirm, dialog } = useConfirm();

  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [editing, setEditing] = useState<{ open: boolean; source: ThreatFeedSource | null }>({
    open: false,
    source: null,
  });
  const [catalogOpen, setCatalogOpen] = useState(false);
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null);
  // Sources being synchronised from their row (several can run at once).
  const [syncing, setSyncing] = useState<Set<string>>(new Set());

  async function run(action: () => Promise<string | undefined>) {
    setMessage(null);
    try {
      const text = await action();
      if (text) setMessage({ ok: true, text });
    } catch (err) {
      setMessage({ ok: false, text: apiErrorMessage(err) });
    }
  }

  async function syncSource(source: ThreatFeedSource) {
    const id = source._id as string;
    setSyncing((current) => new Set(current).add(id));
    try {
      await run(async () => {
        const result = await syncOne.mutateAsync(id);
        return result.error
          ? t('feeds.syncFailed', { name: source.name, error: result.error })
          : t('feeds.syncSourceDone', { name: source.name, created: result.created, refreshed: result.refreshed });
      });
    } finally {
      setSyncing((current) => {
        const next = new Set(current);
        next.delete(id);
        return next;
      });
    }
  }

  function toggle(id: string) {
    setSelected((current) => {
      const next = new Set(current);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  const active = sources.filter((s) => s.active).length;
  const allChecked = sources.length > 0 && sources.every((s) => selected.has(s._id as string));
  const head = 'text-xs font-semibold uppercase tracking-wide text-muted-foreground';

  return (
    <>
      <PageHeader
        title={t('nav.threatFeeds')}
        subtitle={isPending ? undefined : t('feeds.subtitle', { count: sources.length, active })}
        actions={
          <>
            <Button
              variant="soft"
              className="min-w-48"
              disabled={syncAll.isPending}
              onClick={() =>
                run(async () => {
                  const result = await syncAll.mutateAsync();
                  return t('feeds.syncDone', { created: result.totalCreated });
                })
              }
            >
              <RefreshCw className={syncAll.isPending ? 'animate-spin' : undefined} />
              {syncAll.isPending ? t('feeds.syncing') : t('feeds.syncAll')}
            </Button>
            <Button variant="outline" onClick={() => setCatalogOpen(true)}>
              <LibraryBig />
              {t('feeds.catalog.button')}
            </Button>
            <Button onClick={() => setEditing({ open: true, source: null })}>
              <Plus />
              {t('feeds.add')}
            </Button>
          </>
        }
      />
      <p className="-mt-2 mb-4 max-w-3xl text-sm text-muted-foreground">{t('feeds.intro')}</p>

      {/* Reserved line for the outcome of an action. */}
      <p role="status" className={cn('mb-2 min-h-5 text-sm', message?.ok ? 'text-allow' : 'text-destructive')}>
        {message?.text}
      </p>

      <section className="relative overflow-hidden rounded-xl border bg-card">
        {selected.size > 0 && (
          // Laid over the table header: selecting rows does not push the table down.
          <div className="absolute inset-x-0 top-0 z-10 flex h-10 items-center gap-2.5 border-b bg-primary-soft px-4 text-sm whitespace-nowrap">
            <strong className="text-primary">{t('feeds.bulk.selected', { count: selected.size })}</strong>
            <div className="flex-1" />
            {[true, false].map((value) => (
              <Button
                key={String(value)}
                variant="outline"
                size="sm"
                disabled={setActive.isPending}
                onClick={() =>
                  run(async () => {
                    await setActive.mutateAsync({ ids: [...selected], active: value });
                    setSelected(new Set());
                    return undefined;
                  })
                }
              >
                {value ? t('feeds.bulk.enable') : t('feeds.bulk.disable')}
              </Button>
            ))}
            <Button variant="ghost" size="sm" onClick={() => setSelected(new Set())}>
              {t('common.cancel')}
            </Button>
          </div>
        )}
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead className="w-10">
                <input
                  type="checkbox"
                  className="size-4 accent-primary"
                  aria-label={t('ips.columns.selectPage')}
                  checked={allChecked}
                  onChange={(e) =>
                    setSelected(e.target.checked ? new Set(sources.map((s) => s._id as string)) : new Set())
                  }
                />
              </TableHead>
              <TableHead className={head}>{t('feeds.columns.name')}</TableHead>
              <TableHead className={head}>{t('feeds.columns.list')}</TableHead>
              <TableHead className={head}>{t('feeds.columns.category')}</TableHead>
              <TableHead className={head}>{t('feeds.columns.format')}</TableHead>
              <TableHead className={head}>{t('feeds.columns.lastSync')}</TableHead>
              <TableHead className={head}>{t('feeds.columns.state')}</TableHead>
              <TableHead className="w-20" />
            </TableRow>
          </TableHeader>
          <TableBody>
            {isPending && (
              <TableRow>
                <TableCell colSpan={8} className="p-0">
                  <SkeletonRows rows={6} rowClassName="h-[61px]" />
                </TableCell>
              </TableRow>
            )}
            {!isPending && (isError || sources.length === 0) && (
              <TableRow>
                <TableCell
                  colSpan={8}
                  className={`py-8 text-center ${isError ? 'text-destructive' : 'text-muted-foreground'}`}
                >
                  {isError ? apiErrorMessage(error) : t('feeds.empty')}
                </TableCell>
              </TableRow>
            )}
            {sources.map((source) => {
              const id = source._id as string;
              return (
                <TableRow key={id} className={source.active ? undefined : 'opacity-60'}>
                  <TableCell>
                    <input
                      type="checkbox"
                      className="size-4 accent-primary"
                      aria-label={`${t('ips.columns.select')} ${source.name}`}
                      checked={selected.has(id)}
                      onChange={() => toggle(id)}
                    />
                  </TableCell>
                  <TableCell className="max-w-[320px]">
                    <button
                      type="button"
                      className="block font-medium hover:text-primary"
                      onClick={() => setEditing({ open: true, source })}
                    >
                      {source.name}
                    </button>
                    <span className="block truncate font-mono text-[12px] text-muted-foreground" title={source.url}>
                      {source.url}
                    </span>
                  </TableCell>
                  <TableCell>
                    <ListBadge list={source.list} />
                  </TableCell>
                  <TableCell>{t(`ips.categories.${source.category}`)}</TableCell>
                  <TableCell title={t(`feeds.formats.${source.format}`)}>
                    {t(`feeds.formatShort.${source.format}`)}
                  </TableCell>
                  <TableCell>
                    <LastSync source={source} />
                  </TableCell>
                  <TableCell>
                    <Badge variant={source.active ? 'allow' : 'neutral'}>
                      {t(source.active ? 'feeds.states.active' : 'feeds.states.inactive')}
                    </Badge>
                  </TableCell>
                  <TableCell>
                    <div className="flex items-center justify-end gap-1">
                      <Button
                        variant="soft"
                        size="icon-sm"
                        aria-label={t('feeds.syncSource', { name: source.name })}
                        title={t('feeds.menu.sync')}
                        disabled={syncing.has(id)}
                        onClick={() => syncSource(source)}
                      >
                        <RefreshCw className={cn(syncing.has(id) && 'animate-spin')} />
                      </Button>
                      <RowMenu label={t('access.rowMenu', { name: source.name })}>
                        <DropdownMenuItem onClick={() => setEditing({ open: true, source })}>
                          {t('feeds.menu.edit')}
                        </DropdownMenuItem>
                        <DropdownMenuItem
                          onClick={() =>
                            run(async () => {
                              await setActive.mutateAsync({ ids: [id], active: !source.active });
                              return undefined;
                            })
                          }
                        >
                          {source.active ? t('feeds.menu.disable') : t('feeds.menu.enable')}
                        </DropdownMenuItem>
                        <DropdownMenuSeparator />
                        <DropdownMenuItem
                          variant="destructive"
                          onClick={() =>
                            confirm({
                              title: t('feeds.deleteTitle', { name: source.name }),
                              text: t('feeds.deleteText'),
                              action: t('common.delete'),
                              run: () =>
                                run(async () => {
                                  await remove.mutateAsync(id);
                                  return undefined;
                                }),
                            })
                          }
                        >
                          {t('common.delete')}
                        </DropdownMenuItem>
                      </RowMenu>
                    </div>
                  </TableCell>
                </TableRow>
              );
            })}
          </TableBody>
        </Table>
      </section>

      <FeedDialog
        open={editing.open}
        source={editing.source}
        onClose={() => setEditing((current) => ({ ...current, open: false }))}
      />
      <CatalogDialog
        open={catalogOpen}
        onClose={() => setCatalogOpen(false)}
        onApplied={(text) => setMessage({ ok: true, text })}
      />
      {dialog}
    </>
  );
}
