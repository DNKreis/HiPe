import { IP_LISTS } from '@hipe/shared/constants.ts';
import type { ThreatFeedCatalogItem } from '@hipe/shared/schemas/admin.schemas.ts';
import type { IpList } from '@hipe/shared/types/ip.types.ts';
import { RefreshCw } from 'lucide-react';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Badge } from '#components/ui/badge';
import { Button } from '#components/ui/button';
import { Dialog, DialogBody, DialogContent, DialogFooter, DialogHeader, DialogTitle } from '#components/ui/dialog';
import { apiErrorMessage } from '../../api/errors.ts';
import { useApplyThreatFeedCatalog, useRefreshThreatFeedCatalog } from '../../hooks/useThreatFeedMutations.tsx';
import { useThreatFeedCatalog } from '../../hooks/useThreatFeeds.tsx';
import { formatRelative } from '../../lib/format.ts';
import { ListBadge } from '../ips/badges.tsx';

const STATUS_BADGE: Record<ThreatFeedCatalogItem['status'], 'accent' | 'neutral' | 'watch' | 'outline'> = {
  available: 'accent',
  installed: 'neutral',
  update: 'watch',
  unsupported: 'outline',
};

const isList = (value: string | undefined): value is IpList => IP_LISTS.includes(value as IpList);

// "2026-10-25" in the reader's language, without a time zone shift.
function formatRevision(revision: string, language: string): string {
  const date = new Date(`${revision}T00:00:00`);
  return Number.isNaN(date.getTime()) ? revision : date.toLocaleDateString(language);
}

// The catalog sources: adds the chosen ones, or brings the flagged ones in line with the catalog.
export default function CatalogDialog({
  open,
  onClose,
  onApplied,
}: {
  open: boolean;
  onClose: () => void;
  onApplied: (text: string) => void;
}) {
  const { t, i18n } = useTranslation();
  const { data: catalog, isPending, isError, error: loadError } = useThreatFeedCatalog(open);
  const apply = useApplyThreatFeedCatalog();
  const refresh = useRefreshThreatFeedCatalog();
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [error, setError] = useState<string | null>(null);

  const selectable = (catalog?.entries ?? [])
    .filter((e) => e.status === 'available' || e.status === 'update')
    .map((e) => e.name);
  const allChecked = selectable.length > 0 && selectable.every((name) => selected.has(name));

  function close() {
    setSelected(new Set());
    setError(null);
    onClose();
  }

  function toggle(name: string) {
    setSelected((current) => {
      const next = new Set(current);
      if (next.has(name)) next.delete(name);
      else next.add(name);
      return next;
    });
  }

  async function submit() {
    setError(null);
    try {
      const result = await apply.mutateAsync([...selected]);
      onApplied(t('feeds.catalog.applied', { created: result.created.length, updated: result.updated.length }));
      close();
    } catch (err) {
      setError(apiErrorMessage(err));
    }
  }

  return (
    <Dialog open={open} onOpenChange={(next) => !next && close()}>
      <DialogContent closeLabel={t('common.close')} className="sm:max-w-3xl">
        <DialogHeader>
          <DialogTitle>{t('feeds.catalog.title')}</DialogTitle>
          <p className="text-sm text-muted-foreground">{t('feeds.catalog.intro')}</p>
        </DialogHeader>
        <DialogBody>
          {catalog && (
            <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[13px]">
              <span className={catalog.remoteError ? 'text-destructive' : 'text-muted-foreground'}>
                {catalog.remoteError
                  ? t('feeds.catalog.remoteError', { error: catalog.remoteError })
                  : catalog.origin === 'remote'
                    ? t('feeds.catalog.origin.remote', {
                        url: catalog.url,
                        when: catalog.fetchedAt ? formatRelative(catalog.fetchedAt) : '',
                      })
                    : t(`feeds.catalog.origin.${catalog.origin}`)}
                {catalog.revision &&
                  !catalog.remoteError &&
                  ` ${t('feeds.catalog.revision', { date: formatRevision(catalog.revision, i18n.language) })}`}
              </span>
              {catalog.url && (
                <Button
                  variant="soft"
                  size="sm"
                  disabled={refresh.isPending}
                  onClick={() => refresh.mutate(undefined, { onError: (err) => setError(apiErrorMessage(err)) })}
                >
                  <RefreshCw className={refresh.isPending ? 'animate-spin' : undefined} />
                  {t('feeds.catalog.refresh')}
                </Button>
              )}
            </div>
          )}

          {isPending && <p className="text-sm text-muted-foreground">{t('feeds.catalog.loading')}</p>}
          {isError && <p className="text-sm text-destructive">{apiErrorMessage(loadError)}</p>}

          {catalog && (
            <div className="overflow-hidden rounded-lg border">
              <label className="flex items-center gap-3 border-b bg-muted/40 px-3 py-2 text-sm">
                <input
                  type="checkbox"
                  className="size-4 accent-primary"
                  checked={allChecked}
                  disabled={selectable.length === 0}
                  onChange={(e) => setSelected(e.target.checked ? new Set(selectable) : new Set())}
                />
                {t('feeds.catalog.selectAll')}
              </label>
              <ul className="divide-y">
                {catalog.entries.map((entry) => {
                  const locked = entry.status === 'installed' || entry.status === 'unsupported';
                  return (
                    <li key={entry.name}>
                      <label
                        className={`flex items-start gap-3 px-3 py-2.5 ${locked ? 'opacity-60' : 'cursor-pointer'}`}
                      >
                        <input
                          type="checkbox"
                          className="mt-0.5 size-4 shrink-0 accent-primary"
                          aria-label={entry.name}
                          checked={selected.has(entry.name)}
                          disabled={locked}
                          onChange={() => toggle(entry.name)}
                        />
                        <span className="flex min-w-0 flex-1 flex-col gap-0.5">
                          <span className="flex flex-wrap items-center gap-2">
                            <span className="font-medium">{entry.name}</span>
                            {isList(entry.list ?? 'blacklist') ? (
                              <ListBadge list={(entry.list ?? 'blacklist') as IpList} />
                            ) : (
                              <Badge variant="outline">{entry.list}</Badge>
                            )}
                            {entry.category && (
                              <span className="text-[13px] text-muted-foreground">
                                {t(`ips.categories.${entry.category}` as 'ips.categories.other', {
                                  defaultValue: entry.category,
                                })}
                              </span>
                            )}
                          </span>
                          {entry.description && (
                            <span className="text-[13px] text-muted-foreground">{entry.description}</span>
                          )}
                          {entry.url && (
                            <span className="truncate font-mono text-[12px] text-muted-foreground" title={entry.url}>
                              {entry.url}
                            </span>
                          )}
                          {entry.unsupportedReason && (
                            <span className="text-[13px] text-watch">
                              {t('feeds.catalog.unsupportedHint', { reason: entry.unsupportedReason })}
                            </span>
                          )}
                        </span>
                        <Badge variant={STATUS_BADGE[entry.status]} className="shrink-0">
                          {t(`feeds.catalog.status.${entry.status}`)}
                        </Badge>
                      </label>
                    </li>
                  );
                })}
              </ul>
            </div>
          )}

          {error && (
            <p role="alert" className="text-sm text-destructive">
              {error}
            </p>
          )}
        </DialogBody>
        <DialogFooter>
          <Button type="button" variant="outline" onClick={close}>
            {t('common.cancel')}
          </Button>
          <Button type="button" disabled={selected.size === 0 || apply.isPending} onClick={submit}>
            {apply.isPending ? t('feeds.catalog.applying') : t('feeds.catalog.apply', { count: selected.size })}
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
