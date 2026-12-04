import type { CrowdSecAllowlistItem, CrowdSecInstance } from '@hipe/shared/types/crowdsec.types.ts';
import { Info, Plus, RefreshCw, Search } from 'lucide-react';
import { useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Badge } from '#components/ui/badge';
import { Button } from '#components/ui/button';
import { Input } from '#components/ui/input';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '#components/ui/table';
import { apiErrorMessage } from '../../api/errors.ts';
import CountryFlag from '../../components/CountryFlag.tsx';
import FilterSelect from '../../components/form/FilterSelect.tsx';
import { useCrowdSecAllowlists } from '../../hooks/useCrowdSec.tsx';
import { useCreateCrowdSecAllowlist } from '../../hooks/useCrowdSecMutations.tsx';
import { formatDateTime, formatRelative } from '../../lib/format.ts';
import { AddAllowlistDialog, RemoveAllowlistDialog } from './AllowlistDialogs.tsx';
import { connectorError } from './shared.ts';

// CrowdSec allowlists: read through the LAPI (machine account), changed through the relay when one is configured.
export default function AllowlistsTab({
  instances,
  onBan,
}: {
  instances: CrowdSecInstance[];
  onBan: (target: string) => void;
}) {
  const { t } = useTranslation();
  const [search, setSearch] = useState('');
  const [instanceId, setInstanceId] = useState<string | undefined>();
  const [list, setList] = useState<string | undefined>();
  const [removing, setRemoving] = useState<CrowdSecAllowlistItem | null>(null);
  const [adding, setAdding] = useState(false);
  const [createError, setCreateError] = useState<string | null>(null);
  const create = useCreateCrowdSecAllowlist();

  const { data, isPending, isFetching, refetch } = useCrowdSecAllowlists(instanceId ? [instanceId] : undefined, true);
  const perInstance = data?.instances ?? [];
  const writable = new Map(perInstance.map((i) => [i.instanceId, i.writable]));

  const rows = useMemo(() => {
    const needle = search.trim().toLowerCase();
    return (data?.data ?? []).filter(
      (d) =>
        (!list || d.allowlist === list) &&
        (!needle ||
          d.value.toLowerCase().includes(needle) ||
          (d.description ?? '').toLowerCase().includes(needle) ||
          d.allowlist.toLowerCase().includes(needle))
    );
  }, [data, search, list]);

  const listNames = [...new Set(perInstance.flatMap((i) => i.lists.map((l) => l.name)))].sort();
  const failed = perInstance.filter((i) => !i.ok);
  const readOnly = perInstance.filter((i) => i.ok && !i.writable);
  // A writable instance whose managed list does not exist yet: offer to create it.
  const missingManaged = perInstance.filter(
    (i) => i.ok && i.writable && !i.lists.some((l) => l.name === i.managedList)
  );
  const head = 'text-xs font-semibold uppercase tracking-wide text-muted-foreground';

  return (
    <>
      <div className="mb-4 flex flex-wrap items-center gap-2">
        <div className="relative w-full sm:w-[300px]">
          <Search className="absolute top-2.5 left-3 size-4 text-muted-foreground" aria-hidden="true" />
          <Input
            type="search"
            className="pl-9"
            placeholder={t('crowdsec.allowlists.search')}
            aria-label={t('crowdsec.allowlists.search')}
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </div>
        <FilterSelect
          label={t('crowdsec.decisions.instance')}
          value={instanceId}
          allLabel={t('crowdsec.decisions.allInstances')}
          options={instances.filter((i) => i.active).map((i) => ({ value: i._id as string, label: i.name }))}
          onChange={setInstanceId}
        />
        {listNames.length > 1 && (
          <FilterSelect
            label={t('crowdsec.allowlists.list')}
            value={list}
            allLabel={t('crowdsec.allowlists.allLists')}
            options={listNames.map((name) => ({ value: name, label: name }))}
            onChange={setList}
          />
        )}
        <div className="flex-1" />
        <Button variant="outline" onClick={() => refetch()} disabled={isFetching}>
          <RefreshCw className={isFetching ? 'animate-spin' : undefined} />
          {t('crowdsec.decisions.refresh')}
        </Button>
        <Button onClick={() => setAdding(true)} disabled={!perInstance.some((i) => i.writable)}>
          <Plus />
          {t('crowdsec.allowlists.add')}
        </Button>
      </div>

      {failed.length > 0 && (
        <div className="mb-3 rounded-lg border border-watch/40 bg-watch-soft p-3 text-sm text-watch">
          {failed.map((p) => (
            <p key={p.instanceId}>
              {t('crowdsec.allowlists.readFailed', { name: p.instanceName, error: connectorError(p.error) })}
            </p>
          ))}
        </div>
      )}
      {readOnly.length > 0 && (
        <p className="mb-3 flex gap-2 rounded-lg border bg-muted p-3 text-[13px] text-muted-foreground">
          <Info className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
          {t('crowdsec.allowlists.readOnly', { names: readOnly.map((i) => i.instanceName).join(', ') })}
        </p>
      )}
      {missingManaged.map((i) => (
        <div
          key={i.instanceId}
          className="mb-3 flex flex-wrap items-center gap-2 rounded-lg border bg-muted p-3 text-[13px] text-muted-foreground"
        >
          <span className="flex-1">
            {t('crowdsec.allowlists.managedMissing', { list: i.managedList, name: i.instanceName })}
          </span>
          <Button
            size="sm"
            variant="outline"
            disabled={create.isPending}
            onClick={async () => {
              setCreateError(null);
              try {
                await create.mutateAsync({ instanceId: i.instanceId });
              } catch (err) {
                setCreateError(apiErrorMessage(err));
              }
            }}
          >
            {t('crowdsec.allowlists.createManaged')}
          </Button>
          {createError && <p className="w-full text-destructive">{createError}</p>}
        </div>
      ))}

      <section className="overflow-hidden rounded-xl border bg-card">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead className={head}>{t('crowdsec.allowlists.columns.value')}</TableHead>
              <TableHead className={head}>{t('crowdsec.allowlists.columns.list')}</TableHead>
              <TableHead className={head}>{t('crowdsec.allowlists.columns.comment')}</TableHead>
              <TableHead className={head}>{t('crowdsec.allowlists.columns.expires')}</TableHead>
              <TableHead className={head}>{t('crowdsec.decisions.columns.hipe')}</TableHead>
              <TableHead />
            </TableRow>
          </TableHeader>
          <TableBody>
            {(isPending || rows.length === 0) && (
              <TableRow>
                <TableCell colSpan={6} className="py-8 text-center text-muted-foreground">
                  {isPending ? t('common.loading') : t('crowdsec.allowlists.empty')}
                </TableCell>
              </TableRow>
            )}
            {rows.map((d) => {
              const canEdit = writable.get(d.instanceId) === true && !d.consoleManaged;
              return (
                <TableRow key={`${d.instanceId}:${d.allowlist}:${d.value}`}>
                  <TableCell className="font-mono">
                    <CountryFlag geo={d.geo} className="mr-2" />
                    {d.value}
                  </TableCell>
                  <TableCell>
                    <span className="font-mono text-[13px]">{d.allowlist}</span>
                    {d.consoleManaged && (
                      <Badge variant="neutral" className="ml-1.5">
                        {t('crowdsec.allowlists.console')}
                      </Badge>
                    )}
                    <span className="block text-[12px] text-muted-foreground">{d.instanceName}</span>
                  </TableCell>
                  <TableCell className="max-w-[240px] break-words text-muted-foreground">
                    {d.description ?? '—'}
                  </TableCell>
                  <TableCell title={d.expiresAt ? formatDateTime(d.expiresAt) : undefined}>
                    {d.expiresAt ? formatRelative(d.expiresAt) : t('crowdsec.allowlists.never')}
                  </TableCell>
                  <TableCell className="space-x-1 whitespace-nowrap">
                    {d.hipeWhitelist === 'exact' && (
                      <Badge variant="allow">{t('crowdsec.decisions.whitelisted')}</Badge>
                    )}
                    {d.hipeWhitelist === 'covered' && (
                      <Badge variant="allow">{t('crowdsec.allowlists.coveredByWhitelist')}</Badge>
                    )}
                    {d.inHipeBlacklist && <Badge variant="block">{t('crowdsec.decisions.inBlacklist')}</Badge>}
                  </TableCell>
                  <TableCell className="text-right">
                    <Button
                      size="sm"
                      variant="outline"
                      disabled={!canEdit}
                      title={
                        canEdit
                          ? undefined
                          : t(d.consoleManaged ? 'crowdsec.allowlists.consoleHint' : 'crowdsec.allowlists.noRelayHint')
                      }
                      onClick={() => setRemoving(d)}
                    >
                      {t('crowdsec.allowlists.remove')}
                    </Button>
                  </TableCell>
                </TableRow>
              );
            })}
          </TableBody>
        </Table>
        {rows.length > 0 && (
          <div className="border-t px-4 py-3 text-sm text-muted-foreground">
            {t('crowdsec.allowlists.total', { count: rows.length })}
          </div>
        )}
      </section>

      <RemoveAllowlistDialog item={removing} onClose={() => setRemoving(null)} onBan={onBan} />
      <AddAllowlistDialog open={adding} instances={perInstance} onClose={() => setAdding(false)} />
    </>
  );
}
