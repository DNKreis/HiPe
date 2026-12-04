import type { CrowdSecInstance } from '@hipe/shared/types/crowdsec.types.ts';
import { ChevronLeft, ChevronRight, RefreshCw, Search } from 'lucide-react';
import { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Badge } from '#components/ui/badge';
import { Button } from '#components/ui/button';
import { Input } from '#components/ui/input';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '#components/ui/table';
import CountryFlag from '../../components/CountryFlag.tsx';
import FilterSelect from '../../components/form/FilterSelect.tsx';
import { useCrowdSecDecisions } from '../../hooks/useCrowdSec.tsx';
import { formatDateTime, formatRelative } from '../../lib/format.ts';
import { UnblockDialog } from './ActionDialogs.tsx';
import { connectorError } from './shared.ts';

const PAGE_SIZE = 25;

function ipv4ToInt(ip: string): number | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  let n = 0;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p) || Number(p) > 255) return null;
    n = n * 256 + Number(p);
  }
  return n;
}

// UI hint only (the server decides): does the IPv4 range `cidr` contain `target`? No hint for IPv6: the unblock
// result reports covering ranges anyway.
function ipv4RangeContains(cidr: string, target: string): boolean {
  const [net, bits] = cidr.split('/');
  const prefix = Number(bits);
  const netInt = ipv4ToInt(net);
  const [targetIp, targetBits] = target.split('/');
  const targetInt = ipv4ToInt(targetIp);
  if (netInt === null || targetInt === null || !Number.isInteger(prefix) || prefix < 0 || prefix > 32) return false;
  if (targetBits !== undefined && Number(targetBits) < prefix) return false;
  const size = 2 ** (32 - prefix);
  return Math.floor(netInt / size) === Math.floor(targetInt / size);
}

export default function DecisionsTab({ instances }: { instances: CrowdSecInstance[] }) {
  const { t } = useTranslation();
  const [text, setText] = useState('');
  const [search, setSearch] = useState('');
  const [instanceId, setInstanceId] = useState<string | undefined>();
  const [allOrigins, setAllOrigins] = useState(false);
  const [page, setPage] = useState(1);
  const [unblock, setUnblock] = useState<{ target: string; covering: boolean } | null>(null);

  useEffect(() => {
    const timer = setTimeout(() => {
      setSearch(text.trim());
      setPage(1);
    }, 300);
    return () => clearTimeout(timer);
  }, [text]);

  const { data, isPending, isFetching, refetch } = useCrowdSecDecisions(
    { search, instanceIds: instanceId ? [instanceId] : undefined, allOrigins, page, limit: PAGE_SIZE },
    true
  );
  const rows = data?.data ?? [];
  const problems = (data?.instances ?? []).filter((i) => !i.ok || i.truncated);
  const pages = Math.max(1, data?.pagination.totalPages ?? 1);
  const head = 'text-xs font-semibold uppercase tracking-wide text-muted-foreground';

  return (
    <>
      <div className="mb-4 flex flex-wrap items-center gap-2">
        <div className="relative w-full sm:w-[300px]">
          <Search className="absolute top-2.5 left-3 size-4 text-muted-foreground" aria-hidden="true" />
          <Input
            type="search"
            className="pl-9"
            placeholder={t('crowdsec.decisions.search')}
            aria-label={t('crowdsec.decisions.search')}
            value={text}
            onChange={(e) => setText(e.target.value)}
          />
        </div>
        <FilterSelect
          label={t('crowdsec.decisions.instance')}
          value={instanceId}
          allLabel={t('crowdsec.decisions.allInstances')}
          options={instances.filter((i) => i.active).map((i) => ({ value: i._id as string, label: i.name }))}
          onChange={(value) => {
            setInstanceId(value);
            setPage(1);
          }}
        />
        <label className="flex items-center gap-2 text-sm">
          <input
            type="checkbox"
            className="size-4 accent-primary"
            checked={allOrigins}
            onChange={(e) => {
              setAllOrigins(e.target.checked);
              setPage(1);
            }}
          />
          {t('crowdsec.decisions.allOrigins')}
        </label>
        <div className="flex-1" />
        <Button variant="outline" onClick={() => refetch()} disabled={isFetching}>
          <RefreshCw className={isFetching ? 'animate-spin' : undefined} />
          {t('crowdsec.decisions.refresh')}
        </Button>
      </div>

      {problems.length > 0 && (
        <div className="mb-3 rounded-lg border border-watch/40 bg-watch-soft p-3 text-sm text-watch">
          {problems.map((p) => (
            <p key={p.instanceId}>
              {p.ok
                ? t('crowdsec.decisions.truncated', { name: p.instanceName })
                : t('crowdsec.decisions.readFailed', { name: p.instanceName, error: connectorError(p.error) })}
            </p>
          ))}
        </div>
      )}

      <section className="overflow-hidden rounded-xl border bg-card">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead className={head}>{t('crowdsec.decisions.columns.target')}</TableHead>
              <TableHead className={head}>{t('crowdsec.decisions.columns.instance')}</TableHead>
              <TableHead className={head}>{t('crowdsec.decisions.columns.scenario')}</TableHead>
              <TableHead className={head}>{t('crowdsec.decisions.columns.origin')}</TableHead>
              <TableHead className={head}>{t('crowdsec.decisions.columns.expires')}</TableHead>
              <TableHead className={head}>{t('crowdsec.decisions.columns.hipe')}</TableHead>
              <TableHead />
            </TableRow>
          </TableHeader>
          <TableBody>
            {(isPending || rows.length === 0) && (
              <TableRow>
                <TableCell colSpan={7} className="py-8 text-center text-muted-foreground">
                  {isPending ? t('common.loading') : t('crowdsec.decisions.empty')}
                </TableCell>
              </TableRow>
            )}
            {rows.map((d) => (
              <TableRow key={`${d.instanceId}:${d.id}`}>
                <TableCell className="font-mono">
                  <CountryFlag geo={d.geo} className="mr-2" />
                  {d.value}
                  {d.scope.toLowerCase() === 'range' && (
                    <span className="ml-1.5 font-sans text-[12px] text-muted-foreground">
                      ({t('crowdsec.decisions.range')})
                    </span>
                  )}
                </TableCell>
                <TableCell>{d.instanceName}</TableCell>
                <TableCell className="max-w-[260px] break-all text-muted-foreground">
                  {d.scenario}
                  {d.type !== 'ban' && (
                    <Badge variant="neutral" className="ml-1.5">
                      {d.type}
                    </Badge>
                  )}
                </TableCell>
                <TableCell className="text-muted-foreground">{d.origin}</TableCell>
                <TableCell title={formatDateTime(d.expiresAt)}>
                  {d.expiresAt ? formatRelative(d.expiresAt) : '—'}
                </TableCell>
                <TableCell className="space-x-1 whitespace-nowrap">
                  {d.inHipeBlacklist && <Badge variant="block">{t('crowdsec.decisions.inBlacklist')}</Badge>}
                  {d.coveredByWhitelist && <Badge variant="allow">{t('crowdsec.decisions.whitelisted')}</Badge>}
                </TableCell>
                <TableCell className="text-right">
                  <Button
                    size="sm"
                    variant="outline"
                    onClick={() =>
                      setUnblock({
                        target: d.value,
                        covering: rows.some(
                          (r) =>
                            r.instanceId === d.instanceId &&
                            r.id !== d.id &&
                            r.scope.toLowerCase() === 'range' &&
                            ipv4RangeContains(r.value, d.value)
                        ),
                      })
                    }
                  >
                    {t('crowdsec.decisions.unblock')}
                  </Button>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
        {data && data.pagination.total > 0 && (
          <div className="flex items-center justify-between border-t px-4 py-3 text-sm text-muted-foreground">
            <span>{t('crowdsec.decisions.total', { count: data.pagination.total })}</span>
            <div className="flex items-center gap-1.5">
              <Button
                variant="outline"
                size="icon-sm"
                aria-label={t('ips.pagination.previous')}
                disabled={page <= 1}
                onClick={() => setPage((p) => p - 1)}
              >
                <ChevronLeft />
              </Button>
              <span className="text-foreground">{t('ips.pagination.page', { page, pages })}</span>
              <Button
                variant="outline"
                size="icon-sm"
                aria-label={t('ips.pagination.next')}
                disabled={page >= pages}
                onClick={() => setPage((p) => p + 1)}
              >
                <ChevronRight />
              </Button>
            </div>
          </div>
        )}
      </section>

      <UnblockDialog
        target={unblock?.target ?? null}
        coveringRanges={unblock?.covering ?? false}
        onClose={() => setUnblock(null)}
      />
    </>
  );
}
