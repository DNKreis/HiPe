import type { IpEntry } from '@hipe/shared/types/ip.types.ts';
import { useTranslation } from 'react-i18next';
import { Switch } from '#components/ui/switch';
import { cn } from '#lib/utils';
import CountryFlag from '../../components/CountryFlag.tsx';
import { SkeletonRows } from '../../components/layout/Skeleton.tsx';
import { formatDateTime, formatRelative } from '../../lib/format.ts';
import { isWholeSpace, ListBadge, StatusBadge, WholeSpaceBadge } from './badges.tsx';

// Columns: selection, CIDR, list, source, categories, expiry, status.
const GRID =
  'grid grid-cols-[40px_minmax(180px,1.3fr)_120px_130px_minmax(140px,1fr)_130px_120px] items-center gap-x-3 px-4';

function Expiry({ entry }: { entry: IpEntry }) {
  const { t } = useTranslation();
  if (!entry.expiresAt) return <span className="text-muted-foreground">{t('ips.permanent')}</span>;
  if (Date.parse(entry.expiresAt) <= Date.now())
    return <span className="text-muted-foreground">{t('ips.expired')}</span>;
  return <span title={formatDateTime(entry.expiresAt)}>{formatRelative(entry.expiresAt)}</span>;
}

export default function IpTable({
  entries,
  selectable,
  selected,
  onToggle,
  onTogglePage,
  onOpen,
  openId,
  emptyText,
  loading = false,
  onToggleActive,
  pendingActive,
}: {
  entries: IpEntry[];
  selectable: boolean;
  selected: Set<string>;
  onToggle: (id: string) => void;
  onTogglePage: (checked: boolean) => void;
  onOpen: (entry: IpEntry) => void;
  openId: string | null;
  emptyText: string;
  loading?: boolean;
  // People who can change entries get a switch in the Status column; the others a badge.
  onToggleActive?: (entry: IpEntry, active: boolean) => void;
  // State being applied per entry id: the switch shows it at once and ignores clicks until the list catches up.
  pendingActive?: ReadonlyMap<string, boolean>;
}) {
  const { t } = useTranslation();
  const pageChecked = entries.length > 0 && entries.every((e) => selected.has(e._id as string));

  return (
    <div className="overflow-x-auto">
      <table aria-label={t('nav.ips')} className="block min-w-[920px]">
        <thead className="block">
          <tr className={cn(GRID, 'h-12 border-b text-xs font-semibold uppercase tracking-wide text-muted-foreground')}>
            <th scope="col" className="text-left font-semibold">
              {selectable && (
                <input
                  type="checkbox"
                  className="size-4 accent-primary"
                  aria-label={t('ips.columns.selectPage')}
                  checked={pageChecked}
                  onChange={(e) => onTogglePage(e.target.checked)}
                />
              )}
            </th>
            <th scope="col" className="text-left font-semibold">
              {t('ips.columns.cidr')}
            </th>
            <th scope="col" className="text-left font-semibold">
              {t('ips.columns.list')}
            </th>
            <th scope="col" className="text-left font-semibold">
              {t('ips.columns.source')}
            </th>
            <th scope="col" className="text-left font-semibold">
              {t('ips.columns.categories')}
            </th>
            <th scope="col" className="text-left font-semibold">
              {t('ips.columns.expires')}
            </th>
            <th scope="col" className="text-left font-semibold">
              {t('ips.columns.status')}
            </th>
          </tr>
        </thead>
        <tbody className="block">
          {loading && (
            <tr className="block">
              <td className="block p-0">
                <SkeletonRows rows={10} widths={['w-4', 'w-40', 'w-20', 'w-24', 'w-32', 'w-24', 'w-14']} />
              </td>
            </tr>
          )}
          {!loading && entries.length === 0 && (
            <tr className="block">
              <td className="block px-4 py-10 text-center text-sm text-muted-foreground">{emptyText}</td>
            </tr>
          )}

          {entries.map((entry) => {
            const id = entry._id as string;
            const whole = isWholeSpace(entry);
            const pending = pendingActive?.has(id) ?? false;
            const shownActive = pendingActive?.get(id) ?? entry.active;
            return (
              <tr
                key={id}
                className={cn(
                  GRID,
                  'min-h-[50px] border-b text-sm last:border-b-0 hover:bg-muted',
                  (selected.has(id) || openId === id) && 'bg-primary-soft hover:bg-primary-soft',
                  whole && 'border-l-4 border-l-block bg-block-soft/50'
                )}
              >
                <td>
                  {selectable && (
                    <input
                      type="checkbox"
                      className="size-4 accent-primary"
                      aria-label={`${t('ips.columns.select')} ${entry.cidr}`}
                      checked={selected.has(id)}
                      onChange={() => onToggle(id)}
                    />
                  )}
                </td>
                <td className="flex min-w-0 flex-wrap items-center gap-2 py-2">
                  <button
                    type="button"
                    onClick={() => onOpen(entry)}
                    className="rounded font-mono text-sm font-medium break-all hover:text-primary focus-visible:outline-2 focus-visible:outline-ring"
                  >
                    <CountryFlag geo={entry.geo} className="mr-2" />
                    {entry.cidr}
                  </button>
                  {whole && <WholeSpaceBadge version={entry.version} />}
                </td>
                <td>
                  <ListBadge list={entry.list} />
                </td>
                <td className="text-muted-foreground">{t(`ips.sources.${entry.source}`)}</td>
                <td className="flex flex-wrap gap-1.5 py-2">
                  {(entry.categories ?? []).map((category) => (
                    <span
                      key={category}
                      className="inline-flex h-[22px] items-center rounded-md border px-2 text-[12.5px] text-muted-foreground"
                    >
                      {t(`ips.categories.${category}`)}
                    </span>
                  ))}
                </td>
                <td>
                  <Expiry entry={entry} />
                </td>
                <td>
                  {onToggleActive ? (
                    <div className="flex items-center gap-2 text-[13px]">
                      <Switch
                        checked={shownActive}
                        aria-busy={pending || undefined}
                        aria-label={t(shownActive ? 'ips.toggle.disable' : 'ips.toggle.enable', { cidr: entry.cidr })}
                        onCheckedChange={(checked) => {
                          if (!pending) onToggleActive(entry, checked);
                        }}
                      />
                      <span aria-hidden="true" className={shownActive ? undefined : 'text-muted-foreground'}>
                        {t(shownActive ? 'ips.status.active' : 'ips.status.inactive')}
                      </span>
                    </div>
                  ) : (
                    <StatusBadge active={entry.active} />
                  )}
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
