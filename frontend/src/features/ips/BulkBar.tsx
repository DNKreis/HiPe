import {
  BULK_CATEGORY_MODES,
  type BulkCategoryMode,
  IP_CATEGORIES,
  IP_LISTS,
  type IpCategory,
} from '@hipe/shared/constants.ts';
import type { BulkUpdateChanges, IpQueryFilters } from '@hipe/shared/types/api.types.ts';
import { ChevronDown } from 'lucide-react';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from '#components/ui/alert-dialog';
import { Button } from '#components/ui/button';
import { Dialog, DialogBody, DialogContent, DialogFooter, DialogHeader, DialogTitle } from '#components/ui/dialog';
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from '#components/ui/dropdown-menu';
import { cn } from '#lib/utils';
import { apiErrorMessage } from '../../api/errors.ts';
import { useBulkDeleteIps, useBulkUpdateIps } from '../../hooks/useIpMutations.tsx';

// Actions on the selected entries: a list of ids, or "every result of the filters".
export interface BulkTarget {
  ids?: string[];
  filters?: Omit<IpQueryFilters, 'page' | 'limit' | 'sort'>;
  count: number;
}

export default function BulkBar({
  target,
  total,
  allSelected,
  onSelectAll,
  onClear,
  onMessage,
}: {
  target: BulkTarget;
  total: number;
  allSelected: boolean;
  onSelectAll: () => void;
  onClear: () => void;
  onMessage: (message: { ok: boolean; text: string }) => void;
}) {
  const { t } = useTranslation();
  const bulkUpdate = useBulkUpdateIps();
  const bulkDelete = useBulkDeleteIps();
  const [categoriesOpen, setCategoriesOpen] = useState(false);
  const [mode, setMode] = useState<BulkCategoryMode>('add');
  const [values, setValues] = useState<IpCategory[]>([]);
  const [confirmDelete, setConfirmDelete] = useState(false);

  const selector = target.ids ? { ids: target.ids } : { filters: target.filters ?? {} };

  async function update(changes: BulkUpdateChanges) {
    try {
      const result = await bulkUpdate.mutateAsync({ ...selector, changes });
      const parts = [t('ips.bulk.done', { modified: result.modified, unchanged: result.unchanged })];
      if (result.promotedToManual) parts.push(t('ips.bulk.promoted', { count: result.promotedToManual }));
      onMessage({ ok: result.errors.length === 0, text: parts.join(' ') });
      onClear();
    } catch (err) {
      onMessage({ ok: false, text: apiErrorMessage(err) });
    }
  }

  async function remove() {
    setConfirmDelete(false);
    try {
      const result = await bulkDelete.mutateAsync(selector);
      onMessage({ ok: true, text: t('ips.bulk.deleted', { count: result.deleted }) });
      onClear();
    } catch (err) {
      onMessage({ ok: false, text: apiErrorMessage(err) });
    }
  }

  const busy = bulkUpdate.isPending || bulkDelete.isPending;

  return (
    // Laid over the table header (same height): selecting rows does not push the table down.
    <div className="absolute inset-x-0 top-0 z-10 flex h-12 items-center gap-2.5 overflow-x-auto border-b bg-primary-soft px-4 text-sm whitespace-nowrap">
      <strong className="text-primary">
        {allSelected ? t('ips.bulk.allSelected', { count: total }) : t('ips.bulk.selected', { count: target.count })}
      </strong>
      {!allSelected && total > target.count && (
        <Button variant="ghost" size="sm" className="text-primary" onClick={onSelectAll}>
          {t('ips.bulk.selectAll', { count: total })}
        </Button>
      )}
      <div className="flex-1" />
      <DropdownMenu>
        <DropdownMenuTrigger render={<Button variant="outline" size="sm" disabled={busy} />}>
          {t('ips.bulk.changeList')}
          <ChevronDown />
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end">
          {IP_LISTS.map((list) => (
            <DropdownMenuItem key={list} onClick={() => update({ list })}>
              {t(`ips.lists.${list}`)}
            </DropdownMenuItem>
          ))}
        </DropdownMenuContent>
      </DropdownMenu>
      <Button variant="outline" size="sm" disabled={busy} onClick={() => update({ active: true })}>
        {t('ips.bulk.enable')}
      </Button>
      <Button variant="outline" size="sm" disabled={busy} onClick={() => update({ active: false })}>
        {t('ips.bulk.disable')}
      </Button>
      <Button variant="outline" size="sm" disabled={busy} onClick={() => setCategoriesOpen(true)}>
        {t('ips.bulk.categories')}
      </Button>
      <Button variant="destructive" size="sm" disabled={busy} onClick={() => setConfirmDelete(true)}>
        {t('common.delete')}
      </Button>
      <Button variant="ghost" size="sm" onClick={onClear}>
        {t('common.cancel')}
      </Button>

      <Dialog open={categoriesOpen} onOpenChange={setCategoriesOpen}>
        <DialogContent className="max-w-md" closeLabel={t('common.close')}>
          <DialogHeader>
            <DialogTitle>{t('ips.bulk.categoriesTitle', { count: allSelected ? total : target.count })}</DialogTitle>
          </DialogHeader>
          <DialogBody>
            <div role="radiogroup" className="flex gap-1.5">
              {BULK_CATEGORY_MODES.map((m) => (
                <Button
                  key={m}
                  size="sm"
                  role="radio"
                  aria-checked={mode === m}
                  variant={mode === m ? 'default' : 'outline'}
                  onClick={() => setMode(m)}
                >
                  {t(`ips.bulk.modes.${m}`)}
                </Button>
              ))}
            </div>
            <div className="flex flex-wrap gap-1.5">
              {IP_CATEGORIES.map((category) => {
                const on = values.includes(category);
                return (
                  <button
                    key={category}
                    type="button"
                    aria-pressed={on}
                    onClick={() => setValues(on ? values.filter((c) => c !== category) : [...values, category])}
                    className={cn(
                      'h-7 rounded-full border px-3 text-[13px]',
                      on ? 'border-primary bg-primary-soft text-primary' : 'text-muted-foreground hover:bg-muted'
                    )}
                  >
                    {t(`ips.categories.${category}`)}
                  </button>
                );
              })}
            </div>
          </DialogBody>
          <DialogFooter>
            <Button variant="outline" onClick={() => setCategoriesOpen(false)}>
              {t('common.cancel')}
            </Button>
            <Button
              disabled={busy || (values.length === 0 && mode !== 'replace')}
              onClick={async () => {
                setCategoriesOpen(false);
                await update({ categories: { mode, values } });
                setValues([]);
              }}
            >
              {t('ips.bulk.apply')}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <AlertDialog open={confirmDelete} onOpenChange={setConfirmDelete}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              {t('ips.bulk.deleteTitle', { count: allSelected ? total : target.count })}
            </AlertDialogTitle>
            <AlertDialogDescription>{t('ips.bulk.deleteText')}</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t('common.cancel')}</AlertDialogCancel>
            <AlertDialogAction variant="destructive" onClick={remove}>
              {t('common.delete')}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
