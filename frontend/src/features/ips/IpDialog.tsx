import { IP_CATEGORIES, IP_LISTS, type IpCategory } from '@hipe/shared/constants.ts';
import type { IpEntry } from '@hipe/shared/types/ip.types.ts';
import { zodResolver } from '@hookform/resolvers/zod';
import { useQuery } from '@tanstack/react-query';
import { TriangleAlert } from 'lucide-react';
import { useEffect, useMemo, useState } from 'react';
import { Controller, useForm } from 'react-hook-form';
import { useTranslation } from 'react-i18next';
import { z } from 'zod';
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
import { Badge } from '#components/ui/badge';
import { Button } from '#components/ui/button';
import { Dialog, DialogContent, DialogFooter, DialogHeader, DialogTitle } from '#components/ui/dialog';
import { Input } from '#components/ui/input';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '#components/ui/select';
import { cn } from '#lib/utils';
import { apiErrorMessage, readProblem } from '../../api/errors.ts';
import { fetchHistory, type HistoryEntry } from '../../api/ip.api.ts';
import { useCan } from '../../auth/session.tsx';
import { Field, invalidProps } from '../../components/form/Field.tsx';
import { useCrowdSecInstances } from '../../hooks/useCrowdSec.tsx';
import { useCreateIp, useDeleteIp, useUpdateIp } from '../../hooks/useIpMutations.tsx';
import { formatDateTime, fromLocalInput, toLocalInput } from '../../lib/format.ts';
import { isWholeSpace, ListBadge, looksLikeWholeSpace, StatusBadge, WholeSpaceBadge } from './badges.tsx';

type Tab = 'details' | 'history' | 'origins';

const schema = z.object({
  value: z.string().trim().max(64),
  list: z.enum(IP_LISTS),
  source: z.enum(['manual', 'script']),
  active: z.boolean(),
  categories: z.array(z.enum(IP_CATEGORIES)),
  expiresAt: z.string(),
  notes: z.string().max(1000),
});
type Values = z.infer<typeof schema>;

const createSchema = schema.refine((v) => v.value.length > 0, { path: ['value'], message: 'form.required' });

const QUICK = [
  { key: 'h1', ms: 3_600_000 },
  { key: 'h24', ms: 86_400_000 },
  { key: 'd7', ms: 7 * 86_400_000 },
  { key: 'd30', ms: 30 * 86_400_000 },
] as const;

function defaults(entry: IpEntry | null): Values {
  return {
    value: '',
    list: entry?.list ?? 'blacklist',
    source: 'manual',
    active: entry?.active ?? true,
    categories: (entry?.categories ?? []) as IpCategory[],
    expiresAt: toLocalInput(entry?.expiresAt),
    notes: entry?.notes ?? '',
  };
}

// --- History and origins -------------------------------------------------------------------------------------------

function show(value: unknown): string {
  if (value === null || value === undefined || value === '') return '∅';
  if (Array.isArray(value)) return value.length ? value.join(', ') : '∅';
  if (typeof value === 'string' && /^\d{4}-\d{2}-\d{2}T/.test(value)) return formatDateTime(value);
  return String(value);
}

function HistoryTab({ entryId }: { entryId: string }) {
  const { t } = useTranslation();
  const { data, isPending, isError, error } = useQuery({
    queryKey: ['ips', 'history', entryId],
    queryFn: () => fetchHistory(entryId),
  });
  if (isPending) return <p className="text-sm text-muted-foreground">{t('common.loading')}</p>;
  if (isError) return <p className="text-sm text-destructive">{apiErrorMessage(error)}</p>;
  if (data.length === 0) return <p className="text-sm text-muted-foreground">{t('ips.dialog.noHistory')}</p>;
  return (
    <ol className="flex flex-col">
      {data.map((line: HistoryEntry) => {
        const diffs = line.action === 'update' ? Object.entries(line.changes) : [];
        return (
          <li key={line._id} className="grid grid-cols-[14px_1fr] gap-3 pb-4">
            <span aria-hidden="true" className="mt-1.5 size-2.5 rounded-full bg-primary" />
            <div className="flex flex-col gap-1">
              <span className="text-sm font-medium">{t(`ips.dialog.history.${line.action}`)}</span>
              <span className="text-[13px] text-muted-foreground">
                {line.performedBy} · {formatDateTime(line.createdAt)}
              </span>
              {diffs.length > 0 && (
                <span className="rounded-md bg-muted px-2 py-1.5 font-mono text-[12.5px] text-muted-foreground">
                  {diffs.map(([field, d]) => `${field} : ${show(d.before)} → ${show(d.after)}`).join(' · ')}
                </span>
              )}
            </div>
          </li>
        );
      })}
    </ol>
  );
}

function OriginsTab({ entry }: { entry: IpEntry }) {
  const { t } = useTranslation();
  const isAdmin = useCan('admin');
  const { data: instances = [] } = useCrowdSecInstances();
  const origins = entry.origins ?? [];
  if (origins.length === 0) return <p className="text-sm text-muted-foreground">{t('ips.dialog.noOrigins')}</p>;
  const nameOf = (id: string) => (isAdmin ? instances.find((i) => i._id === id)?.name : undefined) ?? id;
  return (
    <div className="flex flex-col gap-3">
      <p className="text-[13.5px] text-muted-foreground">{t('ips.dialog.originsIntro')}</p>
      {origins.map((origin) => (
        <div key={origin.decisionUuid} className="flex flex-col gap-1 rounded-lg border p-3">
          <span className="text-sm font-semibold">CrowdSec · {nameOf(origin.instanceId)}</span>
          {origin.scenario && <span className="font-mono text-[12.5px] text-muted-foreground">{origin.scenario}</span>}
          <span className="text-[13px]">{t('ips.dialog.originUntil', { date: formatDateTime(origin.expiresAt) })}</span>
        </div>
      ))}
    </div>
  );
}

// --- Dialog -------------------------------------------------------------------------------------------------------

// The form of one entry, in the foreground: creation when `entry` is null, otherwise its details, history and
// origins. People without ips:write see it read-only.
export default function IpDialog({
  open,
  entry,
  onClose,
}: {
  open: boolean;
  entry: IpEntry | null;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const canWrite = useCan('ips:write');
  const creating = entry === null;
  const [tab, setTab] = useState<Tab>('details');
  const [error, setError] = useState<string | null>(null);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const createIp = useCreateIp();
  const updateIp = useUpdateIp();
  const deleteIp = useDeleteIp();

  const initial = useMemo(() => defaults(entry), [entry]);
  const form = useForm<Values>({
    resolver: zodResolver(creating ? createSchema : schema),
    values: initial, // follows the entry shown
  });
  const { errors, isSubmitting } = form.formState;
  const { reset } = form;
  const value = form.watch('value');

  // The dialog stays mounted between two openings and `values` does not change when a new entry is created: start
  // every opening from a clean form (otherwise the previous creation is still there).
  useEffect(() => {
    if (open) {
      reset(initial);
      setTab('details');
      setError(null);
    }
  }, [open, initial, reset]);
  const wholeSpace = creating ? looksLikeWholeSpace(value) : entry && isWholeSpace(entry);

  function close() {
    setTab('details');
    setError(null);
    onClose();
  }

  const submit = form.handleSubmit(async (v) => {
    setError(null);
    const common = {
      list: v.list,
      categories: v.categories,
      notes: v.notes,
      // The input has minute precision: an untouched expiry is sent back exactly as it was.
      expiresAt: v.expiresAt === initial.expiresAt ? (entry?.expiresAt ?? null) : fromLocalInput(v.expiresAt),
    };
    try {
      if (creating) await createIp.mutateAsync({ ...common, value: v.value, source: v.source });
      else await updateIp.mutateAsync({ id: entry._id as string, input: { ...common, active: v.active } });
      close();
    } catch (err) {
      const code = readProblem(err)?.code;
      if (code === 'ip.invalid_value' || code === 'ip.duplicate') {
        form.setError('value', { message: apiErrorMessage(err) });
      } else {
        setError(apiErrorMessage(err));
      }
    }
  });

  async function remove() {
    if (!entry) return;
    try {
      await deleteIp.mutateAsync(entry._id as string);
      setConfirmDelete(false);
      close();
    } catch (err) {
      setConfirmDelete(false);
      setError(apiErrorMessage(err));
    }
  }

  const tabs: Tab[] = creating ? ['details'] : ['details', 'history', 'origins'];

  return (
    <Dialog open={open} onOpenChange={(next) => !next && close()}>
      <DialogContent className="max-w-2xl" closeLabel={t('ips.dialog.close')}>
        <DialogHeader className="gap-2.5">
          {creating ? (
            <DialogTitle>{t('ips.dialog.createTitle')}</DialogTitle>
          ) : (
            <>
              <DialogTitle className="font-mono text-xl font-medium break-all">{entry.cidr}</DialogTitle>
              <div className="flex flex-wrap gap-1.5">
                <ListBadge list={entry.list} />
                <StatusBadge active={entry.active} />
                <Badge variant="neutral">IPv{entry.version}</Badge>
                {isWholeSpace(entry) && <WholeSpaceBadge version={entry.version} />}
              </div>
            </>
          )}
          {tabs.length > 1 && (
            <div role="tablist" className="flex border-b">
              {tabs.map((id) => (
                <button
                  key={id}
                  type="button"
                  role="tab"
                  aria-selected={tab === id}
                  onClick={() => setTab(id)}
                  className={cn(
                    '-mb-px mr-5 border-b-2 border-transparent py-3 text-sm font-medium text-muted-foreground hover:text-foreground',
                    tab === id && 'border-primary text-foreground'
                  )}
                >
                  {t(`ips.dialog.tabs.${id}`)}
                </button>
              ))}
            </div>
          )}
        </DialogHeader>

        {tab === 'history' && entry && (
          <div className="px-5 py-5">
            <HistoryTab entryId={entry._id as string} />
          </div>
        )}
        {tab === 'origins' && entry && (
          <div className="px-5 py-5">
            <OriginsTab entry={entry} />
          </div>
        )}

        {tab === 'details' && (
          <form onSubmit={submit} noValidate>
            <fieldset disabled={!canWrite} className="flex flex-col gap-4 px-5 py-5">
              {!canWrite && <p className="text-[13.5px] text-muted-foreground">{t('ips.dialog.readOnly')}</p>}
              {wholeSpace && (
                <p className="flex gap-2 rounded-lg border border-block/40 bg-block-soft p-3 text-[13.5px] text-block">
                  <TriangleAlert className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
                  {t('ips.wholeSpaceHint', {
                    version: (entry?.version ?? (value.includes(':') ? 6 : 4)) === 6 ? 'IPv6' : 'IPv4',
                  })}
                </p>
              )}
              {entry?.source === 'external_feed' && canWrite && (
                <p className="rounded-lg border bg-muted p-3 text-[13.5px] text-muted-foreground">
                  {t('ips.dialog.feedWarning')}
                </p>
              )}

              {creating && (
                <Field
                  id="ip-value"
                  label={t('ips.dialog.value')}
                  error={errors.value}
                  hint={t('ips.dialog.valueHint')}
                >
                  <Input
                    id="ip-value"
                    className="font-mono"
                    autoFocus
                    placeholder="198.51.100.7"
                    {...invalidProps('ip-value', errors.value)}
                    {...form.register('value')}
                  />
                </Field>
              )}

              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                <Field id="ip-list" label={t('ips.dialog.list')}>
                  <Controller
                    control={form.control}
                    name="list"
                    render={({ field }) => (
                      <Select value={field.value} onValueChange={(v: string | null) => v && field.onChange(v)}>
                        <SelectTrigger id="ip-list" className="w-full">
                          <SelectValue>{t(`ips.lists.${field.value}`)}</SelectValue>
                        </SelectTrigger>
                        <SelectContent>
                          {IP_LISTS.map((list) => (
                            <SelectItem key={list} value={list}>
                              {t(`ips.lists.${list}`)}
                            </SelectItem>
                          ))}
                        </SelectContent>
                      </Select>
                    )}
                  />
                </Field>
                {creating ? (
                  <Field id="ip-source" label={t('ips.dialog.source')}>
                    <Controller
                      control={form.control}
                      name="source"
                      render={({ field }) => (
                        <Select value={field.value} onValueChange={(v: string | null) => v && field.onChange(v)}>
                          <SelectTrigger id="ip-source" className="w-full">
                            <SelectValue>{t(`ips.sources.${field.value}`)}</SelectValue>
                          </SelectTrigger>
                          <SelectContent>
                            {(['manual', 'script'] as const).map((source) => (
                              <SelectItem key={source} value={source}>
                                {t(`ips.sources.${source}`)}
                              </SelectItem>
                            ))}
                          </SelectContent>
                        </Select>
                      )}
                    />
                  </Field>
                ) : (
                  <div className="flex flex-col gap-1.5">
                    <span className="text-[13px] font-medium">{t('ips.dialog.status')}</span>
                    <label className="flex h-9 items-center gap-2 text-sm">
                      <input type="checkbox" className="size-4 accent-primary" {...form.register('active')} />
                      {t('ips.dialog.active')}
                    </label>
                  </div>
                )}
              </div>

              <fieldset className="flex flex-col gap-1.5">
                <legend className="mb-1.5 text-[13px] font-medium">{t('ips.dialog.categories')}</legend>
                <Controller
                  control={form.control}
                  name="categories"
                  render={({ field }) => (
                    <div className="flex flex-wrap gap-1.5">
                      {IP_CATEGORIES.map((category) => {
                        const on = field.value.includes(category);
                        return (
                          <button
                            key={category}
                            type="button"
                            aria-pressed={on}
                            onClick={() =>
                              field.onChange(
                                on ? field.value.filter((c) => c !== category) : [...field.value, category]
                              )
                            }
                            className={cn(
                              'h-7 rounded-full border px-3 text-[13px] disabled:opacity-60',
                              on
                                ? 'border-primary bg-primary-soft text-primary'
                                : 'text-muted-foreground hover:bg-muted'
                            )}
                          >
                            {t(`ips.categories.${category}`)}
                          </button>
                        );
                      })}
                    </div>
                  )}
                />
              </fieldset>

              <Field id="ip-expires" label={t('ips.dialog.expires')} hint={t('ips.dialog.expiresHint')}>
                <div className="flex flex-wrap gap-1.5">
                  {QUICK.map((q) => (
                    <Button
                      key={q.key}
                      type="button"
                      size="sm"
                      variant="outline"
                      onClick={() =>
                        form.setValue('expiresAt', toLocalInput(new Date(Date.now() + q.ms).toISOString()), {
                          shouldDirty: true,
                        })
                      }
                    >
                      {t(`ips.dialog.quick.${q.key}`)}
                    </Button>
                  ))}
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    onClick={() => form.setValue('expiresAt', '', { shouldDirty: true })}
                  >
                    {t('ips.dialog.quick.permanent')}
                  </Button>
                </div>
                <Input id="ip-expires" type="datetime-local" className="sm:w-64" {...form.register('expiresAt')} />
              </Field>

              <Field id="ip-notes" label={t('ips.dialog.notes')} error={errors.notes}>
                <textarea
                  id="ip-notes"
                  rows={3}
                  className="w-full resize-y rounded-lg border bg-card px-3 py-2 text-sm outline-none focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/30"
                  {...form.register('notes')}
                />
              </Field>

              {entry && (
                <dl className="grid grid-cols-[max-content_1fr] gap-x-3.5 gap-y-1.5 text-[13.5px]">
                  <dt className="text-muted-foreground">{t('ips.dialog.source')}</dt>
                  <dd>{t(`ips.sources.${entry.source}`)}</dd>
                  <dt className="text-muted-foreground">{t('ips.dialog.addedBy')}</dt>
                  <dd>{entry.addedBy}</dd>
                  <dt className="text-muted-foreground">{t('ips.dialog.createdAt')}</dt>
                  <dd>{formatDateTime(entry.createdAt)}</dd>
                </dl>
              )}
              {error && (
                <p role="alert" className="text-sm text-destructive">
                  {error}
                </p>
              )}
            </fieldset>

            <DialogFooter className={cn(entry && canWrite && 'justify-between')}>
              {entry && canWrite && (
                <Button type="button" variant="destructive" onClick={() => setConfirmDelete(true)}>
                  {t('common.delete')}
                </Button>
              )}
              <div className="flex gap-2">
                <Button type="button" variant="outline" onClick={close}>
                  {canWrite ? t('common.cancel') : t('common.close')}
                </Button>
                {canWrite && (
                  <Button type="submit" disabled={isSubmitting}>
                    {creating ? t('common.create') : t('common.save')}
                  </Button>
                )}
              </div>
            </DialogFooter>
          </form>
        )}
      </DialogContent>

      <AlertDialog open={confirmDelete} onOpenChange={setConfirmDelete}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>{t('ips.dialog.deleteTitle', { cidr: entry?.cidr })}</AlertDialogTitle>
            <AlertDialogDescription>{t('ips.dialog.deleteText')}</AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t('common.cancel')}</AlertDialogCancel>
            <AlertDialogAction variant="destructive" onClick={remove}>
              {t('common.delete')}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </Dialog>
  );
}
