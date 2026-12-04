import type {
  AllowlistActionResult,
  CrowdSecAllowlistItem,
  CrowdSecAllowlistsPage,
} from '@hipe/shared/types/crowdsec.types.ts';
import { zodResolver } from '@hookform/resolvers/zod';
import { useEffect, useState } from 'react';
import { Controller, useForm } from 'react-hook-form';
import { useTranslation } from 'react-i18next';
import { z } from 'zod';
import { Button } from '#components/ui/button';
import { Dialog, DialogBody, DialogContent, DialogFooter, DialogHeader, DialogTitle } from '#components/ui/dialog';
import { Input } from '#components/ui/input';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '#components/ui/select';
import { apiErrorMessage } from '../../api/errors.ts';
import { Field, invalidProps } from '../../components/form/Field.tsx';
import { useAddCrowdSecAllowlistEntry, useRemoveCrowdSecAllowlistEntry } from '../../hooks/useCrowdSecMutations.tsx';
import { DURATIONS } from './shared.ts';

type Instances = CrowdSecAllowlistsPage['instances'];

// --- Remove --------------------------------------------------------------------------------------------------------

export function RemoveAllowlistDialog({
  item,
  onClose,
  onBan,
}: {
  item: CrowdSecAllowlistItem | null;
  onClose: () => void;
  onBan: (target: string) => void;
}) {
  const { t } = useTranslation();
  const remove = useRemoveCrowdSecAllowlistEntry();
  const [alsoHipe, setAlsoHipe] = useState(true);
  const [result, setResult] = useState<AllowlistActionResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const r = (key: string, options?: Record<string, unknown>) =>
    t(`crowdsec.allowlists.removeDialog.${key}` as 'common.save', options);

  // A new entry opens with the defaults again.
  useEffect(() => {
    if (item) {
      setAlsoHipe(true);
      setResult(null);
      setError(null);
    }
  }, [item]);

  async function submit() {
    if (!item) return;
    setError(null);
    try {
      setResult(
        await remove.mutateAsync({
          instanceId: item.instanceId,
          allowlist: item.allowlist,
          value: item.value,
          removeHipeWhitelist: item.hipeWhitelist === 'exact' && alsoHipe,
        })
      );
    } catch (err) {
      setError(apiErrorMessage(err));
    }
  }

  return (
    <Dialog open={item !== null} onOpenChange={(next) => !next && onClose()}>
      <DialogContent className="max-w-md" closeLabel={t('common.close')}>
        <DialogHeader>
          <DialogTitle className="break-all">{r('title', { value: item?.value })}</DialogTitle>
        </DialogHeader>
        <DialogBody>
          <p className="text-sm text-muted-foreground">
            {r('intro', { list: item?.allowlist, instance: item?.instanceName })}
          </p>
          {item?.hipeWhitelist === 'exact' && (
            <label className="flex items-start gap-2.5 text-sm">
              <input
                type="checkbox"
                className="mt-0.5 size-4 accent-primary"
                checked={alsoHipe}
                disabled={!!result}
                onChange={(e) => setAlsoHipe(e.target.checked)}
              />
              <span>
                {r('alsoHipe')}
                <span className="block text-[13px] text-muted-foreground">{r('alsoHipeHint')}</span>
              </span>
            </label>
          )}
          {item?.hipeWhitelist === 'covered' && <p className="text-[13px] text-watch">{r('coveredWarning')}</p>}
          {error && (
            <p role="alert" className="text-sm text-destructive">
              {error}
            </p>
          )}
          {result && (
            <div role="status" className="rounded-lg border bg-muted p-3 text-sm">
              <p className="font-medium">{r('done')}</p>
              {result.hipeWhitelistEntryRemoved && (
                <p className="text-[13px] text-muted-foreground">{r('hipeRemoved')}</p>
              )}
              <p className="mt-1 text-[13px] text-muted-foreground">{r('banHint')}</p>
            </div>
          )}
        </DialogBody>
        <DialogFooter>
          <Button type="button" variant="outline" onClick={onClose}>
            {t('common.close')}
          </Button>
          {result ? (
            <Button
              variant="destructive"
              onClick={() => {
                const target = result.value;
                onClose();
                onBan(target);
              }}
            >
              {r('ban')}
            </Button>
          ) : (
            <Button variant="destructive" onClick={submit} disabled={remove.isPending}>
              {r('submit')}
            </Button>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}

// --- Add -----------------------------------------------------------------------------------------------------------

const NO_EXPIRY = 0;

const addSchema = z.object({
  instanceId: z.string().min(1),
  allowlist: z.string().min(1),
  value: z.string().trim().min(1).max(64),
  durationSeconds: z.number(),
  comment: z.string().trim().max(200),
});
type AddValues = z.infer<typeof addSchema>;

export function AddAllowlistDialog({
  open,
  instances,
  onClose,
}: {
  open: boolean;
  instances: Instances;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const add = useAddCrowdSecAllowlistEntry();
  const [done, setDone] = useState<AllowlistActionResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const writable = instances.filter((i) => i.writable);
  const first = writable[0];
  const form = useForm<AddValues>({
    resolver: zodResolver(addSchema),
    defaultValues: {
      instanceId: first?.instanceId ?? '',
      allowlist: first?.managedList ?? '',
      value: '',
      durationSeconds: NO_EXPIRY,
      comment: '',
    },
  });
  const { errors, isSubmitting } = form.formState;
  const instanceId = form.watch('instanceId');
  const instance = writable.find((i) => i.instanceId === instanceId);
  // The managed list is offered even before it exists: the relay then answers "not found".
  const listNames = [
    ...new Set([
      ...(instance ? [instance.managedList] : []),
      ...(instance?.lists.filter((l) => !l.consoleManaged).map((l) => l.name) ?? []),
    ]),
  ];
  const a = (key: string) => t(`crowdsec.allowlists.addDialog.${key}` as 'common.save');

  useEffect(() => {
    if (open) {
      form.reset({
        instanceId: first?.instanceId ?? '',
        allowlist: first?.managedList ?? '',
        value: '',
        durationSeconds: NO_EXPIRY,
        comment: '',
      });
      setDone(null);
      setError(null);
    }
  }, [open, first?.instanceId, first?.managedList, form]);

  const submit = form.handleSubmit(async (v) => {
    setError(null);
    try {
      setDone(
        await add.mutateAsync({
          instanceId: v.instanceId,
          allowlist: v.allowlist,
          value: v.value,
          ...(v.durationSeconds !== NO_EXPIRY ? { durationSeconds: v.durationSeconds } : {}),
          ...(v.comment ? { comment: v.comment } : {}),
        })
      );
    } catch (err) {
      setError(apiErrorMessage(err));
    }
  });

  const durations = [{ id: 'none', seconds: NO_EXPIRY } as const, ...DURATIONS];

  return (
    <Dialog open={open} onOpenChange={(next) => !next && onClose()}>
      <DialogContent className="max-w-md" closeLabel={t('common.close')}>
        <form onSubmit={submit} noValidate>
          <DialogHeader>
            <DialogTitle>{a('title')}</DialogTitle>
          </DialogHeader>
          <DialogBody>
            <fieldset disabled={!!done} className="flex flex-col gap-4">
              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                <Field id="al-instance" label={a('instance')}>
                  <Controller
                    control={form.control}
                    name="instanceId"
                    render={({ field }) => (
                      <Select
                        value={field.value}
                        onValueChange={(v: string | null) => {
                          if (!v) return;
                          field.onChange(v);
                          form.setValue('allowlist', writable.find((i) => i.instanceId === v)?.managedList ?? '');
                        }}
                      >
                        <SelectTrigger id="al-instance" className="w-full">
                          <SelectValue>{instance?.instanceName ?? ''}</SelectValue>
                        </SelectTrigger>
                        <SelectContent>
                          {writable.map((i) => (
                            <SelectItem key={i.instanceId} value={i.instanceId}>
                              {i.instanceName}
                            </SelectItem>
                          ))}
                        </SelectContent>
                      </Select>
                    )}
                  />
                </Field>
                <Field id="al-list" label={a('allowlist')}>
                  <Controller
                    control={form.control}
                    name="allowlist"
                    render={({ field }) => (
                      <Select value={field.value} onValueChange={(v: string | null) => v && field.onChange(v)}>
                        <SelectTrigger id="al-list" className="w-full font-mono text-[13px]">
                          <SelectValue>{field.value}</SelectValue>
                        </SelectTrigger>
                        <SelectContent>
                          {listNames.map((name) => (
                            <SelectItem key={name} value={name} className="font-mono text-[13px]">
                              {name}
                            </SelectItem>
                          ))}
                        </SelectContent>
                      </Select>
                    )}
                  />
                </Field>
              </div>
              <Field id="al-value" label={a('value')} error={errors.value}>
                <Input
                  id="al-value"
                  autoFocus
                  className="font-mono"
                  placeholder="203.0.113.7"
                  {...invalidProps('al-value', errors.value)}
                  {...form.register('value')}
                />
              </Field>
              <Field id="al-duration" label={a('duration')}>
                <Controller
                  control={form.control}
                  name="durationSeconds"
                  render={({ field }) => {
                    const current = durations.find((d) => d.seconds === field.value) ?? durations[0];
                    return (
                      <Select
                        value={String(field.value)}
                        onValueChange={(v: string | null) => v !== null && field.onChange(Number(v))}
                      >
                        <SelectTrigger id="al-duration" className="w-full">
                          <SelectValue>{t(`crowdsec.durations.${current.id}`)}</SelectValue>
                        </SelectTrigger>
                        <SelectContent>
                          {durations.map((d) => (
                            <SelectItem key={d.id} value={String(d.seconds)}>
                              {t(`crowdsec.durations.${d.id}`)}
                            </SelectItem>
                          ))}
                        </SelectContent>
                      </Select>
                    );
                  }}
                />
              </Field>
              <Field id="al-comment" label={a('comment')} optional>
                <Input id="al-comment" maxLength={200} {...form.register('comment')} />
              </Field>
              <p className="text-[13px] text-muted-foreground">{a('note')}</p>
            </fieldset>
            {error && (
              <p role="alert" className="text-sm text-destructive">
                {error}
              </p>
            )}
            {done && (
              <p role="status" className="rounded-lg border bg-muted p-3 text-sm font-medium">
                {t('crowdsec.allowlists.addDialog.done', { value: done.value, list: done.allowlist })}
              </p>
            )}
          </DialogBody>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={onClose}>
              {t('common.close')}
            </Button>
            {!done && (
              <Button type="submit" disabled={isSubmitting || writable.length === 0}>
                {a('submit')}
              </Button>
            )}
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
