import { IP_CATEGORIES } from '@hipe/shared/constants.ts';
import type { BanResult, CrowdSecActionInstanceResult, UnblockResult } from '@hipe/shared/types/crowdsec.types.ts';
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
import { useBanCrowdSecTarget, useUnblockCrowdSecTarget } from '../../hooks/useCrowdSecMutations.tsx';
import { formatDateTime } from '../../lib/format.ts';
import { connectorError, DURATIONS } from './shared.ts';

function DurationSelect({ id, value, onChange }: { id: string; value: number; onChange: (seconds: number) => void }) {
  const { t } = useTranslation();
  const current = DURATIONS.find((d) => d.seconds === value) ?? DURATIONS[2];
  return (
    <Select value={String(value)} onValueChange={(v: string | null) => v && onChange(Number(v))}>
      <SelectTrigger id={id} className="w-full">
        <SelectValue>{t(`crowdsec.durations.${current.id}`)}</SelectValue>
      </SelectTrigger>
      <SelectContent>
        {DURATIONS.map((d) => (
          <SelectItem key={d.id} value={String(d.seconds)}>
            {t(`crowdsec.durations.${d.id}`)}
          </SelectItem>
        ))}
      </SelectContent>
    </Select>
  );
}

function InstanceResults({ rows }: { rows: Array<CrowdSecActionInstanceResult & { detail?: string }> }) {
  return (
    <ul className="mt-2 space-y-1 text-[13px]">
      {rows.map((r) => (
        <li key={r.instanceId} className={r.ok ? 'text-allow' : 'text-destructive'}>
          {r.instanceName} : {r.ok ? 'OK' : connectorError(r.error)}
          {r.detail ? ` — ${r.detail}` : ''}
        </li>
      ))}
    </ul>
  );
}

// --- Ban -----------------------------------------------------------------------------------------------------------

const banSchema = z.object({
  target: z.string().trim().min(1).max(64),
  durationSeconds: z.number(),
  category: z.enum(IP_CATEGORIES),
  reason: z.string().trim().max(200),
});
type BanValues = z.infer<typeof banSchema>;

export function BanDialog({
  open,
  onOpenChange,
  initialTarget,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  initialTarget?: string;
}) {
  const { t } = useTranslation();
  const ban = useBanCrowdSecTarget();
  const [result, setResult] = useState<BanResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const form = useForm<BanValues>({
    resolver: zodResolver(banSchema),
    defaultValues: { target: '', durationSeconds: 24 * 3600, category: 'other', reason: '' },
  });
  const { errors, isSubmitting } = form.formState;

  // Opened from another screen (e.g. after removing an allowlist entry): the target is filled in.
  useEffect(() => {
    if (open && initialTarget) form.setValue('target', initialTarget);
  }, [open, initialTarget, form]);

  function close() {
    onOpenChange(false);
    form.reset();
    setResult(null);
    setError(null);
  }

  const submit = form.handleSubmit(async (v) => {
    setError(null);
    try {
      setResult(await ban.mutateAsync({ ...v, reason: v.reason || undefined }));
    } catch (err) {
      setError(apiErrorMessage(err));
    }
  });

  const hipe = result
    ? result.hipe.created
      ? t('crowdsec.banDialog.created')
      : result.hipe.extended
        ? t('crowdsec.banDialog.extended')
        : t('crowdsec.banDialog.existing')
    : '';

  return (
    <Dialog open={open} onOpenChange={(next) => !next && close()}>
      <DialogContent className="max-w-md" closeLabel={t('common.close')}>
        <form onSubmit={submit} noValidate>
          <DialogHeader>
            <DialogTitle>{t('crowdsec.banDialog.title')}</DialogTitle>
          </DialogHeader>
          <DialogBody>
            <fieldset disabled={!!result} className="flex flex-col gap-4">
              <Field id="ban-target" label={t('crowdsec.banDialog.target')} error={errors.target}>
                <Input
                  id="ban-target"
                  autoFocus
                  className="font-mono"
                  placeholder="198.51.100.7"
                  {...invalidProps('ban-target', errors.target)}
                  {...form.register('target')}
                />
              </Field>
              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                <Field id="ban-duration" label={t('crowdsec.banDialog.duration')}>
                  <Controller
                    control={form.control}
                    name="durationSeconds"
                    render={({ field }) => (
                      <DurationSelect id="ban-duration" value={field.value} onChange={field.onChange} />
                    )}
                  />
                </Field>
                <Field id="ban-category" label={t('crowdsec.banDialog.category')}>
                  <Controller
                    control={form.control}
                    name="category"
                    render={({ field }) => (
                      <Select value={field.value} onValueChange={(v: string | null) => v && field.onChange(v)}>
                        <SelectTrigger id="ban-category" className="w-full">
                          <SelectValue>{t(`ips.categories.${field.value}`)}</SelectValue>
                        </SelectTrigger>
                        <SelectContent>
                          {IP_CATEGORIES.map((c) => (
                            <SelectItem key={c} value={c}>
                              {t(`ips.categories.${c}`)}
                            </SelectItem>
                          ))}
                        </SelectContent>
                      </Select>
                    )}
                  />
                </Field>
              </div>
              <Field id="ban-reason" label={t('crowdsec.banDialog.reason')} optional>
                <Input id="ban-reason" maxLength={200} {...form.register('reason')} />
              </Field>
              <p className="text-[13px] text-muted-foreground">{t('crowdsec.banDialog.note')}</p>
            </fieldset>
            {error && (
              <p role="alert" className="text-sm text-destructive">
                {error}
              </p>
            )}
            {result && (
              <div role="status" className="rounded-lg border bg-muted p-3 text-sm">
                <p className="font-medium">
                  {t(result.complete ? 'crowdsec.banDialog.done' : 'crowdsec.banDialog.partial', {
                    date: formatDateTime(result.expiresAt),
                  })}
                </p>
                <p className="text-[13px] text-muted-foreground">{hipe}</p>
                <InstanceResults rows={result.instances} />
              </div>
            )}
          </DialogBody>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={close}>
              {t('common.close')}
            </Button>
            {!result && (
              <Button type="submit" disabled={isSubmitting}>
                {t('crowdsec.banDialog.submit')}
              </Button>
            )}
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}

// --- Unblock -------------------------------------------------------------------------------------------------------

export function UnblockDialog({
  target,
  coveringRanges,
  onClose,
}: {
  target: string | null;
  coveringRanges: boolean;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const unblock = useUnblockCrowdSecTarget();
  const [includeRanges, setIncludeRanges] = useState(false);
  const [whitelist, setWhitelist] = useState(false);
  const [ttl, setTtl] = useState(3600);
  const [result, setResult] = useState<UnblockResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  function close() {
    setIncludeRanges(false);
    setWhitelist(false);
    setTtl(3600);
    setResult(null);
    setError(null);
    onClose();
  }

  async function submit() {
    if (!target) return;
    setError(null);
    try {
      setResult(
        await unblock.mutateAsync({ target, includeRanges, ...(whitelist ? { whitelistTtlSeconds: ttl } : {}) })
      );
    } catch (err) {
      setError(apiErrorMessage(err));
    }
  }

  const u = (key: string, options?: Record<string, unknown>) =>
    t(`crowdsec.unblockDialog.${key}` as 'common.save', options);

  return (
    <Dialog open={target !== null} onOpenChange={(next) => !next && close()}>
      <DialogContent className="max-w-md" closeLabel={t('common.close')}>
        <DialogHeader>
          <DialogTitle className="break-all">{u('title', { target })}</DialogTitle>
        </DialogHeader>
        <DialogBody>
          <p className="text-sm text-muted-foreground">{u('intro')}</p>
          <fieldset disabled={!!result} className="flex flex-col gap-3">
            <label className="flex items-start gap-2.5 text-sm">
              <input
                type="checkbox"
                className="mt-0.5 size-4 accent-primary"
                checked={includeRanges}
                onChange={(e) => setIncludeRanges(e.target.checked)}
              />
              <span>
                {u('includeRanges')}
                {coveringRanges && <span className="block text-[13px] text-watch">{u('coveringWarning')}</span>}
              </span>
            </label>
            <div className="flex flex-col gap-2 rounded-lg border p-3">
              <label className="flex items-start gap-2.5 text-sm">
                <input
                  type="checkbox"
                  className="mt-0.5 size-4 accent-primary"
                  checked={whitelist}
                  onChange={(e) => setWhitelist(e.target.checked)}
                />
                {u('whitelist')}
              </label>
              {whitelist && (
                <>
                  <DurationSelect id="unblock-ttl" value={ttl} onChange={setTtl} />
                  <p className="text-[13px] text-watch">{u('whitelistWarning')}</p>
                </>
              )}
            </div>
          </fieldset>
          {error && (
            <p role="alert" className="text-sm text-destructive">
              {error}
            </p>
          )}
          {result && (
            <div role="status" className="rounded-lg border bg-muted p-3 text-sm">
              <p className="font-medium">{u(result.complete ? 'done' : 'partial')}</p>
              <p className="text-[13px] text-muted-foreground">
                {u(result.hipe.blacklistEntryRemoved ? 'removed' : 'nothing')}
                {result.hipe.whitelisted && result.hipe.whitelistExpiresAt
                  ? ` · ${u('whitelistedUntil', { date: formatDateTime(result.hipe.whitelistExpiresAt) })}`
                  : ''}
              </p>
              {result.hipe.coveredByLargerEntry && (
                <p className="text-[13px] text-watch">
                  {u('stillCovered', { cidr: result.hipe.coveredByLargerEntry })}
                </p>
              )}
              <InstanceResults
                rows={result.instances.map((i) => ({
                  ...i,
                  detail: i.ok
                    ? [
                        u('instanceDetail', { deleted: i.decisionsDeleted }),
                        ...(i.coveringRangeDecisions > 0 && !includeRanges
                          ? [u('rangesKept', { count: i.coveringRangeDecisions })]
                          : []),
                      ].join(', ')
                    : undefined,
                }))}
              />
            </div>
          )}
        </DialogBody>
        <DialogFooter>
          <Button type="button" variant="outline" onClick={close}>
            {t('common.close')}
          </Button>
          {!result && (
            <Button onClick={submit} disabled={unblock.isPending}>
              {u('submit')}
            </Button>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
