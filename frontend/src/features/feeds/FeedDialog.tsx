import { IP_CATEGORIES, IP_LISTS, THREAT_FEED_FORMATS } from '@hipe/shared/constants.ts';
import type { ThreatFeedSource } from '@hipe/shared/types/threatFeed.types.ts';
import { zodResolver } from '@hookform/resolvers/zod';
import { useMemo, useState } from 'react';
import { Controller, useForm } from 'react-hook-form';
import { useTranslation } from 'react-i18next';
import { z } from 'zod';
import { Button } from '#components/ui/button';
import { Dialog, DialogBody, DialogContent, DialogFooter, DialogHeader, DialogTitle } from '#components/ui/dialog';
import { Input } from '#components/ui/input';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '#components/ui/select';
import { apiErrorMessage, readProblem } from '../../api/errors.ts';
import { Field, invalidProps } from '../../components/form/Field.tsx';
import { useCreateThreatFeedSource, useUpdateThreatFeedSource } from '../../hooks/useThreatFeedMutations.tsx';

const schema = z.object({
  name: z.string().trim().min(1).max(64),
  url: z.url({ protocol: /^https?$/ }),
  format: z.enum(THREAT_FEED_FORMATS),
  commentPrefix: z.string().max(5),
  list: z.enum(IP_LISTS),
  category: z.enum(IP_CATEGORIES),
  active: z.boolean(),
});
type Values = z.infer<typeof schema>;

// A select bound to the form, with translated labels.
function FormSelect<T extends string>({
  id,
  value,
  values,
  label,
  onChange,
}: {
  id: string;
  value: T;
  values: readonly T[];
  label: (value: T) => string;
  onChange: (value: T) => void;
}) {
  return (
    <Select value={value} onValueChange={(v: string | null) => v && onChange(v as T)}>
      <SelectTrigger id={id} className="w-full">
        <SelectValue>{label(value)}</SelectValue>
      </SelectTrigger>
      <SelectContent>
        {values.map((v) => (
          <SelectItem key={v} value={v}>
            {label(v)}
          </SelectItem>
        ))}
      </SelectContent>
    </Select>
  );
}

export default function FeedDialog({
  open,
  source,
  onClose,
}: {
  open: boolean;
  source: ThreatFeedSource | null;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const create = useCreateThreatFeedSource();
  const update = useUpdateThreatFeedSource();
  const [error, setError] = useState<string | null>(null);
  const initial = useMemo<Values>(
    () => ({
      name: source?.name ?? '',
      url: source?.url ?? '',
      format: source?.format ?? 'plain',
      commentPrefix: source?.commentPrefix ?? '#',
      list: source?.list ?? 'blacklist',
      category: source?.category ?? 'malware',
      active: source?.active ?? true,
    }),
    [source]
  );
  const form = useForm<Values>({ resolver: zodResolver(schema), values: initial });
  const { errors, isSubmitting } = form.formState;
  const format = form.watch('format');

  function close() {
    setError(null);
    form.reset(initial);
    onClose();
  }

  const submit = form.handleSubmit(async ({ name, commentPrefix, ...values }) => {
    setError(null);
    const input = { ...values, commentPrefix: values.format === 'plain' ? commentPrefix : undefined };
    try {
      if (source?._id) await update.mutateAsync({ id: source._id, input });
      else await create.mutateAsync({ ...input, name });
      close();
    } catch (err) {
      if (readProblem(err)?.code === 'threat_feed.duplicate_name')
        form.setError('name', { message: apiErrorMessage(err) });
      else setError(apiErrorMessage(err));
    }
  });

  return (
    <Dialog open={open} onOpenChange={(next) => !next && close()}>
      <DialogContent closeLabel={t('common.close')}>
        <form onSubmit={submit} noValidate>
          <DialogHeader>
            <DialogTitle>
              {source ? t('feeds.dialog.editTitle', { name: source.name }) : t('feeds.dialog.createTitle')}
            </DialogTitle>
          </DialogHeader>
          <DialogBody>
            {!source && (
              <Field
                id="feed-name"
                label={t('feeds.dialog.name')}
                error={errors.name}
                hint={t('feeds.dialog.nameHint')}
              >
                <Input
                  id="feed-name"
                  autoFocus
                  {...invalidProps('feed-name', errors.name)}
                  {...form.register('name')}
                />
              </Field>
            )}
            <Field id="feed-url" label={t('feeds.dialog.url')} error={errors.url}>
              <Input
                id="feed-url"
                type="url"
                className="font-mono text-[13px]"
                placeholder="https://"
                {...invalidProps('feed-url', errors.url)}
                {...form.register('url')}
              />
            </Field>
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-[1fr_auto]">
              <Field id="feed-format" label={t('feeds.dialog.format')}>
                <Controller
                  control={form.control}
                  name="format"
                  render={({ field }) => (
                    <FormSelect
                      id="feed-format"
                      value={field.value}
                      values={THREAT_FEED_FORMATS}
                      label={(v) => t(`feeds.formats.${v}`)}
                      onChange={field.onChange}
                    />
                  )}
                />
              </Field>
              {format === 'plain' && (
                <Field
                  id="feed-comment"
                  label={t('feeds.dialog.commentPrefix')}
                  error={errors.commentPrefix}
                  className="sm:w-40"
                >
                  <Input id="feed-comment" className="font-mono" {...form.register('commentPrefix')} />
                </Field>
              )}
            </div>
            {format === 'plain' && (
              <p className="-mt-2 text-[13px] text-muted-foreground">{t('feeds.dialog.commentPrefixHint')}</p>
            )}
            <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
              <Field id="feed-list" label={t('feeds.dialog.list')}>
                <Controller
                  control={form.control}
                  name="list"
                  render={({ field }) => (
                    <FormSelect
                      id="feed-list"
                      value={field.value}
                      values={IP_LISTS}
                      label={(v) => t(`ips.lists.${v}`)}
                      onChange={field.onChange}
                    />
                  )}
                />
              </Field>
              <Field id="feed-category" label={t('feeds.dialog.category')}>
                <Controller
                  control={form.control}
                  name="category"
                  render={({ field }) => (
                    <FormSelect
                      id="feed-category"
                      value={field.value}
                      values={IP_CATEGORIES}
                      label={(v) => t(`ips.categories.${v}`)}
                      onChange={field.onChange}
                    />
                  )}
                />
              </Field>
            </div>
            <label className="flex items-center gap-2 text-sm">
              <input type="checkbox" className="size-4 accent-primary" {...form.register('active')} />
              {t('feeds.dialog.active')}
            </label>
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
            <Button type="submit" disabled={isSubmitting}>
              {source ? t('common.save') : t('common.create')}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
