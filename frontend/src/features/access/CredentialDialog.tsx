import { API_BASE_PATH, CREDENTIAL_SCOPES, type CredentialScope } from '@hipe/shared/constants.ts';
import { zodResolver } from '@hookform/resolvers/zod';
import { TriangleAlert } from 'lucide-react';
import { useState } from 'react';
import { Controller, useForm } from 'react-hook-form';
import { useTranslation } from 'react-i18next';
import { z } from 'zod';
import { Button } from '#components/ui/button';
import { Dialog, DialogBody, DialogContent, DialogFooter, DialogHeader, DialogTitle } from '#components/ui/dialog';
import { Input } from '#components/ui/input';
import { apiErrorMessage } from '../../api/errors.ts';
import CopyField from '../../components/form/CopyField.tsx';
import { errorText, Field, invalidProps } from '../../components/form/Field.tsx';
import { useCreateCredential } from '../../hooks/useCredentials.tsx';

const GROUPS: { id: 'ips' | 'integrations'; scopes: CredentialScope[] }[] = [
  { id: 'ips', scopes: ['ips:read', 'ips:write', 'lookup'] },
  { id: 'integrations', scopes: ['feed:read', 'geoip:read', 'metrics:scrape'] },
];

const EXPIRIES = [
  { id: 'never', days: null },
  { id: 'd30', days: 30 },
  { id: 'd90', days: 90 },
  { id: 'd365', days: 365 },
] as const;

const schema = z.object({
  name: z.string().trim().min(1).max(100),
  scopes: z.array(z.enum(CREDENTIAL_SCOPES)).min(1, 'access.credentials.dialog.scopesRequired'),
  expiry: z.enum(['never', 'd30', 'd90', 'd365']),
});
type Values = z.infer<typeof schema>;

export default function CredentialDialog({
  open,
  onOpenChange,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const { t } = useTranslation();
  const create = useCreateCredential();
  const [created, setCreated] = useState<{ name: string; token: string; scopes: CredentialScope[] } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const form = useForm<Values>({
    resolver: zodResolver(schema),
    defaultValues: { name: '', scopes: [], expiry: 'd90' },
  });
  const { errors, isSubmitting } = form.formState;

  function close() {
    onOpenChange(false);
    form.reset();
    setCreated(null);
    setError(null);
  }

  const submit = form.handleSubmit(async (values) => {
    setError(null);
    const days = EXPIRIES.find((e) => e.id === values.expiry)?.days ?? null;
    try {
      const result = await create.mutateAsync({
        name: values.name,
        scopes: values.scopes,
        expiresAt: days === null ? null : new Date(Date.now() + days * 86_400_000).toISOString(),
      });
      setCreated({ name: result.credential.name, token: result.token, scopes: result.credential.scopes });
    } catch (err) {
      setError(apiErrorMessage(err));
    }
  });

  const feedBase = `${window.location.origin}${API_BASE_PATH}/firewall-feed`;

  return (
    <Dialog open={open} onOpenChange={(next) => !next && close()}>
      <DialogContent closeLabel={t('common.close')}>
        {created ? (
          <>
            <DialogHeader>
              <DialogTitle>{t('access.credentials.dialog.secretTitle', { name: created.name })}</DialogTitle>
            </DialogHeader>
            <DialogBody>
              <p className="flex gap-2 rounded-lg border border-watch/40 bg-watch-soft p-3 text-sm text-watch">
                <TriangleAlert className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
                {t('access.credentials.dialog.secretWarning')}
              </p>
              <Field id="cred-secret" label={t('access.credentials.dialog.secret')}>
                <CopyField id="cred-secret" value={created.token} label={t('access.credentials.dialog.secret')} />
              </Field>
              <p className="text-[13px] text-muted-foreground">{t('access.credentials.dialog.usage')}</p>
              {created.scopes.includes('feed:read') && (
                <div className="flex flex-col gap-2">
                  <span className="text-[13px] font-medium">{t('access.credentials.dialog.feedUrls')}</span>
                  <p className="text-[13px] text-muted-foreground">{t('access.credentials.dialog.feedHeader')}</p>
                  <CopyField
                    id="cred-feed"
                    value={`${feedBase}/blacklist`}
                    label={t('access.credentials.dialog.feedUrls')}
                  />
                  <p className="text-[13px] text-muted-foreground">{t('access.credentials.dialog.feedInUrl')}</p>
                  <CopyField
                    id="cred-feed-token"
                    value={`${feedBase}/${created.token}/blacklist`}
                    label={t('access.credentials.dialog.feedUrls')}
                  />
                </div>
              )}
            </DialogBody>
            <DialogFooter>
              <Button onClick={close}>{t('access.credentials.dialog.done')}</Button>
            </DialogFooter>
          </>
        ) : (
          <form onSubmit={submit} noValidate>
            <DialogHeader>
              <DialogTitle>{t('access.credentials.dialog.title')}</DialogTitle>
            </DialogHeader>
            <DialogBody>
              <Field id="cred-name" label={t('access.credentials.dialog.name')} error={errors.name}>
                <Input
                  id="cred-name"
                  autoFocus
                  placeholder={t('access.credentials.dialog.namePlaceholder')}
                  {...invalidProps('cred-name', errors.name)}
                  {...form.register('name')}
                />
              </Field>

              <Controller
                control={form.control}
                name="scopes"
                render={({ field, fieldState }) => (
                  <fieldset className="flex flex-col gap-3">
                    <legend className="mb-1 text-[13px] font-medium">{t('access.credentials.dialog.scopes')}</legend>
                    {GROUPS.map((group) => (
                      <div key={group.id} className="flex flex-col gap-1.5">
                        <span className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
                          {t(`access.credentials.dialog.groups.${group.id}`)}
                        </span>
                        {group.scopes.map((scope) => (
                          <label
                            key={scope}
                            className="flex items-start gap-2.5 rounded-lg border px-3 py-2 text-sm hover:bg-muted"
                          >
                            <input
                              type="checkbox"
                              className="mt-0.5 size-4 accent-primary"
                              aria-label={`${scope} — ${t(`access.scopes.${scope}`)}`}
                              checked={field.value.includes(scope)}
                              onChange={(e) =>
                                field.onChange(
                                  e.target.checked ? [...field.value, scope] : field.value.filter((s) => s !== scope)
                                )
                              }
                            />
                            <span className="flex flex-col">
                              <code className="text-[13px] font-medium">{scope}</code>
                              <span className="text-[13px] text-muted-foreground">{t(`access.scopes.${scope}`)}</span>
                            </span>
                          </label>
                        ))}
                      </div>
                    ))}
                    {fieldState.error && <p className="text-[13px] text-destructive">{errorText(fieldState.error)}</p>}
                  </fieldset>
                )}
              />

              <Controller
                control={form.control}
                name="expiry"
                render={({ field }) => (
                  <fieldset className="flex flex-col gap-1.5">
                    <legend className="mb-1 text-[13px] font-medium">{t('access.credentials.dialog.expiry')}</legend>
                    <div role="radiogroup" className="flex flex-wrap gap-1.5">
                      {EXPIRIES.map((option) => (
                        <Button
                          key={option.id}
                          type="button"
                          size="sm"
                          role="radio"
                          aria-checked={field.value === option.id}
                          variant={field.value === option.id ? 'default' : 'outline'}
                          onClick={() => field.onChange(option.id)}
                        >
                          {t(`access.credentials.dialog.expiries.${option.id}`)}
                        </Button>
                      ))}
                    </div>
                  </fieldset>
                )}
              />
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
                {t('common.create')}
              </Button>
            </DialogFooter>
          </form>
        )}
      </DialogContent>
    </Dialog>
  );
}
