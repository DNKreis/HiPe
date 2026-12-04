import type { GeoipSources } from '@hipe/shared/schemas/geoip.schemas.ts';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Button } from '#components/ui/button';
import { Input } from '#components/ui/input';
import { cn } from '#lib/utils';
import { apiErrorMessage } from '../../api/errors.ts';
import { removeGeoipSource, testGeoipSource, updateGeoipSource } from '../../api/geoip.api.ts';
import SetMark from '../../components/form/SetMark.tsx';
import { useConfirm } from '../../components/layout/ConfirmDialog.tsx';
import { formatRelative } from '../../lib/format.ts';
import { FileLine } from './FileRefresh.tsx';
import type { SourceFile } from './GeoipSourcesTab.tsx';
import { SOURCE_INFO, SourceHeader, SourceIntro, type TokenSource } from './sourceInfo.tsx';

// An add-on that needs the token of an account (IPinfo, IP2Location): off until enabled with it. It takes part in the
// lists from the next synchronisation, with its points.
export default function TokenSourceCard({
  name,
  sources,
  files,
}: {
  name: TokenSource;
  sources: GeoipSources | undefined;
  files: SourceFile[];
}) {
  const { t } = useTranslation();
  const queryClient = useQueryClient();
  const [token, setToken] = useState('');
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null);
  const { confirm, dialog } = useConfirm();
  const label = SOURCE_INFO[name].label;

  const save = useMutation({
    mutationFn: (input: { enabled?: boolean; token?: string }) => updateGeoipSource(name, input),
    onSuccess: (state) => queryClient.setQueryData(['geoip-sources'], state),
  });
  const test = useMutation({ mutationFn: () => testGeoipSource(name) });
  const remove = useMutation({
    mutationFn: () => removeGeoipSource(name),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['geoip-sources'] }),
  });

  async function run(action: () => Promise<string>) {
    setMessage(null);
    try {
      setMessage({ ok: true, text: await action() });
    } catch (err) {
      setMessage({ ok: false, text: apiErrorMessage(err) });
    }
  }

  const state = sources?.[name];
  const enabled = state?.enabled ?? false;
  const busy = save.isPending || test.isPending || remove.isPending;
  const inputId = `${name}-token`;

  return (
    <section className="flex flex-col gap-3 rounded-xl border bg-card p-5">
      <SourceHeader name={name} enabled={enabled} />
      <SourceIntro name={name} />

      {sources && !sources.vaultAvailable ? (
        <p className="rounded-lg border border-watch/40 bg-watch-soft px-3 py-2 text-[13px]">
          {t('geoip.addon.vaultMissing', { name: label })}
        </p>
      ) : (
        <div className="flex flex-col gap-1.5">
          <label htmlFor={inputId} className="text-sm font-medium">
            {t('geoip.addon.token', { name: label })} {state?.hasToken && <SetMark label={t('geoip.addon.tokenSet')} />}
          </label>
          <div className="flex flex-wrap gap-2">
            <Input
              id={inputId}
              type="password"
              autoComplete="off"
              className="max-w-sm font-mono"
              placeholder={state?.hasToken ? t('geoip.addon.tokenStored') : ''}
              value={token}
              onChange={(e) => setToken(e.target.value)}
            />
            <Button
              type="button"
              disabled={busy || (token.trim() === '' && (enabled || !state?.hasToken))}
              onClick={() =>
                run(async () => {
                  await save.mutateAsync({ enabled: true, ...(token.trim() ? { token: token.trim() } : {}) });
                  setToken('');
                  return t('geoip.addon.saved', { name: label });
                })
              }
            >
              {enabled && token.trim() ? t('geoip.addon.replace') : t('geoip.addon.enable')}
            </Button>
          </div>
        </div>
      )}

      {state?.hasToken && (
        <div className="flex flex-wrap items-center gap-2">
          {enabled && (
            <>
              <Button
                type="button"
                variant="soft"
                size="sm"
                disabled={busy}
                onClick={() =>
                  run(async () => {
                    const result = await test.mutateAsync();
                    if (!result.ok) throw new Error(result.error ?? t('geoip.addon.testFailed'));
                    return t('geoip.addon.testOk', { name: label });
                  })
                }
              >
                {t('geoip.addon.test')}
              </Button>
              <Button
                type="button"
                variant="outline"
                size="sm"
                disabled={busy}
                onClick={() =>
                  run(async () => {
                    await save.mutateAsync({ enabled: false });
                    return t('geoip.addon.disabledNow', { name: label });
                  })
                }
              >
                {t('geoip.addon.disable')}
              </Button>
            </>
          )}
          <Button
            type="button"
            variant="ghost"
            size="sm"
            className="text-destructive"
            disabled={busy}
            onClick={() =>
              confirm({
                title: t('geoip.addon.removeTitle', { name: label }),
                text: t('geoip.addon.removeText', { name: label }),
                action: t('common.delete'),
                run: () =>
                  run(async () => {
                    await remove.mutateAsync();
                    return t('geoip.addon.removed', { name: label });
                  }),
              })
            }
          >
            {t('geoip.addon.remove')}
          </Button>
          {state.updatedAt && state.updatedBy && (
            <span className="text-[12.5px] text-muted-foreground">
              {t('settings.savedBy', { name: state.updatedBy, when: formatRelative(state.updatedAt) })}
            </span>
          )}
        </div>
      )}

      <FileLine file={name} sources={sources} read={files[0] ?? null} />
      <p role="status" className={cn('min-h-5 text-[13px]', message?.ok ? 'text-allow' : 'text-destructive')}>
        {message?.text}
      </p>
      {dialog}
    </section>
  );
}
