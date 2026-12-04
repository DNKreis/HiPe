import { API_BASE_PATH } from '@hipe/shared/constants.ts';
import type { GeoipStatus } from '@hipe/shared/schemas/geoip.schemas.ts';
import { useMutation } from '@tanstack/react-query';
import { type FormEvent, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Badge } from '#components/ui/badge';
import { Button } from '#components/ui/button';
import { Input } from '#components/ui/input';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '#components/ui/select';
import { apiErrorMessage } from '../../api/errors.ts';
import { lookupGeoip, previewGeoip } from '../../api/geoip.api.ts';
import { FAMILIES, type FamilyChoice } from './families.ts';
import { SOURCE_INFO } from './sourceInfo.tsx';

function regionName(code: string, language: string): string {
  try {
    return new Intl.DisplayNames([language], { type: 'region' }).of(code) ?? code;
  } catch {
    return code;
  }
}

function Example({ title, code }: { title: string; code: string }) {
  return (
    <div className="flex flex-col gap-1.5">
      <h3 className="text-[13px] font-medium">{title}</h3>
      <pre className="overflow-x-auto rounded-lg border bg-muted/40 p-3 font-mono text-[12px] leading-relaxed">
        {code}
      </pre>
    </div>
  );
}

// Tools to try the lists: which country an address gets, what a list would hold, configuration examples.
export default function GeoipTestTab({ status }: { status: GeoipStatus | undefined }) {
  const { t, i18n } = useTranslation();
  const number = new Intl.NumberFormat(i18n.language);
  const [ip, setIp] = useState('');
  const [expression, setExpression] = useState('FR');
  const [family, setFamily] = useState<FamilyChoice>('4');
  const lookup = useMutation({ mutationFn: lookupGeoip });
  const preview = useMutation({ mutationFn: () => previewGeoip(expression, family) });

  const origin = window.location.origin;
  const listPath = `${API_BASE_PATH}/geoip/lists/FR?family=4`;
  const notReady = status !== undefined && !status.ready;

  function submitLookup(event: FormEvent) {
    event.preventDefault();
    if (ip.trim()) lookup.mutate(ip);
  }
  function submitPreview(event: FormEvent) {
    event.preventDefault();
    if (expression.trim()) preview.mutate();
  }

  return (
    <div className="flex flex-col gap-6">
      {notReady && <p className="text-sm text-muted-foreground">{t('geoip.notReady')}</p>}

      <section className="flex flex-col gap-3 rounded-xl border bg-card p-5">
        <h2 className="text-sm font-semibold">{t('geoip.test.lookup.title')}</h2>
        <form onSubmit={submitLookup} className="flex flex-wrap gap-2">
          <Input
            aria-label={t('geoip.test.lookup.ip')}
            placeholder="193.51.24.1"
            className="max-w-xs font-mono"
            value={ip}
            onChange={(e) => setIp(e.target.value)}
          />
          <Button type="submit" variant="soft" disabled={lookup.isPending || notReady}>
            {t('geoip.test.lookup.submit')}
          </Button>
        </form>
        {lookup.isError && <p className="text-[13px] text-destructive">{apiErrorMessage(lookup.error)}</p>}
        {lookup.data && (
          <div className="flex flex-wrap items-center gap-2 text-sm">
            <span className="font-mono">{lookup.data.ip}</span>
            <span aria-hidden="true">→</span>
            {lookup.data.country ? (
              <>
                <strong>
                  {regionName(lookup.data.country, i18n.language)} ({lookup.data.country})
                </strong>
                <span className="font-mono text-[13px] text-muted-foreground">{lookup.data.cidr}</span>
              </>
            ) : (
              <span className="text-muted-foreground">{t('geoip.test.lookup.none')}</span>
            )}
          </div>
        )}
        {lookup.data && lookup.data.votes.length > 0 && (
          <table className="w-full max-w-xl text-[13px]">
            <caption className="pb-1 text-left text-[12.5px] text-muted-foreground">
              {t('geoip.test.lookup.votes')}
            </caption>
            <tbody className="divide-y">
              {lookup.data.votes.map((vote) => (
                <tr key={vote.source}>
                  <td className="py-1.5 pr-3 font-medium">
                    {vote.source === 'rir' ? t('geoip.sources.tabs.rir') : SOURCE_INFO[vote.source].label}
                  </td>
                  <td className="py-1.5 pr-3 tabular-nums text-muted-foreground">
                    {t('geoip.test.lookup.points', { count: vote.weight })}
                  </td>
                  <td className="py-1.5">
                    {vote.country ? (
                      <span className="flex items-center gap-2">
                        {regionName(vote.country, i18n.language)} ({vote.country})
                        {vote.country === lookup.data.country ? (
                          <Badge variant="allow">{t('geoip.test.lookup.kept')}</Badge>
                        ) : (
                          <Badge variant="neutral">{t('geoip.test.lookup.outvoted')}</Badge>
                        )}
                      </span>
                    ) : (
                      <span className="text-muted-foreground">{t('geoip.test.lookup.noCountry')}</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </section>

      <section className="flex flex-col gap-3 rounded-xl border bg-card p-5">
        <h2 className="text-sm font-semibold">{t('geoip.test.preview.title')}</h2>
        <p className="text-[13px] text-muted-foreground">{t('geoip.test.preview.hint')}</p>
        <form onSubmit={submitPreview} className="flex flex-wrap gap-2">
          <Input
            aria-label={t('geoip.builder.expression')}
            className="max-w-sm font-mono"
            value={expression}
            onChange={(e) => setExpression(e.target.value)}
          />
          <Select value={family} onValueChange={(v: string | null) => v && setFamily(v as FamilyChoice)}>
            <SelectTrigger aria-label={t('geoip.builder.family')} className="w-44">
              <SelectValue>{t(`geoip.families.${family}`)}</SelectValue>
            </SelectTrigger>
            <SelectContent>
              {FAMILIES.map((f) => (
                <SelectItem key={f} value={f}>
                  {t(`geoip.families.${f}`)}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
          <Button type="submit" variant="soft" disabled={preview.isPending || notReady}>
            {preview.isPending ? t('geoip.test.preview.running') : t('geoip.test.preview.submit')}
          </Button>
        </form>
        {preview.isError && <p className="text-[13px] text-destructive">{apiErrorMessage(preview.error)}</p>}
        {preview.data && (
          <>
            <p className="text-sm">
              {t('geoip.test.preview.result', {
                count: preview.data.countries.length,
                countries: preview.data.countries.length,
                lines: number.format(preview.data.lines),
                size: number.format(Math.ceil(preview.data.bytes / 1024)),
              })}
            </p>
            {preview.data.sample.length > 0 && (
              <pre className="max-h-64 overflow-auto rounded-lg border bg-muted/40 p-3 font-mono text-[12px]">
                {preview.data.sample.join('\n')}
                {preview.data.lines > preview.data.sample.length ? '\n…' : ''}
              </pre>
            )}
          </>
        )}
      </section>

      <section className="flex flex-col gap-4 rounded-xl border bg-card p-5">
        <h2 className="text-sm font-semibold">{t('geoip.test.examples.title')}</h2>
        <p className="text-[13px] text-muted-foreground">{t('geoip.test.examples.hint')}</p>
        <Example
          title="curl"
          code={`curl -u fw:$TOKEN "${origin}${listPath}"\ncurl -H "Authorization: Bearer $TOKEN" "${origin}${API_BASE_PATH}/geoip/groups/europe"`}
        />
        <Example
          title="FortiGate"
          code={`config system external-resource\n    edit "hipe-geoip-fr"\n        set type address\n        set resource "${origin}${listPath}"\n        set username "fw"\n        set password <token>\n        set refresh-rate 1440\n    next\nend`}
        />
        <Example
          title={t('geoip.test.examples.urlTable')}
          code={`${origin}${API_BASE_PATH}/geoip/t/<token>/lists/FR?family=4`}
        />
      </section>
    </div>
  );
}
