import type { GeoipSourceName } from '@hipe/shared/schemas/geoip.schemas.ts';
import { ChevronDown } from 'lucide-react';
import { type ReactNode, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Badge } from '#components/ui/badge';
import { cn } from '#lib/utils';

export type TokenSource = 'ipinfo' | 'ip2location';

// What the GeoIP page says about each source: its name, its site, its licence, the details to show.
export const SOURCE_INFO: Record<
  GeoipSourceName,
  { label: string; site?: { href: string; text: string }; licence: boolean; details: string[] }
> = {
  rir: { label: 'RIR', licence: false, details: [] },
  ipinfo: {
    label: 'IPinfo',
    site: { href: 'https://ipinfo.io/lite', text: 'ipinfo.io/lite' },
    licence: true,
    details: ['precision', 'download', 'size', 'licence', 'token'],
  },
  ip2location: {
    label: 'IP2Location',
    site: { href: 'https://lite.ip2location.com', text: 'lite.ip2location.com' },
    licence: true,
    details: ['precision', 'format', 'download', 'licence', 'token'],
  },
  iplocate: {
    label: 'IPLocate',
    site: { href: 'https://github.com/iplocate/ip-address-databases', text: 'github.com/iplocate' },
    licence: true,
    details: ['precision', 'download', 'size', 'licence'],
  },
};

export function SourceHeader({ name, enabled, extra }: { name: GeoipSourceName; enabled: boolean; extra?: ReactNode }) {
  const { t } = useTranslation();
  return (
    <div className="flex flex-wrap items-center gap-2">
      <h2 className="text-sm font-semibold">{t(`geoip.${name}.title`)}</h2>
      <Badge variant={enabled ? 'allow' : 'neutral'}>
        {t(enabled ? 'geoip.sources.enabled' : 'geoip.sources.disabled')}
      </Badge>
      <span className="text-[12.5px] text-muted-foreground">
        {t(name === 'rir' ? 'geoip.rir.default' : 'geoip.addon.optional')}
      </span>
      {extra}
    </div>
  );
}

// The short presentation of a source, its links, and its details on demand.
export function SourceIntro({ name }: { name: GeoipSourceName }) {
  const { t } = useTranslation();
  const [more, setMore] = useState(false);
  const info = SOURCE_INFO[name];
  return (
    <>
      <p className="max-w-3xl text-[13px] text-muted-foreground">
        {t(`geoip.${name}.short`)}
        {info.site && (
          <>
            {' '}
            <a href={info.site.href} target="_blank" rel="noreferrer" className="text-primary hover:underline">
              {info.site.text}
            </a>
          </>
        )}
        {info.licence && (
          <>
            {' · '}
            <a
              href="https://creativecommons.org/licenses/by-sa/4.0/"
              target="_blank"
              rel="noreferrer"
              className="text-primary hover:underline"
            >
              CC BY-SA 4.0
            </a>
          </>
        )}
      </p>
      {info.details.length > 0 && (
        <>
          <button
            type="button"
            aria-expanded={more}
            className="flex w-fit items-center gap-1 text-[13px] text-primary hover:underline"
            onClick={() => setMore((v) => !v)}
          >
            <ChevronDown className={cn('size-4 transition-transform', more && 'rotate-180')} aria-hidden="true" />
            {t(more ? 'geoip.addon.less' : 'geoip.addon.more')}
          </button>
          {more && (
            <ul className="max-w-3xl list-disc space-y-1 pl-5 text-[13px] text-muted-foreground">
              {info.details.map((key) => (
                <li key={key}>{t(`geoip.${name}.details.${key}` as 'common.save')}</li>
              ))}
            </ul>
          )}
        </>
      )}
    </>
  );
}
