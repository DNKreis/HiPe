import type { GeoTag } from '@hipe/shared/schemas/geoip.schemas.ts';
import { Globe } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { cn } from '#lib/utils';

// Flag files (flag-icons, MIT, installed at the repository root with the workspace dependencies): each one is a
// separate asset the browser fetches only when a row needs it; none is inlined in the JavaScript.
const FILES = import.meta.glob<string>('../../../node_modules/flag-icons/flags/4x3/*.svg', {
  query: '?no-inline',
  import: 'default',
  eager: true,
});
const FLAGS = new Map(
  Object.entries(FILES).map(([path, url]) => [path.slice(path.lastIndexOf('/') + 1, -'.svg'.length).toUpperCase(), url])
);
const flagUrl = (code: string) => FLAGS.get(code.toUpperCase());

function regionName(code: string, language: string): string {
  try {
    return new Intl.DisplayNames([language], { type: 'region' }).of(code) ?? code;
  } catch {
    return code;
  }
}

// Country of an address or a CIDR, from the GeoIP lists: a flag (name on hover), a globe for a CIDR over several
// countries, nothing when it is in no list or no GeoIP data exists.
// codeFallback: false where the code is already shown next to it (a blank of the flag's size keeps rows aligned).
export default function CountryFlag({
  geo,
  className,
  codeFallback = true,
}: {
  geo: GeoTag | null | undefined;
  className?: string;
  codeFallback?: boolean;
}) {
  const { t, i18n } = useTranslation();
  if (!geo) return null;
  if (geo.mixed) {
    return (
      <span
        title={t('geoip.flag.mixed')}
        className={cn('inline-flex shrink-0 align-[-2px] text-muted-foreground', className)}
      >
        <Globe className="size-3.5" aria-label={t('geoip.flag.mixed')} />
      </span>
    );
  }
  if (!geo.country) return null;
  const name = regionName(geo.country, i18n.language);
  const url = flagUrl(geo.country);
  if (!url) {
    if (!codeFallback) return <span aria-hidden="true" className={cn('inline-block h-3 w-4 shrink-0', className)} />;
    return (
      <span title={name} className={cn('shrink-0 font-mono text-[11px] text-muted-foreground', className)}>
        {geo.country}
      </span>
    );
  }
  return (
    <img
      src={url}
      alt={name}
      title={`${name} (${geo.country})`}
      width={16}
      height={12}
      loading="lazy"
      className={cn(
        'inline-block h-3 w-4 shrink-0 rounded-[2px] object-cover align-[-1px] shadow-[0_0_0_1px_rgb(0_0_0/0.08)]',
        className
      )}
    />
  );
}
