import { API_BASE_PATH } from '@hipe/shared/constants.ts';
import { continentOf, resolveGeoipExpression } from '@hipe/shared/geoip.ts';
import type { GeoipSourceName } from '@hipe/shared/schemas/geoip.schemas.ts';
import { useQuery } from '@tanstack/react-query';
import { useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Link, useSearchParams } from 'react-router';
import { Input } from '#components/ui/input';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '#components/ui/select';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '#components/ui/table';
import { apiErrorMessage } from '../../api/errors.ts';
import { fetchGeoipStatus } from '../../api/geoip.api.ts';
import { useCan } from '../../auth/session.tsx';
import CountryFlag from '../../components/CountryFlag.tsx';
import CopyField from '../../components/form/CopyField.tsx';
import PageHeader from '../../components/layout/PageHeader.tsx';
import { SkeletonRows } from '../../components/layout/Skeleton.tsx';
import Tabs from '../../components/layout/Tabs.tsx';
import { formatDateTime, formatRelative } from '../../lib/format.ts';
import { FAMILIES, type FamilyChoice } from './families.ts';
import GeoipSourcesTab from './GeoipSourcesTab.tsx';
import GeoipTestTab from './GeoipTestTab.tsx';

type Tab = 'lists' | 'sources' | 'test';

function listUrl(path: string, family: FamilyChoice): string {
  return `${window.location.origin}${API_BASE_PATH}/geoip/${path}${family === 'all' ? '' : `?family=${family}`}`;
}

// GeoIP lists, in three tabs: the lists (URLs to give a firewall, groups, countries), their sources (administrators)
// and tools to try them. The tab lives in the address (?tab=sources); without it, the lists.
export default function GeoipPage() {
  const { t, i18n } = useTranslation();
  const isAdmin = useCan('admin');
  const [params, setParams] = useSearchParams();
  const tabs: { id: Tab; label: string }[] = [
    { id: 'lists', label: t('geoip.tabs.lists') },
    ...(isAdmin ? [{ id: 'sources' as const, label: t('geoip.tabs.sources') }] : []),
    { id: 'test', label: t('geoip.tabs.test') },
  ];
  const asked = params.get('tab') as Tab | null;
  const tab: Tab = tabs.some((x) => x.id === asked) ? (asked as Tab) : 'lists';
  const { data, isPending, isError, error } = useQuery({ queryKey: ['geoip-status'], queryFn: fetchGeoipStatus });
  const [expression, setExpression] = useState('FR');
  const [family, setFamily] = useState<FamilyChoice>('all');
  const [search, setSearch] = useState('');

  const names = useMemo(() => new Intl.DisplayNames([i18n.language], { type: 'region' }), [i18n.language]);
  const countryName = (code: string) => {
    try {
      return names.of(code) ?? code;
    } catch {
      return code;
    }
  };
  const available = useMemo(() => new Set(data?.countries.map((c) => c.code)), [data]);
  const custom = useMemo(
    () => Object.fromEntries((data?.groups ?? []).filter((g) => !g.builtin).map((g) => [g.name, g.expression])),
    [data]
  );

  const resolved = useMemo(() => {
    try {
      return { codes: resolveGeoipExpression(expression, available, custom), error: null };
    } catch (err) {
      return { codes: null, error: (err as Error).message };
    }
  }, [expression, available, custom]);

  const countries = (data?.countries ?? []).filter((c) => {
    const query = search.trim().toLowerCase();
    return !query || c.code.toLowerCase().includes(query) || countryName(c.code).toLowerCase().includes(query);
  });
  const head = 'text-xs font-semibold uppercase tracking-wide text-muted-foreground';
  const number = new Intl.NumberFormat(i18n.language);
  const percent = new Intl.NumberFormat(i18n.language, { style: 'percent', maximumFractionDigits: 1 });
  const voting = (data?.providers.length ?? 0) > 1; // several sources: some addresses may be disputed
  const path = `lists/${expression.trim().replace(/\s+/g, '')}`;

  return (
    <>
      <PageHeader
        title={t('nav.geoip')}
        subtitle={
          data &&
          (data.ready && data.syncedAt ? (
            <span title={formatDateTime(data.syncedAt)}>
              {t('geoip.subtitle', { count: data.countries.length, when: formatRelative(data.syncedAt) })}
            </span>
          ) : (
            t('geoip.notReady')
          ))
        }
      />
      <p className="-mt-2 mb-4 max-w-3xl text-sm text-muted-foreground">{t('geoip.intro')}</p>

      {isError && <p className="mb-4 text-sm text-destructive">{apiErrorMessage(error)}</p>}

      <Tabs<Tab>
        label={t('nav.geoip')}
        value={tab}
        onChange={(next) => setParams(next === 'lists' ? {} : { tab: next }, { replace: true })}
        tabs={tabs}
      />

      {tab === 'sources' && <GeoipSourcesTab status={data} />}
      {tab === 'test' && <GeoipTestTab status={data} />}

      {tab === 'lists' && (
        <>
          <section className="mb-6 flex flex-col gap-3 rounded-xl border bg-card p-5">
            <h2 className="text-sm font-semibold">{t('geoip.builder.title')}</h2>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-[1fr_12rem]">
              <div className="flex flex-col gap-1.5">
                <label htmlFor="geoip-expression" className="text-sm font-medium">
                  {t('geoip.builder.expression')}
                </label>
                <Input
                  id="geoip-expression"
                  className="font-mono"
                  value={expression}
                  onChange={(e) => setExpression(e.target.value)}
                />
                <p className={`text-[13px] ${resolved.error ? 'text-destructive' : 'text-muted-foreground'}`}>
                  {resolved.error ??
                    (data?.ready
                      ? t('geoip.builder.countries', { count: resolved.codes?.size ?? 0 })
                      : t('geoip.builder.syntax'))}
                </p>
              </div>
              <div className="flex flex-col gap-1.5">
                <label htmlFor="geoip-family" className="text-sm font-medium">
                  {t('geoip.builder.family')}
                </label>
                <Select value={family} onValueChange={(v: string | null) => v && setFamily(v as FamilyChoice)}>
                  <SelectTrigger id="geoip-family" className="w-full">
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
              </div>
            </div>
            <CopyField id="geoip-url" label={t('geoip.builder.url')} value={listUrl(path, family)} />
            <p className="text-[13px] text-muted-foreground">
              {t('geoip.builder.auth', { path: `${API_BASE_PATH}/geoip/t/<secret>/${path}` })}
            </p>
          </section>

          <section className="mb-6 overflow-hidden rounded-xl border bg-card">
            <div className="flex flex-wrap items-center justify-between gap-2 px-5 pt-4 pb-2">
              <h2 className="text-sm font-semibold">{t('geoip.groups.title')}</h2>
              {isAdmin && (
                <Link to="/settings?tab=geoip" className="text-sm text-primary hover:underline">
                  {t('geoip.groups.edit')}
                </Link>
              )}
            </div>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className={head}>{t('geoip.groups.name')}</TableHead>
                  <TableHead className={head}>{t('geoip.groups.expression')}</TableHead>
                  <TableHead className={`${head} text-right`}>{t('geoip.groups.countries')}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {(data?.groups ?? []).map((group) => (
                  <TableRow key={group.name}>
                    <TableCell className="font-mono text-[13px]">
                      <button
                        type="button"
                        className="hover:text-primary"
                        onClick={() => setExpression(`@${group.name}`)}
                        title={t('geoip.groups.use')}
                      >
                        @{group.name}
                      </button>
                      {group.builtin && (
                        <span className="ml-2 text-[12px] text-muted-foreground">{t('geoip.groups.builtin')}</span>
                      )}
                    </TableCell>
                    <TableCell
                      className="max-w-[420px] truncate font-mono text-[12px] text-muted-foreground"
                      title={group.expression}
                    >
                      {group.expression}
                    </TableCell>
                    <TableCell className="text-right tabular-nums">
                      {(() => {
                        try {
                          return resolveGeoipExpression(`@${group.name}`, available, custom).size;
                        } catch {
                          return '—';
                        }
                      })()}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </section>

          <section className="overflow-hidden rounded-xl border bg-card">
            <div className="flex flex-wrap items-center justify-between gap-2 px-5 pt-4 pb-2">
              <h2 className="text-sm font-semibold">{t('geoip.countries.title')}</h2>
              <Input
                aria-label={t('geoip.countries.search')}
                placeholder={t('geoip.countries.search')}
                className="h-8 w-56"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
              />
            </div>
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className={head}>{t('geoip.countries.country')}</TableHead>
                  <TableHead className={head}>{t('geoip.countries.continent')}</TableHead>
                  <TableHead className={`${head} text-right`}>{t('geoip.countries.v4Addresses')}</TableHead>
                  {voting && (
                    <TableHead className={`${head} text-right`} title={t('geoip.countries.disputedHint')}>
                      {t('geoip.countries.disputed')}
                    </TableHead>
                  )}
                  <TableHead className={`${head} text-right`}>{t('geoip.countries.v4Cidrs')}</TableHead>
                  <TableHead className={`${head} text-right`}>{t('geoip.countries.v6Cidrs')}</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {isPending && (
                  <TableRow>
                    <TableCell colSpan={5} className="p-0">
                      <SkeletonRows rows={6} rowClassName="h-[45px]" />
                    </TableCell>
                  </TableRow>
                )}
                {data && countries.length === 0 && (
                  <TableRow>
                    <TableCell colSpan={voting ? 6 : 5} className="py-8 text-center text-muted-foreground">
                      {data.ready ? t('geoip.countries.none') : t('geoip.notReady')}
                    </TableCell>
                  </TableRow>
                )}
                {countries.map((c) => {
                  const continent = continentOf(c.code);
                  return (
                    <TableRow key={c.code}>
                      <TableCell>
                        <button
                          type="button"
                          className="flex items-center gap-2 hover:text-primary"
                          onClick={() => setExpression(c.code)}
                          title={t('geoip.groups.use')}
                        >
                          <CountryFlag geo={{ country: c.code, mixed: false }} codeFallback={false} />
                          <span className="w-7 font-mono text-[13px] text-muted-foreground">{c.code}</span>
                          {countryName(c.code)}
                        </button>
                      </TableCell>
                      <TableCell className="text-muted-foreground">
                        {continent ? t(`geoip.continents.${continent}`) : '—'}
                      </TableCell>
                      <TableCell className="text-right tabular-nums">{number.format(c.v4Addresses)}</TableCell>
                      {voting && (
                        <TableCell className="text-right tabular-nums text-muted-foreground">
                          {c.v4Addresses ? percent.format(c.v4Disputed / c.v4Addresses) : '—'}
                        </TableCell>
                      )}
                      <TableCell className="text-right tabular-nums">{number.format(c.v4Cidrs)}</TableCell>
                      <TableCell className="text-right tabular-nums">{number.format(c.v6Cidrs)}</TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          </section>
          <Attributions providers={data?.providers.map((p) => p.name) ?? []} />
        </>
      )}
    </>
  );
}

const LICENCE = 'https://creativecommons.org/licenses/by-sa/4.0/';
const CREDITS: Partial<Record<GeoipSourceName, { href: string; text: string }>> = {
  ipinfo: { href: 'https://ipinfo.io', text: 'IPinfo' },
  iplocate: { href: 'https://www.iplocate.io', text: 'IPLocate.io' },
};

// Licence notices of the add-ons the lists were built from (CC BY-SA 4.0). IP2Location asks for its own wording.
function Attributions({ providers }: { providers: GeoipSourceName[] }) {
  const { t } = useTranslation();
  const credits = providers.flatMap((name) => CREDITS[name] ?? []);
  const linkClass = 'text-primary hover:underline';
  return (
    <>
      {credits.length > 0 && (
        <p className="mt-3 text-[12.5px] text-muted-foreground">
          {t('geoip.attribution')}{' '}
          {credits.map((credit, i) => (
            <span key={credit.href}>
              {i > 0 && ', '}
              <a href={credit.href} target="_blank" rel="noreferrer" className={linkClass}>
                {credit.text}
              </a>
            </span>
          ))}{' '}
          (
          <a href={LICENCE} target="_blank" rel="noreferrer" className="hover:underline">
            CC BY-SA 4.0
          </a>
          )
        </p>
      )}
      {providers.includes('ip2location') && (
        <p className="mt-1 text-[12.5px] text-muted-foreground">
          HiPe uses the IP2Location LITE database for{' '}
          <a href="https://lite.ip2location.com" target="_blank" rel="noreferrer" className={linkClass}>
            IP geolocation
          </a>{' '}
          (
          <a href={LICENCE} target="_blank" rel="noreferrer" className="hover:underline">
            CC BY-SA 4.0
          </a>
          ).
        </p>
      )}
    </>
  );
}
