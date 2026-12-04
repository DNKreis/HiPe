import {
  BUILTIN_GEOIP_GROUPS,
  checkGeoipGroups,
  KNOWN_COUNTRY_CODES,
  resolveGeoipExpression,
} from '@hipe/shared/geoip.ts';
import { Plus, Trash2 } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { Button } from '#components/ui/button';
import { Input } from '#components/ui/input';

type Row = [name: string, expression: string];

// Custom GeoIP groups as a table: a name and an expression per row. Rows are kept in order; the API checks the whole
// set again (names, references, cycles).
export default function GeoipGroupsEditor({
  id,
  value,
  locked,
  onChange,
}: {
  id: string;
  value: Record<string, string>;
  locked: boolean;
  onChange: (value: Record<string, string>) => void;
}) {
  const { t } = useTranslation();
  const rows: Row[] = Object.entries(value);
  const emit = (next: Row[]) => onChange(Object.fromEntries(next));
  const problem = checkGeoipGroups(Object.fromEntries(rows.filter(([name]) => name !== '')));

  function countries(expression: string): string {
    try {
      return String(resolveGeoipExpression(expression, KNOWN_COUNTRY_CODES, value).size);
    } catch {
      return '—';
    }
  }

  const head = 'h-9 px-3 text-left text-xs font-semibold uppercase tracking-wide text-muted-foreground';
  return (
    <div className="flex flex-col gap-3">
      <div className="overflow-auto rounded-lg border">
        <table className="w-full text-sm">
          <thead className="bg-muted/40">
            <tr>
              <th className={`${head} w-48`}>{t('settings.geoipGroups.name')}</th>
              <th className={head}>{t('settings.geoipGroups.expression')}</th>
              <th className={`${head} w-24 text-right`}>{t('settings.geoipGroups.countries')}</th>
              <th className="w-12" />
            </tr>
          </thead>
          <tbody className="divide-y">
            {rows.length === 0 && (
              <tr>
                <td colSpan={4} className="px-3 py-3 text-muted-foreground">
                  {t('settings.geoipGroups.empty')}
                </td>
              </tr>
            )}
            {rows.map(([name, expression], index) => (
              // biome-ignore lint/suspicious/noArrayIndexKey: rows have no identity while their name is being typed
              <tr key={index}>
                <td className="px-2 py-1.5">
                  <Input
                    id={index === 0 ? id : undefined}
                    aria-label={t('settings.geoipGroups.name')}
                    className="font-mono text-[13px]"
                    placeholder="west_europe"
                    value={name}
                    disabled={locked}
                    onChange={(e) =>
                      emit(rows.map((row, i) => (i === index ? [e.target.value.toLowerCase(), row[1]] : row)))
                    }
                  />
                </td>
                <td className="px-2 py-1.5">
                  <Input
                    aria-label={t('settings.geoipGroups.expression')}
                    className="font-mono text-[13px]"
                    placeholder="FR+BE+NL"
                    value={expression}
                    disabled={locked}
                    onChange={(e) => emit(rows.map((row, i) => (i === index ? [row[0], e.target.value] : row)))}
                  />
                </td>
                <td className="px-3 text-right tabular-nums text-muted-foreground">{countries(expression)}</td>
                <td className="px-2 text-right">
                  <Button
                    type="button"
                    variant="ghost"
                    size="icon-sm"
                    aria-label={t('settings.geoipGroups.remove', { name })}
                    disabled={locked}
                    onClick={() => emit(rows.filter((_, i) => i !== index))}
                  >
                    <Trash2 />
                  </Button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <div className="flex flex-wrap items-center gap-3">
        <Button
          type="button"
          variant="outline"
          size="sm"
          disabled={locked || Object.hasOwn(value, '')}
          onClick={() => emit([...rows, ['', '']])}
        >
          <Plus />
          {t('settings.geoipGroups.add')}
        </Button>
        <span className="text-[13px] text-muted-foreground">
          {t('settings.geoipGroups.builtin', { names: Object.keys(BUILTIN_GEOIP_GROUPS).join(', ') })}
        </span>
      </div>
      {problem && <p className="text-[13px] text-destructive">{problem}</p>}
    </div>
  );
}
