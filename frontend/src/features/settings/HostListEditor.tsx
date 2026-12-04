import { SETTINGS } from '@hipe/shared/settings.ts';
import { parseToCidr } from '@hipe/shared/utils/ipUtils.ts';
import { X } from 'lucide-react';
import { type FormEvent, useMemo, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Button } from '#components/ui/button';
import { Input } from '#components/ui/input';
import { useCrowdSecInstances } from '../../hooks/useCrowdSec.tsx';
import { useThreatFeedSources } from '../../hooks/useThreatFeeds.tsx';

type Kind = 'host' | 'ip' | 'cidr';

function kindOf(entry: string): Kind {
  try {
    parseToCidr(entry);
    return entry.includes('/') ? 'cidr' : 'ip';
  } catch {
    return 'host';
  }
}

function hostOf(url: string): string | null {
  try {
    return new URL(url).hostname.replace(/^\[|\]$/g, '').toLowerCase();
  } catch {
    return null;
  }
}

// Whether an allowed-host entry lets HiPe reach `host` (the host of a feed or LAPI URL). A name is only matched by
// the same name: HiPe cannot tell here what it resolves to.
function covers(entry: string, host: string): boolean {
  if (entry.toLowerCase() === host) return true;
  if (kindOf(entry) === 'host') return false;
  try {
    const range = parseToCidr(entry);
    const ip = parseToCidr(host);
    return range.version === ip.version && range.ipStart <= ip.ipStart && ip.ipEnd <= range.ipEnd;
  } catch {
    return false;
  }
}

const entrySchema = SETTINGS['network.allowedPrivateHosts'].schema;

// The allowed private hosts as a table: one entry per row, its kind, what uses it, and an add field.
export default function HostListEditor({
  id,
  value,
  locked,
  onChange,
}: {
  id: string;
  value: string[];
  locked: boolean;
  onChange: (value: string[]) => void;
}) {
  const { t } = useTranslation();
  const { data: instances = [] } = useCrowdSecInstances();
  const { data: sources = [] } = useThreatFeedSources();
  const [draft, setDraft] = useState('');
  const [error, setError] = useState<string | null>(null);

  const entries = value.map((v) => v.trim()).filter(Boolean);

  // Who reaches a host through each entry: CrowdSec instances and threat feed sources.
  const users = useMemo(() => {
    const targets = [
      ...instances.map((i) => ({ host: hostOf(i.lapiUrl), label: `CrowdSec · ${i.name}` })),
      ...sources.map((s) => ({ host: hostOf(s.url), label: s.name })),
    ];
    return (entry: string) =>
      targets.filter((target) => target.host !== null && covers(entry, target.host)).map((target) => target.label);
  }, [instances, sources]);

  function add(event: FormEvent) {
    event.preventDefault();
    const entry = draft.trim();
    if (!entry) return;
    if (entries.some((e) => e.toLowerCase() === entry.toLowerCase())) {
      setError(t('settings.hosts.duplicate'));
      return;
    }
    const parsed = entrySchema.safeParse([entry]);
    if (!parsed.success) {
      const message = parsed.error.issues[0]?.message ?? 'form.invalid';
      setError(t(message as 'form.invalid', { defaultValue: message }));
      return;
    }
    onChange([...entries, entry]);
    setDraft('');
    setError(null);
  }

  const head = 'h-9 px-3 text-left text-xs font-semibold uppercase tracking-wide text-muted-foreground';
  return (
    <div className="flex flex-col gap-3">
      <div className="max-h-80 overflow-auto rounded-lg border">
        <table className="w-full table-fixed text-sm">
          <colgroup>
            <col />
            <col className="w-36" />
            <col className="w-[40%]" />
            <col className="w-14" />
          </colgroup>
          <thead className="sticky top-0 bg-muted">
            <tr>
              <th className={head}>{t('settings.hosts.entry')}</th>
              <th className={head}>{t('settings.hosts.kind')}</th>
              <th className={head}>{t('settings.hosts.usedBy')}</th>
              <th>
                <span className="sr-only">{t('common.actions')}</span>
              </th>
            </tr>
          </thead>
          <tbody>
            {entries.length === 0 && (
              <tr>
                <td colSpan={4} className="h-11 px-3 text-muted-foreground">
                  {t('settings.hosts.empty')}
                </td>
              </tr>
            )}
            {entries.map((entry) => {
              const usedBy = users(entry);
              return (
                <tr key={entry} className="border-t">
                  <td className="h-11 truncate px-3 font-mono">{entry}</td>
                  <td className="px-3 text-muted-foreground">{t(`settings.hosts.kinds.${kindOf(entry)}`)}</td>
                  <td className="truncate px-3 text-muted-foreground" title={usedBy.join(', ')}>
                    {usedBy.length ? usedBy.join(', ') : t('settings.hosts.unused')}
                  </td>
                  <td className="text-center">
                    {!locked && (
                      <Button
                        type="button"
                        variant="ghost"
                        size="icon-sm"
                        aria-label={t('settings.hosts.remove', { entry })}
                        onClick={() => onChange(entries.filter((e) => e !== entry))}
                      >
                        <X />
                      </Button>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
      {!locked && (
        <form onSubmit={add} className="flex flex-wrap items-start gap-2">
          <div className="flex flex-col gap-1">
            <Input
              id={id}
              aria-label={t('settings.hosts.add')}
              className="w-80 font-mono"
              placeholder={t('settings.hosts.placeholder')}
              value={draft}
              aria-invalid={error ? true : undefined}
              onChange={(e) => {
                setDraft(e.target.value);
                setError(null);
              }}
            />
            {/* Reserved line: an error does not move what follows. */}
            <p className="min-h-5 text-[13px] text-destructive">{error}</p>
          </div>
          <Button type="submit" variant="outline">
            {t('settings.hosts.add')}
          </Button>
        </form>
      )}
    </div>
  );
}
