import { IP_CATEGORIES, IP_LISTS, type IpCategory, type IpList } from '@hipe/shared/constants.ts';
import type { IpLookupResult } from '@hipe/shared/types/ip.types.ts';
import { CircleCheck } from 'lucide-react';
import { type FormEvent, useEffect, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router';
import { Button, buttonVariants } from '#components/ui/button';
import { Dialog, DialogBody, DialogContent, DialogHeader, DialogTitle } from '#components/ui/dialog';
import { Input } from '#components/ui/input';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '#components/ui/select';
import { cn } from '#lib/utils';
import { apiErrorMessage } from '../../api/errors.ts';
import { lookupIp } from '../../api/overview.api.ts';
import { useCan } from '../../auth/session.tsx';
import CountryFlag from '../../components/CountryFlag.tsx';
import { useCreateIp } from '../../hooks/useIpMutations.tsx';
import { formatRelative } from '../../lib/format.ts';
import { ListBadge } from '../ips/badges.tsx';

const EXPIRIES = [
  { key: 'permanent', ms: null },
  { key: 'h1', ms: 3_600_000 },
  { key: 'h24', ms: 86_400_000 },
  { key: 'd7', ms: 7 * 86_400_000 },
] as const;
type ExpiryKey = (typeof EXPIRIES)[number]['key'];

const RESULT_TONE: Record<IpList, string> = {
  whitelist: 'border-allow/30 bg-allow-soft',
  blacklist: 'border-block/30 bg-block-soft',
  greylist: 'border-watch/30 bg-watch-soft',
};

type State =
  | { kind: 'idle' }
  | { kind: 'checking' }
  | { kind: 'result'; result: IpLookupResult }
  | { kind: 'added'; cidr: string; list: IpList }
  | { kind: 'error'; message: string };

// What a lookup result says, and what to do next: open the entry, or add the address (ips:write).
function Outcome({
  result,
  onAdded,
  onAgain,
}: {
  result: IpLookupResult;
  onAdded: (cidr: string, list: IpList) => void;
  onAgain: () => void;
}) {
  const { t } = useTranslation();
  const canWrite = useCan('ips:write');
  const create = useCreateIp();
  const [list, setList] = useState<IpList>('blacklist');
  const [category, setCategory] = useState<IpCategory>('other');
  const [expiry, setExpiry] = useState<ExpiryKey>('permanent');
  const [error, setError] = useState<string | null>(null);

  const entry = result.matched ? result.entry : undefined;
  if (entry) {
    return (
      <div className="flex flex-col gap-4">
        <div className={cn('flex flex-col gap-1.5 rounded-lg border px-4 py-3', RESULT_TONE[entry.list])}>
          <div className="flex items-center gap-2">
            <ListBadge list={entry.list} />
            <span className="text-sm font-semibold">
              {entry.list === 'whitelist' && entry.active ? t('overview.lookup.allowed') : t('overview.lookup.refused')}
            </span>
          </div>
          <p className="text-sm">
            <CountryFlag geo={result.geo} className="mr-2" />
            {t('overview.lookup.match', { ip: result.ip, cidr: entry.cidr })}
            {!entry.active && ` · ${t('ips.status.inactive')}`}
          </p>
          <p className="text-[13px] text-muted-foreground">
            {[
              t(`ips.sources.${entry.source}`),
              ...(entry.categories ?? []).map((c) => t(`ips.categories.${c}`)),
              entry.expiresAt
                ? t('overview.lookup.expires', { when: formatRelative(entry.expiresAt) })
                : t('ips.permanent'),
            ].join(' · ')}
          </p>
        </div>
        <div className="flex justify-end gap-2">
          <Button variant="outline" onClick={onAgain}>
            {t('overview.lookup.again')}
          </Button>
          <Link className={buttonVariants({ variant: 'outline' })} to={`/ips?search=${encodeURIComponent(entry.cidr)}`}>
            {t('overview.lookup.open')}
          </Link>
        </div>
      </div>
    );
  }

  async function add() {
    setError(null);
    const preset = EXPIRIES.find((e) => e.key === expiry)?.ms ?? null;
    try {
      const created = await create.mutateAsync({
        value: result.ip,
        list,
        source: 'manual',
        categories: [category],
        expiresAt: preset === null ? null : new Date(Date.now() + preset).toISOString(),
        notes: t('overview.lookup.addedNote'),
      });
      onAdded(created.cidr, created.list);
    } catch (err) {
      setError(apiErrorMessage(err));
    }
  }

  return (
    <div className="flex flex-col gap-4">
      <p className="rounded-lg border bg-muted px-4 py-3 text-sm">
        <CountryFlag geo={result.geo} className="mr-2" />
        {t('overview.lookup.none', { ip: result.ip })}
      </p>
      {canWrite && (
        <fieldset className="flex flex-col gap-3">
          <legend className="mb-2 text-sm font-medium">{t('overview.lookup.addTitle')}</legend>
          <div className="flex flex-wrap gap-2" role="radiogroup" aria-label={t('ips.dialog.list')}>
            {IP_LISTS.map((option) => (
              <Button
                key={option}
                type="button"
                size="sm"
                role="radio"
                aria-checked={list === option}
                variant={list === option ? 'secondary' : 'outline'}
                className={cn(list === option && 'border-primary bg-primary-soft text-primary')}
                onClick={() => setList(option)}
              >
                {t(`ips.lists.${option}`)}
              </Button>
            ))}
          </div>
          <div className="grid grid-cols-2 gap-3">
            <div className="flex flex-col gap-1.5">
              <label htmlFor="lookup-category" className="text-sm font-medium">
                {t('ips.dialog.categories')}
              </label>
              <Select value={category} onValueChange={(v: string | null) => v && setCategory(v as IpCategory)}>
                <SelectTrigger id="lookup-category" className="w-full">
                  <SelectValue>{t(`ips.categories.${category}`)}</SelectValue>
                </SelectTrigger>
                <SelectContent>
                  {IP_CATEGORIES.map((c) => (
                    <SelectItem key={c} value={c}>
                      {t(`ips.categories.${c}`)}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="flex flex-col gap-1.5">
              <label htmlFor="lookup-expiry" className="text-sm font-medium">
                {t('ips.dialog.expires')}
              </label>
              <Select value={expiry} onValueChange={(v: string | null) => v && setExpiry(v as ExpiryKey)}>
                <SelectTrigger id="lookup-expiry" className="w-full">
                  <SelectValue>{t(`ips.dialog.quick.${expiry}`)}</SelectValue>
                </SelectTrigger>
                <SelectContent>
                  {EXPIRIES.map((e) => (
                    <SelectItem key={e.key} value={e.key}>
                      {t(`ips.dialog.quick.${e.key}`)}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
          </div>
          <p className="min-h-5 text-[13px] text-destructive">{error}</p>
          <div className="flex justify-end gap-2">
            <Button type="button" variant="outline" onClick={onAgain}>
              {t('overview.lookup.again')}
            </Button>
            <Button type="button" className="min-w-28" disabled={create.isPending} onClick={add}>
              {t('overview.lookup.add')}
            </Button>
          </div>
        </fieldset>
      )}
    </div>
  );
}

// A foreground card to check addresses one after another: the result, and adding the address when nothing covers it.
export default function LookupDialog({
  open,
  initialIp,
  onClose,
}: {
  open: boolean;
  initialIp: string;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const [ip, setIp] = useState(initialIp);
  const [state, setState] = useState<State>({ kind: 'idle' });
  const input = useRef<HTMLInputElement>(null);

  async function check(value: string) {
    const target = value.trim();
    if (!target) return;
    setState({ kind: 'checking' });
    try {
      setState({ kind: 'result', result: await lookupIp(target) });
    } catch (err) {
      setState({ kind: 'error', message: apiErrorMessage(err) });
    }
  }

  // Opened from the header field: check what was typed there right away.
  // biome-ignore lint/correctness/useExhaustiveDependencies: runs when the card opens, with the value it opened with
  useEffect(() => {
    if (!open) return;
    setIp(initialIp);
    if (initialIp.trim()) check(initialIp);
    else setState({ kind: 'idle' });
  }, [open]);

  function submit(event: FormEvent) {
    event.preventDefault();
    check(ip);
  }

  function again() {
    setIp('');
    setState({ kind: 'idle' });
    input.current?.focus();
  }

  return (
    <Dialog open={open} onOpenChange={(next) => !next && onClose()}>
      <DialogContent closeLabel={t('common.close')} className="max-w-lg">
        <DialogHeader>
          <DialogTitle>{t('overview.lookup.label')}</DialogTitle>
        </DialogHeader>
        <DialogBody>
          <form onSubmit={submit} className="flex gap-2">
            <Input
              ref={input}
              autoFocus
              aria-label={t('overview.lookup.label')}
              placeholder={t('overview.lookup.placeholder')}
              className="flex-1 font-mono"
              value={ip}
              onChange={(e) => setIp(e.target.value)}
            />
            <Button type="submit" className="min-w-24" disabled={!ip.trim() || state.kind === 'checking'}>
              {t('overview.lookup.submit')}
            </Button>
          </form>
          {/* Fixed minimum height: the card does not jump between a result, the add form and the next search. */}
          <div className="min-h-56" aria-live="polite">
            {state.kind === 'idle' && <p className="text-[13px] text-muted-foreground">{t('overview.lookup.idle')}</p>}
            {state.kind === 'checking' && <p className="text-[13px] text-muted-foreground">{t('common.loading')}</p>}
            {state.kind === 'error' && <p className="text-sm text-destructive">{state.message}</p>}
            {state.kind === 'result' && (
              <Outcome
                key={state.result.ip}
                result={state.result}
                onAdded={(cidr, list) => setState({ kind: 'added', cidr, list })}
                onAgain={again}
              />
            )}
            {state.kind === 'added' && (
              <div className="flex flex-col gap-4">
                <p className="flex items-center gap-2 rounded-lg border border-allow/30 bg-allow-soft px-4 py-3 text-sm">
                  <CircleCheck className="size-4 text-allow" aria-hidden="true" />
                  {t('overview.lookup.added', { cidr: state.cidr, list: t(`ips.lists.${state.list}`) })}
                </p>
                <div className="flex justify-end">
                  <Button variant="outline" onClick={again}>
                    {t('overview.lookup.again')}
                  </Button>
                </div>
              </div>
            )}
          </div>
        </DialogBody>
      </DialogContent>
    </Dialog>
  );
}
