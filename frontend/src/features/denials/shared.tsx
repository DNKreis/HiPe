import type { ForwardAuthDenial } from '@hipe/shared/schemas/forwardAuthDenial.schemas.ts';
import { useTranslation } from 'react-i18next';
import { Badge } from '#components/ui/badge';
import type { DenialReason } from '../../api/forwardAuthDenial.api.ts';
import { ListBadge } from '../ips/badges.tsx';

// Pieces shown both on the Refused access page and on the overview.

const REASON_BADGE = { unknown: 'neutral', inactive: 'neutral', blacklist: 'block', greylist: 'watch' } as const;
const SHOWN_HOSTS = 2;

export function ReasonBadge({ reason }: { reason: DenialReason }) {
  const { t } = useTranslation();
  return <Badge variant={REASON_BADGE[reason]}>{t(`denials.reasons.${reason}`)}</Badge>;
}

// Hosts targeted: the first ones, then "+N" (all of them in the tooltip).
export function Hosts({ hosts }: { hosts: string[] }) {
  const { t } = useTranslation();
  if (hosts.length === 0) return <span className="text-muted-foreground">—</span>;
  return (
    <span className="break-all text-[13px]" title={hosts.join('\n')}>
      {hosts.slice(0, SHOWN_HOSTS).join(', ')}
      {hosts.length > SHOWN_HOSTS && (
        <span className="text-muted-foreground"> {t('denials.moreHosts', { count: hosts.length - SHOWN_HOSTS })}</span>
      )}
    </span>
  );
}

// The list a refused address is in now (it may have been listed since): the list badge, the entry on hover.
export function ListedBadge({ listed }: { listed: ForwardAuthDenial['listed'] }) {
  const { t } = useTranslation();
  if (!listed) return null;
  return (
    <span title={t('denials.listedNow', { cidr: listed.cidr })} className="ml-2 inline-flex align-middle">
      <ListBadge list={listed.list} />
    </span>
  );
}
