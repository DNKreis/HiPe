import type { IpList } from '@hipe/shared/constants.ts';
import type { IpEntry } from '@hipe/shared/types/ip.types.ts';
import { Ban, Check, Pause, TriangleAlert } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { Badge } from '#components/ui/badge';

const LIST_LOOK = {
  whitelist: { variant: 'allow', Icon: Check },
  blacklist: { variant: 'block', Icon: Ban },
  greylist: { variant: 'watch', Icon: Pause },
} as const;

// Lists are told apart by an icon as well as a colour.
export function ListBadge({ list }: { list: IpList }) {
  const { t } = useTranslation();
  const { variant, Icon } = LIST_LOOK[list];
  return (
    <Badge variant={variant}>
      <Icon aria-hidden="true" />
      {t(`ips.lists.${list}`)}
    </Badge>
  );
}

export function StatusBadge({ active }: { active: boolean }) {
  const { t } = useTranslation();
  return (
    <Badge variant={active ? 'accent' : 'neutral'}>{t(active ? 'ips.status.active' : 'ips.status.inactive')}</Badge>
  );
}

// 0.0.0.0/0 and ::/0 are allowed (the administrator's call) but must never go unnoticed.
export function isWholeSpace(entry: Pick<IpEntry, 'prefixLength'>): boolean {
  return entry.prefixLength === 0;
}

export function looksLikeWholeSpace(value: string): boolean {
  return /^(0\.0\.0\.0|::|0:0:0:0:0:0:0:0)\/0$/.test(value.trim());
}

export function WholeSpaceBadge({ version }: { version: 4 | 6 }) {
  const { t } = useTranslation();
  return (
    <Badge variant="block" title={t('ips.wholeSpaceHint', { version: `IPv${version}` })}>
      <TriangleAlert aria-hidden="true" />
      {t('ips.wholeSpace')}
    </Badge>
  );
}
