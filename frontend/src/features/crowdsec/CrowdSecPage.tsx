import type { CrowdSecInstance } from '@hipe/shared/types/crowdsec.types.ts';
import { Ban, CircleCheck, Plus, TriangleAlert, X } from 'lucide-react';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Link, useSearchParams } from 'react-router';
import { Button } from '#components/ui/button';
import PageHeader from '../../components/layout/PageHeader.tsx';
import Tabs from '../../components/layout/Tabs.tsx';
import { useCrowdSecInstances, useCrowdSecStatus } from '../../hooks/useCrowdSec.tsx';
import { BanDialog } from './ActionDialogs.tsx';
import AllowlistsTab from './AllowlistsTab.tsx';
import DecisionsTab from './DecisionsTab.tsx';
import InstanceDialog from './InstanceDialog.tsx';
import InstancesTab from './InstancesTab.tsx';

type Tab = 'decisions' | 'allowlists' | 'instances';

export default function CrowdSecPage() {
  const { t } = useTranslation();
  const [params, setParams] = useSearchParams();
  const { data: status } = useCrowdSecStatus();
  const { data: instances = [], isPending } = useCrowdSecInstances();
  const [editing, setEditing] = useState<{ open: boolean; instance: CrowdSecInstance | null }>({
    open: false,
    instance: null,
  });
  // Ban dialog: open, with an optional target filled in (from the Allowlists tab).
  const [banning, setBanning] = useState<{ open: boolean; target?: string }>({ open: false });
  // The instance just added: the Instances tab opens on it, highlighted, with a hint to test it.
  const [created, setCreated] = useState<CrowdSecInstance | null>(null);

  // Decisions only make sense with an active instance: without one, HiPe works on its own.
  const hasActive = (status?.activeInstanceCount ?? 0) > 0;
  const tabs: { id: Tab; label: string }[] = [
    ...(hasActive
      ? [
          { id: 'decisions' as const, label: t('crowdsec.tabs.decisions') },
          { id: 'allowlists' as const, label: t('crowdsec.tabs.allowlists') },
        ]
      : []),
    { id: 'instances', label: t('crowdsec.tabs.instances') },
  ];
  const asked = params.get('tab') as Tab | null;
  const tab: Tab = tabs.some((x) => x.id === asked) ? (asked as Tab) : tabs[0].id;

  return (
    <>
      <PageHeader
        title={t('nav.crowdsec')}
        subtitle={
          status
            ? t('crowdsec.subtitle', { count: status.instanceCount, active: status.activeInstanceCount })
            : undefined
        }
        actions={
          <>
            {hasActive && (
              <Button variant="outline" onClick={() => setBanning({ open: true })}>
                <Ban />
                {t('crowdsec.ban')}
              </Button>
            )}
            <Button onClick={() => setEditing({ open: true, instance: null })}>
              <Plus />
              {t('crowdsec.addInstance')}
            </Button>
          </>
        }
      />

      {status && !status.vaultAvailable && (
        <p className="mb-4 flex gap-2 rounded-lg border border-watch/40 bg-watch-soft p-3 text-sm text-watch">
          <TriangleAlert className="mt-0.5 size-4 shrink-0" aria-hidden="true" />
          {t('crowdsec.vaultMissing')}
        </p>
      )}

      <Tabs<Tab>
        label={t('nav.crowdsec')}
        value={tab}
        tabs={tabs}
        onChange={(next) => setParams(next === tabs[0].id ? {} : { tab: next }, { replace: true })}
      />

      {tab === 'decisions' && <DecisionsTab instances={instances} />}
      {tab === 'allowlists' && (
        <AllowlistsTab instances={instances} onBan={(target) => setBanning({ open: true, target })} />
      )}
      {tab === 'instances' && (
        <p className="mb-3 text-[13px] text-muted-foreground">
          {t('crowdsec.networkMoved')}{' '}
          <Link to="/settings" className="font-medium text-primary hover:underline">
            {t('nav.settings')}
          </Link>
        </p>
      )}
      {tab === 'instances' && created && (
        <p
          role="status"
          className="mb-3 flex items-center gap-2 rounded-lg border border-allow/30 bg-allow-soft px-3 py-2 text-sm"
        >
          <CircleCheck className="size-4 shrink-0 text-allow" aria-hidden="true" />
          <span className="flex-1">
            {t(created.active ? 'crowdsec.createdActive' : 'crowdsec.created', { name: created.name })}
          </span>
          <Button variant="ghost" size="icon-xs" aria-label={t('common.close')} onClick={() => setCreated(null)}>
            <X />
          </Button>
        </p>
      )}
      {tab === 'instances' && (
        <InstancesTab
          instances={instances}
          loading={isPending}
          highlightId={created?._id ?? null}
          onEdit={(instance) => setEditing({ open: true, instance })}
        />
      )}

      <InstanceDialog
        open={editing.open}
        instance={editing.instance}
        vaultAvailable={status?.vaultAvailable ?? false}
        onClose={() => setEditing((current) => ({ ...current, open: false }))}
        onCreated={(instance) => {
          setCreated(instance);
          setParams({ tab: 'instances' }, { replace: true });
        }}
      />
      <BanDialog
        open={banning.open}
        initialTarget={banning.target}
        onOpenChange={(open) => setBanning((current) => ({ ...current, open }))}
      />
    </>
  );
}
