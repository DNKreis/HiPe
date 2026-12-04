import type { CrowdSecInstance, CrowdSecTestResult } from '@hipe/shared/types/crowdsec.types.ts';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Badge } from '#components/ui/badge';
import { Button } from '#components/ui/button';
import { DropdownMenuItem, DropdownMenuSeparator } from '#components/ui/dropdown-menu';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '#components/ui/table';
import { cn } from '#lib/utils';
import { apiErrorMessage } from '../../api/errors.ts';
import { useConfirm } from '../../components/layout/ConfirmDialog.tsx';
import RowMenu from '../../components/layout/RowMenu.tsx';
import { SkeletonRows } from '../../components/layout/Skeleton.tsx';
import {
  useDeleteCrowdSecInstance,
  useSyncCrowdSecInstance,
  useTestCrowdSecInstance,
  useUpdateCrowdSecInstance,
} from '../../hooks/useCrowdSecMutations.tsx';
import { formatDateTime, formatRelative } from '../../lib/format.ts';
import { connectorError } from './shared.ts';

type State = 'inactive' | 'error' | 'active' | 'pending';
const STATE_VARIANT = { inactive: 'neutral', error: 'block', active: 'allow', pending: 'watch' } as const;

function stateOf(instance: CrowdSecInstance): State {
  if (!instance.active) return 'inactive';
  if (instance.lastError) return 'error';
  return instance.lapiReachable ? 'active' : 'pending';
}

function TestResult({ result }: { result: CrowdSecTestResult }) {
  const { t } = useTranslation();
  const auth = (key: 'bouncer' | 'machine' | 'relay', status: string) =>
    status === 'not_configured' ? null : (
      <span key={key} className={status === 'ok' ? 'text-allow' : 'text-destructive'}>
        {t(`crowdsec.instances.test.${key}`, {
          state: t(`crowdsec.instances.test.${status === 'ok' ? 'ok' : status === 'failed' ? 'failed' : 'error'}`),
        })}
      </span>
    );
  return (
    <p className="mt-1 flex flex-wrap gap-x-3 text-[12.5px]">
      <span className={result.reachable ? 'text-allow' : 'text-destructive'}>
        {t('crowdsec.instances.test.lapi', {
          state: t(result.reachable ? 'crowdsec.instances.test.reachable' : 'crowdsec.instances.test.unreachable'),
        })}
      </span>
      {auth('bouncer', result.bouncerAuth)}
      {auth('machine', result.machineAuth)}
      {auth('relay', result.relayAuth)}
      {result.relayAuth === 'ok' && result.relayVersion && (
        <span className="text-muted-foreground">
          {t('crowdsec.instances.test.relayVersion', { version: result.relayVersion })}
        </span>
      )}
      {result.error && <span className="text-destructive">{connectorError(result.error)}</span>}
    </p>
  );
}

export default function InstancesTab({
  instances,
  loading,
  highlightId,
  onEdit,
}: {
  instances: CrowdSecInstance[];
  loading: boolean;
  highlightId: string | null;
  onEdit: (instance: CrowdSecInstance) => void;
}) {
  const { t } = useTranslation();
  const update = useUpdateCrowdSecInstance();
  const test = useTestCrowdSecInstance();
  const sync = useSyncCrowdSecInstance();
  const remove = useDeleteCrowdSecInstance();
  const { confirm, dialog } = useConfirm();
  const [tests, setTests] = useState<Record<string, CrowdSecTestResult>>({});
  const [errors, setErrors] = useState<Record<string, string>>({});
  // Row actions in progress, as "<action>:<id>" (several rows can work at once).
  const [busy, setBusy] = useState<Set<string>>(new Set());

  async function run(id: string, action: () => Promise<unknown>, key?: string) {
    setErrors(({ [id]: _cleared, ...rest }) => rest);
    if (key) setBusy((current) => new Set(current).add(key));
    try {
      await action();
    } catch (err) {
      setErrors((current) => ({ ...current, [id]: apiErrorMessage(err) }));
    } finally {
      if (key)
        setBusy((current) => {
          const next = new Set(current);
          next.delete(key);
          return next;
        });
    }
  }

  const runTest = (id: string) =>
    run(
      id,
      async () => {
        const result = await test.mutateAsync(id);
        setTests((current) => ({ ...current, [id]: result }));
      },
      `test:${id}`
    );

  const head = 'text-xs font-semibold uppercase tracking-wide text-muted-foreground';
  const yesNo = (value: boolean) => t(value ? 'crowdsec.instances.yes' : 'crowdsec.instances.no');

  return (
    <section className="overflow-hidden rounded-xl border bg-card">
      <Table>
        <TableHeader>
          <TableRow>
            <TableHead className={head}>{t('crowdsec.instances.columns.name')}</TableHead>
            <TableHead className={head}>{t('crowdsec.instances.columns.state')}</TableHead>
            <TableHead className={head}>{t('crowdsec.instances.columns.flows')}</TableHead>
            <TableHead className={head}>{t('crowdsec.instances.columns.lastSync')}</TableHead>
            <TableHead className="w-[250px]" />
          </TableRow>
        </TableHeader>
        <TableBody>
          {loading && (
            <TableRow>
              <TableCell colSpan={5} className="p-0">
                <SkeletonRows rows={3} rowClassName="h-[78px]" />
              </TableCell>
            </TableRow>
          )}
          {!loading && instances.length === 0 && (
            <TableRow>
              <TableCell colSpan={5} className="py-8 text-center text-muted-foreground">
                {t('crowdsec.instances.empty')}
              </TableCell>
            </TableRow>
          )}
          {instances.map((instance) => {
            const id = instance._id as string;
            const state = stateOf(instance);
            const summary = instance.lastSyncSummary;
            const flows = [
              ...(instance.importDecisions ? [t('crowdsec.instances.flows.import')] : []),
              ...(instance.syncWhitelist ? [t('crowdsec.instances.flows.whitelist')] : []),
              ...(instance.relayUrl && instance.hasRelayToken ? [t('crowdsec.instances.flows.relay')] : []),
            ];
            return (
              <TableRow
                key={id}
                className={cn(
                  !instance.active && id !== highlightId && 'opacity-70',
                  id === highlightId && 'bg-primary-soft hover:bg-primary-soft'
                )}
              >
                <TableCell className="max-w-[340px]">
                  <button
                    type="button"
                    className="block font-medium hover:text-primary"
                    onClick={() => onEdit(instance)}
                  >
                    {instance.name}
                  </button>
                  <span className="block truncate font-mono text-[12px] text-muted-foreground">{instance.lapiUrl}</span>
                  <span className="block text-[12px] text-muted-foreground">
                    {t('crowdsec.instances.credentials', {
                      bouncer: yesNo(instance.hasBouncerKey),
                      machine: yesNo(instance.hasMachineCredentials),
                    })}
                  </span>
                </TableCell>
                <TableCell>
                  <Badge variant={STATE_VARIANT[state]}>{t(`crowdsec.instances.states.${state}`)}</Badge>
                  {instance.lastError && (
                    <p className="mt-1 text-[12.5px] text-destructive">{connectorError(instance.lastError)}</p>
                  )}
                  {tests[id] && <TestResult result={tests[id]} />}
                  {errors[id] && <p className="mt-1 text-[12.5px] text-destructive">{errors[id]}</p>}
                </TableCell>
                <TableCell className="whitespace-normal text-muted-foreground">
                  {flows.length ? flows.join(' + ') : t('crowdsec.instances.flows.none')}
                </TableCell>
                <TableCell>
                  {instance.lastSyncAt ? (
                    <span title={formatDateTime(instance.lastSyncAt)}>{formatRelative(instance.lastSyncAt)}</span>
                  ) : (
                    <span className="text-muted-foreground">{t('crowdsec.instances.never')}</span>
                  )}
                  {summary && (
                    <span className="block text-[12.5px] text-muted-foreground">
                      {[
                        t('crowdsec.instances.summary', {
                          created: summary.created,
                          refreshed: summary.refreshed,
                          removed: summary.removed,
                        }),
                        ...(summary.whitelistedDeleted > 0
                          ? [t('crowdsec.instances.whitelistDeleted', { count: summary.whitelistedDeleted })]
                          : []),
                        ...(summary.whitelistedPending > 0
                          ? [t('crowdsec.instances.whitelistPending', { count: summary.whitelistedPending })]
                          : []),
                        ...(summary.skippedCapped > 0
                          ? [t('crowdsec.instances.capped', { count: summary.skippedCapped })]
                          : []),
                      ].join(' · ')}
                    </span>
                  )}
                </TableCell>
                <TableCell>
                  <div className="flex items-center justify-end gap-1.5">
                    <Button
                      variant="outline"
                      size="sm"
                      className="min-w-20"
                      disabled={busy.has(`test:${id}`)}
                      onClick={() => runTest(id)}
                    >
                      {t('crowdsec.instances.actions.test')}
                    </Button>
                    <Button
                      variant="soft"
                      size="sm"
                      className="min-w-32"
                      disabled={!instance.active || busy.has(`sync:${id}`)}
                      title={instance.active ? undefined : t('crowdsec.instances.syncInactive')}
                      onClick={() => run(id, () => sync.mutateAsync(id), `sync:${id}`)}
                    >
                      {busy.has(`sync:${id}`) ? t('crowdsec.instances.syncing') : t('crowdsec.instances.actions.sync')}
                    </Button>
                    <RowMenu label={t('access.rowMenu', { name: instance.name })}>
                      <DropdownMenuItem onClick={() => onEdit(instance)}>
                        {t('crowdsec.instances.menu.edit')}
                      </DropdownMenuItem>
                      <DropdownMenuItem
                        onClick={() => run(id, () => update.mutateAsync({ id, input: { active: !instance.active } }))}
                      >
                        {instance.active ? t('crowdsec.instances.menu.disable') : t('crowdsec.instances.menu.enable')}
                      </DropdownMenuItem>
                      <DropdownMenuSeparator />
                      <DropdownMenuItem
                        variant="destructive"
                        onClick={() =>
                          confirm({
                            title: t('crowdsec.instances.deleteTitle', { name: instance.name }),
                            text: t('crowdsec.instances.deleteText'),
                            action: t('common.delete'),
                            run: () => run(id, () => remove.mutateAsync(id)),
                          })
                        }
                      >
                        {t('common.delete')}
                      </DropdownMenuItem>
                    </RowMenu>
                  </div>
                </TableCell>
              </TableRow>
            );
          })}
        </TableBody>
      </Table>
      {dialog}
    </section>
  );
}
