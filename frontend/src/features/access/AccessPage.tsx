import type { User } from '@hipe/shared/schemas/auth.schemas.ts';
import { ChevronDown, KeyRound, Trash2, UserPlus } from 'lucide-react';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useSearchParams } from 'react-router';
import { Badge } from '#components/ui/badge';
import { Button } from '#components/ui/button';
import { DropdownMenuItem, DropdownMenuSeparator } from '#components/ui/dropdown-menu';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '#components/ui/table';
import { cn } from '#lib/utils';
import type { Credential } from '../../api/credentials.api.ts';
import { apiErrorMessage } from '../../api/errors.ts';
import { useSession } from '../../auth/session.tsx';
import { useConfirm } from '../../components/layout/ConfirmDialog.tsx';
import PageHeader from '../../components/layout/PageHeader.tsx';
import RowMenu from '../../components/layout/RowMenu.tsx';
import { SkeletonRows } from '../../components/layout/Skeleton.tsx';
import Tabs from '../../components/layout/Tabs.tsx';
import { useCredentials, usePurgeRevokedCredentials, useRevokeCredential } from '../../hooks/useCredentials.tsx';
import { useDeleteUser, useUpdateUser, useUsers } from '../../hooks/useUsers.tsx';
import { formatDateTime, formatRelative } from '../../lib/format.ts';
import CredentialDialog from './CredentialDialog.tsx';
import UserDialog, { type UserDialogMode } from './UserDialog.tsx';

type Tab = 'credentials' | 'users';

function credentialState(c: Credential): 'active' | 'expired' | 'revoked' {
  if (c.revokedAt) return 'revoked';
  if (c.expiresAt && Date.parse(c.expiresAt) <= Date.now()) return 'expired';
  return 'active';
}

const STATE_VARIANT = { active: 'allow', expired: 'watch', revoked: 'neutral' } as const;
const head = 'text-xs font-semibold uppercase tracking-wide text-muted-foreground';

// API credentials. onRevoke: the row menu (none for the revoked ones).
function CredentialTable({
  list,
  pending,
  empty,
  onRevoke,
}: {
  list: Credential[];
  pending: boolean;
  empty: string | null;
  onRevoke?: (c: Credential) => void;
}) {
  const { t } = useTranslation();
  return (
    <Table>
      <TableHeader>
        <TableRow>
          <TableHead className={head}>{t('access.credentials.columns.name')}</TableHead>
          <TableHead className={head}>{t('access.credentials.columns.scopes')}</TableHead>
          <TableHead className={head}>{t('access.credentials.columns.expires')}</TableHead>
          <TableHead className={head}>{t('access.credentials.columns.lastUsed')}</TableHead>
          <TableHead className={head}>{t('access.credentials.columns.state')}</TableHead>
          <TableHead className="w-12" />
        </TableRow>
      </TableHeader>
      <TableBody>
        {pending && (
          <TableRow>
            <TableCell colSpan={6} className="p-0">
              <SkeletonRows rows={3} rowClassName="h-[53px]" />
            </TableCell>
          </TableRow>
        )}
        {empty && list.length === 0 && (
          <TableRow>
            <TableCell colSpan={6} className="py-8 text-center text-muted-foreground">
              {empty}
            </TableCell>
          </TableRow>
        )}
        {list.map((c) => {
          const state = credentialState(c);
          return (
            <TableRow key={c._id} className={state === 'revoked' ? 'opacity-60' : undefined}>
              <TableCell>
                <span className="block font-medium">{c.name}</span>
                <span className="block text-[12.5px] text-muted-foreground">
                  <code>{c.tokenPrefix}…</code> ·{' '}
                  {c.revokedAt && c.revokedBy
                    ? t('access.credentials.revokedBy', { name: c.revokedBy, when: formatRelative(c.revokedAt) })
                    : t('access.credentials.createdBy', { name: c.createdBy })}
                </span>
              </TableCell>
              <TableCell>
                <div className="flex flex-wrap gap-1">
                  {c.scopes.map((scope) => (
                    <Badge key={scope} variant="accent" title={t(`access.scopes.${scope}`)}>
                      {scope}
                    </Badge>
                  ))}
                </div>
              </TableCell>
              <TableCell title={formatDateTime(c.expiresAt)}>
                {c.expiresAt ? formatRelative(c.expiresAt) : t('common.never')}
              </TableCell>
              <TableCell title={formatDateTime(c.lastUsedAt)}>
                {c.lastUsedAt ? formatRelative(c.lastUsedAt) : t('common.never')}
              </TableCell>
              <TableCell>
                <Badge variant={STATE_VARIANT[state]}>{t(`access.credentials.states.${state}`)}</Badge>
              </TableCell>
              <TableCell>
                {state !== 'revoked' && onRevoke && (
                  <RowMenu label={t('access.rowMenu', { name: c.name })}>
                    <DropdownMenuItem variant="destructive" onClick={() => onRevoke(c)}>
                      {t('access.credentials.revoke')}
                    </DropdownMenuItem>
                  </RowMenu>
                )}
              </TableCell>
            </TableRow>
          );
        })}
      </TableBody>
    </Table>
  );
}

export default function AccessPage() {
  const { t } = useTranslation();
  const me = useSession().user;
  const [params, setParams] = useSearchParams();
  const tab: Tab = params.get('tab') === 'credentials' ? 'credentials' : 'users';
  const credentials = useCredentials();
  const users = useUsers();
  const revoke = useRevokeCredential();
  const purge = usePurgeRevokedCredentials();
  const updateUser = useUpdateUser();
  const deleteUser = useDeleteUser();

  const [creatingCredential, setCreatingCredential] = useState(false);
  const [showRevoked, setShowRevoked] = useState(false);
  const [userDialog, setUserDialog] = useState<UserDialogMode | null>(null);
  const { confirm, dialog } = useConfirm();
  const [error, setError] = useState<string | null>(null);

  async function run(action: () => Promise<unknown>) {
    setError(null);
    try {
      await action();
    } catch (err) {
      setError(apiErrorMessage(err));
    }
  }

  const credentialList = credentials.data ?? [];
  const liveCredentials = credentialList.filter((c) => !c.revokedAt);
  const revokedCredentials = credentialList.filter((c) => c.revokedAt);
  const userList = users.data ?? [];

  return (
    <>
      <PageHeader
        title={t('nav.access')}
        subtitle={t('access.subtitle')}
        actions={
          <>
            {/* Same place whatever the tab: only the emphasis follows the open tab. */}
            <Button variant={tab === 'users' ? 'default' : 'outline'} onClick={() => setUserDialog({ kind: 'create' })}>
              <UserPlus />
              {t('access.newUser')}
            </Button>
            <Button variant={tab === 'users' ? 'outline' : 'default'} onClick={() => setCreatingCredential(true)}>
              <KeyRound />
              {t('access.newCredential')}
            </Button>
          </>
        }
      />

      <Tabs<Tab>
        label={t('nav.access')}
        value={tab}
        onChange={(next) => setParams(next === 'credentials' ? { tab: 'credentials' } : {}, { replace: true })}
        tabs={[
          {
            id: 'users',
            label: (
              <>
                {t('access.tabs.users')} <Badge variant="neutral">{userList.length}</Badge>
              </>
            ),
          },
          {
            id: 'credentials',
            label: (
              <>
                {t('access.tabs.credentials')} <Badge variant="neutral">{liveCredentials.length}</Badge>
              </>
            ),
          },
        ]}
      />

      {/* Reserved line: an error does not push the table down. */}
      <p role="alert" className="mb-2 min-h-5 text-sm text-destructive">
        {error}
      </p>

      {tab === 'credentials' && (
        <>
          <section className="overflow-hidden rounded-xl border bg-card">
            <CredentialTable
              list={liveCredentials}
              pending={credentials.isPending}
              empty={credentials.isSuccess ? t('access.credentials.empty') : null}
              onRevoke={(c) =>
                confirm({
                  title: t('access.credentials.revokeTitle', { name: c.name }),
                  text: t('access.credentials.revokeText'),
                  action: t('access.credentials.revoke'),
                  run: () => run(() => revoke.mutateAsync(c._id)),
                })
              }
            />
          </section>
          <p className="mt-3 text-[13px] text-muted-foreground">{t('access.credentials.secretNote')}</p>

          {/* Revoked credentials: out of the way, kept until purged (the journal keeps their names anyway). */}
          {revokedCredentials.length > 0 && (
            <section className="mt-6 overflow-hidden rounded-xl border bg-card">
              <div className="flex flex-wrap items-center justify-between gap-2 px-5 py-3">
                <button
                  type="button"
                  className="flex items-center gap-2 text-sm font-semibold"
                  aria-expanded={showRevoked}
                  onClick={() => setShowRevoked((v) => !v)}
                >
                  <ChevronDown className={cn('size-4 transition-transform', !showRevoked && '-rotate-90')} />
                  {t('access.credentials.revokedTitle')} <Badge variant="neutral">{revokedCredentials.length}</Badge>
                </button>
                <Button
                  variant="outline"
                  size="sm"
                  disabled={purge.isPending}
                  onClick={() =>
                    confirm({
                      title: t('access.credentials.purgeTitle', { count: revokedCredentials.length }),
                      text: t('access.credentials.purgeText'),
                      action: t('access.credentials.purge'),
                      run: () => run(() => purge.mutateAsync()),
                    })
                  }
                >
                  <Trash2 />
                  {t('access.credentials.purge')}
                </Button>
              </div>
              {showRevoked && <CredentialTable list={revokedCredentials} pending={false} empty={null} />}
            </section>
          )}
        </>
      )}

      {tab === 'users' && (
        <>
          <section className="overflow-hidden rounded-xl border bg-card">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className={head}>{t('access.users.columns.user')}</TableHead>
                  <TableHead className={head}>{t('access.users.columns.role')}</TableHead>
                  <TableHead className={head}>{t('access.users.columns.source')}</TableHead>
                  <TableHead className={head}>{t('access.users.columns.lastLogin')}</TableHead>
                  <TableHead className={head}>{t('access.users.columns.state')}</TableHead>
                  <TableHead className="w-12" />
                </TableRow>
              </TableHeader>
              <TableBody>
                {users.isPending && (
                  <TableRow>
                    <TableCell colSpan={6} className="p-0">
                      <SkeletonRows rows={3} rowClassName="h-[53px]" />
                    </TableCell>
                  </TableRow>
                )}
                {userList.map((u: User) => {
                  const self = u._id === me?._id;
                  return (
                    <TableRow key={u._id} className={u.disabled ? 'opacity-60' : undefined}>
                      <TableCell>
                        <span className="block font-medium">
                          {u.username}
                          {self && (
                            <span className="font-normal text-muted-foreground"> ({t('access.users.you')})</span>
                          )}
                        </span>
                        {u.displayName && (
                          <span className="block text-[12.5px] text-muted-foreground">{u.displayName}</span>
                        )}
                      </TableCell>
                      <TableCell>{t(`account.roles.${u.role}`)}</TableCell>
                      <TableCell>
                        <Badge variant="neutral">{t(`account.sources.${u.source}`)}</Badge>
                      </TableCell>
                      <TableCell title={formatDateTime(u.lastLoginAt)}>
                        {u.lastLoginAt ? formatRelative(u.lastLoginAt) : t('common.never')}
                      </TableCell>
                      <TableCell>
                        <Badge variant={u.disabled ? 'neutral' : 'allow'}>
                          {t(u.disabled ? 'access.users.states.disabled' : 'access.users.states.active')}
                        </Badge>
                      </TableCell>
                      <TableCell>
                        <RowMenu label={t('access.rowMenu', { name: u.username })}>
                          <DropdownMenuItem onClick={() => setUserDialog({ kind: 'edit', user: u })}>
                            {t('access.users.edit')}
                          </DropdownMenuItem>
                          {u.source === 'local' && (
                            <DropdownMenuItem onClick={() => setUserDialog({ kind: 'password', user: u })}>
                              {t('access.users.resetPassword')}
                            </DropdownMenuItem>
                          )}
                          {!self && (
                            <>
                              <DropdownMenuItem
                                onClick={() =>
                                  run(() => updateUser.mutateAsync({ id: u._id, changes: { disabled: !u.disabled } }))
                                }
                              >
                                {u.disabled ? t('access.users.enable') : t('access.users.disable')}
                              </DropdownMenuItem>
                              <DropdownMenuSeparator />
                              <DropdownMenuItem
                                variant="destructive"
                                onClick={() =>
                                  confirm({
                                    title: t('access.users.deleteTitle', { name: u.username }),
                                    text: t('access.users.deleteText'),
                                    action: t('common.delete'),
                                    run: () => run(() => deleteUser.mutateAsync(u._id)),
                                  })
                                }
                              >
                                {t('common.delete')}
                              </DropdownMenuItem>
                            </>
                          )}
                        </RowMenu>
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          </section>
          <ul className="mt-3 space-y-1 text-[13px] text-muted-foreground">
            {(['viewer', 'operator', 'admin'] as const).map((role) => (
              <li key={role}>
                <strong className="font-medium text-foreground">{t(`account.roles.${role}`)}</strong> ·{' '}
                {t(`access.users.legend.${role}`)}
              </li>
            ))}
          </ul>
        </>
      )}

      <CredentialDialog open={creatingCredential} onOpenChange={setCreatingCredential} />
      <UserDialog mode={userDialog} onClose={() => setUserDialog(null)} />

      {dialog}
    </>
  );
}
