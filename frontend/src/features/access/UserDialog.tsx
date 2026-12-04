import { ROLES } from '@hipe/shared/constants.ts';
import {
  MAX_PASSWORD_LENGTH,
  MIN_PASSWORD_LENGTH,
  type User,
  usernameSchema,
} from '@hipe/shared/schemas/auth.schemas.ts';
import { zodResolver } from '@hookform/resolvers/zod';
import { useMemo, useState } from 'react';
import { Controller, useForm } from 'react-hook-form';
import { useTranslation } from 'react-i18next';
import { z } from 'zod';
import { Button } from '#components/ui/button';
import {
  Dialog,
  DialogBody,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from '#components/ui/dialog';
import { Input } from '#components/ui/input';
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '#components/ui/select';
import { apiErrorMessage, readProblem } from '../../api/errors.ts';
import { Field, invalidProps } from '../../components/form/Field.tsx';
import { useCreateUser, useUpdateUser } from '../../hooks/useUsers.tsx';

export type UserDialogMode = { kind: 'create' } | { kind: 'edit'; user: User } | { kind: 'password'; user: User };

const password = z.string().min(MIN_PASSWORD_LENGTH).max(MAX_PASSWORD_LENGTH);
const schemas = {
  create: z.object({
    username: usernameSchema,
    displayName: z.string().trim().max(100),
    role: z.enum(ROLES),
    password,
  }),
  edit: z.object({
    username: z.string(),
    displayName: z.string().trim().max(100),
    role: z.enum(ROLES),
    password: z.string(),
  }),
  password: z.object({
    username: z.string(),
    displayName: z.string(),
    role: z.enum(ROLES),
    password,
  }),
};
type Values = z.infer<typeof schemas.create>;

export default function UserDialog({ mode, onClose }: { mode: UserDialogMode | null; onClose: () => void }) {
  const { t } = useTranslation();
  const create = useCreateUser();
  const update = useUpdateUser();
  const [error, setError] = useState<string | null>(null);
  const kind = mode?.kind ?? 'create';
  const user = mode && mode.kind !== 'create' ? mode.user : null;

  const initial = useMemo<Values>(
    () => ({
      username: user?.username ?? '',
      displayName: user?.displayName ?? '',
      role: user?.role ?? 'viewer',
      password: '',
    }),
    [user]
  );
  const form = useForm<Values>({ resolver: zodResolver(schemas[kind]), values: initial });
  const { errors, isSubmitting } = form.formState;

  function close() {
    setError(null);
    form.reset(initial);
    onClose();
  }

  const submit = form.handleSubmit(async (values) => {
    setError(null);
    try {
      if (kind === 'create') await create.mutateAsync(values);
      else if (kind === 'edit' && user) {
        await update.mutateAsync({
          id: user._id,
          changes: {
            displayName: values.displayName,
            ...(user.source === 'local' ? { role: values.role } : {}),
          },
        });
      } else if (user) await update.mutateAsync({ id: user._id, changes: { password: values.password } });
      close();
    } catch (err) {
      if (readProblem(err)?.code === 'user.duplicate') form.setError('username', { message: apiErrorMessage(err) });
      else setError(apiErrorMessage(err));
    }
  });

  const title =
    kind === 'create'
      ? t('access.users.dialog.createTitle')
      : kind === 'edit'
        ? t('access.users.dialog.editTitle', { name: user?.username })
        : t('access.users.dialog.passwordTitle', { name: user?.username });

  return (
    <Dialog open={mode !== null} onOpenChange={(next) => !next && close()}>
      <DialogContent className="max-w-md" closeLabel={t('common.close')}>
        <form onSubmit={submit} noValidate>
          <DialogHeader>
            <DialogTitle>{title}</DialogTitle>
            {kind === 'password' && <DialogDescription>{t('access.users.dialog.passwordNote')}</DialogDescription>}
          </DialogHeader>
          <DialogBody>
            {kind === 'create' && (
              <Field id="user-username" label={t('access.users.dialog.username')} error={errors.username}>
                <Input
                  id="user-username"
                  autoFocus
                  autoComplete="off"
                  {...invalidProps('user-username', errors.username)}
                  {...form.register('username')}
                />
              </Field>
            )}
            {kind !== 'password' && (
              <>
                <Field
                  id="user-display"
                  label={t('access.users.dialog.displayName')}
                  optional
                  error={errors.displayName}
                >
                  <Input id="user-display" {...form.register('displayName')} />
                </Field>
                <Field
                  id="user-role"
                  label={t('access.users.dialog.role')}
                  hint={user && user.source !== 'local' ? t('access.users.externalRole') : undefined}
                >
                  <Controller
                    control={form.control}
                    name="role"
                    render={({ field }) => (
                      <Select
                        value={field.value}
                        disabled={!!user && user.source !== 'local'}
                        onValueChange={(v: string | null) => v && field.onChange(v)}
                      >
                        <SelectTrigger id="user-role" className="w-full">
                          <SelectValue>{t(`account.roles.${field.value}`)}</SelectValue>
                        </SelectTrigger>
                        <SelectContent>
                          {ROLES.map((role) => (
                            <SelectItem key={role} value={role}>
                              {t(`account.roles.${role}`)} — {t(`access.users.legend.${role}`)}
                            </SelectItem>
                          ))}
                        </SelectContent>
                      </Select>
                    )}
                  />
                </Field>
              </>
            )}
            {kind !== 'edit' && (
              <Field
                id="user-password"
                label={t('access.users.dialog.password')}
                error={errors.password}
                hint={t('account.minLength', { count: MIN_PASSWORD_LENGTH })}
              >
                <Input
                  id="user-password"
                  type="password"
                  autoComplete="new-password"
                  autoFocus={kind === 'password'}
                  {...invalidProps('user-password', errors.password)}
                  {...form.register('password')}
                />
              </Field>
            )}
            {error && (
              <p role="alert" className="text-sm text-destructive">
                {error}
              </p>
            )}
          </DialogBody>
          <DialogFooter>
            <Button type="button" variant="outline" onClick={close}>
              {t('common.cancel')}
            </Button>
            <Button type="submit" disabled={isSubmitting}>
              {kind === 'create' ? t('common.create') : t('common.save')}
            </Button>
          </DialogFooter>
        </form>
      </DialogContent>
    </Dialog>
  );
}
