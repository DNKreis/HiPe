import { MAX_PASSWORD_LENGTH, MIN_PASSWORD_LENGTH } from '@hipe/shared/schemas/auth.schemas.ts';
import { zodResolver } from '@hookform/resolvers/zod';
import { useState } from 'react';
import { useForm } from 'react-hook-form';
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
import { changePassword } from '../api/auth.api.ts';
import { apiErrorMessage } from '../api/errors.ts';
import { Field, invalidProps } from '../components/form/Field.tsx';

const schema = z
  .object({
    currentPassword: z.string().min(1),
    newPassword: z.string().min(MIN_PASSWORD_LENGTH).max(MAX_PASSWORD_LENGTH),
    confirm: z.string().min(1),
  })
  .refine((v) => v.newPassword === v.confirm, { path: ['confirm'], message: 'account.passwordsDiffer' });
type Values = z.infer<typeof schema>;

export default function ChangePasswordDialog({
  open,
  onOpenChange,
}: {
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const { t } = useTranslation();
  const [done, setDone] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const form = useForm<Values>({
    resolver: zodResolver(schema),
    defaultValues: { currentPassword: '', newPassword: '', confirm: '' },
  });
  const { errors, isSubmitting } = form.formState;

  function close(next: boolean) {
    onOpenChange(next);
    if (!next) {
      form.reset();
      setDone(false);
      setError(null);
    }
  }

  const submit = form.handleSubmit(async (values) => {
    setError(null);
    try {
      await changePassword({ currentPassword: values.currentPassword, newPassword: values.newPassword });
      setDone(true);
    } catch (err) {
      setError(apiErrorMessage(err));
    }
  });

  return (
    <Dialog open={open} onOpenChange={close}>
      <DialogContent className="max-w-md" closeLabel={t('common.close')}>
        <DialogHeader>
          <DialogTitle>{t('account.changePassword')}</DialogTitle>
          {done && <DialogDescription>{t('account.passwordChanged')}</DialogDescription>}
        </DialogHeader>
        {done ? (
          <DialogFooter className="border-t-0">
            <Button onClick={() => close(false)}>{t('common.close')}</Button>
          </DialogFooter>
        ) : (
          <form onSubmit={submit} noValidate>
            <DialogBody>
              <Field id="pw-current" label={t('account.currentPassword')} error={errors.currentPassword}>
                <Input
                  id="pw-current"
                  type="password"
                  autoComplete="current-password"
                  {...invalidProps('pw-current', errors.currentPassword)}
                  {...form.register('currentPassword')}
                />
              </Field>
              <Field
                id="pw-new"
                label={t('account.newPassword')}
                error={errors.newPassword}
                hint={t('account.minLength', { count: MIN_PASSWORD_LENGTH })}
              >
                <Input
                  id="pw-new"
                  type="password"
                  autoComplete="new-password"
                  {...invalidProps('pw-new', errors.newPassword)}
                  {...form.register('newPassword')}
                />
              </Field>
              <Field id="pw-confirm" label={t('account.confirmPassword')} error={errors.confirm}>
                <Input
                  id="pw-confirm"
                  type="password"
                  autoComplete="new-password"
                  {...invalidProps('pw-confirm', errors.confirm)}
                  {...form.register('confirm')}
                />
              </Field>
              {error && <p className="text-sm text-destructive">{error}</p>}
            </DialogBody>
            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => close(false)}>
                {t('common.cancel')}
              </Button>
              <Button type="submit" disabled={isSubmitting}>
                {t('common.save')}
              </Button>
            </DialogFooter>
          </form>
        )}
      </DialogContent>
    </Dialog>
  );
}
