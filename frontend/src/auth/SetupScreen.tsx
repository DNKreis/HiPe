import {
  MAX_PASSWORD_LENGTH,
  MIN_PASSWORD_LENGTH,
  type SessionInfo,
  usernameSchema,
} from '@hipe/shared/schemas/auth.schemas.ts';
import { zodResolver } from '@hookform/resolvers/zod';
import { useState } from 'react';
import { useForm } from 'react-hook-form';
import { useTranslation } from 'react-i18next';
import { z } from 'zod';
import { Button } from '#components/ui/button';
import { Input } from '#components/ui/input';
import { setup } from '../api/auth.api.ts';
import { apiErrorMessage, readProblem } from '../api/errors.ts';
import { Field, invalidProps } from '../components/form/Field.tsx';
import AuthCard from './AuthCard.tsx';

const schema = z
  .object({
    setupCode: z.string().trim().min(1),
    username: usernameSchema,
    password: z.string().min(MIN_PASSWORD_LENGTH).max(MAX_PASSWORD_LENGTH),
    confirm: z.string().min(1),
    addThreatFeeds: z.boolean(),
  })
  .refine((v) => v.password === v.confirm, { path: ['confirm'], message: 'account.passwordsDiffer' });
type Values = z.infer<typeof schema>;

// First run: creation of the first administrator, with the one-time code HiPe wrote to its logs.
export default function SetupScreen({ onDone }: { onDone: (session: SessionInfo) => void }) {
  const { t } = useTranslation();
  const [error, setError] = useState<string | null>(null);
  const form = useForm<Values>({
    resolver: zodResolver(schema),
    defaultValues: { setupCode: '', username: 'admin', password: '', confirm: '', addThreatFeeds: false },
  });
  const { errors, isSubmitting } = form.formState;

  const submit = form.handleSubmit(async ({ setupCode, username, password, addThreatFeeds }) => {
    setError(null);
    try {
      onDone(await setup({ setupCode, username, password, addThreatFeeds }));
    } catch (err) {
      if (readProblem(err)?.code === 'auth.setup_done') window.location.reload();
      else setError(apiErrorMessage(err));
    }
  });

  return (
    <AuthCard title={t('auth.setup.title')}>
      <p className="text-sm text-muted-foreground">{t('auth.setup.intro')}</p>
      <form onSubmit={submit} noValidate className="space-y-4">
        <Field id="setup-code" label={t('auth.setup.code')} error={errors.setupCode}>
          <Input
            id="setup-code"
            className="font-mono"
            autoComplete="off"
            autoFocus
            {...invalidProps('setup-code', errors.setupCode)}
            {...form.register('setupCode')}
          />
        </Field>
        <Field id="setup-username" label={t('auth.login.username')} error={errors.username}>
          <Input
            id="setup-username"
            autoComplete="username"
            {...invalidProps('setup-username', errors.username)}
            {...form.register('username')}
          />
        </Field>
        <Field
          id="setup-password"
          label={t('auth.login.password')}
          error={errors.password}
          hint={t('account.minLength', { count: MIN_PASSWORD_LENGTH })}
        >
          <Input
            id="setup-password"
            type="password"
            autoComplete="new-password"
            {...invalidProps('setup-password', errors.password)}
            {...form.register('password')}
          />
        </Field>
        <Field id="setup-confirm" label={t('account.confirmPassword')} error={errors.confirm}>
          <Input
            id="setup-confirm"
            type="password"
            autoComplete="new-password"
            {...invalidProps('setup-confirm', errors.confirm)}
            {...form.register('confirm')}
          />
        </Field>
        <label className="flex items-start gap-2.5 text-sm">
          <input
            type="checkbox"
            className="mt-0.5 size-4 shrink-0 accent-primary"
            {...form.register('addThreatFeeds')}
          />
          <span className="flex flex-col gap-0.5">
            {t('auth.setup.threatFeeds')}
            <span className="text-[13px] text-muted-foreground">{t('auth.setup.threatFeedsHint')}</span>
          </span>
        </label>
        {error && (
          <p role="alert" className="text-sm text-destructive">
            {error}
          </p>
        )}
        <Button type="submit" className="w-full" disabled={isSubmitting}>
          {isSubmitting ? t('auth.setup.submitting') : t('auth.setup.submit')}
        </Button>
      </form>
    </AuthCard>
  );
}
