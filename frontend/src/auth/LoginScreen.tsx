import type { AuthStatus, SessionInfo } from '@hipe/shared/schemas/auth.schemas.ts';
import { MAX_PASSWORD_LENGTH } from '@hipe/shared/schemas/auth.schemas.ts';
import { zodResolver } from '@hookform/resolvers/zod';
import { useState } from 'react';
import { useForm } from 'react-hook-form';
import { useTranslation } from 'react-i18next';
import { z } from 'zod';
import { Button } from '#components/ui/button';
import { Input } from '#components/ui/input';
import { login, oidcLoginUrl } from '../api/auth.api.ts';
import { apiErrorMessage } from '../api/errors.ts';
import { Field, invalidProps } from '../components/form/Field.tsx';
import i18n from '../i18n/index.ts';
import AuthCard from './AuthCard.tsx';

const schema = z.object({
  username: z.string().trim().min(1),
  password: z.string().min(1).max(MAX_PASSWORD_LENGTH),
});
type Values = z.infer<typeof schema>;

// Error code the identity provider flow came back with (/?auth_error=…), read once and removed from the address.
function takeRedirectError(): string | null {
  const params = new URLSearchParams(window.location.search);
  const code = params.get('auth_error');
  if (!code) return null;
  params.delete('auth_error');
  const query = params.toString();
  window.history.replaceState(null, '', `${window.location.pathname}${query ? `?${query}` : ''}`);
  const key = `errors.${code}`;
  return i18n.exists(key) ? i18n.t(key as 'errors.generic') : i18n.t('errors.auth.oidc_failed');
}

export default function LoginScreen({
  status,
  onDone,
}: {
  status: AuthStatus | undefined;
  onDone: (session: SessionInfo) => void;
}) {
  const { t } = useTranslation();
  const [error, setError] = useState<string | null>(takeRedirectError);
  const form = useForm<Values>({ resolver: zodResolver(schema), defaultValues: { username: '', password: '' } });
  const { errors, isSubmitting } = form.formState;

  const submit = form.handleSubmit(async (values) => {
    setError(null);
    try {
      onDone(await login(values));
    } catch (err) {
      setError(apiErrorMessage(err));
      form.resetField('password');
    }
  });

  const oidc = status?.methods.oidc;
  return (
    <AuthCard title={t('auth.login.title')}>
      {oidc && (
        <>
          <Button className="w-full" onClick={() => window.location.assign(oidcLoginUrl())}>
            {t('auth.login.oidc', { label: status.oidcLabel })}
          </Button>
          <p className="text-center text-[13px] text-muted-foreground">{t('auth.login.orLocal')}</p>
        </>
      )}
      <form onSubmit={submit} noValidate className="space-y-4">
        <Field id="login-username" label={t('auth.login.username')} error={errors.username}>
          <Input
            id="login-username"
            autoComplete="username"
            autoFocus={!oidc}
            {...invalidProps('login-username', errors.username)}
            {...form.register('username')}
          />
        </Field>
        <Field id="login-password" label={t('auth.login.password')} error={errors.password}>
          <Input
            id="login-password"
            type="password"
            autoComplete="current-password"
            {...invalidProps('login-password', errors.password)}
            {...form.register('password')}
          />
        </Field>
        {error && (
          <p role="alert" className="text-sm text-destructive">
            {error}
          </p>
        )}
        <Button type="submit" variant={oidc ? 'outline' : 'default'} className="w-full" disabled={isSubmitting}>
          {isSubmitting ? t('auth.login.submitting') : t('auth.login.submit')}
        </Button>
      </form>
    </AuthCard>
  );
}
