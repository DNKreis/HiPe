import type { SessionInfo } from '@hipe/shared/schemas/auth.schemas.ts';
import { useQuery, useQueryClient } from '@tanstack/react-query';
import { type ReactNode, useEffect } from 'react';
import { useTranslation } from 'react-i18next';
import { Button } from '#components/ui/button';
import { fetchAuthStatus, fetchSession } from '../api/auth.api.ts';
import { onUnauthenticated } from '../api/client.ts';
import LoginScreen from './LoginScreen.tsx';
import SetupScreen from './SetupScreen.tsx';
import { SessionProvider } from './session.tsx';

export const SESSION_KEY = ['auth', 'me'] as const;

// null: nobody is signed in.
async function fetchSessionOrNull(): Promise<SessionInfo | null> {
  try {
    return await fetchSession();
  } catch (err) {
    if ((err as { response?: { status?: number } }).response?.status === 401) return null;
    throw err;
  }
}

// Shows the application to a signed-in caller, otherwise the sign-in (or first-run) screen. People behind a
// trusted reverse proxy are signed in by their first request and never see the sign-in screen.
export default function AuthGate({ children }: { children: ReactNode }) {
  const { t } = useTranslation();
  const queryClient = useQueryClient();
  const session = useQuery({ queryKey: SESSION_KEY, queryFn: fetchSessionOrNull, retry: false, staleTime: Infinity });
  const status = useQuery({ queryKey: ['auth', 'status'], queryFn: fetchAuthStatus, enabled: session.data === null });

  // Any 401 elsewhere: the session is over.
  useEffect(() => onUnauthenticated(() => queryClient.setQueryData(SESSION_KEY, null)), [queryClient]);

  function signedIn(info: SessionInfo) {
    queryClient.removeQueries({ predicate: (q) => q.queryKey[0] !== 'auth' }); // data of the previous caller
    queryClient.setQueryData(SESSION_KEY, info);
  }

  if (session.isPending || (session.data === null && status.isPending)) {
    return <p className="p-8 text-center text-sm text-muted-foreground">{t('common.loading')}</p>;
  }
  if (session.isError || status.isError) {
    return (
      <div className="p-8 text-center space-y-3">
        <p className="text-sm text-destructive">{t('auth.unreachable')}</p>
        <Button variant="outline" onClick={() => Promise.all([session.refetch(), status.refetch()])}>
          {t('common.retry')}
        </Button>
      </div>
    );
  }
  if (session.data) return <SessionProvider session={session.data}>{children}</SessionProvider>;
  if (status.data?.setupRequired) return <SetupScreen onDone={signedIn} />;
  return <LoginScreen status={status.data} onDone={signedIn} />;
}
