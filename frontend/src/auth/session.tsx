import type { Permission } from '@hipe/shared/constants.ts';
import type { SessionInfo } from '@hipe/shared/schemas/auth.schemas.ts';
import { createContext, type ReactNode, useContext } from 'react';

// The signed-in caller, available to every screen once the sign-in gate (AuthGate) let it through.
const SessionContext = createContext<SessionInfo | null>(null);

export function SessionProvider({ session, children }: { session: SessionInfo; children: ReactNode }) {
  return <SessionContext.Provider value={session}>{children}</SessionContext.Provider>;
}

export function useSession(): SessionInfo {
  const session = useContext(SessionContext);
  if (!session) throw new Error('useSession() outside of the sign-in gate');
  return session;
}

// Whether the caller holds a permission. The API checks it again: this only hides what would be refused.
export function useCan(permission: Permission): boolean {
  return useSession().permissions.includes(permission);
}
