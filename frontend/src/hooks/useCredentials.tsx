import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import {
  createCredential,
  fetchCredentials,
  purgeRevokedCredentials,
  revokeCredential,
} from '../api/credentials.api.ts';
import { useCan } from '../auth/session.tsx';

// /credentials needs the admin permission (root key for now).
export function useCredentials() {
  const canWrite = useCan('admin');
  return useQuery({ queryKey: ['credentials'], queryFn: fetchCredentials, enabled: canWrite });
}

function useInvalidateCredentials() {
  const queryClient = useQueryClient();
  // The metrics status counts the scrape credentials.
  return () => Promise.all(['credentials', 'metrics'].map((key) => queryClient.invalidateQueries({ queryKey: [key] })));
}

export function useCreateCredential() {
  const invalidate = useInvalidateCredentials();
  return useMutation({ mutationFn: createCredential, onSuccess: invalidate });
}

export function useRevokeCredential() {
  const invalidate = useInvalidateCredentials();
  return useMutation({ mutationFn: revokeCredential, onSuccess: invalidate });
}

export function usePurgeRevokedCredentials() {
  const invalidate = useInvalidateCredentials();
  return useMutation({ mutationFn: purgeRevokedCredentials, onSuccess: invalidate });
}
