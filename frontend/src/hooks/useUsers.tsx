import type { Role } from '@hipe/shared/constants.ts';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { createUser, deleteUser, fetchUsers, updateUser } from '../api/auth.api.ts';
import { useCan } from '../auth/session.tsx';

// Accounts of people (administrators only).
export function useUsers() {
  return useQuery({ queryKey: ['users'], queryFn: fetchUsers, enabled: useCan('admin') });
}

function useInvalidateUsers() {
  const queryClient = useQueryClient();
  return () => queryClient.invalidateQueries({ queryKey: ['users'] });
}

export function useCreateUser() {
  return useMutation({ mutationFn: createUser, onSuccess: useInvalidateUsers() });
}

export function useUpdateUser() {
  return useMutation({
    mutationFn: ({
      id,
      changes,
    }: {
      id: string;
      changes: { displayName?: string; role?: Role; disabled?: boolean; password?: string };
    }) => updateUser(id, changes),
    onSuccess: useInvalidateUsers(),
  });
}

export function useDeleteUser() {
  return useMutation({ mutationFn: deleteUser, onSuccess: useInvalidateUsers() });
}
