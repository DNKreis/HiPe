import type { BulkUpdateInput } from '@hipe/shared/types/api.types.ts';
import type { CreateIpEntryInput, UpdateIpEntryInput } from '@hipe/shared/types/ip.types.ts';
import { type QueryClient, useMutation, useQueryClient } from '@tanstack/react-query';
import { bulkDeleteIps, bulkUpdateIps, createIp, deleteIp, updateIp } from '../api/ip.api.ts';

// What shows an entry reloads with the change: the list, the refused addresses (the list each one is in now) and the
// overview. Only the queries on screen refetch.
const SHOWING_ENTRIES = ['ips', 'forward-auth-denials', 'forward-auth-denial', 'overview'];

function invalidateEntries(queryClient: QueryClient) {
  return Promise.all(SHOWING_ENTRIES.map((key) => queryClient.invalidateQueries({ queryKey: [key] })));
}

export function useCreateIp() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (input: CreateIpEntryInput) => createIp(input),
    onSuccess: () => {
      invalidateEntries(queryClient);
    },
  });
}

export function useUpdateIp() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({ id, input }: { id: string; input: UpdateIpEntryInput }) => updateIp(id, input),
    // Settles once the list is reloaded: callers showing the new state meanwhile (the status switch) never flash
    // back to the old one.
    onSuccess: () => invalidateEntries(queryClient),
  });
}

export function useDeleteIp() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => deleteIp(id),
    onSuccess: () => {
      invalidateEntries(queryClient);
    },
  });
}

export function useBulkUpdateIps() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (input: BulkUpdateInput) => bulkUpdateIps(input),
    onSuccess: () => {
      invalidateEntries(queryClient);
    },
  });
}

export function useBulkDeleteIps() {
  const queryClient = useQueryClient();
  return useMutation({ mutationFn: bulkDeleteIps, onSuccess: () => invalidateEntries(queryClient) });
}
