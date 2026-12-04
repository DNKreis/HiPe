import type { CreateThreatFeedSourceInput, UpdateThreatFeedSourceInput } from '@hipe/shared/types/threatFeed.types.ts';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import {
  applyThreatFeedCatalog,
  createThreatFeedSource,
  deleteThreatFeedSource,
  fetchThreatFeedCatalog,
  setThreatFeedSourcesActive,
  triggerThreatFeedSourceSync,
  triggerThreatFeedSync,
  updateThreatFeedSource,
} from '../api/threatFeed.api.ts';

export function useCreateThreatFeedSource() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (input: CreateThreatFeedSourceInput) => createThreatFeedSource(input),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['threat-feed-sources'] }),
  });
}

export function useUpdateThreatFeedSource() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({ id, input }: { id: string; input: UpdateThreatFeedSourceInput }) =>
      updateThreatFeedSource(id, input),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['threat-feed-sources'] }),
  });
}

export function useSetThreatFeedSourcesActive() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({ ids, active }: { ids: string[]; active: boolean }) => setThreatFeedSourcesActive(ids, active),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['threat-feed-sources'] }),
  });
}

export function useDeleteThreatFeedSource() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => deleteThreatFeedSource(id),
    onSuccess: () => queryClient.invalidateQueries({ queryKey: ['threat-feed-sources'] }),
  });
}

export function useTriggerThreatFeedSync() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: triggerThreatFeedSync,
    onSuccess: () => {
      // A synchronisation may also have created or refreshed IP entries.
      queryClient.invalidateQueries({ queryKey: ['threat-feed-sources'] });
      queryClient.invalidateQueries({ queryKey: ['ips'] });
    },
  });
}

export function useTriggerThreatFeedSourceSync() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => triggerThreatFeedSourceSync(id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['threat-feed-sources'] });
      queryClient.invalidateQueries({ queryKey: ['ips'] });
    },
  });
}

export function useApplyThreatFeedCatalog() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (names: string[]) => applyThreatFeedCatalog(names),
    onSuccess: () =>
      Promise.all([
        queryClient.invalidateQueries({ queryKey: ['threat-feed-sources'] }),
        queryClient.invalidateQueries({ queryKey: ['threat-feed-catalog'] }),
      ]),
  });
}

// Downloads the catalog URL again (bypassing the server cache) and shows the result.
export function useRefreshThreatFeedCatalog() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: () => fetchThreatFeedCatalog(true),
    onSuccess: (catalog) => queryClient.setQueryData(['threat-feed-catalog'], catalog),
  });
}
