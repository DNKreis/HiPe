import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { fetchMetricsStatus, saveMetricsConfig } from '../api/metrics.api.ts';
import { useCan } from '../auth/session.tsx';

// /metrics needs the admin permission: no request without it.
export function useMetricsStatus() {
  const canWrite = useCan('admin');
  return useQuery({
    queryKey: ['metrics', 'status'],
    queryFn: fetchMetricsStatus,
    enabled: canWrite,
    refetchInterval: 10_000, // last scrape, listener state
  });
}

function useInvalidateMetrics() {
  const queryClient = useQueryClient();
  return () => queryClient.invalidateQueries({ queryKey: ['metrics'] });
}

export function useSaveMetricsConfig() {
  const invalidate = useInvalidateMetrics();
  return useMutation({
    mutationFn: (input: { enabled?: boolean; port?: number }) => saveMetricsConfig(input),
    onSuccess: invalidate,
  });
}
