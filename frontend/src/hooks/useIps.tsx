import type { IpQueryFilters } from '@hipe/shared/types/api.types.ts';
import { useQuery } from '@tanstack/react-query';
import { fetchIps } from '../api/ip.api.ts';

export function useIps(filters: Partial<IpQueryFilters>) {
  return useQuery({
    queryKey: ['ips', filters],
    queryFn: () => fetchIps(filters),
    placeholderData: (prev) => prev, // keeps the previous page on screen while the next one loads (no empty flash)
  });
}
