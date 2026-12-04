import { useQuery } from '@tanstack/react-query';
import { fetchThreatFeedCatalog, fetchThreatFeedSources } from '../api/threatFeed.api.ts';
import { useCan } from '../auth/session.tsx';

// /threat-feeds needs the admin permission (feed URLs may hold secrets): no request without it.
export function useThreatFeedSources() {
  const canWrite = useCan('admin');
  return useQuery({
    queryKey: ['threat-feed-sources'],
    queryFn: fetchThreatFeedSources,
    enabled: canWrite,
  });
}

// Fetched when the catalog dialog opens; refetch(true) downloads the catalog URL again.
export function useThreatFeedCatalog(enabled: boolean) {
  return useQuery({
    queryKey: ['threat-feed-catalog'],
    queryFn: () => fetchThreatFeedCatalog(),
    enabled,
    staleTime: 0,
  });
}
