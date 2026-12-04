import { useQuery } from '@tanstack/react-query';
import {
  type DecisionsParams,
  fetchCrowdSecAllowlists,
  fetchCrowdSecDecisions,
  fetchCrowdSecInstances,
  fetchCrowdSecStatus,
} from '../api/crowdsec.api.ts';
import { useCan } from '../auth/session.tsx';

// The CrowdSec screens need the admin permission: no request without it.

export function useCrowdSecStatus() {
  const canWrite = useCan('admin');
  return useQuery({
    queryKey: ['crowdsec', 'status'],
    queryFn: fetchCrowdSecStatus,
    enabled: canWrite,
    refetchInterval: 15_000,
  });
}

export function useCrowdSecInstances() {
  const canWrite = useCan('admin');
  return useQuery({
    queryKey: ['crowdsec', 'instances'],
    queryFn: fetchCrowdSecInstances,
    enabled: canWrite,
    refetchInterval: 15_000,
  });
}

export function useCrowdSecDecisions(params: DecisionsParams, enabled: boolean) {
  const canWrite = useCan('admin');
  return useQuery({
    queryKey: ['crowdsec', 'decisions', params],
    queryFn: () => fetchCrowdSecDecisions(params),
    enabled: canWrite && enabled,
    placeholderData: (prev) => prev,
    refetchInterval: 30_000, // decisions expire and arrive all the time
  });
}

export function useCrowdSecAllowlists(instanceIds: string[] | undefined, enabled: boolean) {
  const canWrite = useCan('admin');
  return useQuery({
    queryKey: ['crowdsec', 'allowlists', instanceIds ?? []],
    queryFn: () => fetchCrowdSecAllowlists(instanceIds),
    enabled: canWrite && enabled,
    placeholderData: (prev) => prev,
    refetchInterval: 60_000,
  });
}
