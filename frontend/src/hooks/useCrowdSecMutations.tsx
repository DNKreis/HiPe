import type {
  AllowlistAddInput,
  AllowlistCreateInput,
  AllowlistRemoveInput,
  BanInput,
  CreateCrowdSecInstanceInput,
  UnblockInput,
  UpdateCrowdSecInstanceInput,
} from '@hipe/shared/types/crowdsec.types.ts';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import {
  addCrowdSecAllowlistEntry,
  banCrowdSecTarget,
  createCrowdSecAllowlist,
  createCrowdSecInstance,
  deleteCrowdSecInstance,
  removeCrowdSecAllowlistEntry,
  syncCrowdSecInstance,
  testCrowdSecInstance,
  unblockCrowdSecTarget,
  updateCrowdSecInstance,
} from '../api/crowdsec.api.ts';

function useInvalidateCrowdSec() {
  const queryClient = useQueryClient();
  return () => queryClient.invalidateQueries({ queryKey: ['crowdsec'] });
}

export function useCreateCrowdSecInstance() {
  const invalidate = useInvalidateCrowdSec();
  return useMutation({
    mutationFn: (input: CreateCrowdSecInstanceInput) => createCrowdSecInstance(input),
    onSuccess: invalidate,
  });
}

export function useUpdateCrowdSecInstance() {
  const invalidate = useInvalidateCrowdSec();
  return useMutation({
    mutationFn: ({ id, input }: { id: string; input: UpdateCrowdSecInstanceInput }) =>
      updateCrowdSecInstance(id, input),
    onSuccess: invalidate,
  });
}

export function useDeleteCrowdSecInstance() {
  const invalidate = useInvalidateCrowdSec();
  return useMutation({ mutationFn: (id: string) => deleteCrowdSecInstance(id), onSuccess: invalidate });
}

export function useTestCrowdSecInstance() {
  const invalidate = useInvalidateCrowdSec();
  return useMutation({ mutationFn: (id: string) => testCrowdSecInstance(id), onSuccess: invalidate });
}

export function useSyncCrowdSecInstance() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => syncCrowdSecInstance(id),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['crowdsec'] });
      queryClient.invalidateQueries({ queryKey: ['ips'] }); // a synchronisation creates and removes block list entries
    },
  });
}

// Ban and unblock also change the IP lists of HiPe.
export function useBanCrowdSecTarget() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (input: BanInput) => banCrowdSecTarget(input),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['crowdsec'] });
      queryClient.invalidateQueries({ queryKey: ['ips'] });
    },
  });
}

export function useUnblockCrowdSecTarget() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (input: UnblockInput) => unblockCrowdSecTarget(input),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['crowdsec'] });
      queryClient.invalidateQueries({ queryKey: ['ips'] });
    },
  });
}

export function useAddCrowdSecAllowlistEntry() {
  const invalidate = useInvalidateCrowdSec();
  return useMutation({
    mutationFn: (input: AllowlistAddInput) => addCrowdSecAllowlistEntry(input),
    onSuccess: invalidate,
  });
}

// Removing can also delete a HiPe whitelist entry.
export function useRemoveCrowdSecAllowlistEntry() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (input: AllowlistRemoveInput) => removeCrowdSecAllowlistEntry(input),
    onSuccess: () => {
      queryClient.invalidateQueries({ queryKey: ['crowdsec'] });
      queryClient.invalidateQueries({ queryKey: ['ips'] });
    },
  });
}

export function useCreateCrowdSecAllowlist() {
  const invalidate = useInvalidateCrowdSec();
  return useMutation({
    mutationFn: (input: AllowlistCreateInput) => createCrowdSecAllowlist(input),
    onSuccess: invalidate,
  });
}
