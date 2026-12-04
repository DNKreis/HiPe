import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Button } from '#components/ui/button';
import { cn } from '#lib/utils';
import { apiErrorMessage } from '../../api/errors.ts';
import { fetchOverview, runJob } from '../../api/overview.api.ts';
import { formatDateTime, formatRelative } from '../../lib/format.ts';

// Schedule setting → the job it plans.
export const SCHEDULED_JOBS: Partial<Record<string, string>> = {
  'jobs.supernetSchedule': 'supernet',
  'jobs.threatFeedsSchedule': 'threat-feeds',
  'jobs.retentionSchedule': 'retention',
  'jobs.geoipSchedule': 'geoip',
};

// Last run of a job and a button to run it now (same data as the Overview, shared cache). onDone: after a successful
// run, e.g. to reload what the job rebuilt.
export default function JobRun({ job, onDone }: { job: string; onDone?: () => void }) {
  const { t } = useTranslation();
  const queryClient = useQueryClient();
  const { data } = useQuery({ queryKey: ['overview'], queryFn: fetchOverview });
  const run = useMutation({ mutationFn: runJob });
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null);

  const state = data?.operations?.jobs.find((j) => j.name === job);
  const running = run.isPending || state?.running === true;

  async function start() {
    setMessage(null);
    try {
      await run.mutateAsync(job);
      setMessage({ ok: true, text: t('settings.jobs.done') });
      onDone?.();
    } catch (err) {
      setMessage({ ok: false, text: apiErrorMessage(err) });
    }
    await queryClient.invalidateQueries({ queryKey: ['overview'] });
  }

  const last = state?.last;
  return (
    <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
      <Button type="button" variant="soft" size="sm" className="min-w-36" disabled={running} onClick={start}>
        {running ? t('settings.jobs.running') : t('settings.jobs.runNow')}
      </Button>
      <span
        className={cn(
          'text-[12.5px]',
          message ? (message.ok ? 'text-allow' : 'text-destructive') : 'text-muted-foreground'
        )}
        title={last ? formatDateTime(last.at) : undefined}
      >
        {message?.text ??
          (last
            ? t(last.ok ? 'settings.jobs.lastOk' : 'settings.jobs.lastFailed', { when: formatRelative(last.at) })
            : t('settings.jobs.never'))}
      </span>
    </div>
  );
}
