import { useQuery } from '@tanstack/react-query';
import { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { useSearchParams } from 'react-router';
import { Badge } from '#components/ui/badge';
import { Dialog, DialogBody, DialogContent, DialogHeader, DialogTitle } from '#components/ui/dialog';
import { Input } from '#components/ui/input';
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from '#components/ui/table';
import { apiErrorMessage } from '../../api/errors.ts';
import { fetchAudit, fetchJobReport, fetchJobReports, type JobReport } from '../../api/journal.api.ts';
import FilterSelect from '../../components/form/FilterSelect.tsx';
import PageHeader from '../../components/layout/PageHeader.tsx';
import Pager from '../../components/layout/Pager.tsx';
import Tabs from '../../components/layout/Tabs.tsx';
import { formatDateTime, formatRelative } from '../../lib/format.ts';

type Tab = 'audit' | 'reports';
const AREAS = [
  'auth',
  'user',
  'credential',
  'settings',
  'threat_feed',
  'crowdsec',
  'forward_auth_denial',
  'maintenance',
  'metrics',
  'secrets',
];
const JOBS = ['supernet', 'threat-feeds', 'retention'];
const head = 'text-xs font-semibold uppercase tracking-wide text-muted-foreground';

function AuditTab() {
  const { t } = useTranslation();
  const [area, setArea] = useState<string | undefined>();
  const [actorText, setActorText] = useState('');
  const [actor, setActor] = useState<string | undefined>();
  const [page, setPage] = useState(1);
  useEffect(() => {
    const timer = setTimeout(() => {
      setActor(actorText.trim() || undefined);
      setPage(1);
    }, 300);
    return () => clearTimeout(timer);
  }, [actorText]);

  const { data, isPending, isError, error } = useQuery({
    queryKey: ['audit', area, actor, page],
    queryFn: () => fetchAudit({ action: area ? `${area}.` : undefined, actor, page }),
    placeholderData: (previous) => previous,
  });
  const kind = (k: string | null) => (k ? t(`journal.kinds.${k}` as 'journal.empty', { defaultValue: k }) : null);

  return (
    <>
      <div className="mb-4 flex flex-wrap items-center gap-2">
        <FilterSelect
          label={t('journal.filters.area')}
          value={area}
          allLabel={t('journal.filters.all')}
          options={AREAS.map((a) => ({ value: a, label: t(`journal.areas.${a}` as 'journal.empty') }))}
          onChange={(value) => {
            setArea(value);
            setPage(1);
          }}
        />
        <Input
          className="w-56"
          aria-label={t('journal.filters.actor')}
          placeholder={t('journal.filters.actor')}
          value={actorText}
          onChange={(e) => setActorText(e.target.value)}
        />
      </div>
      <section className="overflow-hidden rounded-xl border bg-card">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead className={head}>{t('journal.columns.when')}</TableHead>
              <TableHead className={head}>{t('journal.columns.actor')}</TableHead>
              <TableHead className={head}>{t('journal.columns.action')}</TableHead>
              <TableHead className={head}>{t('journal.columns.target')}</TableHead>
              <TableHead className={head}>{t('journal.columns.fields')}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {(isPending || isError || data?.data.length === 0) && (
              <TableRow>
                <TableCell
                  colSpan={5}
                  className={`py-8 text-center ${isError ? 'text-destructive' : 'text-muted-foreground'}`}
                >
                  {isPending ? t('common.loading') : isError ? apiErrorMessage(error) : t('journal.empty')}
                </TableCell>
              </TableRow>
            )}
            {data?.data.map((event) => (
              <TableRow key={event._id}>
                <TableCell className="whitespace-nowrap" title={formatDateTime(event.createdAt)}>
                  {formatRelative(event.createdAt)}
                </TableCell>
                <TableCell>
                  <span className="font-medium">{event.actor}</span>
                  {kind(event.actorKind) && (
                    <span className="block text-[12px] text-muted-foreground">{kind(event.actorKind)}</span>
                  )}
                </TableCell>
                <TableCell>
                  <code className="text-[13px]">{event.action}</code>
                </TableCell>
                <TableCell className="max-w-[260px] break-all">
                  {event.targetName || event.targetId || '—'}
                  <span className="block text-[12px] text-muted-foreground">{event.targetType}</span>
                </TableCell>
                <TableCell className="max-w-[260px]">
                  <div className="flex flex-wrap gap-1">
                    {event.fields.map((field) => (
                      <Badge key={field} variant="neutral">
                        {field}
                      </Badge>
                    ))}
                  </div>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
        {data && data.pagination.total > 0 && (
          <Pager
            page={page}
            pages={Math.max(1, data.pagination.totalPages)}
            total={t('ips.count', { count: data.pagination.total })}
            onPage={setPage}
          />
        )}
      </section>
    </>
  );
}

function reportSummary(report: JobReport, translate: ReturnType<typeof useTranslation>['t']): string {
  // Untyped view of t: the keys are computed here, and typing them against every locale key is too deep for tsc.
  const t = translate as unknown as (key: string, options?: Record<string, unknown>) => string;
  if (!report.ok) return report.error ?? '';
  const s = report.summary as Record<string, number>;
  if (report.job === 'retention') {
    const total =
      (s.humanHistory ?? 0) +
      (s.automatedHistory ?? 0) +
      (s.audit ?? 0) +
      (s.jobReports ?? 0) +
      (s.forwardAuthDenials ?? 0);
    return t('journal.reports.summaries.retention', { total });
  }
  const key = `journal.reports.summaries.${report.job}`;
  return t(key, { ...s, defaultValue: '' });
}

function ReportDialog({ id, onClose }: { id: string | null; onClose: () => void }) {
  const { t } = useTranslation();
  const { data, isPending } = useQuery({
    queryKey: ['job-report', id],
    queryFn: () => fetchJobReport(id as string),
    enabled: id !== null,
  });
  return (
    <Dialog open={id !== null} onOpenChange={(open) => !open && onClose()}>
      <DialogContent className="max-w-3xl" closeLabel={t('common.close')}>
        <DialogHeader>
          <DialogTitle>
            {data
              ? t('journal.reports.detailTitle', {
                  job: t(`overview.jobs.${data.job}` as 'overview.run', { defaultValue: data.job }),
                  date: formatDateTime(data.startedAt),
                })
              : t('common.loading')}
          </DialogTitle>
          {data && (
            <p className="text-sm text-muted-foreground">
              {t(`journal.reports.triggers.${data.trigger}`)} · {t('journal.reports.by', { actor: data.actor })} ·{' '}
              {(data.durationMs / 1000).toFixed(1)} s
            </p>
          )}
        </DialogHeader>
        <DialogBody>
          {isPending && <p className="text-sm text-muted-foreground">{t('common.loading')}</p>}
          {data?.error && <p className="text-sm text-destructive">{data.error}</p>}
          {data &&
            (data.lines && data.lines.length > 0 ? (
              <pre className="max-h-[60vh] overflow-auto rounded-lg border bg-muted p-3 font-mono text-[12px] leading-relaxed">
                {data.lines.join('\n')}
              </pre>
            ) : (
              <p className="text-sm text-muted-foreground">{t('journal.reports.noLines')}</p>
            ))}
        </DialogBody>
      </DialogContent>
    </Dialog>
  );
}

function ReportsTab() {
  const { t } = useTranslation();
  const [job, setJob] = useState<string | undefined>();
  const [page, setPage] = useState(1);
  const [open, setOpen] = useState<string | null>(null);
  const { data, isPending, isError, error } = useQuery({
    queryKey: ['job-reports', job, page],
    queryFn: () => fetchJobReports({ job, page }),
    placeholderData: (previous) => previous,
  });
  const jobName = (name: string) => t(`overview.jobs.${name}` as 'overview.run', { defaultValue: name });

  return (
    <>
      <div className="mb-4">
        <FilterSelect
          label={t('journal.reports.job')}
          value={job}
          allLabel={t('journal.filters.all')}
          options={JOBS.map((j) => ({ value: j, label: jobName(j) }))}
          onChange={(value) => {
            setJob(value);
            setPage(1);
          }}
        />
      </div>
      <section className="overflow-hidden rounded-xl border bg-card">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead className={head}>{t('journal.reports.columns.job')}</TableHead>
              <TableHead className={head}>{t('journal.reports.columns.trigger')}</TableHead>
              <TableHead className={head}>{t('journal.reports.columns.started')}</TableHead>
              <TableHead className={head}>{t('journal.reports.columns.duration')}</TableHead>
              <TableHead className={head}>{t('journal.reports.columns.status')}</TableHead>
              <TableHead className={head}>{t('journal.reports.columns.summary')}</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {(isPending || isError || data?.data.length === 0) && (
              <TableRow>
                <TableCell
                  colSpan={6}
                  className={`py-8 text-center ${isError ? 'text-destructive' : 'text-muted-foreground'}`}
                >
                  {isPending ? t('common.loading') : isError ? apiErrorMessage(error) : t('journal.reports.empty')}
                </TableCell>
              </TableRow>
            )}
            {data?.data.map((report) => (
              <TableRow key={report._id}>
                <TableCell>
                  <button
                    type="button"
                    className="font-medium hover:text-primary"
                    title={t('journal.reports.open')}
                    onClick={() => setOpen(report._id)}
                  >
                    {jobName(report.job)}
                  </button>
                </TableCell>
                <TableCell>
                  <Badge variant="neutral">{t(`journal.reports.triggers.${report.trigger}`)}</Badge>
                </TableCell>
                <TableCell className="whitespace-nowrap" title={formatDateTime(report.startedAt)}>
                  {formatRelative(report.startedAt)}
                </TableCell>
                <TableCell>{(report.durationMs / 1000).toFixed(1)} s</TableCell>
                <TableCell>
                  <Badge variant={report.ok ? 'allow' : 'block'}>
                    {t(report.ok ? 'journal.reports.ok' : 'journal.reports.failed')}
                  </Badge>
                </TableCell>
                <TableCell className={report.ok ? 'text-muted-foreground' : 'text-destructive'}>
                  {reportSummary(report, t)}
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
        {data && data.pagination.total > 0 && (
          <Pager
            page={page}
            pages={Math.max(1, data.pagination.totalPages)}
            total={t('ips.count', { count: data.pagination.total })}
            onPage={setPage}
          />
        )}
      </section>
      <ReportDialog id={open} onClose={() => setOpen(null)} />
    </>
  );
}

export default function JournalPage() {
  const { t } = useTranslation();
  const [params, setParams] = useSearchParams();
  const tab: Tab = params.get('tab') === 'reports' ? 'reports' : 'audit';
  return (
    <>
      <PageHeader title={t('nav.journal')} subtitle={t('journal.subtitle')} />
      <Tabs<Tab>
        label={t('nav.journal')}
        value={tab}
        tabs={[
          { id: 'audit', label: t('journal.tabs.audit') },
          { id: 'reports', label: t('journal.tabs.reports') },
        ]}
        onChange={(next) => setParams(next === 'reports' ? { tab: 'reports' } : {}, { replace: true })}
      />
      {tab === 'audit' ? <AuditTab /> : <ReportsTab />}
    </>
  );
}
