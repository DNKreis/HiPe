import { useEffect, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router';
import { Badge } from '#components/ui/badge';
import { Button } from '#components/ui/button';
import { Input } from '#components/ui/input';
import { apiErrorMessage } from '../../api/errors.ts';
import { useMetricsStatus, useSaveMetricsConfig } from '../../hooks/useMetrics.tsx';
import { formatDateTime, formatRelative } from '../../lib/format.ts';

// Prometheus export: its own state (listener, port), next to the observability settings.
export default function PrometheusSection() {
  const { t } = useTranslation();
  const { data: status, isPending } = useMetricsStatus();
  const save = useSaveMetricsConfig();
  const [port, setPort] = useState('');
  const [message, setMessage] = useState<{ ok: boolean; text: string } | null>(null);

  useEffect(() => {
    if (status) setPort(String(status.config.port));
  }, [status?.config.port, status]);

  if (isPending || !status) return <p className="text-sm text-muted-foreground">{t('common.loading')}</p>;

  async function run(action: () => Promise<unknown>, ok: string) {
    setMessage(null);
    try {
      await action();
      setMessage({ ok: true, text: ok });
    } catch (err) {
      setMessage({ ok: false, text: apiErrorMessage(err) });
    }
  }

  const p = (key: string, options?: Record<string, unknown>) =>
    t(`settings.prometheus.${key}` as 'common.save', options);
  const enabled = status.config.enabled;
  const state = status.locked
    ? 'locked'
    : status.runtime.error
      ? 'error'
      : status.runtime.listening
        ? 'listening'
        : 'off';
  const variant = { locked: 'neutral', error: 'block', listening: 'allow', off: 'neutral' } as const;
  const snippet = `scrape_configs:
  - job_name: hipe
    metrics_path: /metrics
    scrape_interval: 30s
    authorization:
      type: Bearer
      credentials_file: /etc/prometheus/secrets/hipe-token
    static_configs:
      - targets: ['<HIPE_HOST>:${status.runtime.port ?? status.config.port}']`;

  return (
    <section className="flex flex-col gap-2">
      {/* Titled like the settings sections above it. */}
      <h2 className="text-[15px] font-semibold">{p('title')}</h2>
      <p className="text-[13px] text-muted-foreground">{p('intro')}</p>
      <div className="flex flex-col gap-4 rounded-xl border bg-card p-5">
        <div>
          <Badge variant={variant[state]}>{p(`states.${state}`)}</Badge>
        </div>
        {status.locked && <p className="text-sm text-watch">{p('locked')}</p>}
        {status.runtime.error === 'port_in_use' && (
          <p className="text-sm text-destructive">{p('portInUse', { port: status.config.port })}</p>
        )}
        {status.runtime.error === 'listen_failed' && (
          <p className="text-sm text-destructive">{p('listenFailed', { port: status.config.port })}</p>
        )}

        <div className="flex flex-wrap items-end gap-3">
          <Button
            variant={enabled ? 'outline' : 'default'}
            disabled={save.isPending || status.locked}
            onClick={() => run(() => save.mutateAsync({ enabled: !enabled }), p(enabled ? 'disabled' : 'enabled'))}
          >
            {p(enabled ? 'disable' : 'enable')}
          </Button>
          <div className="flex flex-col gap-1.5">
            <label htmlFor="metrics-port" className="text-[13px] font-medium">
              {p('port')}
            </label>
            <Input
              id="metrics-port"
              type="number"
              min={1024}
              max={65535}
              className="w-32"
              value={port}
              disabled={status.locked}
              onChange={(e) => setPort(e.target.value)}
            />
          </div>
          <Button
            variant="outline"
            disabled={save.isPending || status.locked || Number(port) === status.config.port}
            onClick={() => run(() => save.mutateAsync({ port: Number(port) }), p('portSaved'))}
          >
            {p('savePort')}
          </Button>
        </div>
        {message && (
          <p role="status" className={`text-sm ${message.ok ? 'text-allow' : 'text-destructive'}`}>
            {message.text}
          </p>
        )}

        <dl className="grid grid-cols-[max-content_1fr] gap-x-6 gap-y-1.5 text-sm">
          <dt className="text-muted-foreground">{p('facts.listening')}</dt>
          <dd>{status.runtime.listening ? p('facts.onPort', { port: status.runtime.port }) : p('facts.no')}</dd>
          <dt className="text-muted-foreground">{p('facts.startedAt')}</dt>
          <dd>{formatDateTime(status.runtime.startedAt)}</dd>
          <dt className="text-muted-foreground">{p('facts.lastScrape')}</dt>
          <dd title={formatDateTime(status.runtime.lastScrapeAt)}>
            {status.runtime.lastScrapeAt ? formatRelative(status.runtime.lastScrapeAt) : '—'}
          </dd>
          <dt className="text-muted-foreground">{p('facts.scrapes')}</dt>
          <dd>{status.runtime.scrapeCount}</dd>
        </dl>
        <p className="text-[13px] text-muted-foreground">{p('perInstance')}</p>
      </div>

      <div className="flex flex-col gap-3 rounded-xl border bg-card p-5">
        <p className={`text-sm ${status.scrapeCredentials === 0 ? 'text-watch' : ''}`}>
          {status.scrapeCredentials === 0
            ? p('credentials_zero')
            : t('settings.prometheus.credentials', { count: status.scrapeCredentials })}{' '}
          <Link to="/access?tab=credentials" className="font-medium text-primary hover:underline">
            {p('manageCredentials')}
          </Link>
        </p>
        <h3 className="text-sm font-semibold">{p('config')}</h3>
        <p className="text-sm text-muted-foreground">{p('configIntro')}</p>
        <pre className="overflow-x-auto rounded-lg border bg-muted p-3 font-mono text-[12.5px]">{snippet}</pre>
        <p className="text-[13px] text-muted-foreground">{p('network')}</p>
      </div>
    </section>
  );
}
