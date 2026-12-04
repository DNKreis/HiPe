// Prometheus export: setting and state.

export interface MetricsConfig {
  enabled: boolean;
  port: number;
}

export interface MetricsStatus {
  locked: boolean; // HIPE_METRICS_PORT=0: disabled by the operator
  config: MetricsConfig;
  scrapeCredentials: number; // usable API credentials with the metrics:scrape scope
  runtime: {
    listening: boolean;
    port: number | null;
    startedAt: string | null;
    lastScrapeAt: string | null; // specific to the process that answers
    scrapeCount: number;
    error: 'port_in_use' | 'listen_failed' | null;
  };
}
