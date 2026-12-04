import { model, Schema } from 'mongoose';

// The report of one run of a scheduled job: outcome, figures, and the detailed lines (supernet merges…). Shared by
// every replica, removed by the retention purge (retention.jobReportsDays).
export interface JobReportRecord {
  job: string;
  trigger: 'schedule' | 'manual';
  actor: string;
  startedAt: Date;
  finishedAt: Date;
  ok: boolean;
  error: string | null;
  summary: Record<string, unknown>;
  lines: string[];
}

const jobReportSchema = new Schema<JobReportRecord>(
  {
    job: { type: String, required: true },
    trigger: { type: String, enum: ['schedule', 'manual'], required: true },
    actor: { type: String, required: true },
    startedAt: { type: Date, required: true },
    finishedAt: { type: Date, required: true },
    ok: { type: Boolean, required: true },
    error: { type: String, default: null },
    summary: { type: Schema.Types.Mixed, default: {} },
    lines: { type: [String], default: [] },
  },
  { versionKey: false }
);

jobReportSchema.index({ job: 1, finishedAt: -1 });
jobReportSchema.index({ finishedAt: -1 });

export const JobReportModel = model<JobReportRecord>('JobReport', jobReportSchema);
