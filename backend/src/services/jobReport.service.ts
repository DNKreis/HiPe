import { JobReportModel, type JobReportRecord } from '../models/jobReport.model.ts';
import type { JobOutcome } from '../scheduler/scheduler.ts';

// Run reports of the scheduled jobs: saved after each run, read by the journal page.

export interface JobReportContent {
  summary: Record<string, unknown>;
  lines?: string[];
}

export async function saveJobReport(
  job: string,
  outcome: JobOutcome,
  run: { actor: string; startedAt: string },
  content: JobReportContent
): Promise<void> {
  await JobReportModel.create({
    job,
    trigger: outcome.trigger,
    actor: run.actor,
    startedAt: new Date(run.startedAt),
    finishedAt: new Date(outcome.at),
    ok: outcome.ok,
    error: outcome.error ?? null,
    summary: content.summary,
    lines: content.lines ?? [],
  });
}

export function toJobReport(doc: JobReportRecord & { _id: unknown }, withLines: boolean) {
  return {
    _id: String(doc._id),
    job: doc.job,
    trigger: doc.trigger,
    actor: doc.actor,
    startedAt: doc.startedAt.toISOString(),
    finishedAt: doc.finishedAt.toISOString(),
    durationMs: doc.finishedAt.getTime() - doc.startedAt.getTime(),
    ok: doc.ok,
    error: doc.error,
    summary: doc.summary ?? {},
    lineCount: doc.lines?.length ?? 0,
    ...(withLines ? { lines: doc.lines ?? [] } : {}),
  };
}

export async function listJobReports(filter: { job?: string }, page: number, limit: number) {
  const query = filter.job ? { job: filter.job } : {};
  const [docs, total] = await Promise.all([
    JobReportModel.find(query)
      .select('-lines')
      .sort({ finishedAt: -1 })
      .skip((page - 1) * limit)
      .limit(limit)
      .lean(),
    JobReportModel.countDocuments(query),
  ]);
  // lines were not read: their count is not known from the list (0).
  return {
    data: docs.map((d) => toJobReport(d as JobReportRecord & { _id: unknown }, false)),
    pagination: { page, limit, total, totalPages: Math.ceil(total / limit) },
  };
}

export async function getJobReport(id: string) {
  const doc = await JobReportModel.findById(id).lean();
  return doc ? toJobReport(doc, true) : null;
}
