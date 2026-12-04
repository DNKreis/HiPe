import type { ActorKind } from '@hipe/shared/constants.ts';
import { AuditEventModel } from '../models/auditEvent.model.ts';
import { ForwardAuthDenialModel } from '../models/forwardAuthDenial.model.ts';
import { HistoryEntryModel } from '../models/history.model.ts';
import { JobReportModel } from '../models/jobReport.model.ts';
import { getSetting } from './settings.service.ts';

// Deletes what is older than its retention period (retention.* settings; 0 keeps forever). History lines are split
// by who acted: people and API credentials, or jobs and connectors (much more numerous, kept for less time).

const AUTOMATED_KINDS: ActorKind[] = ['job', 'connector'];

export interface RetentionResult {
  humanHistory: number;
  automatedHistory: number;
  audit: number;
  jobReports: number;
  forwardAuthDenials: number;
}

function cutoff(days: number, now: Date): Date | null {
  return days > 0 ? new Date(now.getTime() - days * 86_400_000) : null;
}

export async function purgeExpiredRecords(now = new Date()): Promise<RetentionResult> {
  const human = cutoff(getSetting('retention.humanDays'), now);
  const automated = cutoff(getSetting('retention.automatedDays'), now);
  const audit = cutoff(getSetting('retention.auditDays'), now);
  const reports = cutoff(getSetting('retention.jobReportsDays'), now);
  const denials = cutoff(getSetting('retention.forwardAuthDenialsDays'), now);

  const [humanHistory, automatedHistory, auditEvents, jobReports, forwardAuthDenials] = await Promise.all([
    human ? HistoryEntryModel.deleteMany({ actorKind: { $nin: AUTOMATED_KINDS }, createdAt: { $lt: human } }) : null,
    automated
      ? HistoryEntryModel.deleteMany({ actorKind: { $in: AUTOMATED_KINDS }, createdAt: { $lt: automated } })
      : null,
    audit ? AuditEventModel.deleteMany({ createdAt: { $lt: audit } }) : null,
    reports ? JobReportModel.deleteMany({ finishedAt: { $lt: reports } }) : null,
    // A refused address leaves the journal once not refused for the whole period.
    denials ? ForwardAuthDenialModel.deleteMany({ lastSeenAt: { $lt: denials } }) : null,
  ]);
  return {
    humanHistory: humanHistory?.deletedCount ?? 0,
    automatedHistory: automatedHistory?.deletedCount ?? 0,
    audit: auditEvents?.deletedCount ?? 0,
    jobReports: jobReports?.deletedCount ?? 0,
    forwardAuthDenials: forwardAuthDenials?.deletedCount ?? 0,
  };
}
