import type { SlackApiClient } from '../slack/slack-client.js';
import type {
  ChannelType,
  SlaAlertRecord,
  SlaMetricsSummary,
  TicketMapping,
  TicketSource,
  WorkspaceRecord,
} from '../types/domain.js';
import type { AskBridgeDb } from './db.js';
import { computeSyncContentHash } from './sync-engine.js';

/**
 * Neutralizes CSV / Spreadsheet Formula Injection (CWE-1236) for Excel, LibreOffice Calc & Google Sheets.
 * Prefixes any cell starting with `=`, `+`, `-`, `@`, `\t`, `\r`, `\n` (including leading whitespace/control chars
 * before formula triggers) with a single quote (`'`) and collapses embedded CR/LF newlines to prevent row injection.
 */
export function sanitizeCsvCell(value: unknown): string {
  if (value === null || value === undefined) return '';
  const raw = String(value);
  const needsNeutralization = /^[\t\r\n]|^[\x00-\x20]*[=+\-@]/.test(raw);
  const flat = raw.replace(/\r\n|\r|\n/g, ' ');
  const neutralized = needsNeutralization ? `'${flat}` : flat;

  if (/[",\t\r\n]/.test(neutralized) || neutralized.startsWith("'")) {
    return `"${neutralized.replace(/"/g, '""')}"`;
  }
  return neutralized;
}

/**
 * Strictly sanitizes Content-Disposition filenames against header injection, quotes, CR/LF, and path traversal.
 */
export function sanitizeDownloadFilename(name: string): string {
  const cleaned = name.replace(/[^A-Za-z0-9._-]/g, '_').replace(/\.{2,}/g, '_');
  const trimmed = cleaned.replace(/^_+|_+$/g, '');
  return trimmed.length > 0 ? trimmed.slice(0, 128) : 'askbridge-sla-metrics.csv';
}

function diffMinutes(startIso: string, endIso: string): number {
  const diffMs = Date.parse(endIso) - Date.parse(startIso);
  if (!Number.isFinite(diffMs) || diffMs < 0) return 0;
  return Math.round((diffMs / 60_000) * 100) / 100;
}

function computeAvgAndP95(values: number[]): { avg: number | null; p95: number | null } {
  if (values.length === 0) return { avg: null, p95: null };
  const sorted = [...values].sort((a, b) => a - b);
  const sum = sorted.reduce((acc, v) => acc + v, 0);
  const avg = Math.round((sum / sorted.length) * 100) / 100;
  const p95Idx = Math.min(sorted.length - 1, Math.ceil(sorted.length * 0.95) - 1);
  const p95 = sorted[p95Idx] ?? null;
  return { avg, p95 };
}

export function computeWorkspaceSlaMetrics(
  workspace: WorkspaceRecord,
  tickets: TicketMapping[],
  now = new Date(),
): SlaMetricsSummary {
  const nowMs = now.getTime();
  const firstResponseMinutes: number[] = [];
  const resolutionMinutes: number[] = [];

  let openTickets = 0;
  let respondedTickets = 0;
  let resolvedTickets = 0;
  let firstResponseBreaches = 0;
  let resolutionBreaches = 0;

  const bySource: Record<TicketSource, number> = {
    slack_command: 0,
    slack_reaction: 0,
    web_form: 0,
  };
  const byChannelType: Record<ChannelType, number> = {
    public: 0,
    private: 0,
    slack_connect: 0,
    web: 0,
  };

  for (const t of tickets) {
    bySource[t.source] = (bySource[t.source] ?? 0) + 1;
    byChannelType[t.channelType] = (byChannelType[t.channelType] ?? 0) + 1;

    const isClosed = t.statusType === 'completed' || t.statusType === 'canceled' || Boolean(t.resolvedAt);
    if (!isClosed) openTickets += 1;

    if (t.firstResponseAt) {
      respondedTickets += 1;
      firstResponseMinutes.push(diffMinutes(t.createdAt, t.firstResponseAt));
      if (Date.parse(t.firstResponseAt) > Date.parse(t.slaFirstResponseDueAt) || t.slaFirstResponseBreached) {
        firstResponseBreaches += 1;
      }
    } else if (!isClosed && nowMs > Date.parse(t.slaFirstResponseDueAt)) {
      firstResponseBreaches += 1;
    }

    if (t.resolvedAt) {
      resolvedTickets += 1;
      resolutionMinutes.push(diffMinutes(t.createdAt, t.resolvedAt));
      if (Date.parse(t.resolvedAt) > Date.parse(t.slaResolutionDueAt) || t.slaResolutionBreached) {
        resolutionBreaches += 1;
      }
    } else if (!isClosed && nowMs > Date.parse(t.slaResolutionDueAt)) {
      resolutionBreaches += 1;
    }
  }

  const frStats = computeAvgAndP95(firstResponseMinutes);
  const resStats = computeAvgAndP95(resolutionMinutes);

  return {
    workspaceId: workspace.id,
    workspaceSlug: workspace.slug,
    generatedAt: now.toISOString(),
    totalTickets: tickets.length,
    openTickets,
    respondedTickets,
    resolvedTickets,
    firstResponseBreaches,
    resolutionBreaches,
    avgFirstResponseMinutes: frStats.avg,
    p95FirstResponseMinutes: frStats.p95,
    avgResolutionMinutes: resStats.avg,
    p95ResolutionMinutes: resStats.p95,
    bySource,
    byChannelType,
  };
}

export interface CsvExportBundle {
  filename: string;
  rowCount: number;
  csv: string;
}

export function generateSlaMetricsCsv(
  workspaceSlug: string,
  tickets: TicketMapping[],
  now = new Date(),
): CsvExportBundle {
  const headers = [
    'ticket_id',
    'linear_identifier',
    'source',
    'channel_type',
    'status',
    'priority',
    'title',
    'requester_name',
    'requester_email',
    'assignee_name',
    'labels',
    'created_at',
    'first_response_at',
    'resolved_at',
    'first_response_minutes',
    'resolution_minutes',
    'sla_first_response_due_at',
    'sla_resolution_due_at',
    'sla_first_response_breached',
    'sla_resolution_breached',
  ];

  const nowMs = now.getTime();
  const rows: string[] = [headers.map((h) => sanitizeCsvCell(h)).join(',')];

  for (const t of tickets) {
    const isClosed = t.statusType === 'completed' || t.statusType === 'canceled' || Boolean(t.resolvedAt);
    const frMins = t.firstResponseAt ? diffMinutes(t.createdAt, t.firstResponseAt) : '';
    const resMins = t.resolvedAt ? diffMinutes(t.createdAt, t.resolvedAt) : '';
    const frBreached =
      t.slaFirstResponseBreached ||
      (t.firstResponseAt
        ? Date.parse(t.firstResponseAt) > Date.parse(t.slaFirstResponseDueAt)
        : !isClosed && nowMs > Date.parse(t.slaFirstResponseDueAt));
    const resBreached =
      t.slaResolutionBreached ||
      (t.resolvedAt
        ? Date.parse(t.resolvedAt) > Date.parse(t.slaResolutionDueAt)
        : !isClosed && nowMs > Date.parse(t.slaResolutionDueAt));

    const cols = [
      t.id,
      t.linearIdentifier,
      t.source,
      t.channelType,
      t.status,
      t.priority,
      t.title,
      t.requesterName,
      t.requesterEmail ?? '',
      t.assigneeName ?? '',
      t.labels.join('; '),
      t.createdAt,
      t.firstResponseAt ?? '',
      t.resolvedAt ?? '',
      frMins,
      resMins,
      t.slaFirstResponseDueAt,
      t.slaResolutionDueAt,
      frBreached ? 'YES' : 'NO',
      resBreached ? 'YES' : 'NO',
    ];

    rows.push(cols.map((c) => sanitizeCsvCell(c)).join(','));
  }

  const dateTag = now.toISOString().slice(0, 10);
  const filename = sanitizeDownloadFilename(`askbridge_${workspaceSlug}_sla_${dateTag}.csv`);

  return {
    filename,
    rowCount: tickets.length,
    csv: `${rows.join('\r\n')}\r\n`,
  };
}

export interface SlaBreachCheckResult {
  workspaceId: string;
  checkedCount: number;
  alertsSent: SlaAlertRecord[];
}

export class SlaMonitor {
  constructor(
    private readonly db: AskBridgeDb,
    private readonly slackClient: SlackApiClient,
  ) {}

  async checkAndNotifyWorkspaceBreaches(
    workspace: WorkspaceRecord,
    now = new Date(),
  ): Promise<SlaBreachCheckResult> {
    const tickets = this.db.listTickets(workspace.id, { limit: 500 });
    const nowMs = now.getTime();
    const nowIso = now.toISOString();

    interface PendingBreach {
      ticket: TicketMapping;
      breachType: 'first_response' | 'resolution';
    }

    const pending: PendingBreach[] = [];

    this.db.withImmediateTransaction(() => {
      for (const t of tickets) {
        const isClosed = t.statusType === 'completed' || t.statusType === 'canceled' || Boolean(t.resolvedAt);
        if (isClosed) continue;

        if (!t.firstResponseAt && nowMs > Date.parse(t.slaFirstResponseDueAt)) {
          this.db.markTicketSlaBreach(workspace.id, t.id, { firstResponse: true });
          if (!this.db.hasSlaAlert(workspace.id, t.id, 'first_response')) {
            pending.push({ ticket: t, breachType: 'first_response' });
          }
        }

        if (!t.resolvedAt && nowMs > Date.parse(t.slaResolutionDueAt)) {
          this.db.markTicketSlaBreach(workspace.id, t.id, { resolution: true });
          if (!this.db.hasSlaAlert(workspace.id, t.id, 'resolution')) {
            pending.push({ ticket: t, breachType: 'resolution' });
          }
        }
      }
    });

    const alertsSent: SlaAlertRecord[] = [];
    const targetChannel = workspace.triageChannelId;

    for (const item of pending) {
      const label =
        item.breachType === 'first_response' ? 'First-Response SLA Breached' : 'Resolution SLA Breached';
      const alertText = `[AskBridge] ⏰ *${label}* for *${item.ticket.linearIdentifier}* (${item.ticket.title}) — Requester: ${item.ticket.requesterName} · Status: ${item.ticket.status}`;

      let messageTs: string | null = null;
      const notifyChannel = targetChannel ?? item.ticket.slackChannelId;

      if (notifyChannel && workspace.slackBotToken) {
        const posted = await this.slackClient.postMessage({
          botToken: workspace.slackBotToken,
          channel: notifyChannel,
          threadTs: notifyChannel === item.ticket.slackChannelId ? (item.ticket.slackThreadTs ?? undefined) : undefined,
          text: alertText,
        });
        messageTs = posted.ts;
      }

      const recorded = this.db.withImmediateTransaction(() => {
        const alert = this.db.recordSlaAlertIfNew({
          workspaceId: workspace.id,
          ticketId: item.ticket.id,
          breachType: item.breachType,
          notifiedChannelId: notifyChannel,
          messageTs,
          createdAt: nowIso,
        });
        this.db.markTicketSlaBreach(workspace.id, item.ticket.id, {
          firstResponse: item.breachType === 'first_response',
          resolution: item.breachType === 'resolution',
          alertedAtIso: nowIso,
        });

        if (messageTs) {
          this.db.registerExternalMessageHash({
            workspaceId: workspace.id,
            ticketId: item.ticket.id,
            syncOrigin: 'askbridge_system',
            externalId: messageTs,
            contentHash: computeSyncContentHash(item.ticket.id, alertText),
          });
        }
        return alert;
      });

      if (recorded) {
        alertsSent.push(recorded);
      }
    }

    return {
      workspaceId: workspace.id,
      checkedCount: tickets.length,
      alertsSent,
    };
  }
}
