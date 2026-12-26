import { createHash } from 'node:crypto';
import type { LinearApiClient } from '../linear/linear-client.js';
import type { SlackApiClient } from '../slack/slack-client.js';
import type { LinearStateType, WorkspaceRecord } from '../types/domain.js';
import type { AskBridgeDb } from './db.js';

export interface SyncOutcome {
  action:
    | 'synced_slack_to_linear'
    | 'synced_linear_comment_to_slack'
    | 'synced_linear_status_to_slack'
    | 'ignored_unmapped'
    | 'ignored_echo'
    | 'ignored_bot'
    | 'ignored_internal_note'
    | 'ignored_duplicate_delivery'
    | 'ignored_no_slack_thread'
    | 'ignored_no_state_change';
  ticketId?: string;
  linearIdentifier?: string;
  mirroredExternalId?: string;
  reason?: string;
}

export interface SlackThreadReplyEvent {
  eventId?: string;
  channel: string;
  threadTs: string;
  messageTs: string;
  text: string;
  userId?: string;
  userName?: string;
  botId?: string;
  subtype?: string;
}

export interface LinearCommentWebhookEvent {
  deliveryId?: string;
  commentId: string;
  issueId: string;
  body: string;
  authorName: string;
  isInternal?: boolean;
  visibility?: string;
  isBotActor?: boolean;
}

export interface LinearIssueUpdateWebhookEvent {
  deliveryId?: string;
  issueId: string;
  stateName?: string;
  stateType?: string;
  assigneeName?: string | null;
  updatedFromStateName?: string;
}

const ATTRIBUTION_PREFIX_RE =
  /^(?:\*\*\[(?:Slack|Linear|AskBridge)[^\]]*\]\*\*|\[(?:Slack|Linear|AskBridge)[^\]]*\])\s*:?\s*/i;

const IN_FLIGHT_ECHO_RACE_WINDOW_MS = 60_000;

export function hasAskBridgeAttributionPrefix(body: string): boolean {
  return ATTRIBUTION_PREFIX_RE.test(body.trim());
}

/**
 * Normalizes a message body by stripping AskBridge attribution wrappers and collapsing whitespace,
 * ensuring deterministic content hashes across Slack <-> Linear round-trips.
 */
export function normalizeMessageForHash(body: string): string {
  return body
    .trim()
    .replace(ATTRIBUTION_PREFIX_RE, '')
    .replace(/\r\n/g, '\n')
    .replace(/\s+/g, ' ')
    .trim();
}

export function computeSyncContentHash(ticketId: string, rawBody: string): string {
  const normalized = normalizeMessageForHash(rawBody);
  return createHash('sha256').update(`${ticketId}\0${normalized}`, 'utf8').digest('hex');
}

/**
 * Determines whether a Linear comment should be treated as an internal/private note
 * that must NEVER be forwarded to customer-facing or team Slack threads.
 */
export function isInternalLinearNote(
  event: Pick<LinearCommentWebhookEvent, 'body' | 'isInternal' | 'visibility'>,
  markers: readonly string[],
): boolean {
  if (event.isInternal === true) return true;
  if (event.visibility && event.visibility.toLowerCase() !== 'public') {
    if (['internal', 'private', 'team_only'].includes(event.visibility.toLowerCase())) {
      return true;
    }
  }

  const trimmed = event.body.trim();
  const lower = trimmed.toLowerCase();
  if (lower.includes('<!-- internal -->') || lower.includes('<!-- private -->')) {
    return true;
  }

  for (const marker of markers) {
    const m = marker.trim().toLowerCase();
    if (!m) continue;
    if (lower.startsWith(m)) {
      return true;
    }
  }

  return false;
}

function normalizeLinearStateType(raw: string | undefined, stateName: string): LinearStateType {
  const t = (raw ?? '').toLowerCase();
  if (t === 'triage' || t === 'backlog' || t === 'unstarted' || t === 'started' || t === 'completed' || t === 'canceled') {
    return t;
  }
  const n = stateName.toLowerCase();
  if (n.includes('done') || n.includes('resolved') || n.includes('complete')) return 'completed';
  if (n.includes('cancel') || n.includes('duplicate')) return 'canceled';
  if (n.includes('progress') || n.includes('review') || n.includes('started')) return 'started';
  if (n.includes('todo') || n.includes('ready')) return 'unstarted';
  if (n.includes('backlog')) return 'backlog';
  return 'triage';
}

export class BidirectionalSyncEngine {
  constructor(
    private readonly db: AskBridgeDb,
    private readonly slackClient: SlackApiClient,
    private readonly linearClient: LinearApiClient,
    private readonly nowProvider: () => Date = () => new Date(),
  ) {}

  /**
   * Synchronizes a Slack thread reply into a Linear Issue Comment with multi-layer anti-echo guarantees.
   */
  async handleSlackThreadReply(
    workspace: WorkspaceRecord,
    event: SlackThreadReplyEvent,
  ): Promise<SyncOutcome> {
    // Layer 1: Bot / non-user message suppression
    if (
      event.botId ||
      event.subtype === 'bot_message' ||
      event.subtype === 'message_changed' ||
      event.subtype === 'message_deleted' ||
      (workspace.slackBotUserId && event.userId === workspace.slackBotUserId)
    ) {
      return { action: 'ignored_bot', reason: 'slack_bot_or_system_subtype' };
    }

    const bodyText = event.text.trim();
    if (!bodyText) {
      return { action: 'ignored_unmapped', reason: 'empty_message' };
    }

    // Never re-sync the thread root message itself as a comment
    if (event.messageTs === event.threadTs) {
      return { action: 'ignored_echo', reason: 'thread_root_already_mapped' };
    }

    const deliveryKey = event.eventId ?? `slack_msg:${event.channel}:${event.messageTs}`;

    const preflight = this.db.withImmediateTransaction(() => {
      if (!this.db.recordWebhookDeliveryIfNew(workspace.id, 'slack_message', deliveryKey)) {
        return { kind: 'duplicate' as const };
      }

      const ticket = this.db.getTicketBySlackThread(workspace.id, event.channel, event.threadTs);
      if (!ticket) {
        return { kind: 'unmapped' as const };
      }

      const contentHash = computeSyncContentHash(ticket.id, bodyText);

      // Layer 2: External ID match (already synced or mirrored by AskBridge)
      if (this.db.hasExternalMessageId(workspace.id, ticket.id, event.messageTs)) {
        return { kind: 'echo' as const, ticket, reason: 'external_id_already_recorded' };
      }

      // Layer 3: Opposite-origin / system content-hash lock:
      // - If message carries AskBridge attribution prefix ([Linear · ...]/[AskBridge]), check permanently.
      // - If message is a plain unattributed human reply, only guard against an in-flight (<60s) race
      //   so legitimate human replies with identical text (e.g. "Thanks!") are NEVER swallowed!
      const isAttributed = hasAskBridgeAttributionPrefix(bodyText);
      const raceSinceIso = new Date(this.nowProvider().getTime() - IN_FLIGHT_ECHO_RACE_WINDOW_MS).toISOString();
      if (
        this.db.hasEchoContentHash(
          workspace.id,
          ticket.id,
          contentHash,
          'slack',
          isAttributed ? undefined : { inFlightOnly: true, sinceIso: raceSinceIso },
        )
      ) {
        return { kind: 'echo' as const, ticket, reason: 'content_hash_echo_from_linear_or_system' };
      }

      // Pre-register hash and synced message BEFORE outbound HTTP call to defeat race conditions!
      const synced = this.db.recordSyncedMessage({
        workspaceId: workspace.id,
        ticketId: ticket.id,
        syncOrigin: 'slack',
        direction: 'slack_to_linear',
        externalMessageId: event.messageTs,
        contentHash,
        authorName: event.userName ?? event.userId ?? 'Slack User',
        bodyPreview: bodyText,
        isInternal: false,
        createdAt: this.nowProvider().toISOString(),
      });

      return { kind: 'proceed' as const, ticket, contentHash, synced };
    });

    if (preflight.kind === 'duplicate') {
      return { action: 'ignored_duplicate_delivery', reason: 'duplicate_slack_event' };
    }
    if (preflight.kind === 'unmapped') {
      return { action: 'ignored_unmapped', reason: 'no_ticket_mapping_for_thread' };
    }
    if (preflight.kind === 'echo') {
      return {
        action: 'ignored_echo',
        ticketId: preflight.ticket.id,
        linearIdentifier: preflight.ticket.linearIdentifier,
        reason: preflight.reason,
      };
    }

    const author =
      event.userName ??
      (event.userId
        ? await this.slackClient
            .getUserDisplayName({ botToken: workspace.slackBotToken, userId: event.userId })
            .catch(() => event.userId!)
        : 'Slack User');

    const formattedComment = `[Slack · ${author}] ${bodyText}`;
    const linearRes = await this.linearClient.createComment({
      apiKey: workspace.linearApiKey,
      issueId: preflight.ticket.linearIssueId,
      body: formattedComment,
    });

    this.db.attachMirroredExternalId({
      workspaceId: workspace.id,
      ticketId: preflight.ticket.id,
      syncedMessageId: preflight.synced.id,
      syncOrigin: 'slack',
      mirroredExternalId: linearRes.id,
      contentHash: preflight.contentHash,
    });

    return {
      action: 'synced_slack_to_linear',
      ticketId: preflight.ticket.id,
      linearIdentifier: preflight.ticket.linearIdentifier,
      mirroredExternalId: linearRes.id,
    };
  }

  /**
   * Synchronizes a public Linear comment back into the mapped Slack thread while strictly filtering
   * internal/private notes and preventing Slack <-> Linear echo loops.
   */
  async handleLinearCommentWebhook(
    workspace: WorkspaceRecord,
    event: LinearCommentWebhookEvent,
  ): Promise<SyncOutcome> {
    const bodyText = event.body.trim();
    if (!bodyText) {
      return { action: 'ignored_unmapped', reason: 'empty_linear_comment' };
    }

    const deliveryKey = event.deliveryId ?? `linear_comment:${event.commentId}`;

    const preflight = this.db.withImmediateTransaction(() => {
      if (!this.db.recordWebhookDeliveryIfNew(workspace.id, 'linear_comment', deliveryKey)) {
        return { kind: 'duplicate' as const };
      }

      const ticket = this.db.getTicketByLinearIssueId(workspace.id, event.issueId);
      if (!ticket) {
        return { kind: 'unmapped' as const };
      }

      const contentHash = computeSyncContentHash(ticket.id, bodyText);

      // Layer 1: Check mirrored external ID or previously recorded ID
      if (this.db.hasExternalMessageId(workspace.id, ticket.id, event.commentId)) {
        return { kind: 'echo' as const, ticket, reason: 'mirrored_linear_comment_id' };
      }

      // Layer 2: Opposite-origin content-hash lock:
      // - Attributed messages ([Slack · ...]/[AskBridge]) are blocked permanently as echoes.
      // - Unattributed human replies only check in-flight (<60s) races so genuine replies aren't swallowed.
      const isAttributed = hasAskBridgeAttributionPrefix(bodyText);
      const raceSinceIso = new Date(this.nowProvider().getTime() - IN_FLIGHT_ECHO_RACE_WINDOW_MS).toISOString();
      if (
        this.db.hasEchoContentHash(
          workspace.id,
          ticket.id,
          contentHash,
          'linear',
          isAttributed ? undefined : { inFlightOnly: true, sinceIso: raceSinceIso },
        )
      ) {
        return { kind: 'echo' as const, ticket, reason: 'content_hash_echo_from_slack_or_system' };
      }

      // Layer 3: Internal / Private note filter — NEVER leak to Slack!
      if (
        workspace.filterInternalNotes &&
        isInternalLinearNote(event, workspace.internalNoteMarkers)
      ) {
        this.db.recordSyncedMessage({
          workspaceId: workspace.id,
          ticketId: ticket.id,
          syncOrigin: 'linear',
          direction: 'linear_to_slack',
          externalMessageId: event.commentId,
          contentHash,
          authorName: event.authorName,
          bodyPreview: '[internal note filtered]',
          isInternal: true,
        });
        return { kind: 'internal' as const, ticket };
      }

      if (!ticket.slackChannelId || !ticket.slackThreadTs) {
        // Web-form-only ticket without Slack thread: still mark first response for SLA tracking
        this.db.markTicketFirstResponseIfUnset(workspace.id, ticket.id);
        return { kind: 'no_slack_thread' as const, ticket };
      }

      // Pre-flight record BEFORE Slack HTTP call
      const synced = this.db.recordSyncedMessage({
        workspaceId: workspace.id,
        ticketId: ticket.id,
        syncOrigin: 'linear',
        direction: 'linear_to_slack',
        externalMessageId: event.commentId,
        contentHash,
        authorName: event.authorName,
        bodyPreview: bodyText,
        isInternal: false,
        createdAt: this.nowProvider().toISOString(),
      });

      this.db.markTicketFirstResponseIfUnset(workspace.id, ticket.id);

      return { kind: 'proceed' as const, ticket, contentHash, synced };
    });

    if (preflight.kind === 'duplicate') {
      return { action: 'ignored_duplicate_delivery', reason: 'duplicate_linear_comment' };
    }
    if (preflight.kind === 'unmapped') {
      return { action: 'ignored_unmapped', reason: 'no_ticket_mapping_for_issue' };
    }
    if (preflight.kind === 'echo') {
      return {
        action: 'ignored_echo',
        ticketId: preflight.ticket.id,
        linearIdentifier: preflight.ticket.linearIdentifier,
        reason: preflight.reason,
      };
    }
    if (preflight.kind === 'internal') {
      return {
        action: 'ignored_internal_note',
        ticketId: preflight.ticket.id,
        linearIdentifier: preflight.ticket.linearIdentifier,
        reason: 'internal_note_filtered',
      };
    }
    if (preflight.kind === 'no_slack_thread') {
      return {
        action: 'ignored_no_slack_thread',
        ticketId: preflight.ticket.id,
        linearIdentifier: preflight.ticket.linearIdentifier,
      };
    }

    const formattedSlackMsg = `[Linear · ${event.authorName}] ${bodyText}`;
    const slackRes = await this.slackClient.postMessage({
      botToken: workspace.slackBotToken,
      channel: preflight.ticket.slackChannelId!,
      threadTs: preflight.ticket.slackThreadTs!,
      text: formattedSlackMsg,
    });

    this.db.attachMirroredExternalId({
      workspaceId: workspace.id,
      ticketId: preflight.ticket.id,
      syncedMessageId: preflight.synced.id,
      syncOrigin: 'linear',
      mirroredExternalId: slackRes.ts,
      contentHash: preflight.contentHash,
    });

    return {
      action: 'synced_linear_comment_to_slack',
      ticketId: preflight.ticket.id,
      linearIdentifier: preflight.ticket.linearIdentifier,
      mirroredExternalId: slackRes.ts,
    };
  }

  /**
   * Synchronizes Linear Issue status transitions (Triage -> In Progress -> Done / Canceled)
   * back to the mapped Slack thread and updates SLA timestamps.
   */
  async handleLinearIssueUpdateWebhook(
    workspace: WorkspaceRecord,
    event: LinearIssueUpdateWebhookEvent,
  ): Promise<SyncOutcome> {
    if (!event.stateName) {
      return { action: 'ignored_no_state_change', reason: 'missing_state_name' };
    }

    const nextStateName = event.stateName.trim();
    const nextStateType = normalizeLinearStateType(event.stateType, nextStateName);
    const deliveryKey =
      event.deliveryId ?? `linear_issue:${event.issueId}:${nextStateName}:${event.assigneeName ?? ''}`;

    const preflight = this.db.withImmediateTransaction(() => {
      if (!this.db.recordWebhookDeliveryIfNew(workspace.id, 'linear_issue', deliveryKey)) {
        return { kind: 'duplicate' as const };
      }

      const ticket = this.db.getTicketByLinearIssueId(workspace.id, event.issueId);
      if (!ticket) {
        return { kind: 'unmapped' as const };
      }

      const stateChanged = ticket.status.toLowerCase() !== nextStateName.toLowerCase();
      const assigneeChanged =
        event.assigneeName !== undefined && event.assigneeName !== ticket.assigneeName;

      if (!stateChanged && !assigneeChanged) {
        return { kind: 'unchanged' as const, ticket };
      }

      const nowIso = this.nowProvider().toISOString();
      const firstRespAt =
        nextStateType === 'started' || nextStateType === 'completed' || nextStateType === 'canceled'
          ? nowIso
          : undefined;
      const resolvedAt =
        nextStateType === 'completed' || nextStateType === 'canceled' ? nowIso : undefined;

      const updatedTicket = this.db.updateTicketStatus(workspace.id, ticket.id, {
        status: nextStateName,
        statusType: nextStateType,
        assigneeName: event.assigneeName,
        firstResponseAt: firstRespAt,
        resolvedAt,
        updatedAt: nowIso,
      })!;

      if (!updatedTicket.slackChannelId || !updatedTicket.slackThreadTs) {
        return { kind: 'no_slack_thread' as const, ticket: updatedTicket };
      }

      const statusEmoji =
        nextStateType === 'completed'
          ? '✅'
          : nextStateType === 'canceled'
            ? '🚫'
            : nextStateType === 'started'
              ? '🛠️'
              : '📌';
      const assigneePart = updatedTicket.assigneeName ? ` · Assignee: ${updatedTicket.assigneeName}` : '';
      const noticeBody = `${statusEmoji} ${updatedTicket.linearIdentifier} status updated: ${ticket.status} → ${nextStateName}${assigneePart}`;
      const contentHash = computeSyncContentHash(updatedTicket.id, noticeBody);

      const synced = this.db.recordSyncedMessage({
        workspaceId: workspace.id,
        ticketId: updatedTicket.id,
        syncOrigin: 'askbridge_system',
        direction: 'system_notice',
        externalMessageId: deliveryKey,
        contentHash,
        authorName: 'AskBridge',
        bodyPreview: noticeBody,
        isInternal: false,
        createdAt: nowIso,
      });

      return { kind: 'proceed' as const, ticket: updatedTicket, noticeBody, contentHash, synced };
    });

    if (preflight.kind === 'duplicate') {
      return { action: 'ignored_duplicate_delivery' };
    }
    if (preflight.kind === 'unmapped') {
      return { action: 'ignored_unmapped' };
    }
    if (preflight.kind === 'unchanged') {
      return {
        action: 'ignored_no_state_change',
        ticketId: preflight.ticket.id,
        linearIdentifier: preflight.ticket.linearIdentifier,
      };
    }
    if (preflight.kind === 'no_slack_thread') {
      return {
        action: 'ignored_no_slack_thread',
        ticketId: preflight.ticket.id,
        linearIdentifier: preflight.ticket.linearIdentifier,
      };
    }

    const slackRes = await this.slackClient.postMessage({
      botToken: workspace.slackBotToken,
      channel: preflight.ticket.slackChannelId!,
      threadTs: preflight.ticket.slackThreadTs!,
      text: `[AskBridge] ${preflight.noticeBody}`,
    });

    this.db.attachMirroredExternalId({
      workspaceId: workspace.id,
      ticketId: preflight.ticket.id,
      syncedMessageId: preflight.synced.id,
      syncOrigin: 'askbridge_system',
      mirroredExternalId: slackRes.ts,
      contentHash: preflight.contentHash,
    });

    return {
      action: 'synced_linear_status_to_slack',
      ticketId: preflight.ticket.id,
      linearIdentifier: preflight.ticket.linearIdentifier,
      mirroredExternalId: slackRes.ts,
    };
  }
}
