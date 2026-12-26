import { isWithinMonthlyTicketQuota } from '../billing/polar.js';
import type { LinearApiClient } from '../linear/linear-client.js';
import type { SlackApiClient } from '../slack/slack-client.js';
import type { ChannelType, TicketMapping, WorkspaceRecord } from '../types/domain.js';
import type { AskBridgeDb } from './db.js';
import { computeSyncContentHash } from './sync-engine.js';

export class QuotaExceededError extends Error {
  readonly code = 'MONTHLY_QUOTA_EXCEEDED';

  constructor(plan: string, limit: number) {
    super(`Monthly ticket limit (${limit}) reached for plan "${plan}". Upgrade via Polar.sh to continue.`);
    this.name = 'QuotaExceededError';
  }
}

export class IntakeValidationError extends Error {
  readonly code: string;
  readonly statusCode: number;

  constructor(message: string, code = 'VALIDATION_ERROR', statusCode = 400) {
    super(message);
    this.name = 'IntakeValidationError';
    this.code = code;
    this.statusCode = statusCode;
  }
}

export interface SlackSlashCommandInput {
  teamId: string;
  channelId: string;
  channelName?: string;
  userId: string;
  userName: string;
  text: string;
}

export interface SlackReactionIntakeInput {
  eventId?: string;
  teamId: string;
  channelId: string;
  messageTs: string;
  reaction: string;
  reactorUserId: string;
}

export interface WebFormIntakeInput {
  title: string;
  description: string;
  requesterName: string;
  requesterEmail: string;
  priority?: number;
  category?: string;
  honeypot?: string;
}

export interface IntakeRouteResolution {
  linearTeamId: string;
  priority: 0 | 1 | 2 | 3 | 4;
  labels: string[];
  channelType: ChannelType;
}

function inferSlackChannelType(
  workspace: WorkspaceRecord,
  channelId: string,
  incomingTeamId?: string,
): Exclude<ChannelType, 'web'> {
  const configured = workspace.channelRoutes.find((r) => r.channelId === channelId);
  if (configured) return configured.channelType;

  if (incomingTeamId && incomingTeamId !== workspace.slackTeamId) {
    return 'slack_connect';
  }
  if (channelId.startsWith('G')) {
    return 'private';
  }
  return 'public';
}

function normalizeEmojiName(raw: string): string {
  return raw.trim().replace(/^:+|:+$/g, '').toLowerCase();
}

function parseCommandModifiers(
  rawText: string,
  defaultPriority: 0 | 1 | 2 | 3 | 4,
): { title: string; priority: 0 | 1 | 2 | 3 | 4; extraLabels: string[] } {
  let working = rawText.trim();
  let priority = defaultPriority;
  const extraLabels: string[] = [];

  // Extract bracketed modifiers such as [urgent], [high], [bug], [billing]
  const tokenRe = /^\[([a-z0-9_-]{1,24})\]\s*/i;
  let match = tokenRe.exec(working);
  while (match) {
    const tag = match[1]!.toLowerCase();
    if (tag === 'urgent' || tag === 'p0' || tag === 'sev0' || tag === 'sos') {
      priority = 1;
    } else if (tag === 'high' || tag === 'p1') {
      priority = 2;
    } else if (tag === 'medium' || tag === 'p2') {
      priority = 3;
    } else if (tag === 'low' || tag === 'p3') {
      priority = 4;
    } else {
      extraLabels.push(tag);
    }
    working = working.slice(match[0].length);
    match = tokenRe.exec(working);
  }

  // Keyword escalation
  if (/\b(outage|down|sev1|urgent|critical)\b/i.test(working) && priority > 1) {
    priority = 1;
  }

  return {
    title: working.trim().slice(0, 200) || 'Support request from Slack',
    priority,
    extraLabels,
  };
}

export class IntakeRouter {
  constructor(
    private readonly db: AskBridgeDb,
    private readonly slackClient: SlackApiClient,
    private readonly linearClient: LinearApiClient,
  ) {}

  resolveRouting(
    workspace: WorkspaceRecord,
    params: {
      channelId?: string;
      incomingTeamId?: string;
      source: 'slack_command' | 'slack_reaction' | 'web_form';
      requestedPriority?: number;
      extraLabels?: string[];
    },
  ): IntakeRouteResolution {
    if (params.source === 'web_form') {
      const priority =
        typeof params.requestedPriority === 'number' &&
        params.requestedPriority >= 0 &&
        params.requestedPriority <= 4
          ? (Math.trunc(params.requestedPriority) as 0 | 1 | 2 | 3 | 4)
          : workspace.linearDefaultPriority;

      const labels = Array.from(new Set(['web-form', ...(params.extraLabels ?? [])]));
      return {
        linearTeamId: workspace.linearDefaultTeamId,
        priority,
        labels,
        channelType: 'web',
      };
    }

    const channelId = params.channelId ?? '';
    const route = workspace.channelRoutes.find((r) => r.channelId === channelId);
    const channelType = inferSlackChannelType(workspace, channelId, params.incomingTeamId);
    const linearTeamId = route?.linearTeamId || workspace.linearDefaultTeamId;
    const priority = (
      params.requestedPriority !== undefined
        ? params.requestedPriority
        : (route?.defaultPriority ?? workspace.linearDefaultPriority)
    ) as 0 | 1 | 2 | 3 | 4;

    const baseLabels = route?.defaultLabels ?? [];
    const channelLabel =
      channelType === 'slack_connect'
        ? 'slack-connect'
        : channelType === 'private'
          ? 'private-slack'
          : 'slack';

    const labels = Array.from(new Set([channelLabel, ...baseLabels, ...(params.extraLabels ?? [])]));

    return { linearTeamId, priority, labels, channelType };
  }

  /**
   * Source (a): Slack Slash Command `/ask` -> creates structured Linear Issue and posts confirmation thread.
   */
  async handleSlackSlashCommand(
    workspace: WorkspaceRecord,
    input: SlackSlashCommandInput,
  ): Promise<{ ticket: TicketMapping; responseText: string }> {
    const cleanText = input.text.trim();
    if (!cleanText) {
      throw new IntakeValidationError(
        'Usage: /ask [urgent|high|bug] <describe your request or issue>',
        'EMPTY_COMMAND_TEXT',
      );
    }

    // Reserve quota check atomically
    this.assertMonthlyQuota(workspace);

    const parsed = parseCommandModifiers(cleanText, workspace.linearDefaultPriority);
    const route = this.resolveRouting(workspace, {
      channelId: input.channelId,
      incomingTeamId: input.teamId,
      source: 'slack_command',
      requestedPriority: parsed.priority,
      extraLabels: parsed.extraLabels,
    });

    const description = [
      cleanText,
      '',
      '---',
      `**Source:** Slack \`/ask\` (${route.channelType})`,
      `**Requester:** ${input.userName} (<@${input.userId}>)`,
      `**Slack Channel:** \`${input.channelId}\`${input.channelName ? ` (#${input.channelName})` : ''}`,
    ].join('\n');

    const linearIssue = await this.linearClient.createIssue({
      apiKey: workspace.linearApiKey,
      teamId: route.linearTeamId,
      title: parsed.title,
      description,
      priority: route.priority,
      labelNames: route.labels,
    });

    const confirmationText = `[AskBridge] Created Linear issue *${linearIssue.identifier}*: ${linearIssue.title} (${linearIssue.url}) — reply in this thread to sync with Linear.`;
    const posted = await this.slackClient.postMessage({
      botToken: workspace.slackBotToken,
      channel: input.channelId,
      text: confirmationText,
    });

    const ticket = this.db.withImmediateTransaction(() => {
      this.assertMonthlyQuota(workspace);
      const created = this.db.createTicketMapping({
        workspaceId: workspace.id,
        source: 'slack_command',
        channelType: route.channelType,
        slackTeamId: input.teamId,
        slackChannelId: input.channelId,
        slackThreadTs: posted.ts,
        linearIssueId: linearIssue.id,
        linearIdentifier: linearIssue.identifier,
        linearTeamId: route.linearTeamId,
        linearUrl: linearIssue.url,
        title: parsed.title,
        description: cleanText,
        status: linearIssue.stateName,
        statusType: linearIssue.stateType,
        priority: route.priority,
        labels: route.labels,
        requesterName: input.userName,
        requesterEmail: null,
        requesterSlackUserId: input.userId,
        slaFirstResponseMinutes: workspace.slaFirstResponseMinutes,
        slaResolutionMinutes: workspace.slaResolutionMinutes,
      });

      // Record bot confirmation message so it can NEVER echo back to Linear
      this.db.recordSyncedMessage({
        workspaceId: workspace.id,
        ticketId: created.id,
        syncOrigin: 'askbridge_system',
        direction: 'system_notice',
        externalMessageId: posted.ts,
        mirroredExternalId: linearIssue.id,
        contentHash: computeSyncContentHash(created.id, confirmationText),
        authorName: 'AskBridge',
        bodyPreview: confirmationText,
      });

      return created;
    });

    return {
      ticket,
      responseText: `Created Linear issue ${ticket.linearIdentifier}: ${ticket.title} (${ticket.linearUrl ?? ''})`,
    };
  }

  /**
   * Source (b): Slack Emoji Reaction (`:ticket:` / `:sos:` / custom) on Public, Private & Slack Connect threads.
   */
  async handleSlackReactionAdded(
    workspace: WorkspaceRecord,
    input: SlackReactionIntakeInput,
  ): Promise<{ created: boolean; ticket: TicketMapping | null; reason?: string }> {
    const normalizedEmoji = normalizeEmojiName(input.reaction);
    const allowedEmojis = workspace.triggerEmojis.map(normalizeEmojiName);
    if (!allowedEmojis.includes(normalizedEmoji)) {
      return { created: false, ticket: null, reason: 'emoji_not_configured' };
    }

    const deliveryKey =
      input.eventId ?? `reaction:${input.channelId}:${input.messageTs}:${normalizedEmoji}`;

    // Idempotent check before calling Slack/Linear APIs
    const existingCheck = this.db.withImmediateTransaction(() => {
      const existingByTs = this.db.getTicketBySlackThread(
        workspace.id,
        input.channelId,
        input.messageTs,
      );
      if (existingByTs) {
        return { existing: existingByTs, duplicateDelivery: false };
      }
      const isNew = this.db.recordWebhookDeliveryIfNew(workspace.id, 'slack_reaction', deliveryKey);
      return { existing: null, duplicateDelivery: !isNew };
    });

    if (existingCheck.existing) {
      return { created: false, ticket: existingCheck.existing, reason: 'already_mapped' };
    }
    if (existingCheck.duplicateDelivery) {
      return { created: false, ticket: null, reason: 'duplicate_delivery' };
    }

    const snapshot = await this.slackClient.getThreadMessage({
      botToken: workspace.slackBotToken,
      channel: input.channelId,
      messageTs: input.messageTs,
    });

    if (!snapshot || !snapshot.text.trim()) {
      return { created: false, ticket: null, reason: 'source_message_not_found' };
    }

    // Re-check mapping against canonical threadTs (user may have reacted to a reply inside an already-mapped thread)
    const canonicalExisting = this.db.getTicketBySlackThread(
      workspace.id,
      input.channelId,
      snapshot.threadTs,
    );
    if (canonicalExisting) {
      return { created: false, ticket: canonicalExisting, reason: 'thread_already_mapped' };
    }

    this.assertMonthlyQuota(workspace);

    const priorityOverride = normalizedEmoji === 'sos' ? 1 : undefined;
    const route = this.resolveRouting(workspace, {
      channelId: input.channelId,
      incomingTeamId: snapshot.teamId ?? input.teamId,
      source: 'slack_reaction',
      requestedPriority: priorityOverride,
      extraLabels: [normalizedEmoji === 'sos' ? 'urgent' : 'triage'],
    });

    const firstLine = snapshot.text.trim().split('\n')[0] ?? snapshot.text.trim();
    const title = firstLine.slice(0, 180) || 'Slack thread escalated to Linear';
    const description = [
      snapshot.text.trim(),
      '',
      '---',
      `**Source:** Slack reaction \`:${normalizedEmoji}:\` (${route.channelType})`,
      `**Requester:** ${snapshot.userName} (<@${snapshot.userId}>)`,
      `**Slack Channel:** \`${input.channelId}\` · Thread \`${snapshot.threadTs}\``,
    ].join('\n');

    const linearIssue = await this.linearClient.createIssue({
      apiKey: workspace.linearApiKey,
      teamId: route.linearTeamId,
      title,
      description,
      priority: route.priority,
      labelNames: route.labels,
    });

    const confirmationText = `[AskBridge] Tracked in Linear as *${linearIssue.identifier}* (${linearIssue.url}). Replies in this thread will sync 2-way with Linear.`;
    const posted = await this.slackClient.postMessage({
      botToken: workspace.slackBotToken,
      channel: input.channelId,
      threadTs: snapshot.threadTs,
      text: confirmationText,
    });

    const ticket = this.db.withImmediateTransaction(() => {
      // Double-check race condition on thread mapping and quota inside BEGIN IMMEDIATE
      const raced = this.db.getTicketBySlackThread(workspace.id, input.channelId, snapshot.threadTs);
      if (raced) return raced;
      this.assertMonthlyQuota(workspace);

      const created = this.db.createTicketMapping({
        workspaceId: workspace.id,
        source: 'slack_reaction',
        channelType: route.channelType,
        slackTeamId: snapshot.teamId ?? input.teamId,
        slackChannelId: input.channelId,
        slackThreadTs: snapshot.threadTs,
        linearIssueId: linearIssue.id,
        linearIdentifier: linearIssue.identifier,
        linearTeamId: route.linearTeamId,
        linearUrl: linearIssue.url,
        title,
        description: snapshot.text.trim(),
        status: linearIssue.stateName,
        statusType: linearIssue.stateType,
        priority: route.priority,
        labels: route.labels,
        requesterName: snapshot.userName,
        requesterEmail: null,
        requesterSlackUserId: snapshot.userId,
        slaFirstResponseMinutes: workspace.slaFirstResponseMinutes,
        slaResolutionMinutes: workspace.slaResolutionMinutes,
      });

      // Register both root message ts and bot confirmation ts to guarantee zero echo!
      this.db.registerExternalMessageHash({
        workspaceId: workspace.id,
        ticketId: created.id,
        syncOrigin: 'slack',
        externalId: snapshot.threadTs,
        contentHash: computeSyncContentHash(created.id, snapshot.text),
      });

      this.db.recordSyncedMessage({
        workspaceId: workspace.id,
        ticketId: created.id,
        syncOrigin: 'askbridge_system',
        direction: 'system_notice',
        externalMessageId: posted.ts,
        mirroredExternalId: linearIssue.id,
        contentHash: computeSyncContentHash(created.id, confirmationText),
        authorName: 'AskBridge',
        bodyPreview: confirmationText,
      });

      return created;
    });

    return { created: true, ticket };
  }

  /**
   * Source (c): Embeddable Zero-Auth Web Intake Form (with honeypot, payload validation & quota enforcement).
   */
  async handleWebFormSubmission(
    workspace: WorkspaceRecord,
    input: WebFormIntakeInput,
  ): Promise<TicketMapping> {
    if (!workspace.webFormEnabled) {
      throw new IntakeValidationError('Web intake form is disabled for this workspace', 'FORM_DISABLED', 403);
    }

    // Honeypot anti-bot field MUST remain empty
    if (input.honeypot && input.honeypot.trim().length > 0) {
      throw new IntakeValidationError('Submission rejected by spam protection', 'HONEYPOT_TRIGGERED', 400);
    }

    const title = (input.title ?? '').trim();
    const description = (input.description ?? '').trim();
    const requesterName = (input.requesterName ?? '').trim();
    const requesterEmail = (input.requesterEmail ?? '').trim().toLowerCase();

    if (title.length < 3 || title.length > 200) {
      throw new IntakeValidationError('Title must be between 3 and 200 characters', 'INVALID_TITLE', 400);
    }
    if (description.length < 5 || description.length > 10_000) {
      throw new IntakeValidationError(
        'Description must be between 5 and 10,000 characters',
        'INVALID_DESCRIPTION',
        400,
      );
    }
    if (requesterName.length < 1 || requesterName.length > 120) {
      throw new IntakeValidationError('Requester name must be between 1 and 120 characters', 'INVALID_NAME', 400);
    }
    if (
      requesterEmail.length > 254 ||
      !/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(requesterEmail)
    ) {
      throw new IntakeValidationError('Valid requester email is required', 'INVALID_EMAIL', 400);
    }

    this.assertMonthlyQuota(workspace);

    const extraLabels: string[] = [];
    if (input.category && /^[a-z0-9_-]{1,32}$/i.test(input.category.trim())) {
      extraLabels.push(input.category.trim().toLowerCase());
    }

    const route = this.resolveRouting(workspace, {
      source: 'web_form',
      requestedPriority: input.priority,
      extraLabels,
    });

    const formattedDescription = [
      description,
      '',
      '---',
      '**Source:** AskBridge Public Web Intake Form',
      `**Requester:** ${requesterName} (${requesterEmail})`,
    ].join('\n');

    const linearIssue = await this.linearClient.createIssue({
      apiKey: workspace.linearApiKey,
      teamId: route.linearTeamId,
      title,
      description: formattedDescription,
      priority: route.priority,
      labelNames: route.labels,
    });

    // Optional triage notification in Slack channel so engineers can reply right from Slack
    let slackChannelId: string | null = null;
    let slackThreadTs: string | null = null;
    let postedNoticeText: string | null = null;
    if (workspace.triageChannelId && workspace.slackBotToken) {
      postedNoticeText = `[AskBridge] New Web Form ticket *${linearIssue.identifier}*: ${title} — submitted by ${requesterName} (${requesterEmail})`;
      try {
        const posted = await this.slackClient.postMessage({
          botToken: workspace.slackBotToken,
          channel: workspace.triageChannelId,
          text: postedNoticeText,
        });
        slackChannelId = workspace.triageChannelId;
        slackThreadTs = posted.ts;
      } catch {
        // Do not fail public web form submission if Slack notification fails
      }
    }

    return this.db.withImmediateTransaction(() => {
      this.assertMonthlyQuota(workspace);
      const created = this.db.createTicketMapping({
        workspaceId: workspace.id,
        source: 'web_form',
        channelType: 'web',
        slackTeamId: slackChannelId ? workspace.slackTeamId : null,
        slackChannelId,
        slackThreadTs,
        linearIssueId: linearIssue.id,
        linearIdentifier: linearIssue.identifier,
        linearTeamId: route.linearTeamId,
        linearUrl: linearIssue.url,
        title,
        description,
        status: linearIssue.stateName,
        statusType: linearIssue.stateType,
        priority: route.priority,
        labels: route.labels,
        requesterName,
        requesterEmail,
        requesterSlackUserId: null,
        slaFirstResponseMinutes: workspace.slaFirstResponseMinutes,
        slaResolutionMinutes: workspace.slaResolutionMinutes,
      });

      if (slackThreadTs && postedNoticeText) {
        this.db.recordSyncedMessage({
          workspaceId: workspace.id,
          ticketId: created.id,
          syncOrigin: 'askbridge_system',
          direction: 'system_notice',
          externalMessageId: slackThreadTs,
          mirroredExternalId: linearIssue.id,
          contentHash: computeSyncContentHash(created.id, postedNoticeText),
          authorName: 'AskBridge',
          bodyPreview: postedNoticeText,
        });
      }

      return created;
    });
  }

  private assertMonthlyQuota(workspace: WorkspaceRecord): void {
    const used = this.db.countMonthlyTickets(workspace.id);
    if (!isWithinMonthlyTicketQuota(workspace, used)) {
      throw new QuotaExceededError(workspace.plan, used);
    }
  }
}
