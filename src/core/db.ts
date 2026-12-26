import { createHash, randomUUID, timingSafeEqual } from 'node:crypto';
import { mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import type {
  BillingStatus,
  ChannelRouteRule,
  ChannelType,
  LinearStateType,
  PlanTier,
  PublicWorkspaceView,
  SlaAlertRecord,
  SyncDirection,
  SyncedMessageRecord,
  SyncOrigin,
  TicketMapping,
  TicketSource,
  WorkspaceRecord,
} from '../types/domain.js';
import { getPlanDefinition } from '../billing/polar.js';

export function hashApiKey(apiKey: string): string {
  return createHash('sha256').update(apiKey, 'utf8').digest('hex');
}

export interface CreateWorkspaceInput {
  id?: string;
  slug: string;
  name: string;
  apiKey: string;
  plan?: PlanTier;
  billingStatus?: BillingStatus;
  slackTeamId: string;
  allowedSlackTeamIds?: string[];
  slackBotToken: string;
  slackSigningSecret: string;
  slackBotUserId?: string | null;
  triageChannelId?: string | null;
  linearApiKey: string;
  linearWebhookSecret: string;
  linearDefaultTeamId: string;
  linearDefaultPriority?: 0 | 1 | 2 | 3 | 4;
  triggerEmojis?: string[];
  channelRoutes?: ChannelRouteRule[];
  filterInternalNotes?: boolean;
  internalNoteMarkers?: string[];
  slaFirstResponseMinutes?: number;
  slaResolutionMinutes?: number;
  webFormEnabled?: boolean;
  webFormTitle?: string;
  webFormBrandColor?: string;
  customDomain?: string | null;
}

export interface SafeWorkspaceUpdatePatch {
  name?: string;
  triageChannelId?: string | null;
  linearDefaultTeamId?: string;
  linearDefaultPriority?: 0 | 1 | 2 | 3 | 4;
  triggerEmojis?: string[];
  channelRoutes?: ChannelRouteRule[];
  allowedSlackTeamIds?: string[];
  filterInternalNotes?: boolean;
  internalNoteMarkers?: string[];
  slaFirstResponseMinutes?: number;
  slaResolutionMinutes?: number;
  webFormEnabled?: boolean;
  webFormTitle?: string;
  webFormBrandColor?: string;
  customDomain?: string | null;
}

export interface CreateTicketInput {
  workspaceId: string;
  source: TicketSource;
  channelType: ChannelType;
  slackTeamId: string | null;
  slackChannelId: string | null;
  slackThreadTs: string | null;
  linearIssueId: string;
  linearIdentifier: string;
  linearTeamId: string;
  linearUrl: string | null;
  title: string;
  description: string;
  status: string;
  statusType: LinearStateType;
  priority: 0 | 1 | 2 | 3 | 4;
  labels: string[];
  requesterName: string;
  requesterEmail: string | null;
  requesterSlackUserId: string | null;
  slaFirstResponseMinutes: number;
  slaResolutionMinutes: number;
  nowIso?: string;
}

interface RawRow {
  [key: string]: unknown;
}

function parseJsonArray<T>(raw: unknown, fallback: T[]): T[] {
  if (typeof raw !== 'string') return fallback;
  try {
    const parsed: unknown = JSON.parse(raw);
    return Array.isArray(parsed) ? (parsed as T[]) : fallback;
  } catch {
    return fallback;
  }
}

export class AskBridgeDb {
  readonly db: DatabaseSync;
  readonly journalMode: string;
  private inTransaction = false;

  constructor(databasePath: string) {
    if (databasePath !== ':memory:') {
      mkdirSync(dirname(databasePath), { recursive: true });
    }
    this.db = new DatabaseSync(databasePath);
    const modeRow = this.db.prepare('PRAGMA journal_mode = WAL').get() as { journal_mode?: string } | undefined;
    this.journalMode = modeRow?.journal_mode ?? 'unknown';
    this.db.exec('PRAGMA foreign_keys = ON;');
    this.db.exec('PRAGMA busy_timeout = 5000;');
    this.db.exec('PRAGMA synchronous = NORMAL;');
    this.initSchema();
  }

  close(): void {
    this.db.close();
  }

  /**
   * Executes a synchronous critical section inside SQLite `BEGIN IMMEDIATE` transaction
   * to serialize concurrent writes, anti-echo hash checks, and quota enforcement.
   */
  withImmediateTransaction<T>(fn: () => T): T {
    if (this.inTransaction) {
      return fn();
    }
    this.db.exec('BEGIN IMMEDIATE');
    this.inTransaction = true;
    try {
      const result = fn();
      this.db.exec('COMMIT');
      return result;
    } catch (err) {
      try {
        this.db.exec('ROLLBACK');
      } catch {
        // Ignore rollback failure if connection closed
      }
      throw err;
    } finally {
      this.inTransaction = false;
    }
  }

  private initSchema(): void {
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS workspaces (
        id TEXT PRIMARY KEY,
        slug TEXT NOT NULL UNIQUE,
        name TEXT NOT NULL,
        plan TEXT NOT NULL DEFAULT 'free',
        billing_status TEXT NOT NULL DEFAULT 'active',
        polar_subscription_id TEXT,
        polar_customer_id TEXT,
        api_key_hash TEXT NOT NULL UNIQUE,
        slack_team_id TEXT NOT NULL,
        allowed_slack_team_ids TEXT NOT NULL DEFAULT '[]',
        slack_bot_token TEXT NOT NULL DEFAULT '',
        slack_signing_secret TEXT NOT NULL DEFAULT '',
        slack_bot_user_id TEXT,
        triage_channel_id TEXT,
        linear_api_key TEXT NOT NULL DEFAULT '',
        linear_webhook_secret TEXT NOT NULL DEFAULT '',
        linear_default_team_id TEXT NOT NULL DEFAULT '',
        linear_default_priority INTEGER NOT NULL DEFAULT 3,
        trigger_emojis TEXT NOT NULL DEFAULT '["ticket","sos"]',
        channel_routes TEXT NOT NULL DEFAULT '[]',
        filter_internal_notes INTEGER NOT NULL DEFAULT 1,
        internal_note_markers TEXT NOT NULL DEFAULT '["[internal]","[private]","🔒","/internal"]',
        sla_first_response_minutes INTEGER NOT NULL DEFAULT 60,
        sla_resolution_minutes INTEGER NOT NULL DEFAULT 1440,
        web_form_enabled INTEGER NOT NULL DEFAULT 1,
        web_form_title TEXT NOT NULL DEFAULT 'Submit a Support Request',
        web_form_brand_color TEXT NOT NULL DEFAULT '#4F46E5',
        custom_domain TEXT,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_workspaces_slack_team ON workspaces(slack_team_id);

      CREATE TABLE IF NOT EXISTS ticket_mappings (
        id TEXT PRIMARY KEY,
        workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
        source TEXT NOT NULL,
        channel_type TEXT NOT NULL,
        slack_team_id TEXT,
        slack_channel_id TEXT,
        slack_thread_ts TEXT,
        linear_issue_id TEXT NOT NULL,
        linear_identifier TEXT NOT NULL,
        linear_team_id TEXT NOT NULL,
        linear_url TEXT,
        title TEXT NOT NULL,
        description TEXT NOT NULL DEFAULT '',
        status TEXT NOT NULL DEFAULT 'Triage',
        status_type TEXT NOT NULL DEFAULT 'triage',
        priority INTEGER NOT NULL DEFAULT 3,
        labels TEXT NOT NULL DEFAULT '[]',
        requester_name TEXT NOT NULL,
        requester_email TEXT,
        requester_slack_user_id TEXT,
        assignee_name TEXT,
        created_at TEXT NOT NULL,
        first_response_at TEXT,
        resolved_at TEXT,
        sla_first_response_due_at TEXT NOT NULL,
        sla_resolution_due_at TEXT NOT NULL,
        sla_first_response_breached INTEGER NOT NULL DEFAULT 0,
        sla_resolution_breached INTEGER NOT NULL DEFAULT 0,
        sla_alert_sent_at TEXT,
        updated_at TEXT NOT NULL,
        UNIQUE(workspace_id, linear_issue_id)
      );

      CREATE UNIQUE INDEX IF NOT EXISTS idx_ticket_slack_thread_unique
        ON ticket_mappings(workspace_id, slack_channel_id, slack_thread_ts)
        WHERE slack_channel_id IS NOT NULL AND slack_thread_ts IS NOT NULL;

      CREATE INDEX IF NOT EXISTS idx_ticket_workspace_created
        ON ticket_mappings(workspace_id, created_at DESC);

      CREATE TABLE IF NOT EXISTS synced_messages (
        id TEXT PRIMARY KEY,
        workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
        ticket_id TEXT NOT NULL REFERENCES ticket_mappings(id) ON DELETE CASCADE,
        sync_origin TEXT NOT NULL,
        direction TEXT NOT NULL,
        external_message_id TEXT NOT NULL,
        mirrored_external_id TEXT,
        content_hash TEXT NOT NULL,
        author_name TEXT NOT NULL,
        body_preview TEXT NOT NULL DEFAULT '',
        is_internal INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL
      );

      CREATE INDEX IF NOT EXISTS idx_synced_messages_ticket
        ON synced_messages(workspace_id, ticket_id, created_at ASC);

      CREATE TABLE IF NOT EXISTS external_message_hashes (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
        ticket_id TEXT NOT NULL REFERENCES ticket_mappings(id) ON DELETE CASCADE,
        sync_origin TEXT NOT NULL,
        external_id TEXT NOT NULL,
        content_hash TEXT NOT NULL,
        created_at TEXT NOT NULL,
        UNIQUE(workspace_id, ticket_id, external_id)
      );

      CREATE INDEX IF NOT EXISTS idx_ext_hashes_lookup_id
        ON external_message_hashes(workspace_id, ticket_id, external_id);

      CREATE INDEX IF NOT EXISTS idx_ext_hashes_lookup_hash
        ON external_message_hashes(workspace_id, ticket_id, content_hash, sync_origin);

      CREATE TABLE IF NOT EXISTS webhook_deliveries (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        workspace_id TEXT NOT NULL,
        provider TEXT NOT NULL,
        delivery_key TEXT NOT NULL,
        received_at TEXT NOT NULL,
        UNIQUE(workspace_id, provider, delivery_key)
      );

      CREATE TABLE IF NOT EXISTS sla_alerts (
        id TEXT PRIMARY KEY,
        workspace_id TEXT NOT NULL REFERENCES workspaces(id) ON DELETE CASCADE,
        ticket_id TEXT NOT NULL REFERENCES ticket_mappings(id) ON DELETE CASCADE,
        breach_type TEXT NOT NULL,
        notified_channel_id TEXT,
        message_ts TEXT,
        created_at TEXT NOT NULL,
        UNIQUE(workspace_id, ticket_id, breach_type)
      );

      CREATE TABLE IF NOT EXISTS billing_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        delivery_id TEXT NOT NULL UNIQUE,
        workspace_id TEXT,
        event_type TEXT NOT NULL,
        plan_after TEXT,
        received_at TEXT NOT NULL
      );
    `);
  }

  // ==================== WORKSPACE OPERATIONS ====================

  createWorkspace(input: CreateWorkspaceInput): WorkspaceRecord {
    const now = new Date().toISOString();
    const id = input.id ?? `ws_${randomUUID().replace(/-/g, '').slice(0, 16)}`;
    const slug = input.slug.trim().toLowerCase();
    const apiKeyHash = hashApiKey(input.apiKey);

    this.db
      .prepare(
        `INSERT INTO workspaces (
          id, slug, name, plan, billing_status, polar_subscription_id, polar_customer_id,
          api_key_hash, slack_team_id, allowed_slack_team_ids, slack_bot_token,
          slack_signing_secret, slack_bot_user_id, triage_channel_id,
          linear_api_key, linear_webhook_secret, linear_default_team_id, linear_default_priority,
          trigger_emojis, channel_routes, filter_internal_notes, internal_note_markers,
          sla_first_response_minutes, sla_resolution_minutes,
          web_form_enabled, web_form_title, web_form_brand_color, custom_domain,
          created_at, updated_at
        ) VALUES (
          ?, ?, ?, ?, ?, NULL, NULL,
          ?, ?, ?, ?,
          ?, ?, ?,
          ?, ?, ?, ?,
          ?, ?, ?, ?,
          ?, ?,
          ?, ?, ?, ?,
          ?, ?
        )`,
      )
      .run(
        id,
        slug,
        input.name.trim(),
        input.plan ?? 'free',
        input.billingStatus ?? 'active',
        apiKeyHash,
        input.slackTeamId.trim(),
        JSON.stringify(input.allowedSlackTeamIds ?? []),
        input.slackBotToken,
        input.slackSigningSecret,
        input.slackBotUserId ?? null,
        input.triageChannelId ?? null,
        input.linearApiKey,
        input.linearWebhookSecret,
        input.linearDefaultTeamId,
        input.linearDefaultPriority ?? 3,
        JSON.stringify(input.triggerEmojis ?? ['ticket', 'sos']),
        JSON.stringify(input.channelRoutes ?? []),
        input.filterInternalNotes === false ? 0 : 1,
        JSON.stringify(input.internalNoteMarkers ?? ['[internal]', '[private]', '🔒', '/internal']),
        input.slaFirstResponseMinutes ?? 60,
        input.slaResolutionMinutes ?? 1440,
        input.webFormEnabled === false ? 0 : 1,
        input.webFormTitle ?? `${input.name.trim()} Support`,
        input.webFormBrandColor ?? '#4F46E5',
        input.customDomain ?? null,
        now,
        now,
      );

    return this.getWorkspaceById(id)!;
  }

  getWorkspaceById(id: string): WorkspaceRecord | null {
    const row = this.db.prepare('SELECT * FROM workspaces WHERE id = ?').get(id) as RawRow | undefined;
    return row ? this.mapWorkspaceRow(row) : null;
  }

  getWorkspaceBySlug(slug: string): WorkspaceRecord | null {
    const row = this.db
      .prepare('SELECT * FROM workspaces WHERE slug = ?')
      .get(slug.trim().toLowerCase()) as RawRow | undefined;
    return row ? this.mapWorkspaceRow(row) : null;
  }

  authenticateWorkspaceByApiKey(rawApiKey: string): WorkspaceRecord | null {
    if (!rawApiKey || rawApiKey.trim().length === 0) return null;
    const candidateHash = hashApiKey(rawApiKey.trim());
    const row = this.db
      .prepare('SELECT * FROM workspaces WHERE api_key_hash = ?')
      .get(candidateHash) as RawRow | undefined;
    if (!row) return null;

    // Constant-time re-verification on hash bytes
    const storedHash = String(row['api_key_hash'] ?? '');
    const a = Buffer.from(candidateHash, 'utf8');
    const b = Buffer.from(storedHash, 'utf8');
    if (a.length !== b.length || !timingSafeEqual(a, b)) {
      return null;
    }
    return this.mapWorkspaceRow(row);
  }

  findWorkspaceBySlackTeamId(teamId: string): WorkspaceRecord | null {
    const trimmed = teamId.trim();
    const direct = this.db
      .prepare('SELECT * FROM workspaces WHERE slack_team_id = ?')
      .get(trimmed) as RawRow | undefined;
    if (direct) return this.mapWorkspaceRow(direct);

    // Fallback: match Slack Connect allowed partner team IDs
    const all = this.db.prepare('SELECT * FROM workspaces').all() as RawRow[];
    for (const row of all) {
      const ws = this.mapWorkspaceRow(row);
      if (ws.allowedSlackTeamIds.includes(trimmed)) {
        return ws;
      }
    }
    return null;
  }

  findWorkspaceByLinearIssueId(linearIssueId: string): WorkspaceRecord | null {
    const row = this.db
      .prepare(
        `SELECT w.* FROM workspaces w
         INNER JOIN ticket_mappings t ON t.workspace_id = w.id
         WHERE t.linear_issue_id = ?
         LIMIT 1`,
      )
      .get(linearIssueId) as RawRow | undefined;
    return row ? this.mapWorkspaceRow(row) : null;
  }

  listAllWorkspaces(): WorkspaceRecord[] {
    const rows = this.db.prepare('SELECT * FROM workspaces ORDER BY created_at ASC').all() as RawRow[];
    return rows.map((r) => this.mapWorkspaceRow(r));
  }

  /**
   * Updates ONLY safe, whitelisted workspace configuration fields.
   * Never mutates `plan`, `billing_status`, `polar_*`, or `api_key_hash`.
   */
  updateWorkspaceSafeConfig(workspaceId: string, patch: SafeWorkspaceUpdatePatch): WorkspaceRecord | null {
    const existing = this.getWorkspaceById(workspaceId);
    if (!existing) return null;

    const now = new Date().toISOString();
    this.db
      .prepare(
        `UPDATE workspaces SET
          name = ?,
          triage_channel_id = ?,
          linear_default_team_id = ?,
          linear_default_priority = ?,
          trigger_emojis = ?,
          channel_routes = ?,
          allowed_slack_team_ids = ?,
          filter_internal_notes = ?,
          internal_note_markers = ?,
          sla_first_response_minutes = ?,
          sla_resolution_minutes = ?,
          web_form_enabled = ?,
          web_form_title = ?,
          web_form_brand_color = ?,
          custom_domain = ?,
          updated_at = ?
        WHERE id = ?`,
      )
      .run(
        patch.name ?? existing.name,
        patch.triageChannelId !== undefined ? patch.triageChannelId : existing.triageChannelId,
        patch.linearDefaultTeamId ?? existing.linearDefaultTeamId,
        patch.linearDefaultPriority ?? existing.linearDefaultPriority,
        JSON.stringify(patch.triggerEmojis ?? existing.triggerEmojis),
        JSON.stringify(patch.channelRoutes ?? existing.channelRoutes),
        JSON.stringify(patch.allowedSlackTeamIds ?? existing.allowedSlackTeamIds),
        (patch.filterInternalNotes ?? existing.filterInternalNotes) ? 1 : 0,
        JSON.stringify(patch.internalNoteMarkers ?? existing.internalNoteMarkers),
        patch.slaFirstResponseMinutes ?? existing.slaFirstResponseMinutes,
        patch.slaResolutionMinutes ?? existing.slaResolutionMinutes,
        (patch.webFormEnabled ?? existing.webFormEnabled) ? 1 : 0,
        patch.webFormTitle ?? existing.webFormTitle,
        patch.webFormBrandColor ?? existing.webFormBrandColor,
        patch.customDomain !== undefined ? patch.customDomain : existing.customDomain,
        now,
        workspaceId,
      );

    return this.getWorkspaceById(workspaceId);
  }

  /**
   * Privileged billing-only mutation invoked exclusively by verified Polar.sh/Paddle webhooks.
   */
  applyVerifiedBillingPlanUpdate(params: {
    workspaceId: string;
    plan: PlanTier;
    billingStatus: BillingStatus;
    polarSubscriptionId: string | null;
    polarCustomerId: string | null;
    deliveryId: string;
    eventType: string;
  }): { applied: boolean; workspace: WorkspaceRecord | null } {
    return this.withImmediateTransaction(() => {
      const existingEvent = this.db
        .prepare('SELECT id FROM billing_events WHERE delivery_id = ?')
        .get(params.deliveryId);
      if (existingEvent) {
        return { applied: false, workspace: this.getWorkspaceById(params.workspaceId) };
      }

      const now = new Date().toISOString();
      this.db
        .prepare(
          `INSERT INTO billing_events (delivery_id, workspace_id, event_type, plan_after, received_at)
           VALUES (?, ?, ?, ?, ?)`,
        )
        .run(params.deliveryId, params.workspaceId, params.eventType, params.plan, now);

      this.db
        .prepare(
          `UPDATE workspaces SET
            plan = ?,
            billing_status = ?,
            polar_subscription_id = ?,
            polar_customer_id = ?,
            updated_at = ?
          WHERE id = ?`,
        )
        .run(
          params.plan,
          params.billingStatus,
          params.polarSubscriptionId,
          params.polarCustomerId,
          now,
          params.workspaceId,
        );

      return { applied: true, workspace: this.getWorkspaceById(params.workspaceId) };
    });
  }

  toPublicWorkspaceView(ws: WorkspaceRecord): PublicWorkspaceView {
    const planDef = getPlanDefinition(ws.plan);
    const monthlyTicketsUsed = this.countMonthlyTickets(ws.id);
    return {
      id: ws.id,
      slug: ws.slug,
      name: ws.name,
      plan: ws.plan,
      billingStatus: ws.billingStatus,
      slackTeamId: ws.slackTeamId,
      allowedSlackTeamIds: ws.allowedSlackTeamIds,
      slackBotUserId: ws.slackBotUserId,
      triageChannelId: ws.triageChannelId,
      linearDefaultTeamId: ws.linearDefaultTeamId,
      linearDefaultPriority: ws.linearDefaultPriority,
      triggerEmojis: ws.triggerEmojis,
      channelRoutes: ws.channelRoutes,
      filterInternalNotes: ws.filterInternalNotes,
      internalNoteMarkers: ws.internalNoteMarkers,
      slaFirstResponseMinutes: ws.slaFirstResponseMinutes,
      slaResolutionMinutes: ws.slaResolutionMinutes,
      webFormEnabled: ws.webFormEnabled,
      webFormTitle: ws.webFormTitle,
      webFormBrandColor: ws.webFormBrandColor,
      customDomain: ws.customDomain,
      hasSlackBotToken: ws.slackBotToken.length > 0,
      hasLinearApiKey: ws.linearApiKey.length > 0,
      monthlyTicketsUsed,
      monthlyTicketLimit: planDef.monthlyTicketLimit,
      createdAt: ws.createdAt,
      updatedAt: ws.updatedAt,
    };
  }

  // ==================== TICKET MAPPING OPERATIONS (STRICTLY SCOPED BY WORKSPACE_ID) ====================

  countMonthlyTickets(workspaceId: string, now = new Date()): number {
    const monthPrefix = `${now.toISOString().slice(0, 7)}-01T00:00:00.000Z`;
    const row = this.db
      .prepare('SELECT COUNT(*) AS cnt FROM ticket_mappings WHERE workspace_id = ? AND created_at >= ?')
      .get(workspaceId, monthPrefix) as { cnt?: number } | undefined;
    return Number(row?.cnt ?? 0);
  }

  createTicketMapping(input: CreateTicketInput): TicketMapping {
    const id = `tkt_${randomUUID().replace(/-/g, '').slice(0, 16)}`;
    const nowDate = input.nowIso ? new Date(input.nowIso) : new Date();
    const nowIso = nowDate.toISOString();
    const firstRespDue = new Date(
      nowDate.getTime() + input.slaFirstResponseMinutes * 60_000,
    ).toISOString();
    const resolutionDue = new Date(
      nowDate.getTime() + input.slaResolutionMinutes * 60_000,
    ).toISOString();

    this.db
      .prepare(
        `INSERT INTO ticket_mappings (
          id, workspace_id, source, channel_type, slack_team_id, slack_channel_id, slack_thread_ts,
          linear_issue_id, linear_identifier, linear_team_id, linear_url,
          title, description, status, status_type, priority, labels,
          requester_name, requester_email, requester_slack_user_id, assignee_name,
          created_at, first_response_at, resolved_at,
          sla_first_response_due_at, sla_resolution_due_at,
          sla_first_response_breached, sla_resolution_breached, sla_alert_sent_at, updated_at
        ) VALUES (
          ?, ?, ?, ?, ?, ?, ?,
          ?, ?, ?, ?,
          ?, ?, ?, ?, ?, ?,
          ?, ?, ?, NULL,
          ?, NULL, NULL,
          ?, ?,
          0, 0, NULL, ?
        )`,
      )
      .run(
        id,
        input.workspaceId,
        input.source,
        input.channelType,
        input.slackTeamId,
        input.slackChannelId,
        input.slackThreadTs,
        input.linearIssueId,
        input.linearIdentifier,
        input.linearTeamId,
        input.linearUrl,
        input.title,
        input.description,
        input.status,
        input.statusType,
        input.priority,
        JSON.stringify(input.labels),
        input.requesterName,
        input.requesterEmail,
        input.requesterSlackUserId,
        nowIso,
        firstRespDue,
        resolutionDue,
        nowIso,
      );

    return this.getTicketById(input.workspaceId, id)!;
  }

  getTicketById(workspaceId: string, ticketId: string): TicketMapping | null {
    const row = this.db
      .prepare('SELECT * FROM ticket_mappings WHERE workspace_id = ? AND id = ?')
      .get(workspaceId, ticketId) as RawRow | undefined;
    return row ? this.mapTicketRow(row) : null;
  }

  getTicketBySlackThread(
    workspaceId: string,
    slackChannelId: string,
    slackThreadTs: string,
  ): TicketMapping | null {
    const row = this.db
      .prepare(
        `SELECT * FROM ticket_mappings
         WHERE workspace_id = ? AND slack_channel_id = ? AND slack_thread_ts = ?`,
      )
      .get(workspaceId, slackChannelId, slackThreadTs) as RawRow | undefined;
    return row ? this.mapTicketRow(row) : null;
  }

  getTicketByLinearIssueId(workspaceId: string, linearIssueId: string): TicketMapping | null {
    const row = this.db
      .prepare('SELECT * FROM ticket_mappings WHERE workspace_id = ? AND linear_issue_id = ?')
      .get(workspaceId, linearIssueId) as RawRow | undefined;
    return row ? this.mapTicketRow(row) : null;
  }

  listTickets(
    workspaceId: string,
    filters?: { status?: string; source?: TicketSource; limit?: number },
  ): TicketMapping[] {
    const conditions = ['workspace_id = ?'];
    const params: (string | number)[] = [workspaceId];

    if (filters?.status) {
      conditions.push('LOWER(status) = LOWER(?)');
      params.push(filters.status);
    }
    if (filters?.source) {
      conditions.push('source = ?');
      params.push(filters.source);
    }

    const limit = Math.max(1, Math.min(500, filters?.limit ?? 100));
    params.push(limit);

    const rows = this.db
      .prepare(
        `SELECT * FROM ticket_mappings
         WHERE ${conditions.join(' AND ')}
         ORDER BY created_at DESC
         LIMIT ?`,
      )
      .all(...params) as RawRow[];

    return rows.map((r) => this.mapTicketRow(r));
  }

  deleteTicket(workspaceId: string, ticketId: string): boolean {
    const res = this.db
      .prepare('DELETE FROM ticket_mappings WHERE workspace_id = ? AND id = ?')
      .run(workspaceId, ticketId);
    return Number(res.changes) > 0;
  }

  updateTicketStatus(
    workspaceId: string,
    ticketId: string,
    update: {
      status: string;
      statusType: LinearStateType;
      assigneeName?: string | null;
      firstResponseAt?: string | null;
      resolvedAt?: string | null;
      updatedAt?: string;
    },
  ): TicketMapping | null {
    const existing = this.getTicketById(workspaceId, ticketId);
    if (!existing) return null;

    const now = update.updatedAt ?? new Date().toISOString();
    const firstResponseAt = existing.firstResponseAt ?? update.firstResponseAt ?? null;
    const resolvedAt =
      update.statusType === 'completed' || update.statusType === 'canceled'
        ? (existing.resolvedAt ?? update.resolvedAt ?? now)
        : existing.resolvedAt;

    this.db
      .prepare(
        `UPDATE ticket_mappings SET
          status = ?,
          status_type = ?,
          assignee_name = ?,
          first_response_at = ?,
          resolved_at = ?,
          updated_at = ?
        WHERE workspace_id = ? AND id = ?`,
      )
      .run(
        update.status,
        update.statusType,
        update.assigneeName !== undefined ? update.assigneeName : existing.assigneeName,
        firstResponseAt,
        resolvedAt,
        now,
        workspaceId,
        ticketId,
      );

    return this.getTicketById(workspaceId, ticketId);
  }

  markTicketFirstResponseIfUnset(workspaceId: string, ticketId: string, atIso = new Date().toISOString()): void {
    this.db
      .prepare(
        `UPDATE ticket_mappings
         SET first_response_at = ?, updated_at = ?
         WHERE workspace_id = ? AND id = ? AND first_response_at IS NULL`,
      )
      .run(atIso, atIso, workspaceId, ticketId);
  }

  markTicketSlaBreach(
    workspaceId: string,
    ticketId: string,
    breach: { firstResponse?: boolean; resolution?: boolean; alertedAtIso?: string },
  ): void {
    const existing = this.getTicketById(workspaceId, ticketId);
    if (!existing) return;
    const now = breach.alertedAtIso ?? new Date().toISOString();

    this.db
      .prepare(
        `UPDATE ticket_mappings SET
          sla_first_response_breached = ?,
          sla_resolution_breached = ?,
          sla_alert_sent_at = ?,
          updated_at = ?
        WHERE workspace_id = ? AND id = ?`,
      )
      .run(
        breach.firstResponse || existing.slaFirstResponseBreached ? 1 : 0,
        breach.resolution || existing.slaResolutionBreached ? 1 : 0,
        breach.alertedAtIso ?? existing.slaAlertSentAt,
        now,
        workspaceId,
        ticketId,
      );
  }

  // ==================== ANTI-ECHO & SYNCED MESSAGES ====================

  recordWebhookDeliveryIfNew(workspaceId: string, provider: string, deliveryKey: string): boolean {
    const res = this.db
      .prepare(
        `INSERT OR IGNORE INTO webhook_deliveries (workspace_id, provider, delivery_key, received_at)
         VALUES (?, ?, ?, ?)`,
      )
      .run(workspaceId, provider, deliveryKey, new Date().toISOString());
    return Number(res.changes) > 0;
  }

  hasExternalMessageId(workspaceId: string, ticketId: string, externalId: string): boolean {
    const row = this.db
      .prepare(
        `SELECT 1 AS found FROM external_message_hashes
         WHERE workspace_id = ? AND ticket_id = ? AND external_id = ?
         LIMIT 1`,
      )
      .get(workspaceId, ticketId, externalId);
    return Boolean(row);
  }

  hasEchoContentHash(
    workspaceId: string,
    ticketId: string,
    contentHash: string,
    incomingOrigin: SyncOrigin,
    options?: {
      /** When true, checks only in-flight unmirrored records within the short race window. */
      inFlightOnly?: boolean;
      /** ISO cutoff timestamp; only records created at or after this instant match. */
      sinceIso?: string;
    },
  ): boolean {
    if (options?.inFlightOnly) {
      const sinceIso = options.sinceIso ?? new Date(0).toISOString();
      const row = this.db
        .prepare(
          `SELECT 1 AS found FROM synced_messages
           WHERE workspace_id = ? AND ticket_id = ? AND content_hash = ?
             AND sync_origin != ? AND mirrored_external_id IS NULL
             AND created_at >= ?
           LIMIT 1`,
        )
        .get(workspaceId, ticketId, contentHash, incomingOrigin, sinceIso);
      return Boolean(row);
    }

    if (options?.sinceIso) {
      const row = this.db
        .prepare(
          `SELECT 1 AS found FROM external_message_hashes
           WHERE workspace_id = ? AND ticket_id = ? AND content_hash = ?
             AND sync_origin != ? AND created_at >= ?
           LIMIT 1`,
        )
        .get(workspaceId, ticketId, contentHash, incomingOrigin, options.sinceIso);
      return Boolean(row);
    }

    const row = this.db
      .prepare(
        `SELECT 1 AS found FROM external_message_hashes
         WHERE workspace_id = ? AND ticket_id = ? AND content_hash = ? AND sync_origin != ?
         LIMIT 1`,
      )
      .get(workspaceId, ticketId, contentHash, incomingOrigin);
    return Boolean(row);
  }

  registerExternalMessageHash(params: {
    workspaceId: string;
    ticketId: string;
    syncOrigin: SyncOrigin;
    externalId: string;
    contentHash: string;
  }): void {
    this.db
      .prepare(
        `INSERT OR IGNORE INTO external_message_hashes
         (workspace_id, ticket_id, sync_origin, external_id, content_hash, created_at)
         VALUES (?, ?, ?, ?, ?, ?)`,
      )
      .run(
        params.workspaceId,
        params.ticketId,
        params.syncOrigin,
        params.externalId,
        params.contentHash,
        new Date().toISOString(),
      );
  }

  recordSyncedMessage(params: {
    workspaceId: string;
    ticketId: string;
    syncOrigin: SyncOrigin;
    direction: SyncDirection;
    externalMessageId: string;
    mirroredExternalId?: string | null;
    contentHash: string;
    authorName: string;
    bodyPreview: string;
    isInternal?: boolean;
    createdAt?: string;
  }): SyncedMessageRecord {
    const id = `msg_${randomUUID().replace(/-/g, '').slice(0, 16)}`;
    const now = params.createdAt ?? new Date().toISOString();

    this.db
      .prepare(
        `INSERT INTO synced_messages (
          id, workspace_id, ticket_id, sync_origin, direction,
          external_message_id, mirrored_external_id, content_hash,
          author_name, body_preview, is_internal, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        params.workspaceId,
        params.ticketId,
        params.syncOrigin,
        params.direction,
        params.externalMessageId,
        params.mirroredExternalId ?? null,
        params.contentHash,
        params.authorName,
        params.bodyPreview.slice(0, 500),
        params.isInternal ? 1 : 0,
        now,
      );

    this.registerExternalMessageHash({
      workspaceId: params.workspaceId,
      ticketId: params.ticketId,
      syncOrigin: params.syncOrigin,
      externalId: params.externalMessageId,
      contentHash: params.contentHash,
    });

    if (params.mirroredExternalId) {
      this.registerExternalMessageHash({
        workspaceId: params.workspaceId,
        ticketId: params.ticketId,
        syncOrigin: params.syncOrigin,
        externalId: params.mirroredExternalId,
        contentHash: params.contentHash,
      });
    }

    return {
      id,
      workspaceId: params.workspaceId,
      ticketId: params.ticketId,
      syncOrigin: params.syncOrigin,
      direction: params.direction,
      externalMessageId: params.externalMessageId,
      mirroredExternalId: params.mirroredExternalId ?? null,
      contentHash: params.contentHash,
      authorName: params.authorName,
      bodyPreview: params.bodyPreview.slice(0, 500),
      isInternal: Boolean(params.isInternal),
      createdAt: now,
    };
  }

  attachMirroredExternalId(params: {
    workspaceId: string;
    ticketId: string;
    syncedMessageId: string;
    syncOrigin: SyncOrigin;
    mirroredExternalId: string;
    contentHash: string;
  }): void {
    this.withImmediateTransaction(() => {
      this.db
        .prepare(
          `UPDATE synced_messages SET mirrored_external_id = ?
           WHERE workspace_id = ? AND id = ?`,
        )
        .run(params.mirroredExternalId, params.workspaceId, params.syncedMessageId);

      this.registerExternalMessageHash({
        workspaceId: params.workspaceId,
        ticketId: params.ticketId,
        syncOrigin: params.syncOrigin,
        externalId: params.mirroredExternalId,
        contentHash: params.contentHash,
      });
    });
  }

  listSyncedMessages(workspaceId: string, ticketId: string): SyncedMessageRecord[] {
    const rows = this.db
      .prepare(
        `SELECT * FROM synced_messages
         WHERE workspace_id = ? AND ticket_id = ?
         ORDER BY created_at ASC`,
      )
      .all(workspaceId, ticketId) as RawRow[];

    return rows.map((row) => ({
      id: String(row['id']),
      workspaceId: String(row['workspace_id']),
      ticketId: String(row['ticket_id']),
      syncOrigin: String(row['sync_origin']) as SyncOrigin,
      direction: String(row['direction']) as SyncDirection,
      externalMessageId: String(row['external_message_id']),
      mirroredExternalId: row['mirrored_external_id'] ? String(row['mirrored_external_id']) : null,
      contentHash: String(row['content_hash']),
      authorName: String(row['author_name']),
      bodyPreview: String(row['body_preview'] ?? ''),
      isInternal: Number(row['is_internal']) === 1,
      createdAt: String(row['created_at']),
    }));
  }

  // ==================== SLA ALERTS ====================

  recordSlaAlertIfNew(params: {
    workspaceId: string;
    ticketId: string;
    breachType: 'first_response' | 'resolution';
    notifiedChannelId: string | null;
    messageTs: string | null;
    createdAt?: string;
  }): SlaAlertRecord | null {
    const id = `sla_${randomUUID().replace(/-/g, '').slice(0, 16)}`;
    const now = params.createdAt ?? new Date().toISOString();
    const res = this.db
      .prepare(
        `INSERT OR IGNORE INTO sla_alerts
         (id, workspace_id, ticket_id, breach_type, notified_channel_id, message_ts, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        id,
        params.workspaceId,
        params.ticketId,
        params.breachType,
        params.notifiedChannelId,
        params.messageTs,
        now,
      );

    if (Number(res.changes) === 0) return null;

    return {
      id,
      workspaceId: params.workspaceId,
      ticketId: params.ticketId,
      breachType: params.breachType,
      notifiedChannelId: params.notifiedChannelId,
      messageTs: params.messageTs,
      createdAt: now,
    };
  }

  hasSlaAlert(
    workspaceId: string,
    ticketId: string,
    breachType: 'first_response' | 'resolution',
  ): boolean {
    const row = this.db
      .prepare(
        `SELECT 1 AS found FROM sla_alerts
         WHERE workspace_id = ? AND ticket_id = ? AND breach_type = ?
         LIMIT 1`,
      )
      .get(workspaceId, ticketId, breachType);
    return Boolean(row);
  }

  // ==================== ROW MAPPERS ====================

  private mapWorkspaceRow(row: RawRow): WorkspaceRecord {
    return {
      id: String(row['id']),
      slug: String(row['slug']),
      name: String(row['name']),
      plan: String(row['plan']) as PlanTier,
      billingStatus: String(row['billing_status']) as BillingStatus,
      polarSubscriptionId: row['polar_subscription_id'] ? String(row['polar_subscription_id']) : null,
      polarCustomerId: row['polar_customer_id'] ? String(row['polar_customer_id']) : null,
      apiKeyHash: String(row['api_key_hash']),
      slackTeamId: String(row['slack_team_id']),
      allowedSlackTeamIds: parseJsonArray<string>(row['allowed_slack_team_ids'], []),
      slackBotToken: String(row['slack_bot_token'] ?? ''),
      slackSigningSecret: String(row['slack_signing_secret'] ?? ''),
      slackBotUserId: row['slack_bot_user_id'] ? String(row['slack_bot_user_id']) : null,
      triageChannelId: row['triage_channel_id'] ? String(row['triage_channel_id']) : null,
      linearApiKey: String(row['linear_api_key'] ?? ''),
      linearWebhookSecret: String(row['linear_webhook_secret'] ?? ''),
      linearDefaultTeamId: String(row['linear_default_team_id'] ?? ''),
      linearDefaultPriority: Math.max(0, Math.min(4, Number(row['linear_default_priority'] ?? 3))) as
        | 0
        | 1
        | 2
        | 3
        | 4,
      triggerEmojis: parseJsonArray<string>(row['trigger_emojis'], ['ticket', 'sos']),
      channelRoutes: parseJsonArray<ChannelRouteRule>(row['channel_routes'], []),
      filterInternalNotes: Number(row['filter_internal_notes']) !== 0,
      internalNoteMarkers: parseJsonArray<string>(row['internal_note_markers'], [
        '[internal]',
        '[private]',
        '🔒',
        '/internal',
      ]),
      slaFirstResponseMinutes: Number(row['sla_first_response_minutes'] ?? 60),
      slaResolutionMinutes: Number(row['sla_resolution_minutes'] ?? 1440),
      webFormEnabled: Number(row['web_form_enabled']) !== 0,
      webFormTitle: String(row['web_form_title'] ?? 'Submit a Support Request'),
      webFormBrandColor: String(row['web_form_brand_color'] ?? '#4F46E5'),
      customDomain: row['custom_domain'] ? String(row['custom_domain']) : null,
      createdAt: String(row['created_at']),
      updatedAt: String(row['updated_at']),
    };
  }

  private mapTicketRow(row: RawRow): TicketMapping {
    return {
      id: String(row['id']),
      workspaceId: String(row['workspace_id']),
      source: String(row['source']) as TicketSource,
      channelType: String(row['channel_type']) as ChannelType,
      slackTeamId: row['slack_team_id'] ? String(row['slack_team_id']) : null,
      slackChannelId: row['slack_channel_id'] ? String(row['slack_channel_id']) : null,
      slackThreadTs: row['slack_thread_ts'] ? String(row['slack_thread_ts']) : null,
      linearIssueId: String(row['linear_issue_id']),
      linearIdentifier: String(row['linear_identifier']),
      linearTeamId: String(row['linear_team_id']),
      linearUrl: row['linear_url'] ? String(row['linear_url']) : null,
      title: String(row['title']),
      description: String(row['description'] ?? ''),
      status: String(row['status'] ?? 'Triage'),
      statusType: String(row['status_type'] ?? 'triage') as LinearStateType,
      priority: Math.max(0, Math.min(4, Number(row['priority'] ?? 3))) as 0 | 1 | 2 | 3 | 4,
      labels: parseJsonArray<string>(row['labels'], []),
      requesterName: String(row['requester_name'] ?? 'Unknown'),
      requesterEmail: row['requester_email'] ? String(row['requester_email']) : null,
      requesterSlackUserId: row['requester_slack_user_id'] ? String(row['requester_slack_user_id']) : null,
      assigneeName: row['assignee_name'] ? String(row['assignee_name']) : null,
      createdAt: String(row['created_at']),
      firstResponseAt: row['first_response_at'] ? String(row['first_response_at']) : null,
      resolvedAt: row['resolved_at'] ? String(row['resolved_at']) : null,
      slaFirstResponseDueAt: String(row['sla_first_response_due_at']),
      slaResolutionDueAt: String(row['sla_resolution_due_at']),
      slaFirstResponseBreached: Number(row['sla_first_response_breached']) === 1,
      slaResolutionBreached: Number(row['sla_resolution_breached']) === 1,
      slaAlertSentAt: row['sla_alert_sent_at'] ? String(row['sla_alert_sent_at']) : null,
      updatedAt: String(row['updated_at']),
    };
  }
}
