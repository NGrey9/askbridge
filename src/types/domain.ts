export type PlanTier = 'free' | 'pro' | 'scale';

export type BillingStatus = 'active' | 'trialing' | 'past_due' | 'canceled';

export type TicketSource = 'slack_command' | 'slack_reaction' | 'web_form';

export type ChannelType = 'public' | 'private' | 'slack_connect' | 'web';

export type SyncOrigin = 'slack' | 'linear' | 'askbridge_system';

export type SyncDirection = 'slack_to_linear' | 'linear_to_slack' | 'system_notice';

export type LinearStateType =
  | 'triage'
  | 'backlog'
  | 'unstarted'
  | 'started'
  | 'completed'
  | 'canceled';

export interface PlanDefinition {
  id: PlanTier;
  name: string;
  priceUsdMonthly: number;
  monthlyTicketLimit: number; // -1 for unlimited
  maxChannels: number; // -1 for unlimited
  maxLinearTeams: number; // -1 for unlimited
  allowPrivateChannels: boolean;
  allowSlackConnect: boolean;
  allowSlaAlerts: boolean;
  allowCustomDomain: boolean;
  allowCsvExport: boolean;
}

export interface ChannelRouteRule {
  channelId: string;
  channelType: Exclude<ChannelType, 'web'>;
  linearTeamId: string;
  defaultLabels: string[];
  defaultPriority?: 0 | 1 | 2 | 3 | 4;
}

export interface WorkspaceRecord {
  id: string;
  slug: string;
  name: string;
  plan: PlanTier;
  billingStatus: BillingStatus;
  polarSubscriptionId: string | null;
  polarCustomerId: string | null;
  apiKeyHash: string;
  slackTeamId: string;
  allowedSlackTeamIds: string[];
  slackBotToken: string;
  slackSigningSecret: string;
  slackBotUserId: string | null;
  triageChannelId: string | null;
  linearApiKey: string;
  linearWebhookSecret: string;
  linearDefaultTeamId: string;
  linearDefaultPriority: 0 | 1 | 2 | 3 | 4;
  triggerEmojis: string[];
  channelRoutes: ChannelRouteRule[];
  filterInternalNotes: boolean;
  internalNoteMarkers: string[];
  slaFirstResponseMinutes: number;
  slaResolutionMinutes: number;
  webFormEnabled: boolean;
  webFormTitle: string;
  webFormBrandColor: string;
  customDomain: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface PublicWorkspaceView {
  id: string;
  slug: string;
  name: string;
  plan: PlanTier;
  billingStatus: BillingStatus;
  slackTeamId: string;
  allowedSlackTeamIds: string[];
  slackBotUserId: string | null;
  triageChannelId: string | null;
  linearDefaultTeamId: string;
  linearDefaultPriority: 0 | 1 | 2 | 3 | 4;
  triggerEmojis: string[];
  channelRoutes: ChannelRouteRule[];
  filterInternalNotes: boolean;
  internalNoteMarkers: string[];
  slaFirstResponseMinutes: number;
  slaResolutionMinutes: number;
  webFormEnabled: boolean;
  webFormTitle: string;
  webFormBrandColor: string;
  customDomain: string | null;
  hasSlackBotToken: boolean;
  hasLinearApiKey: boolean;
  monthlyTicketsUsed: number;
  monthlyTicketLimit: number;
  createdAt: string;
  updatedAt: string;
}

export interface TicketMapping {
  id: string;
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
  assigneeName: string | null;
  createdAt: string;
  firstResponseAt: string | null;
  resolvedAt: string | null;
  slaFirstResponseDueAt: string;
  slaResolutionDueAt: string;
  slaFirstResponseBreached: boolean;
  slaResolutionBreached: boolean;
  slaAlertSentAt: string | null;
  updatedAt: string;
}

export interface SyncedMessageRecord {
  id: string;
  workspaceId: string;
  ticketId: string;
  syncOrigin: SyncOrigin;
  direction: SyncDirection;
  externalMessageId: string;
  mirroredExternalId: string | null;
  contentHash: string;
  authorName: string;
  bodyPreview: string;
  isInternal: boolean;
  createdAt: string;
}

export interface SlaAlertRecord {
  id: string;
  workspaceId: string;
  ticketId: string;
  breachType: 'first_response' | 'resolution';
  notifiedChannelId: string | null;
  messageTs: string | null;
  createdAt: string;
}

export interface SlaMetricsSummary {
  workspaceId: string;
  workspaceSlug: string;
  generatedAt: string;
  totalTickets: number;
  openTickets: number;
  respondedTickets: number;
  resolvedTickets: number;
  firstResponseBreaches: number;
  resolutionBreaches: number;
  avgFirstResponseMinutes: number | null;
  p95FirstResponseMinutes: number | null;
  avgResolutionMinutes: number | null;
  p95ResolutionMinutes: number | null;
  bySource: Record<TicketSource, number>;
  byChannelType: Record<ChannelType, number>;
}
