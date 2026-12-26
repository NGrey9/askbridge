import { resolve } from 'node:path';

export interface AppConfig {
  port: number;
  host: string;
  databasePath: string;
  appBaseUrl: string;
  slackSigningSecret: string;
  slackBotToken: string;
  linearWebhookSecret: string;
  linearApiKey: string;
  linearDefaultTeamId: string;
  polarWebhookSecret: string;
  polarProProductId: string;
  polarScaleProductId: string;
  webFormRateLimitMax: number;
  webFormRateLimitWindowMs: number;
  seedDefaultWorkspace: boolean;
  defaultWorkspaceSlug: string;
  defaultWorkspaceApiKey: string;
  slackApiBaseUrl: string;
  linearGraphqlEndpoint: string;
  allowInsecureTestEndpoints: boolean;
}

function parseIntEnv(value: string | undefined, fallback: number, min: number, max: number): number {
  if (!value) return fallback;
  const parsed = Number.parseInt(value, 10);
  if (!Number.isFinite(parsed)) return fallback;
  return Math.max(min, Math.min(max, parsed));
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): AppConfig {
  const rawDbPath = env['DATABASE_PATH']?.trim() || './data/askbridge.sqlite';
  const databasePath = rawDbPath === ':memory:' ? ':memory:' : resolve(rawDbPath);

  return {
    port: parseIntEnv(env['PORT'], 3080, 0, 65535),
    host: env['HOST']?.trim() || '127.0.0.1',
    databasePath,
    appBaseUrl: env['APP_BASE_URL']?.trim() || 'http://127.0.0.1:3080',
    slackSigningSecret: env['SLACK_SIGNING_SECRET']?.trim() || '',
    slackBotToken: env['SLACK_BOT_TOKEN']?.trim() || '',
    linearWebhookSecret: env['LINEAR_WEBHOOK_SECRET']?.trim() || '',
    linearApiKey: env['LINEAR_API_KEY']?.trim() || '',
    linearDefaultTeamId: env['LINEAR_DEFAULT_TEAM_ID']?.trim() || 'team_eng_default',
    polarWebhookSecret: env['POLAR_WEBHOOK_SECRET']?.trim() || '',
    polarProProductId: env['POLAR_PRO_PRODUCT_ID']?.trim() || 'prod_askbridge_pro_29',
    polarScaleProductId: env['POLAR_SCALE_PRODUCT_ID']?.trim() || 'prod_askbridge_scale_59',
    webFormRateLimitMax: parseIntEnv(env['WEB_FORM_RATE_LIMIT_MAX'], 10, 1, 10_000),
    webFormRateLimitWindowMs: parseIntEnv(env['WEB_FORM_RATE_LIMIT_WINDOW_MS'], 60_000, 1_000, 3_600_000),
    seedDefaultWorkspace: (env['SEED_DEFAULT_WORKSPACE'] ?? 'false').toLowerCase() === 'true',
    defaultWorkspaceSlug: env['DEFAULT_WORKSPACE_SLUG']?.trim() || 'acme-eng',
    defaultWorkspaceApiKey: env['DEFAULT_WORKSPACE_API_KEY']?.trim() || '',
    slackApiBaseUrl: 'https://slack.com/api',
    linearGraphqlEndpoint: 'https://api.linear.app/graphql',
    allowInsecureTestEndpoints: false,
  };
}
