import { loadConfig } from './config.js';
import { createServer } from './server/app.js';

async function main(): Promise<void> {
  const config = loadConfig();
  const bundle = createServer({ config });

  if (
    config.seedDefaultWorkspace &&
    config.defaultWorkspaceApiKey &&
    !bundle.db.getWorkspaceBySlug(config.defaultWorkspaceSlug)
  ) {
    bundle.db.createWorkspace({
      slug: config.defaultWorkspaceSlug,
      name: 'Acme Engineering',
      apiKey: config.defaultWorkspaceApiKey,
      plan: 'pro',
      slackTeamId: 'T_ACME_DEV',
      slackBotToken: config.slackBotToken,
      slackSigningSecret: config.slackSigningSecret,
      triageChannelId: 'C01TRIAGE',
      linearApiKey: config.linearApiKey,
      linearWebhookSecret: config.linearWebhookSecret,
      linearDefaultTeamId: config.linearDefaultTeamId,
      triggerEmojis: ['ticket', 'sos'],
      webFormTitle: 'Acme Engineering Support & Bug Triage',
      webFormBrandColor: '#4F46E5',
    });
  }

  const address = await bundle.app.listen({ port: config.port, host: config.host });
  console.log(`[AskBridge] Server listening at ${address} (SQLite mode: ${bundle.db.journalMode})`);
  console.log(`[AskBridge] Admin Dashboard: ${address}/`);
  console.log(`[AskBridge] Web Intake Form: ${address}/form/${config.defaultWorkspaceSlug}`);

  const shutdown = async () => {
    await bundle.app.close();
    bundle.db.close();
    process.exit(0);
  };

  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

main().catch((err) => {
  console.error('[AskBridge] Fatal startup error:', err);
  process.exit(1);
});
