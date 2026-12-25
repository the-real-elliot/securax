import { buildApp } from './app.js';

async function main() {
  const { app, services } = await buildApp();
  await app.listen({
    port: services.config.port,
    host: services.config.host,
  });
  console.log(
    `[AEGIS] Central Security API & Gateway listening on http://${services.config.host}:${services.config.port}`
  );
  console.log(
    `[AEGIS] Database Engine: ${services.db.engine} (TimescaleDB=${services.db.timescaledbEnabled}${services.db.timescaleVersion ? ` v${services.db.timescaleVersion}` : ''})`
  );
  console.log(
    `[AEGIS] Platform Owner login seed: ${services.config.platformOwnerEmail}`
  );
}

main().catch((err) => {
  console.error('[AEGIS] Fatal startup error:', err);
  process.exit(1);
});
