import { buildApp } from './app.js';

async function main() {
  const { app, services } = await buildApp();
  await app.listen({
    port: services.config.port,
    host: services.config.host,
  });
  console.log(
    `[SECURAX] Central Security API & Gateway listening on http://${services.config.host}:${services.config.port}`
  );
}

main().catch((err) => {
  console.error('[AEGIS] Fatal startup error:', err);
  process.exit(1);
});
