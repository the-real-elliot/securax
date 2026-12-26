import { onRequest } from 'firebase-functions/v2/https';
import { defineSecret } from 'firebase-functions/params';
import { buildApp } from './api-dist/app.js';

const GEMINI_API_KEY = defineSecret('GEMINI_API_KEY');
const AEGIS_MASTER_SECRET = defineSecret('AEGIS_MASTER_SECRET');
const AEGIS_JWT_SECRET = defineSecret('AEGIS_JWT_SECRET');
const AEGIS_GATEWAY_SIGNING_SECRET = defineSecret('AEGIS_GATEWAY_SIGNING_SECRET');
const AEGIS_PLATFORM_OWNER_PASSWORD = defineSecret('AEGIS_PLATFORM_OWNER_PASSWORD');

let appPromise = null;

async function getApp() {
  if (!appPromise) {
    appPromise = (async () => {
      const hasExternalDb = Boolean(process.env.DATABASE_URL?.trim());
      const built = await buildApp({
        nodeEnv: 'production',
        databaseUrl: hasExternalDb ? process.env.DATABASE_URL.trim() : null,
        pgDataDir: hasExternalDb ? '' : '/tmp/securax-pgdata',
        frontendUrl: process.env.AEGIS_FRONTEND_URL?.trim() || 'https://securax-sec.web.app',
        allowedOrigins: new Set([
          'https://securax-sec.web.app',
          'https://securax-sec.firebaseapp.com',
          ...(process.env.AEGIS_ALLOWED_ORIGINS?.split(',').map((s) => s.trim()).filter(Boolean) ?? []),
        ]),
        allowLanOrigins: false,
        allowLocalUpstreams: false,
        cookieSecure: true,
        platformOwnerEmail: process.env.AEGIS_PLATFORM_OWNER_EMAIL?.trim() || 'admin@securax.io',
      });
      await built.app.ready();
      return built.app;
    })().catch((err) => {
      appPromise = null;
      throw err;
    });
  }
  return appPromise;
}

export const api = onRequest(
  {
    region: 'us-central1',
    memory: '1GiB',
    timeoutSeconds: 120,
    maxInstances: 1,
    concurrency: 20,
    secrets: [
      GEMINI_API_KEY,
      AEGIS_MASTER_SECRET,
      AEGIS_JWT_SECRET,
      AEGIS_GATEWAY_SIGNING_SECRET,
      AEGIS_PLATFORM_OWNER_PASSWORD,
    ],
  },
  async (req, res) => {
    const url = req.originalUrl || req.url || '/';

    // Stop EventSource auto-reconnect loops in serverless mode so the console uses polling cleanly.
    if (url.startsWith('/api/v1/stream') || url.startsWith('/api/v1/platform/stream')) {
      res.status(204).end();
      return;
    }

    try {
      const app = await getApp();
      const headers = {};
      for (const [k, v] of Object.entries(req.headers)) {
        const lk = k.toLowerCase();
        if (lk === 'transfer-encoding' || lk === 'content-length') continue;
        if (v !== undefined) headers[lk] = v;
      }

      const method = (req.method || 'GET').toUpperCase();
      const hasBody = method !== 'GET' && method !== 'HEAD';
      let payload;
      if (hasBody) {
        if (req.rawBody && req.rawBody.length > 0) {
          payload = req.rawBody;
        } else if (req.body !== undefined) {
          payload = typeof req.body === 'string' || Buffer.isBuffer(req.body)
            ? req.body
            : JSON.stringify(req.body);
        }
      }

      const injectRes = await app.inject({
        method,
        url,
        headers,
        payload,
        remoteAddress: req.ip || undefined,
      });

      res.status(injectRes.statusCode);
      for (const [k, v] of Object.entries(injectRes.headers)) {
        const lk = k.toLowerCase();
        if (lk === 'transfer-encoding' || lk === 'content-length') continue;
        if (v !== undefined) {
          res.setHeader(k, v);
        }
      }
      res.send(injectRes.rawPayload);
    } catch (err) {
      console.error('[SECURAX API] Unhandled invocation error:', err);
      res.status(500).json({ error: 'Internal server error' });
    }
  }
);
