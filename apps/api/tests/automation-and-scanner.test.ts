import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { FastifyInstance } from 'fastify';
import { buildApp } from '../src/app.js';

describe('SECURAX Active Scanner, Virtual Patching, CDN/Edge, 24/7 Automation & XLSX Workbook', () => {
  let app: FastifyInstance;
  let vulnerableServer: ReturnType<typeof createServer>;
  let vulnerableUrl: string;
  let webhookHits = 0;
  let webhookServer: ReturnType<typeof createServer>;
  let webhookUrl: string;

  beforeAll(async () => {
    // Deliberately misconfigured mock customer site (missing headers, permissive CORS, /.env leak, X-Forwarded-Host echo)
    vulnerableServer = createServer((req: IncomingMessage, res: ServerResponse) => {
      if (req.url === '/.env') {
        res.writeHead(200, { 'content-type': 'text/plain' });
        res.end('DB_PASSWORD=supersecret_prod_pass\nJWT_SECRET=weak\n');
        return;
      }
      const fwdHost = req.headers['x-forwarded-host'];
      res.writeHead(200, {
        'content-type': 'application/json',
        'access-control-allow-origin': '*',
        'access-control-allow-credentials': 'true',
      });
      res.end(JSON.stringify({ ok: true, echoedHost: fwdHost ?? null }));
    });
    await new Promise<void>((resolve) => vulnerableServer.listen(0, '127.0.0.1', resolve));
    const vAddr = vulnerableServer.address() as AddressInfo;
    vulnerableUrl = `http://127.0.0.1:${vAddr.port}`;

    webhookServer = createServer((_req, res) => {
      webhookHits += 1;
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end('{"ok":true}');
    });
    await new Promise<void>((resolve) => webhookServer.listen(0, '127.0.0.1', resolve));
    const wAddr = webhookServer.address() as AddressInfo;
    webhookUrl = `http://127.0.0.1:${wAddr.port}/alert`;

    const built = await buildApp({
      databaseUrl: null,
      pgDataDir: 'memory://',
      nodeEnv: 'test',
      allowLocalUpstreams: true,
    });
    app = built.app;
  });

  afterAll(async () => {
    await app.close();
    await new Promise<void>((resolve) => vulnerableServer.close(() => resolve()));
    await new Promise<void>((resolve) => webhookServer.close(() => resolve()));
  });

  it('scans live web/CDN vulnerabilities, applies virtual patches inline, runs 24/7 automation sweep, and exports .xlsx workbook', async () => {
    const reg = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/register',
      payload: {
        organizationName: 'SecuraX Enterprise Demo',
        ownerEmail: 'owner@securax-demo.test',
        ownerName: 'Chief Owner',
        password: 'StrongPassword!2026',
        projectName: 'Main Edge App',
        upstreamUrl: vulnerableUrl,
      },
    });
    expect(reg.statusCode).toBe(201);
    const { token, project, initialApiKey } = reg.json();

    // Enable AUTONOMOUS mode & configure 24/7 automation + webhook
    await app.inject({
      method: 'PATCH',
      url: '/api/v1/org/security-settings',
      headers: { authorization: `Bearer ${token}` },
      payload: { operatingMode: 'AUTONOMOUS' },
    });

    await app.inject({
      method: 'POST',
      url: '/api/v1/notifications/channels',
      headers: { authorization: `Bearer ${token}` },
      payload: {
        name: 'Owner Alert Webhook',
        channelType: 'webhook',
        minSeverity: 'medium',
        config: { url: webhookUrl, signingSecret: 'whsec_securax_123' },
      },
    });

    const autoPatch = await app.inject({
      method: 'PATCH',
      url: '/api/v1/automation/settings',
      headers: { authorization: `Bearer ${token}` },
      payload: {
        monitor24x7Enabled: true,
        scanIntervalMinutes: 5,
        autoFixVirtualPatches: true,
        autoVerifyLogs: true,
        autoEscalateCritical: true,
        ownerAlertEmail: 'owner@securax-demo.test',
        ownerAlertPhone: '+15550199999',
        googleSpreadsheetId: 'sheet_demo_id_001',
      },
    });
    expect(autoPatch.statusCode).toBe(200);
    expect(autoPatch.json().settings.ownerAlertPhone).toBe('+15550199999');

    // Run Active Vulnerability Scanner against vulnerableUrl
    const scanRes = await app.inject({
      method: 'POST',
      url: '/api/v1/scanner/run',
      headers: { authorization: `Bearer ${token}` },
      payload: {
        projectId: project.id,
        targetUrl: vulnerableUrl,
        includeActiveHttpChecks: true,
        includeInfraAndLogAudit: true,
      },
    });
    expect(scanRes.statusCode).toBe(201);
    const scan = scanRes.json().scan;
    expect(scan.checksExecuted).toBeGreaterThanOrEqual(8);
    expect(scan.vulnerabilitiesFound).toBeGreaterThanOrEqual(3);

    // Confirm incidents include exact fixPatch code snippets
    const incRes = await app.inject({
      method: 'GET',
      url: '/api/v1/incidents',
      headers: { authorization: `Bearer ${token}` },
    });
    const incidents = incRes.json().incidents;
    expect(incidents.some((i: { fixPatch: unknown }) => i.fixPatch !== null)).toBe(true);
    expect(incidents.some((i: { domain: string }) => i.domain === 'cdn_edge')).toBe(true);

    // Because AUTONOMOUS mode executed enforce_security_headers + sanitize_cors virtual patches,
    // proxying through /gateway/:slug/ now auto-hardens the live response!
    const proxiedRes = await app.inject({
      method: 'GET',
      url: `/gateway/${project.slug}/`,
      headers: { 'x-aegis-key': initialApiKey.apiKey },
    });
    expect(proxiedRes.statusCode).toBe(200);
    expect(proxiedRes.headers['x-frame-options']).toBe('DENY');
    expect(proxiedRes.headers['x-content-type-options']).toBe('nosniff');
    expect(proxiedRes.headers['content-security-policy']).toContain("default-src 'self'");
    expect(proxiedRes.headers['access-control-allow-credentials']).toBe('false');
    expect(proxiedRes.headers['x-securax-virtual-patched']).toBe('headers-hardened');

    // Run 24/7 automation sweep & verify webhook dispatch + run log
    const sweepRes = await app.inject({
      method: 'POST',
      url: '/api/v1/automation/run-now',
      headers: { authorization: `Bearer ${token}` },
      payload: {},
    });
    expect(sweepRes.statusCode).toBe(200);
    expect(sweepRes.json().run.totalScans).toBeGreaterThanOrEqual(1);
    expect(webhookHits).toBeGreaterThanOrEqual(1);

    // Check 7-domain scores include cdnScore
    const scoresRes = await app.inject({
      method: 'GET',
      url: '/api/v1/scores',
      headers: { authorization: `Bearer ${token}` },
    });
    const scores = scoresRes.json();
    expect(typeof scores.current.cdnScore).toBe('number');
    expect(scores.current.cdnScore).toBeLessThan(100);

    // Download multi-sheet Excel .xlsx workbook
    const xlsxRes = await app.inject({
      method: 'GET',
      url: '/api/v1/reports/workbook.xlsx',
      headers: { authorization: `Bearer ${token}` },
    });
    expect(xlsxRes.statusCode).toBe(200);
    expect(xlsxRes.headers['content-type']).toContain('spreadsheetml.sheet');
    const rawBuf = xlsxRes.rawPayload;
    // Valid ZIP header PK\x03\x04 and contains sheet1..sheet4
    expect(rawBuf[0]).toBe(0x50);
    expect(rawBuf[1]).toBe(0x4b);
    expect(rawBuf.includes(Buffer.from('xl/worksheets/sheet4.xml'))).toBe(true);
  });
});
