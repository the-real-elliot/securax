import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { FastifyInstance } from 'fastify';
import { buildApp } from '../src/app.js';

describe('CyberPolice 24/7 Runtime Exception Guard & Zero-Approval Auto-Ban', () => {
  let app: FastifyInstance;
  let token: string;
  let projectId: string;

  beforeAll(async () => {
    const built = await buildApp({
      databaseUrl: null,
      pgDataDir: 'memory://',
      nodeEnv: 'test',
      allowLocalUpstreams: true,
    });
    app = built.app;

    const reg = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/register',
      payload: {
        organizationName: 'CyberPolice QA Corp',
        ownerEmail: 'cp@securax.test',
        ownerName: 'CyberPolice Lead',
        password: 'StrongPassword!2026',
      },
    });
    expect(reg.statusCode).toBe(201);
    token = reg.json().token;
    projectId = reg.json().project.id;
  });

  afterAll(async () => {
    await app.close();
  });

  it('stops protocol/runtime attacks globally, auto-bans repeat offenders without human approval, and runs 24/7 watchdog sweeps', async () => {
    // 1. Disallowed HTTP method (TRACE XST) rejected globally
    const traceRes = await app.inject({
      method: 'TRACE' as 'GET',
      url: '/api/v1/org',
      remoteAddress: '198.51.100.20',
    });
    expect(traceRes.statusCode).toBe(405);

    // 2. Oversized header bomb rejected with 431
    const bigHeaders: Record<string, string> = {};
    for (let i = 0; i < 105; i++) bigHeaders[`x-junk-${i}`] = 'a';
    const bombRes = await app.inject({
      method: 'GET',
      url: '/api/v1/org',
      headers: bigHeaders,
      remoteAddress: '198.51.100.21',
    });
    expect(bombRes.statusCode).toBe(431);

    // 3. HTTP Parameter Pollution flood (> 60 query params) rejected with 400
    const manyParams = Array.from({ length: 65 }, (_, i) => `k${i}=v${i}`).join('&');
    const hppRes = await app.inject({
      method: 'GET',
      url: `/api/v1/org?${manyParams}`,
      remoteAddress: '198.51.100.22',
    });
    expect(hppRes.statusCode).toBe(400);

    // 4. Control-plane JSON prototype pollution & deep nesting bomb rejected with 400
    const protoRes = await app.inject({
      method: 'PATCH',
      url: '/api/v1/org/security-settings',
      headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
      payload: '{"__proto__":{"polluted":true}}',
      remoteAddress: '198.51.100.23',
    });
    expect(protoRes.statusCode).toBe(400);

    const deepJson = `${'{"a":'.repeat(28)}1${'}'.repeat(28)}`;
    const depthRes = await app.inject({
      method: 'PATCH',
      url: '/api/v1/org/security-settings',
      headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
      payload: deepJson,
      remoteAddress: '198.51.100.24',
    });
    expect(depthRes.statusCode).toBe(400);

    // 5. Repeat offender auto-banned immediately after critical exception strikes (zero approval)
    const attackerIp = '198.51.100.88';
    const smuggle1 = await app.inject({
      method: 'POST',
      url: '/api/v1/org/security-settings',
      headers: { 'transfer-encoding': 'chunked', 'content-length': '9' },
      payload: '{}',
      remoteAddress: attackerIp,
    });
    expect(smuggle1.statusCode).toBe(400);

    const smuggle2 = await app.inject({
      method: 'GET',
      url: '/api/v1/org',
      headers: { 'x-middleware-subrequest': 'middleware:middleware' },
      remoteAddress: attackerIp,
    });
    expect(smuggle2.statusCode).toBe(403);

    // Next normal request from that auto-banned IP is dropped in O(1) at the edge!
    const bannedFollowup = await app.inject({
      method: 'GET',
      url: '/api/v1/org',
      remoteAddress: attackerIp,
    });
    expect(bannedFollowup.statusCode).toBe(403);
    expect(bannedFollowup.json().error).toContain('security policy');

    // 6. 24/7 Watchdog sweep detects burst attackers (>= 3 blocked gateway hits in 5m) and auto-bans them
    const burstIp = '198.51.100.99';
    for (let i = 0; i < 3; i++) {
      await app.inject({
        method: 'POST',
        url: '/api/v1/gateway/inspect',
        headers: { authorization: `Bearer ${token}` },
        payload: {
          projectId,
          method: 'GET',
          path: "/api/v1/users?id=1' UNION SELECT * FROM users --",
          sourceIp: burstIp,
        },
      });
    }

    const sweepRes = await app.inject({
      method: 'POST',
      url: '/api/v1/cyberpolice/sweep',
      headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
      payload: {},
    });
    expect(sweepRes.statusCode).toBe(200);
    expect(sweepRes.json().sweep.autoBannedIps).toContain(burstIp);

    const statusRes = await app.inject({
      method: 'GET',
      url: '/api/v1/cyberpolice/status',
      headers: { authorization: `Bearer ${token}` },
    });
    expect(statusRes.statusCode).toBe(200);
    expect(statusRes.json().watchdogActive).toBe(true);
    expect(statusRes.json().totalRuntimeExceptionsCaught).toBeGreaterThanOrEqual(7);
    expect(statusRes.json().totalAutoBans).toBeGreaterThanOrEqual(2);

    // 7. Restricted internal documentation & operational endpoints require server-side auth
    const unauthDocs = await app.inject({ method: 'GET', url: '/api/v1/docs/internal' });
    expect(unauthDocs.statusCode).toBe(401);

    const authDocs = await app.inject({
      method: 'GET',
      url: '/api/v1/docs/internal',
      headers: { authorization: `Bearer ${token}` },
    });
    expect(authDocs.statusCode).toBe(200);
    expect(authDocs.json().docs.length).toBeGreaterThanOrEqual(2);

    const unauthRules = await app.inject({ method: 'GET', url: '/api/v1/detection/rules' });
    expect(unauthRules.statusCode).toBe(401);

    const tenantPlatform = await app.inject({
      method: 'GET',
      url: '/api/v1/platform/overview',
      headers: { authorization: `Bearer ${token}` },
    });
    expect(tenantPlatform.statusCode).toBe(403);
  });
});
