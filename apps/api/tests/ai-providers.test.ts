import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import type { FastifyInstance } from 'fastify';
import { buildApp, type AegisServices } from '../src/app.js';

describe('Universal Multi-Provider AI API Key Engine (OpenAI / Claude / Gemini / Custom)', () => {
  let app: FastifyInstance;
  let services: AegisServices;
  let mockLlmServer: ReturnType<typeof createServer>;
  let mockLlmBaseUrl: string;
  let observedAuthHeaders: string[] = [];

  beforeAll(async () => {
    mockLlmServer = createServer((req: IncomingMessage, res: ServerResponse) => {
      const authHdr = String(req.headers.authorization ?? '');
      if (authHdr) observedAuthHeaders.push(authHdr);
      const chunks: Buffer[] = [];
      req.on('data', (c) => chunks.push(c as Buffer));
      req.on('end', () => {
        const bodyStr = Buffer.concat(chunks).toString('utf8');
        res.writeHead(200, { 'content-type': 'application/json' });
        if (bodyStr.includes('UNTRUSTED_EVIDENCE_DATA')) {
          res.end(
            JSON.stringify({
              choices: [
                {
                  message: {
                    content: JSON.stringify({
                      rootCause: 'Verified SQLi test enrichment from BYOK LLM endpoint.',
                      potentialImpact: 'Simulated test database leakage path.',
                      recommendedFixes: ['Use parameterized SQL bindings cleanly.'],
                    }),
                  },
                },
              ],
            })
          );
          return;
        }
        res.end(
          JSON.stringify({
            choices: [{ message: { content: JSON.stringify({ status: 'ok' }) } }],
          })
        );
      });
    });

    await new Promise<void>((resolve) => mockLlmServer.listen(0, '127.0.0.1', resolve));
    const addr = mockLlmServer.address() as AddressInfo;
    mockLlmBaseUrl = `http://127.0.0.1:${addr.port}/v1`;

    const built = await buildApp({
      databaseUrl: null,
      pgDataDir: 'memory://',
      nodeEnv: 'test',
      allowLocalUpstreams: true,
    });
    app = built.app;
    services = built.services;
  });

  afterAll(async () => {
    await app.close();
    await new Promise<void>((resolve) => mockLlmServer.close(() => resolve()));
  });

  it('auto-detects OpenAI/Claude/Gemini/Groq prefixes, blocks SSRF & tenant bypass, tests custom keys, and enriches security incidents', async () => {
    const platLogin = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/login',
      payload: {
        email: services.config.platformOwnerEmail,
        password: services.config.platformOwnerPassword,
      },
    });
    expect(platLogin.statusCode).toBe(200);
    const platToken = platLogin.json().token;

    const reg = await app.inject({
      method: 'POST',
      url: '/api/v1/auth/register',
      payload: {
        organizationName: 'BYOK LLM Org',
        ownerEmail: 'byok@securax.test',
        ownerName: 'BYOK Owner',
        password: 'StrongPassword!2026',
      },
    });
    expect(reg.statusCode).toBe(201);
    const { token: orgToken, project } = reg.json();

    // Customer cannot configure platform-wide AI keys
    const deniedPlatform = await app.inject({
      method: 'POST',
      url: '/api/v1/platform/ai-providers',
      headers: { authorization: `Bearer ${orgToken}` },
      payload: {
        provider: 'openai',
        label: 'Unauthorized',
        apiKey: 'sk-proj-test-1234567890',
      },
    });
    expect(deniedPlatform.statusCode).toBe(403);

    // SSRF Guard blocks metadata base URLs
    const ssrfBlocked = await app.inject({
      method: 'POST',
      url: '/api/v1/platform/ai-providers',
      headers: { authorization: `Bearer ${platToken}` },
      payload: {
        provider: 'custom_openai_compatible',
        label: 'SSRF Evil',
        apiKey: 'sk-test-123456',
        baseUrl: 'http://169.254.169.254/latest/meta-data',
      },
    });
    expect(ssrfBlocked.statusCode).toBe(400);

    // Auto-detection across Anthropic Claude, Google Gemini, Groq, and OpenAI (stored masked, encrypted at rest)
    const addClaude = await app.inject({
      method: 'POST',
      url: '/api/v1/platform/ai-providers',
      headers: { authorization: `Bearer ${platToken}` },
      payload: {
        provider: 'auto',
        label: 'Claude Security Key',
        apiKey: 'sk-ant-api03-example-key-9999',
        enabled: false,
      },
    });
    expect(addClaude.statusCode).toBe(201);
    expect(addClaude.json().key.provider).toBe('anthropic');
    expect(addClaude.json().key.keyHint).toContain('••••9999');
    expect(JSON.stringify(addClaude.json())).not.toContain('example-key');

    const addGemini = await app.inject({
      method: 'POST',
      url: '/api/v1/ai-providers',
      headers: { authorization: `Bearer ${orgToken}` },
      payload: {
        provider: 'auto',
        label: 'Gemini Key AIza',
        apiKey: 'AIzaSyFakeExampleKey8888',
        enabled: false,
      },
    });
    expect(addGemini.statusCode).toBe(201);
    expect(addGemini.json().key.provider).toBe('gemini');
    expect(addGemini.json().key.model).toBe('gemini-3.5-flash-lite');

    const addGeminiAq = await app.inject({
      method: 'POST',
      url: '/api/v1/ai-providers',
      headers: { authorization: `Bearer ${orgToken}` },
      payload: {
        provider: 'auto',
        label: 'Gemini Key AQ',
        apiKey: 'AQ.SyntheticTestGeminiKeyExample000123456',
        enabled: false,
      },
    });
    expect(addGeminiAq.statusCode).toBe(201);
    expect(addGeminiAq.json().key.provider).toBe('gemini');
    expect(addGeminiAq.json().key.model).toBe('gemini-3.5-flash-lite');

    // Add live custom OpenAI-compatible key pointing to mock local LLM endpoint
    const addCustom = await app.inject({
      method: 'POST',
      url: '/api/v1/ai-providers',
      headers: { authorization: `Bearer ${orgToken}` },
      payload: {
        provider: 'custom_openai_compatible',
        label: 'Live Custom LLM',
        apiKey: 'sk-custom-live-7777',
        model: 'securax-gpt-test',
        baseUrl: mockLlmBaseUrl,
        priority: 1,
        enabled: true,
      },
    });
    expect(addCustom.statusCode).toBe(201);
    const customId = addCustom.json().key.id;

    // Live connection test
    const testRes = await app.inject({
      method: 'POST',
      url: `/api/v1/ai-providers/${customId}/test`,
      headers: { authorization: `Bearer ${orgToken}` },
    });
    expect(testRes.statusCode).toBe(200);
    expect(testRes.json().ok).toBe(true);
    expect(testRes.json().status).toBe('connected');
    expect(observedAuthHeaders).toContain('Bearer sk-custom-live-7777');

    // Trigger real inspection so AI Analyst invokes configured external LLM key
    const inspectRes = await app.inject({
      method: 'POST',
      url: '/api/v1/gateway/inspect',
      headers: { authorization: `Bearer ${orgToken}` },
      payload: {
        projectId: project.id,
        method: 'GET',
        path: "/api/v1/users?id=1' OR '1'='1",
        sourceIp: '198.51.100.55',
      },
    });
    expect(inspectRes.statusCode).toBe(200);

    const incRes = await app.inject({
      method: 'GET',
      url: '/api/v1/incidents',
      headers: { authorization: `Bearer ${orgToken}` },
    });
    expect(incRes.statusCode).toBe(200);
    const inc = incRes.json().incidents[0];
    expect(inc.analystEngine).toBe('custom_openai_compatible-enriched-analyst-v1');
    expect(inc.rootCause).toBe('Verified SQLi test enrichment from BYOK LLM endpoint.');
  });
});
