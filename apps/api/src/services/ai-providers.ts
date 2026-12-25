import type { AiLlmProvider, AiProviderKeyRecord } from '@aegis/shared';
import type { AegisConfig } from '../config.js';
import type { AegisDatabase } from '../db/database.js';
import { decryptSecret, encryptSecret, generateId } from '../lib/crypto.js';
import { validateOutboundUrl, ssrfSafeFetch } from '../lib/ssrf.js';

export type ResolvedAiProvider = Exclude<AiLlmProvider, 'auto'>;

export interface AiProviderCatalogEntry {
  id: ResolvedAiProvider;
  name: string;
  defaultModel: string;
  defaultBaseUrl: string;
  requiresKey: boolean;
  keyPrefixHint: string;
  apiFormat: 'openai_chat' | 'anthropic_messages' | 'gemini_generate_content';
}

export const AI_PROVIDER_CATALOG: AiProviderCatalogEntry[] = [
  {
    id: 'openai',
    name: 'OpenAI (GPT)',
    defaultModel: 'gpt-4o-mini',
    defaultBaseUrl: 'https://api.openai.com/v1',
    requiresKey: true,
    keyPrefixHint: 'sk-... / sk-proj-...',
    apiFormat: 'openai_chat',
  },
  {
    id: 'anthropic',
    name: 'Anthropic (Claude)',
    defaultModel: 'claude-sonnet-4-20250514',
    defaultBaseUrl: 'https://api.anthropic.com/v1',
    requiresKey: true,
    keyPrefixHint: 'sk-ant-...',
    apiFormat: 'anthropic_messages',
  },
  {
    id: 'gemini',
    name: 'Google Gemini',
    defaultModel: 'gemini-3.5-flash-lite',
    defaultBaseUrl: 'https://generativelanguage.googleapis.com/v1beta',
    requiresKey: true,
    keyPrefixHint: 'AIza... / AQ....',
    apiFormat: 'gemini_generate_content',
  },
  {
    id: 'groq',
    name: 'Groq Cloud',
    defaultModel: 'llama-3.3-70b-versatile',
    defaultBaseUrl: 'https://api.groq.com/openai/v1',
    requiresKey: true,
    keyPrefixHint: 'gsk_...',
    apiFormat: 'openai_chat',
  },
  {
    id: 'openrouter',
    name: 'OpenRouter (Universal)',
    defaultModel: 'openai/gpt-4o-mini',
    defaultBaseUrl: 'https://openrouter.ai/api/v1',
    requiresKey: true,
    keyPrefixHint: 'sk-or-...',
    apiFormat: 'openai_chat',
  },
  {
    id: 'deepseek',
    name: 'DeepSeek',
    defaultModel: 'deepseek-chat',
    defaultBaseUrl: 'https://api.deepseek.com/v1',
    requiresKey: true,
    keyPrefixHint: 'sk-...',
    apiFormat: 'openai_chat',
  },
  {
    id: 'xai',
    name: 'xAI (Grok)',
    defaultModel: 'grok-3-mini',
    defaultBaseUrl: 'https://api.x.ai/v1',
    requiresKey: true,
    keyPrefixHint: 'xai-...',
    apiFormat: 'openai_chat',
  },
  {
    id: 'mistral',
    name: 'Mistral AI',
    defaultModel: 'mistral-small-latest',
    defaultBaseUrl: 'https://api.mistral.com/v1',
    requiresKey: true,
    keyPrefixHint: 'API key',
    apiFormat: 'openai_chat',
  },
  {
    id: 'cohere',
    name: 'Cohere',
    defaultModel: 'command-r-plus',
    defaultBaseUrl: 'https://api.cohere.com/compatibility/v1',
    requiresKey: true,
    keyPrefixHint: 'API key',
    apiFormat: 'openai_chat',
  },
  {
    id: 'ollama',
    name: 'Ollama (Local LLM)',
    defaultModel: 'llama3.2',
    defaultBaseUrl: 'http://127.0.0.1:11434/v1',
    requiresKey: false,
    keyPrefixHint: 'Optional (local)',
    apiFormat: 'openai_chat',
  },
  {
    id: 'custom_openai_compatible',
    name: 'Custom / Any OpenAI-Compatible API',
    defaultModel: 'gpt-4o-mini',
    defaultBaseUrl: '',
    requiresKey: false,
    keyPrefixHint: 'Any Bearer key',
    apiFormat: 'openai_chat',
  },
];

const CATALOG_MAP = new Map(AI_PROVIDER_CATALOG.map((p) => [p.id, p]));

export function detectProviderFromKey(apiKey: string): ResolvedAiProvider | null {
  const trimmed = apiKey.trim();
  if (!trimmed) return null;
  if (trimmed.startsWith('sk-ant-')) return 'anthropic';
  if (trimmed.startsWith('AIza') || trimmed.startsWith('AQ.')) return 'gemini';
  if (trimmed.startsWith('gsk_')) return 'groq';
  if (trimmed.startsWith('sk-or-')) return 'openrouter';
  if (trimmed.startsWith('xai-')) return 'xai';
  if (trimmed.startsWith('sk-')) return 'openai';
  return null;
}

export function maskApiKey(apiKey: string): string {
  const trimmed = apiKey.trim();
  if (!trimmed) return '(local endpoint)';
  if (trimmed.length >= 12) {
    return `${trimmed.slice(0, 6)}••••${trimmed.slice(-4)}`;
  }
  return `••••${trimmed.slice(-2)}`;
}

function extractJsonObject(text: string): Record<string, unknown> | null {
  const cleaned = text
    .trim()
    .replace(/^```(?:json)?\s*/i, '')
    .replace(/\s*```$/i, '');
  try {
    return JSON.parse(cleaned) as Record<string, unknown>;
  } catch {
    const start = cleaned.indexOf('{');
    const end = cleaned.lastIndexOf('}');
    if (start >= 0 && end > start) {
      try {
        return JSON.parse(cleaned.slice(start, end + 1)) as Record<string, unknown>;
      } catch {
        return null;
      }
    }
    return null;
  }
}

export interface EnrichmentResult {
  provider: ResolvedAiProvider;
  model: string;
  rootCause: string;
  potentialImpact: string;
  recommendedFixes: string[];
}

export class AiProviderService {
  constructor(
    private readonly db: AegisDatabase,
    private readonly config: AegisConfig
  ) {}

  async getCatalogWithSeed(): Promise<void> {
    if (this.config.nodeEnv === 'test') return;
    const envGemini = this.config.aiEnvKeys.gemini;
    if (!envGemini) return;

    const hint = maskApiKey(envGemini);
    const existing = await this.db.get<{ id: string }>(
      `SELECT id FROM ai_provider_keys WHERE scope = 'platform' AND provider = 'gemini' AND key_hint = $1`,
      [hint]
    );
    if (existing) return;

    await this.addKey({
      scope: 'platform',
      orgId: null,
      provider: 'gemini',
      label: 'Platform Environment Gemini Key',
      apiKey: envGemini,
      model: 'gemini-3.5-flash-lite',
      priority: 10,
      enabled: true,
    }).catch(() => undefined);
  }

  getCatalog(): AiProviderCatalogEntry[] {
    return AI_PROVIDER_CATALOG;
  }

  async listKeys(params: {
    scope: 'platform' | 'organization';
    orgId?: string | null;
  }): Promise<AiProviderKeyRecord[]> {
    const rows =
      params.scope === 'platform'
        ? await this.db.all<Record<string, unknown>>(
            `SELECT * FROM ai_provider_keys WHERE scope = 'platform' ORDER BY priority ASC, created_at ASC`
          )
        : await this.db.all<Record<string, unknown>>(
            `SELECT * FROM ai_provider_keys WHERE scope = 'organization' AND org_id = $1 ORDER BY priority ASC, created_at ASC`,
            [params.orgId!]
          );

    return rows.map((r) => this.mapRow(r));
  }

  async getActiveSummary(orgId?: string | null): Promise<{
    connectedCount: number;
    activeProviders: string[];
    primaryLabel: string;
  }> {
    const active: string[] = [];
    if (orgId) {
      const orgRows = await this.db.all<{ provider: string; label: string }>(
        `SELECT provider, label FROM ai_provider_keys WHERE scope = 'organization' AND org_id = $1 AND enabled = 1 ORDER BY priority ASC`,
        [orgId]
      );
      for (const r of orgRows) active.push(`${r.provider}:${r.label}`);
    }
    const platRows = await this.db.all<{ provider: string; label: string }>(
      `SELECT provider, label FROM ai_provider_keys WHERE scope = 'platform' AND enabled = 1 ORDER BY priority ASC`
    );
    for (const r of platRows) active.push(`${r.provider}:${r.label}`);

    for (const [prov, key] of Object.entries(this.config.aiEnvKeys)) {
      if (key) active.push(`${prov}:env`);
    }

    return {
      connectedCount: active.length,
      activeProviders: active,
      primaryLabel:
        active.length > 0 ? active[0].split(':')[0] : 'local-autonomous-analyst-v1',
    };
  }

  async addKey(params: {
    scope: 'platform' | 'organization';
    orgId: string | null;
    provider: AiLlmProvider;
    label: string;
    apiKey: string;
    model?: string;
    baseUrl?: string | null;
    priority: number;
    enabled: boolean;
  }): Promise<AiProviderKeyRecord> {
    const trimmedKey = params.apiKey.trim();
    const customBase = params.baseUrl?.trim() || '';

    let resolvedProvider: ResolvedAiProvider;
    if (params.provider === 'auto') {
      const detected = detectProviderFromKey(trimmedKey);
      if (detected) {
        resolvedProvider = detected;
      } else if (customBase) {
        resolvedProvider = 'custom_openai_compatible';
      } else {
        throw Object.assign(
          new Error(
            'Could not auto-detect provider from key prefix. Select a provider (OpenAI, Claude, Gemini, etc.) or enter a custom Base URL.'
          ),
          { statusCode: 400 }
        );
      }
    } else {
      resolvedProvider = params.provider;
    }

    const catalog = CATALOG_MAP.get(resolvedProvider)!;
    if (catalog.requiresKey && trimmedKey.length < 4) {
      throw Object.assign(new Error(`API key is required for ${catalog.name}`), { statusCode: 400 });
    }

    const effectiveBaseUrl = (customBase || catalog.defaultBaseUrl).replace(/\/+$/, '');
    if (!effectiveBaseUrl) {
      throw Object.assign(new Error(`Base URL is required for ${catalog.name}`), { statusCode: 400 });
    }

    const ssrf = await validateOutboundUrl(effectiveBaseUrl, {
      allowLocalLoopback: this.config.allowLocalUpstreams,
    });
    if (!ssrf.safe) {
      throw Object.assign(new Error(`AI provider Base URL rejected by SSRF guard: ${ssrf.reason}`), {
        statusCode: 400,
      });
    }

    const effectiveModel = params.model?.trim() || catalog.defaultModel;
    const id = generateId('aikey');
    const now = new Date().toISOString();

    await this.db.run(
      `INSERT INTO ai_provider_keys (
        id, scope, org_id, provider, label, api_key_enc, key_hint, model, base_url,
        priority, enabled, status, last_error, last_tested_at, last_used_at, created_at, updated_at
      ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, NULL, NULL, NULL, $13, $14)`,
      [
        id,
        params.scope,
        params.orgId,
        resolvedProvider,
        params.label.trim(),
        encryptSecret(trimmedKey, this.config.masterSecret),
        maskApiKey(trimmedKey),
        effectiveModel,
        effectiveBaseUrl,
        params.priority,
        params.enabled ? 1 : 0,
        params.enabled ? 'configured' : 'disabled',
        now,
        now,
      ]
    );

    const row = (await this.db.get<Record<string, unknown>>(
      `SELECT * FROM ai_provider_keys WHERE id = $1`,
      [id]
    ))!;
    return this.mapRow(row);
  }

  async updateKey(params: {
    id: string;
    scope: 'platform' | 'organization';
    orgId: string | null;
    patch: {
      label?: string;
      apiKey?: string;
      model?: string;
      baseUrl?: string | null;
      priority?: number;
      enabled?: boolean;
    };
  }): Promise<AiProviderKeyRecord> {
    const existing = await this.getOwnedRow(params.id, params.scope, params.orgId);
    const catalog = CATALOG_MAP.get(existing.provider as ResolvedAiProvider)!;
    const nextBaseUrl =
      params.patch.baseUrl !== undefined
        ? (params.patch.baseUrl?.trim() || catalog.defaultBaseUrl).replace(/\/+$/, '')
        : String(existing.base_url);

    if (!nextBaseUrl) {
      throw Object.assign(new Error('Base URL cannot be empty'), { statusCode: 400 });
    }
    const ssrf = await validateOutboundUrl(nextBaseUrl, {
      allowLocalLoopback: this.config.allowLocalUpstreams,
    });
    if (!ssrf.safe) {
      throw Object.assign(new Error(`AI provider Base URL rejected by SSRF guard: ${ssrf.reason}`), {
        statusCode: 400,
      });
    }

    const nextKeyRaw =
      params.patch.apiKey !== undefined && params.patch.apiKey.trim().length > 0
        ? params.patch.apiKey.trim()
        : null;
    const nextEnabled =
      params.patch.enabled !== undefined ? params.patch.enabled : Number(existing.enabled) === 1;
    const nextStatus = nextEnabled
      ? String(existing.status) === 'disabled'
        ? 'configured'
        : String(existing.status)
      : 'disabled';
    const now = new Date().toISOString();

    await this.db.run(
      `UPDATE ai_provider_keys SET
         label = $1, model = $2, base_url = $3, priority = $4, enabled = $5, status = $6,
         api_key_enc = $7, key_hint = $8, updated_at = $9
       WHERE id = $10`,
      [
        params.patch.label?.trim() ?? String(existing.label),
        params.patch.model?.trim() ?? String(existing.model),
        nextBaseUrl,
        params.patch.priority ?? Number(existing.priority),
        nextEnabled ? 1 : 0,
        nextStatus,
        nextKeyRaw
          ? encryptSecret(nextKeyRaw, this.config.masterSecret)
          : String(existing.api_key_enc),
        nextKeyRaw ? maskApiKey(nextKeyRaw) : String(existing.key_hint),
        now,
        params.id,
      ]
    );

    const row = (await this.db.get<Record<string, unknown>>(
      `SELECT * FROM ai_provider_keys WHERE id = $1`,
      [params.id]
    ))!;
    return this.mapRow(row);
  }

  async deleteKey(params: {
    id: string;
    scope: 'platform' | 'organization';
    orgId: string | null;
  }): Promise<void> {
    await this.getOwnedRow(params.id, params.scope, params.orgId);
    await this.db.run(`DELETE FROM ai_provider_keys WHERE id = $1`, [params.id]);
  }

  async testKey(params: {
    id: string;
    scope: 'platform' | 'organization';
    orgId: string | null;
  }): Promise<{
    ok: boolean;
    provider: string;
    model: string;
    latencyMs: number;
    status: string;
    error: string | null;
    record: AiProviderKeyRecord;
  }> {
    const row = await this.getOwnedRow(params.id, params.scope, params.orgId);
    const provider = String(row.provider) as ResolvedAiProvider;
    const model = String(row.model);
    const baseUrl = String(row.base_url);
    const apiKey = decryptSecret(String(row.api_key_enc), this.config.masterSecret);

    const start = performance.now();
    const now = new Date().toISOString();
    try {
      await this.invokeProviderText({
        provider,
        model,
        baseUrl,
        apiKey,
        systemPrompt: 'Respond concisely with JSON only.',
        userPrompt: 'Return {"status":"ok"}',
        timeoutMs: 8000,
      });
      const latencyMs = Math.round((performance.now() - start) * 100) / 100;
      await this.db.run(
        `UPDATE ai_provider_keys SET status = 'connected', last_error = NULL, last_tested_at = $1, updated_at = $2 WHERE id = $3`,
        [now, now, params.id]
      );

      const updated = this.mapRow(
        (await this.db.get<Record<string, unknown>>(
          `SELECT * FROM ai_provider_keys WHERE id = $1`,
          [params.id]
        ))!
      );
      return { ok: true, provider, model, latencyMs, status: 'connected', error: null, record: updated };
    } catch (err) {
      const latencyMs = Math.round((performance.now() - start) * 100) / 100;
      const errMsg = (err as Error).message.slice(0, 300);
      await this.db.run(
        `UPDATE ai_provider_keys SET status = 'error', last_error = $1, last_tested_at = $2, updated_at = $3 WHERE id = $4`,
        [errMsg, now, now, params.id]
      );

      const updated = this.mapRow(
        (await this.db.get<Record<string, unknown>>(
          `SELECT * FROM ai_provider_keys WHERE id = $1`,
          [params.id]
        ))!
      );
      return { ok: false, provider, model, latencyMs, status: 'error', error: errMsg, record: updated };
    }
  }

  async enrichSecurityFinding(input: {
    orgId: string;
    systemPrompt: string;
    userPrompt: string;
  }): Promise<EnrichmentResult | null> {
    const candidates: Array<{
      id: string | null;
      provider: ResolvedAiProvider;
      model: string;
      baseUrl: string;
      apiKey: string;
    }> = [];

    const orgRows = await this.db.all<Record<string, unknown>>(
      `SELECT * FROM ai_provider_keys
       WHERE scope = 'organization' AND org_id = $1 AND enabled = 1
       ORDER BY priority ASC, created_at ASC`,
      [input.orgId]
    );

    const platRows = await this.db.all<Record<string, unknown>>(
      `SELECT * FROM ai_provider_keys
       WHERE scope = 'platform' AND enabled = 1
       ORDER BY priority ASC, created_at ASC`
    );

    for (const r of [...orgRows, ...platRows]) {
      try {
        candidates.push({
          id: String(r.id),
          provider: String(r.provider) as ResolvedAiProvider,
          model: String(r.model),
          baseUrl: String(r.base_url),
          apiKey: decryptSecret(String(r.api_key_enc), this.config.masterSecret),
        });
      } catch {
        // Ignore undecryptable legacy key
      }
    }

    for (const [prov, envVal] of Object.entries(this.config.aiEnvKeys)) {
      if (!envVal) continue;
      const cat = CATALOG_MAP.get(prov as ResolvedAiProvider);
      if (!cat) continue;
      candidates.push({
        id: null,
        provider: cat.id,
        model: cat.defaultModel,
        baseUrl: cat.defaultBaseUrl,
        apiKey: envVal,
      });
    }

    for (const candidate of candidates) {
      const now = new Date().toISOString();
      try {
        const rawText = await this.invokeProviderText({
          provider: candidate.provider,
          model: candidate.model,
          baseUrl: candidate.baseUrl,
          apiKey: candidate.apiKey,
          systemPrompt: input.systemPrompt,
          userPrompt: input.userPrompt,
          timeoutMs: 6000,
        });
        const parsed = extractJsonObject(rawText);
        if (
          parsed &&
          typeof parsed.rootCause === 'string' &&
          typeof parsed.potentialImpact === 'string' &&
          Array.isArray(parsed.recommendedFixes)
        ) {
          if (candidate.id) {
            await this.db.run(
              `UPDATE ai_provider_keys SET status = 'connected', last_error = NULL, last_used_at = $1, updated_at = $2 WHERE id = $3`,
              [now, now, candidate.id]
            );
          }
          return {
            provider: candidate.provider,
            model: candidate.model,
            rootCause: parsed.rootCause,
            potentialImpact: parsed.potentialImpact,
            recommendedFixes: parsed.recommendedFixes.map((x) => String(x)).slice(0, 5),
          };
        }
      } catch (err) {
        if (candidate.id) {
          await this.db.run(
            `UPDATE ai_provider_keys SET last_error = $1, updated_at = $2 WHERE id = $3`,
            [(err as Error).message.slice(0, 300), now, candidate.id]
          );
        }
      }
    }

    return null;
  }

  private async invokeProviderText(params: {
    provider: ResolvedAiProvider;
    model: string;
    baseUrl: string;
    apiKey: string;
    systemPrompt: string;
    userPrompt: string;
    timeoutMs: number;
  }): Promise<string> {
    const ssrf = await validateOutboundUrl(params.baseUrl, {
      allowLocalLoopback: this.config.allowLocalUpstreams,
      forbiddenLocalPorts: [this.config.port],
    });
    if (!ssrf.safe) {
      throw new Error(`Blocked outbound AI URL: ${ssrf.reason}`);
    }

    const catalog = CATALOG_MAP.get(params.provider);
    const apiFormat = catalog?.apiFormat ?? 'openai_chat';
    const base = params.baseUrl.replace(/\/+$/, '');

    if (apiFormat === 'gemini_generate_content') {
      const endpoint = `${base}/models/${encodeURIComponent(params.model)}:generateContent?key=${encodeURIComponent(params.apiKey)}`;
      const res = await ssrfSafeFetch(
        endpoint,
        {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({
            contents: [
              { role: 'user', parts: [{ text: `${params.systemPrompt}\n\n${params.userPrompt}` }] },
            ],
            generationConfig: { responseMimeType: 'application/json', temperature: 0.1 },
          }),
          signal: AbortSignal.timeout(params.timeoutMs),
        },
        { allowLocalLoopback: this.config.allowLocalUpstreams, allowRedirects: false }
      );
      if (!res.ok) {
        const errBody = await res.text();
        throw new Error(`Gemini HTTP ${res.status}: ${errBody.slice(0, 180)}`);
      }
      const data = (await res.json()) as {
        candidates?: Array<{ content?: { parts?: Array<{ text?: string }> } }>;
      };
      const text = data.candidates?.[0]?.content?.parts?.[0]?.text;
      if (!text) throw new Error('Gemini returned empty response');
      return text;
    }

    if (apiFormat === 'anthropic_messages') {
      const endpoint = base.endsWith('/messages') ? base : `${base}/messages`;
      const res = await ssrfSafeFetch(
        endpoint,
        {
          method: 'POST',
          headers: {
            'content-type': 'application/json',
            'x-api-key': params.apiKey,
            'anthropic-version': '2023-06-01',
          },
          body: JSON.stringify({
            model: params.model,
            max_tokens: 900,
            temperature: 0.1,
            system: params.systemPrompt,
            messages: [{ role: 'user', content: params.userPrompt }],
          }),
          signal: AbortSignal.timeout(params.timeoutMs),
        },
        { allowLocalLoopback: this.config.allowLocalUpstreams, allowRedirects: false }
      );
      if (!res.ok) {
        const errBody = await res.text();
        throw new Error(`Anthropic HTTP ${res.status}: ${errBody.slice(0, 180)}`);
      }
      const data = (await res.json()) as {
        content?: Array<{ type: string; text?: string }>;
      };
      const text = data.content
        ?.filter((b) => b.type === 'text' && b.text)
        .map((b) => b.text)
        .join('\n');
      if (!text) throw new Error('Anthropic returned empty response');
      return text;
    }

    // Standard OpenAI Chat Completions format (OpenAI, Groq, OpenRouter, DeepSeek, xAI, Mistral, Cohere, Ollama, Custom)
    const endpoint = base.endsWith('/chat/completions') ? base : `${base}/chat/completions`;
    const headers: Record<string, string> = {
      'content-type': 'application/json',
    };
    if (params.apiKey) {
      headers.authorization = `Bearer ${params.apiKey}`;
    }

    const res = await ssrfSafeFetch(
      endpoint,
      {
        method: 'POST',
        headers,
        body: JSON.stringify({
          model: params.model,
          temperature: 0.1,
          messages: [
            { role: 'system', content: params.systemPrompt },
            { role: 'user', content: params.userPrompt },
          ],
        }),
        signal: AbortSignal.timeout(params.timeoutMs),
      },
      { allowLocalLoopback: this.config.allowLocalUpstreams, allowRedirects: false }
    );
    if (!res.ok) {
      const errBody = await res.text();
      throw new Error(`${catalog?.name ?? params.provider} HTTP ${res.status}: ${errBody.slice(0, 180)}`);
    }
    const data = (await res.json()) as {
      choices?: Array<{ message?: { content?: string } }>;
    };
    const text = data.choices?.[0]?.message?.content;
    if (!text) throw new Error(`${catalog?.name ?? params.provider} returned empty completion`);
    return text;
  }

  private async getOwnedRow(
    id: string,
    scope: 'platform' | 'organization',
    orgId: string | null
  ): Promise<Record<string, unknown>> {
    const row =
      scope === 'platform'
        ? await this.db.get<Record<string, unknown>>(
            `SELECT * FROM ai_provider_keys WHERE id = $1 AND scope = 'platform'`,
            [id]
          )
        : await this.db.get<Record<string, unknown>>(
            `SELECT * FROM ai_provider_keys WHERE id = $1 AND scope = 'organization' AND org_id = $2`,
            [id, orgId!]
          );

    if (!row) {
      throw Object.assign(new Error('AI provider key not found'), { statusCode: 404 });
    }
    return row;
  }

  private mapRow(r: Record<string, unknown>): AiProviderKeyRecord {
    return {
      id: String(r.id),
      scope: r.scope as AiProviderKeyRecord['scope'],
      orgId: r.org_id ? String(r.org_id) : null,
      provider: String(r.provider) as AiProviderKeyRecord['provider'],
      label: String(r.label),
      keyHint: String(r.key_hint),
      model: String(r.model),
      baseUrl: String(r.base_url),
      priority: Number(r.priority),
      enabled: Number(r.enabled) === 1,
      status: String(r.status) as AiProviderKeyRecord['status'],
      lastError: r.last_error ? String(r.last_error) : null,
      lastTestedAt: r.last_tested_at ? String(r.last_tested_at) : null,
      lastUsedAt: r.last_used_at ? String(r.last_used_at) : null,
      createdAt: String(r.created_at),
      updatedAt: String(r.updated_at),
    };
  }
}
