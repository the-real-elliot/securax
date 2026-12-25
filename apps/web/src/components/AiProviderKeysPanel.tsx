'use client';

import React, { useCallback, useEffect, useState } from 'react';
import { CheckCircle2, Eye, EyeOff, KeyRound, Play, Plus, Power, Trash2 } from 'lucide-react';
import type { AiLlmProvider, AiProviderKeyRecord } from '@aegis/shared';
import { IntegrationBadge } from '@/components/StatusBadge';
import { apiFetch } from '@/lib/api';

interface CatalogItem {
  id: Exclude<AiLlmProvider, 'auto'>;
  name: string;
  defaultModel: string;
  defaultBaseUrl: string;
  requiresKey: boolean;
  keyPrefixHint: string;
}

interface AiProvidersResponse {
  keys: AiProviderKeyRecord[];
  catalog: CatalogItem[];
  summary: {
    connectedCount: number;
    activeProviders: string[];
    primaryLabel: string;
  };
}

function guessProviderFromPrefix(key: string): string | null {
  const k = key.trim();
  if (!k) return null;
  if (k.startsWith('sk-ant-')) return 'Anthropic (Claude)';
  if (k.startsWith('AIza') || k.startsWith('AQ.')) return 'Google Gemini';
  if (k.startsWith('gsk_')) return 'Groq Cloud';
  if (k.startsWith('sk-or-')) return 'OpenRouter';
  if (k.startsWith('xai-')) return 'xAI (Grok)';
  if (k.startsWith('sk-')) return 'OpenAI (GPT)';
  return null;
}

export function AiProviderKeysPanel({
  mode,
  onChanged,
}: {
  mode: 'platform' | 'organization';
  onChanged?: () => Promise<void>;
}) {
  const isPlatform = mode === 'platform';
  const baseEndpoint = isPlatform ? '/api/v1/platform/ai-providers' : '/api/v1/ai-providers';

  const [keys, setKeys] = useState<AiProviderKeyRecord[]>([]);
  const [catalog, setCatalog] = useState<CatalogItem[]>([]);
  const [summary, setSummary] = useState<AiProvidersResponse['summary'] | null>(null);
  const [provider, setProvider] = useState<AiLlmProvider>('auto');
  const [label, setLabel] = useState('');
  const [apiKey, setApiKey] = useState('');
  const [showKey, setShowKey] = useState(false);
  const [model, setModel] = useState('');
  const [baseUrl, setBaseUrl] = useState('');
  const [priority, setPriority] = useState('100');
  const [busy, setBusy] = useState(false);
  const [testingId, setTestingId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  const loadProviders = useCallback(async () => {
    try {
      const res = await apiFetch<AiProvidersResponse>(baseEndpoint, { platform: isPlatform });
      setKeys(res.keys);
      setCatalog(res.catalog);
      setSummary(res.summary);
    } catch (err) {
      setError((err as Error).message);
    }
  }, [baseEndpoint, isPlatform]);

  useEffect(() => {
    loadProviders();
  }, [loadProviders]);

  function handleProviderChange(next: AiLlmProvider) {
    setProvider(next);
    const match = catalog.find((c) => c.id === next);
    if (match) {
      setModel(match.defaultModel);
      setBaseUrl(match.defaultBaseUrl);
    } else if (next === 'auto') {
      setModel('');
      setBaseUrl('');
    }
  }

  const detectedHint = provider === 'auto' ? guessProviderFromPrefix(apiKey) : null;
  const selectedCatalog = catalog.find((c) => c.id === provider);

  async function handleAdd(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await apiFetch<{ key: AiProviderKeyRecord }>(baseEndpoint, {
        method: 'POST',
        platform: isPlatform,
        body: JSON.stringify({
          provider,
          label: label.trim() || `${selectedCatalog?.name ?? detectedHint ?? 'Custom AI'} Key`,
          apiKey: apiKey.trim(),
          model: model.trim() || undefined,
          baseUrl: baseUrl.trim() || undefined,
          priority: Number(priority) || 100,
          enabled: true,
        }),
      });
      setLabel('');
      setApiKey('');
      setShowKey(false);
      setNotice(
        `Saved ${res.key.provider.toUpperCase()} (${res.key.model}) encrypted at rest (${res.key.keyHint}).`
      );
      await loadProviders();
      if (onChanged) await onChanged();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function handleTest(id: string) {
    setTestingId(id);
    setError(null);
    setNotice(null);
    try {
      const res = await apiFetch<{
        ok: boolean;
        provider: string;
        model: string;
        latencyMs: number;
        error: string | null;
      }>(`${baseEndpoint}/${id}/test`, {
        method: 'POST',
        platform: isPlatform,
        body: '{}',
      });
      if (res.ok) {
        setNotice(
          `Connection verified: ${res.provider.toUpperCase()} (${res.model}) responded in ${res.latencyMs}ms.`
        );
      } else {
        setError(`Provider test failed (${res.provider}): ${res.error ?? 'Unknown error'}`);
      }
      await loadProviders();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setTestingId(null);
    }
  }

  async function handleToggle(rec: AiProviderKeyRecord) {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      await apiFetch(`${baseEndpoint}/${rec.id}`, {
        method: 'PATCH',
        platform: isPlatform,
        body: JSON.stringify({ enabled: !rec.enabled }),
      });
      await loadProviders();
      if (onChanged) await onChanged();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function handleDelete(id: string) {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      await apiFetch(`${baseEndpoint}/${id}`, {
        method: 'DELETE',
        platform: isPlatform,
      });
      setNotice('AI provider key removed.');
      await loadProviders();
      if (onChanged) await onChanged();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="rounded-lg border border-[#1d2028] bg-[#0b0c10]">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#1d2028] px-5 py-4">
        <div>
          <div className="text-xs font-semibold text-[#f4f5f7]">
            {isPlatform
              ? 'Universal AI Security Engine Keys (Platform-Wide)'
              : 'Organization AI Provider Keys (BYOK)'}
          </div>
          <p className="mt-1 text-xs text-[#a1a7b3]">
            Configure OpenAI, Anthropic Claude, Google Gemini, Groq, OpenRouter, DeepSeek, xAI,
            Mistral, Cohere, Ollama, or custom OpenAI-compatible endpoints. Keys are encrypted with
            AES-256-GCM; analysis falls back to deterministic local processing if unconfigured.
          </p>
        </div>

        <div className="rounded border border-[#1d2028] bg-[#050507] px-3 py-1.5 font-mono-tech text-[11px] text-[#a1a7b3]">
          Active Engine:{' '}
          <strong className={summary && summary.connectedCount > 0 ? 'text-[#4ade80]' : 'text-[#f4f5f7]'}>
            {summary?.primaryLabel ?? 'local-autonomous-analyst-v1'}
          </strong>
        </div>
      </div>

      <div className="space-y-4 p-5">
        {notice && (
          <div className="flex items-center gap-2 rounded border border-[#22c55e]/40 bg-[#22c55e]/10 px-3 py-2 text-xs text-[#4ade80]">
            <CheckCircle2 className="h-3.5 w-3.5 shrink-0" />
            <span>{notice}</span>
          </div>
        )}

        {error && (
          <div className="rounded border border-[#dc2626]/50 bg-[#dc2626]/10 px-3 py-2 text-xs text-[#fca5a5]">
            {error}
          </div>
        )}

        {/* Add Key Form */}
        <form onSubmit={handleAdd} className="space-y-3 rounded border border-[#1d2028] bg-[#07080b] p-4">
          <div className="grid grid-cols-1 gap-3 md:grid-cols-4">
            <div>
              <label className="mb-1 block font-mono-tech text-[10px] uppercase text-[#6b7280]">
                Provider
              </label>
              <select
                value={provider}
                onChange={(e) => handleProviderChange(e.target.value as AiLlmProvider)}
                className="w-full rounded border border-[#2c313d] bg-[#050507] px-2.5 py-2 text-xs text-[#f4f5f7]"
              >
                <option value="auto">Auto-Detect from Key Prefix</option>
                {catalog.map((c) => (
                  <option key={c.id} value={c.id}>
                    {c.name}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <label className="mb-1 block font-mono-tech text-[10px] uppercase text-[#6b7280]">
                Label
              </label>
              <input
                required
                value={label}
                onChange={(e) => setLabel(e.target.value)}
                placeholder="Primary Production Key"
                className="w-full rounded border border-[#2c313d] bg-[#050507] px-3 py-2 text-xs text-[#f4f5f7]"
              />
            </div>

            <div className="md:col-span-2">
              <div className="mb-1 flex items-center justify-between">
                <label className="font-mono-tech text-[10px] uppercase text-[#6b7280]">
                  API Key {selectedCatalog && !selectedCatalog.requiresKey ? '(Optional for Local)' : ''}
                </label>
                {detectedHint && (
                  <span className="font-mono-tech text-[10px] text-[#4ade80]">
                    Detected: {detectedHint}
                  </span>
                )}
              </div>
              <div className="relative flex items-center">
                <input
                  required={!selectedCatalog || selectedCatalog.requiresKey}
                  type={showKey ? 'text' : 'password'}
                  value={apiKey}
                  onChange={(e) => setApiKey(e.target.value)}
                  placeholder={
                    selectedCatalog?.keyPrefixHint ??
                    'sk-..., sk-ant-..., AIza..., gsk_..., sk-or-..., xai-...'
                  }
                  className="w-full rounded border border-[#2c313d] bg-[#050507] py-2 pl-3 pr-9 font-mono-tech text-xs text-[#f4f5f7]"
                />
                <button
                  type="button"
                  onClick={() => setShowKey((s) => !s)}
                  aria-label="Toggle API key visibility"
                  className="absolute right-2.5 text-[#6b7280] hover:text-[#f4f5f7]"
                >
                  {showKey ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
                </button>
              </div>
            </div>
          </div>

          <div className="grid grid-cols-1 gap-3 md:grid-cols-12">
            <div className="md:col-span-4">
              <label className="mb-1 block font-mono-tech text-[10px] uppercase text-[#6b7280]">
                Model ID
              </label>
              <input
                value={model}
                onChange={(e) => setModel(e.target.value)}
                placeholder={selectedCatalog?.defaultModel || 'Default model'}
                className="w-full rounded border border-[#2c313d] bg-[#050507] px-3 py-2 font-mono-tech text-xs text-[#f4f5f7]"
              />
            </div>

            <div className="md:col-span-5">
              <label className="mb-1 block font-mono-tech text-[10px] uppercase text-[#6b7280]">
                Endpoint Base URL
              </label>
              <input
                value={baseUrl}
                onChange={(e) => setBaseUrl(e.target.value)}
                placeholder={selectedCatalog?.defaultBaseUrl || 'https://api.openai.com/v1'}
                className="w-full rounded border border-[#2c313d] bg-[#050507] px-3 py-2 font-mono-tech text-xs text-[#f4f5f7]"
              />
            </div>

            <div className="md:col-span-1">
              <label className="mb-1 block font-mono-tech text-[10px] uppercase text-[#6b7280]">
                Priority
              </label>
              <input
                type="number"
                min={1}
                max={1000}
                value={priority}
                onChange={(e) => setPriority(e.target.value)}
                className="w-full rounded border border-[#2c313d] bg-[#050507] px-2.5 py-2 font-mono-tech text-xs text-[#f4f5f7]"
              />
            </div>

            <div className="flex items-end md:col-span-2">
              <button
                disabled={busy}
                type="submit"
                className="flex w-full items-center justify-center gap-1.5 rounded border border-[#dc2626] bg-[#dc2626] px-3 py-2 text-xs font-medium text-white hover:bg-[#b91c1c] disabled:opacity-50"
              >
                <Plus className="h-3.5 w-3.5" />
                Save Key
              </button>
            </div>
          </div>
        </form>

        {/* Configured Keys Table */}
        {keys.length === 0 ? (
          <div className="rounded border border-[#1d2028] bg-[#07080b] p-4 text-xs text-[#6b7280]">
            No external AI API keys stored. System uses local deterministic analysis until a
            provider key is configured and verified.
          </div>
        ) : (
          <div className="overflow-x-auto rounded border border-[#1d2028]">
            <table className="w-full min-w-[680px] text-left text-xs">
              <thead className="border-b border-[#1d2028] bg-[#111319] font-mono-tech text-[10px] uppercase tracking-wider text-[#6b7280]">
                <tr>
                  <th className="px-3.5 py-2.5">Label &amp; Key</th>
                  <th className="px-3.5 py-2.5">Provider</th>
                  <th className="px-3.5 py-2.5">Model &amp; Endpoint</th>
                  <th className="px-3.5 py-2.5">Status</th>
                  <th className="px-3.5 py-2.5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#161820]">
                {keys.map((k) => {
                  const statusBadge =
                    k.status === 'connected'
                      ? 'connected'
                      : k.status === 'error'
                        ? 'degraded'
                        : k.enabled
                          ? 'pending_credentials'
                          : 'disabled';
                  return (
                    <tr key={k.id} className="hover:bg-[#111319]/60">
                      <td className="px-3.5 py-2.5">
                        <div className="flex items-center gap-1.5 font-medium text-[#f4f5f7]">
                          <KeyRound className="h-3.5 w-3.5 shrink-0 text-[#d97706]" />
                          <span>{k.label}</span>
                        </div>
                        <div className="mt-0.5 font-mono-tech text-[10px] text-[#6b7280]">
                          {k.keyHint} · Priority {k.priority}
                        </div>
                      </td>
                      <td className="px-3.5 py-2.5 font-mono-tech text-[11px] uppercase text-[#d1d5db]">
                        {k.provider}
                      </td>
                      <td className="max-w-xs px-3.5 py-2.5">
                        <div className="truncate font-mono-tech text-[11px] text-[#f4f5f7]">
                          {k.model}
                        </div>
                        <div className="truncate font-mono-tech text-[10px] text-[#6b7280]">
                          {k.baseUrl}
                        </div>
                        {k.lastError && (
                          <div className="mt-0.5 truncate font-mono-tech text-[10px] text-[#f87171]">
                            {k.lastError}
                          </div>
                        )}
                      </td>
                      <td className="px-3.5 py-2.5">
                        <IntegrationBadge status={statusBadge} />
                      </td>
                      <td className="px-3.5 py-2.5">
                        <div className="flex items-center justify-end gap-1.5">
                          <button
                            type="button"
                            disabled={testingId === k.id || busy}
                            onClick={() => handleTest(k.id)}
                            className="inline-flex items-center gap-1 rounded border border-[#2c313d] bg-[#111319] px-2 py-1 text-[11px] text-[#d1d5db] hover:border-[#4b5563] disabled:opacity-50"
                          >
                            <Play className="h-3 w-3 text-[#4ade80]" />
                            {testingId === k.id ? 'Testing...' : 'Test'}
                          </button>
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => handleToggle(k)}
                            className="inline-flex items-center gap-1 rounded border border-[#2c313d] bg-[#111319] px-2 py-1 text-[11px] text-[#a1a7b3] hover:text-[#f4f5f7] disabled:opacity-50"
                          >
                            <Power className="h-3 w-3" />
                            {k.enabled ? 'Disable' : 'Enable'}
                          </button>
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => handleDelete(k.id)}
                            className="inline-flex items-center gap-1 rounded border border-[#dc2626]/40 bg-[#dc2626]/10 px-2 py-1 text-[11px] text-[#f87171] hover:bg-[#dc2626]/20 disabled:opacity-50"
                          >
                            <Trash2 className="h-3 w-3" />
                            Delete
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
