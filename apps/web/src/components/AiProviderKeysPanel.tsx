'use client';

import React, { useCallback, useEffect, useState } from 'react';
import { CheckCircle2, Eye, EyeOff, KeyRound, Play, Plus, Power, Sparkles, Trash2 } from 'lucide-react';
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
  if (k.startsWith('AIza')) return 'Google Gemini';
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
    <div className="rounded-xl border border-[#1d232d] bg-[#0b0d12] p-5">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#181d25] pb-3">
        <div>
          <div className="flex items-center gap-2 font-mono-tech text-xs uppercase tracking-wider text-[#eceff4]">
            <Sparkles className="h-4 w-4 text-[#e5484d]" />
            {isPlatform
              ? 'Universal AI Security Engine Keys (Platform-Wide LLM Providers)'
              : 'Organization AI Analyst Keys (BYOK Override — OpenAI / Claude / Gemini / Custom)'}
          </div>
          <p className="mt-1 text-xs text-[#98a2b3]">
            Plug in any AI API key (OpenAI GPT, Anthropic Claude, Google Gemini, Groq, OpenRouter,
            DeepSeek, xAI Grok, Mistral, Cohere, Ollama, or any OpenAI-compatible endpoint). Stored
            encrypted with AES-256-GCM; falls back cleanly to local deterministic analyst if
            unconfigured or offline.
          </p>
        </div>

        <div className="rounded border border-[#232a36] bg-[#0f1319] px-3 py-1.5 font-mono-tech text-[11px] text-[#98a2b3]">
          PRIMARY:{' '}
          <strong className={summary && summary.connectedCount > 0 ? 'text-[#30a46c]' : 'text-[#eceff4]'}>
            {summary?.primaryLabel ?? 'local-autonomous-analyst-v1'}
          </strong>
        </div>
      </div>

      {notice && (
        <div className="mt-3 flex items-center gap-2 rounded-lg border border-[#30a46c]/50 bg-[#30a46c]/10 px-3 py-2 text-xs text-[#46c989]">
          <CheckCircle2 className="h-3.5 w-3.5 shrink-0" />
          <span>{notice}</span>
        </div>
      )}

      {error && (
        <div className="mt-3 rounded-lg border border-[#e5484d]/50 bg-[#e5484d]/10 px-3 py-2 text-xs text-[#ff878a]">
          {error}
        </div>
      )}

      {/* Add Key Form */}
      <form onSubmit={handleAdd} className="mt-4 space-y-3 rounded-lg border border-[#1a2029] bg-[#080a0e] p-4">
        <div className="grid grid-cols-1 gap-3 md:grid-cols-4">
          <div>
            <label className="mb-1 block font-mono-tech text-[10px] uppercase text-[#667085]">
              AI Provider Type
            </label>
            <select
              value={provider}
              onChange={(e) => handleProviderChange(e.target.value as AiLlmProvider)}
              className="w-full rounded border border-[#232a36] bg-[#060709] px-2.5 py-2 text-xs text-[#eceff4]"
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
            <label className="mb-1 block font-mono-tech text-[10px] uppercase text-[#667085]">
              Key Label
            </label>
            <input
              required
              value={label}
              onChange={(e) => setLabel(e.target.value)}
              placeholder="e.g. Primary OpenAI / Claude Key"
              className="w-full rounded border border-[#232a36] bg-[#060709] px-3 py-2 text-xs text-[#eceff4]"
            />
          </div>

          <div className="md:col-span-2">
            <div className="mb-1 flex items-center justify-between">
              <label className="font-mono-tech text-[10px] uppercase text-[#667085]">
                API Key {selectedCatalog && !selectedCatalog.requiresKey ? '(Optional for Local)' : ''}
              </label>
              {detectedHint && (
                <span className="font-mono-tech text-[10px] text-[#30a46c]">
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
                  'Paste sk-..., sk-ant-..., AIza..., gsk_..., sk-or-..., xai-...'
                }
                className="w-full rounded border border-[#232a36] bg-[#060709] py-2 pl-3 pr-9 font-mono-tech text-xs text-[#eceff4]"
              />
              <button
                type="button"
                onClick={() => setShowKey((s) => !s)}
                aria-label="Toggle API key visibility"
                className="absolute right-2.5 text-[#667085] hover:text-[#eceff4]"
              >
                {showKey ? <EyeOff className="h-3.5 w-3.5" /> : <Eye className="h-3.5 w-3.5" />}
              </button>
            </div>
          </div>
        </div>

        <div className="grid grid-cols-1 gap-3 md:grid-cols-12">
          <div className="md:col-span-4">
            <label className="mb-1 block font-mono-tech text-[10px] uppercase text-[#667085]">
              Model ID
            </label>
            <input
              value={model}
              onChange={(e) => setModel(e.target.value)}
              placeholder={selectedCatalog?.defaultModel || 'Auto default (e.g. gpt-4o-mini)'}
              className="w-full rounded border border-[#232a36] bg-[#060709] px-3 py-2 font-mono-tech text-xs text-[#eceff4]"
            />
          </div>

          <div className="md:col-span-5">
            <label className="mb-1 block font-mono-tech text-[10px] uppercase text-[#667085]">
              Endpoint Base URL (Custom / Proxy / Azure / Ollama)
            </label>
            <input
              value={baseUrl}
              onChange={(e) => setBaseUrl(e.target.value)}
              placeholder={selectedCatalog?.defaultBaseUrl || 'https://api.openai.com/v1'}
              className="w-full rounded border border-[#232a36] bg-[#060709] px-3 py-2 font-mono-tech text-xs text-[#eceff4]"
            />
          </div>

          <div className="md:col-span-1">
            <label className="mb-1 block font-mono-tech text-[10px] uppercase text-[#667085]">
              Priority
            </label>
            <input
              type="number"
              min={1}
              max={1000}
              value={priority}
              onChange={(e) => setPriority(e.target.value)}
              className="w-full rounded border border-[#232a36] bg-[#060709] px-2.5 py-2 font-mono-tech text-xs text-[#eceff4]"
            />
          </div>

          <div className="flex items-end md:col-span-2">
            <button
              disabled={busy}
              type="submit"
              className="flex w-full items-center justify-center gap-1.5 rounded-lg border border-[#e5484d]/50 bg-[#e5484d]/15 px-3 py-2 text-xs font-medium text-[#eceff4] hover:bg-[#e5484d]/25 disabled:opacity-50"
            >
              <Plus className="h-3.5 w-3.5" />
              Save AI Key
            </button>
          </div>
        </div>
      </form>

      {/* Configured Keys List */}
      <div className="mt-4 space-y-2">
        {keys.length === 0 ? (
          <div className="rounded-lg border border-[#1a2029] bg-[#0e1218] p-4 text-xs text-[#667085]">
            No external AI API keys stored yet. Add any OpenAI, Claude, Gemini, Groq, OpenRouter,
            DeepSeek, xAI, Ollama, or custom OpenAI-compatible key above to enable LLM-enriched
            incident root-cause analysis.
          </div>
        ) : (
          keys.map((k) => {
            const statusBadge =
              k.status === 'connected'
                ? 'connected'
                : k.status === 'error'
                  ? 'degraded'
                  : k.enabled
                    ? 'pending_credentials'
                    : 'disabled';
            return (
              <div
                key={k.id}
                className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-[#1a2029] bg-[#0e1218] p-3 text-xs"
              >
                <div className="min-w-0 space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <KeyRound className="h-3.5 w-3.5 shrink-0 text-[#e5a93c]" />
                    <span className="font-medium text-[#eceff4]">{k.label}</span>
                    <span className="rounded border border-[#232a36] bg-[#141820] px-2 py-0.5 font-mono-tech text-[10px] uppercase text-[#d0d7e2]">
                      {k.provider}
                    </span>
                    <IntegrationBadge status={statusBadge} />
                    <span className="font-mono-tech text-[10px] text-[#667085]">
                      P{k.priority}
                    </span>
                  </div>
                  <div className="break-all font-mono-tech text-[11px] text-[#98a2b3]">
                    {k.keyHint} · Model: <span className="text-[#eceff4]">{k.model}</span> · Endpoint:{' '}
                    {k.baseUrl}
                  </div>
                  {k.lastError && (
                    <div className="break-all font-mono-tech text-[10px] text-[#ff878a]">
                      Last error: {k.lastError}
                    </div>
                  )}
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  <button
                    type="button"
                    disabled={testingId === k.id || busy}
                    onClick={() => handleTest(k.id)}
                    className="flex items-center gap-1 rounded border border-[#2b3341] bg-[#141820] px-2.5 py-1 text-[11px] text-[#d0d7e2] hover:border-[#3d495d] disabled:opacity-50"
                  >
                    <Play className="h-3 w-3 text-[#30a46c]" />
                    {testingId === k.id ? 'Testing...' : 'Test Key'}
                  </button>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => handleToggle(k)}
                    className="flex items-center gap-1 rounded border border-[#2b3341] bg-[#141820] px-2.5 py-1 text-[11px] text-[#98a2b3] hover:text-[#eceff4] disabled:opacity-50"
                  >
                    <Power className="h-3 w-3" />
                    {k.enabled ? 'Disable' : 'Enable'}
                  </button>
                  <button
                    type="button"
                    disabled={busy}
                    onClick={() => handleDelete(k.id)}
                    className="flex items-center gap-1 rounded border border-[#e5484d]/40 bg-[#e5484d]/10 px-2.5 py-1 text-[11px] text-[#ff878a] hover:bg-[#e5484d]/20 disabled:opacity-50"
                  >
                    <Trash2 className="h-3 w-3" />
                    Delete
                  </button>
                </div>
              </div>
            );
          })
        )}
      </div>
    </div>
  );
}
