'use client';

import React, { useState } from 'react';
import { Key, Plus, Server, Trash2, Users } from 'lucide-react';
import { AiProviderKeysPanel } from '@/components/AiProviderKeysPanel';
import { apiFetch } from '@/lib/api';
import type { DashboardBundle } from './types';

export function InfrastructurePanel({
  data,
  onRefresh,
}: {
  data: DashboardBundle;
  onRefresh: () => Promise<void>;
}) {
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [newKeyRaw, setNewKeyRaw] = useState<{ apiKey: string; signingSecret: string } | null>(null);

  // Project form
  const [projName, setProjName] = useState('');
  const [projUpstream, setProjUpstream] = useState('');
  const [projRoutes, setProjRoutes] = useState('/api/v1/health, /api/v1/orders');

  // Asset form
  const [assetName, setAssetName] = useState('');
  const [assetDomain, setAssetDomain] = useState('api');
  const [assetType, setAssetType] = useState('api_service');
  const [assetIdent, setAssetIdent] = useState('');

  // API key form
  const [keyName, setKeyName] = useState('');

  // Team member form
  const [memberEmail, setMemberEmail] = useState('');
  const [memberName, setMemberName] = useState('');
  const [memberRole, setMemberRole] = useState('analyst');
  const [memberPassword, setMemberPassword] = useState('');

  async function addProject(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await apiFetch('/api/v1/projects', {
        method: 'POST',
        body: JSON.stringify({
          name: projName,
          upstreamUrl: projUpstream.trim() ? projUpstream.trim() : null,
          registeredRoutes: projRoutes
            .split(',')
            .map((s) => s.trim())
            .filter(Boolean),
        }),
      });
      setProjName('');
      setProjUpstream('');
      await onRefresh();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function addAsset(e: React.FormEvent) {
    e.preventDefault();
    if (!data.projects[0]) return;
    setBusy(true);
    setError(null);
    try {
      await apiFetch('/api/v1/assets', {
        method: 'POST',
        body: JSON.stringify({
          projectId: data.projects[0].id,
          name: assetName,
          domain: assetDomain,
          assetType,
          identifier: assetIdent,
        }),
      });
      setAssetName('');
      setAssetIdent('');
      await onRefresh();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function createKey(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const res = await apiFetch<{ key: { apiKey: string; signingSecret: string } }>(
        '/api/v1/keys',
        {
          method: 'POST',
          body: JSON.stringify({
            name: keyName || 'Service Integration Key',
            projectId: data.projects[0]?.id ?? null,
            scopes: [
              'gateway:proxy',
              'gateway:inspect',
              'telemetry:ingest',
              'incidents:read',
              'reports:read',
            ],
          }),
        }
      );
      setNewKeyRaw({ apiKey: res.key.apiKey, signingSecret: res.key.signingSecret });
      setKeyName('');
      await onRefresh();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function revokeKey(id: string) {
    setBusy(true);
    try {
      await apiFetch(`/api/v1/keys/${id}`, { method: 'DELETE' });
      await onRefresh();
    } finally {
      setBusy(false);
    }
  }

  async function addMember(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await apiFetch('/api/v1/team', {
        method: 'POST',
        body: JSON.stringify({
          email: memberEmail,
          name: memberName,
          role: memberRole,
          password: memberPassword,
        }),
      });
      setMemberEmail('');
      setMemberName('');
      setMemberPassword('');
      await onRefresh();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-6">
      {error && (
        <div className="rounded-lg border border-[#e5484d]/50 bg-[#e5484d]/10 p-3 text-xs text-[#ff878a]">
          {error}
        </div>
      )}

      {newKeyRaw && (
        <div className="rounded-xl border border-[#30a46c]/50 bg-[#0d1612] p-4 text-xs">
          <div className="font-mono-tech text-[11px] font-semibold uppercase text-[#46c989]">
            New Scoped Central Credential Issued (Copy Now — Shown Once)
          </div>
          <div className="mt-2 space-y-1 font-mono-tech text-[11px] text-[#eceff4]">
            <div className="break-all">API Key: {newKeyRaw.apiKey}</div>
            <div className="break-all">HMAC Signing Secret: {newKeyRaw.signingSecret}</div>
          </div>
        </div>
      )}

      {/* Projects & Infrastructure Assets */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <div className="rounded-xl border border-[#1d232d] bg-[#0b0d12] p-5">
          <div className="mb-3 flex items-center gap-2 font-mono-tech text-xs uppercase tracking-wider text-[#eceff4]">
            <Server className="h-4 w-4 text-[#e5484d]" />
            Projects & Gateway Upstreams ({data.projects.length})
          </div>
          <form onSubmit={addProject} className="mb-4 space-y-2 border-b border-[#181d25] pb-4">
            <div className="grid grid-cols-2 gap-2">
              <input
                required
                value={projName}
                onChange={(e) => setProjName(e.target.value)}
                placeholder="Project name"
                className="rounded border border-[#232a36] bg-[#07090d] px-2.5 py-1.5 text-xs text-[#eceff4]"
              />
              <input
                value={projUpstream}
                onChange={(e) => setProjUpstream(e.target.value)}
                placeholder="Upstream URL (optional)"
                className="rounded border border-[#232a36] bg-[#07090d] px-2.5 py-1.5 text-xs text-[#eceff4]"
              />
            </div>
            <div className="flex gap-2">
              <input
                value={projRoutes}
                onChange={(e) => setProjRoutes(e.target.value)}
                placeholder="Registered API routes (comma separated)"
                className="flex-1 rounded border border-[#232a36] bg-[#07090d] px-2.5 py-1.5 font-mono-tech text-xs text-[#eceff4]"
              />
              <button
                disabled={busy}
                type="submit"
                className="flex items-center gap-1 rounded border border-[#2b3341] bg-[#151a23] px-3 py-1.5 text-xs text-[#eceff4]"
              >
                <Plus className="h-3.5 w-3.5" />
                Add
              </button>
            </div>
          </form>

          <div className="space-y-2">
            {data.projects.map((p) => (
              <div key={p.id} className="rounded-lg border border-[#1a2029] bg-[#0e1218] p-3 text-xs">
                <div className="flex items-center justify-between">
                  <span className="font-medium text-[#eceff4]">{p.name}</span>
                  <span className="font-mono-tech text-[10px] text-[#30a46c]">{p.slug}</span>
                </div>
                <div className="mt-1 font-mono-tech text-[11px] text-[#98a2b3]">
                  Upstream: {p.upstream_url || 'Inspection API only'}
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* Assets */}
        <div className="rounded-xl border border-[#1d232d] bg-[#0b0d12] p-5">
          <div className="mb-3 font-mono-tech text-xs uppercase tracking-wider text-[#eceff4]">
            Connected Infrastructure Assets ({data.assets.length})
          </div>
          <form onSubmit={addAsset} className="mb-4 space-y-2 border-b border-[#181d25] pb-4">
            <div className="grid grid-cols-2 gap-2">
              <input
                required
                value={assetName}
                onChange={(e) => setAssetName(e.target.value)}
                placeholder="Asset name (e.g. Orders Postgres)"
                className="rounded border border-[#232a36] bg-[#07090d] px-2.5 py-1.5 text-xs text-[#eceff4]"
              />
              <input
                required
                value={assetIdent}
                onChange={(e) => setAssetIdent(e.target.value)}
                placeholder="Service identifier (e.g. orders-postgres)"
                className="rounded border border-[#232a36] bg-[#07090d] px-2.5 py-1.5 font-mono-tech text-xs text-[#eceff4]"
              />
            </div>
            <div className="flex gap-2">
              <select
                value={assetDomain}
                onChange={(e) => setAssetDomain(e.target.value)}
                className="rounded border border-[#232a36] bg-[#07090d] px-2 py-1.5 text-xs text-[#eceff4]"
              >
                {['website', 'api', 'cdn_edge', 'backend', 'database', 'ai_agent', 'cloud'].map((d) => (
                  <option key={d}>{d}</option>
                ))}
              </select>
              <select
                value={assetType}
                onChange={(e) => setAssetType(e.target.value)}
                className="flex-1 rounded border border-[#232a36] bg-[#07090d] px-2 py-1.5 text-xs text-[#eceff4]"
              >
                {[
                  'website',
                  'api_service',
                  'cdn_edge',
                  'backend_server',
                  'database',
                  'ai_agent',
                  'cloud_account',
                  'kubernetes_cluster',
                ].map((t) => (
                  <option key={t}>{t}</option>
                ))}
              </select>
              <button
                disabled={busy}
                type="submit"
                className="flex items-center gap-1 rounded border border-[#2b3341] bg-[#151a23] px-3 py-1.5 text-xs text-[#eceff4]"
              >
                <Plus className="h-3.5 w-3.5" />
                Connect
              </button>
            </div>
          </form>

          <div className="max-h-56 space-y-2 overflow-y-auto pr-1">
            {data.assets.length === 0 ? (
              <div className="rounded border border-[#1a2029] bg-[#0e1218] p-3 text-xs text-[#667085]">
                No infrastructure assets registered yet. Register databases, AI agents, or cloud accounts to enable exact asset mapping.
              </div>
            ) : (
              data.assets.map((a) => (
                <div
                  key={String(a.id)}
                  className="flex items-center justify-between rounded-lg border border-[#1a2029] bg-[#0e1218] p-2.5 text-xs"
                >
                  <div>
                    <div className="font-medium text-[#eceff4]">{String(a.name)}</div>
                    <div className="font-mono-tech text-[10px] text-[#667085]">
                      {String(a.domain)} · {String(a.asset_type)} · {String(a.identifier)}
                    </div>
                  </div>
                  <span
                    className={`font-mono-tech text-[10px] uppercase ${
                      a.status === 'critical'
                        ? 'text-[#e5484d]'
                        : a.status === 'at_risk'
                          ? 'text-[#e5a93c]'
                          : 'text-[#30a46c]'
                    }`}
                  >
                    {String(a.status)}
                  </span>
                </div>
              ))
            )}
          </div>
        </div>
      </div>

      {/* API Keys & Team RBAC */}
      <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
        <div className="rounded-xl border border-[#1d232d] bg-[#0b0d12] p-5">
          <div className="mb-3 flex items-center gap-2 font-mono-tech text-xs uppercase tracking-wider text-[#eceff4]">
            <Key className="h-4 w-4 text-[#e5a93c]" />
            Scoped Central API Credentials ({data.keys.length})
          </div>
          <form onSubmit={createKey} className="mb-4 flex gap-2">
            <input
              required
              value={keyName}
              onChange={(e) => setKeyName(e.target.value)}
              placeholder="Credential name (e.g. Production Gateway)"
              className="flex-1 rounded border border-[#232a36] bg-[#07090d] px-2.5 py-1.5 text-xs text-[#eceff4]"
            />
            <button
              disabled={busy}
              type="submit"
              className="rounded border border-[#2b3341] bg-[#151a23] px-3 py-1.5 text-xs text-[#eceff4]"
            >
              Generate Key
            </button>
          </form>

          <div className="space-y-2">
            {data.keys.map((k) => (
              <div
                key={String(k.id)}
                className="flex items-center justify-between rounded-lg border border-[#1a2029] bg-[#0e1218] p-2.5 text-xs"
              >
                <div>
                  <div className="font-medium text-[#eceff4]">{String(k.name)}</div>
                  <div className="font-mono-tech text-[10px] text-[#667085]">
                    {String(k.key_prefix)}... · {String(k.status).toUpperCase()}
                  </div>
                </div>
                {k.status === 'active' && (
                  <button
                    disabled={busy}
                    onClick={() => revokeKey(String(k.id))}
                    className="flex items-center gap-1 rounded border border-[#e5484d]/40 bg-[#e5484d]/10 px-2 py-1 text-[11px] text-[#ff878a]"
                  >
                    <Trash2 className="h-3 w-3" />
                    Revoke
                  </button>
                )}
              </div>
            ))}
          </div>
        </div>

        {/* Team Members */}
        <div className="rounded-xl border border-[#1d232d] bg-[#0b0d12] p-5">
          <div className="mb-3 flex items-center gap-2 font-mono-tech text-xs uppercase tracking-wider text-[#eceff4]">
            <Users className="h-4 w-4 text-[#30a46c]" />
            Team & Role-Based Access Control ({data.members.length})
          </div>
          <form onSubmit={addMember} className="mb-4 space-y-2 border-b border-[#181d25] pb-4">
            <div className="grid grid-cols-2 gap-2">
              <input
                required
                value={memberName}
                onChange={(e) => setMemberName(e.target.value)}
                placeholder="Full name"
                className="rounded border border-[#232a36] bg-[#07090d] px-2.5 py-1.5 text-xs text-[#eceff4]"
              />
              <input
                required
                type="email"
                value={memberEmail}
                onChange={(e) => setMemberEmail(e.target.value)}
                placeholder="Email"
                className="rounded border border-[#232a36] bg-[#07090d] px-2.5 py-1.5 text-xs text-[#eceff4]"
              />
            </div>
            <div className="flex gap-2">
              <select
                value={memberRole}
                onChange={(e) => setMemberRole(e.target.value)}
                className="rounded border border-[#232a36] bg-[#07090d] px-2.5 py-1.5 text-xs text-[#eceff4]"
              >
                <option value="admin">admin</option>
                <option value="analyst">analyst</option>
                <option value="viewer">viewer</option>
              </select>
              <input
                required
                minLength={10}
                type="password"
                value={memberPassword}
                onChange={(e) => setMemberPassword(e.target.value)}
                placeholder="Temp password (min 10)"
                className="flex-1 rounded border border-[#232a36] bg-[#07090d] px-2.5 py-1.5 text-xs text-[#eceff4]"
              />
              <button
                disabled={busy}
                type="submit"
                className="rounded border border-[#2b3341] bg-[#151a23] px-3 py-1.5 text-xs text-[#eceff4]"
              >
                Invite
              </button>
            </div>
          </form>

          <div className="space-y-2">
            {data.members.map((m) => (
              <div
                key={String(m.id)}
                className="flex items-center justify-between rounded-lg border border-[#1a2029] bg-[#0e1218] p-2.5 text-xs"
              >
                <div>
                  <span className="font-medium text-[#eceff4]">{String(m.name)}</span>
                  <span className="ml-2 font-mono-tech text-[11px] text-[#667085]">
                    {String(m.email)}
                  </span>
                </div>
                <span className="rounded border border-[#232a36] bg-[#131820] px-2 py-0.5 font-mono-tech text-[10px] uppercase text-[#d0d7e2]">
                  {String(m.role)}
                </span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* BYOK AI Provider API Keys */}
      <AiProviderKeysPanel mode="organization" onChanged={onRefresh} />

      {/* Organization Audit Trail */}
      <div className="rounded-xl border border-[#1d232d] bg-[#0b0d12] p-5">
        <div className="mb-3 font-mono-tech text-xs uppercase tracking-wider text-[#eceff4]">
          Organization Immutable Audit Trail ({data.auditLogs.length})
        </div>
        <div className="max-h-60 space-y-1.5 overflow-y-auto pr-1 font-mono-tech text-[11px]">
          {data.auditLogs.slice(0, 40).map((log) => (
            <div
              key={String(log.id)}
              className="flex flex-wrap items-center justify-between gap-2 rounded border border-[#161b23] bg-[#080a0e] px-3 py-2"
            >
              <span className="text-[#eceff4]">
                {String(log.action)}{' '}
                <span className="text-[#667085]">({String(log.target_type)})</span>
              </span>
              <span className="text-[#98a2b3]">
                {String(log.actor_email ?? 'system')} ·{' '}
                {new Date(String(log.created_at)).toLocaleString()}
              </span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}
