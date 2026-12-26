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
  const [newKeyRaw, setNewKeyRaw] = useState<{ apiKey: string; signingSecret: string } | null>(
    null
  );

  const [projName, setProjName] = useState('');
  const [projUpstream, setProjUpstream] = useState('');
  const [projRoutes, setProjRoutes] = useState('/api/v1/health, /api/v1/orders');

  const [assetName, setAssetName] = useState('');
  const [assetDomain, setAssetDomain] = useState('api');
  const [assetType, setAssetType] = useState('api_service');
  const [assetIdent, setAssetIdent] = useState('');

  const [keyName, setKeyName] = useState('');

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
        <div className="rounded border border-[#dc2626]/50 bg-[#dc2626]/10 p-3 text-xs text-[#fca5a5]">
          {error}
        </div>
      )}

      {newKeyRaw && (
        <div className="rounded-lg border border-[#22c55e]/50 bg-[#08130c] p-4 text-xs">
          <div className="font-mono-tech text-[11px] font-semibold uppercase text-[#4ade80]">
            New Scoped Central Credential Issued (Copy Now — Shown Once)
          </div>
          <div className="mt-2 space-y-1 font-mono-tech text-[11px] text-[#f4f5f7]">
            <div className="break-all">API Key: {newKeyRaw.apiKey}</div>
            <div className="break-all">HMAC Signing Secret: {newKeyRaw.signingSecret}</div>
          </div>
        </div>
      )}

      {/* Projects & Infrastructure Assets */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <div className="rounded-lg border border-[#1d2028] bg-[#0b0c10] p-5">
          <div className="mb-3 flex items-center gap-2 font-mono-tech text-xs font-semibold uppercase tracking-wider text-[#f4f5f7]">
            <Server className="h-4 w-4 text-[#dc2626]" />
            Projects &amp; Gateway Upstreams ({data.projects.length})
          </div>
          <form onSubmit={addProject} className="mb-4 space-y-2 border-b border-[#1d2028] pb-4">
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              <input
                required
                value={projName}
                onChange={(e) => setProjName(e.target.value)}
                placeholder="Project name"
                className="rounded border border-[#2c313d] bg-[#050507] px-2.5 py-1.5 text-xs text-[#f4f5f7]"
              />
              <input
                value={projUpstream}
                onChange={(e) => setProjUpstream(e.target.value)}
                placeholder="Upstream URL (optional)"
                className="rounded border border-[#2c313d] bg-[#050507] px-2.5 py-1.5 text-xs text-[#f4f5f7]"
              />
            </div>
            <div className="flex gap-2">
              <input
                value={projRoutes}
                onChange={(e) => setProjRoutes(e.target.value)}
                placeholder="Registered API routes (comma separated)"
                className="flex-1 rounded border border-[#2c313d] bg-[#050507] px-2.5 py-1.5 font-mono-tech text-xs text-[#f4f5f7]"
              />
              <button
                disabled={busy}
                type="submit"
                className="inline-flex items-center gap-1 rounded border border-[#dc2626] bg-[#dc2626] px-3 py-1.5 text-xs font-medium text-white hover:bg-[#b91c1c]"
              >
                <Plus className="h-3.5 w-3.5" />
                Add
              </button>
            </div>
          </form>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-[#1d2028] bg-[#111319] font-mono-tech text-[10px] uppercase text-[#6b7280]">
                <tr>
                  <th className="px-3 py-2">Project</th>
                  <th className="px-3 py-2">Slug</th>
                  <th className="px-3 py-2">Upstream</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#161820]">
                {data.projects.map((p) => (
                  <tr key={p.id}>
                    <td className="px-3 py-2 font-medium text-[#f4f5f7]">{p.name}</td>
                    <td className="px-3 py-2 font-mono-tech text-[11px] text-[#4ade80]">{p.slug}</td>
                    <td className="max-w-[180px] truncate px-3 py-2 font-mono-tech text-[11px] text-[#a1a7b3]">
                      {p.upstream_url || 'Inspection API'}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <div className="rounded-lg border border-[#1d2028] bg-[#0b0c10] p-5">
          <div className="mb-3 font-mono-tech text-xs font-semibold uppercase tracking-wider text-[#f4f5f7]">
            Connected Infrastructure Assets ({data.assets.length})
          </div>
          <form onSubmit={addAsset} className="mb-4 space-y-2 border-b border-[#1d2028] pb-4">
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              <input
                required
                value={assetName}
                onChange={(e) => setAssetName(e.target.value)}
                placeholder="Asset name (e.g. Orders Datastore)"
                className="rounded border border-[#2c313d] bg-[#050507] px-2.5 py-1.5 text-xs text-[#f4f5f7]"
              />
              <input
                required
                value={assetIdent}
                onChange={(e) => setAssetIdent(e.target.value)}
                placeholder="Identifier (e.g. orders-datastore)"
                className="rounded border border-[#2c313d] bg-[#050507] px-2.5 py-1.5 font-mono-tech text-xs text-[#f4f5f7]"
              />
            </div>
            <div className="flex flex-wrap gap-2">
              <select
                value={assetDomain}
                onChange={(e) => setAssetDomain(e.target.value)}
                className="rounded border border-[#2c313d] bg-[#050507] px-2 py-1.5 text-xs text-[#f4f5f7]"
              >
                {['website', 'api', 'cdn_edge', 'backend', 'database', 'ai_agent', 'cloud'].map(
                  (d) => (
                    <option key={d}>{d}</option>
                  )
                )}
              </select>
              <select
                value={assetType}
                onChange={(e) => setAssetType(e.target.value)}
                className="flex-1 rounded border border-[#2c313d] bg-[#050507] px-2 py-1.5 text-xs text-[#f4f5f7]"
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
                className="inline-flex items-center gap-1 rounded border border-[#dc2626] bg-[#dc2626] px-3 py-1.5 text-xs font-medium text-white hover:bg-[#b91c1c]"
              >
                <Plus className="h-3.5 w-3.5" />
                Connect
              </button>
            </div>
          </form>

          <div className="max-h-56 overflow-x-auto overflow-y-auto">
            {data.assets.length === 0 ? (
              <div className="py-4 text-center text-xs text-[#6b7280]">
                No infrastructure assets registered yet.
              </div>
            ) : (
              <table className="w-full text-left text-xs">
                <thead className="border-b border-[#1d2028] bg-[#111319] font-mono-tech text-[10px] uppercase text-[#6b7280]">
                  <tr>
                    <th className="px-3 py-2">Asset</th>
                    <th className="px-3 py-2">Plane</th>
                    <th className="px-3 py-2 text-right">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#161820]">
                  {data.assets.map((a) => (
                    <tr key={String(a.id)}>
                      <td className="px-3 py-2">
                        <div className="font-medium text-[#f4f5f7]">{String(a.name)}</div>
                        <div className="font-mono-tech text-[10px] text-[#6b7280]">
                          {String(a.identifier)}
                        </div>
                      </td>
                      <td className="px-3 py-2 font-mono-tech text-[10px] uppercase text-[#a1a7b3]">
                        {String(a.domain)} · {String(a.asset_type)}
                      </td>
                      <td
                        className={`px-3 py-2 text-right font-mono-tech text-[10px] uppercase ${
                          a.status === 'critical'
                            ? 'text-[#f87171]'
                            : a.status === 'at_risk'
                              ? 'text-[#fbbf24]'
                              : 'text-[#4ade80]'
                        }`}
                      >
                        {String(a.status)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </div>
      </div>

      {/* API Keys & Team RBAC */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <div className="rounded-lg border border-[#1d2028] bg-[#0b0c10] p-5">
          <div className="mb-3 flex items-center gap-2 font-mono-tech text-xs font-semibold uppercase tracking-wider text-[#f4f5f7]">
            <Key className="h-4 w-4 text-[#d97706]" />
            Central API Credentials ({data.keys.length})
          </div>
          <form onSubmit={createKey} className="mb-4 flex gap-2">
            <input
              required
              value={keyName}
              onChange={(e) => setKeyName(e.target.value)}
              placeholder="Credential name (e.g. Production Gateway)"
              className="flex-1 rounded border border-[#2c313d] bg-[#050507] px-2.5 py-1.5 text-xs text-[#f4f5f7]"
            />
            <button
              disabled={busy}
              type="submit"
              className="rounded border border-[#2c313d] bg-[#111319] px-3 py-1.5 text-xs font-medium text-[#f4f5f7] hover:border-[#dc2626]/50"
            >
              Generate Key
            </button>
          </form>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-[#1d2028] bg-[#111319] font-mono-tech text-[10px] uppercase text-[#6b7280]">
                <tr>
                  <th className="px-3 py-2">Name</th>
                  <th className="px-3 py-2">Prefix &amp; Status</th>
                  <th className="px-3 py-2 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#161820]">
                {data.keys.map((k) => (
                  <tr key={String(k.id)}>
                    <td className="px-3 py-2 font-medium text-[#f4f5f7]">{String(k.name)}</td>
                    <td className="px-3 py-2 font-mono-tech text-[10px] text-[#a1a7b3]">
                      {String(k.key_prefix)}... · {String(k.status).toUpperCase()}
                    </td>
                    <td className="px-3 py-2 text-right">
                      {k.status === 'active' && (
                        <button
                          disabled={busy}
                          onClick={() => revokeKey(String(k.id))}
                          className="inline-flex items-center gap-1 rounded border border-[#dc2626]/40 bg-[#dc2626]/10 px-2 py-0.5 text-[11px] text-[#f87171]"
                        >
                          <Trash2 className="h-3 w-3" />
                          Revoke
                        </button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <div className="rounded-lg border border-[#1d2028] bg-[#0b0c10] p-5">
          <div className="mb-3 flex items-center gap-2 font-mono-tech text-xs font-semibold uppercase tracking-wider text-[#f4f5f7]">
            <Users className="h-4 w-4 text-[#22c55e]" />
            Team &amp; Role Access ({data.members.length})
          </div>
          <form onSubmit={addMember} className="mb-4 space-y-2 border-b border-[#1d2028] pb-4">
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              <input
                required
                value={memberName}
                onChange={(e) => setMemberName(e.target.value)}
                placeholder="Full name"
                className="rounded border border-[#2c313d] bg-[#050507] px-2.5 py-1.5 text-xs text-[#f4f5f7]"
              />
              <input
                required
                type="email"
                value={memberEmail}
                onChange={(e) => setMemberEmail(e.target.value)}
                placeholder="Email"
                className="rounded border border-[#2c313d] bg-[#050507] px-2.5 py-1.5 text-xs text-[#f4f5f7]"
              />
            </div>
            <div className="flex flex-wrap gap-2">
              <select
                value={memberRole}
                onChange={(e) => setMemberRole(e.target.value)}
                className="rounded border border-[#2c313d] bg-[#050507] px-2.5 py-1.5 text-xs text-[#f4f5f7]"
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
                placeholder="Temp password (min 10 chars)"
                className="flex-1 rounded border border-[#2c313d] bg-[#050507] px-2.5 py-1.5 text-xs text-[#f4f5f7]"
              />
              <button
                disabled={busy}
                type="submit"
                className="rounded border border-[#2c313d] bg-[#111319] px-3 py-1.5 text-xs font-medium text-[#f4f5f7] hover:border-[#dc2626]/50"
              >
                Invite
              </button>
            </div>
          </form>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-[#1d2028] bg-[#111319] font-mono-tech text-[10px] uppercase text-[#6b7280]">
                <tr>
                  <th className="px-3 py-2">Operator</th>
                  <th className="px-3 py-2 text-right">Role</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#161820]">
                {data.members.map((m) => (
                  <tr key={String(m.id)}>
                    <td className="px-3 py-2">
                      <span className="font-medium text-[#f4f5f7]">{String(m.name)}</span>
                      <span className="ml-2 font-mono-tech text-[11px] text-[#6b7280]">
                        {String(m.email)}
                      </span>
                    </td>
                    <td className="px-3 py-2 text-right font-mono-tech text-[10px] uppercase text-[#d1d5db]">
                      {String(m.role)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* BYOK AI Provider Keys */}
      <AiProviderKeysPanel mode="organization" onChanged={onRefresh} />
    </div>
  );
}
