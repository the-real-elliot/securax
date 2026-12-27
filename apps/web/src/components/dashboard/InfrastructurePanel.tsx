'use client';

import React, { useState } from 'react';
import { Check, Copy, Key, Lock, Pencil, Plus, RefreshCw, Save, Server, Trash2, Users, X } from 'lucide-react';
import { AiProviderKeysPanel } from '@/components/AiProviderKeysPanel';
import { apiFetch } from '@/lib/api';
import { copyText } from '@/lib/clipboard';
import type { DashboardBundle } from './types';

export function InfrastructurePanel({
  data,
  onRefresh,
}: {
  data: DashboardBundle;
  onRefresh: () => Promise<void>;
}) {
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [copiedKeyField, setCopiedKeyField] = useState<string | null>(null);
  const [newKeyRaw, setNewKeyRaw] = useState<{ apiKey: string; signingSecret: string } | null>(
    null
  );

  const [projName, setProjName] = useState('');
  const [projUpstream, setProjUpstream] = useState('');
  const [projRoutes, setProjRoutes] = useState('/api/v1/health, /api/v1/orders');

  const [editingProjId, setEditingProjId] = useState<string | null>(null);
  const [editProjUpstream, setEditProjUpstream] = useState('');
  const [editProjInspect, setEditProjInspect] = useState(true);
  const [editProjRoutes, setEditProjRoutes] = useState('');

  const [assetProjectId, setAssetProjectId] = useState(data.projects[0]?.id ?? '');
  const [assetName, setAssetName] = useState('');
  const [assetDomain, setAssetDomain] = useState('api');
  const [assetType, setAssetType] = useState('api_service');
  const [assetIdent, setAssetIdent] = useState('');

  const [keyProjectId, setKeyProjectId] = useState(data.projects[0]?.id ?? '');
  const [keyName, setKeyName] = useState('');

  const [memberEmail, setMemberEmail] = useState('');
  const [memberName, setMemberName] = useState('');
  const [memberRole, setMemberRole] = useState('analyst');
  const [memberPassword, setMemberPassword] = useState('');
  const [internalDocs, setInternalDocs] = useState<
    Array<{ id: string; title: string; summary: string; markdown: string }> | null
  >(null);
  const [docsBusy, setDocsBusy] = useState(false);

  async function addProject(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setNotice(null);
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
      setNotice(`Project "${projName}" created.`);
      setProjName('');
      setProjUpstream('');
      await onRefresh();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  function startProjectEdit(p: DashboardBundle['projects'][number]) {
    setEditingProjId(p.id);
    setEditProjUpstream(p.upstream_url ?? '');
    setEditProjInspect(p.inspectResponses);
    setEditProjRoutes((p.registeredRoutes ?? []).join(', '));
    setError(null);
  }

  async function saveProjectEdit(projectId: string) {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      await apiFetch(`/api/v1/projects/${projectId}`, {
        method: 'PATCH',
        body: JSON.stringify({
          upstreamUrl: editProjUpstream.trim() ? editProjUpstream.trim() : null,
          inspectResponses: editProjInspect,
          registeredRoutes: editProjRoutes
            .split(',')
            .map((s) => s.trim())
            .filter(Boolean),
        }),
      });
      setEditingProjId(null);
      setNotice('Project gateway configuration updated.');
      await onRefresh();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function addAsset(e: React.FormEvent) {
    e.preventDefault();
    const targetProj = assetProjectId || data.projects[0]?.id;
    if (!targetProj) return;
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      await apiFetch('/api/v1/assets', {
        method: 'POST',
        body: JSON.stringify({
          projectId: targetProj,
          name: assetName,
          domain: assetDomain,
          assetType,
          identifier: assetIdent,
        }),
      });
      setNotice(`Asset "${assetName}" connected.`);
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
    setNotice(null);
    try {
      const res = await apiFetch<{ key: { apiKey: string; signingSecret: string } }>(
        '/api/v1/keys',
        {
          method: 'POST',
          body: JSON.stringify({
            name: keyName || 'Service Integration Key',
            projectId: keyProjectId || data.projects[0]?.id || null,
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
      setNotice(`Issued credential "${keyName || 'Service Integration Key'}".`);
      setKeyName('');
      await onRefresh();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function rotateKey(id: string) {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await apiFetch<{ key: { apiKey: string; signingSecret: string } }>(
        `/api/v1/keys/${id}/rotate`,
        { method: 'POST', body: '{}' }
      );
      setNewKeyRaw({ apiKey: res.key.apiKey, signingSecret: res.key.signingSecret });
      setNotice(`Key ${id} rotated — previous key revoked immediately.`);
      await onRefresh();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function revokeKey(id: string) {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      await apiFetch(`/api/v1/keys/${id}`, { method: 'DELETE' });
      setNotice(`Key ${id} revoked.`);
      await onRefresh();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function addMember(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setNotice(null);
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
      setNotice(`Invited ${memberEmail} as ${memberRole}.`);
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
      {notice && (
        <div className="rounded border border-[#72a58b]/45 bg-[#72a58b]/10 p-3 text-xs text-[#8cbca3]">
          {notice}
        </div>
      )}
      {error && (
        <div className="rounded border border-[#b94a55]/50 bg-[#b94a55]/10 p-3 text-xs text-[#e09199]">
          {error}
        </div>
      )}

      {newKeyRaw && (
        <div className="rounded-lg border border-[#72a58b]/50 bg-[#08130c] p-4 text-xs">
          <div className="flex items-center justify-between gap-2">
            <div className="font-mono-tech text-[11px] font-semibold uppercase text-[#8cbca3]">
              New Scoped Central Credential Issued (Copy Now — Shown Once)
            </div>
            <button
              type="button"
              onClick={() => setNewKeyRaw(null)}
              className="text-[#a9b0ba] hover:text-white"
            >
              Dismiss
            </button>
          </div>
          <div className="mt-2 space-y-1.5 font-mono-tech text-[11px] text-[#edf0f4]">
            <div className="flex items-center justify-between gap-2 rounded border border-[#72a58b]/25 bg-[#050906] px-2.5 py-1.5">
              <span className="min-w-0 break-all">API Key: {newKeyRaw.apiKey}</span>
              <button
                type="button"
                onClick={async () => {
                  if (await copyText(newKeyRaw.apiKey)) {
                    setCopiedKeyField('api');
                    setTimeout(() => setCopiedKeyField(null), 1800);
                  }
                }}
                className="inline-flex shrink-0 items-center gap-1 rounded border border-[#72a58b]/35 px-2 py-0.5 text-[10px] text-[#8cbca3]"
              >
                {copiedKeyField === 'api' ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
                {copiedKeyField === 'api' ? 'Copied' : 'Copy'}
              </button>
            </div>
            <div className="flex items-center justify-between gap-2 rounded border border-[#72a58b]/25 bg-[#050906] px-2.5 py-1.5">
              <span className="min-w-0 break-all">HMAC Signing Secret: {newKeyRaw.signingSecret}</span>
              <button
                type="button"
                onClick={async () => {
                  if (await copyText(newKeyRaw.signingSecret)) {
                    setCopiedKeyField('hmac');
                    setTimeout(() => setCopiedKeyField(null), 1800);
                  }
                }}
                className="inline-flex shrink-0 items-center gap-1 rounded border border-[#72a58b]/35 px-2 py-0.5 text-[10px] text-[#8cbca3]"
              >
                {copiedKeyField === 'hmac' ? <Check className="h-3 w-3" /> : <Copy className="h-3 w-3" />}
                {copiedKeyField === 'hmac' ? 'Copied' : 'Copy'}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Projects & Infrastructure Assets */}
      <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
        <div className="rounded-lg border border-[#222a34] bg-[#10141a] p-5">
          <div className="mb-3 flex items-center gap-2 font-mono-tech text-xs font-semibold uppercase tracking-wider text-[#edf0f4]">
            <Server className="h-4 w-4 text-[#b94a55]" />
            Projects &amp; Gateway Upstreams ({data.projects.length})
          </div>
          <form onSubmit={addProject} className="mb-4 space-y-2 border-b border-[#222a34] pb-4">
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              <input
                required
                value={projName}
                onChange={(e) => setProjName(e.target.value)}
                placeholder="Project name"
                className="rounded border border-[#323c49] bg-[#07090c] px-2.5 py-1.5 text-xs text-[#edf0f4]"
              />
              <input
                value={projUpstream}
                onChange={(e) => setProjUpstream(e.target.value)}
                placeholder="Upstream URL (optional)"
                className="rounded border border-[#323c49] bg-[#07090c] px-2.5 py-1.5 text-xs text-[#edf0f4]"
              />
            </div>
            <div className="flex gap-2">
              <input
                value={projRoutes}
                onChange={(e) => setProjRoutes(e.target.value)}
                placeholder="Registered API routes (comma separated)"
                className="flex-1 rounded border border-[#323c49] bg-[#07090c] px-2.5 py-1.5 font-mono-tech text-xs text-[#edf0f4]"
              />
              <button
                disabled={busy}
                type="submit"
                className="inline-flex items-center gap-1 rounded border border-[#b94a55] bg-[#b94a55] px-3 py-1.5 text-xs font-medium text-white hover:bg-[#702f39]"
              >
                <Plus className="h-3.5 w-3.5" />
                Add
              </button>
            </div>
          </form>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-[#222a34] bg-[#171c23] font-mono-tech text-[10px] uppercase text-[#737d8a]">
                <tr>
                  <th className="px-3 py-2">Project &amp; Slug</th>
                  <th className="px-3 py-2">Upstream &amp; Inspection</th>
                  <th className="px-3 py-2 text-right">Edit</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1a2028]">
                {data.projects.map((p) => {
                  const isEditing = editingProjId === p.id;
                  return (
                    <tr key={p.id}>
                      <td className="px-3 py-2">
                        <div className="font-medium text-[#edf0f4]">{p.name}</div>
                        <div className="font-mono-tech text-[10px] text-[#8cbca3]">{p.slug}</div>
                      </td>
                      <td className="px-3 py-2">
                        {isEditing ? (
                          <div className="space-y-1.5">
                            <input
                              value={editProjUpstream}
                              onChange={(e) => setEditProjUpstream(e.target.value)}
                              placeholder="https://origin.company.com"
                              className="w-full rounded border border-[#323c49] bg-[#07090c] px-2 py-1 font-mono-tech text-[11px] text-[#edf0f4]"
                            />
                            <input
                              value={editProjRoutes}
                              onChange={(e) => setEditProjRoutes(e.target.value)}
                              placeholder="/api/v1/orders, /api/v1/users"
                              className="w-full rounded border border-[#323c49] bg-[#07090c] px-2 py-1 font-mono-tech text-[10px] text-[#a9b0ba]"
                            />
                            <label className="flex items-center gap-1.5 text-[10px] text-[#a9b0ba]">
                              <input
                                type="checkbox"
                                checked={editProjInspect}
                                onChange={(e) => setEditProjInspect(e.target.checked)}
                                className="accent-[#b94a55]"
                              />
                              Inspect responses &amp; redact secrets
                            </label>
                          </div>
                        ) : (
                          <div>
                            <div className="max-w-[200px] truncate font-mono-tech text-[11px] text-[#a9b0ba]">
                              {p.upstream_url || 'Inspection API'}
                            </div>
                            <div className="font-mono-tech text-[10px] text-[#737d8a]">
                              {p.inspectResponses ? 'Redaction ON' : 'Redaction OFF'}
                            </div>
                          </div>
                        )}
                      </td>
                      <td className="px-3 py-2 text-right">
                        {isEditing ? (
                          <div className="flex justify-end gap-1">
                            <button
                              type="button"
                              disabled={busy}
                              onClick={() => saveProjectEdit(p.id)}
                              className="rounded border border-[#72a58b]/45 bg-[#72a58b]/12 p-1 text-[#8cbca3]"
                              aria-label="Save project changes"
                            >
                              <Save className="h-3.5 w-3.5" />
                            </button>
                            <button
                              type="button"
                              onClick={() => setEditingProjId(null)}
                              className="rounded border border-[#323c49] bg-[#171c23] p-1 text-[#a9b0ba]"
                              aria-label="Cancel project edit"
                            >
                              <X className="h-3.5 w-3.5" />
                            </button>
                          </div>
                        ) : (
                          <button
                            type="button"
                            onClick={() => startProjectEdit(p)}
                            className="inline-flex items-center gap-1 rounded border border-[#323c49] bg-[#171c23] px-2 py-0.5 text-[11px] text-[#a9b0ba] hover:text-white"
                          >
                            <Pencil className="h-3 w-3" />
                            Edit
                          </button>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>

        <div className="rounded-lg border border-[#222a34] bg-[#10141a] p-5">
          <div className="mb-3 font-mono-tech text-xs font-semibold uppercase tracking-wider text-[#edf0f4]">
            Connected Infrastructure Assets ({data.assets.length})
          </div>
          <form onSubmit={addAsset} className="mb-4 space-y-2 border-b border-[#222a34] pb-4">
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              <input
                required
                value={assetName}
                onChange={(e) => setAssetName(e.target.value)}
                placeholder="Asset name (e.g. Orders Datastore)"
                className="rounded border border-[#323c49] bg-[#07090c] px-2.5 py-1.5 text-xs text-[#edf0f4]"
              />
              <input
                required
                value={assetIdent}
                onChange={(e) => setAssetIdent(e.target.value)}
                placeholder="Identifier (e.g. orders-datastore)"
                className="rounded border border-[#323c49] bg-[#07090c] px-2.5 py-1.5 font-mono-tech text-xs text-[#edf0f4]"
              />
            </div>
            <div className="flex flex-wrap gap-2">
              <select
                value={assetProjectId || data.projects[0]?.id || ''}
                onChange={(e) => setAssetProjectId(e.target.value)}
                className="rounded border border-[#323c49] bg-[#07090c] px-2 py-1.5 text-xs text-[#edf0f4]"
              >
                {data.projects.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name}
                  </option>
                ))}
              </select>
              <select
                value={assetDomain}
                onChange={(e) => setAssetDomain(e.target.value)}
                className="rounded border border-[#323c49] bg-[#07090c] px-2 py-1.5 text-xs text-[#edf0f4]"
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
                className="flex-1 rounded border border-[#323c49] bg-[#07090c] px-2 py-1.5 text-xs text-[#edf0f4]"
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
                className="inline-flex items-center gap-1 rounded border border-[#b94a55] bg-[#b94a55] px-3 py-1.5 text-xs font-medium text-white hover:bg-[#702f39]"
              >
                <Plus className="h-3.5 w-3.5" />
                Connect
              </button>
            </div>
          </form>

          <div className="max-h-56 overflow-x-auto overflow-y-auto">
            {data.assets.length === 0 ? (
              <div className="py-4 text-center text-xs text-[#737d8a]">
                No infrastructure assets registered yet.
              </div>
            ) : (
              <table className="w-full text-left text-xs">
                <thead className="border-b border-[#222a34] bg-[#171c23] font-mono-tech text-[10px] uppercase text-[#737d8a]">
                  <tr>
                    <th className="px-3 py-2">Asset</th>
                    <th className="px-3 py-2">Plane</th>
                    <th className="px-3 py-2 text-right">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1a2028]">
                  {data.assets.map((a) => (
                    <tr key={String(a.id)}>
                      <td className="px-3 py-2">
                        <div className="font-medium text-[#edf0f4]">{String(a.name)}</div>
                        <div className="font-mono-tech text-[10px] text-[#737d8a]">
                          {String(a.identifier)}
                        </div>
                      </td>
                      <td className="px-3 py-2 font-mono-tech text-[10px] uppercase text-[#a9b0ba]">
                        {String(a.domain)} · {String(a.asset_type)}
                      </td>
                      <td
                        className={`px-3 py-2 text-right font-mono-tech text-[10px] uppercase ${
                          a.status === 'critical'
                            ? 'text-[#d9808a]'
                            : a.status === 'at_risk'
                              ? 'text-[#fbbf24]'
                              : 'text-[#8cbca3]'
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
        <div className="rounded-lg border border-[#222a34] bg-[#10141a] p-5">
          <div className="mb-3 flex items-center gap-2 font-mono-tech text-xs font-semibold uppercase tracking-wider text-[#edf0f4]">
            <Key className="h-4 w-4 text-[#b98a55]" />
            Central API Credentials ({data.keys.length})
          </div>
          <form onSubmit={createKey} className="mb-4 flex flex-wrap gap-2">
            <select
              value={keyProjectId || data.projects[0]?.id || ''}
              onChange={(e) => setKeyProjectId(e.target.value)}
              className="rounded border border-[#323c49] bg-[#07090c] px-2 py-1.5 text-xs text-[#edf0f4]"
            >
              {data.projects.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}
                </option>
              ))}
            </select>
            <input
              required
              value={keyName}
              onChange={(e) => setKeyName(e.target.value)}
              placeholder="Credential name (e.g. Production Gateway)"
              className="flex-1 rounded border border-[#323c49] bg-[#07090c] px-2.5 py-1.5 text-xs text-[#edf0f4]"
            />
            <button
              disabled={busy}
              type="submit"
              className="rounded border border-[#323c49] bg-[#171c23] px-3 py-1.5 text-xs font-medium text-[#edf0f4] hover:border-[#b94a55]/50"
            >
              Generate Key
            </button>
          </form>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-[#222a34] bg-[#171c23] font-mono-tech text-[10px] uppercase text-[#737d8a]">
                <tr>
                  <th className="px-3 py-2">Name</th>
                  <th className="px-3 py-2">Prefix &amp; Status</th>
                  <th className="px-3 py-2 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1a2028]">
                {data.keys.map((k) => (
                  <tr key={String(k.id)}>
                    <td className="px-3 py-2 font-medium text-[#edf0f4]">{String(k.name)}</td>
                    <td className="px-3 py-2 font-mono-tech text-[10px] text-[#a9b0ba]">
                      {String(k.key_prefix)}... · {String(k.status).toUpperCase()}
                    </td>
                    <td className="px-3 py-2 text-right">
                      {k.status === 'active' && (
                        <div className="flex justify-end gap-1.5">
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => rotateKey(String(k.id))}
                            className="inline-flex items-center gap-1 rounded border border-[#7b9fb6]/40 bg-[#7b9fb6]/12 px-2 py-0.5 text-[11px] text-[#9ab9cd] hover:bg-[#7b9fb6]/20"
                          >
                            <RefreshCw className="h-3 w-3" />
                            Rotate
                          </button>
                          <button
                            type="button"
                            disabled={busy}
                            onClick={() => revokeKey(String(k.id))}
                            className="inline-flex items-center gap-1 rounded border border-[#b94a55]/40 bg-[#b94a55]/10 px-2 py-0.5 text-[11px] text-[#d9808a] hover:bg-[#b94a55]/20"
                          >
                            <Trash2 className="h-3 w-3" />
                            Revoke
                          </button>
                        </div>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <div className="rounded-lg border border-[#222a34] bg-[#10141a] p-5">
          <div className="mb-3 flex items-center gap-2 font-mono-tech text-xs font-semibold uppercase tracking-wider text-[#edf0f4]">
            <Users className="h-4 w-4 text-[#72a58b]" />
            Team &amp; Role Access ({data.members.length})
          </div>
          <form onSubmit={addMember} className="mb-4 space-y-2 border-b border-[#222a34] pb-4">
            <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
              <input
                required
                value={memberName}
                onChange={(e) => setMemberName(e.target.value)}
                placeholder="Full name"
                className="rounded border border-[#323c49] bg-[#07090c] px-2.5 py-1.5 text-xs text-[#edf0f4]"
              />
              <input
                required
                type="email"
                value={memberEmail}
                onChange={(e) => setMemberEmail(e.target.value)}
                placeholder="Email"
                className="rounded border border-[#323c49] bg-[#07090c] px-2.5 py-1.5 text-xs text-[#edf0f4]"
              />
            </div>
            <div className="flex flex-wrap gap-2">
              <select
                value={memberRole}
                onChange={(e) => setMemberRole(e.target.value)}
                className="rounded border border-[#323c49] bg-[#07090c] px-2.5 py-1.5 text-xs text-[#edf0f4]"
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
                className="flex-1 rounded border border-[#323c49] bg-[#07090c] px-2.5 py-1.5 text-xs text-[#edf0f4]"
              />
              <button
                disabled={busy}
                type="submit"
                className="rounded border border-[#323c49] bg-[#171c23] px-3 py-1.5 text-xs font-medium text-[#edf0f4] hover:border-[#b94a55]/50"
              >
                Invite
              </button>
            </div>
          </form>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-[#222a34] bg-[#171c23] font-mono-tech text-[10px] uppercase text-[#737d8a]">
                <tr>
                  <th className="px-3 py-2">Operator</th>
                  <th className="px-3 py-2 text-right">Role</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1a2028]">
                {data.members.map((m) => (
                  <tr key={String(m.id)}>
                    <td className="px-3 py-2">
                      <span className="font-medium text-[#edf0f4]">{String(m.name)}</span>
                      <span className="ml-2 font-mono-tech text-[11px] text-[#737d8a]">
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

      {/* Restricted Technical Integration Reference (Server-Authenticated) */}
      <div className="rounded-lg border border-[#222a34] bg-[#10141a] p-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <div className="flex items-center gap-2 font-mono-tech text-xs font-semibold uppercase tracking-wider text-[#edf0f4]">
              <Lock className="h-4 w-4 text-[#b94a55]" />
              Technical Integration Reference (Restricted)
            </div>
            <p className="mt-1 text-xs text-[#a9b0ba]">
              Served only to authenticated workspace operators. Not published on public pages.
            </p>
          </div>
          <button
            type="button"
            disabled={docsBusy}
            onClick={async () => {
              if (internalDocs) {
                setInternalDocs(null);
                return;
              }
              setDocsBusy(true);
              setError(null);
              try {
                const res = await apiFetch<{
                  docs: Array<{ id: string; title: string; summary: string; markdown: string }>;
                }>('/api/v1/docs/internal');
                setInternalDocs(res.docs);
              } catch (err) {
                setError((err as Error).message);
              } finally {
                setDocsBusy(false);
              }
            }}
            className="rounded border border-[#323c49] bg-[#171c23] px-3 py-1.5 text-xs font-medium text-[#edf0f4] hover:border-[#b94a55]/50 disabled:opacity-50"
          >
            {docsBusy ? 'Loading...' : internalDocs ? 'Hide Reference' : 'Load Integration Docs'}
          </button>
        </div>

        {internalDocs && (
          <div className="mt-4 space-y-4 border-t border-[#222a34] pt-4">
            {internalDocs.map((doc) => (
              <div key={doc.id} className="rounded border border-[#222a34] bg-[#0b0e12] p-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <div className="text-xs font-semibold text-[#edf0f4]">{doc.title}</div>
                    <div className="text-[11px] text-[#737d8a]">{doc.summary}</div>
                  </div>
                  <button
                    type="button"
                    onClick={async () => {
                      const ok = await copyText(doc.markdown);
                      if (ok) {
                        setCopiedKeyField(doc.id);
                        setTimeout(() => setCopiedKeyField(null), 1600);
                      }
                    }}
                    className="inline-flex items-center gap-1 rounded border border-[#323c49] bg-[#171c23] px-2 py-1 font-mono-tech text-[10px] text-[#d1d5db]"
                  >
                    {copiedKeyField === doc.id ? (
                      <Check className="h-3 w-3 text-[#8cbca3]" />
                    ) : (
                      <Copy className="h-3 w-3" />
                    )}
                    {copiedKeyField === doc.id ? 'Copied' : 'Copy'}
                  </button>
                </div>
                <pre className="mt-3 max-h-96 overflow-auto rounded border border-[#222a34] bg-[#07090c] p-3 font-mono-tech text-[11px] leading-relaxed text-[#d1d5db]">
                  {doc.markdown}
                </pre>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
