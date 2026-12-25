'use client';

import React, { useCallback, useEffect, useRef, useState } from 'react';
import Link from 'next/link';
import {
  Activity,
  AlertTriangle,
  ArrowLeft,
  Building2,
  Cpu,
  Lock,
  LogOut,
  Radio,
} from 'lucide-react';
import { AiProviderKeysPanel } from '@/components/AiProviderKeysPanel';
import { SecuraxCompactBrand } from '@/components/SecuraxLogo';
import { IntegrationBadge, SeverityBadge } from '@/components/StatusBadge';
import { apiFetch, getApiBase, getStoredToken, setStoredToken } from '@/lib/api';

interface PlatformBundle {
  overview: {
    database?: {
      engine: string;
      timescaledbEnabled: boolean;
      timescaleVersion: string | null;
      hypertables: string[];
    };
    gatewayHealth: {
      status: string;
      totalRequests: number;
      enforcedCount: number;
      avgLatencyMs: number;
    };
    organizations: { total: number; active: number; suspended: number };
    ingestion: { totalEvents: number };
    incidents: { total: number; activeCritical: number };
    jobs: Array<{ status: string; cnt: number }>;
    deliveries: Array<{ status: string; cnt: number }>;
    providers: Record<string, { provider: string; status: string }>;
  };
  organizations: Array<Record<string, unknown>>;
  incidents: Array<Record<string, unknown>>;
  jobs: { recent: Array<Record<string, unknown>> };
  deliveries: Array<Record<string, unknown>>;
  auditLogs: Array<Record<string, unknown>>;
}

export default function PlatformConsolePage() {
  const [email, setEmail] = useState('admin@securax.io');
  const [password, setPassword] = useState('');
  const [authed, setAuthed] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [sseLive, setSseLive] = useState(false);
  const [data, setData] = useState<PlatformBundle | null>(null);
  const esRef = useRef<EventSource | null>(null);
  const loadingRef = useRef(false);

  const loadPlatform = useCallback(async () => {
    if (loadingRef.current) return;
    loadingRef.current = true;
    try {
      const [overview, orgs, incidents, jobs, deliveries, auditLogs] = await Promise.all([
        apiFetch<PlatformBundle['overview']>('/api/v1/platform/overview', { platform: true }),
        apiFetch<{ organizations: PlatformBundle['organizations'] }>(
          '/api/v1/platform/organizations',
          { platform: true }
        ),
        apiFetch<{ incidents: PlatformBundle['incidents'] }>('/api/v1/platform/incidents', {
          platform: true,
        }),
        apiFetch<PlatformBundle['jobs']>('/api/v1/platform/jobs', { platform: true }),
        apiFetch<{ deliveries: PlatformBundle['deliveries'] }>('/api/v1/platform/deliveries', {
          platform: true,
        }),
        apiFetch<{ logs: PlatformBundle['auditLogs'] }>('/api/v1/platform/audit-logs', {
          platform: true,
        }),
      ]);

      setData({
        overview,
        organizations: orgs.organizations,
        incidents: incidents.incidents,
        jobs,
        deliveries: deliveries.deliveries,
        auditLogs: auditLogs.logs,
      });
      setAuthed(true);
      setError(null);
    } catch (err) {
      setAuthed(false);
      if (getStoredToken(true)) {
        setError((err as Error).message);
      }
    } finally {
      loadingRef.current = false;
    }
  }, []);

  useEffect(() => {
    if (getStoredToken(true)) {
      loadPlatform();
    } else {
      apiFetch<{ user?: { role: string } }>('/api/v1/auth/me', { platform: true })
        .then((me) => {
          if (me.user?.role === 'platform_owner') {
            loadPlatform();
          }
        })
        .catch(() => undefined);
    }
  }, [loadPlatform]);

  useEffect(() => {
    if (!authed) return;
    let es: EventSource | null = null;
    try {
      es = new EventSource(`${getApiBase()}/api/v1/platform/stream`, { withCredentials: true });
      esRef.current = es;
      es.addEventListener('connected', () => setSseLive(true));
      const refreshOnEvent = () => {
        loadPlatform();
      };
      es.addEventListener('gateway_decision', refreshOnEvent);
      es.addEventListener('incident_updated', refreshOnEvent);
      es.addEventListener('remediation_updated', refreshOnEvent);
      es.addEventListener('notification_delivery', refreshOnEvent);
      es.addEventListener('scan_completed', refreshOnEvent);
      es.addEventListener('automation_sweep', refreshOnEvent);
      es.onerror = () => setSseLive(false);
    } catch {
      setSseLive(false);
    }

    const poll = setInterval(() => {
      loadPlatform();
    }, 10_000);

    return () => {
      clearInterval(poll);
      es?.close();
      esRef.current = null;
    };
  }, [authed, loadPlatform]);

  async function handlePlatformLogin(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const normalizedEmail =
        email.trim().toLowerCase() === 'admin' ? 'admin@securax.io' : email.trim();
      const res = await apiFetch<{ token: string; user: { role: string } }>('/api/v1/auth/login', {
        method: 'POST',
        body: JSON.stringify({ email: normalizedEmail, password }),
      });
      if (res.user.role !== 'platform_owner') {
        setError('Access Denied: This console is strictly isolated to platform_owner accounts.');
        return;
      }
      setStoredToken(res.token, true);
      await loadPlatform();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function toggleOrgStatus(orgId: string, currentStatus: string) {
    setBusy(true);
    setError(null);
    try {
      await apiFetch(`/api/v1/platform/organizations/${orgId}`, {
        method: 'PATCH',
        platform: true,
        body: JSON.stringify({ status: currentStatus === 'active' ? 'suspended' : 'active' }),
      });
      loadingRef.current = false;
      await loadPlatform();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function logout() {
    esRef.current?.close();
    esRef.current = null;
    setSseLive(false);
    await apiFetch('/api/v1/auth/logout', { method: 'POST', platform: true, body: '{}' }).catch(
      () => undefined
    );
    setStoredToken(null, true);
    setStoredToken(null, false);
    setAuthed(false);
    setData(null);
  }

  if (!authed || !data) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#060709] p-6 text-[#eceff4] aegis-grid-bg">
        <div className="w-full max-w-md rounded-xl border border-[#e5484d]/40 bg-[#0b0d12] p-6">
          <div className="flex items-center justify-between border-b border-[#181d25] pb-4">
            <div className="flex items-center gap-2.5">
              <Lock className="h-4 w-4 text-[#e5484d]" />
              <span className="font-mono-tech text-xs font-semibold uppercase tracking-[0.14em]">
                SECURAX™ PLATFORM OWNER CONSOLE
              </span>
            </div>
            <Link href="/" className="text-xs text-[#98a2b3] hover:text-[#eceff4]">
              <ArrowLeft className="h-4 w-4" />
            </Link>
          </div>
          <p className="mt-3 text-xs text-[#98a2b3]">
            Isolated infrastructure operator boundary. Customer tenant accounts are strictly blocked
            from this namespace.
          </p>

          {error && (
            <div className="mt-4 rounded border border-[#e5484d]/50 bg-[#e5484d]/10 p-3 text-xs text-[#ff878a]">
              {error}
            </div>
          )}

          <form onSubmit={handlePlatformLogin} className="mt-5 space-y-3.5">
            <div>
              <label className="mb-1 block font-mono-tech text-[11px] uppercase text-[#98a2b3]">
                Platform Owner User / Email
              </label>
              <input
                required
                type="text"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="admin@securax.io (or admin)"
                className="w-full rounded-lg border border-[#232a36] bg-[#07090d] px-3 py-2 text-sm text-[#eceff4]"
              />
            </div>
            <div>
              <label className="mb-1 block font-mono-tech text-[11px] uppercase text-[#98a2b3]">
                Password
              </label>
              <input
                required
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Platform owner credential"
                className="w-full rounded-lg border border-[#232a36] bg-[#07090d] px-3 py-2 text-sm text-[#eceff4]"
              />
            </div>
            <button
              disabled={busy}
              type="submit"
              className="w-full rounded-lg border border-[#e5484d]/60 bg-[#e5484d]/15 py-2.5 text-xs font-semibold uppercase tracking-wider text-[#eceff4] hover:bg-[#e5484d]/25"
            >
              {busy ? 'Verifying Operator...' : 'Authenticate Platform Owner'}
            </button>
          </form>
        </div>
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-[#060709] text-[#eceff4]">
      <header className="border-b border-[#191f28] bg-[#060709]">
        <div className="mx-auto flex max-w-[1440px] flex-wrap items-center justify-between gap-3 px-4 py-4 sm:px-6">
          <div className="flex flex-wrap items-center gap-3">
            <SecuraxCompactBrand subtitle="PLATFORM OWNER ADMINISTRATION CONSOLE · MULTI-TENANT CONTROL" />
            <span className="flex items-center gap-1 rounded border border-[#1d232d] bg-[#0b0d12] px-2 py-1 font-mono-tech text-[10px] text-[#98a2b3]">
              <Radio className={`h-2.5 w-2.5 ${sseLive ? 'text-[#30a46c]' : 'text-[#667085]'}`} />
              {sseLive ? 'SSE LIVE' : 'SYNC'}
            </span>
          </div>

          <div className="flex items-center gap-2.5">
            <button
              onClick={() => loadPlatform()}
              className="rounded border border-[#232a36] bg-[#0d1016] px-3 py-1.5 text-xs text-[#d0d7e2] hover:border-[#374254]"
            >
              Refresh Metrics
            </button>
            <button
              onClick={logout}
              className="flex items-center gap-1 rounded border border-[#232a36] bg-[#0d1016] px-3 py-1.5 text-xs text-[#98a2b3] hover:border-[#e5484d]/40 hover:text-[#eceff4]"
            >
              <LogOut className="h-3.5 w-3.5" />
              Sign Out
            </button>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-[1440px] space-y-6 px-4 py-6 sm:px-6">
        {error && (
          <div className="rounded-lg border border-[#e5484d]/50 bg-[#e5484d]/10 px-4 py-2.5 text-xs text-[#ff878a]">
            {error}
          </div>
        )}
        {/* Global Health Metrics */}
        <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-5">
          <div className="rounded-xl border border-[#1d232d] bg-[#0b0d12] p-4">
            <div className="flex items-center justify-between font-mono-tech text-[10px] uppercase text-[#667085]">
              <span>Gateway Health</span>
              <Activity className="h-3.5 w-3.5 text-[#30a46c]" />
            </div>
            <div className="mt-2 font-mono-tech text-2xl font-semibold text-[#30a46c]">
              {data.overview.gatewayHealth.status.toUpperCase()}
            </div>
            <div className="mt-1 font-mono-tech text-[11px] text-[#98a2b3]">
              {data.overview.gatewayHealth.totalRequests} reqs · Avg{' '}
              {data.overview.gatewayHealth.avgLatencyMs}ms
            </div>
          </div>

          <div className="rounded-xl border border-[#1d232d] bg-[#0b0d12] p-4">
            <div className="flex items-center justify-between font-mono-tech text-[10px] uppercase text-[#667085]">
              <span>Database & TimescaleDB</span>
              <Cpu className="h-3.5 w-3.5 text-[#30a46c]" />
            </div>
            <div className="mt-2 font-mono-tech text-lg font-semibold text-[#eceff4]">
              {data.overview.database?.timescaledbEnabled
                ? `POSTGRES + TIMESCALE ${data.overview.database.timescaleVersion ?? ''}`.trim()
                : data.overview.database?.engine === 'postgresql'
                  ? 'POSTGRESQL CLUSTER'
                  : 'POSTGRESQL (EMBEDDED)'}
            </div>
            <div className="mt-1 font-mono-tech text-[11px] text-[#98a2b3]">
              {data.overview.database?.timescaledbEnabled
                ? `${data.overview.database.hypertables.length} Timescale hypertables active`
                : 'PostgreSQL active · Set DATABASE_URL / TimescaleDB for hypertables'}
            </div>
          </div>

          <div className="rounded-xl border border-[#1d232d] bg-[#0b0d12] p-4">
            <div className="flex items-center justify-between font-mono-tech text-[10px] uppercase text-[#667085]">
              <span>Organizations</span>
              <Building2 className="h-3.5 w-3.5 text-[#98a2b3]" />
            </div>
            <div className="mt-2 font-mono-tech text-2xl font-semibold text-[#eceff4]">
              {data.overview.organizations.total}
            </div>
            <div className="mt-1 font-mono-tech text-[11px] text-[#98a2b3]">
              Active: {data.overview.organizations.active} · Suspended:{' '}
              {data.overview.organizations.suspended}
            </div>
          </div>

          <div className="rounded-xl border border-[#1d232d] bg-[#0b0d12] p-4">
            <div className="flex items-center justify-between font-mono-tech text-[10px] uppercase text-[#667085]">
              <span>Event Ingestion</span>
              <Cpu className="h-3.5 w-3.5 text-[#98a2b3]" />
            </div>
            <div className="mt-2 font-mono-tech text-2xl font-semibold text-[#eceff4]">
              {data.overview.ingestion.totalEvents}
            </div>
            <div className="mt-1 font-mono-tech text-[11px] text-[#98a2b3]">
              Worker jobs tracked: {data.jobs.recent.length}
            </div>
          </div>

          <div className="rounded-xl border border-[#1d232d] bg-[#0b0d12] p-4">
            <div className="flex items-center justify-between font-mono-tech text-[10px] uppercase text-[#667085]">
              <span>Platform Incidents</span>
              <AlertTriangle className="h-3.5 w-3.5 text-[#e5484d]" />
            </div>
            <div className="mt-2 font-mono-tech text-2xl font-semibold text-[#e5484d]">
              {data.overview.incidents.activeCritical}
            </div>
            <div className="mt-1 font-mono-tech text-[11px] text-[#98a2b3]">
              Critical open out of {data.overview.incidents.total} total
            </div>
          </div>
        </div>

        {/* Universal AI Engine Keys (OpenAI, Claude, Gemini, Groq, OpenRouter, Custom) */}
        <AiProviderKeysPanel mode="platform" onChanged={loadPlatform} />

        {/* Customer Organizations */}
        <div className="rounded-xl border border-[#1d232d] bg-[#0b0d12] p-5">
          <div className="mb-3 font-mono-tech text-xs uppercase tracking-wider text-[#eceff4]">
            Customer Organizations ({data.organizations.length})
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-[#181d25] font-mono-tech text-[10px] uppercase text-[#667085]">
                <tr>
                  <th className="py-2 pr-3">Organization</th>
                  <th className="py-2 pr-3">Mode</th>
                  <th className="py-2 pr-3">Projects</th>
                  <th className="py-2 pr-3">Gateway Reqs</th>
                  <th className="py-2 pr-3">Open Incidents</th>
                  <th className="py-2 pr-3">Score</th>
                  <th className="py-2 pr-3">Status</th>
                  <th className="py-2">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#141820]">
                {data.organizations.map((org) => (
                  <tr key={String(org.id)}>
                    <td className="py-2.5 pr-3 font-medium text-[#eceff4]">
                      {String(org.name)}
                      <span className="ml-2 font-mono-tech text-[10px] text-[#667085]">
                        {String(org.id)}
                      </span>
                    </td>
                    <td className="py-2.5 pr-3 font-mono-tech text-[11px]">
                      {String(org.operating_mode)}
                    </td>
                    <td className="py-2.5 pr-3 font-mono-tech">{String(org.project_count ?? 0)}</td>
                    <td className="py-2.5 pr-3 font-mono-tech">
                      {String(org.gateway_requests ?? 0)}
                    </td>
                    <td className="py-2.5 pr-3 font-mono-tech">
                      {String(org.open_incidents ?? 0)}
                    </td>
                    <td className="py-2.5 pr-3 font-mono-tech text-[#30a46c]">
                      {String(org.overall_score ?? 100)}
                    </td>
                    <td className="py-2.5 pr-3 font-mono-tech text-[11px] uppercase">
                      <span
                        className={
                          org.status === 'active' ? 'text-[#30a46c]' : 'text-[#e5484d]'
                        }
                      >
                        {String(org.status)}
                      </span>
                    </td>
                    <td className="py-2.5">
                      <button
                        disabled={busy}
                        onClick={() => toggleOrgStatus(String(org.id), String(org.status))}
                        className="rounded border border-[#232a36] bg-[#10141b] px-2.5 py-1 text-[11px] text-[#d0d7e2] hover:border-[#e5484d]/50"
                      >
                        {org.status === 'active' ? 'Suspend' : 'Activate'}
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        {/* Platform Incidents + Notification Deliveries + Background Jobs */}
        <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
          <div className="rounded-xl border border-[#1d232d] bg-[#0b0d12] p-5">
            <div className="mb-3 font-mono-tech text-xs uppercase tracking-wider text-[#eceff4]">
              Cross-Platform Security Incidents ({data.incidents.length})
            </div>
            <div className="max-h-72 space-y-2 overflow-y-auto pr-1 text-xs">
              {data.incidents.map((i) => (
                <div
                  key={String(i.id)}
                  className="flex items-center justify-between gap-2 rounded border border-[#1a2029] bg-[#0e1218] px-3 py-2"
                >
                  <div className="min-w-0">
                    <div className="flex items-center gap-2">
                      <SeverityBadge severity={String(i.severity)} />
                      <span className="font-mono-tech text-[10px] text-[#98a2b3]">
                        {String(i.org_name)}
                      </span>
                    </div>
                    <div className="mt-1 truncate text-[#eceff4]">{String(i.title)}</div>
                  </div>
                  <span className="font-mono-tech text-[10px] uppercase text-[#667085]">
                    {String(i.status)}
                  </span>
                </div>
              ))}
            </div>
          </div>

          <div className="rounded-xl border border-[#1d232d] bg-[#0b0d12] p-5">
            <div className="mb-3 font-mono-tech text-xs uppercase tracking-wider text-[#eceff4]">
              Notification Delivery & Failure Monitor ({data.deliveries.length})
            </div>
            <div className="max-h-72 space-y-2 overflow-y-auto pr-1 text-xs">
              {data.deliveries.length === 0 ? (
                <div className="text-[#667085]">No platform notification deliveries yet.</div>
              ) : (
                data.deliveries.map((d) => (
                  <div
                    key={String(d.id)}
                    className="flex items-center justify-between gap-2 rounded border border-[#1a2029] bg-[#0e1218] px-3 py-2"
                  >
                    <div>
                      <div className="flex items-center gap-2">
                        <IntegrationBadge status={String(d.status)} />
                        <span className="font-mono-tech text-[11px] text-[#eceff4]">
                          {String(d.org_name)} · {String(d.channel_type)}
                        </span>
                      </div>
                      {Boolean(d.error_message) && (
                        <div className="mt-1 text-[11px] text-[#e5a93c]">
                          {String(d.error_message)}
                        </div>
                      )}
                    </div>
                    <span className="font-mono-tech text-[10px] text-[#667085]">
                      {new Date(String(d.created_at)).toLocaleTimeString()}
                    </span>
                  </div>
                ))
              )}
            </div>
          </div>
        </div>

        {/* Platform Audit Trail */}
        <div className="rounded-xl border border-[#1d232d] bg-[#0b0d12] p-5">
          <div className="mb-3 font-mono-tech text-xs uppercase tracking-wider text-[#eceff4]">
            Platform Administrative Audit Logs ({data.auditLogs.length})
          </div>
          <div className="max-h-60 space-y-1.5 overflow-y-auto pr-1 font-mono-tech text-[11px]">
            {data.auditLogs.slice(0, 50).map((log) => (
              <div
                key={String(log.id)}
                className="flex flex-wrap items-center justify-between gap-2 rounded border border-[#161b23] bg-[#080a0e] px-3 py-2"
              >
                <span>
                  <span className="text-[#e5484d]">[{String(log.scope).toUpperCase()}]</span>{' '}
                  <span className="text-[#eceff4]">{String(log.action)}</span>{' '}
                  <span className="text-[#667085]">→ {String(log.target_id ?? '')}</span>
                </span>
                <span className="text-[#98a2b3]">
                  {String(log.actor_email ?? 'system')} ·{' '}
                  {new Date(String(log.created_at)).toLocaleString()}
                </span>
              </div>
            ))}
          </div>
        </div>
      </main>
    </div>
  );
}
