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
} from 'lucide-react';
import { AiProviderKeysPanel } from '@/components/AiProviderKeysPanel';
import { SecuraxCompactBrand, SecuraxLogo } from '@/components/SecuraxLogo';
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
      <div className="flex min-h-screen items-center justify-center bg-[#050507] p-4 text-[#f4f5f7] securax-grid-surface sm:p-6">
        <div className="w-full max-w-md overflow-hidden rounded-lg border border-[#1d2028] bg-[#0b0c10]">
          <div className="flex items-center justify-between border-b border-[#1d2028] bg-[#040406] px-6 py-4">
            <SecuraxLogo size="nav" />
            <Link
              href="/"
              aria-label="Back to home"
              className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded border border-[#1d2028] bg-[#0b0c10] px-2.5 py-1 text-xs text-[#a1a7b3] hover:text-white"
            >
              <ArrowLeft className="h-3.5 w-3.5" />
              Home
            </Link>
          </div>

          <div className="p-6 sm:p-7">
          <div>
            <div className="flex items-center gap-2 font-mono-tech text-[11px] uppercase tracking-wider text-[#ef4444]">
              <Lock className="h-3.5 w-3.5" />
              Platform Owner Console
            </div>
            <p className="mt-1.5 text-xs leading-relaxed text-[#a1a7b3]">
              Isolated infrastructure operator boundary. Customer tenant accounts are blocked from
              accessing this namespace.
            </p>
          </div>

          {error && (
            <div className="mt-4 rounded border border-[#dc2626]/50 bg-[#dc2626]/10 p-3 text-xs text-[#fca5a5]">
              {error}
            </div>
          )}

          <form onSubmit={handlePlatformLogin} className="mt-5 space-y-3.5">
            <div>
              <label className="mb-1 block font-mono-tech text-[11px] uppercase text-[#a1a7b3]">
                Platform Owner User / Email
              </label>
              <input
                required
                type="text"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="admin@securax.io (or admin)"
                className="w-full rounded border border-[#2c313d] bg-[#050507] px-3 py-2 text-sm text-[#f4f5f7] focus:border-[#dc2626] focus:outline-none"
              />
            </div>
            <div>
              <label className="mb-1 block font-mono-tech text-[11px] uppercase text-[#a1a7b3]">
                Password
              </label>
              <input
                required
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Platform owner credential"
                className="w-full rounded border border-[#2c313d] bg-[#050507] px-3 py-2 text-sm text-[#f4f5f7] focus:border-[#dc2626] focus:outline-none"
              />
            </div>
            <button
              disabled={busy}
              type="submit"
              className="w-full rounded border border-[#dc2626] bg-[#dc2626] py-2.5 text-xs font-medium text-white transition-colors hover:bg-[#b91c1c] disabled:opacity-50"
            >
              {busy ? 'Verifying Operator...' : 'Authenticate Platform Owner'}
            </button>
          </form>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-[#050507] text-[#f4f5f7]">
      <header className="sticky top-0 z-30 border-b border-[#1d2028] bg-[#050507]">
        <div className="mx-auto flex h-14 max-w-[1440px] items-center justify-between gap-3 px-4 sm:px-6">
          <div className="flex min-w-0 items-center gap-3">
            <Link href="/" className="min-w-0">
              <SecuraxCompactBrand subtitle="PLATFORM OWNER CONSOLE" />
            </Link>
            <span className="hidden items-center gap-1.5 rounded border border-[#1d2028] bg-[#0b0c10] px-2 py-0.5 font-mono-tech text-[10px] text-[#a1a7b3] sm:inline-flex">
              <span
                className={`h-1.5 w-1.5 rounded-full ${
                  sseLive ? 'bg-[#22c55e]' : 'bg-[#6b7280]'
                }`}
              />
              {sseLive ? 'SSE Live' : 'Polling'}
            </span>
          </div>

          <div className="flex shrink-0 items-center gap-2">
            <button
              onClick={() => loadPlatform()}
              className="whitespace-nowrap rounded border border-[#2c313d] bg-[#0b0c10] px-3 py-1.5 text-xs text-[#d1d5db] hover:border-[#4b5563]"
            >
              Refresh
            </button>
            <button
              onClick={logout}
              className="inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded border border-[#2c313d] bg-[#0b0c10] px-3 py-1.5 text-xs text-[#a1a7b3] hover:border-[#dc2626]/50 hover:text-white"
            >
              <LogOut className="h-3.5 w-3.5" />
              Sign Out
            </button>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-[1440px] space-y-6 px-4 py-6 sm:px-6">
        {error && (
          <div className="rounded border border-[#dc2626]/50 bg-[#dc2626]/10 px-4 py-2.5 text-xs text-[#fca5a5]">
            {error}
          </div>
        )}

        {/* Global Health Metrics */}
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-5">
          <div className="rounded-lg border border-[#1d2028] bg-[#0b0c10] p-4">
            <div className="flex items-center justify-between font-mono-tech text-[10px] uppercase text-[#6b7280]">
              <span>Gateway Health</span>
              <Activity className="h-3.5 w-3.5 text-[#22c55e]" />
            </div>
            <div className="mt-2 font-mono-tech text-xl font-semibold text-[#4ade80]">
              {data.overview.gatewayHealth.status.toUpperCase()}
            </div>
            <div className="mt-1 font-mono-tech text-[11px] text-[#a1a7b3] tabular-nums">
              {data.overview.gatewayHealth.totalRequests} req · Avg{' '}
              {data.overview.gatewayHealth.avgLatencyMs}ms
            </div>
          </div>

          <div className="rounded-lg border border-[#1d2028] bg-[#0b0c10] p-4">
            <div className="flex items-center justify-between font-mono-tech text-[10px] uppercase text-[#6b7280]">
              <span>Database Engine</span>
              <Cpu className="h-3.5 w-3.5 text-[#22c55e]" />
            </div>
            <div className="mt-2 font-mono-tech text-sm font-semibold text-[#f4f5f7]">
              {data.overview.database?.timescaledbEnabled
                ? `POSTGRES + TIMESCALE ${data.overview.database.timescaleVersion ?? ''}`.trim()
                : data.overview.database?.engine === 'postgresql'
                  ? 'POSTGRESQL CLUSTER'
                  : 'POSTGRESQL (EMBEDDED)'}
            </div>
            <div className="mt-1 font-mono-tech text-[11px] text-[#a1a7b3]">
              {data.overview.database?.timescaledbEnabled
                ? `${data.overview.database.hypertables.length} hypertables active`
                : 'Relational persistence active'}
            </div>
          </div>

          <div className="rounded-lg border border-[#1d2028] bg-[#0b0c10] p-4">
            <div className="flex items-center justify-between font-mono-tech text-[10px] uppercase text-[#6b7280]">
              <span>Organizations</span>
              <Building2 className="h-3.5 w-3.5 text-[#a1a7b3]" />
            </div>
            <div className="mt-2 font-mono-tech text-2xl font-semibold text-[#f4f5f7] tabular-nums">
              {data.overview.organizations.total}
            </div>
            <div className="mt-1 font-mono-tech text-[11px] text-[#a1a7b3] tabular-nums">
              Active {data.overview.organizations.active} · Suspended{' '}
              {data.overview.organizations.suspended}
            </div>
          </div>

          <div className="rounded-lg border border-[#1d2028] bg-[#0b0c10] p-4">
            <div className="flex items-center justify-between font-mono-tech text-[10px] uppercase text-[#6b7280]">
              <span>Event Ingestion</span>
              <Cpu className="h-3.5 w-3.5 text-[#a1a7b3]" />
            </div>
            <div className="mt-2 font-mono-tech text-2xl font-semibold text-[#f4f5f7] tabular-nums">
              {data.overview.ingestion.totalEvents}
            </div>
            <div className="mt-1 font-mono-tech text-[11px] text-[#a1a7b3] tabular-nums">
              Worker jobs tracked: {data.jobs.recent.length}
            </div>
          </div>

          <div className="rounded-lg border border-[#1d2028] bg-[#0b0c10] p-4">
            <div className="flex items-center justify-between font-mono-tech text-[10px] uppercase text-[#6b7280]">
              <span>Critical Incidents</span>
              <AlertTriangle className="h-3.5 w-3.5 text-[#dc2626]" />
            </div>
            <div className="mt-2 font-mono-tech text-2xl font-semibold text-[#f87171] tabular-nums">
              {data.overview.incidents.activeCritical}
            </div>
            <div className="mt-1 font-mono-tech text-[11px] text-[#a1a7b3] tabular-nums">
              Out of {data.overview.incidents.total} total incidents
            </div>
          </div>
        </div>

        {/* Universal AI Keys */}
        <AiProviderKeysPanel mode="platform" onChanged={loadPlatform} />

        {/* Organizations Table */}
        <div className="overflow-hidden rounded-lg border border-[#1d2028] bg-[#0b0c10]">
          <div className="border-b border-[#1d2028] px-5 py-3.5 font-mono-tech text-xs font-semibold uppercase tracking-wider text-[#f4f5f7]">
            Customer Organizations ({data.organizations.length})
          </div>
          <div className="overflow-x-auto">
            <table className="w-full min-w-[720px] text-left text-xs">
              <thead className="border-b border-[#1d2028] bg-[#111319] font-mono-tech text-[10px] uppercase text-[#6b7280]">
                <tr>
                  <th className="px-4 py-2.5">Organization</th>
                  <th className="px-4 py-2.5">Mode</th>
                  <th className="px-4 py-2.5 text-right">Projects</th>
                  <th className="px-4 py-2.5 text-right">Gateway Reqs</th>
                  <th className="px-4 py-2.5 text-right">Open Incidents</th>
                  <th className="px-4 py-2.5 text-right">Score</th>
                  <th className="px-4 py-2.5">Status</th>
                  <th className="px-4 py-2.5 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#161820]">
                {data.organizations.length === 0 ? (
                  <tr>
                    <td colSpan={8} className="px-4 py-6 text-center text-[#6b7280]">
                      No customer organizations provisioned yet.
                    </td>
                  </tr>
                ) : (
                  data.organizations.map((org) => (
                    <tr key={String(org.id)} className="hover:bg-[#111319]/60">
                      <td className="px-4 py-2.5 font-medium text-[#f4f5f7]">
                        {String(org.name)}
                        <span className="ml-2 font-mono-tech text-[10px] text-[#6b7280]">
                          {String(org.id)}
                        </span>
                      </td>
                      <td className="px-4 py-2.5 font-mono-tech text-[11px] text-[#a1a7b3]">
                        {String(org.operating_mode)}
                      </td>
                      <td className="px-4 py-2.5 text-right font-mono-tech tabular-nums">
                        {String(org.project_count ?? 0)}
                      </td>
                      <td className="px-4 py-2.5 text-right font-mono-tech tabular-nums">
                        {String(org.gateway_requests ?? 0)}
                      </td>
                      <td className="px-4 py-2.5 text-right font-mono-tech tabular-nums">
                        {String(org.open_incidents ?? 0)}
                      </td>
                      <td className="px-4 py-2.5 text-right font-mono-tech text-[#4ade80] tabular-nums">
                        {String(org.overall_score ?? 100)}
                      </td>
                      <td className="px-4 py-2.5 font-mono-tech text-[11px] uppercase">
                        <span
                          className={
                            org.status === 'active' ? 'text-[#4ade80]' : 'text-[#f87171]'
                          }
                        >
                          {String(org.status)}
                        </span>
                      </td>
                      <td className="px-4 py-2.5 text-right">
                        <button
                          disabled={busy}
                          onClick={() => toggleOrgStatus(String(org.id), String(org.status))}
                          className="rounded border border-[#2c313d] bg-[#111319] px-2.5 py-1 text-[11px] text-[#d1d5db] hover:border-[#dc2626]/50"
                        >
                          {org.status === 'active' ? 'Suspend' : 'Activate'}
                        </button>
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>

        {/* Cross-Platform Incidents & Notification Delivery Monitor */}
        <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
          <div className="overflow-hidden rounded-lg border border-[#1d2028] bg-[#0b0c10]">
            <div className="border-b border-[#1d2028] px-5 py-3.5 font-mono-tech text-xs font-semibold uppercase tracking-wider text-[#f4f5f7]">
              Cross-Platform Security Incidents ({data.incidents.length})
            </div>
            <div className="max-h-72 overflow-x-auto overflow-y-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-[#1d2028] bg-[#111319] font-mono-tech text-[10px] uppercase text-[#6b7280]">
                  <tr>
                    <th className="px-4 py-2">Severity</th>
                    <th className="px-4 py-2">Organization &amp; Title</th>
                    <th className="px-4 py-2 text-right">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#161820]">
                  {data.incidents.length === 0 ? (
                    <tr>
                      <td colSpan={3} className="px-4 py-5 text-center text-[#6b7280]">
                        No incidents recorded across organizations.
                      </td>
                    </tr>
                  ) : (
                    data.incidents.map((i) => (
                      <tr key={String(i.id)}>
                        <td className="px-4 py-2.5 align-top">
                          <SeverityBadge severity={String(i.severity)} />
                        </td>
                        <td className="px-4 py-2.5">
                          <div className="font-mono-tech text-[10px] text-[#a1a7b3]">
                            {String(i.org_name)}
                          </div>
                          <div className="text-[#f4f5f7]">{String(i.title)}</div>
                        </td>
                        <td className="px-4 py-2.5 text-right font-mono-tech text-[10px] uppercase text-[#6b7280]">
                          {String(i.status)}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>

          <div className="overflow-hidden rounded-lg border border-[#1d2028] bg-[#0b0c10]">
            <div className="border-b border-[#1d2028] px-5 py-3.5 font-mono-tech text-xs font-semibold uppercase tracking-wider text-[#f4f5f7]">
              Notification Delivery Monitor ({data.deliveries.length})
            </div>
            <div className="max-h-72 overflow-x-auto overflow-y-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-[#1d2028] bg-[#111319] font-mono-tech text-[10px] uppercase text-[#6b7280]">
                  <tr>
                    <th className="px-4 py-2">Status</th>
                    <th className="px-4 py-2">Organization &amp; Channel</th>
                    <th className="px-4 py-2 text-right">Time</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#161820]">
                  {data.deliveries.length === 0 ? (
                    <tr>
                      <td colSpan={3} className="px-4 py-5 text-center text-[#6b7280]">
                        No platform notification deliveries yet.
                      </td>
                    </tr>
                  ) : (
                    data.deliveries.map((d) => (
                      <tr key={String(d.id)}>
                        <td className="px-4 py-2.5 align-top">
                          <IntegrationBadge status={String(d.status)} />
                        </td>
                        <td className="px-4 py-2.5">
                          <div className="font-mono-tech text-[11px] text-[#f4f5f7]">
                            {String(d.org_name)} · {String(d.channel_type)}
                          </div>
                          {Boolean(d.error_message) && (
                            <div className="mt-0.5 text-[11px] text-[#fbbf24]">
                              {String(d.error_message)}
                            </div>
                          )}
                        </td>
                        <td className="px-4 py-2.5 text-right font-mono-tech text-[10px] text-[#6b7280] tabular-nums">
                          {new Date(String(d.created_at)).toLocaleTimeString()}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>
        </div>

        {/* Platform Audit Trail */}
        <div className="overflow-hidden rounded-lg border border-[#1d2028] bg-[#0b0c10]">
          <div className="border-b border-[#1d2028] px-5 py-3.5 font-mono-tech text-xs font-semibold uppercase tracking-wider text-[#f4f5f7]">
            Platform Administrative Audit Trail ({data.auditLogs.length})
          </div>
          <div className="max-h-64 overflow-x-auto overflow-y-auto">
            <table className="w-full min-w-[680px] text-left text-xs">
              <thead className="border-b border-[#1d2028] bg-[#111319] font-mono-tech text-[10px] uppercase text-[#6b7280]">
                <tr>
                  <th className="px-4 py-2">Scope</th>
                  <th className="px-4 py-2">Action</th>
                  <th className="px-4 py-2">Target</th>
                  <th className="px-4 py-2">Operator</th>
                  <th className="px-4 py-2 text-right">Timestamp</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#161820]">
                {data.auditLogs.slice(0, 60).map((log) => (
                  <tr key={String(log.id)}>
                    <td className="px-4 py-2 font-mono-tech text-[10px] uppercase text-[#ef4444]">
                      {String(log.scope)}
                    </td>
                    <td className="px-4 py-2 font-mono-tech text-[11px] text-[#f4f5f7]">
                      {String(log.action)}
                    </td>
                    <td className="px-4 py-2 font-mono-tech text-[11px] text-[#6b7280]">
                      {String(log.target_id ?? '—')}
                    </td>
                    <td className="px-4 py-2 font-mono-tech text-[11px] text-[#a1a7b3]">
                      {String(log.actor_email ?? 'system')}
                    </td>
                    <td className="px-4 py-2 text-right font-mono-tech text-[10px] text-[#6b7280] tabular-nums">
                      {new Date(String(log.created_at)).toLocaleString()}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </main>
    </div>
  );
}
