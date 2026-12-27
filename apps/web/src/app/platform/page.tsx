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
  Search,
  ShieldCheck,
} from 'lucide-react';
import { AiProviderKeysPanel } from '@/components/AiProviderKeysPanel';
import { SecuraxCompactBrand, SecuraxLogo } from '@/components/SecuraxLogo';
import { IntegrationBadge, SeverityBadge } from '@/components/StatusBadge';
import { apiFetch, getApiBase, getStoredToken, setStoredToken } from '@/lib/api';

interface PlatformBundle {
  overview: {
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
  cyberpolice?: {
    watchdogActive: boolean;
    autoBanStrikeThreshold: number;
    totalRuntimeExceptionsCaught: number;
    totalBlockedRequests: number;
    totalAutoBans: number;
    watchdogSweepsRun: number;
    activeBannedIps: Array<{ ip: string; reason: string; expiresAt: string }>;
    recentExceptions: Array<{
      id: string;
      type: string;
      severity: string;
      sourceIp: string;
      actionTaken: string;
      detail: string;
    }>;
  };
}

export default function PlatformConsolePage() {
  const [email, setEmail] = useState('admin@securax.io');
  const [password, setPassword] = useState('');
  const [authed, setAuthed] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [sseLive, setSseLive] = useState(false);
  const [orgQuery, setOrgQuery] = useState('');
  const [incQuery, setIncQuery] = useState('');
  const [auditVerify, setAuditVerify] = useState<{
    valid: boolean;
    checkedCount: number;
    brokenEntryId: string | null;
  } | null>(null);
  const [data, setData] = useState<PlatformBundle | null>(null);
  const esRef = useRef<EventSource | null>(null);
  const loadingRef = useRef(false);

  const loadPlatform = useCallback(async () => {
    if (loadingRef.current) return;
    loadingRef.current = true;
    try {
      const [overview, orgs, incidents, jobs, deliveries, auditLogs, cyberpolice] = await Promise.all([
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
        apiFetch<NonNullable<PlatformBundle['cyberpolice']>>('/api/v1/platform/cyberpolice', {
          platform: true,
        }).catch(() => undefined),
      ]);

      setData({
        overview,
        organizations: orgs.organizations,
        incidents: incidents.incidents,
        jobs,
        deliveries: deliveries.deliveries,
        auditLogs: auditLogs.logs,
        cyberpolice,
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
    setNotice(null);
    try {
      const next = currentStatus === 'active' ? 'suspended' : 'active';
      await apiFetch(`/api/v1/platform/organizations/${orgId}`, {
        method: 'PATCH',
        platform: true,
        body: JSON.stringify({ status: next }),
      });
      setNotice(`Organization ${orgId} is now ${next.toUpperCase()}.`);
      loadingRef.current = false;
      await loadPlatform();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function runPlatformWatchdog() {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const cp = await apiFetch<NonNullable<PlatformBundle['cyberpolice']>>(
        '/api/v1/platform/cyberpolice/sweep',
        { method: 'POST', platform: true, body: '{}' }
      );
      setNotice(
        `Global CyberPolice sweep complete: ${cp.activeBannedIps.length} active auto-ban(s), ${cp.totalRuntimeExceptionsCaught} exception(s) caught.`
      );
      loadingRef.current = false;
      await loadPlatform();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function verifyPlatformAudit() {
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const res = await apiFetch<{
        valid: boolean;
        checkedCount: number;
        brokenEntryId: string | null;
      }>('/api/v1/platform/audit-logs/verify', { platform: true });
      setAuditVerify(res);
      setNotice(
        res.valid
          ? `Platform audit chain intact (${res.checkedCount} entries verified).`
          : `Integrity fault detected at ${res.brokenEntryId ?? 'unknown'}.`
      );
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
      <div className="flex min-h-screen items-center justify-center bg-[#07090c] p-4 text-[#edf0f4] securax-grid-surface sm:p-6">
        <div className="w-full max-w-md overflow-hidden rounded-lg border border-[#222a34] bg-[#10141a]">
          <div className="flex items-center justify-between border-b border-[#222a34] bg-[#0b0e12] px-6 py-4">
            <SecuraxLogo size="nav" />
            <Link
              href="/"
              aria-label="Back to home"
              className="inline-flex shrink-0 items-center gap-1 whitespace-nowrap rounded border border-[#222a34] bg-[#10141a] px-2.5 py-1 text-xs text-[#a9b0ba] hover:text-white"
            >
              <ArrowLeft className="h-3.5 w-3.5" />
              Home
            </Link>
          </div>

          <div className="p-6 sm:p-7">
          <div>
            <div className="flex items-center gap-2 font-mono-tech text-[11px] uppercase tracking-wider text-[#cf6670]">
              <Lock className="h-3.5 w-3.5" />
              Platform Owner Console
            </div>
            <p className="mt-1.5 text-xs leading-relaxed text-[#a9b0ba]">
              Isolated infrastructure operator boundary. Customer tenant accounts are blocked from
              accessing this namespace.
            </p>
          </div>

          {error && (
            <div className="mt-4 rounded border border-[#b94a55]/50 bg-[#b94a55]/10 p-3 text-xs text-[#fca5a5]">
              {error}
            </div>
          )}

          <form onSubmit={handlePlatformLogin} className="mt-5 space-y-3.5">
            <div>
              <label className="mb-1 block font-mono-tech text-[11px] uppercase text-[#a9b0ba]">
                Platform Owner User / Email
              </label>
              <input
                required
                type="text"
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="Platform administrator email"
                className="w-full rounded border border-[#323c49] bg-[#07090c] px-3 py-2 text-sm text-[#edf0f4] focus:border-[#b94a55] focus:outline-none"
              />
            </div>
            <div>
              <label className="mb-1 block font-mono-tech text-[11px] uppercase text-[#a9b0ba]">
                Password
              </label>
              <input
                required
                type="password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Platform owner credential"
                className="w-full rounded border border-[#323c49] bg-[#07090c] px-3 py-2 text-sm text-[#edf0f4] focus:border-[#b94a55] focus:outline-none"
              />
            </div>
            <button
              disabled={busy}
              type="submit"
              className="w-full rounded border border-[#b94a55] bg-[#b94a55] py-2.5 text-xs font-medium text-white transition-colors hover:bg-[#702f39] disabled:opacity-50"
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
    <div className="min-h-screen bg-[#07090c] text-[#edf0f4]">
      <header className="sticky top-0 z-30 border-b border-[#222a34] bg-[#07090c]">
        <div className="mx-auto flex h-14 max-w-[1440px] items-center justify-between gap-3 px-4 sm:px-6">
          <div className="flex min-w-0 items-center gap-3">
            <Link href="/" className="min-w-0">
              <SecuraxCompactBrand subtitle="PLATFORM OWNER CONSOLE" />
            </Link>
            <span className="hidden items-center gap-1.5 rounded border border-[#222a34] bg-[#10141a] px-2 py-0.5 font-mono-tech text-[10px] text-[#a9b0ba] sm:inline-flex">
              <span
                className={`h-1.5 w-1.5 rounded-full ${
                  sseLive ? 'bg-[#72a58b]' : 'bg-[#737d8a]'
                }`}
              />
              {sseLive ? 'SSE Live' : 'Polling'}
            </span>
          </div>

          <div className="flex shrink-0 items-center gap-2">
            <button
              onClick={() => loadPlatform()}
              className="whitespace-nowrap rounded border border-[#323c49] bg-[#10141a] px-3 py-1.5 text-xs text-[#d1d5db] hover:border-[#4b5563]"
            >
              Refresh
            </button>
            <button
              onClick={logout}
              className="inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded border border-[#323c49] bg-[#10141a] px-3 py-1.5 text-xs text-[#a9b0ba] hover:border-[#b94a55]/50 hover:text-white"
            >
              <LogOut className="h-3.5 w-3.5" />
              Sign Out
            </button>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-[1440px] space-y-6 px-4 py-6 sm:px-6">
        {notice && (
          <div className="rounded border border-[#72a58b]/45 bg-[#72a58b]/10 px-4 py-2.5 text-xs text-[#8cbca3]">
            {notice}
          </div>
        )}
        {error && (
          <div className="rounded border border-[#b94a55]/50 bg-[#b94a55]/10 px-4 py-2.5 text-xs text-[#e09199]">
            {error}
          </div>
        )}

        {/* Global Health Metrics */}
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <div className="rounded-lg border border-[#222a34] bg-[#10141a] p-4">
            <div className="flex items-center justify-between font-mono-tech text-[10px] uppercase text-[#737d8a]">
              <span>Gateway Health</span>
              <Activity className="h-3.5 w-3.5 text-[#72a58b]" />
            </div>
            <div className="mt-2 font-mono-tech text-xl font-semibold text-[#8cbca3]">
              {data.overview.gatewayHealth.status.toUpperCase()}
            </div>
            <div className="mt-1 font-mono-tech text-[11px] text-[#a9b0ba] tabular-nums">
              {data.overview.gatewayHealth.totalRequests} req · Avg{' '}
              {data.overview.gatewayHealth.avgLatencyMs}ms
            </div>
          </div>

          <div className="rounded-lg border border-[#222a34] bg-[#10141a] p-4">
            <div className="flex items-center justify-between font-mono-tech text-[10px] uppercase text-[#737d8a]">
              <span>Organizations</span>
              <Building2 className="h-3.5 w-3.5 text-[#a9b0ba]" />
            </div>
            <div className="mt-2 font-mono-tech text-2xl font-semibold text-[#edf0f4] tabular-nums">
              {data.overview.organizations.total}
            </div>
            <div className="mt-1 font-mono-tech text-[11px] text-[#a9b0ba] tabular-nums">
              Active {data.overview.organizations.active} · Suspended{' '}
              {data.overview.organizations.suspended}
            </div>
          </div>

          <div className="rounded-lg border border-[#222a34] bg-[#10141a] p-4">
            <div className="flex items-center justify-between font-mono-tech text-[10px] uppercase text-[#737d8a]">
              <span>Event Ingestion</span>
              <Cpu className="h-3.5 w-3.5 text-[#a9b0ba]" />
            </div>
            <div className="mt-2 font-mono-tech text-2xl font-semibold text-[#edf0f4] tabular-nums">
              {data.overview.ingestion.totalEvents}
            </div>
            <div className="mt-1 font-mono-tech text-[11px] text-[#a9b0ba] tabular-nums">
              Worker jobs tracked: {data.jobs.recent.length}
            </div>
          </div>

          <div className="rounded-lg border border-[#222a34] bg-[#10141a] p-4">
            <div className="flex items-center justify-between font-mono-tech text-[10px] uppercase text-[#737d8a]">
              <span>Critical Incidents</span>
              <AlertTriangle className="h-3.5 w-3.5 text-[#b94a55]" />
            </div>
            <div className="mt-2 font-mono-tech text-2xl font-semibold text-[#d9808a] tabular-nums">
              {data.overview.incidents.activeCritical}
            </div>
            <div className="mt-1 font-mono-tech text-[11px] text-[#a9b0ba] tabular-nums">
              Out of {data.overview.incidents.total} total incidents
            </div>
          </div>
        </div>

        {/* Universal AI Keys */}
        <AiProviderKeysPanel mode="platform" onChanged={loadPlatform} />

        {/* CyberPolice 24/7 Global Runtime Guard */}
        <div className="rounded-lg border border-[#b94a55]/35 bg-[#10141a] p-5">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#222a34] pb-3">
            <div className="flex items-center gap-2 font-mono-tech text-xs font-semibold uppercase tracking-wider text-[#edf0f4]">
              <ShieldCheck className="h-4 w-4 text-[#b94a55]" />
              CyberPolice 24/7 Global Runtime Guard
              <span className="rounded-sm border border-[#72a58b]/40 bg-[#72a58b]/12 px-1.5 py-0.5 text-[10px] text-[#8cbca3]">
                {data.cyberpolice?.watchdogActive ? 'ARMED' : 'ACTIVE'}
              </span>
            </div>
            <button
              type="button"
              disabled={busy}
              onClick={runPlatformWatchdog}
              className="rounded border border-[#b94a55] bg-[#b94a55] px-3 py-1.5 text-xs font-medium text-white hover:bg-[#8a3640] disabled:opacity-50"
            >
              Run Global Watchdog Sweep
            </button>
          </div>
          <div className="mt-3.5 grid grid-cols-2 gap-3 sm:grid-cols-4">
            <div className="rounded border border-[#222a34] bg-[#0b0e12] p-3">
              <div className="font-mono-tech text-[10px] uppercase text-[#737d8a]">Exceptions Caught</div>
              <div className="mt-1 font-mono-tech text-xl font-semibold text-[#edf0f4] tabular-nums">
                {data.cyberpolice?.totalRuntimeExceptionsCaught ?? 0}
              </div>
            </div>
            <div className="rounded border border-[#222a34] bg-[#0b0e12] p-3">
              <div className="font-mono-tech text-[10px] uppercase text-[#737d8a]">Blocked Requests</div>
              <div className="mt-1 font-mono-tech text-xl font-semibold text-[#d9808a] tabular-nums">
                {data.cyberpolice?.totalBlockedRequests ?? 0}
              </div>
            </div>
            <div className="rounded border border-[#222a34] bg-[#0b0e12] p-3">
              <div className="font-mono-tech text-[10px] uppercase text-[#737d8a]">Auto-Bans Issued</div>
              <div className="mt-1 font-mono-tech text-xl font-semibold text-[#d4a872] tabular-nums">
                {data.cyberpolice?.totalAutoBans ?? 0}
              </div>
            </div>
            <div className="rounded border border-[#222a34] bg-[#0b0e12] p-3">
              <div className="font-mono-tech text-[10px] uppercase text-[#737d8a]">Active Edge Bans</div>
              <div className="mt-1 font-mono-tech text-xl font-semibold text-[#8cbca3] tabular-nums">
                {data.cyberpolice?.activeBannedIps.length ?? 0}
              </div>
            </div>
          </div>
        </div>

        {/* Organizations Table */}
        <div className="overflow-hidden rounded-lg border border-[#222a34] bg-[#10141a]">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#222a34] px-5 py-3.5">
            <div className="font-mono-tech text-xs font-semibold uppercase tracking-wider text-[#edf0f4]">
              Customer Organizations ({data.organizations.length})
            </div>
            <div className="relative flex items-center">
              <Search className="pointer-events-none absolute left-2.5 h-3.5 w-3.5 text-[#737d8a]" />
              <input
                value={orgQuery}
                onChange={(e) => setOrgQuery(e.target.value)}
                placeholder="Search organization..."
                className="rounded border border-[#323c49] bg-[#07090c] py-1 pl-8 pr-2.5 text-xs text-[#edf0f4]"
              />
            </div>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full table-fixed text-left text-xs">
              <thead className="border-b border-[#222a34] bg-[#171c23] font-mono-tech text-[10px] uppercase text-[#737d8a]">
                <tr>
                  <th className="w-[28%] px-3 py-2.5">Organization</th>
                  <th className="w-24 px-2 py-2.5">Mode</th>
                  <th className="w-16 px-2 py-2.5 text-right">Proj</th>
                  <th className="w-16 px-2 py-2.5 text-right">Reqs</th>
                  <th className="w-16 px-2 py-2.5 text-right">Inc</th>
                  <th className="w-14 px-2 py-2.5 text-right">Score</th>
                  <th className="w-20 px-2 py-2.5">Status</th>
                  <th className="w-24 px-3 py-2.5 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1a2028]">
                {data.organizations.length === 0 ? (
                  <tr>
                    <td colSpan={8} className="px-4 py-6 text-center text-[#737d8a]">
                      No customer organizations provisioned yet.
                    </td>
                  </tr>
                ) : (
                  data.organizations
                    .filter((org) => {
                      const q = orgQuery.trim().toLowerCase();
                      if (!q) return true;
                      return (
                        String(org.name ?? '').toLowerCase().includes(q) ||
                        String(org.id ?? '').toLowerCase().includes(q)
                      );
                    })
                    .map((org) => (
                    <tr key={String(org.id)} className="hover:bg-[#171c23]/60">
                      <td className="px-3 py-2.5">
                        <div className="truncate font-medium text-[#edf0f4]">{String(org.name)}</div>
                        <div className="truncate font-mono-tech text-[10px] text-[#737d8a]">
                          {String(org.id)}
                        </div>
                      </td>
                      <td className="truncate px-2 py-2.5 font-mono-tech text-[10px] text-[#a9b0ba]">
                        {String(org.operating_mode)}
                      </td>
                      <td className="px-2 py-2.5 text-right font-mono-tech tabular-nums">
                        {String(org.project_count ?? 0)}
                      </td>
                      <td className="px-2 py-2.5 text-right font-mono-tech tabular-nums">
                        {String(org.gateway_requests ?? 0)}
                      </td>
                      <td className="px-2 py-2.5 text-right font-mono-tech tabular-nums">
                        {String(org.open_incidents ?? 0)}
                      </td>
                      <td className="px-2 py-2.5 text-right font-mono-tech text-[#8cbca3] tabular-nums">
                        {String(org.overall_score ?? 100)}
                      </td>
                      <td className="truncate px-2 py-2.5 font-mono-tech text-[10px] uppercase">
                        <span
                          className={
                            org.status === 'active' ? 'text-[#8cbca3]' : 'text-[#d9808a]'
                          }
                        >
                          {String(org.status)}
                        </span>
                      </td>
                      <td className="whitespace-nowrap px-3 py-2.5 text-right">
                        <button
                          type="button"
                          disabled={busy}
                          onClick={() => toggleOrgStatus(String(org.id), String(org.status))}
                          className="rounded border border-[#323c49] bg-[#171c23] px-2.5 py-1 text-[11px] text-[#d1d5db] hover:border-[#b94a55]/50"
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
          <div className="overflow-hidden rounded-lg border border-[#222a34] bg-[#10141a]">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#222a34] px-5 py-3.5">
              <span className="font-mono-tech text-xs font-semibold uppercase tracking-wider text-[#edf0f4]">
                Cross-Platform Security Incidents ({data.incidents.length})
              </span>
              <input
                value={incQuery}
                onChange={(e) => setIncQuery(e.target.value)}
                placeholder="Filter org or title..."
                className="rounded border border-[#323c49] bg-[#07090c] px-2.5 py-1 text-xs text-[#edf0f4]"
              />
            </div>
            <div className="max-h-72 overflow-x-auto overflow-y-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-[#222a34] bg-[#171c23] font-mono-tech text-[10px] uppercase text-[#737d8a]">
                  <tr>
                    <th className="px-4 py-2">Severity</th>
                    <th className="px-4 py-2">Organization &amp; Title</th>
                    <th className="px-4 py-2 text-right">Status</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1a2028]">
                  {data.incidents.length === 0 ? (
                    <tr>
                      <td colSpan={3} className="px-4 py-5 text-center text-[#737d8a]">
                        No incidents recorded across organizations.
                      </td>
                    </tr>
                  ) : (
                    data.incidents
                      .filter((i) => {
                        const q = incQuery.trim().toLowerCase();
                        if (!q) return true;
                        return (
                          String(i.org_name ?? '').toLowerCase().includes(q) ||
                          String(i.title ?? '').toLowerCase().includes(q)
                        );
                      })
                      .map((i) => (
                      <tr key={String(i.id)}>
                        <td className="px-4 py-2.5 align-top">
                          <SeverityBadge severity={String(i.severity)} />
                        </td>
                        <td className="px-4 py-2.5">
                          <div className="font-mono-tech text-[10px] text-[#a9b0ba]">
                            {String(i.org_name)}
                          </div>
                          <div className="text-[#edf0f4]">{String(i.title)}</div>
                        </td>
                        <td className="px-4 py-2.5 text-right font-mono-tech text-[10px] uppercase text-[#737d8a]">
                          {String(i.status)}
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </div>

          <div className="overflow-hidden rounded-lg border border-[#222a34] bg-[#10141a]">
            <div className="border-b border-[#222a34] px-5 py-3.5 font-mono-tech text-xs font-semibold uppercase tracking-wider text-[#edf0f4]">
              Notification Delivery Monitor ({data.deliveries.length})
            </div>
            <div className="max-h-72 overflow-x-auto overflow-y-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-[#222a34] bg-[#171c23] font-mono-tech text-[10px] uppercase text-[#737d8a]">
                  <tr>
                    <th className="px-4 py-2">Status</th>
                    <th className="px-4 py-2">Organization &amp; Channel</th>
                    <th className="px-4 py-2 text-right">Time</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#1a2028]">
                  {data.deliveries.length === 0 ? (
                    <tr>
                      <td colSpan={3} className="px-4 py-5 text-center text-[#737d8a]">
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
                          <div className="font-mono-tech text-[11px] text-[#edf0f4]">
                            {String(d.org_name)} · {String(d.channel_type)}
                          </div>
                          {Boolean(d.error_message) && (
                            <div className="mt-0.5 text-[11px] text-[#fbbf24]">
                              {String(d.error_message)}
                            </div>
                          )}
                        </td>
                        <td className="px-4 py-2.5 text-right font-mono-tech text-[10px] text-[#737d8a] tabular-nums">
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

        {/* Background Worker Jobs */}
        <div className="overflow-hidden rounded-lg border border-[#222a34] bg-[#10141a]">
          <div className="border-b border-[#222a34] px-5 py-3.5 font-mono-tech text-xs font-semibold uppercase tracking-wider text-[#edf0f4]">
            Background Worker Jobs ({data.jobs.recent.length})
          </div>
          <div className="max-h-60 overflow-x-auto overflow-y-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-[#222a34] bg-[#171c23] font-mono-tech text-[10px] uppercase text-[#737d8a]">
                <tr>
                  <th className="px-4 py-2">Status</th>
                  <th className="px-4 py-2">Job Type</th>
                  <th className="px-4 py-2 text-right">Attempts</th>
                  <th className="px-4 py-2">Error</th>
                  <th className="px-4 py-2 text-right">Created</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1a2028]">
                {data.jobs.recent.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="px-4 py-5 text-center text-[#737d8a]">
                      No background jobs recorded yet.
                    </td>
                  </tr>
                ) : (
                  data.jobs.recent.map((job) => (
                    <tr key={String(job.id)}>
                      <td className="px-4 py-2">
                        <IntegrationBadge status={String(job.status)} />
                      </td>
                      <td className="px-4 py-2 font-mono-tech text-[11px] text-[#edf0f4]">
                        {String(job.job_type)}
                      </td>
                      <td className="px-4 py-2 text-right font-mono-tech tabular-nums text-[#a9b0ba]">
                        {String(job.attempts ?? 0)}
                      </td>
                      <td className="max-w-xs truncate px-4 py-2 text-[11px] text-[#d9808a]">
                        {job.error_message ? String(job.error_message) : '—'}
                      </td>
                      <td className="px-4 py-2 text-right font-mono-tech text-[10px] text-[#737d8a] tabular-nums">
                        {job.created_at ? new Date(String(job.created_at)).toLocaleTimeString() : '—'}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>

        {/* Platform Audit Trail */}
        <div className="overflow-hidden rounded-lg border border-[#222a34] bg-[#10141a]">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#222a34] px-5 py-3.5">
            <div className="font-mono-tech text-xs font-semibold uppercase tracking-wider text-[#edf0f4]">
              Platform Administrative Audit Trail ({data.auditLogs.length})
              {auditVerify && (
                <span
                  className={`ml-2 rounded-sm border px-1.5 py-0.5 text-[10px] ${
                    auditVerify.valid
                      ? 'border-[#72a58b]/45 bg-[#72a58b]/12 text-[#8cbca3]'
                      : 'border-[#b94a55]/50 bg-[#b94a55]/14 text-[#e09199]'
                  }`}
                >
                  {auditVerify.valid ? `INTACT (${auditVerify.checkedCount})` : 'BROKEN'}
                </span>
              )}
            </div>
            <button
              type="button"
              disabled={busy}
              onClick={verifyPlatformAudit}
              className="inline-flex items-center gap-1.5 rounded border border-[#72a58b]/45 bg-[#72a58b]/10 px-2.5 py-1 text-xs font-medium text-[#8cbca3] hover:bg-[#72a58b]/20 disabled:opacity-50"
            >
              <ShieldCheck className="h-3.5 w-3.5" />
              Verify Chain
            </button>
          </div>
          <div className="max-h-64 overflow-x-auto overflow-y-auto">
            <table className="w-full table-fixed text-left text-xs">
              <thead className="border-b border-[#222a34] bg-[#171c23] font-mono-tech text-[10px] uppercase text-[#737d8a]">
                <tr>
                  <th className="w-20 px-4 py-2">Scope</th>
                  <th className="w-[24%] px-3 py-2">Action</th>
                  <th className="w-[24%] px-3 py-2">Target</th>
                  <th className="w-[22%] px-3 py-2">Operator</th>
                  <th className="w-40 px-4 py-2 text-right">Timestamp</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#1a2028]">
                {data.auditLogs.slice(0, 60).map((log) => (
                  <tr key={String(log.id)}>
                    <td className="px-4 py-2 font-mono-tech text-[10px] uppercase text-[#cf6670]">
                      {String(log.scope)}
                    </td>
                    <td className="truncate px-3 py-2 font-mono-tech text-[11px] text-[#edf0f4]">
                      {String(log.action)}
                    </td>
                    <td className="truncate px-3 py-2 font-mono-tech text-[11px] text-[#737d8a]">
                      {String(log.target_id ?? '—')}
                    </td>
                    <td className="truncate px-3 py-2 font-mono-tech text-[11px] text-[#a9b0ba]">
                      {String(log.actor_email ?? 'system')}
                    </td>
                    <td className="whitespace-nowrap px-4 py-2 text-right font-mono-tech text-[10px] text-[#737d8a] tabular-nums">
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
