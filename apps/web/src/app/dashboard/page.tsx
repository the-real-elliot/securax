'use client';

import React, { useCallback, useEffect, useRef, useState } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import {
  Activity,
  BookOpen,
  Cpu,
  Database,
  FileBarChart2,
  LogOut,
  Radar,
  Radio,
  Server,
  ShieldAlert,
  Sliders,
  Zap,
} from 'lucide-react';
import { ArchitectureFlow } from '@/components/ArchitectureFlow';
import { PostureMatrix } from '@/components/PostureMatrix';
import { SecuraxCompactBrand } from '@/components/SecuraxLogo';
import { DecisionBadge, SeverityBadge } from '@/components/StatusBadge';
import { AnalystPanel } from '@/components/dashboard/AnalystPanel';
import { AutomationScannerPanel } from '@/components/dashboard/AutomationScannerPanel';
import { GatewayPanel } from '@/components/dashboard/GatewayPanel';
import { InfrastructurePanel } from '@/components/dashboard/InfrastructurePanel';
import { ProtectionPanel } from '@/components/dashboard/ProtectionPanel';
import { ReportingPanel } from '@/components/dashboard/ReportingPanel';
import { TelemetryPanel } from '@/components/dashboard/TelemetryPanel';
import type { DashboardBundle } from '@/components/dashboard/types';
import { apiFetch, getApiBase, setStoredToken } from '@/lib/api';

type TabKey =
  | 'overview'
  | 'scanner'
  | 'gateway'
  | 'analyst'
  | 'protection'
  | 'telemetry'
  | 'infrastructure'
  | 'reporting';

export default function DashboardPage() {
  const router = useRouter();
  const [tab, setTab] = useState<TabKey>('overview');
  const [data, setData] = useState<DashboardBundle | null>(null);
  const [loading, setLoading] = useState(true);
  const [probeBusy, setProbeBusy] = useState(false);
  const [sseLive, setSseLive] = useState(false);
  const [initialKeyBanner, setInitialKeyBanner] = useState<{
    apiKey: string;
    signingSecret: string;
  } | null>(null);
  const esRef = useRef<EventSource | null>(null);

  function selectTab(next: TabKey) {
    setTab(next);
    if (typeof window !== 'undefined') {
      window.scrollTo({ top: 0, behavior: 'smooth' });
    }
  }

  const loadAll = useCallback(async () => {
    try {
      const me = await apiFetch<{
        user: DashboardBundle['user'];
        organization: DashboardBundle['organization'];
      }>('/api/v1/auth/me');

      if (me.user?.role === 'platform_owner') {
        router.replace('/platform');
        return;
      }

      const [
        projectsRes,
        assetsRes,
        keysRes,
        teamRes,
        scoresRes,
        gwRes,
        eventsRes,
        findingsRes,
        incidentsRes,
        remsRes,
        policiesRes,
        restrRes,
        reportsRes,
        channelsRes,
        deliveriesRes,
        providersRes,
        auditRes,
        scansRes,
        autoRes,
      ] = await Promise.all([
        apiFetch<{ projects: DashboardBundle['projects'] }>('/api/v1/projects'),
        apiFetch<{ assets: DashboardBundle['assets'] }>('/api/v1/assets'),
        apiFetch<{ keys: DashboardBundle['keys'] }>('/api/v1/keys'),
        apiFetch<{ members: DashboardBundle['members'] }>('/api/v1/team'),
        apiFetch<DashboardBundle['scores']>('/api/v1/scores'),
        apiFetch<{ requests: DashboardBundle['gatewayRequests'] }>('/api/v1/gateway/requests'),
        apiFetch<{ events: DashboardBundle['events'] }>('/api/v1/telemetry/events'),
        apiFetch<{ findings: DashboardBundle['findings'] }>('/api/v1/detections'),
        apiFetch<{ incidents: DashboardBundle['incidents'] }>('/api/v1/incidents'),
        apiFetch<{ remediations: DashboardBundle['remediations'] }>('/api/v1/remediations'),
        apiFetch<{ policies: DashboardBundle['policies'] }>('/api/v1/policies'),
        apiFetch<{ restrictions: DashboardBundle['restrictions'] }>('/api/v1/restrictions'),
        apiFetch<{ reports: DashboardBundle['reports'] }>('/api/v1/reports'),
        apiFetch<{ channels: DashboardBundle['channels'] }>('/api/v1/notifications/channels'),
        apiFetch<{ deliveries: DashboardBundle['deliveries'] }>(
          '/api/v1/notifications/deliveries'
        ),
        apiFetch<{ providers: DashboardBundle['providers'] }>('/api/v1/integrations/status'),
        apiFetch<{ logs: DashboardBundle['auditLogs'] }>('/api/v1/audit-logs'),
        apiFetch<{ scans: DashboardBundle['scans'] }>('/api/v1/scanner/scans'),
        apiFetch<{
          settings: DashboardBundle['automationSettings'];
          runs: DashboardBundle['automationRuns'];
        }>('/api/v1/automation/settings'),
      ]);

      setData({
        user: me.user,
        organization: me.organization,
        projects: projectsRes.projects,
        assets: assetsRes.assets,
        keys: keysRes.keys,
        members: teamRes.members,
        scores: scoresRes,
        gatewayRequests: gwRes.requests,
        events: eventsRes.events,
        findings: findingsRes.findings,
        incidents: incidentsRes.incidents,
        remediations: remsRes.remediations,
        policies: policiesRes.policies,
        restrictions: restrRes.restrictions,
        reports: reportsRes.reports,
        channels: channelsRes.channels,
        deliveries: deliveriesRes.deliveries,
        providers: providersRes.providers,
        auditLogs: auditRes.logs,
        scans: scansRes.scans,
        automationSettings: autoRes.settings,
        automationRuns: autoRes.runs,
      });
    } catch {
      setStoredToken(null, false);
      router.replace('/');
    } finally {
      setLoading(false);
    }
  }, [router]);

  useEffect(() => {
    const savedKey = window.sessionStorage.getItem('aegis_new_key');
    if (savedKey) {
      try {
        setInitialKeyBanner(JSON.parse(savedKey));
      } catch {
        // ignore
      }
      window.sessionStorage.removeItem('aegis_new_key');
    }
    loadAll();
  }, [loadAll]);

  useEffect(() => {
    if (!data?.organization) return;
    let es: EventSource | null = null;
    try {
      es = new EventSource(`${getApiBase()}/api/v1/stream`, { withCredentials: true });
      esRef.current = es;
      es.addEventListener('connected', () => setSseLive(true));
      const refreshOnEvent = () => {
        loadAll();
      };
      es.addEventListener('gateway_decision', refreshOnEvent);
      es.addEventListener('incident_updated', refreshOnEvent);
      es.addEventListener('score_updated', refreshOnEvent);
      es.addEventListener('remediation_updated', refreshOnEvent);
      es.addEventListener('scan_completed', refreshOnEvent);
      es.addEventListener('automation_sweep', refreshOnEvent);
      es.onerror = () => setSseLive(false);
    } catch {
      setSseLive(false);
    }

    const poll = setInterval(() => {
      loadAll();
    }, 8000);

    return () => {
      clearInterval(poll);
      es?.close();
      esRef.current = null;
    };
  }, [data?.organization?.id, loadAll]);

  async function runVerificationProbe() {
    setProbeBusy(true);
    try {
      await apiFetch('/api/v1/gateway/verification-probe', { method: 'POST', body: '{}' });
      await loadAll();
    } finally {
      setProbeBusy(false);
    }
  }

  async function logout() {
    esRef.current?.close();
    esRef.current = null;
    setSseLive(false);
    await apiFetch('/api/v1/auth/logout', { method: 'POST', body: '{}' }).catch(() => undefined);
    setStoredToken(null, false);
    setStoredToken(null, true);
    router.replace('/');
  }

  if (loading || !data) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#060709] font-mono-tech text-xs text-[#98a2b3]">
        LOADING SECURAX™ AUTONOMOUS SECURITY CONTROL PLANE...
      </div>
    );
  }

  const openIncidentsCount = data.incidents.filter(
    (i) => !['verified', 'resolved', 'false_positive'].includes(i.status)
  ).length;
  const enforcedGatewayCount = data.gatewayRequests.filter((r) => r.decision !== 'ALLOW').length;

  const navItems: Array<{ key: TabKey; label: string; icon: React.ReactNode; count?: number }> = [
    { key: 'overview', label: 'Command Overview', icon: <Activity className="h-3.5 w-3.5" /> },
    {
      key: 'scanner',
      label: '24/7 Scanner & Auto-Fix',
      icon: <Radar className="h-3.5 w-3.5" />,
      count: data.scans.length,
    },
    {
      key: 'gateway',
      label: 'Inline Gateway',
      icon: <Zap className="h-3.5 w-3.5" />,
      count: data.gatewayRequests.length,
    },
    {
      key: 'analyst',
      label: 'AI Security Analyst',
      icon: <Cpu className="h-3.5 w-3.5" />,
      count: openIncidentsCount,
    },
    {
      key: 'protection',
      label: 'Policy & Protection',
      icon: <Sliders className="h-3.5 w-3.5" />,
      count: data.restrictions.length,
    },
    {
      key: 'telemetry',
      label: 'Telemetry & Detections',
      icon: <Database className="h-3.5 w-3.5" />,
      count: data.findings.length,
    },
    {
      key: 'infrastructure',
      label: 'Infra & API Keys',
      icon: <Server className="h-3.5 w-3.5" />,
    },
    {
      key: 'reporting',
      label: 'Reports & Alerts',
      icon: <FileBarChart2 className="h-3.5 w-3.5" />,
    },
  ];

  return (
    <div className="min-h-screen bg-[#060709] text-[#eceff4]">
      {/* Header */}
      <header className="sticky top-0 z-30 border-b border-[#191f28] bg-[#060709]/95 backdrop-blur">
        <div className="mx-auto flex max-w-[1440px] flex-wrap items-center justify-between gap-4 px-5 py-3.5">
          <div className="flex items-center gap-4">
            <SecuraxCompactBrand
              subtitle={`${data.organization?.name ?? 'Tenant'} · MODE: ${data.organization?.operating_mode} · FAIL: ${data.organization?.fail_mode}`}
            />
            <span className="hidden items-center gap-1 rounded border border-[#1d232d] bg-[#0b0d12] px-2 py-1 font-mono-tech text-[10px] text-[#98a2b3] md:flex">
              <Radio
                className={`h-2.5 w-2.5 ${sseLive ? 'text-[#30a46c]' : 'text-[#667085]'}`}
              />
              {sseLive ? 'SSE LIVE' : 'SYNC'}
            </span>
          </div>

          <div className="flex items-center gap-2.5">
            {data.organization?.emergency_shutdown === 1 && (
              <span className="rounded border border-[#e5484d] bg-[#e5484d]/20 px-2.5 py-1 font-mono-tech text-[11px] font-semibold text-[#ff878a]">
                EMERGENCY LOCKDOWN ACTIVE
              </span>
            )}
            <Link
              href="/docs"
              className="flex items-center gap-1.5 rounded border border-[#232a36] bg-[#0d1016] px-2.5 py-1.5 text-xs text-[#98a2b3] hover:text-[#eceff4]"
            >
              <BookOpen className="h-3.5 w-3.5" />
              Docs
            </Link>
            <div className="hidden rounded border border-[#1d232d] bg-[#0b0d12] px-2.5 py-1.5 font-mono-tech text-[11px] text-[#98a2b3] sm:block">
              {data.user?.email} ({data.user?.role})
            </div>
            <button
              onClick={logout}
              className="flex items-center gap-1 rounded border border-[#232a36] bg-[#0d1016] px-2.5 py-1.5 text-xs text-[#98a2b3] hover:border-[#e5484d]/40 hover:text-[#eceff4]"
            >
              <LogOut className="h-3.5 w-3.5" />
              Exit
            </button>
          </div>
        </div>

        {/* Navigation Tabs */}
        <div className="mx-auto flex max-w-[1440px] flex-wrap items-center gap-1.5 px-4 pb-3 sm:px-5">
          {navItems.map((item) => (
            <button
              key={item.key}
              onClick={() => selectTab(item.key)}
              className={`flex shrink-0 items-center gap-1.5 rounded-md border px-2.5 py-1.5 text-xs font-medium transition ${
                tab === item.key
                  ? 'border-[#e5484d]/50 bg-[#141013] text-[#eceff4]'
                  : 'border-transparent text-[#98a2b3] hover:bg-[#0e1218] hover:text-[#eceff4]'
              }`}
            >
              {item.icon}
              <span>{item.label}</span>
              {item.count !== undefined && item.count > 0 && (
                <span className="rounded bg-[#1a2029] px-1.5 py-0.5 font-mono-tech text-[10px] text-[#d0d7e2]">
                  {item.count}
                </span>
              )}
            </button>
          ))}
        </div>
      </header>

      <main className="mx-auto max-w-[1440px] space-y-6 px-4 py-6 sm:px-5">
        {initialKeyBanner && (
          <div className="rounded-xl border border-[#30a46c]/50 bg-[#0d1612] p-4 text-xs">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="font-mono-tech font-semibold uppercase text-[#46c989]">
                Central Organization API Credential Provisioned (Save Now)
              </span>
              <button
                onClick={() => setInitialKeyBanner(null)}
                className="text-[#98a2b3] hover:text-[#eceff4]"
              >
                Dismiss
              </button>
            </div>
            <div className="mt-2 grid grid-cols-1 gap-2 font-mono-tech text-[11px] text-[#eceff4] md:grid-cols-2">
              <div className="min-w-0 break-all">X-Aegis-Key: {initialKeyBanner.apiKey}</div>
              <div className="min-w-0 break-all">
                HMAC Signing Secret: {initialKeyBanner.signingSecret}
              </div>
            </div>
          </div>
        )}

        {tab === 'overview' && (
          <div className="space-y-6">
            {/* Top Action Bar */}
            <div className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-[#1d232d] bg-[#0b0d12] p-4">
              <div>
                <div className="font-mono-tech text-[11px] uppercase tracking-[0.14em] text-[#667085]">
                  LIVE SECURITY TELEMETRY & VERIFICATION
                </div>
                <p className="mt-1 text-xs text-[#98a2b3]">
                  All figures reflect real gateway traffic and telemetry ingested for{' '}
                  <strong className="text-[#eceff4]">{data.organization?.name}</strong>.
                </p>
              </div>
              <button
                disabled={probeBusy}
                onClick={runVerificationProbe}
                className="flex items-center gap-2 rounded-lg border border-[#e5484d]/55 bg-[#e5484d]/15 px-4 py-2 text-xs font-medium text-[#eceff4] hover:bg-[#e5484d]/25 disabled:opacity-50"
              >
                <ShieldAlert className="h-3.5 w-3.5 text-[#e5484d]" />
                {probeBusy
                  ? 'Executing Real Attack & Telemetry Probe...'
                  : 'Run Live Multi-Vector Security Probe'}
              </button>
            </div>

            {/* Live Topology Diagram */}
            <ArchitectureFlow
              stats={{
                gatewayTotal: data.gatewayRequests.length,
                gatewayEnforced: enforcedGatewayCount,
                telemetryEvents: data.events.length,
                openIncidents: openIncidentsCount,
                activeRestrictions: data.restrictions.length,
                operatingMode: data.organization?.operating_mode ?? 'ASSIST',
                overallScore: data.scores.current.overallScore,
                scansCompleted: data.scans.length,
                monitor24x7: data.automationSettings?.monitor24x7Enabled ?? true,
              }}
            />

            {/* 7-Domain Posture Matrix + Attribution Ledger */}
            <PostureMatrix
              scores={data.scores.current}
              history={data.scores.history}
              changes={data.scores.changes}
            />

            {/* Live Summary Split: Gateway Decisions + Recent Incidents */}
            <div className="grid grid-cols-1 gap-6 lg:grid-cols-2">
              <div className="rounded-xl border border-[#1d232d] bg-[#0b0d12] p-5">
                <div className="mb-3 flex items-center justify-between">
                  <span className="font-mono-tech text-xs uppercase tracking-wider text-[#eceff4]">
                    Recent Gateway Decisions
                  </span>
                  <button
                    onClick={() => selectTab('gateway')}
                    className="text-xs text-[#98a2b3] hover:text-[#eceff4]"
                  >
                    Open Gateway →
                  </button>
                </div>
                <div className="space-y-2">
                  {data.gatewayRequests.length === 0 ? (
                    <div className="text-xs text-[#667085]">
                      No requests inspected yet. Run the live probe or point traffic to{' '}
                      <code className="font-mono-tech">/gateway/{data.projects[0]?.slug}/*</code>.
                    </div>
                  ) : (
                    data.gatewayRequests.slice(0, 6).map((r) => (
                      <div
                        key={String(r.id)}
                        className="flex items-center justify-between gap-2 rounded-lg border border-[#1a2029] bg-[#0e1218] px-3 py-2 text-xs"
                      >
                        <div className="flex min-w-0 items-center gap-2">
                          <DecisionBadge decision={String(r.decision)} />
                          <span className="truncate font-mono-tech text-[11px] text-[#eceff4]">
                            {String(r.method)} {String(r.path)}
                          </span>
                        </div>
                        <span className="shrink-0 font-mono-tech text-[10px] text-[#667085]">
                          {String(r.source_ip)}
                        </span>
                      </div>
                    ))
                  )}
                </div>
              </div>

              <div className="rounded-xl border border-[#1d232d] bg-[#0b0d12] p-5">
                <div className="mb-3 flex items-center justify-between">
                  <span className="font-mono-tech text-xs uppercase tracking-wider text-[#eceff4]">
                    Active AI Analyst Incidents
                  </span>
                  <button
                    onClick={() => selectTab('analyst')}
                    className="text-xs text-[#98a2b3] hover:text-[#eceff4]"
                  >
                    Investigate →
                  </button>
                </div>
                <div className="space-y-2">
                  {data.incidents.length === 0 ? (
                    <div className="text-xs text-[#667085]">
                      No security incidents open. Posture is clean at 100/100.
                    </div>
                  ) : (
                    data.incidents.slice(0, 6).map((inc) => (
                      <div
                        key={inc.id}
                        className="flex items-center justify-between gap-2 rounded-lg border border-[#1a2029] bg-[#0e1218] px-3 py-2 text-xs"
                      >
                        <div className="flex min-w-0 items-center gap-2">
                          <SeverityBadge severity={inc.severity} />
                          <span className="truncate text-[#eceff4]">{inc.title}</span>
                        </div>
                        <span className="shrink-0 font-mono-tech text-[10px] uppercase text-[#98a2b3]">
                          {inc.status}
                        </span>
                      </div>
                    ))
                  )}
                </div>
              </div>
            </div>
          </div>
        )}

        {tab === 'scanner' && <AutomationScannerPanel data={data} onRefresh={loadAll} />}
        {tab === 'gateway' && <GatewayPanel data={data} onRefresh={loadAll} />}
        {tab === 'analyst' && <AnalystPanel data={data} onRefresh={loadAll} />}
        {tab === 'protection' && <ProtectionPanel data={data} onRefresh={loadAll} />}
        {tab === 'telemetry' && <TelemetryPanel data={data} onRefresh={loadAll} />}
        {tab === 'infrastructure' && <InfrastructurePanel data={data} onRefresh={loadAll} />}
        {tab === 'reporting' && <ReportingPanel data={data} onRefresh={loadAll} />}
      </main>
    </div>
  );
}
