'use client';

import React, { useCallback, useEffect, useRef, useState } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import {
  Activity,
  BookOpen,
  ChevronLeft,
  ChevronRight,
  Cpu,
  Database,
  FileBarChart2,
  History,
  LogOut,
  Menu,
  Radar,
  Server,
  ShieldAlert,
  Sliders,
  X,
  Zap,
} from 'lucide-react';
import { ArchitectureFlow } from '@/components/ArchitectureFlow';
import { PostureMatrix } from '@/components/PostureMatrix';
import { SecuraxCompactBrand } from '@/components/SecuraxLogo';
import { DecisionBadge, SeverityBadge } from '@/components/StatusBadge';
import { AnalystPanel } from '@/components/dashboard/AnalystPanel';
import { AuditPanel } from '@/components/dashboard/AuditPanel';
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
  | 'analyst'
  | 'gateway'
  | 'scanner'
  | 'telemetry'
  | 'protection'
  | 'reporting'
  | 'infrastructure'
  | 'audit';

export default function DashboardPage() {
  const router = useRouter();
  const [tab, setTab] = useState<TabKey>('overview');
  const [sidebarCollapsed, setSidebarCollapsed] = useState(false);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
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
    setMobileMenuOpen(false);
    if (typeof window !== 'undefined') {
      window.scrollTo({ top: 0 });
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
      router.replace('/login?mode=login');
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
    router.replace('/login?mode=login');
  }

  if (loading || !data) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#050507] font-mono-tech text-xs text-[#a1a7b3]">
        Initializing SECURAX security control plane...
      </div>
    );
  }

  const openIncidentsCount = data.incidents.filter(
    (i) => !['verified', 'resolved', 'false_positive'].includes(i.status)
  ).length;
  const enforcedGatewayCount = data.gatewayRequests.filter((r) => r.decision !== 'ALLOW').length;

  const navGroups: Array<{
    group: string;
    items: Array<{ key: TabKey; label: string; icon: React.ReactNode; count?: number }>;
  }> = [
    {
      group: 'Monitor',
      items: [
        { key: 'overview', label: 'Security Overview', icon: <Activity className="h-4 w-4" /> },
        {
          key: 'analyst',
          label: 'Incidents & Analyst',
          icon: <Cpu className="h-4 w-4" />,
          count: openIncidentsCount,
        },
        {
          key: 'gateway',
          label: 'Gateway & API Traffic',
          icon: <Zap className="h-4 w-4" />,
          count: data.gatewayRequests.length,
        },
      ],
    },
    {
      group: 'Detection & Telemetry',
      items: [
        {
          key: 'scanner',
          label: 'Scanner & Findings',
          icon: <Radar className="h-4 w-4" />,
          count: data.findings.length,
        },
        {
          key: 'telemetry',
          label: 'Telemetry & Infra',
          icon: <Database className="h-4 w-4" />,
          count: data.events.length,
        },
      ],
    },
    {
      group: 'Governance',
      items: [
        {
          key: 'protection',
          label: 'Policies & Remediation',
          icon: <Sliders className="h-4 w-4" />,
          count: data.restrictions.length,
        },
        {
          key: 'reporting',
          label: 'Reports & Alerts',
          icon: <FileBarChart2 className="h-4 w-4" />,
        },
        {
          key: 'infrastructure',
          label: 'Integrations & Config',
          icon: <Server className="h-4 w-4" />,
        },
        {
          key: 'audit',
          label: 'Audit History',
          icon: <History className="h-4 w-4" />,
          count: data.auditLogs.length,
        },
      ],
    },
  ];

  const activeLabel =
    navGroups.flatMap((g) => g.items).find((item) => item.key === tab)?.label ??
    'Security Overview';

  const SidebarContent = ({ compact = false }: { compact?: boolean }) => (
    <div className="flex h-full flex-col bg-[#08090c]">
      <div
        className={`flex border-b border-[#1d2028] ${
          compact
            ? 'flex-col items-center gap-2 px-2 py-3'
            : 'h-14 items-center justify-between px-3.5'
        }`}
      >
        <Link href="/" className={compact ? 'shrink-0' : 'min-w-0'}>
          <SecuraxCompactBrand
            collapsed={compact}
            subtitle={data.organization?.name ?? 'Tenant Console'}
          />
        </Link>
        <button
          type="button"
          onClick={() => setSidebarCollapsed((c) => !c)}
          aria-label={compact ? 'Expand sidebar' : 'Collapse sidebar'}
          className="hidden shrink-0 rounded border border-[#1d2028] bg-[#0b0c10] p-1 text-[#a1a7b3] hover:text-white lg:inline-flex"
        >
          {compact ? <ChevronRight className="h-3.5 w-3.5" /> : <ChevronLeft className="h-3.5 w-3.5" />}
        </button>
      </div>

      <nav className="flex-1 space-y-5 overflow-y-auto px-2.5 py-4" aria-label="Console Navigation">
        {navGroups.map((grp) => (
          <div key={grp.group}>
            {!compact && (
              <div className="mb-1.5 px-2 font-mono-tech text-[10px] font-medium uppercase tracking-wider text-[#6b7280]">
                {grp.group}
              </div>
            )}
            <div className="space-y-0.5">
              {grp.items.map((item) => {
                const active = tab === item.key;
                return (
                  <button
                    key={item.key}
                    type="button"
                    title={compact ? item.label : undefined}
                    onClick={() => selectTab(item.key)}
                    className={`flex w-full items-center justify-between gap-2 rounded px-2.5 py-2 text-xs font-medium transition-colors ${
                      active
                        ? 'border-l-2 border-l-[#dc2626] bg-[#161214] text-[#f4f5f7]'
                        : 'text-[#a1a7b3] hover:bg-[#111319] hover:text-[#f4f5f7]'
                    }`}
                  >
                    <span className="flex min-w-0 items-center gap-2.5">
                      <span className={active ? 'text-[#ef4444]' : 'text-[#6b7280]'}>
                        {item.icon}
                      </span>
                      {!compact && <span className="truncate">{item.label}</span>}
                    </span>
                    {!compact && item.count !== undefined && item.count > 0 && (
                      <span className="rounded bg-[#171a22] px-1.5 py-0.5 font-mono-tech text-[10px] text-[#d1d5db] tabular-nums">
                        {item.count}
                      </span>
                    )}
                  </button>
                );
              })}
            </div>
          </div>
        ))}
      </nav>

      <div className="border-t border-[#1d2028] p-3">
        {!compact ? (
          <div className="space-y-2 text-[11px]">
            <div className="flex items-center justify-between font-mono-tech text-[#a1a7b3]">
              <span>Mode</span>
              <span className="text-[#f4f5f7]">{data.organization?.operating_mode}</span>
            </div>
            <div className="flex items-center justify-between font-mono-tech text-[#a1a7b3]">
              <span>Fail Policy</span>
              <span className="text-[#f4f5f7]">{data.organization?.fail_mode}</span>
            </div>
            <div className="truncate pt-1 font-mono-tech text-[10px] text-[#6b7280]">
              {data.user?.email} ({data.user?.role})
            </div>
          </div>
        ) : (
          <div className="flex justify-center font-mono-tech text-[10px] text-[#6b7280]">
            {data.organization?.operating_mode?.slice(0, 3)}
          </div>
        )}
      </div>
    </div>
  );

  return (
    <div className="flex min-h-screen bg-[#050507] text-[#f4f5f7]">
      {/* Desktop Sidebar */}
      <aside
        className={`hidden shrink-0 border-r border-[#1d2028] lg:block ${
          sidebarCollapsed ? 'w-16' : 'w-60'
        }`}
      >
        <div className="sticky top-0 h-screen">
          <SidebarContent compact={sidebarCollapsed} />
        </div>
      </aside>

      {/* Mobile Drawer */}
      {mobileMenuOpen && (
        <div className="fixed inset-0 z-50 flex lg:hidden">
          <div
            className="fixed inset-0 bg-black/70"
            onClick={() => setMobileMenuOpen(false)}
          />
          <div className="relative z-10 w-64 max-w-[85vw] border-r border-[#1d2028] bg-[#08090c]">
            <div className="flex justify-end border-b border-[#1d2028] p-2">
              <button
                type="button"
                aria-label="Close menu"
                onClick={() => setMobileMenuOpen(false)}
                className="rounded p-1.5 text-[#a1a7b3] hover:text-white"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <div className="h-[calc(100vh-45px)]">
              <SidebarContent />
            </div>
          </div>
        </div>
      )}

      {/* Main Content */}
      <div className="flex min-w-0 flex-1 flex-col">
        <header className="sticky top-0 z-30 flex h-14 items-center justify-between gap-3 border-b border-[#1d2028] bg-[#050507] px-4 sm:px-6">
          <div className="flex min-w-0 items-center gap-3">
            <button
              type="button"
              aria-label="Open console navigation"
              onClick={() => setMobileMenuOpen(true)}
              className="rounded border border-[#2c313d] bg-[#0b0c10] p-1.5 text-[#f4f5f7] lg:hidden"
            >
              <Menu className="h-4 w-4" />
            </button>
            <h1 className="truncate text-sm font-semibold text-[#f4f5f7]">{activeLabel}</h1>
            <span className="hidden items-center gap-1.5 rounded border border-[#1d2028] bg-[#0b0c10] px-2 py-0.5 font-mono-tech text-[10px] text-[#a1a7b3] sm:inline-flex">
              <span
                className={`h-1.5 w-1.5 rounded-full ${
                  sseLive ? 'bg-[#22c55e]' : 'bg-[#6b7280]'
                }`}
              />
              {sseLive ? 'SSE Live' : 'Polling'}
            </span>
            {data.organization?.emergency_shutdown === 1 && (
              <span className="rounded border border-[#dc2626] bg-[#dc2626]/20 px-2 py-0.5 font-mono-tech text-[10px] font-semibold text-[#fca5a5]">
                EMERGENCY LOCKDOWN
              </span>
            )}
          </div>

          <div className="flex shrink-0 items-center gap-2">
            <Link
              href="/docs"
              className="inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded border border-[#1d2028] bg-[#0b0c10] px-2.5 py-1.5 text-xs text-[#a1a7b3] hover:text-white"
            >
              <BookOpen className="h-3.5 w-3.5" />
              <span className="hidden sm:inline">Docs</span>
            </Link>
            <button
              onClick={logout}
              className="inline-flex shrink-0 items-center gap-1.5 whitespace-nowrap rounded border border-[#1d2028] bg-[#0b0c10] px-2.5 py-1.5 text-xs text-[#a1a7b3] hover:border-[#dc2626]/50 hover:text-white"
            >
              <LogOut className="h-3.5 w-3.5" />
              <span className="hidden sm:inline">Sign Out</span>
            </button>
          </div>
        </header>

        <main className="mx-auto w-full max-w-[1380px] flex-1 space-y-6 px-4 py-6 sm:px-6">
          {initialKeyBanner && (
            <div className="rounded-lg border border-[#22c55e]/50 bg-[#08130c] p-4 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-mono-tech font-semibold uppercase text-[#4ade80]">
                  Central Organization API Credential Provisioned (Save Now)
                </span>
                <button
                  onClick={() => setInitialKeyBanner(null)}
                  className="text-[#a1a7b3] hover:text-white"
                >
                  Dismiss
                </button>
              </div>
              <div className="mt-2 grid grid-cols-1 gap-2 font-mono-tech text-[11px] text-[#f4f5f7] md:grid-cols-2">
                <div className="min-w-0 break-all">X-Aegis-Key: {initialKeyBanner.apiKey}</div>
                <div className="min-w-0 break-all">
                  HMAC Signing Secret: {initialKeyBanner.signingSecret}
                </div>
              </div>
            </div>
          )}

          {tab === 'overview' && (
            <div className="space-y-6">
              {/* KPI Strip */}
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5">
                <div className="rounded-lg border border-[#1d2028] bg-[#0b0c10] p-4">
                  <div className="font-mono-tech text-[10px] uppercase text-[#6b7280]">
                    Posture Score
                  </div>
                  <div className="mt-1 font-mono-tech text-2xl font-semibold text-[#f4f5f7] tabular-nums">
                    {data.scores.current.overallScore}
                    <span className="text-xs font-normal text-[#6b7280]">/100</span>
                  </div>
                </div>
                <div className="rounded-lg border border-[#1d2028] bg-[#0b0c10] p-4">
                  <div className="font-mono-tech text-[10px] uppercase text-[#6b7280]">
                    Gateway Traffic
                  </div>
                  <div className="mt-1 font-mono-tech text-2xl font-semibold text-[#f4f5f7] tabular-nums">
                    {data.gatewayRequests.length}
                  </div>
                  <div className="font-mono-tech text-[10px] text-[#a1a7b3] tabular-nums">
                    {enforcedGatewayCount} enforced
                  </div>
                </div>
                <div className="rounded-lg border border-[#1d2028] bg-[#0b0c10] p-4">
                  <div className="font-mono-tech text-[10px] uppercase text-[#6b7280]">
                    Open Incidents
                  </div>
                  <div
                    className={`mt-1 font-mono-tech text-2xl font-semibold tabular-nums ${
                      openIncidentsCount > 0 ? 'text-[#f87171]' : 'text-[#4ade80]'
                    }`}
                  >
                    {openIncidentsCount}
                  </div>
                  <div className="font-mono-tech text-[10px] text-[#a1a7b3] tabular-nums">
                    {data.findings.length} findings
                  </div>
                </div>
                <div className="rounded-lg border border-[#1d2028] bg-[#0b0c10] p-4">
                  <div className="font-mono-tech text-[10px] uppercase text-[#6b7280]">
                    Active Controls
                  </div>
                  <div className="mt-1 font-mono-tech text-2xl font-semibold text-[#f4f5f7] tabular-nums">
                    {data.restrictions.length}
                  </div>
                  <div className="font-mono-tech text-[10px] text-[#a1a7b3] tabular-nums">
                    {data.policies.filter((p) => p.enabled).length} policies enabled
                  </div>
                </div>
                <div className="col-span-2 rounded-lg border border-[#1d2028] bg-[#0b0c10] p-4 sm:col-span-1">
                  <div className="font-mono-tech text-[10px] uppercase text-[#6b7280]">
                    24/7 Automation
                  </div>
                  <div
                    className={`mt-1 font-mono-tech text-lg font-semibold ${
                      data.automationSettings?.monitor24x7Enabled
                        ? 'text-[#4ade80]'
                        : 'text-[#a1a7b3]'
                    }`}
                  >
                    {data.automationSettings?.monitor24x7Enabled ? 'Armed' : 'Paused'}
                  </div>
                  <div className="font-mono-tech text-[10px] text-[#a1a7b3] tabular-nums">
                    {data.scans.length} scan(s) completed
                  </div>
                </div>
              </div>

              {/* Action Bar */}
              <div className="flex flex-wrap items-center justify-between gap-4 rounded-lg border border-[#1d2028] bg-[#0b0c10] p-4">
                <div>
                  <div className="text-xs font-semibold text-[#f4f5f7]">
                    Pipeline Verification Probe
                  </div>
                  <p className="mt-0.5 text-xs text-[#a1a7b3]">
                    Sends controlled test signals through{' '}
                    <code className="font-mono-tech text-[#f4f5f7]">/api/v1/gateway/inspect</code>{' '}
                    and{' '}
                    <code className="font-mono-tech text-[#f4f5f7]">/api/v1/telemetry/ingest</code>{' '}
                    to verify live detection, correlation, and posture scoring for{' '}
                    <strong className="text-[#f4f5f7]">{data.organization?.name}</strong>.
                  </p>
                </div>
                <button
                  disabled={probeBusy}
                  onClick={runVerificationProbe}
                  className="inline-flex items-center gap-2 rounded border border-[#dc2626] bg-[#dc2626] px-4 py-2 text-xs font-medium text-white hover:bg-[#b91c1c] disabled:opacity-50"
                >
                  <ShieldAlert className="h-3.5 w-3.5" />
                  {probeBusy ? 'Executing Probe...' : 'Run Security Probe'}
                </button>
              </div>

              <PostureMatrix
                scores={data.scores.current}
                history={data.scores.history}
                changes={data.scores.changes}
              />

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

              {/* Compact Summary Tables */}
              <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
                <div className="overflow-hidden rounded-lg border border-[#1d2028] bg-[#0b0c10]">
                  <div className="flex items-center justify-between border-b border-[#1d2028] px-4 py-3">
                    <span className="font-mono-tech text-xs font-semibold uppercase tracking-wider text-[#f4f5f7]">
                      Recent Gateway Decisions
                    </span>
                    <button
                      onClick={() => selectTab('gateway')}
                      className="text-xs text-[#a1a7b3] hover:text-white"
                    >
                      View all →
                    </button>
                  </div>
                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-xs">
                      <tbody className="divide-y divide-[#161820]">
                        {data.gatewayRequests.length === 0 ? (
                          <tr>
                            <td className="px-4 py-5 text-[#6b7280]">
                              No requests inspected yet. Point traffic to{' '}
                              <code className="font-mono-tech">
                                /gateway/{data.projects[0]?.slug}/*
                              </code>{' '}
                              or run the verification probe.
                            </td>
                          </tr>
                        ) : (
                          data.gatewayRequests.slice(0, 6).map((r) => (
                            <tr key={String(r.id)} className="hover:bg-[#111319]/60">
                              <td className="px-4 py-2.5">
                                <DecisionBadge decision={String(r.decision)} />
                              </td>
                              <td className="max-w-[240px] truncate px-3 py-2.5 font-mono-tech text-[11px] text-[#f4f5f7]">
                                {String(r.method)} {String(r.path)}
                              </td>
                              <td className="px-4 py-2.5 text-right font-mono-tech text-[10px] text-[#6b7280] tabular-nums">
                                {String(r.source_ip)}
                              </td>
                            </tr>
                          ))
                        )}
                      </tbody>
                    </table>
                  </div>
                </div>

                <div className="overflow-hidden rounded-lg border border-[#1d2028] bg-[#0b0c10]">
                  <div className="flex items-center justify-between border-b border-[#1d2028] px-4 py-3">
                    <span className="font-mono-tech text-xs font-semibold uppercase tracking-wider text-[#f4f5f7]">
                      Active AI Analyst Incidents
                    </span>
                    <button
                      onClick={() => selectTab('analyst')}
                      className="text-xs text-[#a1a7b3] hover:text-white"
                    >
                      Investigate →
                    </button>
                  </div>
                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-xs">
                      <tbody className="divide-y divide-[#161820]">
                        {data.incidents.length === 0 ? (
                          <tr>
                            <td className="px-4 py-5 text-[#6b7280]">
                              No security incidents open. Posture is baseline 100/100.
                            </td>
                          </tr>
                        ) : (
                          data.incidents.slice(0, 6).map((inc) => (
                            <tr key={inc.id} className="hover:bg-[#111319]/60">
                              <td className="px-4 py-2.5">
                                <SeverityBadge severity={inc.severity} />
                              </td>
                              <td className="max-w-[260px] truncate px-3 py-2.5 text-[#f4f5f7]">
                                {inc.title}
                              </td>
                              <td className="px-4 py-2.5 text-right font-mono-tech text-[10px] uppercase text-[#a1a7b3]">
                                {inc.status}
                              </td>
                            </tr>
                          ))
                        )}
                      </tbody>
                    </table>
                  </div>
                </div>
              </div>
            </div>
          )}

          {tab === 'analyst' && <AnalystPanel data={data} onRefresh={loadAll} />}
          {tab === 'gateway' && <GatewayPanel data={data} onRefresh={loadAll} />}
          {tab === 'scanner' && <AutomationScannerPanel data={data} onRefresh={loadAll} />}
          {tab === 'telemetry' && <TelemetryPanel data={data} onRefresh={loadAll} />}
          {tab === 'protection' && <ProtectionPanel data={data} onRefresh={loadAll} />}
          {tab === 'reporting' && <ReportingPanel data={data} onRefresh={loadAll} />}
          {tab === 'infrastructure' && <InfrastructurePanel data={data} onRefresh={loadAll} />}
          {tab === 'audit' && <AuditPanel data={data} />}
        </main>
      </div>
    </div>
  );
}
