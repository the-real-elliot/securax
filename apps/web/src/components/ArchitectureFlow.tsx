'use client';

import React from 'react';
import {
  Activity,
  ArrowDown,
  Database,
  Globe,
  Radar,
  ShieldCheck,
} from 'lucide-react';

export interface ArchitectureTelemetryStats {
  gatewayTotal: number;
  gatewayEnforced: number;
  telemetryEvents: number;
  openIncidents: number;
  activeRestrictions: number;
  operatingMode: string;
  overallScore: number;
  scansCompleted?: number;
  monitor24x7?: boolean;
}

export function ArchitectureFlow({ stats }: { stats?: ArchitectureTelemetryStats }) {
  return (
    <div className="rounded-xl border border-[#1d232d] bg-[#0a0c10] p-5 md:p-6">
      <div className="mb-4 flex flex-wrap items-center justify-between gap-2 border-b border-[#181d25] pb-3">
        <div className="flex items-center gap-2.5">
          <span className="inline-block h-2 w-2 rounded-full bg-[#30a46c]" />
          <span className="font-mono-tech text-[11px] uppercase tracking-[0.16em] text-[#98a2b3]">
            SECURAX UNIFIED TOPOLOGY // 24/7 INLINE + TELEMETRY PIPELINE
          </span>
        </div>
        {stats && (
          <div className="flex items-center gap-3 font-mono-tech text-[11px] text-[#98a2b3]">
            <span className="flex items-center gap-1">
              <Radar className="h-3 w-3 text-[#30a46c]" />
              24/7 WATCH:{' '}
              <strong className={stats.monitor24x7 ? 'text-[#30a46c]' : 'text-[#667085]'}>
                {stats.monitor24x7 ? 'ACTIVE' : 'PAUSED'}
              </strong>
            </span>
            <span>
              MODE:{' '}
              <strong
                className={
                  stats.operatingMode === 'AUTONOMOUS'
                    ? 'text-[#30a46c]'
                    : stats.operatingMode === 'ASSIST'
                      ? 'text-[#e5a93c]'
                      : 'text-[#98a2b3]'
                }
              >
                {stats.operatingMode}
              </strong>
            </span>
          </div>
        )}
      </div>

      <div className="mx-auto max-w-3xl">
        <div className="flex items-center justify-center gap-2.5 rounded-lg border border-[#232934] bg-[#0f1319] px-4 py-3 text-center">
          <Globe className="h-4 w-4 text-[#98a2b3]" />
          <span className="text-sm font-medium tracking-tight text-[#eceff4]">
            Websites · APIs · CDN / Edge · Backends · Databases · Cloud / K8s · AI Agents
          </span>
        </div>

        <div className="grid grid-cols-2 gap-4 py-2 text-[#667085]">
          <div className="flex justify-center">
            <ArrowDown className="h-4 w-4 animate-pulse-subtle" />
          </div>
          <div className="flex justify-center">
            <ArrowDown className="h-4 w-4 animate-pulse-subtle" />
          </div>
        </div>

        <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
          <div className="rounded-lg border border-[#232934] bg-[#0d1016] p-4">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <ShieldCheck className="h-4 w-4 text-[#30a46c]" />
                <span className="text-sm font-medium text-[#eceff4]">Inline Gateway & Proxy</span>
              </div>
              {stats && (
                <span className="font-mono-tech text-[11px] text-[#98a2b3]">
                  {stats.gatewayTotal} req · {stats.gatewayEnforced} enforced
                </span>
              )}
            </div>
            <p className="mt-1.5 text-xs text-[#98a2b3]">
              Reverse proxy, virtual header/CORS patching, secret redaction & authz enforcement
            </p>
          </div>

          <div className="rounded-lg border border-[#232934] bg-[#0d1016] p-4">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Database className="h-4 w-4 text-[#98a2b3]" />
                <span className="text-sm font-medium text-[#eceff4]">Telemetry & 24/7 Scanner</span>
              </div>
              {stats && (
                <span className="font-mono-tech text-[11px] text-[#98a2b3]">
                  {stats.telemetryEvents} events · {stats.scansCompleted ?? 0} scans
                </span>
              )}
            </div>
            <p className="mt-1.5 text-xs text-[#98a2b3]">
              Continuous web/CDN/TLS probes, DB audit, Cloud/K8s posture, AI traces & OTel
            </p>
          </div>
        </div>

        <div className="mt-2 grid grid-cols-2 gap-4 text-center text-xs text-[#98a2b3]">
          <div className="flex flex-col items-center">
            <ArrowDown className="mb-1 h-3.5 w-3.5 text-[#667085]" />
            <span className="font-medium text-[#d0d7e2]">Hardened Origin & Virtual Patches</span>
          </div>
          <div className="flex flex-col items-center">
            <ArrowDown className="mb-1 h-3.5 w-3.5 text-[#667085]" />
            <span className="font-medium text-[#d0d7e2]">Normalized Event Pipeline</span>
          </div>
        </div>

        <div className="flex justify-center py-2">
          <ArrowDown className="h-4 w-4 text-[#e5484d]/80" />
        </div>

        <div className="rounded-lg border border-[#e5484d]/55 bg-[#0c0e13] px-5 py-4 text-center shadow-[inset_0_0_24px_rgba(229,72,77,0.04)]">
          <div className="flex items-center justify-center gap-2.5">
            <img
              src="/brand/securax-icon.png"
              alt="SECURAX"
              className="h-5 w-5 rounded object-contain"
            />
            <span className="font-mono-tech text-xs font-semibold uppercase tracking-[0.14em] text-[#eceff4]">
              SECURAX CENTRAL AI SECURITY ANALYST
            </span>
          </div>
          <p className="mt-1.5 font-mono-tech text-xs text-[#98a2b3]">
            Detect · Correlate · Investigate · Generate Patch · Auto-Fix · Verify Logs
          </p>
          {stats && (
            <div className="mt-2.5 flex flex-wrap items-center justify-center gap-4 border-t border-[#1c212b] pt-2.5 font-mono-tech text-[11px] text-[#98a2b3]">
              <span>
                OPEN INCIDENTS:{' '}
                <strong className={stats.openIncidents > 0 ? 'text-[#e5484d]' : 'text-[#30a46c]'}>
                  {stats.openIncidents}
                </strong>
              </span>
              <span>
                ACTIVE FIXES / BLOCKS:{' '}
                <strong className="text-[#eceff4]">{stats.activeRestrictions}</strong>
              </span>
              <span>
                POSTURE SCORE:{' '}
                <strong
                  className={
                    stats.overallScore >= 85
                      ? 'text-[#30a46c]'
                      : stats.overallScore >= 60
                        ? 'text-[#e5a93c]'
                        : 'text-[#e5484d]'
                  }
                >
                  {stats.overallScore}/100
                </strong>
              </span>
            </div>
          )}
        </div>

        <div className="flex justify-center py-2">
          <ArrowDown className="h-4 w-4 text-[#667085]" />
        </div>

        <div className="rounded-lg border border-[#232934] bg-[#0d1016] px-5 py-4 text-center">
          <div className="flex items-center justify-center gap-2">
            <Activity className="h-4 w-4 text-[#30a46c]" />
            <span className="font-mono-tech text-xs font-semibold uppercase tracking-[0.14em] text-[#eceff4]">
              AUTONOMOUS RESPONSE + OWNER AUTOMATION
            </span>
          </div>
          <p className="mt-1.5 text-xs text-[#98a2b3]">
            Dashboard · Multi-Sheet Excel (.XLSX) · Google Sheets · Email · WhatsApp · SMS · Slack · Teams · Webhooks
          </p>
        </div>
      </div>
    </div>
  );
}
