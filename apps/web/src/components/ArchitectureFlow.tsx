'use client';

import React from 'react';
import { SecuraxEmblem } from '@/components/SecuraxLogo';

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
  const ingressSources = [
    'Websites',
    'REST & GraphQL APIs',
    'CDN & Edge',
    'Backends & Auth',
    'Databases',
    'Cloud & K8s',
    'AI Agents',
  ];

  return (
    <div className="rounded-lg border border-[#1d2028] bg-[#0b0c10]">
      {/* Header strip */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#1d2028] bg-[#111319] px-4 py-2.5">
        <div className="flex items-center gap-2">
          <span className="h-2 w-2 rounded-sm bg-[#dc2626]" />
          <span className="font-mono-tech text-[11px] font-medium uppercase tracking-wider text-[#f4f5f7]">
            Central Security API Topology
          </span>
        </div>
        {stats ? (
          <div className="flex flex-wrap items-center gap-4 font-mono-tech text-[11px] text-[#a1a7b3] tabular-nums">
            <span>
              24/7 Watch:{' '}
              <strong className={stats.monitor24x7 ? 'text-[#4ade80]' : 'text-[#6b7280]'}>
                {stats.monitor24x7 ? 'Active' : 'Paused'}
              </strong>
            </span>
            <span>
              Mode:{' '}
              <strong className="text-[#f4f5f7]">{stats.operatingMode}</strong>
            </span>
          </div>
        ) : (
          <span className="font-mono-tech text-[11px] text-[#6b7280]">
            /api/v1/* + /gateway/:projectSlug/*
          </span>
        )}
      </div>

      <div className="space-y-3 p-4 sm:p-5">
        {/* Layer 1: Protected Infrastructure */}
        <div className="rounded border border-[#1d2028] bg-[#07080b] p-3">
          <div className="mb-2 flex items-center justify-between">
            <span className="font-mono-tech text-[10px] uppercase tracking-wider text-[#6b7280]">
              01 · Monitored Infrastructure Planes
            </span>
            <span className="font-mono-tech text-[10px] text-[#a1a7b3]">7 Security Domains</span>
          </div>
          <div className="grid grid-cols-2 gap-1.5 sm:grid-cols-4 lg:grid-cols-7">
            {ingressSources.map((src) => (
              <div
                key={src}
                className="rounded border border-[#1d2028] bg-[#0b0c10] px-2 py-1.5 text-center font-mono-tech text-[11px] text-[#d1d5db]"
              >
                {src}
              </div>
            ))}
          </div>
        </div>

        {/* Connector */}
        <div className="grid grid-cols-2 gap-3 px-6">
          <div className="flex justify-center">
            <div className="h-3 w-px bg-[#2c313d]" />
          </div>
          <div className="flex justify-center">
            <div className="h-3 w-px bg-[#2c313d]" />
          </div>
        </div>

        {/* Layer 2: Dual Ingestion Planes */}
        <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
          <div className="rounded border border-[#1d2028] bg-[#07080b] p-3.5">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-semibold text-[#f4f5f7]">
                Active Inline Reverse Proxy
              </span>
              {stats ? (
                <span className="font-mono-tech text-[11px] text-[#a1a7b3] tabular-nums">
                  {stats.gatewayTotal} req · {stats.gatewayEnforced} enforced
                </span>
              ) : (
                <code className="font-mono-tech text-[10px] text-[#ef4444]">
                  /gateway/:slug/*
                </code>
              )}
            </div>
            <p className="mt-1.5 text-xs leading-relaxed text-[#a1a7b3]">
              Canonicalizes paths, strips spoofed identity headers, signs X-Aegis-Context, redacts
              response secrets, and applies live virtual patches.
            </p>
          </div>

          <div className="rounded border border-[#1d2028] bg-[#07080b] p-3.5">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-semibold text-[#f4f5f7]">
                Telemetry, OTLP &amp; Active Scanner
              </span>
              {stats ? (
                <span className="font-mono-tech text-[11px] text-[#a1a7b3] tabular-nums">
                  {stats.telemetryEvents} events · {stats.scansCompleted ?? 0} scans
                </span>
              ) : (
                <code className="font-mono-tech text-[10px] text-[#a1a7b3]">
                  /api/v1/telemetry/*
                </code>
              )}
            </div>
            <p className="mt-1.5 text-xs leading-relaxed text-[#a1a7b3]">
              Ingests normalized events and OpenTelemetry OTLP/JSON spans alongside SSRF-guarded
              HTTP header, CORS, cache, and asset audits.
            </p>
          </div>
        </div>

        {/* Connector */}
        <div className="flex justify-center">
          <div className="h-3 w-px bg-[#dc2626]/60" />
        </div>

        {/* Layer 3: Central Detection & AI Security Analyst */}
        <div className="rounded border border-[#dc2626]/40 bg-[#0d0a0b] p-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2.5">
              <SecuraxEmblem size="sm" className="border border-[#2c313d] bg-[#050507] p-0.5" />
              <div>
                <div className="text-xs font-semibold text-[#f4f5f7]">
                  Central AI Security Analyst &amp; Detection Engine
                </div>
                <div className="font-mono-tech text-[11px] text-[#a1a7b3]">
                  72 versioned rules · 6 behavioral models · 15-minute kill-chain correlation ·
                  14-step investigation
                </div>
              </div>
            </div>

            {stats && (
              <div className="flex flex-wrap items-center gap-4 font-mono-tech text-[11px] tabular-nums">
                <span className="text-[#a1a7b3]">
                  Open Incidents:{' '}
                  <strong className={stats.openIncidents > 0 ? 'text-[#f87171]' : 'text-[#4ade80]'}>
                    {stats.openIncidents}
                  </strong>
                </span>
                <span className="text-[#a1a7b3]">
                  Active Blocks: <strong className="text-[#f4f5f7]">{stats.activeRestrictions}</strong>
                </span>
                <span className="text-[#a1a7b3]">
                  Score:{' '}
                  <strong
                    className={
                      stats.overallScore >= 85
                        ? 'text-[#4ade80]'
                        : stats.overallScore >= 60
                          ? 'text-[#fbbf24]'
                          : 'text-[#f87171]'
                    }
                  >
                    {stats.overallScore}/100
                  </strong>
                </span>
              </div>
            )}
          </div>
        </div>

        {/* Connector */}
        <div className="flex justify-center">
          <div className="h-3 w-px bg-[#2c313d]" />
        </div>

        {/* Layer 4: Enforcement & Reporting */}
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <div className="rounded border border-[#1d2028] bg-[#07080b] px-3.5 py-2.5">
            <div className="font-mono-tech text-[10px] uppercase tracking-wider text-[#6b7280]">
              Deterministic Policy Actions
            </div>
            <div className="mt-1 font-mono-tech text-xs text-[#d1d5db]">
              ALLOW · BLOCK · THROTTLE · CHALLENGE · REQUIRE_APPROVAL
            </div>
          </div>
          <div className="rounded border border-[#1d2028] bg-[#07080b] px-3.5 py-2.5">
            <div className="font-mono-tech text-[10px] uppercase tracking-wider text-[#6b7280]">
              Verified Reports &amp; Escalations
            </div>
            <div className="mt-1 text-xs text-[#d1d5db]">
              XLSX, CSV, Markdown, JSON, Google Sheets, Email, WhatsApp, SMS, Slack, Teams, Webhooks
            </div>
          </div>
        </div>
      </div>
    </div>
  );
}
