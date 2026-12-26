'use client';

import React from 'react';
import Link from 'next/link';
import { ArrowRight, Check } from 'lucide-react';
import { ArchitectureFlow } from '@/components/ArchitectureFlow';
import { SecuraxLogo } from '@/components/SecuraxLogo';
import { SiteFooter } from '@/components/SiteFooter';
import { SiteHeader } from '@/components/SiteHeader';

const DETECTION_MATRIX = [
  {
    domain: 'Website',
    rules: '18',
    standards: 'OWASP A01–A10:2021 · MITRE ATT&CK',
    focus: 'SQLi, XSS, path traversal, command injection, XXE, SSTI, SSRF, CSRF, open redirect',
  },
  {
    domain: 'API Security',
    rules: '19',
    standards: 'OWASP API1–API10:2023 · MITRE ATT&CK',
    focus: 'BOLA/IDOR, BFLA, mass assignment, GraphQL abuse, shadow endpoints, header spoofing',
  },
  {
    domain: 'Backend & Secrets',
    rules: '8',
    standards: 'OWASP A02/A05/A06/A09 · MITRE ATT&CK',
    focus: 'Credential leakage in responses, debug exposures (/.env, /.git), stack trace exposure',
  },
  {
    domain: 'Database Audit',
    rules: '6',
    standards: 'MITRE T1048 / T1098',
    focus: 'NoSQL injection, bulk row exfiltration, privilege escalation, TLS/public config gaps',
  },
  {
    domain: 'AI Agents',
    rules: '8',
    standards: 'OWASP LLM01–LLM08:2025 · MITRE ATLAS',
    focus: 'Prompt injection, indirect RAG poisoning, unauthorized tool calls, cross-tenant leakage',
  },
  {
    domain: 'Cloud & Kubernetes',
    rules: '7',
    standards: 'MITRE T1098 / T1530 / T1611',
    focus: 'Wildcard IAM policies, public storage buckets, IMDSv1, privileged containers, log tampering',
  },
  {
    domain: 'CDN & Edge',
    rules: '6',
    standards: 'MITRE T1557 / T1562 / T1584',
    focus: 'Cache poisoning, cache deception, origin IP bypass, request smuggling, weak TLS, DNS CNAME',
  },
];

const WORKFLOW_STEPS = [
  {
    step: '01',
    title: 'Neutralize Untrusted Content',
    detail:
      'Wraps incoming request payloads and telemetry inside randomized per-invocation delimiters to isolate embedded prompt-injection directives.',
  },
  {
    step: '02',
    title: 'Correlate Cross-Domain Signals',
    detail:
      'Joins related events within a 15-minute window by source IP, actor ID, session ID, and trace ID across gateway, database, cloud, and AI logs.',
  },
  {
    step: '03',
    title: 'Document Visibility Gaps',
    detail:
      'Explicitly records missing telemetry planes instead of fabricating root causes when evidence is incomplete.',
  },
  {
    step: '04',
    title: 'Generate Code & Config Patches',
    detail:
      'Produces concrete remediation patches in TypeScript, Nginx, SQL, Terraform HCL, IAM JSON, and Kubernetes YAML.',
  },
  {
    step: '05',
    title: 'Enforce Reversible Controls',
    detail:
      'Executes IP blocks, session suspensions, key restrictions, AI tool limits, or virtual header patches according to OBSERVE, ASSIST, or AUTONOMOUS policy.',
  },
  {
    step: '06',
    title: 'Verify Against Subsequent Logs',
    detail:
      'Monitors incoming clean traffic and scan results to confirm remediation effectiveness or detect regressions automatically.',
  },
];

export default function HomePage() {
  return (
    <div className="min-h-screen bg-[#050507] text-[#f4f5f7]">
      <SiteHeader active="home" />

      <main>
        {/* 2. Hero Section */}
        <section className="border-b border-[#1d2028] securax-grid-surface">
          <div className="mx-auto grid max-w-7xl grid-cols-1 items-center gap-10 px-4 py-14 sm:px-6 lg:grid-cols-12 lg:py-20">
            <div className="space-y-6 lg:col-span-7">
              <div className="inline-flex items-center gap-2 rounded border border-[#2c313d] bg-[#0b0c10] px-2.5 py-1 font-mono-tech text-[11px] uppercase tracking-[0.12em] text-[#a1a7b3]">
                <span className="h-1.5 w-1.5 rounded-sm bg-[#dc2626]" />
                AUTONOMOUS AI SECURITY ANALYST
              </div>

              <h1 className="text-3xl font-semibold tracking-tight text-[#f4f5f7] sm:text-4xl lg:leading-[1.15]">
                Central security infrastructure for live traffic, telemetry, and verified remediation.
              </h1>

              <p className="max-w-2xl text-sm leading-relaxed text-[#a1a7b3] sm:text-[15px]">
                SECURAX routes HTTP traffic through an inline reverse proxy, evaluates requests and
                infrastructure logs against 72 versioned detection rules, investigates correlated
                threats with an isolated AI analyst, and enforces reversible protections across
                websites, APIs, databases, cloud workloads, and AI agents.
              </p>

              <div className="font-mono-tech text-xs tracking-[0.14em] text-[#f4f5f7]">
                DETECT. INVESTIGATE. PROTECT. REMEDIATE.
              </div>

              <div className="flex flex-wrap items-center gap-3 pt-1">
                <Link
                  href="/login?mode=register"
                  className="inline-flex items-center gap-2 rounded border border-[#dc2626] bg-[#dc2626] px-4 py-2.5 text-xs font-medium text-white transition-colors hover:bg-[#b91c1c]"
                >
                  Provision Organization
                  <ArrowRight className="h-3.5 w-3.5" />
                </Link>
                <Link
                  href="/docs"
                  className="inline-flex items-center gap-2 rounded border border-[#2c313d] bg-[#0b0c10] px-4 py-2.5 text-xs font-medium text-[#f4f5f7] transition-colors hover:bg-[#14171f]"
                >
                  API &amp; SDK Documentation
                </Link>
              </div>
            </div>

            <div className="lg:col-span-5">
              <div className="rounded-lg border border-[#1d2028] bg-[#040406] p-6">
                <div className="flex justify-center border-b border-[#1d2028] pb-6">
                  <SecuraxLogo size="hero" />
                </div>
                <dl className="mt-5 grid grid-cols-1 gap-3 text-xs sm:grid-cols-2">
                  <div className="rounded border border-[#1d2028] bg-[#0b0c10] p-3">
                    <dt className="font-mono-tech text-[10px] uppercase tracking-wider text-[#6b7280]">
                      Unified API
                    </dt>
                    <dd className="mt-1 font-mono-tech text-[#f4f5f7]">/api/v1/*</dd>
                  </div>
                  <div className="rounded border border-[#1d2028] bg-[#0b0c10] p-3">
                    <dt className="font-mono-tech text-[10px] uppercase tracking-wider text-[#6b7280]">
                      Inline Reverse Proxy
                    </dt>
                    <dd className="mt-1 font-mono-tech text-[#f4f5f7]">/gateway/:projectSlug/*</dd>
                  </div>
                  <div className="rounded border border-[#1d2028] bg-[#0b0c10] p-3">
                    <dt className="font-mono-tech text-[10px] uppercase tracking-wider text-[#6b7280]">
                      Operating Modes
                    </dt>
                    <dd className="mt-1 font-mono-tech text-[#a1a7b3]">
                      OBSERVE · ASSIST · AUTONOMOUS
                    </dd>
                  </div>
                  <div className="rounded border border-[#1d2028] bg-[#0b0c10] p-3">
                    <dt className="font-mono-tech text-[10px] uppercase tracking-wider text-[#6b7280]">
                      Traffic Decisions
                    </dt>
                    <dd className="mt-1 font-mono-tech text-[#a1a7b3]">
                      ALLOW · BLOCK · THROTTLE · CHALLENGE
                    </dd>
                  </div>
                </dl>
              </div>
            </div>
          </div>
        </section>

        {/* 3. Visual Representation of Central Security API */}
        <section id="architecture" className="border-b border-[#1d2028] bg-[#050507]">
          <div className="mx-auto max-w-7xl px-4 py-14 sm:px-6">
            <div className="mb-8 max-w-2xl">
              <div className="font-mono-tech text-[11px] uppercase tracking-wider text-[#ef4444]">
                Central Security API
              </div>
              <h2 className="mt-1.5 text-2xl font-semibold tracking-tight text-[#f4f5f7]">
                Dual-plane ingestion unified under one control plane
              </h2>
              <p className="mt-2 text-sm leading-relaxed text-[#a1a7b3]">
                Every website, backend service, database audit stream, cloud account, CDN edge
                node, and AI agent connects with a single scoped credential and optional HMAC
                request signing.
              </p>
            </div>

            <ArchitectureFlow />
          </div>
        </section>

        {/* 4. How the Security API Works */}
        <section className="border-b border-[#1d2028] bg-[#08090c]">
          <div className="mx-auto max-w-7xl px-4 py-14 sm:px-6">
            <div className="mb-8 max-w-2xl">
              <div className="font-mono-tech text-[11px] uppercase tracking-wider text-[#ef4444]">
                Execution Pipeline
              </div>
              <h2 className="mt-1.5 text-2xl font-semibold tracking-tight text-[#f4f5f7]">
                How the security API processes requests and logs
              </h2>
            </div>

            <div className="grid grid-cols-1 gap-px overflow-hidden rounded-lg border border-[#1d2028] bg-[#1d2028] md:grid-cols-2 lg:grid-cols-4">
              {[
                {
                  num: '01',
                  title: 'Authenticate & Normalize',
                  desc: 'Validates X-Aegis-Key scopes, optional HMAC-SHA256 signatures with replay nonces, and normalizes HTTP and OTLP inputs.',
                },
                {
                  num: '02',
                  title: 'Inspect & Correlate',
                  desc: 'De-obfuscates encoded payloads, runs 72 signature rules and 6 behavioral detectors, and correlates related signals over 15 minutes.',
                },
                {
                  num: '03',
                  title: 'Investigate & Patch',
                  desc: 'Isolates untrusted payload text from LLM instructions, calculates posture impact, and builds concrete code/config patches.',
                },
                {
                  num: '04',
                  title: 'Enforce & Verify',
                  desc: 'Applies ALLOW, BLOCK, THROTTLE, CHALLENGE, or REQUIRE_APPROVAL decisions and verifies fixes against subsequent clean logs.',
                },
              ].map((stage) => (
                <div key={stage.num} className="bg-[#0b0c10] p-5">
                  <div className="font-mono-tech text-xs font-semibold text-[#ef4444]">
                    {stage.num}
                  </div>
                  <h3 className="mt-2 text-sm font-semibold text-[#f4f5f7]">{stage.title}</h3>
                  <p className="mt-1.5 text-xs leading-relaxed text-[#a1a7b3]">{stage.desc}</p>
                </div>
              ))}
            </div>
          </div>
        </section>

        {/* 5. Active Request Inspection & Protection + 6. Passive Infrastructure & Log Monitoring */}
        <section id="gateway" className="border-b border-[#1d2028] bg-[#050507]">
          <div className="mx-auto grid max-w-7xl grid-cols-1 gap-8 px-4 py-14 sm:px-6 lg:grid-cols-2">
            {/* 5. Active Request Inspection */}
            <div className="rounded-lg border border-[#1d2028] bg-[#0b0c10] p-6">
              <div className="font-mono-tech text-[11px] uppercase tracking-wider text-[#ef4444]">
                Active Inspection
              </div>
              <h2 className="mt-1.5 text-xl font-semibold text-[#f4f5f7]">
                Inline reverse proxy &amp; response hardening
              </h2>
              <p className="mt-2 text-xs leading-relaxed text-[#a1a7b3]">
                Deploy in front of application origins via{' '}
                <code className="font-mono-tech text-[#f4f5f7]">/gateway/:projectSlug/*</code> or
                invoke{' '}
                <code className="font-mono-tech text-[#f4f5f7]">POST /api/v1/gateway/inspect</code>{' '}
                from application middleware.
              </p>

              <ul className="mt-5 space-y-2.5 text-xs text-[#d1d5db]">
                {[
                  'Returns deterministic ALLOW, BLOCK, THROTTLE, CHALLENGE, or REQUIRE_APPROVAL decisions.',
                  'Strips 21 untrusted forwarding, override, and identity headers (X-Forwarded-For, X-User-Role, X-Admin, X-Original-URL, X-HTTP-Method-Override).',
                  'Resolves client IPs right-to-left against configured trustedProxyCidrs and canonicalizes matrix/double-encoded paths.',
                  'Injects HMAC-SHA256 signed X-Aegis-Context headers so upstreams verify proxy provenance.',
                  'Inspects upstream responses (up to 2 MB) to redact leaked keys, JWTs, DB URIs, and credentials while applying virtual security header patches.',
                ].map((item) => (
                  <li key={item} className="flex items-start gap-2.5">
                    <Check className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#dc2626]" />
                    <span>{item}</span>
                  </li>
                ))}
              </ul>
            </div>

            {/* 6. Passive Infrastructure & Log Monitoring */}
            <div id="telemetry" className="rounded-lg border border-[#1d2028] bg-[#0b0c10] p-6">
              <div className="font-mono-tech text-[11px] uppercase tracking-wider text-[#ef4444]">
                Passive Monitoring &amp; Scanner
              </div>
              <h2 className="mt-1.5 text-xl font-semibold text-[#f4f5f7]">
                Continuous telemetry, OTLP &amp; SSRF-guarded scans
              </h2>
              <p className="mt-2 text-xs leading-relaxed text-[#a1a7b3]">
                Forward logs from databases, auth services, cloud accounts, and AI runtimes via{' '}
                <code className="font-mono-tech text-[#f4f5f7]">POST /api/v1/telemetry/ingest</code>{' '}
                or <code className="font-mono-tech text-[#f4f5f7]">/api/v1/telemetry/otlp</code>.
              </p>

              <ul className="mt-5 space-y-2.5 text-xs text-[#d1d5db]">
                {[
                  'Accepts normalized security event batches (up to 500 records) and OpenTelemetry OTLP/JSON spans and log records.',
                  'Runs scheduled or on-demand SSRF-guarded probes checking HTTP security headers, server banners, permissive CORS, and X-Forwarded-Host reflection.',
                  'Checks common accidental exposures (/.env, /.git/config, /actuator/env, /debug/pprof, /swagger.json) without fabricating unreachable findings.',
                  'Audits registered database, cloud, Kubernetes, and AI agent asset metadata for TLS, public access, IMDSv1, and wildcard IAM risks.',
                  'Maintains tenant-isolated audit logs, incident timelines, and real-time posture history.',
                ].map((item) => (
                  <li key={item} className="flex items-start gap-2.5">
                    <Check className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#dc2626]" />
                    <span>{item}</span>
                  </li>
                ))}
              </ul>
            </div>
          </div>
        </section>

        {/* 7. Security Detection Capabilities */}
        <section id="capabilities" className="border-b border-[#1d2028] bg-[#08090c]">
          <div className="mx-auto max-w-7xl px-4 py-14 sm:px-6">
            <div className="mb-8 flex flex-wrap items-end justify-between gap-4">
              <div className="max-w-2xl">
                <div className="font-mono-tech text-[11px] uppercase tracking-wider text-[#ef4444]">
                  Detection Coverage
                </div>
                <h2 className="mt-1.5 text-2xl font-semibold tracking-tight text-[#f4f5f7]">
                  72 versioned rules across seven infrastructure planes
                </h2>
                <p className="mt-2 text-sm text-[#a1a7b3]">
                  Combined with 6 behavioral anomaly detectors and 4 multi-event kill-chain
                  correlation rules mapped to OWASP and MITRE standards.
                </p>
              </div>
              <div className="font-mono-tech text-xs text-[#6b7280]">
                Rule Library v2026.12.1 · <code className="text-[#a1a7b3]">GET /api/v1/detection/rules</code>
              </div>
            </div>

            <div className="overflow-x-auto rounded-lg border border-[#1d2028] bg-[#0b0c10]">
              <table className="w-full min-w-[680px] text-left text-xs">
                <thead className="border-b border-[#1d2028] bg-[#111319] font-mono-tech text-[10px] uppercase tracking-wider text-[#6b7280]">
                  <tr>
                    <th className="px-4 py-3">Security Plane</th>
                    <th className="px-4 py-3 text-right">Rules</th>
                    <th className="px-4 py-3">Framework Alignment</th>
                    <th className="px-4 py-3">Primary Threat Vectors</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#161820]">
                  {DETECTION_MATRIX.map((row) => (
                    <tr key={row.domain} className="hover:bg-[#111319]/60">
                      <td className="px-4 py-3 font-medium text-[#f4f5f7]">{row.domain}</td>
                      <td className="px-4 py-3 text-right font-mono-tech font-medium text-[#ef4444] tabular-nums">
                        {row.rules}
                      </td>
                      <td className="px-4 py-3 font-mono-tech text-[11px] text-[#a1a7b3]">
                        {row.standards}
                      </td>
                      <td className="px-4 py-3 text-[#d1d5db]">{row.focus}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </section>

        {/* 8. Investigation and Remediation Workflow */}
        <section id="workflow" className="border-b border-[#1d2028] bg-[#050507]">
          <div className="mx-auto max-w-7xl px-4 py-14 sm:px-6">
            <div className="mb-8 max-w-2xl">
              <div className="font-mono-tech text-[11px] uppercase tracking-wider text-[#ef4444]">
                Investigation &amp; Remediation
              </div>
              <h2 className="mt-1.5 text-2xl font-semibold tracking-tight text-[#f4f5f7]">
                Evidence-grounded investigation with explicit approval and rollback
              </h2>
              <p className="mt-2 text-sm text-[#a1a7b3]">
                Automated containment runs strictly within tenant operating policies. Every
                virtual patch, restriction, and score change is recorded in an immutable ledger.
              </p>
            </div>

            <div className="grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-3">
              {WORKFLOW_STEPS.map((item) => (
                <div
                  key={item.step}
                  className="rounded-lg border border-[#1d2028] bg-[#0b0c10] p-5"
                >
                  <div className="flex items-center justify-between">
                    <span className="font-mono-tech text-xs font-semibold text-[#ef4444]">
                      STEP {item.step}
                    </span>
                  </div>
                  <h3 className="mt-2 text-sm font-semibold text-[#f4f5f7]">{item.title}</h3>
                  <p className="mt-1.5 text-xs leading-relaxed text-[#a1a7b3]">{item.detail}</p>
                </div>
              ))}
            </div>

            {/* Operating Modes Table */}
            <div className="mt-8 overflow-x-auto rounded-lg border border-[#1d2028] bg-[#0b0c10]">
              <table className="w-full min-w-[600px] text-left text-xs">
                <thead className="border-b border-[#1d2028] bg-[#111319] font-mono-tech text-[10px] uppercase tracking-wider text-[#6b7280]">
                  <tr>
                    <th className="px-4 py-3">Operating Mode</th>
                    <th className="px-4 py-3">Gateway Decision Handling</th>
                    <th className="px-4 py-3">Remediation Execution</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#161820]">
                  <tr>
                    <td className="px-4 py-3 font-mono-tech font-medium text-[#f4f5f7]">OBSERVE</td>
                    <td className="px-4 py-3 text-[#a1a7b3]">
                      Records detections and simulated decisions without blocking live requests.
                    </td>
                    <td className="px-4 py-3 text-[#a1a7b3]">
                      Generates investigation, score impact, and remediation proposals only.
                    </td>
                  </tr>
                  <tr>
                    <td className="px-4 py-3 font-mono-tech font-medium text-[#fbbf24]">ASSIST</td>
                    <td className="px-4 py-3 text-[#a1a7b3]">
                      Enforces critical inline blocks and active restrictions while protecting legitimate traffic.
                    </td>
                    <td className="px-4 py-3 text-[#a1a7b3]">
                      Queues reversible containment actions and patches for operator approval.
                    </td>
                  </tr>
                  <tr>
                    <td className="px-4 py-3 font-mono-tech font-medium text-[#4ade80]">AUTONOMOUS</td>
                    <td className="px-4 py-3 text-[#a1a7b3]">
                      Enforces policy decisions inline and applies virtual security header/CORS patches.
                    </td>
                    <td className="px-4 py-3 text-[#a1a7b3]">
                      Executes authorized reversible containment with one-click rollback and emergency lockdown.
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>
          </div>
        </section>

        {/* 9. Integrations and Developer Experience */}
        <section id="integrations" className="bg-[#08090c]">
          <div className="mx-auto max-w-7xl px-4 py-14 sm:px-6">
            <div className="mb-8 flex flex-wrap items-end justify-between gap-4">
              <div className="max-w-2xl">
                <div className="font-mono-tech text-[11px] uppercase tracking-wider text-[#ef4444]">
                  Developer Experience
                </div>
                <h2 className="mt-1.5 text-2xl font-semibold tracking-tight text-[#f4f5f7]">
                  SDKs, BYOK AI engines, and verified delivery adapters
                </h2>
                <p className="mt-2 text-sm text-[#a1a7b3]">
                  Works out of the box with deterministic local analysis. External LLM and alerting
                  adapters activate automatically once valid credentials are configured.
                </p>
              </div>
              <Link
                href="/docs"
                className="inline-flex items-center gap-1.5 rounded border border-[#2c313d] bg-[#0b0c10] px-3.5 py-2 text-xs font-medium text-[#f4f5f7] hover:bg-[#14171f]"
              >
                View Integration Examples
                <ArrowRight className="h-3.5 w-3.5" />
              </Link>
            </div>

            <div className="grid grid-cols-1 gap-4 md:grid-cols-3">
              <div className="rounded-lg border border-[#1d2028] bg-[#0b0c10] p-5">
                <div className="font-mono-tech text-[11px] uppercase tracking-wider text-[#6b7280]">
                  Application SDKs &amp; Proxy
                </div>
                <h3 className="mt-1.5 text-sm font-semibold text-[#f4f5f7]">
                  TypeScript, Python, NGINX &amp; OTLP
                </h3>
                <p className="mt-2 text-xs leading-relaxed text-[#a1a7b3]">
                  Drop-in <code className="font-mono-tech text-[#f4f5f7]">@aegis/sdk</code>{' '}
                  Express middleware and AI tool guard,{' '}
                  <code className="font-mono-tech text-[#f4f5f7]">aegis_sdk.py</code>, NGINX
                  reverse proxy config, and OpenTelemetry OTLP/JSON collector ingestion.
                </p>
              </div>

              <div className="rounded-lg border border-[#1d2028] bg-[#0b0c10] p-5">
                <div className="font-mono-tech text-[11px] uppercase tracking-wider text-[#6b7280]">
                  Universal AI Engine (BYOK)
                </div>
                <h3 className="mt-1.5 text-sm font-semibold text-[#f4f5f7]">
                  AES-256-GCM Encrypted LLM Keys
                </h3>
                <p className="mt-2 text-xs leading-relaxed text-[#a1a7b3]">
                  Supports OpenAI, Anthropic Claude, Google Gemini, Groq, OpenRouter, DeepSeek,
                  xAI, Mistral, Cohere, Ollama, and custom OpenAI-compatible endpoints—with
                  automatic local fallback.
                </p>
              </div>

              <div className="rounded-lg border border-[#1d2028] bg-[#0b0c10] p-5">
                <div className="font-mono-tech text-[11px] uppercase tracking-wider text-[#6b7280]">
                  Reports &amp; Escalations
                </div>
                <h3 className="mt-1.5 text-sm font-semibold text-[#f4f5f7]">
                  Workbooks, Sheets &amp; Alerts
                </h3>
                <p className="mt-2 text-xs leading-relaxed text-[#a1a7b3]">
                  Multi-sheet Excel (<code className="font-mono-tech text-[#f4f5f7]">.xlsx</code>),
                  CWE-1236-safe CSV, Markdown, JSON, Google Sheets API v4, Resend/SMTP Email,
                  WhatsApp Cloud, Twilio SMS, Slack, Teams, and HMAC-signed Webhooks.
                </p>
              </div>
            </div>
          </div>
        </section>
      </main>

      <SiteFooter />
    </div>
  );
}
