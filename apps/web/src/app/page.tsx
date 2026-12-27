'use client';

import React from 'react';
import Link from 'next/link';
import {
  Activity,
  ArrowRight,
  Check,
  FileText,
  Layers,
  Lock,
  Shield,
  Sparkles,
  Waypoints,
} from 'lucide-react';
import { SecuraxEmblem } from '@/components/SecuraxLogo';
import { SiteFooter } from '@/components/SiteFooter';
import { SiteHeader } from '@/components/SiteHeader';

const LIFECYCLE = [
  {
    code: '01',
    phase: 'DETECT',
    title: 'Real-time visibility & risk identification',
    description:
      'Continuously monitors application traffic and connected infrastructure activity to identify suspicious behavior and emerging risks.',
  },
  {
    code: '02',
    phase: 'INVESTIGATE',
    title: 'Contextual correlation & analysis',
    description:
      'Brings related security signals into structured investigations that clarify root cause, affected systems, and evidence.',
  },
  {
    code: '03',
    phase: 'PROTECT',
    title: 'Policy-driven application & access defense',
    description:
      'Applies configurable security policies to inspect requests, help prevent unauthorized activity, and reduce exposure across connected services.',
  },
  {
    code: '04',
    phase: 'RESPOND',
    title: 'Controlled action & verified reporting',
    description:
      'Coordinates reversible containment, remediation guidance, stakeholder notifications, and audit-ready security reporting.',
  },
];

const CAPABILITIES = [
  {
    id: '01',
    icon: Activity,
    title: 'Threat Intelligence',
    summary: 'Identify suspicious patterns and emerging security risks.',
    detail:
      'Continuously identifies suspicious activity through layered security analysis across application requests and operational events, highlighting anomalies with clear context.',
    outcomes: [
      'Layered pattern and behavioral analysis',
      'Correlated multi-signal risk scoring',
      'Prioritized severity and confidence indicators',
    ],
  },
  {
    id: '02',
    icon: Shield,
    title: 'Application Security',
    summary: 'Monitor and protect web applications and APIs.',
    detail:
      'Evaluates incoming application and API activity against organization policies to surface misuse, restrict suspicious traffic, and safeguard sensitive responses.',
    outcomes: [
      'Active request validation and policy decisions',
      'API abuse and unauthorized access monitoring',
      'Sensitive data exposure screening',
    ],
  },
  {
    id: '03',
    icon: Layers,
    title: 'Infrastructure Security',
    summary: 'Gain visibility into infrastructure security posture.',
    detail:
      'Connects existing environments—including web services, backends, data stores, cloud resources, and edge layers—into a single posture view with continuous scoring.',
    outcomes: [
      'Unified posture scores across security domains',
      'Configuration and exposure assessments',
      'Transparent attribution for every score change',
    ],
  },
  {
    id: '04',
    icon: Sparkles,
    title: 'AI Security Analysis',
    summary: 'Investigate suspicious events and correlate relevant security signals.',
    detail:
      'AI-assisted investigation synthesizes related events into clear, evidence-backed findings, explicitly noting missing visibility rather than guessing about inaccessible systems.',
    outcomes: [
      'Structured root-cause and impact summaries',
      'Evidence retention tied to each finding',
      'Dedicated protection monitoring for AI-enabled workflows',
    ],
  },
  {
    id: '05',
    icon: Waypoints,
    title: 'Incident Response',
    summary: 'Coordinate security actions with appropriate authorization.',
    detail:
      'Configurable security response balances automation with operator oversight, supporting observe-only monitoring, approval-based workflows, and reversible containment.',
    outcomes: [
      'Automated and approval-based response policies',
      'Temporary restrictions with rollback support',
      'Resolution verification against subsequent activity',
    ],
  },
  {
    id: '06',
    icon: FileText,
    title: 'Security Reporting',
    summary: 'Generate structured reports, investigation records, and remediation recommendations.',
    detail:
      'Produces executive summaries, exportable spreadsheets, remediation guidance, and configurable alerts so security owners and stakeholders remain informed.',
    outcomes: [
      'Scheduled and on-demand posture reports',
      'Downloadable spreadsheet and summary formats',
      'Escalation routing to preferred notification channels',
    ],
  },
];

const SOLUTIONS = [
  {
    audience: 'Web & API Engineering',
    title: 'Protect customer-facing applications',
    description:
      'Screen live application traffic, identify misuse early, and receive concrete remediation recommendations without fragmented tooling.',
    highlights: [
      'Consistent policy enforcement for web and API services',
      'Clear visibility into blocked, throttled, or reviewed activity',
      'Actionable fixes tied to observed application events',
    ],
  },
  {
    audience: 'Platform & Infrastructure Teams',
    title: 'Unify posture across environments',
    description:
      'Bring operational logs, configuration assessments, and security events from connected infrastructure into one centralized monitoring workspace.',
    highlights: [
      'Continuous posture visibility across environments',
      'Scheduled exposure and configuration checks',
      'Centralized asset inventory and change awareness',
    ],
  },
  {
    audience: 'Teams Building AI Applications',
    title: 'Monitor agent and tool activity',
    description:
      'Observe AI-assisted workflows alongside traditional applications to help identify prompt misuse, unsafe tool requests, and unexpected data exposure.',
    highlights: [
      'Dedicated AI security posture tracking',
      'Oversight of sensitive automated actions',
      'Unified reporting across AI and core services',
    ],
  },
  {
    audience: 'Security Operations & Leadership',
    title: 'Operate with clarity and accountability',
    description:
      'Track open investigations, approve or roll back containment actions, review audit trails, and distribute concise security posture reports.',
    highlights: [
      'Role-based access and organization isolation',
      'Tamper-evident operational audit history',
      'Executive-ready exports and escalation policies',
    ],
  },
];

const GOVERNANCE_PILLARS = [
  {
    title: 'Strict Organization Isolation',
    detail:
      'Each organization operates within an isolated workspace with role-based access controls and scoped integration credentials.',
  },
  {
    title: 'Evidence-First Investigations',
    detail:
      'Findings remain grounded in observed events and explicitly document gaps in telemetry rather than inventing unverified issues.',
  },
  {
    title: 'Controlled Response & Rollback',
    detail:
      'Security actions operate under customer-defined policies, with approval controls, reversible containment, and emergency override options.',
  },
  {
    title: 'Auditable Operations',
    detail:
      'Administrative actions, policy updates, containment steps, and score changes are recorded in an exportable accountability trail.',
  },
];

const COVERED_SURFACES = [
  'Web Applications',
  'APIs & Services',
  'Edge & Delivery',
  'Backend Systems',
  'Data Stores',
  'Cloud Environments',
  'AI Applications',
];

export default function HomePage() {
  return (
    <div className="min-h-screen bg-[#07090c] text-[#edf0f4]">
      <SiteHeader active="home" />

      <main>
        {/* Hero */}
        <section className="border-b border-[#222a34] securax-grid-surface">
          <div className="mx-auto grid max-w-7xl grid-cols-1 items-center gap-12 px-4 py-16 sm:px-6 lg:grid-cols-12 lg:py-24">
            <div className="space-y-6 lg:col-span-7">
              <div className="inline-flex items-center gap-2.5 font-mono-tech text-[11px] font-medium uppercase tracking-[0.18em] text-[#a9b0ba]">
                <span className="h-1.5 w-1.5 bg-[#b94a55]" />
                SECURAX
              </div>

              <h1 className="text-4xl font-semibold tracking-tight text-[#edf0f4] sm:text-5xl lg:text-[52px] lg:leading-[1.08]">
                INTELLIGENT SECURITY.
                <br />
                COMPLETE VISIBILITY.
                <br />
                <span className="text-[#a9b0ba]">CONFIDENT RESPONSE.</span>
              </h1>

              <p className="max-w-xl text-sm leading-relaxed text-[#a9b0ba] sm:text-base">
                Protect your digital infrastructure with intelligent threat detection, contextual
                security analysis, and controlled incident response.
              </p>

              <div className="flex flex-wrap items-center gap-3 pt-2">
                <Link
                  href="#product"
                  className="inline-flex items-center gap-2 rounded border border-[#b94a55] bg-[#b94a55] px-5 py-2.5 text-xs font-medium tracking-wide text-white transition-colors hover:bg-[#8a3640]"
                >
                  Explore Platform
                  <ArrowRight className="h-3.5 w-3.5" />
                </Link>
                <Link
                  href="/login?mode=register"
                  className="inline-flex items-center gap-2 rounded border border-[#323c49] bg-[#10141a] px-5 py-2.5 text-xs font-medium tracking-wide text-[#edf0f4] transition-colors hover:bg-[#171c23]"
                >
                  Request Access
                </Link>
              </div>
            </div>

            {/* Engineered Platform Schematic */}
            <div className="lg:col-span-5">
              <div className="rounded border border-[#222a34] bg-[#0b0e12]">
                <div className="flex items-center justify-between border-b border-[#222a34] px-5 py-3.5">
                  <div className="flex items-center gap-2.5">
                    <SecuraxEmblem size="sm" className="border border-[#222a34] bg-[#07090c] p-0.5" />
                    <span className="font-mono-tech text-[11px] font-medium uppercase tracking-[0.14em] text-[#edf0f4]">
                      Security Operations Model
                    </span>
                  </div>
                  <span className="font-mono-tech text-[10px] uppercase tracking-wider text-[#737d8a]">
                    Unified
                  </span>
                </div>

                <div className="p-5">
                  <div className="space-y-2.5">
                    {LIFECYCLE.map((item) => (
                      <div
                        key={item.phase}
                        className="flex items-center justify-between rounded border border-[#222a34] bg-[#10141a] px-4 py-3"
                      >
                        <div className="flex items-center gap-3">
                          <span className="font-mono-tech text-[11px] text-[#cf6670]">
                            {item.code}
                          </span>
                          <span className="font-mono-tech text-xs font-medium tracking-[0.12em] text-[#edf0f4]">
                            {item.phase}
                          </span>
                        </div>
                        <span className="text-[11px] text-[#737d8a]">
                          {item.phase === 'DETECT' && 'Continuous monitoring'}
                          {item.phase === 'INVESTIGATE' && 'Signal correlation'}
                          {item.phase === 'PROTECT' && 'Policy controls'}
                          {item.phase === 'RESPOND' && 'Guided containment'}
                        </span>
                      </div>
                    ))}
                  </div>

                  <div className="mt-5 border-t border-[#222a34] pt-4">
                    <div className="mb-2.5 font-mono-tech text-[10px] uppercase tracking-[0.14em] text-[#737d8a]">
                      Protected Environments
                    </div>
                    <div className="flex flex-wrap gap-1.5">
                      {COVERED_SURFACES.map((surface) => (
                        <span
                          key={surface}
                          className="rounded border border-[#222a34] bg-[#10141a] px-2.5 py-1 text-[11px] text-[#a9b0ba]"
                        >
                          {surface}
                        </span>
                      ))}
                    </div>
                  </div>
                </div>
              </div>
            </div>
          </div>
        </section>

        {/* Product Overview */}
        <section id="product" className="border-b border-[#222a34] bg-[#0b0e12]">
          <div className="mx-auto max-w-7xl px-4 py-16 sm:px-6 lg:py-20">
            <div className="grid grid-cols-1 gap-10 lg:grid-cols-12 lg:items-end">
              <div className="lg:col-span-7">
                <div className="font-mono-tech text-[11px] uppercase tracking-[0.16em] text-[#cf6670]">
                  Product Overview
                </div>
                <h2 className="mt-2.5 text-2xl font-semibold tracking-tight text-[#edf0f4] sm:text-3xl">
                  One centralized platform across monitoring, investigation, and response.
                </h2>
              </div>
              <div className="lg:col-span-5">
                <p className="text-sm leading-relaxed text-[#a9b0ba]">
                  An intelligent security platform that helps organizations detect threats,
                  investigate suspicious activity, protect digital infrastructure, and respond to
                  security incidents—replacing fragmented alerts with clear operational context.
                </p>
              </div>
            </div>

            <div className="mt-10 grid grid-cols-1 gap-px overflow-hidden rounded border border-[#222a34] bg-[#222a34] md:grid-cols-2 lg:grid-cols-4">
              {LIFECYCLE.map((item) => (
                <div key={item.code} className="bg-[#10141a] p-6">
                  <div className="flex items-center justify-between">
                    <span className="font-mono-tech text-[11px] font-medium tracking-[0.14em] text-[#cf6670]">
                      {item.phase}
                    </span>
                    <span className="font-mono-tech text-[11px] text-[#737d8a]">{item.code}</span>
                  </div>
                  <h3 className="mt-4 text-sm font-semibold text-[#edf0f4]">{item.title}</h3>
                  <p className="mt-2 text-xs leading-relaxed text-[#a9b0ba]">
                    {item.description}
                  </p>
                </div>
              ))}
            </div>
          </div>
        </section>

        {/* Capabilities (01 - 06) */}
        <section id="capabilities" className="border-b border-[#222a34] bg-[#07090c]">
          <div className="mx-auto max-w-7xl px-4 py-16 sm:px-6 lg:py-20">
            <div className="mb-10 max-w-2xl">
              <div className="font-mono-tech text-[11px] uppercase tracking-[0.16em] text-[#cf6670]">
                Capabilities
              </div>
              <h2 className="mt-2.5 text-2xl font-semibold tracking-tight text-[#edf0f4] sm:text-3xl">
                Six integrated modules designed for operational clarity
              </h2>
              <p className="mt-2.5 text-sm leading-relaxed text-[#a9b0ba]">
                Connect your existing infrastructure to centralized security monitoring,
                contextual investigation, and policy-based controls without exposing sensitive
                operational complexity to end users.
              </p>
            </div>

            <div className="grid grid-cols-1 gap-4 md:grid-cols-2 lg:grid-cols-3">
              {CAPABILITIES.map((cap) => {
                const Icon = cap.icon;
                return (
                  <article
                    key={cap.id}
                    className="flex flex-col rounded border border-[#222a34] bg-[#10141a] p-6 transition-colors hover:border-[#323c49]"
                  >
                    <div className="flex items-center justify-between">
                      <span className="font-mono-tech text-[11px] font-medium tracking-[0.12em] text-[#cf6670]">
                        {cap.id}
                      </span>
                      <Icon className="h-4 w-4 text-[#737d8a]" aria-hidden="true" />
                    </div>
                    <h3 className="mt-4 text-base font-semibold text-[#edf0f4]">{cap.title}</h3>
                    <p className="mt-1 text-xs font-medium text-[#d1d5db]">{cap.summary}</p>
                    <p className="mt-3 text-xs leading-relaxed text-[#a9b0ba]">{cap.detail}</p>
                    <ul className="mt-5 space-y-2 border-t border-[#222a34] pt-4 text-xs text-[#a9b0ba]">
                      {cap.outcomes.map((outcome) => (
                        <li key={outcome} className="flex items-start gap-2">
                          <Check className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#72a58b]" />
                          <span>{outcome}</span>
                        </li>
                      ))}
                    </ul>
                  </article>
                );
              })}
            </div>
          </div>
        </section>

        {/* Solutions */}
        <section id="solutions" className="border-b border-[#222a34] bg-[#0b0e12]">
          <div className="mx-auto max-w-7xl px-4 py-16 sm:px-6 lg:py-20">
            <div className="mb-10 max-w-2xl">
              <div className="font-mono-tech text-[11px] uppercase tracking-[0.16em] text-[#cf6670]">
                Solutions
              </div>
              <h2 className="mt-2.5 text-2xl font-semibold tracking-tight text-[#edf0f4] sm:text-3xl">
                Built for teams protecting modern digital infrastructure
              </h2>
            </div>

            <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
              {SOLUTIONS.map((sol) => (
                <div
                  key={sol.audience}
                  className="rounded border border-[#222a34] bg-[#10141a] p-6"
                >
                  <div className="font-mono-tech text-[11px] uppercase tracking-[0.12em] text-[#737d8a]">
                    {sol.audience}
                  </div>
                  <h3 className="mt-2 text-lg font-semibold text-[#edf0f4]">{sol.title}</h3>
                  <p className="mt-2 text-xs leading-relaxed text-[#a9b0ba]">{sol.description}</p>
                  <ul className="mt-4 space-y-2 text-xs text-[#d1d5db]">
                    {sol.highlights.map((h) => (
                      <li key={h} className="flex items-start gap-2">
                        <Check className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#b94a55]" />
                        <span>{h}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              ))}
            </div>
          </div>
        </section>

        {/* Security & Governance */}
        <section id="security" className="border-b border-[#222a34] bg-[#07090c]">
          <div className="mx-auto max-w-7xl px-4 py-16 sm:px-6 lg:py-20">
            <div className="grid grid-cols-1 gap-10 lg:grid-cols-12">
              <div className="space-y-4 lg:col-span-5">
                <div className="inline-flex items-center gap-2 font-mono-tech text-[11px] uppercase tracking-[0.16em] text-[#cf6670]">
                  <Lock className="h-3.5 w-3.5" aria-hidden="true" />
                  Security &amp; Governance
                </div>
                <h2 className="text-2xl font-semibold tracking-tight text-[#edf0f4] sm:text-3xl">
                  Designed for controlled, transparent security operations
                </h2>
                <p className="text-sm leading-relaxed text-[#a9b0ba]">
                  Effective security requires accountability. SECURAX emphasizes strict tenant
                  isolation, customer-defined response policies, verifiable findings, and clear
                  boundaries between public product guidance and restricted technical operations.
                </p>
                <div className="pt-2">
                  <Link
                    href="/docs#security-privacy"
                    className="inline-flex items-center gap-1.5 text-xs font-medium text-[#edf0f4] underline decoration-[#323c49] underline-offset-4 hover:decoration-[#b94a55]"
                  >
                    Review security and privacy overview
                    <ArrowRight className="h-3.5 w-3.5" />
                  </Link>
                </div>
              </div>

              <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:col-span-7">
                {GOVERNANCE_PILLARS.map((pillar) => (
                  <div
                    key={pillar.title}
                    className="rounded border border-[#222a34] bg-[#10141a] p-5"
                  >
                    <h3 className="text-sm font-semibold text-[#edf0f4]">{pillar.title}</h3>
                    <p className="mt-2 text-xs leading-relaxed text-[#a9b0ba]">{pillar.detail}</p>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </section>

        {/* Bottom CTA */}
        <section className="bg-[#0b0e12]">
          <div className="mx-auto flex max-w-7xl flex-col items-start justify-between gap-6 px-4 py-14 sm:px-6 md:flex-row md:items-center">
            <div className="max-w-xl">
              <div className="font-mono-tech text-[11px] uppercase tracking-[0.16em] text-[#737d8a]">
                DETECT. INVESTIGATE. PROTECT. RESPOND.
              </div>
              <h2 className="mt-2 text-2xl font-semibold tracking-tight text-[#edf0f4]">
                Bring clarity to your organization&apos;s security operations.
              </h2>
              <p className="mt-2 text-xs leading-relaxed text-[#a9b0ba]">
                Create an isolated workspace to configure monitoring, review posture assessments,
                and access onboarding documentation tailored to your environment.
              </p>
            </div>
            <div className="flex flex-wrap items-center gap-3">
              <Link
                href="/docs"
                className="inline-flex items-center gap-2 rounded border border-[#323c49] bg-[#10141a] px-4 py-2.5 text-xs font-medium text-[#edf0f4] transition-colors hover:bg-[#171c23]"
              >
                Read Documentation
              </Link>
              <Link
                href="/login?mode=register"
                className="inline-flex items-center gap-2 rounded border border-[#b94a55] bg-[#b94a55] px-5 py-2.5 text-xs font-medium text-white transition-colors hover:bg-[#8a3640]"
              >
                Get Started
                <ArrowRight className="h-3.5 w-3.5" />
              </Link>
            </div>
          </div>
        </section>
      </main>

      <SiteFooter />
    </div>
  );
}
