'use client';

import React from 'react';
import Link from 'next/link';
import { ArrowRight, Check, Lock } from 'lucide-react';
import { SiteFooter } from '@/components/SiteFooter';
import { SiteHeader } from '@/components/SiteHeader';

const SECTIONS = [
  ['#overview', '1. Product Overview'],
  ['#getting-started', '2. Getting Started'],
  ['#capabilities', '3. Supported Capabilities'],
  ['#onboarding', '4. Customer Onboarding'],
  ['#user-guide', '5. Console User Guide'],
  ['#integration-concepts', '6. Integration Overview'],
  ['#security-privacy', '7. Security & Privacy'],
];

const CAPABILITY_LIST = [
  {
    name: 'Threat Intelligence',
    desc: 'Continuously evaluates application activity and connected event streams to surface suspicious patterns and emerging security risks.',
  },
  {
    name: 'Application Security',
    desc: 'Monitors web applications and APIs, enforces organization-defined traffic policies, and screens responses for sensitive data exposure.',
  },
  {
    name: 'Infrastructure Security',
    desc: 'Consolidates posture visibility across connected services, environments, data stores, and cloud resources with clear score attribution.',
  },
  {
    name: 'AI Security Analysis',
    desc: 'Correlates related security events into evidence-grounded investigations that highlight root cause, impact, and visibility gaps.',
  },
  {
    name: 'Incident Response',
    desc: 'Coordinates observe-only monitoring, approval-based actions, or policy-driven reversible containment with full rollback history.',
  },
  {
    name: 'Security Reporting',
    desc: 'Produces structured posture reports, downloadable summaries, spreadsheet exports, and alerts delivered to configured channels.',
  },
];

export default function DocsPage() {
  return (
    <div className="flex min-h-screen flex-col bg-[#07090c] text-[#edf0f4]">
      <SiteHeader active="docs" />

      <div className="mx-auto flex w-full max-w-7xl flex-1 gap-10 px-4 py-12 sm:px-6">
        {/* Sticky Index */}
        <aside className="hidden w-56 shrink-0 lg:block">
          <div className="sticky top-24 space-y-1 border-l border-[#222a34] pl-4">
            <div className="mb-2.5 font-mono-tech text-[10px] uppercase tracking-[0.14em] text-[#737d8a]">
              Public Documentation
            </div>
            {SECTIONS.map(([href, label]) => (
              <a
                key={href}
                href={href}
                className="block py-1 text-xs text-[#a9b0ba] transition-colors hover:text-[#edf0f4]"
              >
                {label}
              </a>
            ))}
          </div>
        </aside>

        {/* Documentation Body */}
        <main className="min-w-0 flex-1 space-y-8">
          <div className="border-b border-[#222a34] pb-6">
            <div className="font-mono-tech text-[11px] uppercase tracking-[0.16em] text-[#cf6670]">
              Documentation
            </div>
            <h1 className="mt-2 text-2xl font-semibold tracking-tight text-[#edf0f4] sm:text-3xl">
              SECURAX Product &amp; Onboarding Guide
            </h1>
            <p className="mt-2 max-w-2xl text-sm leading-relaxed text-[#a9b0ba]">
              Customer-facing guidance covering platform capabilities, workspace onboarding,
              operational governance, and security and privacy principles.
            </p>
          </div>

          <section
            id="overview"
            className="rounded border border-[#222a34] bg-[#10141a] p-6"
          >
            <h2 className="font-mono-tech text-xs font-semibold uppercase tracking-[0.12em] text-[#edf0f4]">
              1. Product Overview
            </h2>
            <p className="mt-3 text-sm leading-relaxed text-[#a9b0ba]">
              SECURAX is an intelligent security platform that helps organizations detect threats,
              investigate suspicious activity, protect digital infrastructure, and respond to
              security incidents. It unifies live traffic visibility, operational event monitoring,
              contextual investigation, posture scoring, and reporting inside one isolated workspace.
            </p>
            <div className="mt-4 font-mono-tech text-[11px] tracking-[0.14em] text-[#d1d5db]">
              DETECT. INVESTIGATE. PROTECT. RESPOND.
            </div>
          </section>

          <section
            id="getting-started"
            className="rounded border border-[#222a34] bg-[#10141a] p-6"
          >
            <h2 className="font-mono-tech text-xs font-semibold uppercase tracking-[0.12em] text-[#edf0f4]">
              2. Getting Started
            </h2>
            <ol className="mt-4 space-y-3 text-xs leading-relaxed text-[#a9b0ba] sm:text-sm">
              {[
                {
                  step: 'Create an organization workspace',
                  detail:
                    'Register your organization and administrator account to provision an isolated environment with role-based access.',
                },
                {
                  step: 'Register your environments and assets',
                  detail:
                    'Add web applications, APIs, infrastructure services, data stores, or AI applications you want to monitor and protect.',
                },
                {
                  step: 'Connect monitoring and protection',
                  detail:
                    'Use the authenticated integration guides inside your workspace to connect applications and forward operational security events.',
                },
                {
                  step: 'Select your response posture',
                  detail:
                    'Choose how SECURAX handles detected risks—from observation and reporting to approval-based or policy-driven response.',
                },
              ].map((item, idx) => (
                <li key={item.step} className="flex items-start gap-3">
                  <span className="mt-0.5 font-mono-tech text-[11px] font-semibold text-[#cf6670]">
                    0{idx + 1}
                  </span>
                  <div>
                    <div className="font-medium text-[#edf0f4]">{item.step}</div>
                    <p className="mt-0.5 text-xs text-[#a9b0ba]">{item.detail}</p>
                  </div>
                </li>
              ))}
            </ol>
          </section>

          <section
            id="capabilities"
            className="rounded border border-[#222a34] bg-[#10141a] p-6"
          >
            <h2 className="font-mono-tech text-xs font-semibold uppercase tracking-[0.12em] text-[#edf0f4]">
              3. Supported Capabilities
            </h2>
            <div className="mt-4 grid grid-cols-1 gap-4 sm:grid-cols-2">
              {CAPABILITY_LIST.map((cap) => (
                <div
                  key={cap.name}
                  className="rounded border border-[#222a34] bg-[#0b0e12] p-4"
                >
                  <h3 className="text-sm font-semibold text-[#edf0f4]">{cap.name}</h3>
                  <p className="mt-1.5 text-xs leading-relaxed text-[#a9b0ba]">{cap.desc}</p>
                </div>
              ))}
            </div>
          </section>

          <section
            id="onboarding"
            className="rounded border border-[#222a34] bg-[#10141a] p-6"
          >
            <h2 className="font-mono-tech text-xs font-semibold uppercase tracking-[0.12em] text-[#edf0f4]">
              4. Customer Onboarding Checklist
            </h2>
            <ul className="mt-4 space-y-2.5 text-xs text-[#d1d5db]">
              {[
                'Invite security administrators, analysts, and read-only stakeholders with appropriate roles.',
                'Configure environments to distinguish production traffic from staging or testing services.',
                'Review default notification and escalation preferences so critical findings reach the right owners.',
                'Verify your baseline posture score and confirm that connected services appear in your asset inventory.',
                'Schedule periodic security reports and verify export formats required by your leadership or compliance workflows.',
              ].map((item) => (
                <li key={item} className="flex items-start gap-2.5">
                  <Check className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#72a58b]" />
                  <span>{item}</span>
                </li>
              ))}
            </ul>
          </section>

          <section
            id="user-guide"
            className="rounded border border-[#222a34] bg-[#10141a] p-6"
          >
            <h2 className="font-mono-tech text-xs font-semibold uppercase tracking-[0.12em] text-[#edf0f4]">
              5. Console User Guide
            </h2>
            <div className="mt-4 space-y-3 text-xs leading-relaxed text-[#a9b0ba]">
              <p>
                <strong className="text-[#edf0f4]">Overview &amp; Posture:</strong> Review your
                overall security score alongside per-domain scores and the change ledger explaining
                every deduction or recovery.
              </p>
              <p>
                <strong className="text-[#edf0f4]">Investigations:</strong> Inspect correlated
                findings, evidence summaries, visibility notes, and recommended fixes. Track each
                issue through resolution and verification.
              </p>
              <p>
                <strong className="text-[#edf0f4]">Policies &amp; Response:</strong> Define how
                suspicious activity is evaluated, manage approvals and temporary restrictions, roll
                back active mitigations, or pause automated response when needed.
              </p>
              <p>
                <strong className="text-[#edf0f4]">Reports &amp; Audit History:</strong> Generate
                on-demand or scheduled reports, download spreadsheets and summaries, and review the
                organization&apos;s operational audit trail.
              </p>
            </div>
          </section>

          <section
            id="integration-concepts"
            className="rounded border border-[#222a34] bg-[#10141a] p-6"
          >
            <h2 className="font-mono-tech text-xs font-semibold uppercase tracking-[0.12em] text-[#edf0f4]">
              6. Integration Overview
            </h2>
            <p className="mt-3 text-xs leading-relaxed text-[#a9b0ba] sm:text-sm">
              Connect your existing infrastructure to centralized security monitoring through
              scoped organization credentials managed directly inside your SECURAX workspace.
              Supported integration patterns include inline traffic protection, application
              middleware, and centralized event forwarding across web, API, infrastructure, data,
              cloud, and AI environments.
            </p>
            <div className="mt-5 flex flex-wrap items-center justify-between gap-4 rounded border border-[#323c49] bg-[#0b0e12] p-4">
              <div className="flex items-start gap-3">
                <Lock className="mt-0.5 h-4 w-4 shrink-0 text-[#cf6670]" />
                <div>
                  <div className="text-xs font-semibold text-[#edf0f4]">
                    Technical Integration Documentation Is Restricted
                  </div>
                  <p className="mt-0.5 text-xs text-[#a9b0ba]">
                    Credentialed integration references, configuration guides, and implementation
                    examples are available only to authenticated users inside the SECURAX console.
                  </p>
                </div>
              </div>
              <Link
                href="/login?mode=login"
                className="inline-flex shrink-0 items-center gap-1.5 rounded border border-[#b94a55] bg-[#b94a55] px-3.5 py-2 text-xs font-medium text-white hover:bg-[#8a3640]"
              >
                Sign In to Access
                <ArrowRight className="h-3.5 w-3.5" />
              </Link>
            </div>
          </section>

          <section
            id="security-privacy"
            className="rounded border border-[#222a34] bg-[#10141a] p-6"
          >
            <h2 className="font-mono-tech text-xs font-semibold uppercase tracking-[0.12em] text-[#edf0f4]">
              7. Security &amp; Privacy Overview
            </h2>
            <div className="mt-4 space-y-2.5 text-xs leading-relaxed text-[#a9b0ba]">
              <p>
                <strong className="text-[#edf0f4]">Tenant Isolation:</strong> Customer data,
                configurations, investigations, and reports are isolated per organization and
                protected by server-side access controls.
              </p>
              <p>
                <strong className="text-[#edf0f4]">Access Governance:</strong> Administrative
                capabilities and technical operational views are restricted strictly to authorized
                roles and are not exposed on public pages.
              </p>
              <p>
                <strong className="text-[#edf0f4]">Untrusted Data Handling:</strong> Observed
                traffic, logs, and submitted content are treated strictly as untrusted data during
                analysis to reduce exposure to manipulation.
              </p>
              <p>
                <strong className="text-[#edf0f4]">Responsible Disclosure of Internals:</strong>{' '}
                To protect customers and platform integrity, SECURAX does not publish confidential
                infrastructure details, internal service layouts, or operational configurations in
                public documentation.
              </p>
            </div>
          </section>
        </main>
      </div>

      <SiteFooter />
    </div>
  );
}
