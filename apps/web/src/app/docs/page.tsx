'use client';

import React, { useEffect, useState } from 'react';
import { Check, Copy } from 'lucide-react';
import { SiteFooter } from '@/components/SiteFooter';
import { SiteHeader } from '@/components/SiteHeader';
import { getApiBase } from '@/lib/api';

const ENDPOINTS = [
  ['POST /api/v1/auth/register', 'Public', 'Register organization, owner, default project, and API key'],
  ['POST /api/v1/auth/login', 'Public', 'Authenticate operator or platform owner session'],
  ['POST /api/v1/gateway/inspect', 'gateway:inspect', 'Inline active inspection returning ALLOW, BLOCK, THROTTLE, CHALLENGE, or REQUIRE_APPROVAL'],
  ['ALL /gateway/:projectSlug/*', 'gateway:proxy', 'Live HTTP reverse proxy with signed X-Aegis-Context and secret redaction'],
  ['POST /api/v1/telemetry/ingest', 'telemetry:ingest', 'Ingest normalized logs across Website, API, CDN/Edge, Backend, DB, AI, Cloud'],
  ['POST /api/v1/telemetry/otlp', 'telemetry:ingest', 'Ingest OpenTelemetry OTLP/JSON spans and log records'],
  ['POST /api/v1/scanner/run', 'incidents:write', 'Trigger active SSRF-guarded HTTP/CORS/exposed-path and asset audit scan'],
  ['GET /api/v1/automation/settings', 'Authenticated', 'Read 24/7 monitoring cadence, auto-fix rules, and owner escalation contacts'],
  ['POST /api/v1/automation/run-now', 'incidents:write', 'Execute scan, auto-fix, log verification, report, and notify cycle'],
  ['GET /api/v1/incidents', 'incidents:read', 'Retrieve AI Analyst investigations, fix patches, and 14-step trace'],
  ['POST /api/v1/incidents/:id/verify', 'incidents:write', 'Verify remediation against subsequent clean traffic or detect regression'],
  ['POST /api/v1/incidents/:id/escalate', 'incidents:write', 'Escalate incident via Email, SMS, WhatsApp, Google Sheets, Slack, or Teams'],
  ['POST /api/v1/remediations/:id/approve', 'incidents:write', 'Approve and execute reversible virtual patch or containment action'],
  ['POST /api/v1/remediations/:id/rollback', 'incidents:write', 'Roll back active mitigation and release restriction'],
  ['GET /api/v1/scores', 'Authenticated', 'Real-time 0–100 posture scores across 7 planes and attribution ledger'],
  ['GET /api/v1/reports/workbook.xlsx', 'reports:read', 'Download multi-sheet Excel (.xlsx) security workbook'],
  ['GET /api/v1/reports/summary.md', 'reports:read', 'Download complete Markdown (.md) security posture, findings, and remediation report'],
  ['GET /api/v1/reports/incidents.csv', 'reports:read', 'Download CWE-1236-safe CSV incident export'],
  ['POST /api/v1/reports', 'reports:write', 'Generate Daily/Weekly/Monthly/Domain report and dispatch to channels'],
  ['GET /api/v1/stream', 'Authenticated', 'Server-Sent Events (SSE) real-time security feed'],
  ['GET /api/v1/platform/*', 'platform_owner', 'Isolated platform-owner operational console (403 for tenant accounts)'],
];

export default function DocsPage() {
  const [apiBase, setApiBase] = useState('http://localhost:4000');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  useEffect(() => {
    setApiBase(getApiBase());
  }, []);

  async function copySnippet(key: string, text: string) {
    try {
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(text);
      }
      setCopiedKey(key);
      setTimeout(() => setCopiedKey(null), 1800);
    } catch {
      // Clipboard write unavailable in restricted browser contexts
    }
  }

  const tsSnippet = `import express from 'express';
import { AegisClient } from '@aegis/sdk';

const aegis = new AegisClient({
  baseUrl: '${apiBase}',
  apiKey: process.env.AEGIS_API_KEY!,
  projectId: process.env.AEGIS_PROJECT_ID!,
  signingSecret: process.env.AEGIS_SIGNING_SECRET, // optional HMAC request signing
  failMode: 'fail_closed',
});

const app = express();
app.use(express.json());
app.use(aegis.expressMiddleware()); // Inline ALLOW / BLOCK / THROTTLE / CHALLENGE / REQUIRE_APPROVAL

// AI Agent Tool Guard before executing sensitive agent tools
const guard = await aegis.guardAgentExecution({
  agentId: 'finance-copilot',
  prompt: userInput,
  retrievedChunks: ragContext,
  toolName: 'query_ledger',
  toolArgs: { accountId: currentUser.accountId },
  actorId: currentUser.id,
});
if (!guard.allowed) {
  throw new Error(\`Blocked by SECURAX: \${guard.reason}\`);
}`;

  const nginxSnippet = `location / {
    proxy_set_header X-Original-URL "";
    proxy_set_header X-User-Role "";
    proxy_set_header X-Admin "";
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Aegis-Key "ag_live_your_central_key";
    proxy_pass ${apiBase}/gateway/<your-project-slug>$request_uri;
}`;

  const pythonSnippet = `# Python (sdks/python/aegis_sdk.py)
from aegis_sdk import AegisClient

aegis = AegisClient(base_url="${apiBase}", api_key="ag_live_...", project_id="prj_...")
aegis.ingest_event({
    "sourceType": "database_audit",
    "domain": "database",
    "serviceName": "orders-datastore",
    "actorId": "svc_reporting",
    "action": "SELECT_BULK",
    "outcome": "success",
    "attributes": {"query": "SELECT id, total FROM orders WHERE org_id = $1", "rowsRead": 45},
})

# OpenTelemetry OTLP/JSON Collector Endpoint:
# POST ${apiBase}/api/v1/telemetry/otlp  (Header: X-Aegis-Key: ag_live_...)`;

  return (
    <div className="flex min-h-screen flex-col bg-[#050507] text-[#f4f5f7]">
      <SiteHeader active="docs" />

      <div className="mx-auto flex w-full max-w-7xl flex-1 gap-8 px-4 py-10 sm:px-6">
        {/* Sticky Sidebar Index */}
        <aside className="hidden w-56 shrink-0 lg:block">
          <div className="sticky top-24 space-y-1.5 border-l border-[#1d2028] pl-4">
            <div className="mb-2 font-mono-tech text-[10px] uppercase tracking-wider text-[#6b7280]">
              Documentation
            </div>
            {[
              ['#authentication', '1. Authentication & HMAC'],
              ['#typescript-sdk', '2. TypeScript SDK'],
              ['#nginx-proxy', '3. NGINX Reverse Proxy'],
              ['#python-otlp', '4. Python & OTLP'],
              ['#endpoints', '5. API v1 Matrix'],
            ].map(([href, label]) => (
              <a
                key={href}
                href={href}
                className="block py-1 text-xs text-[#a1a7b3] transition-colors hover:text-[#f4f5f7]"
              >
                {label}
              </a>
            ))}
          </div>
        </aside>

        {/* Documentation Content */}
        <main className="min-w-0 flex-1 space-y-8">
          <div className="border-b border-[#1d2028] pb-6">
            <div className="font-mono-tech text-[11px] uppercase tracking-wider text-[#ef4444]">
              Developer Reference
            </div>
            <h1 className="mt-1.5 text-2xl font-semibold tracking-tight text-[#f4f5f7] sm:text-3xl">
              API v1 &amp; Integration Guide
            </h1>
            <p className="mt-2 max-w-2xl text-sm leading-relaxed text-[#a1a7b3]">
              Integrate websites, APIs, backends, databases, cloud collectors, and AI agents using
              one central scoped credential (<code className="font-mono-tech text-[#f4f5f7]">X-Aegis-Key</code>)
              or reverse-proxy routing.
            </p>
          </div>

          <section
            id="authentication"
            className="rounded-lg border border-[#1d2028] bg-[#0b0c10] p-5 sm:p-6"
          >
            <h2 className="font-mono-tech text-xs font-semibold uppercase tracking-wider text-[#ef4444]">
              1. Authentication &amp; HMAC Request Signing
            </h2>
            <p className="mt-2.5 text-xs leading-relaxed text-[#a1a7b3] sm:text-sm">
              Every machine-to-machine integration authenticates with{' '}
              <code className="font-mono-tech text-[#f4f5f7]">X-Aegis-Key: ag_live_...</code>.
              Enable optional HMAC-SHA256 request signing with replay protection by supplying{' '}
              <code className="font-mono-tech text-[#f4f5f7]">X-Aegis-Signature</code>,{' '}
              <code className="font-mono-tech text-[#f4f5f7]">X-Aegis-Timestamp</code>, and{' '}
              <code className="font-mono-tech text-[#f4f5f7]">X-Aegis-Nonce</code>.
            </p>
          </section>

          <section
            id="typescript-sdk"
            className="rounded-lg border border-[#1d2028] bg-[#0b0c10] p-5 sm:p-6"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="font-mono-tech text-xs font-semibold uppercase tracking-wider text-[#f4f5f7]">
                2. TypeScript / Node.js SDK (@aegis/sdk)
              </h2>
              <button
                type="button"
                onClick={() => copySnippet('ts', tsSnippet)}
                className="inline-flex items-center gap-1 rounded border border-[#2c313d] bg-[#111319] px-2.5 py-1 font-mono-tech text-[11px] text-[#d1d5db] hover:border-[#4b5563]"
              >
                {copiedKey === 'ts' ? (
                  <Check className="h-3 w-3 text-[#4ade80]" />
                ) : (
                  <Copy className="h-3 w-3" />
                )}
                {copiedKey === 'ts' ? 'Copied' : 'Copy'}
              </button>
            </div>
            <pre className="mt-3 overflow-x-auto rounded border border-[#1d2028] bg-[#050507] p-4 font-mono-tech text-xs leading-relaxed text-[#d1d5db]">
              {tsSnippet}
            </pre>
          </section>

          <section
            id="nginx-proxy"
            className="rounded-lg border border-[#1d2028] bg-[#0b0c10] p-5 sm:p-6"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="font-mono-tech text-xs font-semibold uppercase tracking-wider text-[#f4f5f7]">
                3. NGINX Inline Reverse Proxy Configuration
              </h2>
              <button
                type="button"
                onClick={() => copySnippet('nginx', nginxSnippet)}
                className="inline-flex items-center gap-1 rounded border border-[#2c313d] bg-[#111319] px-2.5 py-1 font-mono-tech text-[11px] text-[#d1d5db] hover:border-[#4b5563]"
              >
                {copiedKey === 'nginx' ? (
                  <Check className="h-3 w-3 text-[#4ade80]" />
                ) : (
                  <Copy className="h-3 w-3" />
                )}
                {copiedKey === 'nginx' ? 'Copied' : 'Copy'}
              </button>
            </div>
            <pre className="mt-3 overflow-x-auto rounded border border-[#1d2028] bg-[#050507] p-4 font-mono-tech text-xs leading-relaxed text-[#d1d5db]">
              {nginxSnippet}
            </pre>
          </section>

          <section
            id="python-otlp"
            className="rounded-lg border border-[#1d2028] bg-[#0b0c10] p-5 sm:p-6"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="font-mono-tech text-xs font-semibold uppercase tracking-wider text-[#f4f5f7]">
                4. Python SDK &amp; OpenTelemetry OTLP Ingestion
              </h2>
              <button
                type="button"
                onClick={() => copySnippet('python', pythonSnippet)}
                className="inline-flex items-center gap-1 rounded border border-[#2c313d] bg-[#111319] px-2.5 py-1 font-mono-tech text-[11px] text-[#d1d5db] hover:border-[#4b5563]"
              >
                {copiedKey === 'python' ? (
                  <Check className="h-3 w-3 text-[#4ade80]" />
                ) : (
                  <Copy className="h-3 w-3" />
                )}
                {copiedKey === 'python' ? 'Copied' : 'Copy'}
              </button>
            </div>
            <pre className="mt-3 overflow-x-auto rounded border border-[#1d2028] bg-[#050507] p-4 font-mono-tech text-xs leading-relaxed text-[#d1d5db]">
              {pythonSnippet}
            </pre>
          </section>

          <section
            id="endpoints"
            className="overflow-hidden rounded-lg border border-[#1d2028] bg-[#0b0c10]"
          >
            <div className="border-b border-[#1d2028] px-5 py-3.5 font-mono-tech text-xs font-semibold uppercase tracking-wider text-[#f4f5f7]">
              5. Core /api/v1/ Endpoint Matrix
            </div>
            <div className="overflow-x-auto">
              <table className="w-full min-w-[640px] text-left text-xs">
                <thead className="border-b border-[#1d2028] bg-[#111319] font-mono-tech text-[10px] uppercase tracking-wider text-[#6b7280]">
                  <tr>
                    <th className="px-4 py-2.5">Endpoint</th>
                    <th className="px-4 py-2.5">Scope / Role</th>
                    <th className="px-4 py-2.5">Capability</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#161820]">
                  {ENDPOINTS.map(([ep, sc, desc]) => (
                    <tr key={ep} className="hover:bg-[#111319]/60">
                      <td className="px-4 py-2.5 font-mono-tech text-[11px] text-[#f4f5f7]">{ep}</td>
                      <td className="px-4 py-2.5 font-mono-tech text-[11px] text-[#fbbf24]">{sc}</td>
                      <td className="px-4 py-2.5 text-[#a1a7b3]">{desc}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </main>
      </div>

      <SiteFooter />
    </div>
  );
}
