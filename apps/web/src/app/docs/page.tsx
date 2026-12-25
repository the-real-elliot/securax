'use client';

import React, { useEffect, useState } from 'react';
import Link from 'next/link';
import { ArrowLeft, BookOpen, Check, Copy, Terminal } from 'lucide-react';
import { SecuraxCompactBrand } from '@/components/SecuraxLogo';
import { getApiBase } from '@/lib/api';

export default function DocsPage() {
  const [apiBase, setApiBase] = useState('http://localhost:4000');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  useEffect(() => {
    setApiBase(getApiBase());
  }, []);

  function copySnippet(key: string, text: string) {
    navigator.clipboard.writeText(text).catch(() => undefined);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 1800);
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
  throw new Error(\`Blocked by AEGIS: \${guard.reason}\`);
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
    "serviceName": "orders-postgres",
    "actorId": "svc_reporting",
    "action": "SELECT_BULK",
    "outcome": "success",
    "attributes": {"query": "SELECT id, total FROM orders WHERE org_id = $1", "rowsRead": 45},
})

# OpenTelemetry OTLP/JSON Collector Endpoint:
# POST ${apiBase}/api/v1/telemetry/otlp  (Header: X-Aegis-Key: ag_live_...)`;

  return (
    <div className="min-h-screen bg-[#060709] text-[#eceff4]">
      <header className="border-b border-[#191f28] bg-[#060709]">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-3 px-4 py-4 sm:px-6">
          <SecuraxCompactBrand subtitle="DEVELOPER INTEGRATION & API v1 REFERENCE" />
          <Link
            href="/dashboard"
            className="flex shrink-0 items-center gap-1.5 rounded border border-[#232a36] bg-[#0d1016] px-3 py-1.5 text-xs text-[#d0d7e2] hover:border-[#353f50]"
          >
            <ArrowLeft className="h-3.5 w-3.5" />
            Back to Console
          </Link>
        </div>
      </header>

      <main className="mx-auto max-w-6xl space-y-8 px-4 py-8 sm:px-6 sm:py-10">
        <section className="rounded-xl border border-[#1d232d] bg-[#0b0d12] p-5 sm:p-6">
          <div className="flex items-center gap-2 font-mono-tech text-xs text-[#e5484d]">
            <Terminal className="h-4 w-4" />
            1. UNIFIED AUTHENTICATION & REQUEST SIGNING
          </div>
          <p className="mt-2 text-sm text-[#98a2b3]">
            Connect any website, backend, database audit forwarder, cloud collector, or AI agent with
            one central API credential (<code className="font-mono-tech text-[#eceff4]">X-Aegis-Key: ag_live_...</code>).
            Optionally enable HMAC-SHA256 request signing with replay protection (<code className="font-mono-tech text-[#eceff4]">X-Aegis-Signature</code>,{' '}
            <code className="font-mono-tech text-[#eceff4]">X-Aegis-Timestamp</code>,{' '}
            <code className="font-mono-tech text-[#eceff4]">X-Aegis-Nonce</code>).
          </p>
        </section>

        <section className="rounded-xl border border-[#1d232d] bg-[#0b0d12] p-5 sm:p-6">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 font-mono-tech text-xs text-[#30a46c]">
              <BookOpen className="h-4 w-4" />
              2. TYPESCRIPT / NODE.JS SDK & INLINE MIDDLEWARE (@aegis/sdk)
            </div>
            <button
              type="button"
              onClick={() => copySnippet('ts', tsSnippet)}
              className="flex items-center gap-1 rounded border border-[#232a36] bg-[#10141b] px-2.5 py-1 font-mono-tech text-[11px] text-[#d0d7e2] hover:border-[#3b4659]"
            >
              {copiedKey === 'ts' ? <Check className="h-3 w-3 text-[#30a46c]" /> : <Copy className="h-3 w-3" />}
              {copiedKey === 'ts' ? 'Copied' : 'Copy'}
            </button>
          </div>
          <pre className="mt-3 overflow-x-auto rounded-lg border border-[#1a2029] bg-[#060709] p-4 font-mono-tech text-xs text-[#d0d7e2]">
            {tsSnippet}
          </pre>
        </section>

        <section className="rounded-xl border border-[#1d232d] bg-[#0b0d12] p-5 sm:p-6">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="font-mono-tech text-xs text-[#eceff4]">
              3. NGINX INLINE REVERSE PROXY CONFIGURATION
            </div>
            <button
              type="button"
              onClick={() => copySnippet('nginx', nginxSnippet)}
              className="flex items-center gap-1 rounded border border-[#232a36] bg-[#10141b] px-2.5 py-1 font-mono-tech text-[11px] text-[#d0d7e2] hover:border-[#3b4659]"
            >
              {copiedKey === 'nginx' ? <Check className="h-3 w-3 text-[#30a46c]" /> : <Copy className="h-3 w-3" />}
              {copiedKey === 'nginx' ? 'Copied' : 'Copy'}
            </button>
          </div>
          <pre className="mt-3 overflow-x-auto rounded-lg border border-[#1a2029] bg-[#060709] p-4 font-mono-tech text-xs text-[#d0d7e2]">
            {nginxSnippet}
          </pre>
        </section>

        <section className="rounded-xl border border-[#1d232d] bg-[#0b0d12] p-5 sm:p-6">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="font-mono-tech text-xs text-[#eceff4]">
              4. PYTHON SDK & OPENTELEMETRY INGESTION
            </div>
            <button
              type="button"
              onClick={() => copySnippet('python', pythonSnippet)}
              className="flex items-center gap-1 rounded border border-[#232a36] bg-[#10141b] px-2.5 py-1 font-mono-tech text-[11px] text-[#d0d7e2] hover:border-[#3b4659]"
            >
              {copiedKey === 'python' ? <Check className="h-3 w-3 text-[#30a46c]" /> : <Copy className="h-3 w-3" />}
              {copiedKey === 'python' ? 'Copied' : 'Copy'}
            </button>
          </div>
          <pre className="mt-3 overflow-x-auto rounded-lg border border-[#1a2029] bg-[#060709] p-4 font-mono-tech text-xs text-[#d0d7e2]">
            {pythonSnippet}
          </pre>
        </section>

        <section className="rounded-xl border border-[#1d232d] bg-[#0b0d12] p-6">
          <div className="font-mono-tech text-xs text-[#eceff4]">
            5. CORE /api/v1/ ENDPOINT MATRIX
          </div>
          <div className="mt-3 overflow-x-auto">
            <table className="w-full text-left font-mono-tech text-xs">
              <thead className="border-b border-[#1d232d] text-[#667085]">
                <tr>
                  <th className="py-2 pr-4">Endpoint</th>
                  <th className="py-2 pr-4">Scope / Role</th>
                  <th className="py-2">Capability</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#151a22] text-[#d0d7e2]">
                {[
                  ['POST /api/v1/auth/register', 'Public', 'Register organization, owner, default project, and API key'],
                  ['POST /api/v1/gateway/inspect', 'gateway:inspect', 'Inline active inspection returning ALLOW/BLOCK/THROTTLE/CHALLENGE/REQUIRE_APPROVAL'],
                  ['ALL /gateway/:projectSlug/*', 'gateway:proxy', 'Live HTTP reverse proxy with signed X-Aegis-Context & secret redaction'],
                  ['POST /api/v1/telemetry/ingest', 'telemetry:ingest', 'Ingest normalized logs across Website, API, CDN/Edge, Backend, DB, AI, Cloud'],
                  ['POST /api/v1/telemetry/otlp', 'telemetry:ingest', 'Ingest OpenTelemetry OTLP/JSON spans and log records'],
                  ['POST /api/v1/scanner/run', 'incidents:write', 'Trigger active HTTP/CDN/TLS/exposed-path + infrastructure audit scan'],
                  ['GET /api/v1/automation/settings', 'Authenticated', 'Read 24/7 monitoring cadence, auto-fix rules, and owner escalation contacts'],
                  ['POST /api/v1/automation/run-now', 'incidents:write', 'Execute full 24/7 scan -> auto-fix -> log verify -> report & notify cycle'],
                  ['GET /api/v1/incidents', 'incidents:read', 'Retrieve Central AI Analyst investigations, fix code patches, and 14-step trace'],
                  ['POST /api/v1/incidents/:id/verify', 'incidents:write', 'Verify fix against subsequent clean traffic or detect regression'],
                  ['POST /api/v1/incidents/:id/escalate', 'incidents:write', 'Escalate incident to owner via SMS, WhatsApp, Email, Google Sheets, Slack, Teams'],
                  ['POST /api/v1/remediations/:id/approve', 'incidents:write', 'Approve and execute reversible virtual patch or containment action'],
                  ['POST /api/v1/remediations/:id/rollback', 'incidents:write', 'Roll back active mitigation and release restriction'],
                  ['GET /api/v1/scores', 'Authenticated', 'Real-time 0-100 posture scores across 7 domains + exact delta ledger'],
                  ['GET /api/v1/reports/workbook.xlsx', 'reports:read', 'Download multi-sheet Excel (.xlsx) security report workbook'],
                  ['POST /api/v1/reports', 'reports:write', 'Generate Daily/Weekly/Monthly/Domain report & deliver via channels'],
                  ['GET /api/v1/stream', 'Authenticated', 'Server-Sent Events (SSE) real-time security feed'],
                  ['GET /api/v1/platform/*', 'platform_owner', 'Isolated platform-owner operational console (403 for customers)'],
                ].map(([ep, sc, desc]) => (
                  <tr key={ep}>
                    <td className="py-2 pr-4 text-[#eceff4]">{ep}</td>
                    <td className="py-2 pr-4 text-[#e5a93c]">{sc}</td>
                    <td className="py-2 font-sans text-[#98a2b3]">{desc}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      </main>
    </div>
  );
}
