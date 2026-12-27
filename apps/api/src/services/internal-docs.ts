export interface InternalDocEntry {
  id: string;
  title: string;
  summary: string;
  markdown: string;
}

const INTERNAL_DOCS: InternalDocEntry[] = [
  {
    id: 'api-and-sdk',
    title: 'API v1 & Integration Reference',
    summary: 'Authenticated reference for inline inspection, reverse proxy routing, telemetry ingestion, and SDK usage.',
    markdown: `# SECURAX Central Security Infrastructure API & SDK Reference

## Unified Namespace: \`/api/v1/\`

Every machine-to-machine integration authenticates with ONE central credential (\`X-Aegis-Key: ag_live_...\`) plus optional HMAC-SHA256 request signing (\`X-Aegis-Signature\`, \`X-Aegis-Timestamp\`, \`X-Aegis-Nonce\`).

### 1. Inline Reverse Proxy & Request Inspection

- **Reverse Proxy Endpoint**: \`ALL /gateway/:projectSlug/*\`
  - Inspects incoming HTTP traffic across Website, API, and AI Agent domains.
  - Neutralizes spoofed forwarding and identity override headers.
  - Attaches signed \`X-Aegis-Context\` to upstream requests.
  - Inspects upstream responses and redacts leaked credentials when configured.
- **Middleware Inspection Endpoint**: \`POST /api/v1/gateway/inspect\`
  - Returns one of five deterministic policy decisions: \`ALLOW\`, \`BLOCK\`, \`THROTTLE\`, \`CHALLENGE\`, \`REQUIRE_APPROVAL\`.

### 2. Telemetry & OpenTelemetry Ingestion

- **Normalized Event Ingestion**: \`POST /api/v1/telemetry/ingest\` (single event or batch up to 500 records).
- **OpenTelemetry OTLP/JSON**: \`POST /api/v1/telemetry/otlp\` (\`resourceSpans\` and \`resourceLogs\`).

### 3. TypeScript SDK (\`@aegis/sdk\`)

\`\`\`ts
import { AegisClient } from '@aegis/sdk';

const aegis = new AegisClient({
  baseUrl: 'https://your-securax-origin.example',
  apiKey: process.env.AEGIS_API_KEY!,
  projectId: process.env.AEGIS_PROJECT_ID,
  signingSecret: process.env.AEGIS_SIGNING_SECRET,
  failMode: 'fail_closed',
});

app.use(aegis.expressMiddleware());
\`\`\`

### 4. Python SDK (\`sdks/python/aegis_sdk.py\`)

\`\`\`python
from aegis_sdk import AegisClient

aegis = AegisClient(
    base_url="https://your-securax-origin.example",
    api_key="ag_live_...",
    project_id="prj_...",
)
\`\`\`

### 5. NGINX Inline Proxy Example

\`\`\`nginx
location / {
    proxy_set_header X-Original-URL "";
    proxy_set_header X-User-Role "";
    proxy_set_header X-Admin "";
    proxy_set_header X-Real-IP $remote_addr;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Aegis-Key "ag_live_your_central_key";
    proxy_pass https://your-securax-origin.example/gateway/<your-project-slug>$request_uri;
}
\`\`\`

### 6. Authenticated Endpoints Summary

- \`POST /api/v1/gateway/inspect\` (\`gateway:inspect\`)
- \`ALL /gateway/:projectSlug/*\` (\`gateway:proxy\`)
- \`POST /api/v1/telemetry/ingest\` (\`telemetry:ingest\`)
- \`POST /api/v1/telemetry/otlp\` (\`telemetry:ingest\`)
- \`POST /api/v1/scanner/run\` (\`incidents:write\`)
- \`GET /api/v1/incidents\` (\`incidents:read\`)
- \`POST /api/v1/incidents/:id/verify\` (\`incidents:write\`)
- \`POST /api/v1/remediations/:id/approve\` (\`incidents:write\`)
- \`POST /api/v1/remediations/:id/rollback\` (\`incidents:write\`)
- \`GET /api/v1/scores\` (Authenticated)
- \`GET /api/v1/reports/workbook.xlsx\` (\`reports:read\`)
- \`GET /api/v1/reports/summary.md\` (\`reports:read\`)
- \`GET /api/v1/reports/incidents.csv\` (\`reports:read\`)
- \`GET /api/v1/detection/rules\` (Authenticated)
- \`GET /api/v1/docs/internal\` (Authenticated)
`,
  },
  {
    id: 'architecture',
    title: 'Operational Security Model',
    summary: 'Restricted technical overview of dual-plane ingestion, investigation workflow, and policy governance.',
    markdown: `# SECURAX Operational Security Model (Restricted)

1. **Active Inline Gateway (\`/gateway/:projectSlug/*\` & \`/api/v1/gateway/inspect\`)**
   - Strips untrusted forwarding and privilege-spoofing headers.
   - Evaluates client IP strictly against configured \`trustedProxyCidrs\`.
   - Applies active restrictions, adaptive rate limits, and layered detection checks.
   - Attaches HMAC-SHA256 signed \`X-Aegis-Context\` headers to upstream traffic.
   - Inspects upstream responses when configured to redact leaked credentials.

2. **Passive Telemetry Pipeline (\`/api/v1/telemetry/ingest\` & \`/api/v1/telemetry/otlp\`)**
   - Normalizes events bound strictly to \`orgId\`, \`projectId\`, \`assetId\`, \`serviceName\`, \`actorId\`, \`sessionId\`, \`sourceIp\`, and \`traceId\`.

3. **Central AI Security Analyst**
   - Isolates untrusted payloads from model instructions.
   - Correlates cross-domain events and records visibility gaps explicitly.
   - Generates structured root-cause findings, remediation tasks, and post-mitigation verification.

4. **Policy, Operating Modes & Posture Scoring**
   - Supports \`OBSERVE\`, \`ASSIST\`, and \`AUTONOMOUS\` operating modes with \`fail_open\` / \`fail_closed\`, rollback, approval queues, and emergency shutdown.
   - Tracks real-time \`0–100\` scores with an immutable attribution ledger.
`,
  },
];

export function getInternalDocs(): InternalDocEntry[] {
  return INTERNAL_DOCS;
}
