# AEGIS Central Security Infrastructure API & SDK Reference

## Unified Namespace: `/api/v1/`

Every integration revolves around ONE central credential (`X-Aegis-Key: ag_live_...`) plus optional HMAC request signing (`X-Aegis-Signature`, `X-Aegis-Timestamp`, `X-Aegis-Nonce`).

### 1. Inline Reverse Proxy & Request Inspection

- **Reverse Proxy Endpoint**: `ALL /gateway/:projectSlug/*`
  - Inspects incoming HTTP traffic across Website, API, and AI Agent domains.
  - Neutralizes spoofed forwarding/identity headers (`X-Forwarded-For`, `X-User-Role`, `X-Admin`, `X-Original-URL`).
  - Attaches cryptographically signed `X-Aegis-Context` to upstream requests.
  - Inspects upstream responses and redacts leaked secrets (`AKIA...`, private keys, JWTs, DB URIs) when configured.
- **Middleware Inspection Endpoint**: `POST /api/v1/gateway/inspect`
  - Returns one of five deterministic policy decisions: `ALLOW`, `BLOCK`, `THROTTLE`, `CHALLENGE`, `REQUIRE_APPROVAL`.

### 2. Telemetry & OpenTelemetry Ingestion

- **Normalized Event Ingestion**: `POST /api/v1/telemetry/ingest` (single event or `{ events: [...] }` batch up to 500 items).
- **OpenTelemetry OTLP/JSON**: `POST /api/v1/telemetry/otlp` (`resourceSpans` and `resourceLogs`).

### 3. TypeScript SDK Example (`@aegis/sdk`)

```ts
import { AegisClient } from '@aegis/sdk';

const aegis = new AegisClient({
  baseUrl: 'https://security.your-domain.com',
  apiKey: process.env.AEGIS_API_KEY!,
  projectId: process.env.AEGIS_PROJECT_ID,
  signingSecret: process.env.AEGIS_SIGNING_SECRET, // optional HMAC request signing
  failMode: 'fail_closed',
});

// 1. Express / Node inline middleware
app.use(aegis.expressMiddleware());

// 2. Guard an AI agent tool invocation before executing
const guard = await aegis.guardAgentExecution({
  agentId: 'billing-copilot',
  prompt: userPrompt,
  retrievedChunks: ragDocs,
  toolName: 'query_invoices',
  toolArgs: { tenantId: currentUser.tenantId },
  actorId: currentUser.id,
});
if (!guard.allowed) {
  throw new Error(`Blocked by AEGIS: ${guard.reason}`);
}

// 3. Ingest database or cloud audit telemetry
await aegis.ingestEvent({
  sourceType: 'database_audit',
  domain: 'database',
  serviceName: 'primary-datastore',
  actorId: currentUser.id,
  action: 'SELECT_INVOICES',
  outcome: 'success',
  attributes: { rowsRead: 18 },
});
```

### 4. Python SDK Example (`sdks/python/aegis_sdk.py`)

```python
from aegis_sdk import AegisClient

aegis = AegisClient(
    base_url="http://localhost:4000",
    api_key="ag_live_...",
    project_id="prj_...",
)

decision = aegis.guard_agent_tool(
    agent_id="research-agent",
    tool_name="sql_query",
    tool_args={"query": "SELECT id, status FROM orders WHERE user_id = $1"},
    prompt=user_input,
)
if decision["decision"] != "ALLOW":
    raise PermissionError(decision["reasons"])
```
