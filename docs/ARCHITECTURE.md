# AEGIS Architecture & Security Model

## Dual-Plane Ingestion + Central Autonomous Analyst

1. **Active Inline Gateway (`/gateway/:projectSlug/*` and `/api/v1/gateway/inspect`)**
   - Sits directly in front of customer websites, APIs, and AI agent endpoints.
   - Strips untrusted client forwarding and privilege-spoofing headers (`X-Forwarded-For`, `X-User-Role`, `X-Admin`, `X-Original-URL`, `X-Rewrite-URL`).
   - Computes sanitized client IP strictly against configured `trustedProxyCidrs`.
   - Applies active restrictions (IP block, suspended session, restricted API key, restricted AI tool), adaptive rate limiting, and multi-domain rule evaluation.
   - Returns one of five deterministic policy decisions: `ALLOW`, `BLOCK`, `THROTTLE`, `CHALLENGE`, `REQUIRE_APPROVAL`.
   - Attaches HMAC-SHA256 signed `X-Aegis-Context` header so customer backends verify requests genuinely traversed AEGIS.
   - Inspects upstream HTTP responses when configured and redacts leaked credentials (`AKIA...`, private keys, JWTs, DB URIs) before returning to callers.

2. **Passive Telemetry & OpenTelemetry API (`/api/v1/telemetry/ingest` & `/api/v1/telemetry/otlp`)**
   - Accepts Website, API, Backend, Auth, Database Audit, AI Agent, Cloud Audit, Network, Infrastructure Config, and OTLP/JSON payloads.
   - Normalizes all telemetry into `NormalizedSecurityEvent` bound strictly to `orgId`, `projectId`, `assetId`, `serviceName`, `actorId`, `sessionId`, `sourceIp`, `traceId`.

3. **Central AI Security Analyst**
   - Wraps and sanitizes untrusted log/request payloads so embedded prompt-injection directives are neutralized (`promptInjectionNeutralized: true`).
   - Correlates multi-domain events across IP, actor, session, and trace IDs within a 15-minute window.
   - Runs a structured 14-step investigation workflow producing root cause, potential impact, affected infrastructure, unverified telemetry gaps (never fabricated), remediation tasks, and post-mitigation verification against subsequent clean traffic.

4. **Policy, Operating Modes & Real-Time Scoring**
   - Supports `OBSERVE`, `ASSIST`, and `AUTONOMOUS` operating modes, `fail_open` / `fail_closed`, reversible restriction rollback, approval queues, and emergency shutdown lockdown.
   - Calculates real-time `0–100` posture scores across Overall, Website, API, Backend, Database, AI Agents, and Cloud with an immutable `score_changes` attribution ledger.
