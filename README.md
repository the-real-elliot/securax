# SECURAX — Central Security Infrastructure API

Unified security gateway, multi-domain telemetry pipeline, autonomous incident investigation, real-time posture scoring, and reporting engine exposed under `/api/v1/`.

## Capabilities

- **Inline Security Gateway (`/gateway/:projectSlug/*`, `/api/v1/gateway/inspect`)**: Inspects requests and upstream responses before forwarding, neutralizes spoofed identity/forwarding headers, applies adaptive rate limits, and enforces `ALLOW`, `BLOCK`, `THROTTLE`, `CHALLENGE`, or `REQUIRE_APPROVAL`.
- **Telemetry Ingestion (`/api/v1/telemetry/ingest`, `/api/v1/telemetry/otlp`)**: Normalizes application logs, auth events, database audits, cloud audits, edge/CDN logs, AI agent tool calls, and OpenTelemetry OTLP/JSON spans.
- **Multi-Domain Detection & AI Analyst**: Correlates suspicious activity across websites, APIs, backends, datastores, AI agents, cloud infrastructure, and edge/CDN layers, produces structured root-cause findings and remediation patches, and verifies fixes against subsequent traffic.
- **Policy Enforcement & Governance**: Supports `OBSERVE`, `ASSIST`, and `AUTONOMOUS` operating modes, configurable `fail_closed` / `fail_open` policies, approval queues, reversible restrictions, and emergency lockdown.
- **Real-Time Posture Scoring & Reporting**: Scores infrastructure health `0–100` across every domain with explicit score-change attribution and exports `.xlsx`, `.csv`, `.md`, and webhook/notification digests.

## Quick Start

Requirements: **Node.js 22+**

```bash
npm install
cp .env.example .env
npm run build
npm start
```

Or use the one-click launcher for your OS:

- Windows: double-click `START-SECURAX.cmd`
- macOS: double-click `Start-Securax.command`
- Linux / macOS terminal: `./start-securax.sh`

Default local endpoints:

- Customer Console: `http://localhost:3000`
- Platform Console: `http://localhost:3000/platform`
- Central API Base: `http://localhost:4000/api/v1/`
- Interactive SDK & API Docs: `http://localhost:3000/docs`

Update all cryptographic secrets and platform administrator credentials in `.env` before deploying to production (`NODE_ENV=production`).

## SDK & Documentation

- API & SDK Reference: [docs/API_AND_SDK.md](docs/API_AND_SDK.md)
- Security & Request Flow: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- TypeScript / Node SDK: `packages/sdk`
- Python SDK: `sdks/python/aegis_sdk.py`

## Verification

```bash
npm run typecheck
npm run build
npm test
```
