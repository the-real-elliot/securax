# SECURAX™ — Autonomous AI Security Infrastructure API

**DETECT · INVESTIGATE · PROTECT · REMEDIATE**

SECURAX is a commercial cybersecurity infrastructure platform centered around one unified `/api/v1/` security API, inline HTTP reverse proxy (`/gateway/:projectSlug/*`), continuous telemetry & OpenTelemetry pipeline, 24/7 active vulnerability scanner, autonomous AI security analyst, virtual patching engine, and automated reporting & owner escalation system.

## Core Capabilities

- **Inline Security Gateway & Reverse Proxy (`/gateway/:projectSlug/*` & `/api/v1/gateway/inspect`)**:
  - Returns deterministic policy decisions (`ALLOW`, `BLOCK`, `THROTTLE`, `CHALLENGE`, `REQUIRE_APPROVAL`).
  - Neutralizes spoofed forwarding/identity headers (`X-Forwarded-For`, `X-User-Role`, `X-Admin`, `X-Original-URL`).
  - Injects HMAC-signed `X-Aegis-Context` headers for upstream backend verification.
  - Inspects upstream HTTP responses, redacts leaked secrets, and applies live virtual patches (hardened CSP/HSTS/X-Frame-Options headers and CORS sanitization).
- **7 Security Planes**:
  - `Website` · `API` · `CDN & Edge` · `Backend & Secrets` · `Database Audit` · `AI Agents` · `Cloud & Kubernetes`
- **24/7 Autonomous Security Loop & Active Scanner**:
  - Scans configured targets (SSRF-guarded) for missing headers, CORS misconfigurations, exposed paths (`/.env`, `/.git/config`, `/actuator/env`), cache poisoning, and infrastructure posture issues.
  - Generates copy-pasteable code/config fix patches (`TypeScript`, `Nginx`, `SQL`, `Terraform HCL`, `IAM JSON`, `Kubernetes YAML`).
  - Supports `OBSERVE`, `ASSIST`, and `AUTONOMOUS` operating modes with rollback and emergency shutdown controls.
  - Verifies remediations automatically against subsequent clean logs.
- **Automated Reporting & Escalations**:
  - Real-time `0–100` posture scoring across all 7 domains with exact attribution ledger.
  - Multi-sheet Excel `.xlsx` workbook export, CSV, Markdown, JSON, Google Sheets API v4, Email, WhatsApp Business Cloud API, SMS (Twilio), Slack, Microsoft Teams, and HMAC-signed Webhooks.
- **Isolated Consoles**:
  - Customer Administration Portal (`/dashboard`)
  - Strictly isolated Platform Owner Console (`/platform`)

## Quick Start

```bash
npm install
cp .env.example .env
npm run build
npm run dev
```

- Customer Portal: `http://localhost:3000`
- Developer Docs: `http://localhost:3000/docs`
- Platform Owner Console: `http://localhost:3000/platform`
- Central API & Gateway: `http://localhost:4000`

## Running Tests

```bash
npm test
```
