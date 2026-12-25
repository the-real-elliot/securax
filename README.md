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

## How to Run on Any Device (Step-by-Step)

Requires **Node.js 22+**. Uses **PostgreSQL 16 + TimescaleDB** (`DATABASE_URL`) for time-series security hypertables (`security_events`, `gateway_requests`, `detection_findings`, `security_scores`, `audit_logs`, `vulnerability_scans`), with automatic embedded PostgreSQL (`data/pgdata`) when running locally without an external `DATABASE_URL` server.

### 1. Clone the Repository

```bash
git clone https://github.com/the-real-elliot/securax.git
cd securax
```

### 2. Launch with the One-Click Start Button

On first run, the launcher automatically copies `.env.example` to `.env` (if missing), runs `npm install` (if `node_modules` is missing), builds all workspaces, starts the Central API (`:4000`) and Web Console (`:3000`) on `0.0.0.0`, prints your local and LAN URLs, and opens `http://localhost:3000`:

- **Windows**: Double-click `START-SECURAX.cmd` (or run `npm start` in Terminal/PowerShell)
- **macOS**: Double-click `Start-Securax.command` (first run if needed: `chmod +x Start-Securax.command start-securax.mjs`)
- **Linux**: Run `./start-securax.sh` (or `npm start` / `node start-securax.mjs`)
- **Mobile / Tablet / Other Devices on Wi-Fi (LAN)**: Open the `LAN / Mobile URL` printed by the launcher (e.g. `http://192.168.1.38:3000`). The frontend automatically routes browser API requests to port `4000` on the same hostname, and RFC1918 LAN origins (`10.x`, `172.16-31.x`, `192.168.x`) are allowed by CORS.
- **Launcher Flags**:
  - `--no-open` — Start API & Web servers without opening a browser tab
  - `--rebuild` — Force a clean rebuild of all workspaces before starting

### 3. Open the Consoles

- **Landing & Gateway Overview**: `http://localhost:3000`
- **Customer Security Portal**: `http://localhost:3000/dashboard` — Register your organization account in the UI to issue scoped API keys, configure targets/policies, inspect traffic, and export reports.
- **Developer Docs & SDK Examples**: `http://localhost:3000/docs`
- **Platform Owner Console (Isolated Admin)**: `http://localhost:3000/platform` — Default local bootstrap credentials from `.env.example`: `admin@securax.io` (or type `admin`) / `admin123` *(change all secrets and passwords in `.env` before production deployment)*.
- **Central Security API & Reverse Proxy**: `http://localhost:4000/api/v1/` and `http://localhost:4000/gateway/:projectSlug/*`

### 4. Optional: Docker Compose Stack or Dev Hot-Reload

```bash
# Containerized stack (API + Web + TimescaleDB/PostgreSQL 16 + Redis + NGINX)
docker compose -f deploy/docker-compose.yml up --build

# Or hot-reload development mode
npm install
cp .env.example .env
npm run dev
```

## Verification, Security Reports & Automated Tests

- **Pre-AI-Key Baseline & Full E2E Report**: [BEFORE_AI_API_KEY_SECURITY_REPORT.md](file:///c:/Users/Rexzi/Downloads/project%20new/docs/BEFORE_AI_API_KEY_SECURITY_REPORT.md)
- **Threat Detection Engine & Accuracy Benchmark (`100%` Precision / `100%` Recall on Controlled Corpus)**: [DETECTION_ENGINE_BENCHMARK.md](file:///c:/Users/Rexzi/Downloads/project%20new/docs/DETECTION_ENGINE_BENCHMARK.md)
- **Hardened Inline Security Gateway (Redis, DNS-Pinned SSRF, Key Rotation & Hash Chain Audit)**: [GATEWAY_HARDENING_REPORT.md](file:///c:/Users/Rexzi/Downloads/project%20new/docs/GATEWAY_HARDENING_REPORT.md)
- **SECURAX Self-Security Penetration Test & Retest Report (`0` Supply-Chain Vulnerabilities)**: [SELF_PENTEST_REPORT.md](file:///c:/Users/Rexzi/Downloads/project%20new/docs/SELF_PENTEST_REPORT.md)

```bash
npm run build
npm run typecheck
npm test
npm audit
```
