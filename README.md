# SECURAX — Intelligent Security Platform

**DETECT. INVESTIGATE. PROTECT. RESPOND.**

An intelligent security platform that helps organizations detect threats, investigate suspicious activity, protect digital infrastructure, and respond to security incidents.

## Capabilities

- **Threat Intelligence**: Continuously identifies suspicious activity and emerging security risks through layered analysis.
- **Application Security**: Monitors and protects web applications and APIs with configurable policies and sensitive data screening.
- **Infrastructure Security**: Consolidates posture visibility across connected services, environments, data stores, and cloud workloads.
- **AI Security Analysis**: Correlates related security signals into evidence-grounded investigations with clear root-cause summaries.
- **Incident Response**: Coordinates automated and approval-based response policies with reversible controls, rollback, and audit accountability.
- **Security Reporting**: Generates structured posture reports, exportable spreadsheets, remediation recommendations, and stakeholder alerts.

## Getting Started

Requirements: **Node.js 22+**

```bash
npm install
cp .env.example .env
npm run build
npm start
```

Or use the local launcher for your operating system:

- Windows: double-click `START-SECURAX.cmd`
- macOS: double-click `Start-Securax.command`
- Linux / macOS terminal: `./start-securax.sh`

Configure environment credentials and administrator access in `.env` before deploying to production.

## Documentation

- **Public Product & Onboarding Guide**: Available at `/docs` in the running application.
- **Restricted Technical Documentation**: Integration references and implementation documentation are restricted behind authenticated access inside the workspace console rather than published on public pages.

## Verification

```bash
npm run typecheck
npm run build
npm test
```
