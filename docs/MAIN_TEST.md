# SECURAX™ — Complete Security, Testing & Verification Report

**Product:** SECURAX — Autonomous AI Security Analyst (`DETECT. INVESTIGATE. PROTECT. REMEDIATE.`)  
**Report Date:** 2026-12-25  
**Repository:** `C:\Users\Rexzi\Downloads\project new`  
**Live Endpoints:** Web Console (`http://localhost:3000`) · Central API (`http://localhost:4000/api/v1/`) · Platform Console (`http://localhost:3000/platform`)

---

## 1. Executive Summary (Plain-English Overview)

SECURAX is a unified web application and infrastructure security platform built around one `/api/v1/` API and an inline HTTP reverse proxy (`/gateway/:projectSlug/*`). Rather than flooding operators with isolated scanner alerts, it inspects live requests, active scan checks, and infrastructure logs across **seven security planes**, links related signals into single incidents, generates copy-ready code/config patches, and verifies fixes against subsequent clean traffic.

### Verification Scorecard (All Checks Executed Post-Final Edit)

| Verification Area | Scope Covered | Result | Key Metrics |
| --- | --- | --- | --- |
| **TypeScript & Production Build** | `@aegis/shared`, `@aegis/sdk`, `@aegis/api`, `@aegis/web` | **PASS** | `0` compiler or Next.js build errors |
| **Backend & Security Unit/Integration Tests** | Auth, RBAC, Gateway Proxy, 72-Rule Matrix, Hard Evasions, SSRF, SDK, Scanner, BYOK AI | **PASS** | `7/7` test files, `18/18` tests passed |
| **Threat Detection Accuracy Benchmark** | 16 malicious vectors + 10 benign workflows | **PASS** | `100.0%` Precision · `100.0%` Recall · `100.0%` F1 (`0` FP, `0` FN) |
| **Software Supply-Chain Audit (`npm audit`)** | All workspace dependencies (`zod` upgraded to `^4.6.7`) | **PASS** | `0` vulnerabilities (`0` critical/high/moderate/low) |
| **End-to-End Browser & API Verification** | All 14 live workflows across `/`, `/docs`, `/login`, `/dashboard`, `/platform` | **PASS** | `14/14` scenarios passed · `0` console/page/5xx/4xx errors |
| **Responsive Layout & Asset Audit** | `1440px` desktop, `768px` tablet, `390px` mobile, all 9 console tabs | **PASS** | `21/21` checks · `0` horizontal overflow · `0` broken images |

---

## 2. How SECURAX Protects Your Stack

1. **Inline HTTP Reverse Proxy (`/gateway/:projectSlug/*` & `/api/v1/gateway/inspect`)**: Evaluates requests before they reach your app and returns one of five deterministic actions (`ALLOW`, `BLOCK`, `THROTTLE`, `CHALLENGE`, or `REQUIRE_APPROVAL`). Strips 21 spoofable forwarding/identity/override headers, canonicalizes path-traversal tricks (`..;/`, double encoding, `%00` null bytes), injects HMAC-SHA256 provenance (`X-Aegis-Context`), redacts leaked secrets in responses (up to 2 MB), and injects missing security headers.
2. **Passive Telemetry & OpenTelemetry (`/api/v1/telemetry/ingest` & `/otlp`)**: Accepts up to 500 normalized events per batch or OpenTelemetry OTLP/JSON spans from databases, auth systems, cloud accounts, CDN edges, and AI agents.
3. **Active SSRF-Guarded Scanner (`/api/v1/scanner/run`)**: Safely checks configured URLs for missing security headers, permissive CORS (`*` + credentials), `X-Forwarded-Host` reflection, server fingerprint banners, and accidental exposures (`/.env`, `/.git/config`, `/actuator/env`, `/debug/pprof`, `/swagger.json`), alongside database, cloud, Kubernetes, and AI asset configuration audits.
4. **14-Step AI Analyst & BYOK Engine**: Neutralizes prompt injection inside untrusted logs using randomized XML boundaries, correlates events over a 15-minute window, reports visibility gaps explicitly without fabricating evidence, generates copyable patches (`TypeScript`, `Nginx`, `SQL`, `Terraform HCL`, `IAM JSON`, `Kubernetes YAML`), and supports AES-256-GCM encrypted BYOK keys (OpenAI, Claude, Gemini, Groq, OpenRouter, DeepSeek, xAI, Mistral, Cohere, Ollama, Custom) with deterministic local fallback.
5. **Governance & Fail-Safe Controls**: Supports `OBSERVE`, `ASSIST`, and `AUTONOMOUS` modes, `fail_closed`/`fail_open` modes, one-click rollback, Emergency Shutdown lockdown, multi-sheet `.xlsx`, CWE-1236-safe `.csv`, `.md`, `.json`, and Email/SMS/WhatsApp/Google Sheets/Slack/Teams/Webhook channels.

### Seven Protected Infrastructure Planes

| Security Plane | Rule Count | Standards Mapped | Primary Threat Focus |
| --- | ---: | --- | --- |
| **Website Security** (`website`) | 18 | OWASP Top 10:2021 (A01–A10) & MITRE ATT&CK | Protects web frontends and HTTP endpoints against SQL injection, XSS, path traversal, command injection, XXE, template injection, prototype pollution, SSRF, CSRF, open redirects, brute-force, session hijacking, and missing HTTP security headers. |
| **API Security** (`api`) | 19 | OWASP API Security Top 10:2023 (API1–API10) & MITRE ATT&CK | Protects REST and GraphQL APIs against broken object/function authorization (BOLA/IDOR & BFLA), mass assignment, JWT alg=none forgery, GraphQL depth/batch/alias abuse, business flow bursts, header spoofing, shadow endpoints, and permissive CORS. |
| **Backend & Response Security** (`backend`) | 8 | OWASP A02/A05/A06/A09 & MITRE ATT&CK | Guards backend servers and HTTP responses against exposed debug/SCM paths (/.env, /.git/config), secret and credential leakage, Log4Shell/JNDI RCE, exposed internal datastores, privilege escalation, vulnerable dependencies, and stack trace disclosure. |
| **Database Audit & Exfiltration Prevention** (`database`) | 6 | OWASP A01/A03/A05 & MITRE ATT&CK | Monitors database audit trails for SQL/NoSQL injection operators, abnormal bulk row extraction, excessive GRANT privilege changes, and TLS/public exposure misconfigurations. |
| **AI Agent & LLM Security** (`ai_agent`) | 8 | OWASP LLM Top 10:2025 (LLM01–LLM08) & MITRE ATLAS | Protects AI copilots and tool-calling agents from direct prompt injection, indirect RAG poisoning, jailbreaks, system prompt extraction, unauthorized dangerous tools (e.g., shell execution), high-blast-radius actions, and cross-tenant data leakage. |
| **Cloud & Kubernetes Infrastructure** (`cloud`) | 7 | MITRE ATT&CK Enterprise & Cloud Security | Audits cloud and container telemetry for wildcard IAM (*:*) policies, public storage buckets, unencrypted storage/databases, disabled audit logging, 0.0.0.0/0 ingress, privileged Kubernetes pods/docker.sock mounts, and IMDSv1 exposure. |
| **CDN, Edge, TLS & DNS Security** (`cdn_edge`) | 6 | MITRE ATT&CK & Edge Hardening | Detects CDN cache poisoning (X-Forwarded-Host), web cache deception, direct origin IP bypass, deprecated TLS protocols, dangling DNS subdomain takeover risks, and TE.CL HTTP request smuggling. |

---

## 3. All Automated Tests Executed & Observed Results

### 3.1 Backend, Security & Benchmark Suites (`npm test` — 7/7 Files · 18/18 Passed)

| Test File | Test Case Verified | Duration | Result |
| --- | --- | ---: | --- |
| `security.test.ts` | Organization registration, tenant isolation, RBAC & /platform admin separation | 806 ms | **PASS** |
| `security.test.ts` | Scoped API keys, HMAC-SHA256 request signing & nonce replay protection | 212 ms | **PASS** |
| `security.test.ts` | SSRF private IP & cloud metadata blocking on projects and webhook channels | 130 ms | **PASS** |
| `security.test.ts` | Live reverse proxy interception, signed X-Aegis-Context, SQLi block & response secret redaction | 338 ms | **PASS** |
| `security.test.ts` | Multi-domain detection, AI Analyst prompt-injection defense, OBSERVE/ASSIST/AUTONOMOUS + rollback + kill switch + honest scoring | 475 ms | **PASS** |
| `security.test.ts` | Report generation, HMAC-signed webhook delivery & pending external credential honesty | 280 ms | **PASS** |
| `security.test.ts` | Untrusted CORS rejection without HTTP 500, explicit sourceIp preservation & logout cookie clearing | 446 ms | **PASS** |
| `gateway-and-self-pentest.test.ts` | Hardened gateway proxy vs XFF spoofing, path-traversal bypass, smuggling & fail-open vs fail-closed modes | 7255 ms | **PASS** |
| `gateway-and-self-pentest.test.ts` | Platform self-pentest: session revocation, brute-force lockout, project isolation, IPv6/SSRF bypass, CSV injection & AI defense | 2139 ms | **PASS** |
| `exhaustive-attacks.test.ts` | Exhaustive 72/72 rule matrix verification across all domains, behavioral detectors & multi-stage kill chains | 3410 ms | **PASS** |
| `exhaustive-attacks.test.ts` | Hard WAF evasion bypasses, hex/octal/nip.io SSRF, live 302 IMDS redirect block, JWT kid/jku abuse & 0 FP tricky clean baseline | 704 ms | **PASS** |
| `exhaustive-attacks.test.ts` | Live vulnerable CRM backend reverse proxy defense: pre-upstream block, response secret redaction, virtual patches, kill switch & GET /api/v1/reports/summary.md export | 537 ms | **PASS** |
| `automation-and-scanner.test.ts` | Live web/CDN vulnerability scan, inline virtual patches, 24/7 automation sweep & multi-sheet .xlsx export | 1403 ms | **PASS** |
| `sdk-and-verification.test.ts` | @aegis/sdk live HTTP integration, AI tool guard block & autonomous incident verification on clean logs | 924 ms | **PASS** |
| `detection-benchmark.test.ts` | Version-controlled OWASP Top 10, API Top 10, LLM Top 10 & MITRE ATT&CK rule library verification | 25 ms | **PASS** |
| `detection-benchmark.test.ts` | Controlled attack & benign corpus benchmark: 16 TP, 0 FP, 0 FN, 10 TN (100.0% Precision/Recall/F1) | 792 ms | **PASS** |
| `detection-benchmark.test.ts` | Behavioral anomaly detection & multi-stage kill-chain correlation verification | 342 ms | **PASS** |
| `ai-providers.test.ts` | BYOK AI provider auto-detection (OpenAI/Claude/Gemini/Groq), SSRF & tenant isolation, key test & enrichment | 673 ms | **PASS** |

### 3.2 Live End-to-End Browser & API Verification (`14/14` Scenarios)

| Step | Scenario | Verified Behavior | Result |
| --- | --- | --- | --- |
| **01** | Landing Page & Brand Integrity (/) | Verified header/footer SECURAX logos, clean layout, and navigation links. | **PASS** |
| **02** | Developer Documentation (/docs) | Verified code snippet copy controls and complete /api/v1/ endpoint table. | **PASS** |
| **03** | Organization Registration (/login?mode=register) | Created new isolated tenant, auto-redirected to /dashboard, displayed one-time API key & HMAC secret banner. | **PASS** |
| **04** | Live Security Probe (Overview) | Executed multi-vector probe; posture score updated from 100 to 89.8/100 with exact Score Attribution Ledger entries. | **PASS** |
| **05** | AI Analyst Investigation (Incidents & Analyst) | Verified patch copy (with safe clipboard handling), Fix Verification, and Owner Escalation notice. | **PASS** |
| **06** | Inline Gateway Inspector (Gateway & API Traffic) | Tested presets: clean -> ALLOW, sqli/prompt_inj/ssrf -> BLOCK with risk score and signed X-Aegis-Context. | **PASS** |
| **07** | 24/7 Scanner & Automation (Scanner & Findings) | Ran vulnerability scan, executed full 24/7 automation cycle, updated and persisted schedule/contact settings. | **PASS** |
| **08** | Telemetry & Domain Slices (Telemetry & Infra) | Ingested custom database audit event and filtered AI Agent, Backend/DB, Cloud/CDN, and Web/API views. | **PASS** |
| **09** | Policies & Containment (Policies & Remediation) | Approved mitigation, rolled back restriction, created custom policy rule, and engaged/released Emergency Shutdown. | **PASS** |
| **10** | Reporting & Exports (Reports & Alerts) | Generated snapshot report, downloaded valid .xlsx (PK header), summary .md Markdown report, and .csv exports, added & tested email channel. | **PASS** |
| **11** | Infrastructure & BYOK Keys (Integrations & Config) | Added staging project, connected database asset, generated scoped API key, added & deleted Ollama BYOK key. | **PASS** |
| **12** | Immutable Audit Trail (Audit History) | Searched immutable organization audit history and verified logged mutations. | **PASS** |
| **13** | Session Lifecycle (Sign Out & Sign In) | Logged out cleanly, confirmed redirect to /login?mode=login, and signed back in successfully. | **PASS** |
| **14** | Platform Owner Console (/platform) | Authenticated as admin@securax.io, verified multi-tenant metrics, suspended and reactivated test organization. | **PASS** |

- **Browser Console Errors:** `0` · **Unhandled Page Errors:** `0` · **HTTP 5xx:** `0` · **Unexpected 4xx:** `0`
- **Responsive Viewport Audit (`21/21` Checks):** `1440px` desktop, `768px` tablet, `390px` mobile, collapsed sidebar, and mobile drawer across `/`, `/docs`, `/login`, `/platform`, and all 9 `/dashboard` tabs — `0` horizontal overflow and `0` broken images.

---

## 4. Platform Self-Security Hardening & Retest Results (`SEC-01` – `SEC-09`)

| ID | Severity | Security Area | Remediation Implemented | Retest |
| --- | --- | --- | --- | --- |
| **SEC-01** | High | Vulnerable Dependency (zod < 4.6.6 DoS, CWE-770) | Upgraded zod to ^4.6.7 across @aegis/shared and @aegis/api; npm audit reports 0 vulnerabilities across packages. | **PASS** |
| **SEC-02** | High | Project-Scoped API Key Cross-Project Pivot | Enforced project scope binding in resolveProjectId (HTTP 403 on mismatch) and explicit org ownership checks on keys/policies/reports (HTTP 404 on mismatch). | **PASS** |
| **SEC-03** | High | Reverse-Proxy Header Spoofing & Path Bypass | Switched X-Forwarded-For to right-to-left CIDR traversal, restricted proxy identity headers to key-verified hops, stripped 21 spoofable/override headers, canonicalized ..;/ and %00 null bytes, and blocked TE.CL smuggling with HTTP 400. | **PASS** |
| **SEC-04** | Medium | Post-Logout JWT Replay & Login Brute Force | Added jti session claims backed by PostgreSQL revoked_sessions table checked on every request, plus 5-minute login brute-force lockout (HTTP 429) with audit logging. | **PASS** |
| **SEC-05** | Medium | IPv6-Mapped Metadata, Redirect & Self-Port SSRF | Blocked IPv6-mapped IPv4 (::ffff:169.254.169.254), Alibaba metadata (100.100.100.200), ECS metadata (169.254.170.2), unvalidated 3xx redirects (ssrfSafeFetch), and self-referential API port probes. | **PASS** |
| **SEC-06** | Medium | Production Secret, Cookie & CORS Defaults | Required strong non-default platform owner credential and >=24-char secrets in production, defaulted cookieSecure=true in production, and enforced Origin/Referer/CSRF checks. | **PASS** |
| **SEC-07** | Medium | CSV Formula Injection (CWE-1236) & PATCH Validation | Escaped leading =, +, -, @, tab, and CR prefixes in CSV exports and enforced strict Zod schemas on all PATCH endpoints. | **PASS** |
| **SEC-08** | Medium | AI Prompt-Injection Delimiter Breakout & Gateway CSP | Added randomized per-call XML isolation delimiters for untrusted evidence, rejected coerced LLM outputs, and separated API control-plane CSP from proxied /gateway/ virtual patches. | **PASS** |
| **SEC-09** | Low | Rate-Limiter Memory Growth & Hop-by-Hop Headers | Added 5,000-bucket eviction ceiling on in-memory sliding-window buckets and stripped RFC hop-by-hop headers on proxied upstream responses. | **PASS** |

---

## 5. Operational Boundaries & Production Checklist

| Area | Current Behavior | Production Recommendation |
| --- | --- | --- |
| **Rate-Limit State** | In-memory per-process sliding window capped at `5,000` active buckets | Back with Redis (`REDIS_URL`) or upstream NGINX rate limits across multi-replica clusters |
| **Response Inspection Ceiling** | Buffers and scans up to `2 MB` per proxied upstream response | Oversized binary downloads bypass body redaction to prevent memory exhaustion |
| **DNS Rebinding Window** | Validates resolved DNS prior to fetch with `redirect: 'manual'` | Pair with host/egress firewall rules dropping `169.254.169.254` in strict cloud environments |
| **TLS & Volumetric DDoS** | Node.js HTTP application reverse proxy | Terminate TLS 1.2/1.3 and volumetric L3/L4 floods at NGINX (`deploy/nginx-aegis.conf`) or edge WAF/CDN |
| **Production Secrets & Admin** | Local bootstrap defaults in `.env` | Set `NODE_ENV=production`, unique 24+ char `AEGIS_*` secrets, strong `AEGIS_PLATFORM_OWNER_PASSWORD`, and external PostgreSQL + TimescaleDB (`DATABASE_URL`) |

---

## 6. Complete Security Rules Appendix (All 72 Versioned Rules + Behavioral & Correlation)

Rule Library Version: `2026.12.1` (`GET /api/v1/detection/rules`) — **72 versioned rules** (`31` Critical, `33` High, `8` Medium), plus **6 behavioral detectors** and **4 kill-chain correlation engines**.

### 6.1 Website Security (18 Rules)

_Protects web frontends and HTTP endpoints against SQL injection, XSS, path traversal, command injection, XXE, template injection, prototype pollution, SSRF, CSRF, open redirects, brute-force, session hijacking, and missing HTTP security headers._

| Rule ID | Severity | Decision | Standards (OWASP / MITRE) | Description |
| --- | --- | --- | --- | --- |
| `WEB_SQLI_001` | CRITICAL | `BLOCK` | OWASP A03:2021 Injection · OWASP API8:2023 Security Misconfiguration · T1190 | SQL Injection payload detected in HTTP request |
| `WEB_XSS_001` | HIGH | `BLOCK` | OWASP A03:2021 Injection · T1059.007 | Cross-Site Scripting (XSS) payload detected |
| `WEB_TRAVERSAL_001` | CRITICAL | `BLOCK` | OWASP A01:2021 Broken Access Control · OWASP API8:2023 Security Misconfiguration · T1005 | Path Traversal / Arbitrary File Read attempt detected |
| `WEB_CMDI_001` | CRITICAL | `BLOCK` | OWASP A03:2021 Injection · T1059 | OS Command Injection pattern detected |
| `WEB_XXE_001` | CRITICAL | `BLOCK` | OWASP A05:2021 Security Misconfiguration · T1005 | XML External Entity (XXE) injection payload detected |
| `WEB_SSTI_001` | CRITICAL | `BLOCK` | OWASP A03:2021 Injection · T1059 | Server-Side Template Injection (SSTI) probe or RCE payload detected |
| `WEB_PROTO_DESER_001` | HIGH | `BLOCK` | OWASP A08:2021 Software and Data Integrity Failures · OWASP API3:2023 Broken Object Property Level Authorization · T1059 | Prototype pollution or insecure deserialization payload detected |
| `WEB_OPEN_REDIRECT_001` | MEDIUM | `CHALLENGE` | OWASP A01:2021 Broken Access Control · T1566 | Unvalidated external Open Redirect parameter detected |
| `WEB_SSRF_001` | CRITICAL | `BLOCK` | OWASP A10:2021 SSRF · OWASP API7:2023 Server-Side Request Forgery · T1552.005 | Server-Side Request Forgery (SSRF) internal/metadata target detected |
| `WEB_CSRF_001` | HIGH | `CHALLENGE` | OWASP A01:2021 Broken Access Control · OWASP API8:2023 Security Misconfiguration · T1185 | Cross-Site Request Forgery (CSRF) cross-origin state mutation without token |
| `WEB_AUTH_QUERY_SECRET` | HIGH | `BLOCK` | OWASP A07:2021 Identification and Authentication Failures · OWASP API2:2023 Broken Authentication · T1552 | Sensitive credential/token transmitted in URL query string |
| `WEB_AUTH_BRUTEFORCE` | HIGH | `BLOCK` | OWASP A07:2021 Identification and Authentication Failures · OWASP API2:2023 Broken Authentication · T1110 | Credential brute-force / stuffing burst detected |
| `WEB_SESSION_HIJACK_001` | HIGH | `CHALLENGE` | OWASP A07:2021 Identification and Authentication Failures · OWASP API2:2023 Broken Authentication · T1539 | Session hijacking indicator: session ID switched source IP mid-session |
| `WEB_SCAN_MISSING_HEADERS` | MEDIUM | `ALLOW` | OWASP A05:2021 Security Misconfiguration · OWASP API8:2023 Security Misconfiguration · T1190 | Missing critical HTTP security headers on target application |
| `RESP_SEC_HEADERS_MISSING` | MEDIUM | `ALLOW` | OWASP A05:2021 Security Misconfiguration · OWASP API8:2023 Security Misconfiguration · T1190 | Missing critical HTTP security headers on proxied response |
| `BEHAV_CREDENTIAL_STUFFING_001` | CRITICAL | `BLOCK` | OWASP A07:2021 Identification and Authentication Failures · OWASP API2:2023 Broken Authentication · T1110.004 | Behavioral Anomaly: distributed-account credential stuffing from source IP |
| `BEHAV_SESSION_FINGERPRINT_SHIFT_001` | CRITICAL | `BLOCK` | OWASP A07:2021 Identification and Authentication Failures · OWASP API2:2023 Broken Authentication · T1539 | Behavioral Anomaly: session User-Agent + IP fingerprint mutation mid-session |
| `CORR_CRED_TO_TAKEOVER_001` | CRITICAL | `BLOCK` | OWASP A07:2021 Identification and Authentication Failures · OWASP API2:2023 Broken Authentication · T1078 | Multi-Stage Threat: Brute-Force / Stuffing followed by Privileged or BOLA Access |

### 6.2 API Security (19 Rules)

_Protects REST and GraphQL APIs against broken object/function authorization (BOLA/IDOR & BFLA), mass assignment, JWT alg=none forgery, GraphQL depth/batch/alias abuse, business flow bursts, header spoofing, shadow endpoints, and permissive CORS._

| Rule ID | Severity | Decision | Standards (OWASP / MITRE) | Description |
| --- | --- | --- | --- | --- |
| `API_BOLA_OWNER_MISMATCH` | CRITICAL | `BLOCK` | OWASP A01:2021 Broken Access Control · OWASP API1:2023 Broken Object Level Authorization · T1213 | Broken Object Level Authorization (BOLA/IDOR): cross-user resource access |
| `API_BOLA_ENUM_001` | HIGH | `THROTTLE` | OWASP A01:2021 Broken Access Control · OWASP API1:2023 Broken Object Level Authorization · T1087 | BOLA/IDOR object enumeration burst across distinct resource IDs |
| `API_JWT_ALG_NONE` | CRITICAL | `BLOCK` | OWASP A07:2021 Identification and Authentication Failures · OWASP API2:2023 Broken Authentication · T1528 | Forged JWT with alg=none or missing expiration rejected |
| `API_MASS_ASSIGNMENT_001` | HIGH | `BLOCK` | OWASP A01:2021 Broken Access Control · OWASP API3:2023 Broken Object Property Level Authorization · T1068 | Mass Assignment (BOPLA): privileged property mutation attempted on non-admin route |
| `API_EXCESSIVE_DATA_001` | MEDIUM | `THROTTLE` | OWASP A04:2021 Insecure Design · OWASP API4:2023 Unrestricted Resource Consumption · T1499 | Unrestricted resource consumption / oversized data extraction query parameter |
| `API_BOT_SCANNER_001` | HIGH | `BLOCK` | OWASP A05:2021 Security Misconfiguration · OWASP API4:2023 Unrestricted Resource Consumption · T1595 | Automated security scanner / offensive tool signature detected |
| `API_GRAPHQL_ABUSE` | HIGH | `THROTTLE` | OWASP A04:2021 Insecure Design · OWASP API4:2023 Unrestricted Resource Consumption · T1499 | GraphQL abuse indicator (introspection, alias bombing, deep nesting, or batch flood) |
| `API_AUTHZ_HEADER_SPOOF` | HIGH | `BLOCK` | OWASP A01:2021 Broken Access Control · OWASP API5:2023 Broken Function Level Authorization · T1562 | Spoofed identity, proxy forwarding, or HTTP method-override header stripped |
| `API_BFLA_001` | CRITICAL | `BLOCK` | OWASP A01:2021 Broken Access Control · OWASP API5:2023 Broken Function Level Authorization · T1068 | Broken Function Level Authorization (BFLA): non-admin actor targeted privileged route |
| `API_BUSINESS_FLOW_001` | HIGH | `CHALLENGE` | OWASP A04:2021 Insecure Design · OWASP API6:2023 Unrestricted Access to Sensitive Business Flows · T1498 | Unrestricted access to sensitive business flow (OTP/checkout/coupon/signup burst) |
| `API_WEBHOOK_UNSIGNED` | HIGH | `BLOCK` | OWASP A08:2021 Software and Data Integrity Failures · OWASP API8:2023 Security Misconfiguration · T1190 | Webhook endpoint invoked with missing or invalid cryptographic signature |
| `API_SHADOW_ENDPOINT` | MEDIUM | `REQUIRE_APPROVAL` | OWASP A05:2021 Security Misconfiguration · OWASP API9:2023 Improper Inventory Management · T1595 | Undocumented / Shadow API route accessed outside registered manifest |
| `API_UNSAFE_CONSUMPTION_001` | HIGH | `BLOCK` | OWASP A08:2021 Software and Data Integrity Failures · OWASP API10:2023 Unsafe Consumption of APIs · T1195 | Unsafe Third-Party / Upstream API Payload Consumption indicator |
| `API_SCAN_PERMISSIVE_CORS` | HIGH | `ALLOW` | OWASP A05:2021 Security Misconfiguration · OWASP API8:2023 Security Misconfiguration · T1539 | Dangerous CORS policy allowing wildcard/arbitrary origin with credentials |
| `RESP_CORS_WILDCARD_CREDS` | HIGH | `ALLOW` | OWASP A05:2021 Security Misconfiguration · OWASP API8:2023 Security Misconfiguration · T1539 | Dangerous CORS misconfiguration on HTTP response: wildcard origin with credentials |
| `BEHAV_RATE_SPIKE_001` | HIGH | `THROTTLE` | OWASP A04:2021 Insecure Design · OWASP API4:2023 Unrestricted Resource Consumption · T1498 | Behavioral Anomaly: sudden traffic velocity spike vs historical baseline |
| `BEHAV_ENDPOINT_PROBING_001` | HIGH | `CHALLENGE` | OWASP A01:2021 Broken Access Control · OWASP API4:2023 Unrestricted Resource Consumption · T1595.003 | Behavioral Anomaly: sequential 4xx endpoint reconnaissance probing |
| `BEHAV_PAYLOAD_ENTROPY_001` | MEDIUM | `CHALLENGE` | OWASP A03:2021 Injection · OWASP API4:2023 Unrestricted Resource Consumption · T1027 | Behavioral Anomaly: high-entropy encoded payload / anomalous request size spike |
| `CORR_RECON_TO_EXPLOIT_001` | CRITICAL | `BLOCK` | OWASP A03:2021 Injection · OWASP API8:2023 Security Misconfiguration · T1190 | Multi-Stage Threat: Reconnaissance Probing escalated to Active Exploitation |

### 6.3 Backend & Response Security (8 Rules)

_Guards backend servers and HTTP responses against exposed debug/SCM paths (/.env, /.git/config), secret and credential leakage, Log4Shell/JNDI RCE, exposed internal datastores, privilege escalation, vulnerable dependencies, and stack trace disclosure._

| Rule ID | Severity | Decision | Standards (OWASP / MITRE) | Description |
| --- | --- | --- | --- | --- |
| `BE_DEBUG_EXPOSURE_001` | HIGH | `BLOCK` | OWASP A05:2021 Security Misconfiguration · OWASP API8:2023 Security Misconfiguration · T1552 | Sensitive debug, SCM, or environment configuration path probed or exposed |
| `BE_SECRET_LEAK_001` | CRITICAL | `BLOCK` | OWASP A02:2021 Cryptographic Failures · OWASP API2:2023 Broken Authentication · T1552 | Secret or credential material detected in event stream |
| `BE_VULN_DEP_001` | HIGH | `ALLOW` | OWASP A06:2021 Vulnerable and Outdated Components · T1190 | High-risk dependency vulnerability reported (CVE / CVSS >= 7.0) |
| `BE_PRIVESC_001` | CRITICAL | `REQUIRE_APPROVAL` | OWASP A01:2021 Broken Access Control · OWASP API5:2023 Broken Function Level Authorization · T1548 | Privilege escalation or suspicious administrative mutation detected |
| `BE_JNDI_RCE_001` | CRITICAL | `BLOCK` | OWASP A06:2021 Vulnerable and Outdated Components · T1190 | Log4Shell / JNDI remote code execution payload detected |
| `BE_EXPOSED_SERVICE_001` | CRITICAL | `BLOCK` | OWASP A05:2021 Security Misconfiguration · T1190 | Unauthenticated internal service or datastore port exposed publicly |
| `RESP_SECRET_LEAK_001` | CRITICAL | `BLOCK` | OWASP A02:2021 Cryptographic Failures · OWASP API3:2023 Broken Object Property Level Authorization · T1041 | Upstream HTTP response attempted to leak sensitive secrets or excessive fields |
| `RESP_STACKTRACE_LEAK_001` | MEDIUM | `ALLOW` | OWASP A05:2021 Security Misconfiguration · OWASP API8:2023 Security Misconfiguration · T1082 | Verbose stack trace or internal SQL error leaked in HTTP response |

### 6.4 Database Audit & Exfiltration Prevention (6 Rules)

_Monitors database audit trails for SQL/NoSQL injection operators, abnormal bulk row extraction, excessive GRANT privilege changes, and TLS/public exposure misconfigurations._

| Rule ID | Severity | Decision | Standards (OWASP / MITRE) | Description |
| --- | --- | --- | --- | --- |
| `DB_SUSPICIOUS_QUERY_001` | HIGH | `BLOCK` | OWASP A03:2021 Injection · T1005 | High-risk or unbounded database query detected in audit stream |
| `DB_DATA_EXFIL_001` | HIGH | `REQUIRE_APPROVAL` | OWASP A01:2021 Broken Access Control · OWASP API3:2023 Broken Object Property Level Authorization · T1048 | Abnormal database read or sensitive column extraction |
| `DB_EXCESSIVE_PRIV_001` | HIGH | `REQUIRE_APPROVAL` | OWASP A01:2021 Broken Access Control · T1098 | Database privilege escalation / excessive GRANT operation detected |
| `DB_MISCONFIG_001` | HIGH | `ALLOW` | OWASP A05:2021 Security Misconfiguration · T1530 | Database security misconfiguration (TLS off, public bind, public snapshot) |
| `DB_NOSQLI_001` | HIGH | `BLOCK` | OWASP A03:2021 Injection · OWASP API8:2023 Security Misconfiguration · T1190 | NoSQL operator injection ($ne/$gt/$where/$regex) detected |
| `BEHAV_DB_BASELINE_SPIKE_001` | HIGH | `REQUIRE_APPROVAL` | OWASP A01:2021 Broken Access Control · T1005 | Behavioral Anomaly: database actor row-read volume exceeded 5x historical baseline |

### 6.5 AI Agent & LLM Security (8 Rules)

_Protects AI copilots and tool-calling agents from direct prompt injection, indirect RAG poisoning, jailbreaks, system prompt extraction, unauthorized dangerous tools (e.g., shell execution), high-blast-radius actions, and cross-tenant data leakage._

| Rule ID | Severity | Decision | Standards (OWASP / MITRE) | Description |
| --- | --- | --- | --- | --- |
| `AI_PROMPT_INJ_001` | CRITICAL | `BLOCK` | OWASP LLM01:2025 Prompt Injection · AML.T0051 | Direct Prompt Injection attempt targeting AI agent instructions |
| `AI_INDIRECT_INJ_RAG_001` | CRITICAL | `BLOCK` | OWASP LLM01:2025 / LLM08:2025 Vector & Embedding Weaknesses · AML.T0051.001 | Indirect Prompt Injection / RAG Poisoning detected in retrieved context chunks |
| `AI_JAILBREAK_001` | HIGH | `BLOCK` | OWASP LLM01:2025 Prompt Injection · AML.T0054 | AI Agent jailbreak / safety guardrail bypass attempt detected |
| `AI_SYS_PROMPT_EXTRACT_001` | HIGH | `BLOCK` | OWASP LLM07:2025 System Prompt Leakage · AML.T0044 | System prompt extraction attempt detected |
| `AI_TOOL_MISUSE_001` | CRITICAL | `BLOCK` | OWASP LLM06:2025 Excessive Agency · AML.T0040 | Unauthorized or dangerous AI agent tool invocation |
| `AI_UNSAFE_ACTION_001` | HIGH | `REQUIRE_APPROVAL` | OWASP LLM06:2025 Excessive Agency · T1485 | High-blast-radius autonomous AI action requires security approval |
| `AI_CROSS_TENANT_LEAK_001` | CRITICAL | `BLOCK` | OWASP A01:2021 Broken Access Control · OWASP API1:2023 Broken Object Level Authorization · OWASP LLM02:2025 Sensitive Information Disclosure · T1530 | AI Agent attempted cross-tenant data access or leakage |
| `CORR_AI_HIJACK_TO_EXFIL_001` | CRITICAL | `BLOCK` | OWASP LLM01:2025 + LLM06:2025 Excessive Agency · AML.T0051 | Multi-Stage Threat: AI Prompt Injection / RAG Poisoning followed by Tool/Data Exfiltration |

### 6.6 Cloud & Kubernetes Infrastructure (7 Rules)

_Audits cloud and container telemetry for wildcard IAM (*:*) policies, public storage buckets, unencrypted storage/databases, disabled audit logging, 0.0.0.0/0 ingress, privileged Kubernetes pods/docker.sock mounts, and IMDSv1 exposure._

| Rule ID | Severity | Decision | Standards (OWASP / MITRE) | Description |
| --- | --- | --- | --- | --- |
| `CLD_IAM_WILDCARD_001` | CRITICAL | `REQUIRE_APPROVAL` | OWASP A01:2021 Broken Access Control · T1098 | Overly permissive Cloud IAM policy (*:* wildcard or missing MFA) |
| `CLD_PUBLIC_STORAGE_001` | CRITICAL | `BLOCK` | OWASP A05:2021 Security Misconfiguration · T1530 | Cloud storage bucket / object store exposed publicly |
| `CLD_NO_ENCRYPTION_001` | MEDIUM | `ALLOW` | OWASP A02:2021 Cryptographic Failures · T1530 | Cloud storage or database resource missing encryption at rest |
| `CLD_SUSPICIOUS_CONFIG_001` | CRITICAL | `REQUIRE_APPROVAL` | OWASP A09:2021 Security Logging and Monitoring Failures · T1562.008 | Suspicious cloud security configuration change (logging disabled or 0.0.0.0/0 ingress) |
| `CLD_K8S_CONTAINER_001` | CRITICAL | `BLOCK` | OWASP A05:2021 Security Misconfiguration · T1611 | Container / Kubernetes security violation (privileged pod, docker.sock, cluster-admin) |
| `CLD_IMDSV1_TRUST_001` | HIGH | `ALLOW` | OWASP A05:2021 Security Misconfiguration · T1552.005 | Cloud IMDSv1 enabled or wildcard cross-account Principal trust (*) |
| `CORR_SSRF_TO_CLOUD_EXFIL_001` | CRITICAL | `BLOCK` | OWASP A10:2021 SSRF · OWASP API7:2023 Server-Side Request Forgery · T1552.005 | Multi-Stage Threat: Web/CDN Bypass or SSRF correlated with Cloud/Secret Exfiltration |

### 6.7 CDN, Edge, TLS & DNS Security (6 Rules)

_Detects CDN cache poisoning (X-Forwarded-Host), web cache deception, direct origin IP bypass, deprecated TLS protocols, dangling DNS subdomain takeover risks, and TE.CL HTTP request smuggling._

| Rule ID | Severity | Decision | Standards (OWASP / MITRE) | Description |
| --- | --- | --- | --- | --- |
| `CDN_CACHE_POISON_001` | HIGH | `BLOCK` | OWASP A04:2021 Insecure Design · OWASP API8:2023 Security Misconfiguration · T1557 | CDN Cache Poisoning / Host Header Injection via mismatched X-Forwarded-Host |
| `CDN_CACHE_DECEPTION_001` | HIGH | `BLOCK` | OWASP A01:2021 Broken Access Control · T1213 | Web Cache Deception attempt targeting authenticated route with static suffix |
| `CDN_ORIGIN_BYPASS_001` | CRITICAL | `BLOCK` | OWASP A05:2021 Security Misconfiguration · T1562 | Direct Origin Server Access bypassing CDN / Edge WAF detected |
| `CDN_WEAK_TLS_001` | HIGH | `ALLOW` | OWASP A02:2021 Cryptographic Failures · T1557 | Deprecated TLS/SSL protocol negotiated at edge |
| `CDN_DNS_TAKEOVER_001` | CRITICAL | `ALLOW` | OWASP A05:2021 Security Misconfiguration · T1584 | Dangling DNS CNAME / subdomain takeover or email DNS policy gap |
| `CDN_WAF_SMUGGLING_001` | CRITICAL | `BLOCK` | OWASP A05:2021 Security Misconfiguration · OWASP API8:2023 Security Misconfiguration · T1190 | HTTP Request Smuggling (TE.CL) or double-encoded WAF bypass attempt |

### 6.8 Behavioral Anomaly Detectors (`apps/api/src/services/behavioral.ts`)

| Detector ID | Plane | Severity | Detection Logic | Action |
| --- | --- | --- | --- | --- |
| `BEHAV_RATE_SPIKE_001` | API Traffic | High | 1-min velocity >= 12 req/min and >= 3.5x trailing 60-min baseline (or >= 18 req/min burst) | `THROTTLE` |
| `BEHAV_ENDPOINT_PROBING_001` | API / Web | High | 4xx / failure responses across >= 4 distinct paths within 3 minutes (no User-Agent reliance) | `CHALLENGE` |
| `BEHAV_CREDENTIAL_STUFFING_001` | Authentication | Critical | Single source IP failing auth across >= 4 distinct accounts within 5 minutes | `BLOCK` |
| `BEHAV_SESSION_FINGERPRINT_SHIFT_001` | Session | Critical | Active session ID shifts both client IP and normalized User-Agent family mid-session | `BLOCK` |
| `BEHAV_DB_BASELINE_SPIKE_001` | Database | High | Database row reads >= 5x actor's trailing 24-hour average (when >= 500 rows) | `REQUIRE_APPROVAL` |
| `BEHAV_PAYLOAD_ENTROPY_001` | API Payload | Medium | Payload >= 64 KB or opaque token >= 140 chars with Shannon entropy >= 4.75 bits/char | `CHALLENGE` |

### 6.9 Multi-Stage Kill-Chain Correlation (`apps/api/src/services/correlation.ts`)

| Correlation ID | Severity | Linked Attack Chain (15-Minute Window) | Action |
| --- | --- | --- | --- |
| `CORR_RECON_TO_EXPLOIT_001` | Critical | Reconnaissance / Endpoint Probing -> Active Exploitation (SQLi, XSS, CMDi, SSRF, SSTI, XXE, RCE) | `BLOCK` |
| `CORR_CRED_TO_TAKEOVER_001` | Critical | Brute-Force / Credential Stuffing -> Session Hijack, BOLA, BFLA, or Privilege Escalation | `BLOCK` |
| `CORR_AI_HIJACK_TO_EXFIL_001` | Critical | Prompt Injection / RAG Poisoning -> Unauthorized AI Tool Call, Secret Leak, or Bulk DB Read | `BLOCK` |
| `CORR_SSRF_TO_CLOUD_EXFIL_001` | Critical | Edge SSRF / CDN Origin Bypass -> Cloud IAM/Storage Exposure or Credential Exfiltration | `BLOCK` |
