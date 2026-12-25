# SECURAX™ Threat Detection Engine & Accuracy Benchmark Report

**Rule Library Version**: `2026.12.1`
**API Endpoint**: `GET /api/v1/detection/rules`
**Implementation**: [detection.ts](file:///c:/Users/Rexzi/Downloads/project%20new/apps/api/src/services/detection.ts), [rule-library.ts](file:///c:/Users/Rexzi/Downloads/project%20new/apps/api/src/services/rule-library.ts), [behavioral.ts](file:///c:/Users/Rexzi/Downloads/project%20new/apps/api/src/services/behavioral.ts), [correlation.ts](file:///c:/Users/Rexzi/Downloads/project%20new/apps/api/src/services/correlation.ts)
**Verification Test Suite**: [detection-benchmark.test.ts](file:///c:/Users/Rexzi/Downloads/project%20new/apps/api/tests/detection-benchmark.test.ts)

---

## 1. Architecture & Framework Coverage

The SECURAX Threat Detection Engine runs a 10-stage inspection pipeline on every inline gateway request, upstream response, and normalized telemetry/OpenTelemetry event across 7 security planes:

| Domain | Rule Count | Key Standards Covered |
| --- | --- | --- |
| Website (`website`) | 18 | OWASP Top 10:2021 (`A01`–`A10`), MITRE ATT&CK |
| API Security (`api`) | 19 | OWASP API Security Top 10:2023 (`API1`–`API10`), MITRE ATT&CK |
| Backend & Response (`backend`) | 8 | OWASP `A02`/`A05`/`A06`/`A09`, MITRE `T1041`/`T1082`/`T1190`/`T1548`/`T1552` |
| Database Audit (`database`) | 6 | SQL/NoSQL Injection, Exfiltration (`T1048`), Privileges (`T1098`), Misconfig |
| AI Agents (`ai_agent`) | 8 | OWASP LLM Top 10:2025 (`LLM01`–`LLM08`), MITRE ATLAS (`AML.T0051`, `AML.T0054`, `AML.T0044`, `AML.T0040`) |
| Cloud & Kubernetes (`cloud`) | 7 | IAM (`T1098`), Public Storage (`T1530`), IMDSv1 (`T1552.005`), Container Escape (`T1611`), Log Tampering (`T1562.008`) |
| CDN & Edge (`cdn_edge`) | 6 | Cache Poisoning/Deception, Origin Bypass (`T1562`), Weak TLS (`T1557`), DNS Takeover (`T1584`), Request Smuggling |
| **Total Versioned Rules** | **72** | **26 OWASP Categories**, **39 MITRE ATT&CK / ATLAS Techniques** (`31` Critical, `33` High, `8` Medium) |

---

## 2. OWASP Top 10:2021 & OWASP API Security Top 10:2023 Mapping

- **A01:2021 / API1:2023 BOLA & Path Traversal**: `WEB_TRAVERSAL_001` (multi-encoded & `;` matrix segments), `API_BOLA_OWNER_MISMATCH`, `API_BOLA_ENUM_001`, `WEB_OPEN_REDIRECT_001`, `WEB_CSRF_001`, `CDN_CACHE_DECEPTION_001`.
- **A02:2021 Cryptographic Failures**: `BE_SECRET_LEAK_001`, `RESP_SECRET_LEAK_001`, `CDN_WEAK_TLS_001`, `CLD_NO_ENCRYPTION_001`.
- **A03:2021 Injection**: `WEB_SQLI_001` (with inline `/**/` keyword comment de-obfuscation), `WEB_XSS_001` (multi-pass URL + HTML-entity decoding), `WEB_CMDI_001`, `WEB_SSTI_001`, `DB_NOSQLI_001`, `DB_SUSPICIOUS_QUERY_001`.
- **A04:2021 / API4:2023 & API6:2023 Resource & Business Flow Abuse**: `API_EXCESSIVE_DATA_001` (pagination ceiling & JSON depth > 12), `API_GRAPHQL_ABUSE` (introspection, depth > 10, batch > 10, alias bombing > 10), `API_BUSINESS_FLOW_001` (OTP/checkout/coupon burst >= 8/60s), `API_BOT_SCANNER_001`.
- **API3:2023 BOPLA / Mass Assignment & Data Exposure**: `API_MASS_ASSIGNMENT_001` (recursive scan across request bodies for `isAdmin`, `role=owner/admin/platform_owner`, `permissions`, `orgId`, `__proto__`), `RESP_SECRET_LEAK_001` (credential leakage in upstream JSON responses).
- **API5:2023 Broken Function Level Authorization**: `API_BFLA_001` (evaluated after path canonicalization so `/orders/../admin` cannot bypass), `API_AUTHZ_HEADER_SPOOF`.
- **API7:2023 / A10:2021 SSRF**: `WEB_SSRF_001` (private CIDRs, loopback, hex/octal/integer IPs, AWS/GCP/Azure/ECS `169.254.170.2`, Alibaba `100.100.100.200`, IPv6 mapped targets, `file://`/`gopher://`/`dict://`).
- **A08:2021 / API8:2023 / API9:2023 / API10:2023**: `WEB_PROTO_DESER_001`, `API_WEBHOOK_UNSIGNED`, `API_SHADOW_ENDPOINT`, `API_UNSAFE_CONSUMPTION_001`, `CDN_WAF_SMUGGLING_001`.

---

## 3. Behavioral Anomaly & Multi-Event Correlation Engines

### Behavioral Analysis (`apps/api/src/services/behavioral.ts`)
1. `BEHAV_RATE_SPIKE_001`: Compares 1-minute actor/IP velocity (>= 12 req/min) against trailing 60-minute baseline (`>= 3.5x` multiplier or >= 18 req/min cold-start burst).
2. `BEHAV_ENDPOINT_PROBING_001`: Detects progressive 4xx/failure reconnaissance across `>= 4` distinct endpoints in a 3-minute window without relying on scanner `User-Agent` strings.
3. `BEHAV_CREDENTIAL_STUFFING_001`: Detects a single source IP failing authentication against `>= 4` distinct `actorId` accounts within 5 minutes (`T1110.004`).
4. `BEHAV_SESSION_FINGERPRINT_SHIFT_001`: Detects active session IDs shifting both client IP and normalized `User-Agent` family mid-session (`T1539`).
5. `BEHAV_PAYLOAD_ENTROPY_001`: Measures Shannon entropy (`>= 4.75` bits/char across `>= 140`-char opaque tokens) or oversized payload spikes (`>= 64 KB`, `T1027`).
6. `BEHAV_DB_BASELINE_SPIKE_001`: Detects database actor `rowsRead` spikes `>= 5x` the actor's trailing 24h average (`>= 500` rows, `T1005`).

### Multi-Event Kill-Chain Correlation (`apps/api/src/services/correlation.ts`)
Correlates events sharing `sourceIp`, `actorId`, `sessionId`, or `traceId` within a 15-minute window:
1. `CORR_RECON_TO_EXPLOIT_001`: Connects probing/scanner/shadow-API recon to subsequent SQLi/CMDi/XSS/SSRF/RCE exploitation.
2. `CORR_CRED_TO_TAKEOVER_001`: Connects credential stuffing/brute-force bursts to session hijacking, BOLA, BFLA, or header spoofing.
3. `CORR_AI_HIJACK_TO_EXFIL_001`: Connects prompt injection / RAG poisoning to dangerous tool calls, secret leakage, or bulk DB reads (`AML.T0051 -> AML.T0048`).
4. `CORR_SSRF_TO_CLOUD_EXFIL_001`: Connects edge SSRF / CDN bypass to cloud IAM/storage exposure or leaked credentials.

---

## 4. False Positive & False Negative Minimization

- **De-Obfuscation (FN Reduction)**: Multi-pass URL decoding (including partial malformed `%xx` hex recovery), HTML entity decoding (`&lt;`, `&#x..;`), null-byte stripping, NFKC Unicode normalization, Log4j `${lower:}/${upper:}/${:-}` unwrapping, and SQL inline comment keyword de-obfuscation (`UN/**/ION/**/SELECT`).
- **Context-Aware Anchoring (FP Reduction)**:
  - HTML event-handler XSS requires HTML tag delimiters (`<tag ... onload=...>`) so JSON keys such as `{"onfocus": false}` never trigger false positives.
  - SSRF string inspection operates strictly on user-controlled path/query/body/callback fields (`userPayloadOnly`) so browser `Origin: http://localhost:3000` headers never trigger `WEB_SSRF_001`.
  - Non-HTTP telemetry domains (`database`, `cloud`, `ai_agent`) skip HTTP-specific regexes when inspecting raw SQL queries or cloud JSON.

---

## 5. Controlled Attack Simulation Benchmark Results

Executed via `npx --workspace=@aegis/api vitest run tests/detection-benchmark.test.ts --reporter=verbose` on 2026-12-25:

- **Malicious Corpus (16 distinct attack vectors)**: **16 True Positives (TP), 0 False Negatives (FN)**
- **Benign Baseline Corpus (10 realistic clean workflows)**: **10 True Negatives (TN), 0 False Positives (FP)**
- **Precision**: **100.0%** (`TP / (TP + FP)`)
- **Recall**: **100.0%** (`TP / (TP + FN)`)
- **F1 Score**: **100.0%**
- **Multi-Stage Correlation & Behavioral Verification**: Verified `BEHAV_ENDPOINT_PROBING_001` -> `CORR_RECON_TO_EXPLOIT_001`, `BEHAV_CREDENTIAL_STUFFING_001` -> `CORR_CRED_TO_TAKEOVER_001`, `BEHAV_SESSION_FINGERPRINT_SHIFT_001`, `BEHAV_DB_BASELINE_SPIKE_001`, and `CORR_AI_HIJACK_TO_EXFIL_001` in live Vitest assertions (`3/3` tests passed in `8.14s`).
