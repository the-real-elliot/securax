# SECURAX™ Hardened Inline Security Gateway & Capabilities Specification

**Implementation**: [gateway.ts](file:///c:/Users/Rexzi/Downloads/project%20new/apps/api/src/services/gateway.ts), [policy.ts](file:///c:/Users/Rexzi/Downloads/project%20new/apps/api/src/services/policy.ts), [ssrf.ts](file:///c:/Users/Rexzi/Downloads/project%20new/apps/api/src/lib/ssrf.ts), [nginx-aegis.conf](file:///c:/Users/Rexzi/Downloads/project%20new/deploy/nginx-aegis.conf)
**Verification Test Suite**: [gateway-and-self-pentest.test.ts](file:///c:/Users/Rexzi/Downloads/project%20new/apps/api/tests/gateway-and-self-pentest.test.ts), [security.test.ts](file:///c:/Users/Rexzi/Downloads/project%20new/apps/api/tests/security.test.ts)

---

## 1. Security Weaknesses Identified & Hardened

| # | Weakness Identified in Audit | Root Cause | Hardening Implemented | Verification Result |
| --- | --- | --- | --- | --- |
| 1 | Leftmost `X-Forwarded-For` IP Spoofing | Client could prepend a fake IP (`8.8.8.8, real, proxy`) when connecting through a trusted proxy CIDR | Switched `resolveClientIp` to right-to-left hop traversal against both exact IPs and IPv4 CIDR ranges (`trustedProxyCidrs`) | Verified in [gateway-and-self-pentest.test.ts](file:///c:/Users/Rexzi/Downloads/project%20new/apps/api/tests/gateway-and-self-pentest.test.ts) |
| 2 | Path Canonicalization & Null-Byte Bypass | Matrix segments (`..;/`), double URL-encoding, and post-decode `%00` null bytes ran before/without POSIX normalization | Added `canonicalizeHttpPath` stripping backslashes, matrix params (`;`), double-encoded escapes, `..` traversal, and post-decode `\u0000`; policy evaluation & upstream forwarding now use only `canonicalPath` | Verified (`canonicalizeHttpPath('/api/v1/orders/..;/admin/delete%00') === '/api/v1/admin/delete'`) |
| 3 | Unauthenticated Proxy Identity Header Injection | Public `/gateway/:slug/*` reverse proxy forwarded `x-actor-id`, `x-actor-role`, `x-session-id` from unauthenticated requests | Reverse proxy now honors identity context headers only when an authenticated `x-aegis-key` hop is verified, strips 21 untrusted forwarding/override headers in `gateway.ts` & `nginx-aegis.conf`, and flags override attempts via `API_AUTHZ_HEADER_SPOOF` | Verified (`403` blocked & headers stripped) |
| 4 | HTTP Request Smuggling (`TE.CL`) & Method Override Tunneling | Requests carrying both `Transfer-Encoding` and `Content-Length` or `X-HTTP-Method-Override` could desync origin servers | Proxy rejects `TE + CL` requests immediately with `HTTP 400`, strips override headers before forwarding, and inspects `effectiveMethod` for mass-assignment/CSRF rules | Verified (`HTTP 400` on `TE.CL`) |
| 5 | Outbound Response Header & Credential Leaks | Hop-by-hop headers (`connection`, `transfer-encoding`) could leak; internal credential JSON fields (`password_hash`, `signing_secret`) were not masked; global CSP could clash with proxy virtual patches | Filtered hop-by-hop headers, extended `redactSecrets` to redact internal credential JSON fields (`[REDACTED:Credential]`), bounded response inspection to `2 MB`, and excluded `/gateway/` from API `default-src 'none'` CSP override | Verified (`password_hash` redacted + `X-Frame-Options`, `X-Content-Type-Options`, virtual patch headers intact) |

---

## 2. Protection Capabilities Summary

1. **Deterministic Policy Decisions**: Every inspected or proxied request receives one of `ALLOW`, `BLOCK` (`403`), `THROTTLE` (`429`), `CHALLENGE` (`403`), or `REQUIRE_APPROVAL` (`403`).
2. **Cryptographic Proxy Provenance**: Upstream backends receive `X-Aegis-Context` signed via HMAC-SHA256 (`gatewaySigningSecret`) binding `requestId`, `orgId`, `projectId`, `decision`, `clientIp`, `actorId`, and `canonicalPath`.
3. **Header Spoofing & Origin Protection**: Strips `X-Forwarded-For`, `X-Real-IP`, `Forwarded`, `CF-Connecting-IP`, `True-Client-IP`, `X-Original-URL`, `X-Rewrite-URL`, `X-Forwarded-Host`, `X-Host`, `X-User-Id`, `X-User-Role`, `X-Actor-*`, `X-Admin`, `X-HTTP-Method-Override`, and forged `X-Aegis-Context`.
4. **Adaptive Rate Limiting & Bot Mitigation**: Combines sliding-window per-actor/IP throttling (tightening to <= 15 req/min automatically when detection findings occur, with 5000-bucket eviction cap against map exhaustion) with signature-based scanner detection (`API_BOT_SCANNER_001`) and behavioral probing detection (`BEHAV_ENDPOINT_PROBING_001`).
5. **Inline Response Inspection & Virtual Patching**: Redacts leaked cloud/API keys, PEM keys, DB URIs, JWTs, and credential fields (`responseRedacted: true`), detects leaked stack traces/dangerous CORS, and injects hardened CSP/HSTS/`X-Frame-Options`/`nosniff` headers in real time when `enforce_security_headers` / `sanitize_cors` virtual patches are active.
6. **SSRF Guard**: Enforces IPv4/IPv6 private/reserved blocklists, cloud IMDS host/IP blocks (`169.254.169.254`, `169.254.170.2`, `100.100.100.200`, `::ffff:a9fe:a9fe`), DNS re-resolution verification, self-port loop prevention, and manual redirect control (`ssrfSafeFetch`).

---

## 3. Fail-Open, Fail-Closed & Emergency Shutdown Policies

| Policy Mode | Behavior When Inspection Pipeline Throws Internal Error | Behavior When Upstream Unreachable | Emergency Shutdown Override (`emergencyShutdown = true`) |
| --- | --- | --- | --- |
| `fail_closed` (Default for new orgs) | Rejects request with **HTTP 503** (`Security gateway inspection failed (fail-closed)`) — prioritizes security over availability | Returns **HTTP 502** | Immediately returns **HTTP 403 BLOCK** on every request |
| `fail_open` | Logs fail-open reason and returns **HTTP 200 forward decision `ALLOW`** (bypassed when `emergencyShutdown` is active) | Returns **HTTP 502** | Still overrides to **HTTP 403 BLOCK** (`emergencyShutdown` is fail-safe lockdown) |

---

## 4. Documented Operational Limitations

- **Per-Node In-Memory Rate Limiter**: `PolicyAndProtectionService` tracks sliding-window rate-limit buckets in local process memory (`Map` capped at 5000 active buckets). Multi-replica horizontal deployments require backing `rateBuckets` with a shared Redis store (`REDIS_URL`) or enforcing uniform rate ceilings at the upstream NGINX/CDN tier.
- **Response Inspection Ceiling & Streaming**: Gateway response buffering inspects up to `2 MB` (`MAX_RESPONSE_INSPECT_BYTES`) per proxied response to prevent memory exhaustion; binary downloads >2 MB or bidirectional WebSockets are truncated for secret scanning.
- **DNS Rebinding Window**: `validateOutboundUrl` resolves DNS immediately prior to outbound requests and sets `redirect: 'manual'`, but Node's standard `fetch()` performs a separate OS resolver lookup rather than pinning the resolved socket IP directly. Production deployments with strict SSRF threat models should pair SECURAX with an egress firewall / metadata iptables drop rule (`169.254.169.254`).
- **TLS / L3-L4 Volumetric DDoS**: As an HTTP reverse proxy on Node.js/Fastify, TLS termination and SYN/UDP volumetric DDoS mitigation must run at the edge load balancer (`deploy/nginx-aegis.conf` or cloud WAF/CDN).
