# Sarmat Security Review

## Scope and limitations

This review examined repository source and configuration against the 47-rule checklist. It did not scan a live deployment or an external domain, send exploit payloads, or verify runtime behavior. “No issue evident” means no issue was identified in the reviewed source; it is not a runtime pass.

Checklist summary:

- 17 rules have findings supported by code.
- 13 rules have no issue evident in the reviewed code.
- 17 rules cannot be assessed from the repository alone.

## Findings

| # | Severity | File | Lines | Vulnerability | Confidence |
|---|----------|------|-------|---------------|------------|
| 1 | 🟠 HIGH | `backend/reports/views.py`, `backend/reports/serializers.py`, `backend/accounts/views.py`, `backend/accounts/serializers.py` | `reports/views.py:77`; `reports/serializers.py:15`; `accounts/views.py:16,39`; `accounts/serializers.py:45,49` | User-controlled `file_reference` is joined to `MEDIA_ROOT` and opened without verifying that the resolved path remains inside the media directory. Public user and membership APIs increase the impact. | 9/10 |
| 2 | 🟠 HIGH | `backend/accounts/views.py`, `backend/accounts/serializers.py`, `backend/incidents/views.py`, `backend/findings/views.py`, `backend/assets/views.py`, `backend/tenants/views.py` | `accounts/views.py:16,33,39`; `accounts/serializers.py:48`; `incidents/views.py:22`; `findings/views.py:11`; `assets/views.py:50`; `tenants/views.py:10` | Multiple unauthenticated CRUD APIs expose sensitive resources, and writable memberships/roles may permit cross-tenant access or privilege escalation. | 10/10 |
| 3 | 🟡 MEDIUM | `backend/web_security/serializers.py`, `backend/web_security/views.py`, `backend/scanners/service.py` | `web_security/serializers.py:8`; `web_security/views.py:236`; `scanners/service.py:730,776` | A tenant-supplied target URL can reach server-side scanning without a policy preventing private or loopback destinations. | 9/10 |
| 4 | 🟡 MEDIUM | `docker-compose.yml` | `docker-compose.yml:7,8,19,21` | PostgreSQL and Redis ports are published on the host. The Compose database password is a placeholder, and Redis has no configured authentication. | 8/10 |
| 5 | 🟡 MEDIUM | `backend/core/settings.py`, `backend/.env.example` | `core/settings.py:22,167,170`; `.env.example:2,13` | Unset or example environment values can leave debug enabled and HTTPS redirect, secure cookies, or HSTS disabled. Actual deployment environment values were not reviewed. | 8/10 |

## Rule-by-rule source review

| Rule | Result |
|------|--------|
| INJ-01 SQL injection | No issue evident in reviewed code |
| INJ-02 NoSQL injection | No issue evident in reviewed code |
| INJ-03 OS command injection | No issue evident in reviewed code |
| INJ-04 LDAP injection | No issue evident in reviewed code |
| XSS-01 Reflected XSS | No issue evident in reviewed code |
| XSS-02 Stored XSS | No issue evident in reviewed code |
| XSS-03 DOM XSS | No issue evident in reviewed code |
| AUTH-01 Weak authentication | Finding supported by code |
| AUTH-02 Default credentials | Finding supported by code |
| AUTH-03 Authentication bypass | Finding supported by code |
| AUTHZ-01 IDOR | Finding supported by code |
| AUTHZ-02 Privilege escalation | Finding supported by code |
| AUTHZ-03 Broken access control | Finding supported by code |
| SESS-01 Session fixation | Not assessable from repository |
| SESS-02 Insecure cookies | Finding supported by code |
| SESS-03 Session expiration | Not assessable from repository |
| HDR-01 Missing CSP | Not assessable from repository |
| HDR-02 Missing HSTS | Finding supported by code |
| HDR-03 Missing framing protection | No issue evident in reviewed middleware |
| HDR-04 Missing X-Content-Type-Options | No issue evident in reviewed middleware |
| HDR-05 Missing Referrer-Policy | Not assessable from repository |
| TLS-01 Expired certificate | Not assessable from repository |
| TLS-02 Weak protocols | Not assessable from repository |
| TLS-03 Weak ciphers | Not assessable from repository |
| TLS-04 Unencrypted HTTP | Finding supported by code/configuration defaults |
| FILE-01 Directory traversal | Finding supported by code |
| FILE-02 Local file inclusion | Finding supported by code |
| FILE-03 Remote file inclusion | No issue evident in reviewed code |
| FILE-04 Unrestricted file upload | No issue evident in reviewed upload handling |
| SRV-01 Directory listing | Not assessable from repository |
| SRV-02 Exposed admin panels | Not assessable from repository |
| SRV-03 Default pages | Not assessable from repository |
| INFO-01 Source code exposure | Not assessable from repository |
| INFO-02 Exposed stack traces | Finding supported by code defaults |
| INFO-03 Exposed configuration | Not assessable from repository |
| API-01 Broken API authentication | Finding supported by code |
| API-02 Excessive data exposure | Finding supported by code |
| API-03 BOLA | Finding supported by code |
| API-04 Missing rate limits and bot controls | Not assessable from repository |
| CFG-01 Debug or development mode exposed | Finding supported by code defaults |
| CFG-02 Insecure CORS | No issue evident in reviewed defaults; deployment overrides unknown |
| CFG-03 Unnecessary HTTP methods | No issue evident in reviewed code |
| CFG-04 Insecure private caching | Not assessable from repository |
| CVE-01 Known CVEs | Not assessable without advisory/version verification |
| CVE-02 Outdated libraries | Not assessable without advisory/version verification |
| CVE-03 Vulnerable server versions | Not assessable from repository |
| SSRF-01 Server-side request forgery | Finding supported by code |

## Recommended remediation order

1. Require authentication and tenant-scoped authorization across resource APIs; restrict membership and role administration to tenant administrators.
2. Make report file references server-managed and verify resolved paths stay within `MEDIA_ROOT`.
3. Enforce an explicit destination policy for server-side target requests and scans, including private-address and redirect handling.
4. Bind development database/cache ports to loopback or a private network and replace placeholder credentials.
5. Fail startup on unsafe production defaults; require a unique secret and secure production settings for debug, HTTPS, cookies, and HSTS.
