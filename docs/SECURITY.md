# Security model — FORTRESS

**FORTRESS** — *For OWASP Risk Threat Reduction & Embedded Security Solutions* — is a **Laravel package** (`fortress/laravel`) with three modules. This page summarizes how they contribute to defense in depth. Adapt it to your deployment and threat model.

## Access Guard → OWASP **A01:2025** (Broken Access Control)

| Control | Intent |
|--------|--------|
| RBAC + explicit permissions | Enforce *what* an authenticated subject may do |
| Signed identity token | Reduce trivial forgery of identity in bearer-style transports (strong server secret required) |
| `enforceResource` / tenant hooks | Bind requests to **database-backed** ownership or tenant fields (mitigate IDOR / horizontal privilege escalation) |

**Out of scope:** password verification, session issuance, business rule engines — integrate after your auth layer.

## Secure Form → CSRF, **A05:2025** (Injection), **parameter tampering**

| Control | Intent |
|--------|--------|
| CSRF (signed double-submit) | Stop cross-site posts forging actions as the victim |
| Form integrity (HMAC over fields) | Stop **parameter tampering**: changing field values in a proxy or client after the user loaded a trusted page, without invalidating the server-bound signature |
| Injection-oriented validation | Reduce likelihood of SQLi / XSS / command-style payloads at the first input boundary (client + server) |

**Out of scope:** parameterized queries, output encoding, authentication — still required in your application.

## Session Guard → session hijacking (cross-machine)

| Control | Intent |
|--------|--------|
| Fingerprint at login | Store HMAC of User-Agent, primary Accept-Language, and client IP **subnet** in server session |
| Verify each request | Mismatch → invalidate session and logout (strict) |
| Login / logout hooks | Re-bind on `Login`; clear binding on `Logout` |

**Out of scope:** XSS on the victim browser, identical header replay, mobile IP churn (document as limitation). Does not replace CSRF or `session()->regenerate()`.

## Operational practices

- Rotate `csrf.secret_key` and Access Guard signing secrets on compromise; use environment variables in production.
- Use HTTPS; set cookie `Secure` and appropriate `SameSite` for your topology.
- Prefer **HttpOnly server sessions** for browser apps; use signed bearer tokens where they fit your API design.
- Log with stable reason codes; avoid logging secrets or unnecessary PII.

## Reporting

Add a contact or issue template for security reports if you publish this repository publicly.
