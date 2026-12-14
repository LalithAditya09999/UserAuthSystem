# Security

## Reporting a vulnerability

Please **do not open a public issue**. Use GitHub's *Report a vulnerability* button
(Security tab → Advisories) so the report stays private until a fix is released.

## Security model

The code is public on purpose: the system's safety depends on secrets that never enter the
repository, not on hiding how it works.

| Secret | Where it lives | If it leaks |
|---|---|---|
| `DJANGO_SECRET_KEY` (signs JWTs, sessions, verification and reset links) | Host environment variables | Rotate it. All sessions, tokens and emailed links become invalid. |
| Database credentials / `DATABASE_URL` | Host environment variables | Rotate the database password. |
| SMTP credentials | Host environment variables | Rotate at the email provider. |
| `SENTRY_DSN` | Host environment variables | Low risk (write-only), but rotate in Sentry. |

`.env` is git-ignored. GitHub secret scanning / push protection should be enabled on the repository.

## Controls in place

| Area | Control | Evidence |
|---|---|---|
| Passwords | PBKDF2 hashing, Django strength validators, `password_changed_at` | `accounts/tests.py` |
| Brute force | django-axes lockout per username+IP (5 failures / 15 min) on web, admin and API login; per-IP limits on login, register, reset, resend; per-address cap of 3 emails/hour | `accounts/tests_security.py` |
| Client IP | `X-Forwarded-For` trusted only for `TRUSTED_PROXY_COUNT` hops, so it can't be spoofed | `ClientIpTests` |
| Tokens | 15-min access tokens, rotating refresh tokens, blacklist on logout; password change/reset, deactivation and deletion revoke every refresh token | `SessionRevocationTests` |
| Accounts | Email verification, single-use expiring links, no account enumeration on reset/resend | `accounts/tests.py` |
| Authorization | Staff-only management; only superusers can manage superusers or grant staff | `StaffBoundaryTests` |
| Data integrity | Case-insensitive unique email/username enforced by the database; soft deletes | `UniquenessTests` |
| Browser | Strict CSP (no inline scripts), HSTS, secure cookies, X-Frame-Options DENY, nosniff, Referrer-Policy, Permissions-Policy, SRI on CDN CSS | `SecurityHeaderTests` |
| Audit | Append-only `AuditEvent` log (logins, failures, lockouts, password and admin changes) with IP and request id; no secrets stored | `AuditLogTests` |
| Supply chain | Hash-pinned lockfile, `pip-audit` in CI, Dependabot | `.github/` |
| Operations | `/healthz/`, JSON logs with request ids, optional Sentry | `OperationsTests` |

## Known limitations

- No two-factor authentication yet.
- The database cache makes rate-limit counters slightly approximate under heavy concurrency; use `REDIS_URL` for exact counting at scale.
- Render's free PostgreSQL plan has no backups (see `docs/RUNBOOK.md`).
