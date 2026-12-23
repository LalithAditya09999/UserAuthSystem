# Security

## Reporting a vulnerability

Please **do not open a public issue**. Use GitHub's *Report a vulnerability* button
(Security tab → Advisories) so the report stays private until a fix is released.

## Security model

The code is public on purpose: the system's safety depends on secrets that never enter the
repository, not on hiding how it works.

| Secret | Where it lives | If it leaks |
|---|---|---|
| `DJANGO_SECRET_KEY` (signs sessions, verification and reset links; JWT key fallback) | Host environment variables | Rotate it. Sessions and emailed links become invalid. |
| Database credentials / `DATABASE_URL` | Host environment variables | Rotate the database password. |
| SMTP credentials | Host environment variables | Rotate at the email provider. |
| `SENTRY_DSN` | Host environment variables | Low risk (write-only), but rotate in Sentry. |
| `FIELD_ENCRYPTION_KEY` (encrypts 2FA seeds) | Host environment variables | Users must set up 2FA again after rotation; consider seeds exposed. |
| `GOOGLE_CLIENT_SECRET` | Host environment variables | Rotate in Google Cloud console. |
| `JWT_SIGNING_SEED` (Ed25519 signing key) | Host environment variables | Rotate it: every issued JWT becomes invalid; apps refetch the JWKS. |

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
| Multi-tenancy | Per-app user pools enforced by tenant-scoped managers; tokens carry `tid` and are rejected by other pools; per-pool lockouts and rate limits; admin limited to the platform tenant | `tenants/tests.py` (fails if scoping is disabled) |
| Token signing | Ed25519 (EdDSA) with `kid`; private key never leaves the service; public JWKS has no private parts | `SigningKeyTests` |
| Sign-in provider | Authorization code + PKCE (S256) only, exact redirect addresses, single-use 60 s codes, hashed secrets and tokens, refresh-token replay kills the chain; user, app and tenant re-checked on every token use; login pages may redirect only to the waiting app's origin | `connected_apps/tests.py` |
| Login modules | Owner switchboard (`/manage/features/`); every method finishes in `accounts/login_flow.py`, so none can skip 2FA, audit or lockout reset; switched-off modules return 404 | `features/tests.py` |
| 2FA | TOTP with replay protection, encrypted seeds, hashed single-use backup codes, 5-attempt challenges | `mfa/tests.py` |
| Email sign-in | 6-digit code + link, hashed, 10-minute single use, 5 guesses, link needs a click (scanner-safe) | `magic_login/tests.py` |
| Google | OIDC with state, nonce and PKCE; ID token signature/audience/issuer checked; links only verified emails | `social/tests.py` |
| Passkeys | WebAuthn, user verification required, single-use challenges, sign-counter tracking | `passkeys/tests.py` |

## Known limitations

- Connected apps keep their own sessions: logging out here revokes their tokens but can't close their pages (no back-channel logout yet).
- An ID token's `auth_time` is the user's latest login on any device; `max_age` itself is enforced per session.
- Browser-only apps on another domain need a small server part: token and userinfo endpoints don't send CORS headers.
- Passkey cryptography is verified by `py_webauthn`; the tests stub that call (no real authenticator in CI).
- The database cache makes rate-limit counters slightly approximate under heavy concurrency; use `REDIS_URL` for exact counting at scale.
- Render's free PostgreSQL plan has no backups (see `docs/RUNBOOK.md`).
