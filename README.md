# User Registration & Authentication System

![CI](https://github.com/LalithAditya09999/UserAuthSystem/actions/workflows/ci.yml/badge.svg)

Django + Django REST Framework + PostgreSQL. A modular login system: the app owner picks which
sign-in methods and security policies to offer, from passwords to passkeys, and every method goes
through one hardened pipeline.

## One service, many apps

Every app that signs in through this service is a **tenant** with its own login features. Each app chooses:

| Mode | What it means | Create it |
|---|---|---|
| **Own user pool** | Completely separate accounts: the same email in two apps is two unrelated users | `python manage.py create_tenant clinician "Clinician" --owner-email boss@example.com` |
| **Shared pool (SSO)** | Uses another app's accounts: one login works in all of them, and a browser session carries over | `python manage.py create_tenant booking "Booking" --share-users-with clinician` |

How a request picks its app: subdomain (`clinician.<TENANT_BASE_DOMAIN>`), the `X-Tenant: clinician` header
(API clients), or the hosted-login link **`/t/clinician/`** (web). Emailed links include the app, so they work
in a fresh browser. Isolation is enforced in one place — the user managers filter every query by the
current app's pool — and tested by switching it off and watching the tests fail.

**Tokens apps can verify themselves.** JWTs are signed with Ed25519 (`alg: EdDSA`, with a `kid`); the public key is
at **`/.well-known/jwks.json`**. Claims include `tid` (the user pool) and `app` (where the token was issued).
A token is only accepted by apps using the same pool. The Django admin is limited to the platform team;
each app's owner manages its own users at `/manage/` and features at `/manage/features/`.

## "Sign in with…" for your apps

This service is a standard **OAuth2 / OpenID Connect provider**, so any app can hand sign-in over to it and never
see a password. The owner adds an app at **`/manage/apps/`** and gets three values for the app's settings:

| Setting | Value |
|---|---|
| Issuer / discovery address | `https://<host>/oauth` (everything else is found from `/oauth/.well-known/openid-configuration`) |
| Client ID | shown when you add the app |
| Client secret | shown once; server-side apps only (mobile and browser apps have none) |

Use a maintained client library (next-auth, Authlib, AppAuth, Spring Security…). [`examples/demo_app.py`](examples/demo_app.py)
is a complete working app that spells out each step.

- An app belongs to one tenant, so people sign in with **that app's accounts**, using whatever its owner switched on:
  password, passkey, email code, Google, 2FA. Apps sharing a user pool get **single sign-on**.
- People see what an app asks for and agree once; **trusted** apps (your own) skip the question. They can review and
  disconnect apps under **Security → Apps**.
- Scopes: `openid`, `profile`, `email`, `phone`. Identify users by `sub`, never by email.
- Access tokens last 15 minutes, refresh tokens 30 days (replaced on every use). Changing a password, or deactivating
  or deleting a user, ends their sign-ins in every app at once.
- ID tokens are RS256-signed. `python manage.py rotate_oidc_key` changes the key (`--compromised` if it leaked).

## Pick your login features

A superuser switches modules on or off at **`/manage/features/`** (or `GET /api/auth/features/` to read them).
Switched-off modules vanish from every page and their API endpoints return 404.

| Module | App | What users get |
|---|---|---|
| Password login | `accounts` | Username + password (with lockout, rate limits) |
| Email sign-in | `magic_login` | Passwordless: emailed 6-digit code or one-click link |
| Passkeys | `passkeys` | Fingerprint / Face ID / Windows Hello / security key (WebAuthn) |
| Continue with Google | `social` | OpenID Connect sign-in; links to verified accounts |
| Authenticator 2FA | `mfa` | TOTP codes + backup codes on top of any method except passkeys |
| Require 2FA for staff | `mfa` | Staff must set up 2FA before using management pages/API |
| Open registration | `accounts` | Self sign-up (off = invite/admin-created accounts only) |
| Email verification | `accounts` | New accounts inactive until the emailed link is used |

Every method ends in **`accounts/login_flow.py`**, which decides whether a second factor is needed and then
creates the session or JWTs — so no method can skip 2FA, auditing, the lockout reset or `last_login`.
Users manage their own 2FA and passkeys on the **Security** page (`/account/security/`).

## Features

- **Custom user model** — UUID primary keys, gender, validated phone number (stored as text).
- **Password hashing** (PBKDF2 via Django) and Django's password-strength validators.
- **Email verification** — new accounts stay inactive until the emailed link is used; links are signed, single-use and expire after 24h.
- **Password reset** by email (web + API); a reset logs the user out of every API session.
- **JWT auth** (SimpleJWT) with refresh-token rotation and blacklisting on logout.
- **Soft deletes** (`django-safedelete`) — deleted users are hidden, can't log in, and can be restored.
- **No account enumeration** — reset / resend endpoints answer the same for known and unknown emails.
- **CSRF protection** on every HTML form; destructive actions are POST-only.
- **Brute-force lockout** (django-axes): 5 failed logins per username+IP locks for 15 minutes — web, admin and API.
- **Rate limits** on login, registration, password reset and verification emails (per IP and per email address),
  backed by a shared cache so they hold across workers; `X-Forwarded-For` is trusted only for known proxies.
- **Session revocation** — password change/reset, deactivation and deletion log the user out of every device.
- **Audit log** — append-only record of logins, failures, lockouts, password and admin changes (IP + request id).
- **Least privilege** — only superusers can manage superusers or grant staff access.
- **Strict Content Security Policy** (no inline scripts), HSTS, secure cookies and other security headers.
- **Database-enforced** case-insensitive unique email and username.
- **Operations** — `/healthz/`, JSON logs with request ids, optional Sentry error tracking.
- **Supply chain** — hash-pinned lockfile, `pip-audit` in CI, Dependabot.
- **OpenAPI docs** — Swagger UI at `/api/docs/`, ReDoc at `/api/redoc/`.
- **CI** — lint, migration check, deploy checklist, schema validation and tests against PostgreSQL on every push.

## REST API

Interactive docs: **`/api/docs/`** (log in via `/api/auth/login/`, click *Authorize*, paste the `access` token).

| Method | Endpoint | Who | Purpose |
|---|---|---|---|
| POST | `/api/auth/register/` | anyone | Create account (inactive) + send verification email |
| POST | `/api/auth/verify-email/` | anyone | `uid` + `token` from the email → activate account |
| POST | `/api/auth/verify-email/resend/` | anyone | Send a new verification link |
| GET / POST | `/oauth/authorize/`, `token/`, `userinfo/`, `revoke/`, `logout/` | connected apps | OAuth2 / OpenID Connect |
| GET | `/api/auth/features/` | anyone | Which login modules are on |
| POST | `/api/auth/login/` | anyone | `username` + `password` → tokens, or `mfa_required` + `mfa_token` |
| POST | `/api/auth/2fa/verify/` | anyone | `mfa_token` + `code` → tokens |
| GET / POST | `/api/auth/2fa/`, `setup/`, `confirm/`, `disable/`, `backup-codes/` | logged in | Manage authenticator 2FA |
| POST | `/api/auth/email-login/` → `/verify/` | anyone | Email a code, then exchange `email`+`code` (or link `token`) |
| POST | `/api/auth/google/` | anyone | Google `id_token` → tokens (or 2FA challenge) |
| POST | `/api/auth/passkeys/login/options/` → `/login/` | anyone | Passkey sign-in → tokens |
| GET / POST / DELETE | `/api/auth/passkeys/`, `register/options/`, `register/`, `{id}/` | logged in | Manage passkeys |
| POST | `/api/auth/refresh/` | anyone | `refresh` → new tokens (old refresh is blacklisted) |
| POST | `/api/auth/logout/` | logged in | Blacklist a `refresh` token |
| POST | `/api/auth/password-reset/` | anyone | Email a password-reset link |
| POST | `/api/auth/password-reset/confirm/` | anyone | `uid` + `token` + `new_password` |
| GET / PATCH / DELETE | `/api/auth/me/` | logged in | View / edit / soft-delete own account |
| POST | `/api/auth/change-password/` | logged in | `old_password` + `new_password` |
| GET / POST | `/api/users/` | staff | List (`?search=`) / create users |
| GET / PUT / PATCH / DELETE | `/api/users/{id}/` | staff | Retrieve / update / soft-delete |
| GET | `/api/users/deleted/` | staff | List soft-deleted users |
| POST | `/api/users/{id}/restore/` | staff | Restore a soft-deleted user |

## HTML pages

`/login/`, `/register/`, `/verify-email/resend/`, `/password/reset/`, `/profile/`,
`/password/change/`, `/manage/` (staff), `/admin/`.

## Local setup

```bash
python -m venv .venv
.venv\Scripts\activate            # Windows  (Linux/macOS: source .venv/bin/activate)
pip install --require-hashes -r requirements-dev.txt
copy .env.example .env            # then fill in DJANGO_SECRET_KEY and DB_PASSWORD
python manage.py migrate
python manage.py createcachetable
python manage.py createsuperuser
python manage.py runserver
```

With `EMAIL_HOST` empty, verification and reset emails are printed in the `runserver` terminal —
copy the link from there.

Tests and lint:

```bash
python manage.py test
ruff check .
```

## Dependencies

`requirements.in` lists direct dependencies; `requirements.txt` is the generated, hash-pinned lockfile.
After editing `requirements.in`:

```bash
pip-compile --generate-hashes --strip-extras --allow-unsafe requirements.in
pip-compile --generate-hashes --strip-extras --allow-unsafe requirements-dev.in
```

See [SECURITY.md](SECURITY.md) for the security model and [docs/RUNBOOK.md](docs/RUNBOOK.md) for
backups, unlocking users and rotating secrets.

## Deploying to Render

1. Push this repo to GitHub.
2. Render dashboard → **New → Blueprint** → select the repo. `render.yaml` creates a PostgreSQL
   database and the web service (build: install, `collectstatic`, `migrate`; start: `gunicorn`).
3. When prompted, fill in the SMTP settings (`EMAIL_HOST`, `EMAIL_HOST_USER`, `EMAIL_HOST_PASSWORD`,
   `DEFAULT_FROM_EMAIL`). Leave them empty to see emails in the Render logs instead.
4. Create an admin: service → **Shell** → `python manage.py createsuperuser`.

`DJANGO_SECRET_KEY` is generated by Render, and the `*.onrender.com` hostname is trusted automatically.
**Note:** Render's free PostgreSQL has no backups and expires after 30 days — use a paid database
before real users (see the runbook). Optional: set `SENTRY_DSN` for error alerts.

For other hosts: set the variables from `.env.example` (`DJANGO_DEBUG=False`, `DJANGO_SECRET_KEY`,
`DJANGO_ALLOWED_HOSTS`, `DJANGO_CSRF_TRUSTED_ORIGINS`, `DATABASE_URL` or `DB_*`), then run
`migrate`, `collectstatic` and `gunicorn config.wsgi`. A `Procfile` is included for Heroku-style hosts.
