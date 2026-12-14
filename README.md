# User Registration & Authentication System

![CI](https://github.com/LalithAditya09999/UserAuthSystem/actions/workflows/ci.yml/badge.svg)

Django + Django REST Framework + PostgreSQL. A full user lifecycle: registration with email
verification, JWT login, password reset, profile management, soft deletes and staff administration.

## Features

- **Custom user model** — UUID primary keys, gender, validated phone number (stored as text).
- **Password hashing** (PBKDF2 via Django) and Django's password-strength validators.
- **Email verification** — new accounts stay inactive until the emailed link is used; links are signed, single-use and expire after 24h.
- **Password reset** by email (web + API); a reset logs the user out of every API session.
- **JWT auth** (SimpleJWT) with refresh-token rotation and blacklisting on logout.
- **Soft deletes** (`django-safedelete`) — deleted users are hidden, can't log in, and can be restored.
- **No account enumeration** — reset / resend endpoints answer the same for known and unknown emails.
- **CSRF protection** on every HTML form; destructive actions are POST-only.
- **Brute-force lockout** (django-axes): 5 failed logins per username+IP locks for 15 minutes � web, admin and API.
- **Rate limits** on login, registration, password reset and verification emails (per IP and per email address),
  backed by a shared cache so they hold across workers; `X-Forwarded-For` is trusted only for known proxies.
- **Session revocation** � password change/reset, deactivation and deletion log the user out of every device.
- **Audit log** � append-only record of logins, failures, lockouts, password and admin changes (IP + request id).
- **Least privilege** � only superusers can manage superusers or grant staff access.
- **Strict Content Security Policy** (no inline scripts), HSTS, secure cookies and other security headers.
- **Database-enforced** case-insensitive unique email and username.
- **Operations** � `/healthz/`, JSON logs with request ids, optional Sentry error tracking.
- **Supply chain** � hash-pinned lockfile, `pip-audit` in CI, Dependabot.
- **OpenAPI docs** — Swagger UI at `/api/docs/`, ReDoc at `/api/redoc/`.
- **CI** — lint, migration check, deploy checklist, schema validation and tests against PostgreSQL on every push.

## REST API

Interactive docs: **`/api/docs/`** (log in via `/api/auth/login/`, click *Authorize*, paste the `access` token).

| Method | Endpoint | Who | Purpose |
|---|---|---|---|
| POST | `/api/auth/register/` | anyone | Create account (inactive) + send verification email |
| POST | `/api/auth/verify-email/` | anyone | `uid` + `token` from the email → activate account |
| POST | `/api/auth/verify-email/resend/` | anyone | Send a new verification link |
| POST | `/api/auth/login/` | anyone | `username` + `password` → `access` + `refresh` |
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
**Note:** Render's free PostgreSQL has no backups and expires after 30 days � use a paid database
before real users (see the runbook). Optional: set `SENTRY_DSN` for error alerts.

For other hosts: set the variables from `.env.example` (`DJANGO_DEBUG=False`, `DJANGO_SECRET_KEY`,
`DJANGO_ALLOWED_HOSTS`, `DJANGO_CSRF_TRUSTED_ORIGINS`, `DATABASE_URL` or `DB_*`), then run
`migrate`, `collectstatic` and `gunicorn config.wsgi`. A `Procfile` is included for Heroku-style hosts.
