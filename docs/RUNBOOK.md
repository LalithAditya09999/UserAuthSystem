# Operations runbook

## Health

`GET /healthz/` returns `{"status": "ok", "checks": {"database": "ok", "cache": "ok"}}` (HTTP 200)
or HTTP 503 with the failing check. Render uses it as the health check.

Every response carries an `X-Request-ID`. Search the logs (JSON lines) and the audit log
(`/admin/accounts/auditevent/`) by that id to follow one request end to end.

## Backups and restore

**Render free PostgreSQL has no backups and is deleted after 30 days.** Before real users:

1. Upgrade the database to a paid plan: daily backups plus point-in-time recovery.
2. Or run your own nightly dump to private storage (never to a public repo or CI artifact):

   ```bash
   pg_dump --format=custom --no-owner "$DATABASE_URL" > userauth-$(date +%F).dump
   ```

3. **Test a restore** at least once a month into a scratch database:

   ```bash
   createdb userauth_restore_test
   pg_restore --no-owner --dbname=userauth_restore_test userauth-YYYY-MM-DD.dump
   DATABASE_URL=postgres://.../userauth_restore_test python manage.py check
   ```

   A backup you have never restored is not a backup.

## A user is locked out

Lockouts expire after `LOGIN_LOCKOUT_MINUTES` (default 15). To unlock early:

```bash
python manage.py axes_reset_username <username>
```

or delete the entry under *Admin → Axes → Access attempts*.

## A secret leaked

| Secret | Action |
|---|---|
| `DJANGO_SECRET_KEY` | Generate a new one, set it in Render, redeploy. Every session, JWT and emailed link stops working; users log in again. |
| Database password | Rotate in Render (Database → Credentials); `DATABASE_URL` updates automatically. |
| SMTP password | Rotate at the provider, update `EMAIL_HOST_PASSWORD`. |

Then check the audit log for unusual `login_succeeded`, `password_reset` and `user_updated` events.

## Connected apps ("Sign in with…")

| Situation | Action |
|---|---|
| An app's client secret leaked | `/manage/apps/` → app → *New client secret*, then update the app. |
| An app misbehaves | Untick *Sign-in switched on*: its tokens stop working at once. |
| Yearly, or after changing `FIELD_ENCRYPTION_KEY` | `python manage.py rotate_oidc_key` |
| The ID-token signing key leaked | `python manage.py rotate_oidc_key --compromised` |

Changing `PUBLIC_BASE_URL` changes the issuer: every connected app must be given the new address.
Expired tokens are removed by `python manage.py cleartokens` (run daily, next to `prune_audit_log`).

## Suspicious activity

Admin → Audit events: filter by `login_failed` / `locked_out`, search by IP or username.
To end every session of one user: set a new password for them (or deactivate them) from `/manage/`;
both revoke all of their refresh tokens.

## Data retention

Audit events are kept for a year. Run daily (Render cron job or any scheduler):

```bash
python manage.py prune_audit_log --days 365
```

## Updating dependencies

Dependabot opens weekly PRs; CI runs `pip-audit` on every push. To update by hand:

```bash
pip-compile --generate-hashes --strip-extras --allow-unsafe --upgrade requirements.in
pip-compile --generate-hashes --strip-extras --allow-unsafe requirements-dev.in
pip install --require-hashes -r requirements-dev.txt
python manage.py test
```
