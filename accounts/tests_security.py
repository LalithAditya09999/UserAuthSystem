"""Evidence for the security hardening: one or more tests per gap.

1 brute force / lockout   2 trusted client IP + shared throttling   3 case-insensitive uniqueness
4 CSP + security headers   5 health check, request ids, JSON logs   8 session revocation + audit log
plus staff privilege boundaries.
"""

import json
import logging
import re
from io import StringIO
from pathlib import Path

from django.conf import settings
from django.contrib.auth import get_user_model
from django.core import mail
from django.core.cache import cache
from django.core.management import call_command
from django.db import IntegrityError, transaction
from django.test import RequestFactory, TestCase, override_settings
from django.urls import reverse
from rest_framework.test import APITestCase

from accounts.models import AuditEvent
from accounts.security import client_ip
from config.logging import JSONFormatter

User = get_user_model()
PASSWORD = "Str0ng-Passw0rd!"
NEW_PASSWORD = "An0ther-Str0ng!"
A = AuditEvent.Action


def make_user(username="alice", email=None, **extra):
    extra.setdefault("email_verified", True)
    return User.objects.create_user(username, email or f"{username}@example.com", PASSWORD, **extra)


def actions_for(user):
    return list(AuditEvent.objects.filter(target=user).values_list("action", flat=True))


# ---------------------------------------------------------------------------
# Gap 1: brute-force protection
# ---------------------------------------------------------------------------

class WebLockoutTests(TestCase):
    def setUp(self):
        cache.clear()
        self.user = make_user()

    def fail_logins(self, url, times, **extra):
        for _ in range(times):
            self.client.post(url, {"username": "alice", "password": "wrong"}, **extra)

    def test_web_login_locks_after_five_failures_even_with_correct_password(self):
        self.fail_logins(reverse("login"), settings.AXES_FAILURE_LIMIT)
        response = self.client.post(reverse("login"), {"username": "alice", "password": PASSWORD})
        self.assertEqual(response.status_code, 429)
        self.assertContains(response, "Too many failed logins", status_code=429)
        self.assertIn(A.LOCKED_OUT, actions_for(self.user))
        self.assertGreaterEqual(actions_for(self.user).count(A.LOGIN_FAILED), settings.AXES_FAILURE_LIMIT)

    def test_admin_login_is_protected_too(self):
        self.fail_logins(reverse("admin:login"), settings.AXES_FAILURE_LIMIT)
        response = self.client.post(reverse("admin:login"), {"username": "alice", "password": PASSWORD})
        self.assertEqual(response.status_code, 429)

    def test_lockout_is_per_username_and_ip_so_victims_elsewhere_can_still_log_in(self):
        self.fail_logins(reverse("login"), settings.AXES_FAILURE_LIMIT, REMOTE_ADDR="203.0.113.9")
        response = self.client.post(
            reverse("login"), {"username": "alice", "password": PASSWORD}, REMOTE_ADDR="198.51.100.7"
        )
        self.assertEqual(response.status_code, 302)

    def test_spoofed_x_forwarded_for_does_not_reset_the_lockout(self):
        for i in range(settings.AXES_FAILURE_LIMIT):
            self.client.post(
                reverse("login"), {"username": "alice", "password": "wrong"}, HTTP_X_FORWARDED_FOR=f"10.0.0.{i}"
            )
        response = self.client.post(
            reverse("login"), {"username": "alice", "password": PASSWORD}, HTTP_X_FORWARDED_FOR="10.9.9.9"
        )
        self.assertEqual(response.status_code, 429)

    def test_password_reset_page_is_rate_limited_per_ip(self):
        for _ in range(10):
            self.client.post(reverse("password_reset"), {"email": "nobody@example.com"})
        response = self.client.post(reverse("password_reset"), {"email": "nobody@example.com"})
        self.assertEqual(response.status_code, 429)

    def test_reset_emails_are_capped_per_address_across_ips(self):
        for i in range(6):
            self.client.post(reverse("password_reset"), {"email": "alice@example.com"}, REMOTE_ADDR=f"192.0.2.{i}")
        self.assertEqual(len(mail.outbox), 3)

    def test_register_is_rate_limited_per_ip(self):
        for i in range(11):
            response = self.client.post(reverse("register"), {
                "username": f"spam{i}", "email": f"spam{i}@example.com", "gender": "U",
                "password1": PASSWORD, "password2": PASSWORD,
            })
        self.assertEqual(response.status_code, 429)


class ApiLockoutTests(APITestCase):
    def setUp(self):
        cache.clear()
        self.user = make_user()

    def login(self, password):
        return self.client.post(reverse("api-login"), {"username": "alice", "password": password}, format="json")

    def test_api_login_locks_and_does_not_leak_password_validity(self):
        for _ in range(settings.AXES_FAILURE_LIMIT):
            self.login("wrong")
        response = self.login(PASSWORD)
        self.assertEqual(response.status_code, 429)
        self.assertNotIn("access", response.data)

    def test_unverified_hint_is_not_given_while_locked(self):
        self.user.email_verified = False
        self.user.is_active = False
        self.user.save()
        for _ in range(settings.AXES_FAILURE_LIMIT):
            self.login("wrong")
        response = self.login(PASSWORD)
        self.assertEqual(response.status_code, 429)
        self.assertNotEqual(response.data.get("code"), "email_not_verified")

    def test_successful_login_resets_the_failure_count(self):
        for _ in range(settings.AXES_FAILURE_LIMIT - 1):
            self.login("wrong")
        self.assertEqual(self.login(PASSWORD).status_code, 200)
        for _ in range(settings.AXES_FAILURE_LIMIT - 1):
            self.login("wrong")
        self.assertEqual(self.login(PASSWORD).status_code, 200)


# ---------------------------------------------------------------------------
# Gap 2: trusted client IP
# ---------------------------------------------------------------------------

class ClientIpTests(TestCase):
    def ip(self, **meta):
        return client_ip(RequestFactory().get("/", **meta))

    @override_settings(TRUSTED_PROXY_COUNT=0)
    def test_without_proxies_x_forwarded_for_is_ignored(self):
        self.assertEqual(self.ip(REMOTE_ADDR="198.51.100.1", HTTP_X_FORWARDED_FOR="1.2.3.4"), "198.51.100.1")

    @override_settings(TRUSTED_PROXY_COUNT=1)
    def test_behind_one_proxy_the_attacker_supplied_left_part_is_ignored(self):
        # Client sent "X-Forwarded-For: 6.6.6.6"; our proxy appended the real address.
        ip = self.ip(REMOTE_ADDR="10.0.0.1", HTTP_X_FORWARDED_FOR="6.6.6.6, 203.0.113.50")
        self.assertEqual(ip, "203.0.113.50")

    @override_settings(TRUSTED_PROXY_COUNT=1)
    def test_garbage_header_gives_none(self):
        self.assertIsNone(self.ip(REMOTE_ADDR="10.0.0.1", HTTP_X_FORWARDED_FOR="not-an-ip"))

    def test_rate_limits_use_the_shared_cache(self):
        self.assertNotIn("locmem", settings.CACHES["default"]["BACKEND"])


# ---------------------------------------------------------------------------
# Gap 3: case-insensitive uniqueness, enforced by the database
# ---------------------------------------------------------------------------

class UniquenessTests(TestCase):
    def test_email_is_normalised_to_lowercase(self):
        self.assertEqual(make_user("bob", "Bob@Example.COM").email, "bob@example.com")

    def test_database_rejects_same_email_in_different_case(self):
        make_user("bob", "bob@example.com")
        user = User(username="bob2", email="placeholder@example.com")
        user.save()
        # Bypass save() normalisation to prove the database constraint itself holds.
        with self.assertRaises(IntegrityError), transaction.atomic():
            User.all_objects.filter(pk=user.pk).update(email="BOB@example.com")

    def test_database_rejects_same_username_in_different_case(self):
        make_user("bob")
        with self.assertRaises(IntegrityError), transaction.atomic():
            make_user("BOB", "other@example.com")

    def test_soft_deleted_user_still_holds_their_email(self):
        make_user("bob").delete()
        with self.assertRaises(IntegrityError), transaction.atomic():
            make_user("bob-new", "bob@example.com")


# ---------------------------------------------------------------------------
# Gap 4: Content Security Policy + headers
# ---------------------------------------------------------------------------

class SecurityHeaderTests(TestCase):
    def test_pages_send_a_strict_csp_and_other_headers(self):
        response = self.client.get(reverse("login"))
        csp = response["Content-Security-Policy"]
        script_src = re.search(r"script-src ([^;]+)", csp).group(1)
        self.assertEqual(script_src.strip(), "'self'")
        self.assertIn("frame-ancestors 'none'", csp)
        self.assertIn("object-src 'none'", csp)
        self.assertEqual(response["X-Frame-Options"], "DENY")
        self.assertEqual(response["X-Content-Type-Options"], "nosniff")
        self.assertEqual(response["Referrer-Policy"], "same-origin")
        self.assertIn("camera=()", response["Permissions-Policy"])

    def test_templates_contain_no_inline_scripts_or_handlers(self):
        offenders = []
        for path in Path(settings.BASE_DIR, "templates").rglob("*.html"):
            text = path.read_text(encoding="utf-8")
            if re.search(r"<script(?![^>]*\bsrc=)[^>]*>|\son[a-z]+\s*=|<style", text, re.IGNORECASE):
                offenders.append(path.name)
        self.assertEqual(offenders, [])

    def test_swagger_docs_still_load_under_csp(self):
        self.assertEqual(self.client.get(reverse("swagger-ui")).status_code, 200)


# ---------------------------------------------------------------------------
# Gap 5: health check, correlation ids, structured logs
# ---------------------------------------------------------------------------

class OperationsTests(TestCase):
    def test_health_check_reports_database_and_cache(self):
        response = self.client.get(reverse("healthz"))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json(), {"status": "ok", "checks": {"database": "ok", "cache": "ok"}})

    @override_settings(SECURE_SSL_REDIRECT=True)
    def test_health_check_is_exempt_from_https_redirect(self):
        self.assertEqual(self.client.get(reverse("healthz")).status_code, 200)
        self.assertEqual(self.client.get(reverse("login")).status_code, 301)

    def test_request_id_is_generated_or_propagated(self):
        generated = self.client.get(reverse("login"))["X-Request-ID"]
        self.assertRegex(generated, r"^[0-9a-f]{32}$")
        echoed = self.client.get(reverse("login"), HTTP_X_REQUEST_ID="abc-123-def")["X-Request-ID"]
        self.assertEqual(echoed, "abc-123-def")
        rejected = self.client.get(reverse("login"), HTTP_X_REQUEST_ID="<script>")["X-Request-ID"]
        self.assertNotEqual(rejected, "<script>")

    def test_json_log_lines(self):
        record = logging.LogRecord("app", logging.WARNING, __file__, 1, "hello %s", ("world",), None)
        record.request_id = "req-1"
        payload = json.loads(JSONFormatter().format(record))
        self.assertEqual(payload["message"], "hello world")
        self.assertEqual(payload["request_id"], "req-1")
        self.assertEqual(payload["level"], "WARNING")


# ---------------------------------------------------------------------------
# Gap 8: session revocation + audit log
# ---------------------------------------------------------------------------

class SessionRevocationTests(APITestCase):
    def setUp(self):
        cache.clear()
        self.user = make_user()

    def tokens(self):
        return self.client.post(
            reverse("api-login"), {"username": "alice", "password": PASSWORD}, format="json"
        ).data

    def refresh_works(self, refresh):
        return self.client.post(reverse("api-refresh"), {"refresh": refresh}, format="json").status_code == 200

    def test_api_password_change_logs_out_other_devices_but_returns_fresh_tokens(self):
        other_device = self.tokens()
        this_device = self.tokens()
        self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {this_device['access']}")
        response = self.client.post(
            reverse("api-change-password"), {"old_password": PASSWORD, "new_password": NEW_PASSWORD}, format="json"
        )
        self.assertEqual(response.status_code, 200)
        self.client.credentials()
        self.assertFalse(self.refresh_works(other_device["refresh"]))
        self.assertFalse(self.refresh_works(this_device["refresh"]))
        self.assertTrue(self.refresh_works(response.data["refresh"]))
        self.assertIsNotNone(User.objects.get(pk=self.user.pk).password_changed_at)
        self.assertIn(A.PASSWORD_CHANGED, actions_for(self.user))

    def test_web_password_change_revokes_api_sessions(self):
        api_tokens = self.tokens()
        self.client.force_login(self.user)
        response = self.client.post(reverse("password_change"), {
            "old_password": PASSWORD, "new_password1": NEW_PASSWORD, "new_password2": NEW_PASSWORD,
        })
        self.assertRedirects(response, reverse("profile"))
        self.assertFalse(self.refresh_works(api_tokens["refresh"]))

    def test_staff_deactivating_a_user_revokes_their_sessions(self):
        tokens = self.tokens()
        admin = make_user("admin", is_staff=True)
        self.client.force_authenticate(admin)
        self.client.patch(reverse("user-detail", args=[self.user.pk]), {"is_active": False}, format="json")
        self.client.force_authenticate(None)
        self.assertFalse(self.refresh_works(tokens["refresh"]))


class AuditLogTests(APITestCase):
    def setUp(self):
        cache.clear()

    def test_lifecycle_is_recorded_with_ip_and_request_id(self):
        self.client.post(reverse("api-register"), {
            "username": "carol", "email": "carol@example.com", "password": PASSWORD,
        }, format="json", REMOTE_ADDR="203.0.113.5")
        user = User.all_objects.get(username="carol")
        link = re.search(r"/verify-email/([^/\s]+)/([^/\s]+)/", mail.outbox[-1].body)
        self.client.post(reverse("api-verify-email"), {"uid": link[1], "token": link[2]}, format="json")
        self.client.post(reverse("api-login"), {"username": "carol", "password": "wrong"}, format="json")
        login = self.client.post(reverse("api-login"), {"username": "carol", "password": PASSWORD}, format="json")
        self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {login.data['access']}")
        self.client.delete(reverse("api-me"))

        self.assertEqual(
            list(reversed(actions_for(user))),
            [A.REGISTERED, A.EMAIL_VERIFIED, A.LOGIN_FAILED, A.LOGIN_SUCCEEDED, A.ACCOUNT_DELETED],
        )
        first = AuditEvent.objects.filter(target=user).order_by("created_at").first()
        self.assertEqual(first.ip_address, "203.0.113.5")
        self.assertRegex(first.request_id, r"^[0-9a-f]{32}$")

    def test_audit_metadata_never_contains_passwords(self):
        self.client.post(reverse("api-login"), {"username": "ghost", "password": "S3cret-Value!"}, format="json")
        dump = json.dumps(list(AuditEvent.objects.values("metadata", "user_agent")))
        self.assertNotIn("S3cret-Value!", dump)

    def test_audit_events_are_append_only(self):
        event = AuditEvent.objects.create(action=A.LOGIN_FAILED)
        with self.assertRaises(ValueError):
            event.save()
        with self.assertRaises(ValueError):
            event.delete()

    def test_prune_command_respects_retention(self):
        from datetime import timedelta

        from django.utils import timezone

        AuditEvent.objects.create(action=A.LOGIN_FAILED, created_at=timezone.now() - timedelta(days=400))
        AuditEvent.objects.create(action=A.LOGIN_FAILED)
        out = StringIO()
        call_command("prune_audit_log", "--days", "365", stdout=out)
        self.assertEqual(AuditEvent.objects.count(), 1)
        self.assertIn("Deleted 1", out.getvalue())


# ---------------------------------------------------------------------------
# Staff privilege boundaries
# ---------------------------------------------------------------------------

class StaffBoundaryTests(APITestCase):
    def setUp(self):
        self.root = User.objects.create_superuser("root", "root@example.com", PASSWORD)
        self.staff = make_user("staff", is_staff=True)
        self.member = make_user("member")

    def test_staff_cannot_modify_or_delete_a_superuser(self):
        self.client.force_authenticate(self.staff)
        url = reverse("user-detail", args=[self.root.pk])
        self.assertEqual(self.client.patch(url, {"password": "Hijack-Passw0rd!"}, format="json").status_code, 403)
        self.assertEqual(self.client.delete(url).status_code, 403)
        self.assertTrue(User.objects.get(pk=self.root.pk).check_password(PASSWORD))

    def test_staff_cannot_grant_staff_access(self):
        self.client.force_authenticate(self.staff)
        response = self.client.patch(reverse("user-detail", args=[self.member.pk]), {"is_staff": True}, format="json")
        self.assertEqual(response.status_code, 400)
        self.assertFalse(User.objects.get(pk=self.member.pk).is_staff)

    def test_superuser_can_grant_staff_access(self):
        self.client.force_authenticate(self.root)
        response = self.client.patch(reverse("user-detail", args=[self.member.pk]), {"is_staff": True}, format="json")
        self.assertEqual(response.status_code, 200)
        self.assertIn(A.USER_UPDATED, actions_for(self.member))

    def test_web_edit_of_superuser_by_staff_is_forbidden(self):
        self.client.force_login(self.staff)
        self.assertEqual(self.client.get(reverse("users:edit", args=[self.root.pk])).status_code, 403)
