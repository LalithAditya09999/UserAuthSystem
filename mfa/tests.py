import pyotp
from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone
from rest_framework.test import APITestCase

from accounts.models import AuditEvent
from features.tests import set_features

from . import services
from .models import BackupCode, TOTPDevice

User = get_user_model()
PASSWORD = "Str0ng-Passw0rd!"


def enable_totp(user):
    """Set up 2FA directly; returns (pyotp.TOTP, backup codes)."""
    secret = services.new_secret()
    totp = pyotp.TOTP(secret)
    codes = services.confirm_setup(None, user, secret, totp.now())
    # confirm_setup consumed the current step; tests need a fresh one.
    TOTPDevice.objects.filter(user=user).update(last_used_step=0)
    return totp, codes


class SetupApiTests(APITestCase):
    def setUp(self):
        cache.clear()
        set_features(totp=True)
        self.user = User.objects.create_user("alice", "alice@example.com", PASSWORD, email_verified=True)
        self.client.force_authenticate(self.user)

    def test_setup_and_confirm(self):
        setup = self.client.post(reverse("api-2fa-setup"))
        self.assertEqual(setup.status_code, 200)
        self.assertTrue(setup.data["otpauth_uri"].startswith("otpauth://totp/"))
        self.assertTrue(setup.data["qr_svg"].startswith("data:image/svg+xml"))
        wrong = self.client.post(reverse("api-2fa-confirm"), {
            "setup_token": setup.data["setup_token"], "code": "000000",
        }, format="json")
        self.assertEqual(wrong.status_code, 400)
        confirm = self.client.post(reverse("api-2fa-confirm"), {
            "setup_token": setup.data["setup_token"], "code": pyotp.TOTP(setup.data["secret"]).now(),
        }, format="json")
        self.assertEqual(confirm.status_code, 200)
        self.assertEqual(len(confirm.data["backup_codes"]), 10)
        self.assertTrue(self.client.get(reverse("api-2fa-status")).data["enabled"])
        self.assertTrue(AuditEvent.objects.filter(action=AuditEvent.Action.MFA_ENABLED, target=self.user).exists())

    def test_setup_token_is_bound_to_the_user(self):
        setup = self.client.post(reverse("api-2fa-setup"))
        other = User.objects.create_user("mallory", "m@example.com", PASSWORD)
        self.client.force_authenticate(other)
        response = self.client.post(reverse("api-2fa-confirm"), {
            "setup_token": setup.data["setup_token"], "code": pyotp.TOTP(setup.data["secret"]).now(),
        }, format="json")
        self.assertEqual(response.status_code, 400)

    def test_secret_is_encrypted_at_rest(self):
        totp, _ = enable_totp(self.user)
        stored = TOTPDevice.objects.get(user=self.user).secret_encrypted
        self.assertNotIn(totp.secret, stored)

    def test_backup_codes_are_hashed(self):
        _, codes = enable_totp(self.user)
        hashes = set(BackupCode.objects.filter(user=self.user).values_list("code_hash", flat=True))
        self.assertTrue(all(code not in hashes for code in codes))

    def test_disable_needs_password_and_code(self):
        totp, _ = enable_totp(self.user)
        def disable(password, code):
            return self.client.post(reverse("api-2fa-disable"), {"password": password, "code": code}, format="json")

        self.assertEqual(disable("wrong", totp.now()).status_code, 400)
        self.assertEqual(disable(PASSWORD, "000000").status_code, 400)
        self.assertEqual(disable(PASSWORD, totp.now()).status_code, 200)
        self.assertFalse(services.has_totp(self.user))


class LoginChallengeApiTests(APITestCase):
    def setUp(self):
        cache.clear()
        set_features(totp=True)
        self.user = User.objects.create_user("alice", "alice@example.com", PASSWORD, email_verified=True)
        self.totp, self.backup_codes = enable_totp(self.user)

    def login(self):
        return self.client.post(reverse("api-login"), {"username": "alice", "password": PASSWORD}, format="json")

    def verify(self, token, code):
        return self.client.post(reverse("api-2fa-verify"), {"mfa_token": token, "code": code}, format="json")

    def test_password_alone_gives_a_challenge_not_tokens(self):
        response = self.login()
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.data["mfa_required"])
        self.assertNotIn("access", response.data)

    def test_correct_code_gives_tokens_and_is_audited_as_mfa(self):
        token = self.login().data["mfa_token"]
        response = self.verify(token, self.totp.now())
        self.assertEqual(response.status_code, 200, response.data)
        self.assertIn("access", response.data)
        event = AuditEvent.objects.filter(action=AuditEvent.Action.LOGIN_SUCCEEDED, target=self.user).first()
        self.assertTrue(event.metadata["mfa"])
        self.assertEqual(event.metadata["method"], "password")

    def test_code_cannot_be_replayed(self):
        code = self.totp.now()
        self.assertEqual(self.verify(self.login().data["mfa_token"], code).status_code, 200)
        self.assertEqual(self.verify(self.login().data["mfa_token"], code).status_code, 400)

    def test_challenge_token_is_single_use(self):
        token = self.login().data["mfa_token"]
        self.assertEqual(self.verify(token, self.totp.now()).status_code, 200)
        self.assertEqual(self.verify(token, self.backup_codes[0]).status_code, 400)

    def test_five_wrong_codes_kill_the_challenge(self):
        token = self.login().data["mfa_token"]
        for _ in range(5):
            self.assertEqual(self.verify(token, "000000").status_code, 400)
        self.assertEqual(self.verify(token, self.totp.now()).status_code, 400)

    def test_backup_code_works_once(self):
        backup = self.backup_codes[0]
        self.assertEqual(self.verify(self.login().data["mfa_token"], backup.lower()).status_code, 200)
        self.assertEqual(self.verify(self.login().data["mfa_token"], backup).status_code, 400)
        self.assertEqual(services.remaining_backup_codes(self.user), 9)

    def test_tampered_token_is_rejected(self):
        token = self.login().data["mfa_token"]
        self.assertEqual(self.verify(token[:-2] + "xx", self.totp.now()).status_code, 400)

    def test_owner_switching_2fa_off_skips_the_challenge(self):
        set_features(totp=False)
        self.assertIn("access", self.login().data)


class LoginChallengeWebTests(TestCase):
    def setUp(self):
        cache.clear()
        set_features(totp=True)
        self.user = User.objects.create_user("alice", "alice@example.com", PASSWORD, email_verified=True)
        self.totp, _ = enable_totp(self.user)

    def test_password_then_code(self):
        response = self.client.post(reverse("login"), {"username": "alice", "password": PASSWORD, "next": "/profile/"})
        self.assertRedirects(response, reverse("mfa_challenge"))
        # Not logged in yet.
        self.assertEqual(self.client.get(reverse("profile")).status_code, 302)
        response = self.client.post(reverse("mfa_challenge"), {"code": self.totp.now()})
        self.assertRedirects(response, "/profile/", fetch_redirect_response=False)
        self.assertEqual(self.client.get(reverse("profile")).status_code, 200)

    def test_open_redirect_is_blocked(self):
        self.client.post(reverse("login"), {"username": "alice", "password": PASSWORD, "next": "https://evil.example/"})
        response = self.client.post(reverse("mfa_challenge"), {"code": self.totp.now()})
        self.assertRedirects(response, reverse("home"), fetch_redirect_response=False)

    def test_challenge_without_login_redirects(self):
        self.assertRedirects(self.client.get(reverse("mfa_challenge")), reverse("login"))

    def test_setup_page_shows_qr_and_enables(self):
        other = User.objects.create_user("bob", "bob@example.com", PASSWORD)
        self.client.force_login(other)
        page = self.client.get(reverse("mfa:manage"))
        self.assertContains(page, "data:image/svg+xml")
        secret = self.client.session["mfa_setup_secret"]
        done = self.client.post(reverse("mfa:manage"), {"code": pyotp.TOTP(secret).now()})
        self.assertContains(done, "They won't be shown again")
        self.assertTrue(services.has_totp(other))


class StaffPolicyTests(APITestCase):
    def setUp(self):
        set_features(totp=True, totp_required_for_staff=True)
        self.staff = User.objects.create_user("staff", "staff@example.com", PASSWORD, is_staff=True)

    def test_staff_without_2fa_are_sent_to_setup(self):
        self.client.force_login(self.staff)
        self.assertRedirects(self.client.get(reverse("users:manage")), reverse("mfa:manage"))
        self.client.force_authenticate(self.staff)
        self.assertEqual(self.client.get(reverse("user-list")).status_code, 403)

    def test_staff_with_2fa_get_in(self):
        enable_totp(self.staff)
        self.client.force_login(self.staff)
        self.assertEqual(self.client.get(reverse("users:manage")).status_code, 200)

    def test_device_timestamps(self):
        totp, _ = enable_totp(self.staff)
        self.assertTrue(services.verify(None, self.staff, totp.now()))
        self.assertLessEqual(TOTPDevice.objects.get(user=self.staff).last_used_at, timezone.now())
