from django.contrib.auth import get_user_model
from django.core import mail
from django.core.cache import cache
from django.test import TestCase, override_settings
from django.urls import reverse
from rest_framework.test import APITestCase

from accounts.models import AuditEvent
from tenants.context import platform_tenant

from .registry import clear_cache, for_tenant, is_enabled

User = get_user_model()
PASSWORD = "Str0ng-Passw0rd!"


def set_features(tenant=None, **flags):
    """Switch features on/off for a test (what the owner does on /manage/features/)."""
    tenant = tenant or platform_tenant()
    row = for_tenant(tenant)
    for name, value in flags.items():
        setattr(row, name, value)
    row.save()
    clear_cache(tenant)


class DefaultsTests(APITestCase):
    def test_defaults_keep_the_original_behaviour(self):
        response = self.client.get(reverse("api-features"))
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data, {
            "password_login": True, "magic_login": False, "passkeys": False, "google": False,
            "registration": True, "email_verification": True, "totp": False, "totp_required_for_staff": False,
        })

    def test_unknown_feature_name_is_a_programming_error(self):
        with self.assertRaises(KeyError):
            is_enabled("teleport")


class SwitchingOffTests(APITestCase):
    def setUp(self):
        cache.clear()
        User.objects.create_user("alice", "alice@example.com", PASSWORD, email_verified=True)

    def test_password_login_off_hides_form_and_blocks_both_endpoints(self):
        set_features(password_login=False, magic_login=True)
        api = self.client.post(reverse("api-login"), {"username": "alice", "password": PASSWORD}, format="json")
        self.assertEqual(api.status_code, 404)
        web = self.client.post(reverse("login"), {"username": "alice", "password": PASSWORD})
        self.assertEqual(web.status_code, 404)
        page = self.client.get(reverse("login"))
        self.assertNotContains(page, 'name="password"')
        self.assertContains(page, "Email me a sign-in code")

    def test_login_page_only_shows_enabled_methods(self):
        page = self.client.get(reverse("login"))
        self.assertContains(page, 'name="password"')
        self.assertNotContains(page, "Sign in with a passkey")
        self.assertNotContains(page, "Email me a sign-in code")
        self.assertNotContains(page, "Continue with Google")
        set_features(passkeys=True, magic_login=True)
        page = self.client.get(reverse("login"))
        self.assertContains(page, "Sign in with a passkey")
        self.assertContains(page, "Email me a sign-in code")

    def test_switched_off_modules_return_404(self):
        for url in [reverse("api-email-login"), reverse("api-passkey-login-options"), reverse("api-2fa-setup")]:
            self.assertEqual(self.client.post(url, {}, format="json").status_code, 404, url)
        for url in [reverse("magic_login:request"), reverse("mfa:manage"), reverse("passkeys:manage")]:
            self.assertEqual(self.client.get(url).status_code, 404, url)

    def test_registration_off_blocks_sign_up(self):
        set_features(registration=False)
        self.assertEqual(self.client.get(reverse("register")).status_code, 404)
        api = self.client.post(reverse("api-register"), {
            "username": "bob", "email": "bob@example.com", "password": PASSWORD,
        }, format="json")
        self.assertEqual(api.status_code, 404)

    def test_email_verification_off_activates_immediately(self):
        set_features(email_verification=False)
        response = self.client.post(reverse("api-register"), {
            "username": "bob", "email": "bob@example.com", "password": PASSWORD,
        }, format="json")
        self.assertEqual(response.status_code, 201)
        self.assertEqual(len(mail.outbox), 0)
        self.assertTrue(User.objects.get(username="bob").is_active)
        login = self.client.post(reverse("api-login"), {"username": "bob", "password": PASSWORD}, format="json")
        self.assertEqual(login.status_code, 200)


class ManagePageTests(TestCase):
    def setUp(self):
        self.root = User.objects.create_superuser("root", "root@example.com", PASSWORD)
        self.staff = User.objects.create_user("staff", "staff@example.com", PASSWORD, is_staff=True)

    def post(self, **flags):
        data = {name: "on" for name, value in {
            "password_login": True, "registration": True, "email_verification": True, **flags,
        }.items() if value}
        return self.client.post(reverse("manage_features"), data)

    def test_only_superusers_can_open_it(self):
        self.client.force_login(self.staff)
        self.assertEqual(self.client.get(reverse("manage_features")).status_code, 302)
        self.client.force_login(self.root)
        self.assertEqual(self.client.get(reverse("manage_features")).status_code, 200)

    def test_saving_takes_effect_immediately_and_is_audited(self):
        self.client.force_login(self.root)
        is_enabled("magic_login")  # warm the cache
        self.assertRedirects(self.post(magic_login=True, totp=True), reverse("manage_features"))
        self.assertTrue(is_enabled("magic_login"))
        self.assertTrue(is_enabled("totp"))
        event = AuditEvent.objects.get(action=AuditEvent.Action.FEATURES_CHANGED)
        self.assertEqual(event.actor, self.root)
        self.assertEqual(event.metadata["changes"], {"magic_login": True, "totp": True})

    def test_cannot_switch_off_every_recovery_method(self):
        self.client.force_login(self.root)
        response = self.post(password_login=False, passkeys=True)
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, "so users can always recover access")
        self.assertTrue(is_enabled("password_login"))

    def test_staff_2fa_requirement_needs_2fa_on(self):
        self.client.force_login(self.root)
        self.assertContains(self.post(totp_required_for_staff=True), "Turn on authenticator-app 2FA first")

    def test_google_needs_credentials(self):
        self.client.force_login(self.root)
        self.assertContains(self.post(google=True), "GOOGLE_CLIENT_ID")
        with override_settings(GOOGLE_CLIENT_ID="client-id", GOOGLE_CLIENT_SECRET="secret"):
            self.assertEqual(self.post(google=True).status_code, 302)
            self.assertTrue(is_enabled("google"))
