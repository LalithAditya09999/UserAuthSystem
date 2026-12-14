"""Passkey tests. A real authenticator can't run in CI, so the WebAuthn cryptographic check
(verify_*_response, from the py_webauthn library) is replaced with a stub; everything around it —
challenge handling, single use, ownership, sign counter, 2FA interplay, feature flag, CSRF — is real."""

from types import SimpleNamespace
from unittest import mock

from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.test import Client, TestCase
from django.urls import reverse
from rest_framework.test import APITestCase

from accounts.models import AuditEvent
from features.tests import set_features
from mfa.tests import enable_totp

from .models import Passkey

User = get_user_model()
PASSWORD = "Str0ng-Passw0rd!"
CRED_ID = "Y3JlZC0x"


def fake_registration(**kwargs):
    return SimpleNamespace(
        credential_id=b"cred-1", credential_public_key=b"pk", sign_count=0, credential_backed_up=True
    )


def fake_authentication(sign_count=5):
    return lambda **kwargs: SimpleNamespace(new_sign_count=sign_count, credential_backed_up=True)


class PasskeyApiTests(APITestCase):
    def setUp(self):
        cache.clear()
        set_features(passkeys=True, totp=True)
        self.user = User.objects.create_user("alice", "alice@example.com", PASSWORD, email_verified=True)

    def register(self):
        self.client.force_authenticate(self.user)
        options = self.client.post(reverse("api-passkey-register-options")).data
        with mock.patch("passkeys.services.verify_registration_response", fake_registration):
            response = self.client.post(reverse("api-passkey-register"), {
                "credential": {"id": CRED_ID, "response": {"transports": ["internal", "bogus"]}},
                "token": options["token"], "name": "Laptop",
            }, format="json")
        self.client.force_authenticate(None)
        return options, response

    def login(self, token=None, credential_id=CRED_ID, sign_count=5):
        token = token or self.client.post(reverse("api-passkey-login-options")).data["token"]
        with mock.patch("passkeys.services.verify_authentication_response", fake_authentication(sign_count)):
            return self.client.post(reverse("api-passkey-login"), {
                "credential": {"id": credential_id}, "token": token,
            }, format="json")

    def test_registration_options_demand_discoverable_verified_credentials(self):
        options, response = self.register()
        selection = options["options"]["authenticatorSelection"]
        self.assertEqual(selection["residentKey"], "required")
        self.assertEqual(selection["userVerification"], "required")
        self.assertEqual(response.status_code, 201)
        passkey = Passkey.objects.get()
        self.assertEqual((passkey.name, passkey.transports, passkey.backed_up), ("Laptop", ["internal"], True))
        self.assertTrue(AuditEvent.objects.filter(action=AuditEvent.Action.PASSKEY_ADDED).exists())

    def test_existing_passkeys_are_excluded_from_new_registrations(self):
        self.register()
        self.client.force_authenticate(self.user)
        options = self.client.post(reverse("api-passkey-register-options")).data["options"]
        self.assertEqual([c["id"] for c in options["excludeCredentials"]], [CRED_ID])

    def test_registration_challenge_is_single_use(self):
        options, _ = self.register()
        self.client.force_authenticate(self.user)
        with mock.patch("passkeys.services.verify_registration_response", fake_registration):
            again = self.client.post(reverse("api-passkey-register"), {
                "credential": {"id": "other"}, "token": options["token"],
            }, format="json")
        self.assertEqual(again.status_code, 400)

    def test_login_skips_2fa_and_updates_counter(self):
        self.register()
        enable_totp(self.user)
        response = self.login(sign_count=7)
        self.assertEqual(response.status_code, 200, response.data)
        self.assertIn("access", response.data)
        self.assertNotIn("mfa_required", response.data)
        self.assertEqual(Passkey.objects.get().sign_count, 7)
        event = AuditEvent.objects.filter(action=AuditEvent.Action.LOGIN_SUCCEEDED).first()
        self.assertEqual(event.metadata["method"], "passkey")

    def test_login_challenge_is_single_use(self):
        self.register()
        token = self.client.post(reverse("api-passkey-login-options")).data["token"]
        self.assertEqual(self.login(token=token).status_code, 200)
        self.assertEqual(self.login(token=token).status_code, 400)

    def test_registration_token_cannot_be_used_to_log_in(self):
        options, _ = self.register()
        self.assertEqual(self.login(token=options["token"]).status_code, 400)

    def test_unknown_credential_and_disabled_user(self):
        self.register()
        self.assertEqual(self.login(credential_id="unknown").status_code, 400)
        self.user.is_active = False
        self.user.save()
        self.assertEqual(self.login().status_code, 400)

    def test_users_only_see_and_delete_their_own_passkeys(self):
        self.register()
        mallory = User.objects.create_user("mallory", "m@example.com", PASSWORD)
        self.client.force_authenticate(mallory)
        self.assertEqual(self.client.get(reverse("api-passkeys")).data, [])
        passkey = Passkey.objects.get()
        self.assertEqual(self.client.delete(reverse("api-passkey-delete", args=[passkey.pk])).status_code, 404)
        self.assertTrue(Passkey.objects.exists())

    def test_feature_off_is_404(self):
        set_features(passkeys=False)
        self.assertEqual(self.client.post(reverse("api-passkey-login-options")).status_code, 404)


class PasskeyWebTests(TestCase):
    def setUp(self):
        set_features(passkeys=True)
        self.user = User.objects.create_user("alice", "alice@example.com", PASSWORD, email_verified=True)
        Passkey.objects.create(user=self.user, credential_id=CRED_ID, public_key=b"pk")

    def test_browser_login_endpoints_require_csrf(self):
        client = Client(enforce_csrf_checks=True)
        self.assertEqual(client.post(reverse("passkeys:login_options")).status_code, 403)

    def test_browser_login_creates_a_session(self):
        token = self.client.post(reverse("passkeys:login_options")).json()["token"]
        with mock.patch("passkeys.services.verify_authentication_response", fake_authentication()):
            response = self.client.post(
                reverse("passkeys:login"),
                data={"credential": {"id": CRED_ID}, "token": token, "next": "https://evil.example/"},
                content_type="application/json",
            )
        self.assertEqual(response.json(), {"redirect": reverse("home")})
        self.assertEqual(self.client.get(reverse("profile")).status_code, 200)

    def test_manage_page_lists_passkeys(self):
        self.client.force_login(self.user)
        self.assertContains(self.client.get(reverse("passkeys:manage")), "Add a passkey")
