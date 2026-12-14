import time
from types import SimpleNamespace
from unittest import mock
from urllib.parse import parse_qs, urlparse

import jwt
from cryptography.hazmat.primitives.asymmetric import rsa
from django.contrib.auth import get_user_model
from django.core.cache import cache
from django.test import TestCase, override_settings
from django.urls import reverse
from rest_framework.test import APITestCase

from accounts.models import AuditEvent
from features.tests import set_features

from . import google
from .models import SocialAccount

User = get_user_model()
CLIENT_ID = "test-client.apps.googleusercontent.com"
PRIVATE_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def id_token(key=PRIVATE_KEY, **overrides):
    now = int(time.time())
    claims = {
        "iss": "https://accounts.google.com", "aud": CLIENT_ID, "sub": "google-123",
        "email": "alice@gmail.com", "email_verified": True, "given_name": "Alice",
        "iat": now, "exp": now + 600, "nonce": "n-1",
    }
    claims.update(overrides)
    return jwt.encode(claims, key, algorithm="RS256")


def fake_jwks():
    """Stand-in for Google's published keys: always returns our test public key."""
    return SimpleNamespace(get_signing_key_from_jwt=lambda token: SimpleNamespace(key=PRIVATE_KEY.public_key()))


@override_settings(GOOGLE_CLIENT_ID=CLIENT_ID, GOOGLE_CLIENT_SECRET="secret")
@mock.patch("social.google._jwks_client", fake_jwks)
class VerifyIdTokenTests(TestCase):
    def test_valid_token(self):
        self.assertEqual(google.verify_id_token(id_token(), nonce="n-1")["sub"], "google-123")

    def test_rejections(self):
        bad_tokens = {
            "signed by another key": id_token(key=OTHER_KEY),
            "for another app": id_token(aud="someone-else"),
            "wrong issuer": id_token(iss="https://evil.example"),
            "expired": id_token(exp=int(time.time()) - 10),
        }
        for reason, token in bad_tokens.items():
            with self.subTest(reason), self.assertRaises(google.GoogleError):
                google.verify_id_token(token, nonce="n-1")

    def test_nonce_must_match(self):
        with self.assertRaises(google.GoogleError):
            google.verify_id_token(id_token(nonce="other"), nonce="n-1")


@override_settings(GOOGLE_CLIENT_ID=CLIENT_ID, GOOGLE_CLIENT_SECRET="secret")
@mock.patch("social.google._jwks_client", fake_jwks)
class GoogleApiTests(APITestCase):
    def setUp(self):
        cache.clear()
        set_features(google=True)

    def login(self, token):
        return self.client.post(reverse("api-google-login"), {"id_token": token}, format="json")

    def test_new_user_is_created_verified_without_password(self):
        response = self.login(id_token())
        self.assertEqual(response.status_code, 200, response.data)
        self.assertIn("access", response.data)
        user = User.objects.get(email="alice@gmail.com")
        self.assertTrue(user.email_verified)
        self.assertFalse(user.has_usable_password())
        self.assertEqual(user.username, "alice")
        self.assertTrue(SocialAccount.objects.filter(user=user, uid="google-123").exists())
        event = AuditEvent.objects.filter(action=AuditEvent.Action.LOGIN_SUCCEEDED, target=user).first()
        self.assertEqual(event.metadata["method"], "google")

    def test_second_login_uses_the_link(self):
        self.login(id_token())
        self.assertEqual(self.login(id_token(email="changed@gmail.com")).status_code, 200)
        self.assertEqual(User.objects.count(), 1)

    def test_links_to_existing_verified_account(self):
        existing = User.objects.create_user("alice", "alice@gmail.com", "Str0ng-Passw0rd!", email_verified=True)
        self.assertEqual(self.login(id_token()).status_code, 200)
        self.assertEqual(SocialAccount.objects.get().user, existing)

    def test_does_not_link_to_unverified_account(self):
        User.objects.create_user("squatter", "alice@gmail.com", "Str0ng-Passw0rd!", is_active=False)
        self.assertEqual(self.login(id_token()).status_code, 400)
        self.assertFalse(SocialAccount.objects.exists())

    def test_unverified_google_email_is_refused(self):
        self.assertEqual(self.login(id_token(email_verified=False)).status_code, 400)

    def test_registration_off_means_no_new_accounts(self):
        set_features(registration=False)
        self.assertEqual(self.login(id_token()).status_code, 400)
        self.assertFalse(User.objects.exists())

    def test_feature_off_or_unconfigured_is_404(self):
        set_features(google=False)
        self.assertEqual(self.login(id_token()).status_code, 404)
        set_features(google=True)
        with override_settings(GOOGLE_CLIENT_ID=""):
            self.assertEqual(self.login(id_token()).status_code, 404)


@override_settings(GOOGLE_CLIENT_ID=CLIENT_ID, GOOGLE_CLIENT_SECRET="secret")
@mock.patch("social.google._jwks_client", fake_jwks)
class GoogleWebFlowTests(TestCase):
    def setUp(self):
        set_features(google=True)

    def start(self):
        response = self.client.get(reverse("social:google_start"))
        self.assertEqual(response.status_code, 302)
        return parse_qs(urlparse(response["Location"]).query)

    def test_redirect_uses_state_nonce_and_pkce(self):
        params = self.start()
        self.assertEqual(params["client_id"], [CLIENT_ID])
        self.assertEqual(params["code_challenge_method"], ["S256"])
        self.assertTrue(params["state"][0] and params["nonce"][0] and params["code_challenge"][0])

    def test_callback_with_wrong_state_is_refused(self):
        self.start()
        response = self.client.get(reverse("social:google_callback"), {"state": "forged", "code": "abc"})
        self.assertRedirects(response, reverse("login"))
        self.assertFalse(User.objects.exists())

    def test_full_flow_logs_in(self):
        params = self.start()
        token = id_token(nonce=params["nonce"][0])
        with mock.patch("social.google.exchange_code", return_value=token) as exchange:
            response = self.client.get(reverse("social:google_callback"), {"state": params["state"][0], "code": "abc"})
        self.assertRedirects(response, reverse("home"), fetch_redirect_response=False)
        self.assertEqual(exchange.call_args.args[0], "abc")
        self.assertEqual(self.client.get(reverse("profile")).status_code, 200)

    def test_replayed_token_with_other_nonce_is_refused(self):
        params = self.start()
        with mock.patch("social.google.exchange_code", return_value=id_token(nonce="stolen")):
            response = self.client.get(reverse("social:google_callback"), {"state": params["state"][0], "code": "abc"})
        self.assertRedirects(response, reverse("login"))
