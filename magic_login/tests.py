import re
from datetime import timedelta

from django.contrib.auth import get_user_model
from django.core import mail
from django.core.cache import cache
from django.test import TestCase
from django.urls import reverse
from django.utils import timezone
from rest_framework.test import APITestCase

from features.tests import set_features

from .models import EmailLoginCode

User = get_user_model()
PASSWORD = "Str0ng-Passw0rd!"
CODE = re.compile(r"Your sign-in code is: (\d{6})")
LINK = re.compile(r"/login/email/([^/\s]+)/")


def last_code():
    return CODE.search(mail.outbox[-1].body).group(1)


def last_link_token():
    return LINK.search(mail.outbox[-1].body).group(1)


class EmailSignInApiTests(APITestCase):
    def setUp(self):
        cache.clear()
        set_features(magic_login=True)
        self.user = User.objects.create_user("alice", "alice@example.com", PASSWORD, email_verified=True)

    def request_code(self, email="alice@example.com"):
        return self.client.post(reverse("api-email-login"), {"email": email}, format="json")

    def verify(self, **data):
        return self.client.post(reverse("api-email-login-verify"), data, format="json")

    def test_code_signs_in_once(self):
        self.request_code("ALICE@example.com")
        self.assertEqual(len(mail.outbox), 1)
        code = last_code()
        response = self.verify(email="alice@example.com", code=code)
        self.assertEqual(response.status_code, 200, response.data)
        self.assertIn("access", response.data)
        self.assertEqual(self.verify(email="alice@example.com", code=code).status_code, 400)

    def test_link_token_signs_in_once(self):
        self.request_code()
        token = last_link_token()
        self.assertEqual(self.verify(token=token).status_code, 200)
        self.assertEqual(self.verify(token=token).status_code, 400)

    def test_unknown_email_gets_same_answer_and_no_email(self):
        known = self.request_code()
        unknown = self.request_code("nobody@example.com")
        self.assertEqual(known.data, unknown.data)
        self.assertEqual(len(mail.outbox), 1)

    def test_code_is_only_stored_hashed(self):
        self.request_code()
        code = last_code()
        stored = EmailLoginCode.objects.get(user=self.user)
        self.assertNotIn(code, stored.code_hash)
        self.assertEqual(len(stored.code_hash), 64)

    def test_five_wrong_guesses_burn_the_code(self):
        self.request_code()
        code = last_code()
        wrong = "000000" if code != "000000" else "111111"
        for _ in range(5):
            self.assertEqual(self.verify(email="alice@example.com", code=wrong).status_code, 400)
        self.assertEqual(self.verify(email="alice@example.com", code=code).status_code, 400)

    def test_a_new_request_invalidates_the_previous_code(self):
        self.request_code()
        first = last_code()
        self.request_code()
        second = last_code()
        if first != second:
            self.assertEqual(self.verify(email="alice@example.com", code=first).status_code, 400)
        self.assertEqual(self.verify(email="alice@example.com", code=second).status_code, 200)

    def test_expired_code_fails(self):
        self.request_code()
        code = last_code()
        EmailLoginCode.objects.update(expires_at=timezone.now() - timedelta(seconds=1))
        self.assertEqual(self.verify(email="alice@example.com", code=code).status_code, 400)

    def test_emails_per_address_are_capped(self):
        for _ in range(5):
            self.request_code()
        self.assertEqual(len(mail.outbox), 3)

    def test_unverified_signup_becomes_verified(self):
        pending = User.objects.create_user("bob", "bob@example.com", PASSWORD, is_active=False)
        self.request_code("bob@example.com")
        self.assertEqual(self.verify(email="bob@example.com", code=last_code()).status_code, 200)
        pending.refresh_from_db()
        self.assertTrue(pending.email_verified)
        self.assertTrue(pending.is_active)

    def test_admin_deactivated_account_cannot_sign_in(self):
        self.user.is_active = False
        self.user.save()
        self.request_code()
        self.assertEqual(len(mail.outbox), 0)


class EmailSignInWebTests(TestCase):
    def setUp(self):
        cache.clear()
        set_features(magic_login=True)
        User.objects.create_user("alice", "alice@example.com", PASSWORD, email_verified=True)

    def test_code_flow(self):
        page = self.client.post(reverse("magic_login:request"), {"email": "alice@example.com"})
        self.assertContains(page, "Check your email")
        response = self.client.post(
            reverse("magic_login:verify_code"), {"email": "alice@example.com", "code": last_code()}
        )
        self.assertRedirects(response, reverse("home"), fetch_redirect_response=False)
        self.assertEqual(self.client.get(reverse("profile")).status_code, 200)

    def test_opening_the_link_does_not_consume_it(self):
        self.client.post(reverse("magic_login:request"), {"email": "alice@example.com"})
        url = reverse("magic_login:confirm", args=[last_link_token()])
        # An email scanner "clicks" the link (GET): nothing happens.
        self.assertContains(self.client.get(url), "Sign me in")
        self.assertContains(self.client.get(url), "Sign me in")
        # The person presses the button (POST): signed in.
        self.assertRedirects(self.client.post(url), reverse("home"), fetch_redirect_response=False)
        # The link is now used up.
        self.client.post(reverse("logout"))
        self.assertRedirects(self.client.post(url), reverse("magic_login:request"))
