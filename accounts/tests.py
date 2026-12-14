import re
import uuid

from django.contrib.auth import authenticate, get_user_model
from django.core import mail
from django.core.cache import cache
from django.test import RequestFactory, TestCase
from django.urls import reverse
from rest_framework.test import APITestCase

User = get_user_model()
PASSWORD = "Str0ng-Passw0rd!"
NEW_PASSWORD = "An0ther-Str0ng!"

VERIFY_LINK = re.compile(r"/verify-email/(?P<uid>[^/\s]+)/(?P<token>[^/\s]+)/")
RESET_LINK = re.compile(r"/reset/(?P<uid>[^/\s]+)/(?P<token>[^/\s]+)/")


def can_authenticate(username, password):
    """Like client.login(), but passes a request (required by the django-axes backend)."""
    return authenticate(RequestFactory().post("/login/"), username=username, password=password) is not None


def link_from_last_email(pattern):
    match = pattern.search(mail.outbox[-1].body)
    assert match, mail.outbox[-1].body
    return match.group(0), {"uid": match["uid"], "token": match["token"]}


class UserModelTests(TestCase):
    def test_uuid_primary_key_and_hashed_password(self):
        user = User.objects.create_user("alice", "alice@example.com", PASSWORD)
        self.assertIsInstance(user.pk, uuid.UUID)
        self.assertNotEqual(user.password, PASSWORD)
        self.assertTrue(user.password.startswith("pbkdf2_sha256$"))
        self.assertTrue(user.check_password(PASSWORD))

    def test_soft_delete_hides_user_but_keeps_row(self):
        user = User.objects.create_user("bob", "bob@example.com", PASSWORD)
        user.delete()
        self.assertFalse(User.objects.filter(pk=user.pk).exists())
        self.assertTrue(User.all_objects.filter(pk=user.pk).exists())
        self.assertIsNotNone(User.all_objects.get(pk=user.pk).deleted)

        user.undelete()
        self.assertTrue(User.objects.filter(pk=user.pk).exists())

    def test_long_phone_number_is_stored(self):
        user = User.objects.create_user("carl", "carl@example.com", PASSWORD, phone_number="+919876543210")
        user.full_clean()
        self.assertEqual(User.objects.get(pk=user.pk).phone_number, "+919876543210")

    def test_soft_deleted_user_cannot_authenticate(self):
        user = User.objects.create_user("dave", "dave@example.com", PASSWORD)
        user.delete()
        self.assertFalse(can_authenticate("dave", PASSWORD))

    def test_superuser_is_verified(self):
        admin = User.objects.create_superuser("root", "root@example.com", PASSWORD)
        self.assertTrue(admin.email_verified)


class ApiTestBase(APITestCase):
    def setUp(self):
        cache.clear()  # reset throttling counters (all auth endpoints share a 10/min bucket)

    def register(self, verify=True, **overrides):
        data = {"username": "alice", "email": "alice@example.com", "password": PASSWORD, "gender": "F"}
        data.update(overrides)
        response = self.client.post(reverse("api-register"), data, format="json")
        if verify and response.status_code == 201:
            _, payload = link_from_last_email(VERIFY_LINK)
            verified = self.client.post(reverse("api-verify-email"), payload, format="json")
            self.assertEqual(verified.status_code, 200, verified.data)
        return response

    def login(self, username="alice", password=PASSWORD):
        return self.client.post(reverse("api-login"), {"username": username, "password": password}, format="json")


class AuthApiTests(ApiTestBase):
    def test_register_creates_inactive_user_and_sends_verification_email(self):
        response = self.register(verify=False)
        self.assertEqual(response.status_code, 201, response.data)
        self.assertNotIn("tokens", response.data)
        self.assertNotIn("password", response.data["user"])
        self.assertFalse(response.data["user"]["email_verified"])
        uuid.UUID(response.data["user"]["id"])

        user = User.objects.get(username="alice")
        self.assertFalse(user.is_active)
        self.assertEqual(len(mail.outbox), 1)
        self.assertEqual(mail.outbox[0].to, ["alice@example.com"])
        self.assertRegex(mail.outbox[0].body, VERIFY_LINK)

    def test_register_rejects_weak_password(self):
        self.assertEqual(self.register(password="12345").status_code, 400)

    def test_register_rejects_duplicate_email_even_if_soft_deleted(self):
        self.register()
        User.objects.get(username="alice").delete()
        response = self.register(username="alice2", email="ALICE@example.com")
        self.assertEqual(response.status_code, 400)
        self.assertIn("email", response.data)

    def test_register_with_blank_phone(self):
        self.assertEqual(self.register(phone_number="").status_code, 201)

    def test_register_rejects_invalid_phone(self):
        self.assertEqual(self.register(phone_number="not-a-number").status_code, 400)

    def test_login_me_refresh_logout_flow(self):
        self.register()
        tokens = self.login().data
        self.assertIn("access", tokens)

        self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {tokens['access']}")
        me = self.client.get(reverse("api-me"))
        self.assertEqual(me.status_code, 200)
        self.assertEqual(me.data["username"], "alice")
        self.assertTrue(me.data["email_verified"])

        refreshed = self.client.post(reverse("api-refresh"), {"refresh": tokens["refresh"]}, format="json")
        self.assertEqual(refreshed.status_code, 200)
        new_refresh = refreshed.data["refresh"]

        # Rotation blacklists the old refresh token.
        reused = self.client.post(reverse("api-refresh"), {"refresh": tokens["refresh"]}, format="json")
        self.assertEqual(reused.status_code, 401)

        logout = self.client.post(reverse("api-logout"), {"refresh": new_refresh}, format="json")
        self.assertEqual(logout.status_code, 205)
        after_logout = self.client.post(reverse("api-refresh"), {"refresh": new_refresh}, format="json")
        self.assertEqual(after_logout.status_code, 401)

    def test_login_wrong_password(self):
        self.register()
        self.assertEqual(self.login(password="wrong").status_code, 401)

    def test_me_requires_auth(self):
        self.assertEqual(self.client.get(reverse("api-me")).status_code, 401)

    def test_update_profile(self):
        self.register()
        self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {self.login().data['access']}")
        response = self.client.patch(reverse("api-me"), {"phone_number": "9876543210", "is_staff": True}, format="json")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.data["phone_number"], "9876543210")
        self.assertFalse(response.data["is_staff"])  # read-only, can't self-promote

    def test_changing_email_requires_reverification(self):
        self.register()
        self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {self.login().data['access']}")
        sent_before = len(mail.outbox)
        response = self.client.patch(reverse("api-me"), {"email": "alice.new@example.com"}, format="json")
        self.assertEqual(response.status_code, 200)
        self.assertFalse(response.data["email_verified"])
        self.assertEqual(len(mail.outbox), sent_before + 1)
        self.assertEqual(mail.outbox[-1].to, ["alice.new@example.com"])

    def test_change_password(self):
        self.register()
        self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {self.login().data['access']}")
        url = reverse("api-change-password")
        bad = self.client.post(url, {"old_password": "nope", "new_password": NEW_PASSWORD}, format="json")
        self.assertEqual(bad.status_code, 400)
        ok = self.client.post(url, {"old_password": PASSWORD, "new_password": NEW_PASSWORD}, format="json")
        self.assertEqual(ok.status_code, 200)
        self.client.credentials()
        self.assertEqual(self.login(password=NEW_PASSWORD).status_code, 200)

    def test_delete_own_account_is_soft_and_revokes_access(self):
        self.register()
        access = self.login().data["access"]
        self.client.credentials(HTTP_AUTHORIZATION=f"Bearer {access}")
        self.assertEqual(self.client.delete(reverse("api-me")).status_code, 204)
        self.assertTrue(User.all_objects.filter(username="alice").exists())
        self.assertEqual(self.client.get(reverse("api-me")).status_code, 401)
        self.client.credentials()
        self.assertEqual(self.login().status_code, 401)

    def test_login_is_throttled(self):
        codes = [self.login(password="wrong").status_code for _ in range(11)]
        self.assertEqual(codes[-1], 429)


class EmailVerificationApiTests(ApiTestBase):
    def test_unverified_user_gets_clear_login_error(self):
        self.register(verify=False)
        response = self.login()
        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.data["code"], "email_not_verified")

        # Wrong password must NOT reveal that the account exists but is unverified.
        wrong = self.login(password="wrong")
        self.assertEqual(wrong.status_code, 401)
        self.assertNotEqual(wrong.data.get("code"), "email_not_verified")

    def test_verification_link_works_once(self):
        self.register(verify=False)
        _, payload = link_from_last_email(VERIFY_LINK)
        first = self.client.post(reverse("api-verify-email"), payload, format="json")
        self.assertEqual(first.status_code, 200)

        user = User.objects.get(username="alice")
        self.assertTrue(user.email_verified)
        self.assertTrue(user.is_active)
        self.assertEqual(self.login().status_code, 200)

        # Replaying the link (e.g. to re-activate after an admin deactivation) fails.
        user.is_active = False
        user.save()
        again = self.client.post(reverse("api-verify-email"), payload, format="json")
        self.assertEqual(again.status_code, 400)
        self.assertFalse(User.objects.get(pk=user.pk).is_active)

    def test_invalid_token_and_uid(self):
        self.register(verify=False)
        _, payload = link_from_last_email(VERIFY_LINK)
        bad_token = self.client.post(reverse("api-verify-email"), {**payload, "token": "abc-123"}, format="json")
        self.assertEqual(bad_token.status_code, 400)
        bad_uid = self.client.post(reverse("api-verify-email"), {**payload, "uid": "garbage"}, format="json")
        self.assertEqual(bad_uid.status_code, 400)

    def test_resend_does_not_reveal_whether_email_exists(self):
        self.register(verify=False)
        mail.outbox.clear()
        known = self.client.post(reverse("api-resend-verification"), {"email": "alice@example.com"}, format="json")
        unknown = self.client.post(reverse("api-resend-verification"), {"email": "nobody@example.com"}, format="json")
        self.assertEqual(known.status_code, 200)
        self.assertEqual(unknown.status_code, 200)
        self.assertEqual(known.data, unknown.data)
        self.assertEqual(len(mail.outbox), 1)  # only the real, unverified account got an email


class PasswordResetApiTests(ApiTestBase):
    def test_full_reset_flow_revokes_old_sessions(self):
        self.register()
        old_refresh = self.login().data["refresh"]
        mail.outbox.clear()

        response = self.client.post(reverse("api-password-reset"), {"email": "ALICE@example.com"}, format="json")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(mail.outbox), 1)
        _, payload = link_from_last_email(RESET_LINK)

        confirm = self.client.post(
            reverse("api-password-reset-confirm"), {**payload, "new_password": NEW_PASSWORD}, format="json"
        )
        self.assertEqual(confirm.status_code, 200, confirm.data)

        self.assertEqual(self.login(password=PASSWORD).status_code, 401)
        self.assertEqual(self.login(password=NEW_PASSWORD).status_code, 200)
        # Refresh tokens issued before the reset are dead.
        reused = self.client.post(reverse("api-refresh"), {"refresh": old_refresh}, format="json")
        self.assertEqual(reused.status_code, 401)

        # The link is single-use (token depends on the password hash).
        again = self.client.post(
            reverse("api-password-reset-confirm"), {**payload, "new_password": "Th1rd-Str0ng!"}, format="json"
        )
        self.assertEqual(again.status_code, 400)

    def test_unknown_email_returns_same_response_and_sends_nothing(self):
        response = self.client.post(reverse("api-password-reset"), {"email": "nobody@example.com"}, format="json")
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(mail.outbox), 0)

    def test_weak_new_password_rejected(self):
        self.register()
        self.client.post(reverse("api-password-reset"), {"email": "alice@example.com"}, format="json")
        _, payload = link_from_last_email(RESET_LINK)
        response = self.client.post(
            reverse("api-password-reset-confirm"), {**payload, "new_password": "12345"}, format="json"
        )
        self.assertEqual(response.status_code, 400)
        self.assertIn("new_password", response.data)


class WebAuthTests(TestCase):
    def register(self):
        return self.client.post(reverse("register"), {
            "username": "erin", "email": "erin@example.com", "gender": "U", "phone_number": "",
            "password1": PASSWORD, "password2": PASSWORD,
        })

    def test_register_verify_login_profile(self):
        response = self.register()
        self.assertContains(response, "Check your email")
        self.assertFalse(User.objects.get(username="erin").is_active)

        # Unverified login shows a helpful message.
        login = self.client.post(reverse("login"), {"username": "erin", "password": PASSWORD})
        self.assertContains(login, "verify your email")

        link, _ = link_from_last_email(VERIFY_LINK)
        self.assertRedirects(self.client.get(link), reverse("login"))
        self.assertTrue(User.objects.get(username="erin").email_verified)

        login = self.client.post(reverse("login"), {"username": "erin", "password": PASSWORD})
        self.assertRedirects(login, reverse("home"), fetch_redirect_response=False)
        self.assertContains(self.client.get(reverse("profile")), "erin@example.com")

        self.client.post(reverse("logout"))
        self.assertEqual(self.client.get(reverse("profile")).status_code, 302)

    def test_used_verification_link_redirects_to_resend(self):
        self.register()
        link, _ = link_from_last_email(VERIFY_LINK)
        self.client.get(link)
        self.assertRedirects(self.client.get(link), reverse("resend_verification"))

    def test_password_reset_pages(self):
        User.objects.create_user("frank", "frank@example.com", PASSWORD)
        response = self.client.post(reverse("password_reset"), {"email": "frank@example.com"})
        self.assertRedirects(response, reverse("password_reset_done"))

        link, _ = link_from_last_email(RESET_LINK)
        # Django redirects the token URL to a session-backed "set-password" URL.
        form_page = self.client.get(link, follow=True)
        self.assertContains(form_page, "Choose a new password")

        done = self.client.post(
            form_page.redirect_chain[-1][0], {"new_password1": NEW_PASSWORD, "new_password2": NEW_PASSWORD}
        )
        self.assertRedirects(done, reverse("password_reset_complete"))
        self.assertTrue(can_authenticate("frank", NEW_PASSWORD))

    def test_csrf_enforced_on_login_form(self):
        client = self.client_class(enforce_csrf_checks=True)
        response = client.post(reverse("login"), {"username": "x", "password": "y"})
        self.assertEqual(response.status_code, 403)


class ApiDocsTests(TestCase):
    def test_schema_and_swagger_ui(self):
        schema = self.client.get(reverse("schema"))
        self.assertEqual(schema.status_code, 200)
        self.assertIn(b"/api/auth/password-reset/confirm/", schema.content)
        self.assertEqual(self.client.get(reverse("swagger-ui")).status_code, 200)
        self.assertEqual(self.client.get(reverse("redoc")).status_code, 200)
