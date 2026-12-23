""" "Sign in with…" for connected apps, driven the way a real app does it: over HTTP, from discovery
to a verified ID token — and the ways it must refuse."""

import base64
import hashlib
import time
from unittest import mock
from urllib.parse import parse_qs, urlencode, urlsplit

import jwt
from django.contrib.auth import get_user_model
from django.core import mail
from django.core.cache import cache
from django.core.exceptions import ValidationError
from django.core.management import call_command
from django.test import Client, TestCase
from django.urls import reverse
from oauth2_provider.models import get_access_token_model, get_refresh_token_model

from accounts.models import AuditEvent
from features.tests import set_features
from magic_login.tests import last_code
from mfa.tests import enable_totp
from tenants.context import platform_tenant
from tenants.models import Tenant

from .models import AppConsent, ConnectedApp, SigningKey, validate_redirect_uri

User = get_user_model()
PASSWORD = "Str0ng-Passw0rd!"
NEW_PASSWORD = "An0ther-Str0ng!"
CALLBACK = "https://clinic.example.com/callback"
SECRET = "test-client-secret-that-is-long-enough"
VERIFIER = "v" * 64
CHALLENGE = base64.urlsafe_b64encode(hashlib.sha256(VERIFIER.encode()).digest()).rstrip(b"=").decode()
ISSUER = "http://testserver/oauth"
A = AuditEvent.Action


class SignInCase(TestCase):
    """clinician owns a user pool with alice in it; "Clinic web" is an app connected to it."""

    def setUp(self):
        cache.clear()
        self.clinician = Tenant.objects.create(slug="clinician", name="Clinician")
        self.crm = Tenant.objects.create(slug="crm", name="CRM")
        self.alice = self.make_user(self.clinician)
        self.app = self.make_app(self.clinician)

    def make_user(self, tenant, username="alice", **extra):
        user = User(tenant=tenant, username=username, email=f"{username}@example.com", email_verified=True, **extra)
        user.first_name = "Alice"
        user.set_password(PASSWORD)
        user.save()
        return user

    def make_app(self, tenant, **extra):
        values = {
            "name": "Clinic web", "client_type": ConnectedApp.CLIENT_CONFIDENTIAL, "client_secret": SECRET,
            "redirect_uris": CALLBACK, "post_logout_redirect_uris": "https://clinic.example.com/bye", **extra,
        }
        return ConnectedApp.objects.create(tenant=tenant, **values)

    # --- the browser ---

    def authorize_url(self, app=None, **params):
        app = app or self.app
        query = {
            "client_id": app.client_id, "redirect_uri": CALLBACK, "response_type": "code", "scope": "openid email",
            "state": "s-1", "nonce": "n-1", "code_challenge": CHALLENGE, "code_challenge_method": "S256", **params,
        }
        return f"{reverse('oauth2_provider:authorize')}?{urlencode({k: v for k, v in query.items() if v})}"

    def log_in(self, page, username="alice", password=PASSWORD):
        """Submit the login form shown after following an authorize link."""
        return self.client.post(
            reverse("login"),
            {"username": username, "password": password, "next": page.context["next"]},
            follow=True,
        )

    def consent(self, page, allow=True):
        data = {name: value for name, value in page.context["form"].initial.items() if value}
        return self.client.post(page.request["PATH_INFO"], {**data, **({"allow": "true"} if allow else {})})

    def callback_params(self, response, uri=CALLBACK):
        self.assertEqual(response.status_code, 302, response.content[:300])
        self.assertTrue(response["Location"].startswith(uri), response["Location"])
        return {k: v[0] for k, v in parse_qs(urlsplit(response["Location"]).query).items()}

    def get_code(self, **params):
        """Sign in and consent; returns the code the app receives."""
        page = self.log_in(self.client.get(self.authorize_url(**params), follow=True))
        return self.callback_params(self.consent(page))["code"]

    # --- the app's server ---

    def exchange(self, code, **overrides):
        data = {
            "grant_type": "authorization_code", "code": code, "redirect_uri": CALLBACK, "code_verifier": VERIFIER,
            "client_id": self.app.client_id, "client_secret": SECRET, **overrides,
        }
        return Client().post(reverse("oauth2_provider:token"), {k: v for k, v in data.items() if v is not None})

    def refresh(self, token):
        return Client().post(reverse("oauth2_provider:token"), {
            "grant_type": "refresh_token", "refresh_token": token,
            "client_id": self.app.client_id, "client_secret": SECRET,
        })

    def userinfo(self, access_token):
        return Client().get(reverse("oauth2_provider:user-info"), HTTP_AUTHORIZATION=f"Bearer {access_token}")

    def sign_in(self, **params):
        return self.exchange(self.get_code(**params)).json()


class FullFlowTests(SignInCase):
    def test_discovery_to_verified_identity(self):
        config = self.client.get("/oauth/.well-known/openid-configuration").json()
        self.assertEqual(config["issuer"], ISSUER)
        self.assertEqual(urlsplit(config["authorization_endpoint"]).path, reverse("oauth2_provider:authorize"))
        self.assertEqual(config["response_types_supported"], ["code"])
        for name in ("token_endpoint", "userinfo_endpoint", "jwks_uri", "end_session_endpoint", "revocation_endpoint"):
            self.assertNotEqual(Client().get(urlsplit(config[name]).path).status_code, 404, name)

        # The browser lands on the login page of the app's own tenant, then on the consent page.
        page = self.client.get(self.authorize_url(), follow=True)
        self.assertEqual(page.wsgi_request.tenant, self.clinician)
        self.assertContains(page, "to continue to <strong>Clinic web</strong>")
        page = self.log_in(page)
        self.assertContains(page, "Sign in to Clinic web")
        self.assertContains(page, "See your email address")
        params = self.callback_params(self.consent(page))
        self.assertEqual(params["state"], "s-1")
        self.assertEqual(params["iss"], ISSUER)

        tokens = self.exchange(params["code"]).json()
        header = jwt.get_unverified_header(tokens["id_token"])
        self.assertEqual(header["alg"], "RS256")
        keys = self.client.get(urlsplit(config["jwks_uri"]).path).json()["keys"]
        key = jwt.PyJWK(next(k for k in keys if k["kid"] == header["kid"]))
        claims = jwt.decode(tokens["id_token"], key.key, ["RS256"], audience=self.app.client_id, issuer=ISSUER)
        self.assertEqual(claims["sub"], str(self.alice.pk))
        self.assertEqual(claims["nonce"], "n-1")
        self.assertEqual(claims["email"], "alice@example.com")
        self.assertNotIn("name", claims)  # "profile" wasn't asked for

        info = self.userinfo(tokens["access_token"]).json()
        self.assertEqual(info["sub"], claims["sub"])
        self.assertEqual(info["tid"], str(self.clinician.pk))

    def test_consent_is_remembered_until_more_is_asked(self):
        self.get_code()
        self.callback_params(self.client.get(self.authorize_url()))  # straight through
        self.assertContains(self.client.get(self.authorize_url(scope="openid email phone")), "See your phone number")

    def test_trusted_app_never_asks(self):
        self.app.skip_authorization = True
        self.app.save()
        page = self.client.get(self.authorize_url(), follow=True)
        response = self.client.post(
            reverse("login"), {"username": "alice", "password": PASSWORD, "next": page.context["next"]}
        )
        self.assertIn("code", self.callback_params(self.client.get(response["Location"])))

    def test_declining_tells_the_app(self):
        page = self.log_in(self.client.get(self.authorize_url(), follow=True))
        self.assertEqual(self.callback_params(self.consent(page, allow=False))["error"], "access_denied")
        self.assertFalse(AppConsent.objects.exists())

    def test_public_app_needs_no_secret(self):
        self.app.client_type = ConnectedApp.CLIENT_PUBLIC
        self.app.save()
        self.assertEqual(self.exchange(self.get_code(), client_secret=None).status_code, 200)

    def test_sign_in_survives_2fa(self):
        set_features(self.clinician, totp=True)
        totp, _ = enable_totp(self.alice)
        page = self.log_in(self.client.get(self.authorize_url(), follow=True))
        self.assertEqual(page.request["PATH_INFO"], reverse("mfa_challenge"))
        page = self.client.post(reverse("mfa_challenge"), {"code": totp.now()}, follow=True)
        self.assertContains(page, "Sign in to Clinic web")

    def test_email_code_login_returns_to_the_app(self):
        set_features(self.clinician, magic_login=True)
        self.client.get(self.authorize_url(), follow=True)
        self.client.post(reverse("magic_login:request"), {"email": "alice@example.com"})
        page = self.client.post(
            reverse("magic_login:verify_code"), {"email": "alice@example.com", "code": last_code()}, follow=True
        )
        self.assertContains(page, "Sign in to Clinic web")
        self.assertIn("sign-in code", mail.outbox[-1].subject)

    def test_audit_trail(self):
        self.get_code()
        event = AuditEvent.objects.get(action=A.APP_SIGN_IN)
        self.assertEqual((event.target, event.tenant), (self.alice, self.clinician))
        self.assertEqual(event.metadata, {"app": "Clinic web"})


class TenantIsolationTests(SignInCase):
    def test_same_username_in_another_pool_cannot_sign_in(self):
        other = self.make_user(self.crm)
        other.set_password(NEW_PASSWORD)
        other.save()
        page = self.client.get(self.authorize_url(), follow=True)
        self.assertContains(self.log_in(page, password=NEW_PASSWORD), "Please enter a correct username")

    def test_existing_session_of_another_pool_is_not_used(self):
        self.make_user(self.crm, username="bob")
        self.client.get(reverse("enter_tenant", args=["crm"]))
        self.client.post(reverse("login"), {"username": "bob", "password": PASSWORD})
        page = self.client.get(self.authorize_url(), follow=True)
        self.assertEqual(page.request["PATH_INFO"], reverse("login"))
        self.assertEqual(page.wsgi_request.tenant, self.clinician)

    def test_shared_pool_gives_single_sign_on(self):
        portal = Tenant.objects.create(slug="portal", name="Portal", user_pool=self.clinician)
        booking = self.make_app(portal, name="Booking", skip_authorization=True)
        self.get_code()
        response = self.client.get(self.authorize_url(app=booking), follow=False)
        while response["Location"].startswith("/"):  # hop to the other tenant and back, no login page
            self.assertNotIn(reverse("login"), response["Location"].split("?")[0])
            response = self.client.get(response["Location"])
        self.assertIn("code", self.callback_params(response))

    def test_switching_an_app_or_tenant_off_stops_everything(self):
        tokens = self.sign_in()
        self.app.is_active = False
        self.app.save()
        self.assertNotEqual(self.userinfo(tokens["access_token"]).status_code, 200)
        self.assertNotEqual(self.refresh(tokens["refresh_token"]).status_code, 200)
        self.assertEqual(self.client.get(self.authorize_url()).status_code, 400)
        self.app.is_active = True
        self.app.save()
        self.clinician.is_active = False
        self.clinician.save()
        self.assertNotEqual(self.userinfo(tokens["access_token"]).status_code, 200)


class RefusalTests(SignInCase):
    def test_unknown_app_and_foreign_redirects_never_redirect(self):
        self.client.force_login(self.alice)
        for params in ({"client_id": "nope"}, {"redirect_uri": "https://evil.example/callback"},
                       {"redirect_uri": CALLBACK + "/../evil"}):
            with self.subTest(params):
                response = self.client.get(self.authorize_url(**params), follow=True)
                self.assertEqual(response.status_code, 400)
                self.assertNotIn("evil", "".join(url for url, _ in response.redirect_chain if url.startswith("http")))

    def test_pkce_is_mandatory_and_checked(self):
        page = self.log_in(self.client.get(self.authorize_url(), follow=True))
        code = self.callback_params(self.consent(page))["code"]
        self.assertEqual(self.exchange(code, code_verifier="w" * 64).status_code, 400)
        for params in ({"code_challenge": None, "code_challenge_method": None}, {"code_challenge_method": "plain"}):
            with self.subTest(params):
                self.assertIn("error", self.callback_params(self.client.get(self.authorize_url(**params))))

    def test_code_works_once_with_the_right_secret(self):
        code = self.get_code()
        self.assertEqual(self.exchange(code, client_secret="wrong").status_code, 401)
        self.assertEqual(self.exchange(code).status_code, 200)
        self.assertEqual(self.exchange(code).status_code, 400)

    def test_other_grants_and_flows_are_off(self):
        self.get_code()
        self.assertIn("error", self.callback_params(self.client.get(self.authorize_url(response_type="token"))))
        for grant in ("password", "client_credentials"):
            response = self.exchange("x", grant_type=grant, username="alice", password=PASSWORD)
            self.assertIn(response.status_code, (400, 401), grant)

    def test_an_id_token_is_not_an_access_token(self):
        self.assertNotEqual(self.userinfo(self.sign_in()["id_token"]).status_code, 200)

    def test_app_tokens_do_not_open_the_api(self):
        access = self.sign_in()["access_token"]
        response = Client().get(reverse("api-me"), HTTP_X_TENANT="clinician", HTTP_AUTHORIZATION=f"Bearer {access}")
        self.assertEqual(response.status_code, 401)

    def test_replayed_refresh_token_ends_the_session(self):
        first = self.sign_in()["refresh_token"]
        second = self.refresh(first).json()["refresh_token"]
        self.assertEqual(self.refresh(first).status_code, 400)  # stolen copy used
        self.assertEqual(self.refresh(second).status_code, 400)  # whole chain is dead

    def test_tokens_are_stored_hashed(self):
        tokens = self.sign_in()
        for model, name in ((get_access_token_model(), "access_token"), (get_refresh_token_model(), "refresh_token")):
            self.assertNotIn(tokens[name], [str(v) for v in model.objects.values().get().values()])

    def test_redirect_address_rules(self):
        for uri in ("https://a.example/cb", "http://localhost:3000/cb", "http://127.0.0.1/cb"):
            validate_redirect_uri(uri, public=False)
        validate_redirect_uri("com.example.app:/cb", public=True)
        for uri in ("http://a.example/cb", "https://*.example/cb", "https://a.example/cb#x", "javascript:alert(1)",
                    "data:text/html,x", "com.example.app:/cb"):
            with self.subTest(uri), self.assertRaises(ValidationError):
                validate_redirect_uri(uri, public=False)


class PromptTests(SignInCase):
    def test_prompt_none_never_shows_a_page(self):
        self.client.get(reverse("enter_tenant", args=["clinician"]))
        params = self.callback_params(self.client.get(self.authorize_url(prompt="none")))
        self.assertEqual((params["error"], params["state"]), ("login_required", "s-1"))
        self.client.post(reverse("login"), {"username": "alice", "password": PASSWORD})
        params = self.callback_params(self.client.get(self.authorize_url(prompt="none")))
        self.assertEqual(params["error"], "consent_required")

    def test_prompt_login_really_asks_again(self):
        self.get_code()
        page = self.client.get(self.authorize_url(prompt="login"), follow=True)
        self.assertEqual(page.request["PATH_INFO"], reverse("login"))
        self.assertEqual(page.wsgi_request.tenant, self.clinician)
        response = self.client.post(
            reverse("login"), {"username": "alice", "password": PASSWORD, "next": page.context["next"]}
        )
        self.assertIn("code", self.callback_params(self.client.get(response["Location"])))

    def test_max_age(self):
        self.get_code()
        self.callback_params(self.client.get(self.authorize_url(max_age="3600")))
        with mock.patch("connected_apps.views.time.time", return_value=time.time() + 7200):
            response = self.client.get(self.authorize_url(max_age="3600"))
        self.assertTrue(response["Location"].startswith(reverse("login")))


class RevocationTests(SignInCase):
    def assertDead(self, tokens):
        self.assertNotEqual(self.userinfo(tokens["access_token"]).status_code, 200)
        self.assertNotEqual(self.refresh(tokens["refresh_token"]).status_code, 200)

    def test_password_change_ends_app_sessions(self):
        tokens = self.sign_in()
        self.client.post(reverse("password_change"), {
            "old_password": PASSWORD, "new_password1": NEW_PASSWORD, "new_password2": NEW_PASSWORD,
        })
        self.assertDead(tokens)

    def test_deactivated_or_deleted_user_is_out_at_once(self):
        tokens = self.sign_in()
        User.platform_objects.filter(pk=self.alice.pk).update(is_active=False)  # even behind our services' back
        self.assertDead(tokens)
        User.platform_objects.filter(pk=self.alice.pk).update(is_active=True)
        self.alice.refresh_from_db()
        self.alice.delete()
        self.assertDead(tokens)

    def test_user_can_disconnect_an_app(self):
        tokens = self.sign_in()
        page = self.client.get(reverse("my_apps"))
        self.assertContains(page, "Clinic web")
        self.assertContains(page, "see your email address")
        self.client.post(reverse("disconnect_app", args=[AppConsent.objects.get().pk]))
        self.assertDead(tokens)
        self.assertContains(self.client.get(self.authorize_url()), "would like to")  # asks again

    def test_cannot_disconnect_someone_elses_app(self):
        self.sign_in()
        consent = AppConsent.objects.get()
        other = Client()
        other.get(reverse("enter_tenant", args=["clinician"]))
        self.make_user(self.clinician, username="eve")
        other.post(reverse("login"), {"username": "eve", "password": PASSWORD})
        self.assertEqual(other.post(reverse("disconnect_app", args=[consent.pk])).status_code, 404)

    def test_app_started_logout(self):
        tokens = self.sign_in()
        query = urlencode({"id_token_hint": tokens["id_token"], "state": "x",
                           "post_logout_redirect_uri": "https://clinic.example.com/bye"})
        page = self.client.get(f"{reverse('oauth2_provider:rp-initiated-logout')}?{query}")
        self.assertContains(page, "Clinic web asked to log you out")
        self.assertIn("https://clinic.example.com", page["Content-Security-Policy"])
        data = {k: v for k, v in page.context["form"].initial.items() if v}
        response = self.client.post(reverse("oauth2_provider:rp-initiated-logout"), {**data, "allow": "true"})
        self.assertEqual(response["Location"], "https://clinic.example.com/bye?state=x")
        self.assertEqual(self.client.get(reverse("profile")).status_code, 302)
        self.assertDead(tokens)

    def test_logout_to_unregistered_address_is_refused(self):
        tokens = self.sign_in()
        query = urlencode({"id_token_hint": tokens["id_token"], "post_logout_redirect_uri": "https://evil.example/"})
        self.assertEqual(self.client.get(f"{reverse('oauth2_provider:rp-initiated-logout')}?{query}").status_code, 400)

    def test_logout_from_unknown_app_is_refused(self):
        query = urlencode({"client_id": "nope", "post_logout_redirect_uri": "https://evil.example/"})
        self.assertEqual(self.client.get(f"{reverse('oauth2_provider:rp-initiated-logout')}?{query}").status_code, 400)


class ContentSecurityPolicyTests(SignInCase):
    def form_action(self, response):
        policy = response["Content-Security-Policy"]
        return next(d for d in policy.split("; ") if d.startswith("form-action")).split()[1:]

    def test_only_the_waiting_apps_origin_is_allowed_and_only_while_waiting(self):
        self.assertEqual(self.form_action(self.client.get(reverse("login"))), ["'self'"])
        page = self.client.get(self.authorize_url(), follow=True)
        self.assertEqual(self.form_action(page), ["'self'", "https://clinic.example.com"])
        page = self.log_in(page)
        self.assertEqual(self.form_action(page), ["'self'", "https://clinic.example.com"])
        self.consent(page)
        self.assertEqual(self.form_action(self.client.get(reverse("profile"))), ["'self'"])


class SigningKeyTests(SignInCase):
    def verify(self, id_token):
        keys = {k["kid"]: k for k in self.client.get(reverse("oauth2_provider:jwks-info")).json()["keys"]}
        jwk = keys.get(jwt.get_unverified_header(id_token)["kid"])
        return bool(jwk and jwt.decode(id_token, jwt.PyJWK(jwk).key, ["RS256"], audience=self.app.client_id))

    def test_rotation_keeps_old_tokens_valid(self):
        old = self.sign_in()["id_token"]
        call_command("rotate_oidc_key", verbosity=0, stdout=mock.Mock())
        self.assertTrue(self.verify(old))
        new = self.exchange(self.callback_params(self.client.get(self.authorize_url()))["code"]).json()["id_token"]
        self.assertTrue(self.verify(new))
        self.assertNotEqual(jwt.get_unverified_header(old)["kid"], jwt.get_unverified_header(new)["kid"])
        self.assertEqual(SigningKey.objects.get(is_active=False).private_key_encrypted, "")

    def test_leaked_key_is_withdrawn(self):
        old = self.sign_in()["id_token"]
        call_command("rotate_oidc_key", "--compromised", stdout=mock.Mock())
        self.assertFalse(self.verify(old))

    def test_private_key_is_never_public_or_in_clear(self):
        self.sign_in()
        published = self.client.get(reverse("oauth2_provider:jwks-info")).json()["keys"][0]
        self.assertFalse({"d", "p", "q", "dp", "dq", "qi"} & set(published))
        self.assertNotIn('"d"', SigningKey.objects.get().private_key_encrypted)


class ManageAppsTests(TestCase):
    def setUp(self):
        self.root = User.objects.create_superuser("root", "root@example.com", PASSWORD)
        self.client.force_login(self.root)

    def add(self, **overrides):
        return self.client.post(reverse("connected_apps:add"), {
            "name": "Shop", "client_type": "confidential", "redirect_uris": CALLBACK, "is_active": "on", **overrides,
        })

    def test_secret_is_shown_once_and_stored_hashed(self):
        page = self.add()
        app = ConnectedApp.objects.get()
        secret = page.context["secret"]
        self.assertContains(page, secret)
        self.assertContains(page, app.client_id)
        self.assertNotIn(secret, app.client_secret)
        self.assertEqual(app.tenant, platform_tenant())
        self.assertNotContains(self.client.get(reverse("connected_apps:edit", args=[app.pk])), secret)
        renewed = self.client.post(reverse("connected_apps:new_secret", args=[app.pk]))
        self.assertNotEqual(renewed.context["secret"], secret)

    def test_unsafe_address_is_explained(self):
        self.assertContains(self.add(redirect_uris="http://shop.example/cb"), "use https://")
        self.assertFalse(ConnectedApp.objects.exists())

    def test_staff_and_other_tenants_are_kept_out(self):
        other = Tenant.objects.create(slug="other", name="Other")
        foreign = ConnectedApp.objects.create(tenant=other, name="Theirs", client_type="public", redirect_uris=CALLBACK)
        self.assertNotContains(self.client.get(reverse("connected_apps:manage")), "Theirs")
        self.assertEqual(self.client.get(reverse("connected_apps:edit", args=[foreign.pk])).status_code, 404)
        self.assertEqual(self.client.post(reverse("connected_apps:delete", args=[foreign.pk])).status_code, 404)
        self.client.force_login(User.objects.create_user("staff", "staff@example.com", PASSWORD, is_staff=True))
        self.assertEqual(self.client.get(reverse("connected_apps:manage")).status_code, 302)

    def test_edit_keeps_the_secret_and_delete_removes(self):
        self.add()
        app = ConnectedApp.objects.get()
        self.client.post(reverse("connected_apps:edit", args=[app.pk]), {
            "name": "Shop 2", "client_type": "confidential", "redirect_uris": CALLBACK, "is_active": "on",
        })
        edited = ConnectedApp.objects.get()
        self.assertEqual((edited.name, edited.client_secret), ("Shop 2", app.client_secret))
        self.client.post(reverse("connected_apps:delete", args=[app.pk]))
        self.assertFalse(ConnectedApp.objects.exists())
        actions = set(AuditEvent.objects.values_list("action", flat=True))
        self.assertLessEqual({A.APP_REGISTERED, A.APP_UPDATED, A.APP_REMOVED}, actions)


class LogoutKeepsTheAppTests(SignInCase):
    def test_logging_out_stays_on_the_same_app(self):
        self.client.get(reverse("enter_tenant", args=["clinician"]))
        self.client.post(reverse("login"), {"username": "alice", "password": PASSWORD})
        page = self.client.post(reverse("logout"), follow=True)
        self.assertEqual(page.wsgi_request.tenant, self.clinician)
        self.assertFalse(page.wsgi_request.user.is_authenticated)
